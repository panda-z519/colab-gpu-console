#!/usr/bin/env python3
"""Colab GPU 控制台内置账号密码认证、会话与防爆破限流模块（100% Python 标准库）。

核心能力：
- 首次启动自动在 `${COLAB_PRIVATE_DIR}/credentials/console_auth.json` 生成默认管理员凭据（0600 原子写盘，仅存 scrypt 哈希）；
- 支持运维直接编辑配置文件写入明文 `"password"`，按文件 `(mtime_ns, size, ino)` 自动热检测并转为 scrypt 哈希、清除明文、吊销旧会话与清空限流计数；
- 防账号枚举与时序侧信道（账号不存在时仍执行完整 dummy scrypt + hmac.compare_digest）；
- IP 滑动窗口防爆破限流（15 分钟内连续失败 5 次锁定 15 分钟，返回 429 + retry_after，LRU 上限 2048 条）；
- 服务端会话持久化至 `${COLAB_PRIVATE_DIR}/credentials/console_sessions.json`（仅存 SHA-256 摘要，服务热重启不掉线）；
- 可选控制台脚本 PAT（`cgc_pat_<32位随机十六进制>`，仅持久化 SHA-256 摘要与展示前缀）。
"""

from __future__ import annotations

from collections import OrderedDict
import base64
import hashlib
import hmac
import json
import math
import os
from pathlib import Path
import re
import secrets
import sys
import threading
import time

DEFAULT_USERNAME = "admin"
DEFAULT_PASSWORD = "colab-admin"
SESSION_COOKIE_NAME = "colab_console_sid"
SESSION_TTL_SHORT_SEC = 12 * 3600         # 未勾选「保持登录」：12 小时
SESSION_TTL_REMEMBER_SEC = 7 * 24 * 3600  # 勾选「保持登录 7 天」：7 天
RATE_LIMIT_WINDOW_SEC = 15 * 60
RATE_LIMIT_MAX_FAILURES = 5
RATE_LIMIT_LOCKOUT_SEC = 15 * 60

SCRYPT_N = 16384
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_DKLEN = 32
SCRYPT_MAXMEM = 64 * 1024 * 1024
PBKDF2_ITERATIONS = 260000
_HAS_SCRYPT = hasattr(hashlib, "scrypt")

RATE_LIMIT_MAX_ENTRIES = 2048
MAX_ACTIVE_SESSIONS = 128

USERNAME_RE = re.compile(r"^[a-zA-Z0-9._-]{3,32}$")
PAT_PREFIX = "cgc_pat_"
GATEWAY_TOKEN_PREFIX = "sk-colab-"


def is_auth_disabled_by_env() -> bool:
    """检查是否通过 COLAB_CONSOLE_AUTH_DISABLED=1 显式关闭登录门禁。"""
    return (os.environ.get("COLAB_CONSOLE_AUTH_DISABLED") or "").strip().lower() in ("1", "true", "yes", "on")


def _get_env_credential_override() -> tuple[str, str]:
    """读取环境变量覆写凭据（仅当 COLAB_CONSOLE_AUTH_USER 与 COLAB_CONSOLE_AUTH_PASS 同时非空时生效）。"""
    env_u = (os.environ.get("COLAB_CONSOLE_AUTH_USER") or "").strip()
    env_p = os.environ.get("COLAB_CONSOLE_AUTH_PASS") or ""
    if env_u and env_p:
        return env_u, env_p
    return "", ""


def _file_sig(path: Path) -> tuple[int, int, int] | None:
    try:
        st = os.stat(path)
        return (st.st_mtime_ns, st.st_size, st.st_ino)
    except OSError:
        return None


def _write_json_0600(path: Path, payload: dict) -> None:
    """与 app/account_pool.py::_write_json_0600 对齐的 0600/0700 原子落盘范式。"""
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path.parent, 0o700)
    except OSError:
        pass
    tmp = path.parent / f".{path.name}.tmp.{os.getpid()}.{threading.get_ident()}"
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(payload, ensure_ascii=False, indent=2) + "\n")
            fh.flush()
            try:
                os.fsync(fh.fileno())
            except OSError:
                pass
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
        os.chmod(path, 0o600)
    except Exception:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _sha256_hex(text: str) -> str:
    return hashlib.sha256(str(text).encode("utf-8")).hexdigest()


def _has_control_chars(text: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in text)


def validate_username(username: str) -> tuple[bool, str, str]:
    """校验用户名格式：^[a-zA-Z0-9._-]{3,32}$。"""
    u = str(username or "").strip()
    if not u:
        return False, "", "用户名不能为空"
    if not USERNAME_RE.fullmatch(u):
        return False, "", "用户名仅支持 3~32 位字母、数字、点（.）、下划线（_）或连字符（-）"
    return True, u, ""


def validate_password(password: str, *, min_len: int = 8, max_len: int = 128) -> tuple[bool, str]:
    """校验密码强度与字符合法性（禁止纯空白与控制字符）。"""
    if not isinstance(password, str) or not password:
        return False, "密码不能为空"
    if len(password) < min_len:
        return False, f"密码长度不能少于 {min_len} 位"
    if len(password) > max_len:
        return False, f"密码长度不能超过 {max_len} 位"
    if not password.strip():
        return False, "密码不能为纯空白字符"
    if _has_control_chars(password):
        return False, "密码不能包含换行或不可见控制字符"
    return True, ""


def hash_password(password: str) -> str:
    """使用标准库 hashlib.scrypt 生成随机盐哈希（格式：scrypt$16384$8$1$<salt_b64>$<dk_b64>）。

    若当前解释器链接精简 LibreSSL 缺失 hashlib.scrypt（如旧版 macOS 系统 Python），
    自动降级为标准库 pbkdf2_hmac('sha256', 260000 轮) 以保证本地开发与测试零崩溃。
    """
    salt = secrets.token_bytes(16)
    raw_pw = str(password).encode("utf-8")
    salt_b64 = base64.b64encode(salt).decode("ascii")
    if _HAS_SCRYPT:
        dk = hashlib.scrypt(
            raw_pw,
            salt=salt,
            n=SCRYPT_N,
            r=SCRYPT_R,
            p=SCRYPT_P,
            maxmem=SCRYPT_MAXMEM,
            dklen=SCRYPT_DKLEN,
        )
        dk_b64 = base64.b64encode(dk).decode("ascii")
        return f"scrypt${SCRYPT_N}${SCRYPT_R}${SCRYPT_P}${salt_b64}${dk_b64}"
    dk = hashlib.pbkdf2_hmac("sha256", raw_pw, salt, PBKDF2_ITERATIONS, dklen=SCRYPT_DKLEN)
    dk_b64 = base64.b64encode(dk).decode("ascii")
    return f"pbkdf2_sha256${PBKDF2_ITERATIONS}${salt_b64}${dk_b64}"


# 用于防账号枚举与异常哈希兜底的哑哈希（启动时生成一次，避免硬编码静态摘要）
_DUMMY_PASSWORD_HASH = hash_password(secrets.token_urlsafe(24))


def verify_password(password: str, stored_hash: str) -> bool:
    """恒定时间校验 scrypt（或兼容 pbkdf2_sha256）哈希；格式非法时仍执行 dummy KDF 以抵御时序侧信道。"""
    raw_pw = str(password or "").encode("utf-8")
    parts = str(stored_hash or "").split("$")
    if _HAS_SCRYPT and len(parts) == 6 and parts[0] == "scrypt":
        try:
            n = int(parts[1])
            r = int(parts[2])
            p = int(parts[3])
            salt = base64.b64decode(parts[4].encode("ascii"), validate=True)
            expected_dk = base64.b64decode(parts[5].encode("ascii"), validate=True)
            if (
                1024 <= n <= 131072
                and (n & (n - 1)) == 0
                and 1 <= r <= 32
                and 1 <= p <= 8
                and 8 <= len(salt) <= 64
                and 16 <= len(expected_dk) <= 64
            ):
                dk = hashlib.scrypt(
                    raw_pw,
                    salt=salt,
                    n=n,
                    r=r,
                    p=p,
                    maxmem=SCRYPT_MAXMEM,
                    dklen=len(expected_dk),
                )
                return hmac.compare_digest(dk, expected_dk)
        except Exception:
            pass
    elif len(parts) == 4 and parts[0] == "pbkdf2_sha256":
        try:
            iters = int(parts[1])
            salt = base64.b64decode(parts[2].encode("ascii"), validate=True)
            expected_dk = base64.b64decode(parts[3].encode("ascii"), validate=True)
            if 10000 <= iters <= 2000000 and 8 <= len(salt) <= 64 and 16 <= len(expected_dk) <= 64:
                dk = hashlib.pbkdf2_hmac("sha256", raw_pw, salt, iters, dklen=len(expected_dk))
                return hmac.compare_digest(dk, expected_dk)
        except Exception:
            pass

    # 兜底 dummy KDF + compare_digest，避免格式错误早退泄露信息
    if _HAS_SCRYPT:
        dummy_dk = hashlib.scrypt(
            raw_pw,
            salt=b"colab-dummy-salt",
            n=SCRYPT_N,
            r=SCRYPT_R,
            p=SCRYPT_P,
            maxmem=SCRYPT_MAXMEM,
            dklen=SCRYPT_DKLEN,
        )
    else:
        dummy_dk = hashlib.pbkdf2_hmac("sha256", raw_pw, b"colab-dummy-salt", PBKDF2_ITERATIONS, dklen=SCRYPT_DKLEN)
    hmac.compare_digest(dummy_dk, bytes(SCRYPT_DKLEN))
    return False


def mask_secret_key(secret: str) -> str:
    """保留前缀（前 9 位）与末 4 位，中间统一以掩码圆点替代；短密钥直接全掩码。"""
    s = str(secret or "").strip()
    if not s:
        return ""
    if len(s) <= 14:
        return "••••••••"
    return f"{s[:9]}••••••{s[-4:]}"


def generate_gateway_api_token() -> str:
    """生成高熵推理网关密钥：sk-colab-<32位十六进制安全随机数>。"""
    return f"{GATEWAY_TOKEN_PREFIX}{secrets.token_hex(16)}"


def _sanitize_ua_hint(ua_hint: str) -> str:
    cleaned = re.sub(r"[\x00-\x1f\x7f]+", " ", str(ua_hint or "")).strip()
    return cleaned[:80]


class ConsoleAuthManager:
    """管理控制台内置登录凭据、持久化会话、IP 限流与控制台脚本 PAT。"""

    def __init__(self, private_dir: Path):
        self.private_dir = Path(private_dir).expanduser().resolve()
        self.cred_dir = self.private_dir / "credentials"
        self.auth_file = self.cred_dir / "console_auth.json"
        self.sessions_file = self.cred_dir / "console_sessions.json"
        self._lock = threading.RLock()
        self._config: dict | None = None
        self._config_sig: tuple[int, int, int] | None = None
        self._sessions: dict[str, dict] = {}
        self._sessions_sig: tuple[int, int, int] | None = None
        self._sessions_loaded = False
        self._rate_limits: OrderedDict[str, dict] = OrderedDict()
        self._applied_env_creds: tuple[str, str] | None = None

    def has_existing_config_or_env(self) -> bool:
        """检查是否已存在 console_auth.json 或环境变量覆写凭据（供裸 Handler 兼容旧单测使用）。"""
        if self.auth_file.is_file():
            return True
        env_u, env_p = _get_env_credential_override()
        return bool(env_u and env_p)

    def is_enabled(self) -> bool:
        if is_auth_disabled_by_env():
            return False
        cfg = self.ensure_initialized()
        return bool(cfg.get("enabled", True))

    def _apply_env_override_unlocked(self, cfg: dict) -> tuple[bool, bool]:
        """如环境变量同时提供 COLAB_CONSOLE_AUTH_USER 与 COLAB_CONSOLE_AUTH_PASS，按需覆写一次。"""
        env_u, env_p = _get_env_credential_override()
        if not (env_u and env_p):
            return False, False
        if self._applied_env_creds == (env_u, env_p):
            return False, False
        ok_u, clean_u, _ = validate_username(env_u)
        ok_p, _ = validate_password(env_p, min_len=6, max_len=128)
        if not (ok_u and ok_p):
            self._applied_env_creds = (env_u, env_p)
            return False, False
        changed = False
        if cfg.get("username") != clean_u or not verify_password(env_p, str(cfg.get("password_hash") or "")):
            cfg["username"] = clean_u
            cfg["password_hash"] = hash_password(env_p)
            cfg["using_default_password"] = hmac.compare_digest(
                env_p.encode("utf-8"), DEFAULT_PASSWORD.encode("utf-8")
            )
            cfg["updated_at"] = int(time.time())
            changed = True
        self._applied_env_creds = (env_u, env_p)
        return changed, changed

    def ensure_initialized(self) -> dict:
        """幂等初始化 + 按文件 (mtime_ns, size, ino) 检测热重载与明文密码自动迁移。"""
        with self._lock:
            sig = _file_sig(self.auth_file)
            if self._config is not None and sig is not None and sig == self._config_sig:
                cfg_copy = dict(self._config)
                rewrote, creds_changed = self._apply_env_override_unlocked(cfg_copy)
                if rewrote:
                    _write_json_0600(self.auth_file, cfg_copy)
                    self._config = cfg_copy
                    self._config_sig = _file_sig(self.auth_file)
                    if creds_changed:
                        self._revoke_all_sessions_unlocked()
                        self._rate_limits.clear()
                return dict(self._config)

            now = int(time.time())
            if sig is None:
                was_loaded = self._config is not None
                username = DEFAULT_USERNAME
                password = DEFAULT_PASSWORD
                env_u, env_p = _get_env_credential_override()
                if env_u and env_p:
                    ok_u, clean_u, _ = validate_username(env_u)
                    ok_p, _ = validate_password(env_p, min_len=6, max_len=128)
                    if ok_u and ok_p:
                        username = clean_u
                        password = env_p
                    self._applied_env_creds = (env_u, env_p)
                cfg = {
                    "version": 1,
                    "enabled": True,
                    "username": username,
                    "password_hash": hash_password(password),
                    "using_default_password": hmac.compare_digest(
                        password.encode("utf-8"), DEFAULT_PASSWORD.encode("utf-8")
                    ),
                    "session_secret": secrets.token_urlsafe(32),
                    "console_pat_hash": "",
                    "console_pat_prefix": "",
                    "console_pat_created_at": 0,
                    "updated_at": now,
                }
                _write_json_0600(self.auth_file, cfg)
                self._config = cfg
                self._config_sig = _file_sig(self.auth_file)
                if cfg["using_default_password"]:
                    print(
                        f"[console_auth] 首次初始化内置登录门禁：初始默认账号 {username} / 初始密码 {DEFAULT_PASSWORD}（凭据文件：{self.auth_file}，权限 0600），请登录后立即修改密码。",
                        flush=True,
                    )
                if was_loaded or self.sessions_file.is_file():
                    sys.stderr.write(f"[console_auth] 检测到 {self.auth_file} 缺失并重建默认门禁，已吊销历史会话\n")
                    self._revoke_all_sessions_unlocked()
                    self._rate_limits.clear()
                return dict(self._config)

            # 文件存在且首次加载或内容发生变更
            try:
                raw_text = self.auth_file.read_text(encoding="utf-8")
                raw_data = json.loads(raw_text)
                if not isinstance(raw_data, dict):
                    raise ValueError("console_auth.json root must be object")
            except Exception as exc:
                sys.stderr.write(f"[console_auth] 读取 {self.auth_file} 失败（保持 Fail-Closed）：{type(exc).__name__}\n")
                if self._config is not None:
                    return dict(self._config)
                # 首次即损坏：内存 Fail-Closed（不可用哑哈希），不覆盖用户文件以便排查
                return {
                    "version": 1,
                    "enabled": True,
                    "username": DEFAULT_USERNAME,
                    "password_hash": _DUMMY_PASSWORD_HASH,
                    "using_default_password": False,
                    "session_secret": secrets.token_urlsafe(32),
                    "console_pat_hash": "",
                    "console_pat_prefix": "",
                    "console_pat_created_at": 0,
                    "updated_at": now,
                }

            prev_cfg = self._config
            needs_rewrite = False
            credentials_changed = False

            enabled = bool(raw_data.get("enabled", True))
            raw_user = raw_data.get("username")
            ok_u, clean_u, err_u = validate_username(raw_user if raw_user is not None else "")
            if ok_u:
                username = clean_u
            else:
                sys.stderr.write(f"[console_auth] 配置文件 username 非法（{err_u}），已回退保留有效用户名\n")
                username = str(prev_cfg["username"]) if prev_cfg else DEFAULT_USERNAME

            password_hash = str(raw_data.get("password_hash") or "").strip()
            using_default = bool(raw_data.get("using_default_password", False))
            session_secret = str(raw_data.get("session_secret") or "").strip()
            if not session_secret:
                session_secret = secrets.token_urlsafe(32)
                needs_rewrite = True

            pat_hash = str(raw_data.get("console_pat_hash") or "").strip()
            pat_prefix = str(raw_data.get("console_pat_prefix") or "").strip()
            try:
                pat_created_at = int(raw_data.get("console_pat_created_at") or 0)
            except (TypeError, ValueError):
                pat_created_at = 0
            try:
                updated_at = int(raw_data.get("updated_at") or now)
            except (TypeError, ValueError):
                updated_at = now

            # 检测运维手工写入的明文 "password" 字段并自动迁移为 scrypt 哈希（无论合法与否均须清理明文字段）
            if "password" in raw_data:
                plain_pw = raw_data.get("password")
                needs_rewrite = True
                if isinstance(plain_pw, str) and plain_pw != "":
                    ok_p, err_p = validate_password(plain_pw, min_len=6, max_len=128)
                    if ok_p:
                        password_hash = hash_password(plain_pw)
                        using_default = hmac.compare_digest(
                            plain_pw.encode("utf-8"), DEFAULT_PASSWORD.encode("utf-8")
                        )
                        updated_at = now
                        credentials_changed = True
                    else:
                        sys.stderr.write(f"[console_auth] 忽略并清除配置文件中的非法明文密码：{err_p}\n")

            if not password_hash:
                # 已存在配置文件但缺少有效 password_hash 时绝不 Fail-Open 重置为公开默认密码
                if prev_cfg and str(prev_cfg.get("password_hash") or "").strip():
                    password_hash = str(prev_cfg["password_hash"])
                    using_default = bool(prev_cfg.get("using_default_password", False))
                    sys.stderr.write(f"[console_auth] {self.auth_file} 缺少 password_hash，已保留原内存哈希保持 Fail-Closed\n")
                else:
                    password_hash = _DUMMY_PASSWORD_HASH
                    using_default = False
                    sys.stderr.write(f"[console_auth] {self.auth_file} 缺少有效 password_hash，已进入 Fail-Closed 锁定态（请写入合法明文 password 重置）\n")

            if prev_cfg is not None:
                if username != prev_cfg.get("username") or password_hash != prev_cfg.get("password_hash"):
                    credentials_changed = True

            cfg = {
                "version": 1,
                "enabled": enabled,
                "username": username,
                "password_hash": password_hash,
                "using_default_password": using_default,
                "session_secret": session_secret,
                "console_pat_hash": pat_hash,
                "console_pat_prefix": pat_prefix,
                "console_pat_created_at": pat_created_at,
                "updated_at": updated_at,
            }

            env_rewrote, env_creds_changed = self._apply_env_override_unlocked(cfg)
            if env_rewrote:
                needs_rewrite = True
            if env_creds_changed:
                credentials_changed = True

            if needs_rewrite:
                _write_json_0600(self.auth_file, cfg)
                sig = _file_sig(self.auth_file)

            self._config = cfg
            self._config_sig = sig

            if credentials_changed:
                self._revoke_all_sessions_unlocked()
                self._rate_limits.clear()

            return dict(self._config)

    # ===== IP 防爆破限流（15 分钟滑动窗口，连错 5 次锁定 15 分钟，LRU 上限 2048） =====

    def check_rate_limit(self, client_ip: str) -> tuple[bool, int]:
        """返回 (allowed, retry_after_sec)。"""
        with self._lock:
            ip = str(client_ip or "unknown").strip() or "unknown"
            entry = self._rate_limits.get(ip)
            if entry is None:
                return True, 0
            now = time.monotonic()
            self._rate_limits.move_to_end(ip)
            locked_until = float(entry.get("locked_until") or 0.0)
            if locked_until > now:
                return False, max(1, int(math.ceil(locked_until - now)))
            if locked_until > 0.0:
                entry["locked_until"] = 0.0
            cutoff = now - RATE_LIMIT_WINDOW_SEC
            failures = [ts for ts in entry.get("failures", []) if ts > cutoff]
            entry["failures"] = failures
            if not failures and entry["locked_until"] <= now:
                self._rate_limits.pop(ip, None)
            return True, 0

    def _record_login_failure_unlocked(self, client_ip: str) -> tuple[bool, int, int]:
        ip = str(client_ip or "unknown").strip() or "unknown"
        now = time.monotonic()
        entry = self._rate_limits.get(ip)
        if entry is None:
            entry = {"failures": [], "locked_until": 0.0}
        cutoff = now - RATE_LIMIT_WINDOW_SEC
        failures = [ts for ts in entry.get("failures", []) if ts > cutoff]
        failures.append(now)
        if len(failures) >= RATE_LIMIT_MAX_FAILURES:
            entry["failures"] = []
            entry["locked_until"] = now + RATE_LIMIT_LOCKOUT_SEC
            locked_now = True
            remaining = 0
            retry_after = RATE_LIMIT_LOCKOUT_SEC
        else:
            entry["failures"] = failures
            entry["locked_until"] = 0.0
            locked_now = False
            remaining = max(0, RATE_LIMIT_MAX_FAILURES - len(failures))
            retry_after = 0
        self._rate_limits[ip] = entry
        self._rate_limits.move_to_end(ip)
        while len(self._rate_limits) > RATE_LIMIT_MAX_ENTRIES:
            self._rate_limits.popitem(last=False)
        return locked_now, remaining, retry_after

    def verify_login(self, username: str, password: str, client_ip: str) -> dict:
        """校验登录凭据并执行防枚举与防爆破限流。慢 KDF 在锁外执行避免阻塞其他请求；失败绝不泄露状态。"""
        with self._lock:
            cfg = self.ensure_initialized()
            allowed, retry_after = self.check_rate_limit(client_ip)
            if not allowed:
                mins = max(1, (retry_after + 59) // 60)
                return {
                    "ok": False,
                    "status": 429,
                    "msg": f"登录失败次数过多，请在 {mins} 分钟后重试",
                    "remaining_attempts": 0,
                    "retry_after": retry_after,
                    "username": "",
                    "using_default_password": False,
                }
            expected_user = str(cfg.get("username") or DEFAULT_USERNAME)
            expected_hash = str(cfg.get("password_hash") or _DUMMY_PASSWORD_HASH)
            cfg_updated_at = int(cfg.get("updated_at") or 0)

        if not isinstance(username, str) or not isinstance(password, str):
            with self._lock:
                _locked, remaining, _ra = self._record_login_failure_unlocked(client_ip)
            return {
                "ok": False,
                "status": 401,
                "msg": "用户名或密码不正确",
                "remaining_attempts": remaining,
                "retry_after": 0,
                "username": "",
                "using_default_password": False,
            }

        cand_user = username.strip()
        cand_pass = password
        user_ok = hmac.compare_digest(cand_user.encode("utf-8"), expected_user.encode("utf-8"))
        # 账号不存在时依然在锁外执行完整 scrypt + compare_digest，彻底杜绝时序侧信道、账号枚举与全局锁阻塞
        target_hash = expected_hash if user_ok else _DUMMY_PASSWORD_HASH
        pass_ok = verify_password(cand_pass, target_hash)

        with self._lock:
            allowed_now, retry_after_now = self.check_rate_limit(client_ip)
            if not allowed_now:
                mins = max(1, (retry_after_now + 59) // 60)
                return {
                    "ok": False,
                    "status": 429,
                    "msg": f"登录失败次数过多，请在 {mins} 分钟后重试",
                    "remaining_attempts": 0,
                    "retry_after": retry_after_now,
                    "username": "",
                    "using_default_password": False,
                }

            latest_cfg = self.ensure_initialized()
            same_creds = (
                str(latest_cfg.get("username") or DEFAULT_USERNAME) == expected_user
                and str(latest_cfg.get("password_hash") or _DUMMY_PASSWORD_HASH) == expected_hash
                and int(latest_cfg.get("updated_at") or 0) == cfg_updated_at
            )
            if user_ok and pass_ok and same_creds:
                ip = str(client_ip or "unknown").strip() or "unknown"
                self._rate_limits.pop(ip, None)
                return {
                    "ok": True,
                    "status": 200,
                    "msg": "登录成功",
                    "remaining_attempts": RATE_LIMIT_MAX_FAILURES,
                    "retry_after": 0,
                    "username": expected_user,
                    "using_default_password": bool(latest_cfg.get("using_default_password", False)),
                }

            _locked, remaining, _ra = self._record_login_failure_unlocked(client_ip)
            return {
                "ok": False,
                "status": 401,
                "msg": "用户名或密码不正确",
                "remaining_attempts": remaining,
                "retry_after": 0,
                "username": "",
                "using_default_password": False,
            }

    # ===== 会话持久化管理（仅存 SHA-256 摘要，0600 原子写盘） =====

    def _prune_expired_sessions_unlocked(self, now: int | None = None) -> bool:
        now_ts = int(time.time()) if now is None else now
        expired = [k for k, v in self._sessions.items() if int((v or {}).get("expires_at") or 0) <= now_ts]
        for k in expired:
            self._sessions.pop(k, None)
        if len(self._sessions) > MAX_ACTIVE_SESSIONS:
            ordered = sorted(self._sessions.items(), key=lambda kv: int((kv[1] or {}).get("created_at") or 0))
            for k, _ in ordered[: len(self._sessions) - MAX_ACTIVE_SESSIONS]:
                self._sessions.pop(k, None)
            return True
        return bool(expired)

    def _load_sessions_unlocked(self) -> None:
        sig = _file_sig(self.sessions_file)
        if self._sessions_loaded and sig == self._sessions_sig:
            self._prune_expired_sessions_unlocked()
            return
        if sig is None:
            self._sessions = {}
            self._sessions_sig = None
            self._sessions_loaded = True
            return
        try:
            raw = json.loads(self.sessions_file.read_text(encoding="utf-8"))
            raw_map = raw.get("sessions") if isinstance(raw, dict) else {}
            if not isinstance(raw_map, dict):
                raw_map = {}
        except Exception:
            raw_map = {}
        cleaned: dict[str, dict] = {}
        now_ts = int(time.time())
        for tok_hash, item in raw_map.items():
            if not isinstance(tok_hash, str) or not isinstance(item, dict):
                continue
            exp = int(item.get("expires_at") or 0)
            if exp <= now_ts:
                continue
            cleaned[tok_hash] = {
                "username": str(item.get("username") or ""),
                "created_at": int(item.get("created_at") or 0),
                "expires_at": exp,
                "remember": bool(item.get("remember", False)),
                "ua_hint": _sanitize_ua_hint(str(item.get("ua_hint") or "")),
            }
        self._sessions = cleaned
        self._sessions_sig = sig
        self._sessions_loaded = True

    def _save_sessions_unlocked(self) -> None:
        self._prune_expired_sessions_unlocked()
        _write_json_0600(self.sessions_file, {"version": 1, "sessions": self._sessions})
        self._sessions_sig = _file_sig(self.sessions_file)
        self._sessions_loaded = True

    def create_session(self, username: str, remember: bool = False, ua_hint: str = "") -> dict:
        """创建高熵服务端会话，持久化 SHA-256 摘要，返回明文 token 与过期参数。"""
        with self._lock:
            self._load_sessions_unlocked()
            now_ts = int(time.time())
            max_age = SESSION_TTL_REMEMBER_SEC if remember else SESSION_TTL_SHORT_SEC
            expires_at = now_ts + max_age
            token = secrets.token_urlsafe(32)
            tok_hash = _sha256_hex(token)
            self._sessions[tok_hash] = {
                "username": str(username),
                "created_at": now_ts,
                "expires_at": expires_at,
                "remember": bool(remember),
                "ua_hint": _sanitize_ua_hint(ua_hint),
            }
            self._save_sessions_unlocked()
            return {
                "token": token,
                "expires_at": expires_at,
                "max_age": max_age,
            }

    def validate_session(self, token: str) -> dict | None:
        """校验会话 Cookie；自动检测配置文件热变更并在过期或用户名变更时失效。"""
        tok = str(token or "").strip()
        if not tok:
            return None
        with self._lock:
            cfg = self.ensure_initialized()
            self._load_sessions_unlocked()
            tok_hash = _sha256_hex(tok)
            entry = self._sessions.get(tok_hash)
            if not entry:
                return None
            now_ts = int(time.time())
            if int(entry.get("expires_at") or 0) <= now_ts:
                self._sessions.pop(tok_hash, None)
                self._save_sessions_unlocked()
                return None
            cur_user = str(cfg.get("username") or DEFAULT_USERNAME)
            sess_user = str(entry.get("username") or "")
            if not hmac.compare_digest(sess_user.encode("utf-8"), cur_user.encode("utf-8")):
                self._sessions.pop(tok_hash, None)
                self._save_sessions_unlocked()
                return None
            return {
                "username": sess_user,
                "created_at": int(entry.get("created_at") or 0),
                "expires_at": int(entry.get("expires_at") or 0),
                "remember": bool(entry.get("remember", False)),
                "using_default_password": bool(cfg.get("using_default_password", False)),
                "token_hash": tok_hash,
            }

    def revoke_session(self, token: str) -> bool:
        tok = str(token or "").strip()
        if not tok:
            return False
        with self._lock:
            self._load_sessions_unlocked()
            tok_hash = _sha256_hex(tok)
            if tok_hash in self._sessions:
                del self._sessions[tok_hash]
                self._save_sessions_unlocked()
                return True
            return False

    def _revoke_all_sessions_unlocked(self, except_token: str = "") -> int:
        self._load_sessions_unlocked()
        keep_hash = _sha256_hex(except_token.strip()) if (except_token and except_token.strip()) else ""
        before = len(self._sessions)
        if keep_hash and keep_hash in self._sessions:
            kept = {keep_hash: self._sessions[keep_hash]}
        else:
            kept = {}
        revoked = before - len(kept)
        self._sessions = kept
        if revoked > 0 or self.sessions_file.is_file():
            self._save_sessions_unlocked()
        return revoked

    def revoke_all_sessions(self, except_token: str = "") -> int:
        with self._lock:
            return self._revoke_all_sessions_unlocked(except_token=except_token)

    # ===== 在线修改管理员账号与密码 =====

    def update_credentials(
        self,
        current_password: str,
        new_username: str | None = None,
        new_password: str | None = None,
        revoke_other_sessions: bool = True,
        current_token: str = "",
        client_ip: str = "",
    ) -> dict:
        """校验当前密码（含防爆破限流与锁外 KDF）后原子更新用户名和/或密码，并轮换有效当前会话。"""
        rl_key = f"cred:{str(client_ip or 'unknown').strip() or 'unknown'}"

        with self._lock:
            cfg = self.ensure_initialized()
            cur_user = str(cfg.get("username") or DEFAULT_USERNAME)
            cur_default = bool(cfg.get("using_default_password", False))
            cur_hash_stored = str(cfg.get("password_hash") or _DUMMY_PASSWORD_HASH)
            allowed, retry_after = self.check_rate_limit(rl_key)
            if not allowed:
                mins = max(1, (retry_after + 59) // 60)
                return {
                    "ok": False,
                    "status": 429,
                    "msg": f"当前密码验证失败次数过多，请在 {mins} 分钟后重试",
                    "retry_after": retry_after,
                    "username": cur_user,
                    "using_default_password": cur_default,
                    "new_session": None,
                }

        if not isinstance(current_password, str) or (
            new_username is not None and not isinstance(new_username, str)
        ) or (
            new_password is not None and not isinstance(new_password, str)
        ):
            return {
                "ok": False,
                "status": 400,
                "msg": "凭据参数类型非法（须为字符串）",
                "username": cur_user,
                "using_default_password": cur_default,
                "new_session": None,
            }

        want_user = None if new_username is None else new_username.strip()
        if want_user == "":
            want_user = None
        want_pass = None if (new_password is None or new_password == "") else new_password

        if want_user is None and want_pass is None:
            return {
                "ok": False,
                "status": 400,
                "msg": "请填写新的用户名或新密码",
                "username": cur_user,
                "using_default_password": cur_default,
                "new_session": None,
            }

        target_user = cur_user
        if want_user is not None:
            ok_u, clean_u, err_u = validate_username(want_user)
            if not ok_u:
                return {
                    "ok": False,
                    "status": 400,
                    "msg": err_u,
                    "username": cur_user,
                    "using_default_password": cur_default,
                    "new_session": None,
                }
            target_user = clean_u

        if want_pass is not None:
            ok_p, err_p = validate_password(want_pass, min_len=8, max_len=128)
            if not ok_p:
                return {
                    "ok": False,
                    "status": 400,
                    "msg": err_p,
                    "username": cur_user,
                    "using_default_password": cur_default,
                    "new_session": None,
                }

        # 在锁外执行当前密码验证与新密码哈希，防止阻塞并发请求
        pass_ok = bool(current_password) and verify_password(current_password, cur_hash_stored)
        new_pw_hash = hash_password(want_pass) if (pass_ok and want_pass is not None) else ""

        with self._lock:
            allowed_now, retry_after_now = self.check_rate_limit(rl_key)
            if not allowed_now:
                mins = max(1, (retry_after_now + 59) // 60)
                return {
                    "ok": False,
                    "status": 429,
                    "msg": f"当前密码验证失败次数过多，请在 {mins} 分钟后重试",
                    "retry_after": retry_after_now,
                    "username": cur_user,
                    "using_default_password": cur_default,
                    "new_session": None,
                }

            latest_cfg = self.ensure_initialized()
            latest_hash = str(latest_cfg.get("password_hash") or _DUMMY_PASSWORD_HASH)
            if not pass_ok or latest_hash != cur_hash_stored:
                locked_now, remaining, ra = self._record_login_failure_unlocked(rl_key)
                if locked_now:
                    mins = max(1, (ra + 59) // 60)
                    return {
                        "ok": False,
                        "status": 429,
                        "msg": f"当前密码验证失败次数过多，请在 {mins} 分钟后重试",
                        "retry_after": ra,
                        "username": str(latest_cfg.get("username") or DEFAULT_USERNAME),
                        "using_default_password": bool(latest_cfg.get("using_default_password", False)),
                        "new_session": None,
                    }
                return {
                    "ok": False,
                    "status": 403,
                    "msg": f"当前密码不正确（剩余 {remaining} 次尝试机会）",
                    "username": str(latest_cfg.get("username") or DEFAULT_USERNAME),
                    "using_default_password": bool(latest_cfg.get("using_default_password", False)),
                    "new_session": None,
                }

            self._rate_limits.pop(rl_key, None)

            updated_cfg = dict(latest_cfg)
            updated_cfg["username"] = target_user
            if want_pass is not None:
                updated_cfg["password_hash"] = new_pw_hash
                updated_cfg["using_default_password"] = hmac.compare_digest(
                    want_pass.encode("utf-8"), DEFAULT_PASSWORD.encode("utf-8")
                )
            updated_cfg["updated_at"] = int(time.time())
            _write_json_0600(self.auth_file, updated_cfg)
            self._config = updated_cfg
            self._config_sig = _file_sig(self.auth_file)

            # 会话轮换与吊销其他设备会话（仅对真实有效当前会话轮换，防止无效 Cookie 获签新会话）
            self._load_sessions_unlocked()
            cur_tok = str(current_token or "").strip()
            cur_hash = _sha256_hex(cur_tok) if cur_tok else ""
            cur_entry = self._sessions.get(cur_hash) if cur_hash else None
            cur_remember = bool((cur_entry or {}).get("remember", False))
            cur_ua = str((cur_entry or {}).get("ua_hint") or "")

            if revoke_other_sessions:
                self._sessions = {}
            else:
                if cur_hash:
                    self._sessions.pop(cur_hash, None)
                for sess_obj in self._sessions.values():
                    sess_obj["username"] = target_user

            new_session = None
            if cur_entry is not None:
                now_ts = int(time.time())
                max_age = SESSION_TTL_REMEMBER_SEC if cur_remember else SESSION_TTL_SHORT_SEC
                expires_at = now_ts + max_age
                new_tok = secrets.token_urlsafe(32)
                self._sessions[_sha256_hex(new_tok)] = {
                    "username": target_user,
                    "created_at": now_ts,
                    "expires_at": expires_at,
                    "remember": cur_remember,
                    "ua_hint": cur_ua,
                }
                new_session = {
                    "token": new_tok,
                    "expires_at": expires_at,
                    "max_age": max_age,
                }

            self._save_sessions_unlocked()

            if want_user is not None and want_pass is not None:
                msg = "登录用户名与密码已更新"
            elif want_pass is not None:
                msg = "登录密码已更新"
            else:
                msg = "登录用户名已更新"

            return {
                "ok": True,
                "status": 200,
                "msg": msg,
                "username": target_user,
                "using_default_password": bool(updated_cfg.get("using_default_password", False)),
                "new_session": new_session,
            }

    # ===== 控制台脚本访问令牌（PAT） =====

    def get_pat_status(self) -> dict:
        with self._lock:
            cfg = self.ensure_initialized()
            enabled = bool(str(cfg.get("console_pat_hash") or "").strip())
            return {
                "enabled": enabled,
                "prefix": str(cfg.get("console_pat_prefix") or "") if enabled else "",
                "created_at": int(cfg.get("console_pat_created_at") or 0) if enabled else 0,
            }

    def generate_pat(self) -> dict:
        with self._lock:
            cfg = dict(self.ensure_initialized())
            token = f"{PAT_PREFIX}{secrets.token_hex(16)}"
            prefix = f"{token[:12]}..."
            now_ts = int(time.time())
            cfg["console_pat_hash"] = _sha256_hex(token)
            cfg["console_pat_prefix"] = prefix
            cfg["console_pat_created_at"] = now_ts
            cfg["updated_at"] = now_ts
            _write_json_0600(self.auth_file, cfg)
            self._config = cfg
            self._config_sig = _file_sig(self.auth_file)
            return {
                "ok": True,
                "token": token,
                "prefix": prefix,
                "created_at": now_ts,
            }

    def revoke_pat(self) -> dict:
        with self._lock:
            cfg = dict(self.ensure_initialized())
            cfg["console_pat_hash"] = ""
            cfg["console_pat_prefix"] = ""
            cfg["console_pat_created_at"] = 0
            cfg["updated_at"] = int(time.time())
            _write_json_0600(self.auth_file, cfg)
            self._config = cfg
            self._config_sig = _file_sig(self.auth_file)
            return {"ok": True}

    def verify_pat(self, candidate: str) -> bool:
        cand = str(candidate or "").strip()
        if not cand or not cand.startswith(PAT_PREFIX):
            return False
        with self._lock:
            cfg = self.ensure_initialized()
            stored_hash = str(cfg.get("console_pat_hash") or "").strip()
            if not stored_hash:
                return False
            cand_hash = _sha256_hex(cand)
            return hmac.compare_digest(cand_hash.encode("utf-8"), stored_hash.encode("utf-8"))

    # ===== 认证状态摘要（仅限已认证后供 /api/auth/me 返回） =====

    def get_public_status(self, session_info: dict | None = None) -> dict:
        with self._lock:
            if is_auth_disabled_by_env():
                return {
                    "ok": True,
                    "auth_enabled": False,
                    "username": "",
                    "using_default_password": False,
                    "session_expires_at": 0,
                    "config_path": "credentials/console_auth.json",
                    "rate_limit": {
                        "max_failures": RATE_LIMIT_MAX_FAILURES,
                        "lockout_min": RATE_LIMIT_LOCKOUT_SEC // 60,
                    },
                }
            cfg = self.ensure_initialized()
            sess = session_info if isinstance(session_info, dict) else {}
            return {
                "ok": True,
                "auth_enabled": bool(cfg.get("enabled", True)),
                "username": str(sess.get("username") or cfg.get("username") or DEFAULT_USERNAME),
                "using_default_password": bool(cfg.get("using_default_password", False)),
                "session_expires_at": int(sess.get("expires_at") or 0),
                "config_path": "credentials/console_auth.json",
                "rate_limit": {
                    "max_failures": RATE_LIMIT_MAX_FAILURES,
                    "lockout_min": RATE_LIMIT_LOCKOUT_SEC // 60,
                },
            }
