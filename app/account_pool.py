#!/usr/bin/env python3
"""Colab 多账号池与 HOME 沙箱隔离管理模块（仅依赖 Python 标准库）。

核心设计：
- 默认主账号（id='default'）沿用进程既有 HOME（如 /home/colab），100% 兼容老用户现有登录态与会话；
- 新增账号（acct-2..acct-5，上限 5 个）在 PRIVATE_DIR/accounts/<account_id>/home/（0700）下拥有独立
  keyring、sessions.json、settings.json、.ssh 与 colab-api-project.txt，彻底杜绝串号与并发竞态；
- accounts.json 仅保存非敏感元数据（id/label/email/is_default/created_at），绝不写入明文 OAuth 令牌。
"""

import base64
import configparser
from datetime import datetime
import json
import os
from pathlib import Path
try:
    import pwd
except ImportError:  # pragma: no cover - Windows fallback
    pwd = None
import re
import shutil
import subprocess
import sys
import threading
import urllib.request

DEFAULT_ACCOUNT_ID = "default"
MAX_ACCOUNTS = 5
MAX_MACHINES = 5
ACCOUNT_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
GCP_PROJECT_ID_RE = re.compile(r"^[a-z][a-z0-9-]{4,28}[a-z0-9]$")
_ACCOUNTS_LOCK = threading.Lock()


def is_valid_gcp_project_id(project_id):
    return bool(isinstance(project_id, str) and GCP_PROJECT_ID_RE.fullmatch(project_id.strip()))


def _now_iso():
    return datetime.now().isoformat(timespec="seconds")


def is_valid_account_id(account_id):
    return bool(isinstance(account_id, str) and ACCOUNT_ID_RE.fullmatch(account_id.strip()))


def parse_account_id(account_id, default=DEFAULT_ACCOUNT_ID):
    """严格解析账号标识：空值回退 default，非空但格式非法返回 ('', False)，绝不静默回退主账号。"""
    if account_id is None:
        return default, True
    aid = str(account_id).strip().lower()
    if not aid:
        return default, True
    if is_valid_account_id(aid):
        return aid, True
    return "", False


def normalize_account_id(account_id):
    """兼容旧调用方：空值归一化为 default；非空非法原样保留以便上层校验明确报错。"""
    if account_id is None:
        return DEFAULT_ACCOUNT_ID
    aid = str(account_id).strip().lower()
    return aid or DEFAULT_ACCOUNT_ID


def account_scoped_key(account_id, session_name):
    """为保活/本地转发/FRP 生成按账号隔离的键名；default 保持裸会话名向后兼容。"""
    aid, ok = parse_account_id(account_id)
    sess = str(session_name or "").strip()
    if not ok or aid == DEFAULT_ACCOUNT_ID:
        return sess
    return f"{aid}--{sess}"


def _accounts_dir(private_dir):
    return Path(private_dir).expanduser().resolve() / "accounts"


def _accounts_index_file(private_dir):
    return _accounts_dir(private_dir) / "accounts.json"


def _write_json_0600(path: Path, payload):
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
            os.fsync(fh.fileno())
        os.chmod(tmp, 0o600)
        tmp.replace(path)
    except Exception:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _default_account_entry():
    return {
        "id": DEFAULT_ACCOUNT_ID,
        "label": "主账号",
        "email": "",
        "is_default": True,
        "created_at": _now_iso(),
    }


def _load_accounts_unlocked(private_dir):
    idx_file = _accounts_index_file(private_dir)
    raw_items = []
    if idx_file.is_file():
        try:
            data = json.loads(idx_file.read_text(encoding="utf-8"))
            if isinstance(data, dict) and isinstance(data.get("accounts"), list):
                raw_items = data["accounts"]
            elif isinstance(data, list):
                raw_items = data
        except Exception:
            raw_items = []

    clean = []
    seen = set()
    for item in raw_items:
        if not isinstance(item, dict):
            continue
        aid = str(item.get("id") or "").strip().lower()
        if not is_valid_account_id(aid) or aid in seen:
            continue
        seen.add(aid)
        is_def = aid == DEFAULT_ACCOUNT_ID
        label = str(item.get("label") or ("主账号" if is_def else aid)).strip()[:40] or ("主账号" if is_def else aid)
        email = str(item.get("email") or "").strip()[:120]
        clean.append({
            "id": aid,
            "label": label,
            "email": email,
            "is_default": is_def,
            "created_at": str(item.get("created_at") or _now_iso()),
        })

    if DEFAULT_ACCOUNT_ID not in seen:
        clean.insert(0, _default_account_entry())
    else:
        clean.sort(key=lambda x: (0 if x["id"] == DEFAULT_ACCOUNT_ID else 1, x.get("created_at", "")))
    return clean[:MAX_ACCOUNTS]


def _save_accounts_unlocked(private_dir, accounts):
    _write_json_0600(_accounts_index_file(private_dir), {"version": 1, "accounts": accounts})


def list_accounts(private_dir):
    with _ACCOUNTS_LOCK:
        return [dict(a) for a in _load_accounts_unlocked(private_dir)]


def get_account(private_dir, account_id):
    aid = str(account_id or "").strip().lower() or DEFAULT_ACCOUNT_ID
    for a in list_accounts(private_dir):
        if a["id"] == aid:
            return a
    return None


def add_account(private_dir, label=""):
    with _ACCOUNTS_LOCK:
        accounts = _load_accounts_unlocked(private_dir)
        if len(accounts) >= MAX_ACCOUNTS:
            return False, f"最多支持绑定 {MAX_ACCOUNTS} 个 Colab 账号（硬限制 1 账号 1 机器）", None
        used_ids = {a["id"] for a in accounts}
        new_id = ""
        for idx in range(2, MAX_ACCOUNTS + 10):
            cand = f"acct-{idx}"
            if cand not in used_ids:
                new_id = cand
                break
        if not new_id:
            return False, "无法分配新的账号编号", None

        num = new_id.split("-")[-1]
        clean_label = re.sub(r"[\r\n]+", " ", str(label or "").strip())[:40] or f"账号 #{num}"
        entry = {
            "id": new_id,
            "label": clean_label,
            "email": "",
            "is_default": False,
            "created_at": _now_iso(),
        }
        accounts.append(entry)
        ensure_account_sandbox(private_dir, new_id)
        _save_accounts_unlocked(private_dir, accounts)
        return True, f"已新增 Colab 账号槽位「{clean_label}」，请完成 Google 授权登录", dict(entry)


def update_account(private_dir, account_id, label=None, email=None):
    aid = str(account_id or "").strip().lower() or DEFAULT_ACCOUNT_ID
    with _ACCOUNTS_LOCK:
        accounts = _load_accounts_unlocked(private_dir)
        target = None
        for a in accounts:
            if a["id"] == aid:
                target = a
                break
        if target is None:
            return False, f"未找到账号：{aid}", None
        if label is not None:
            clean_label = re.sub(r"[\r\n]+", " ", str(label).strip())[:40]
            if not clean_label:
                return False, "账号备注名称不能为空", None
            target["label"] = clean_label
        if email is not None:
            clean_email = re.sub(r"[\r\n\s]+", "", str(email).strip())[:120]
            target["email"] = clean_email
        _save_accounts_unlocked(private_dir, accounts)
        return True, "账号信息已更新", dict(target)


def delete_account(private_dir, account_id):
    aid = str(account_id or "").strip().lower()
    if not is_valid_account_id(aid):
        return False, f"非法账号标识：{account_id}"
    if aid == DEFAULT_ACCOUNT_ID:
        return False, "默认主账号不可删除（可点「退出登录」清除授权）"
    with _ACCOUNTS_LOCK:
        accounts = _load_accounts_unlocked(private_dir)
        kept = [a for a in accounts if a["id"] != aid]
        if len(kept) == len(accounts):
            return False, f"未找到账号：{aid}"
        acct_root = (_accounts_dir(private_dir) / aid).resolve()
        base_dir = _accounts_dir(private_dir).resolve()
        if acct_root.is_relative_to(base_dir) and acct_root != base_dir and acct_root.exists():
            shutil.rmtree(acct_root, ignore_errors=True)
        _save_accounts_unlocked(private_dir, kept)
        return True, f"已删除账号 {aid} 并清除其隔离凭据目录"


def get_account_home(private_dir, account_id):
    """返回非默认账号的隔离 HOME 路径；default 返回 None（沿用进程既有 HOME）。"""
    aid = str(account_id or "").strip().lower() or DEFAULT_ACCOUNT_ID
    if aid == DEFAULT_ACCOUNT_ID:
        return None
    if not is_valid_account_id(aid):
        raise ValueError(f"非法账号标识：{account_id!r}")
    base = _accounts_dir(private_dir).resolve()
    home = (base / aid / "home").resolve()
    if not home.is_relative_to(base):
        raise ValueError(f"账号目录越界：{account_id!r}")
    return home


_SANDBOX_SSH_KEY_NAMES = ("id_ed25519", "id_ecdsa")


def _resolve_real_user_ssh_dir():
    """获取当前 OS 用户的真实 ~/.ssh 目录（与 OpenSSH 读取 /etc/passwd pw_dir 的行为保持一致）。"""
    if pwd is not None:
        try:
            pw_dir = pwd.getpwuid(os.getuid()).pw_dir
            if pw_dir:
                return Path(pw_dir) / ".ssh"
        except (KeyError, OSError, AttributeError):
            pass
    return None


def _sync_file_if_changed(src: Path, dst: Path, mode: int):
    data = src.read_bytes()
    needs_write = True
    if dst.is_file():
        try:
            needs_write = dst.read_bytes() != data
        except OSError:
            needs_write = True
    if needs_write:
        dst.write_bytes(data)
    try:
        os.chmod(dst, mode)
    except OSError:
        pass


def _generate_ed25519_keypair(ssh_dir: Path, comment: str):
    priv_key = ssh_dir / "id_ed25519"
    pub_key = ssh_dir / "id_ed25519.pub"
    if not shutil.which("ssh-keygen"):
        return False
    try:
        ssh_dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(ssh_dir, 0o700)
        except OSError:
            pass
        if priv_key.exists():
            priv_key.unlink(missing_ok=True)
        if pub_key.exists():
            pub_key.unlink(missing_ok=True)
        proc = subprocess.run(
            ["ssh-keygen", "-t", "ed25519", "-N", "", "-C", comment, "-f", str(priv_key)],
            capture_output=True,
            text=True,
            timeout=15,
        )
        if proc.returncode == 0 and priv_key.is_file() and pub_key.is_file():
            try:
                os.chmod(priv_key, 0o600)
                os.chmod(pub_key, 0o644)
            except OSError:
                pass
            return True
    except (OSError, subprocess.SubprocessError, TypeError):
        pass
    return False


def _ensure_sandbox_ssh_keypair(ssh_dir: Path, account_id: str):
    """确保隔离沙箱的 .ssh 密钥对与 OpenSSH 实际使用的真实用户密钥一致。

    google-colab-cli (`colab ssh`) 在未传 `--identity` 时通过 `$HOME/.ssh` 读取公钥并上报给 Colab，
    但不会向系统 `ssh` 传递 `-i`；而 Linux OpenSSH `ssh` 会忽略 `$HOME`、始终从 `/etc/passwd`
    (`pw_dir`) 读取真实用户的 `~/.ssh/id_ed25519` 私钥。若沙箱另行生成不同密钥对，非默认账号
    （acct-2..acct-5）必报 `root@colab-runtime: Permission denied (publickey)`（rc=255）。
    """
    real_ssh_dir = _resolve_real_user_ssh_dir()
    if real_ssh_dir is not None:
        try:
            same_dir = real_ssh_dir.resolve() == ssh_dir.resolve()
        except OSError:
            same_dir = False

        selected_name = None
        for name in _SANDBOX_SSH_KEY_NAMES:
            if (real_ssh_dir / name).is_file() and (real_ssh_dir / f"{name}.pub").is_file():
                selected_name = name
                break

        if selected_name is None and _generate_ed25519_keypair(real_ssh_dir, "colab-console"):
            selected_name = "id_ed25519"

        if selected_name is not None:
            if same_dir:
                try:
                    os.chmod(real_ssh_dir / selected_name, 0o600)
                    os.chmod(real_ssh_dir / f"{selected_name}.pub", 0o644)
                except OSError:
                    pass
                return True
            try:
                for name in _SANDBOX_SSH_KEY_NAMES:
                    if name == selected_name:
                        break
                    for suffix in ("", ".pub"):
                        stale = ssh_dir / f"{name}{suffix}"
                        if stale.exists():
                            stale.unlink(missing_ok=True)
                _sync_file_if_changed(real_ssh_dir / selected_name, ssh_dir / selected_name, 0o600)
                _sync_file_if_changed(real_ssh_dir / f"{selected_name}.pub", ssh_dir / f"{selected_name}.pub", 0o644)
                return True
            except OSError:
                pass

    priv_key = ssh_dir / "id_ed25519"
    pub_key = ssh_dir / "id_ed25519.pub"
    if priv_key.is_file() and pub_key.is_file():
        try:
            os.chmod(priv_key, 0o600)
            os.chmod(pub_key, 0o644)
        except OSError:
            pass
        return True
    return _generate_ed25519_keypair(ssh_dir, f"colab-console-{account_id}")


def ensure_account_sandbox(private_dir, account_id):
    """确保非默认账号的隔离 HOME 及 .config/.local/.ssh 均具备 0700 安全权限并生成 SSH 密钥对。"""
    home = get_account_home(private_dir, account_id)
    if home is None:
        return None
    for d in (
        home,
        home / ".config",
        home / ".config" / "colab-cli",
        home / ".local",
        home / ".local" / "share",
        home / ".local" / "share" / "python_keyring",
        home / ".ssh",
    ):
        d.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(d, 0o700)
        except OSError:
            pass
    _ensure_sandbox_ssh_keypair(home / ".ssh", str(account_id or "").strip().lower())
    return home


def build_account_env(private_dir, account_id, base_env=None):
    """为子进程构造按账号严格隔离的环境变量（零修改当前进程 os.environ，完全线程安全）。"""
    aid = str(account_id or "").strip().lower() or DEFAULT_ACCOUNT_ID
    env = dict(os.environ if base_env is None else base_env)
    priv_resolved = str(Path(private_dir).expanduser().resolve())
    env["COLAB_PRIVATE_DIR"] = priv_resolved
    env["COLAB_ACCOUNT_ID"] = aid

    home = ensure_account_sandbox(private_dir, aid)
    if home is not None:
        env["HOME"] = str(home)
        env["XDG_CONFIG_HOME"] = str(home / ".config")
        env["XDG_DATA_HOME"] = str(home / ".local" / "share")
        env["PYTHON_KEYRING_BACKEND"] = "keyrings.alt.file.PlaintextKeyring"
        env["COLAB_API_PROJECT_CACHE"] = str(home / "colab-api-project.txt")
        # 隔离账号绝不继承主账号或全局 ENV 中的 COLAB_API_PROJECT，避免跨号 403
        env.pop("COLAB_API_PROJECT", None)
    return env


_KEYRING_LEGAL_CHARS = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")
_KEYRING_SERVICE_NAME = "google-colab-cli"
_KEYRING_USERNAME = "oauth_token"


def _escape_for_plaintext_keyring(value):
    """与 keyrings.alt.escape.escape 完全一致的 INI 节/键名转义（零第三方依赖）。"""
    out = []
    for b in str(value or "").encode("utf-8"):
        ch = chr(b)
        out.append(ch if ch in _KEYRING_LEGAL_CHARS else f"_{b:02X}")
    return "".join(out)


def _plaintext_keyring_section_match_set(service=_KEYRING_SERVICE_NAME):
    esc = _escape_for_plaintext_keyring(service)
    return {esc.lower(), str(service or "").lower()}


def _plaintext_keyring_option_candidates(username=_KEYRING_USERNAME):
    esc = _escape_for_plaintext_keyring(username)
    return tuple(dict.fromkeys((esc.lower(), str(username or "").lower())))


def _account_plaintext_keyring_paths(home: Path):
    """返回指定隔离账号沙箱可能存在的 PlaintextKeyring 文件路径列表（优先 XDG_DATA_HOME 布局）。"""
    candidates = [
        home / ".local" / "share" / "python_keyring" / "keyring_pass.cfg",
        home / "Library" / "Application Support" / "python_keyring" / "keyring_pass.cfg",
    ]
    seen = set()
    uniq = []
    for p in candidates:
        key = str(p)
        if key not in seen:
            seen.add(key)
            uniq.append(p)
    return uniq


def _default_plaintext_keyring_paths():
    """返回 default 主账号可能存在的 PlaintextKeyring 文件路径列表（统一兼容 XDG_DATA_HOME 与 ~/.local/share）。"""
    candidates = []
    xdg_data = (os.environ.get("XDG_DATA_HOME") or "").strip()
    if xdg_data:
        candidates.append(Path(xdg_data).expanduser() / "python_keyring" / "keyring_pass.cfg")
    candidates.append(Path(os.path.expanduser("~")) / ".local" / "share" / "python_keyring" / "keyring_pass.cfg")
    candidates.append(Path(os.path.expanduser("~")) / "Library" / "Application Support" / "python_keyring" / "keyring_pass.cfg")
    seen = set()
    uniq = []
    for p in candidates:
        key = str(p)
        if key not in seen:
            seen.add(key)
            uniq.append(p)
    return uniq


def _plaintext_keyring_file_has_token(kr_file: Path, service=_KEYRING_SERVICE_NAME, username=_KEYRING_USERNAME):
    """检查 PlaintextKeyring INI 文件中是否存在目标令牌（同时兼容 keyrings.alt 转义格式与未转义格式）。"""
    if not kr_file.is_file():
        return False
    try:
        cp = configparser.ConfigParser(interpolation=None, strict=False)
        cp.read(str(kr_file), encoding="utf-8")
        sec_targets = _plaintext_keyring_section_match_set(service)
        opt_targets = _plaintext_keyring_option_candidates(username)
        for sec in cp.sections():
            if sec.lower() not in sec_targets:
                continue
            for opt in opt_targets:
                tok_val = (cp.get(sec, opt, fallback="") or "").strip()
                if tok_val:
                    return True
    except (OSError, UnicodeDecodeError, configparser.Error):
        pass
    return False


def has_account_token(private_dir, account_id):
    """快速判断该账号沙箱中是否存在本地 OAuth 凭据（不触发网络请求）。"""
    aid, ok = parse_account_id(account_id)
    if not ok:
        return False
    if aid == DEFAULT_ACCOUNT_ID:
        home = Path(os.path.expanduser("~"))
        kr_candidates = _default_plaintext_keyring_paths()
    else:
        home = get_account_home(private_dir, aid)
        if home is None or not home.is_dir():
            return False
        kr_candidates = _account_plaintext_keyring_paths(home)

    for kr_file in kr_candidates:
        if _plaintext_keyring_file_has_token(kr_file):
            return True
    legacy = home / ".config" / "colab-cli" / "token.json"
    if legacy.is_file() and legacy.stat().st_size > 10:
        return True
    # 宿主机（如 macOS Keychain）默认主账号回退读系统 keyring
    if aid == DEFAULT_ACCOUNT_ID:
        try:
            import keyring as _kr
            val = _kr.get_password(_KEYRING_SERVICE_NAME, _KEYRING_USERNAME)
            if val and str(val).strip():
                return True
        except Exception:
            pass
    return False


def extract_email_from_credentials(creds):
    """从 OAuth 凭据中提取 Google 账号邮箱（优先解析 id_token，无网时不阻塞报错）。"""
    if creds is None:
        return ""
    try:
        id_tok = getattr(creds, "id_token", None)
        if isinstance(id_tok, str) and id_tok.count(".") >= 2:
            payload_b64 = id_tok.split(".")[1]
            payload_b64 += "=" * (-len(payload_b64) % 4)
            claims = json.loads(base64.urlsafe_b64decode(payload_b64.encode("ascii")).decode("utf-8", errors="ignore"))
            em = str(claims.get("email") or "").strip()
            if em and "@" in em:
                return em
    except Exception:
        pass
    try:
        access_tok = getattr(creds, "token", None)
        if access_tok:
            req = urllib.request.Request(
                "https://www.googleapis.com/oauth2/v3/userinfo",
                headers={"Authorization": f"Bearer {access_tok}", "Accept": "application/json"},
            )
            with urllib.request.urlopen(req, timeout=5) as resp:
                info = json.loads(resp.read().decode("utf-8", errors="ignore"))
            em = str(info.get("email") or "").strip()
            if em and "@" in em:
                return em
    except Exception:
        pass
    return ""


def resolve_colab_python():
    """返回可导入 colab_cli 的 Python 解释器（兼容宿主机 uv tool / pipx / venv 安装方式）。"""
    try:
        import colab_cli  # noqa: F401
        return sys.executable
    except ImportError:
        pass
    colab_bin = shutil.which("colab")
    if colab_bin:
        try:
            with open(colab_bin, "r", encoding="utf-8", errors="ignore") as fh:
                first_line = fh.readline(512).strip()
            if first_line.startswith("#!"):
                parts = first_line[2:].strip().split()
                if parts:
                    cand = parts[0]
                    if os.path.basename(cand) == "env" and len(parts) >= 2:
                        cand = shutil.which(parts[1]) or ""
                    if cand and os.path.isfile(cand) and os.access(cand, os.X_OK):
                        return cand
        except OSError:
            pass
    return sys.executable


def save_account_oauth_token(private_dir, account_id, token_json):
    """将 OAuth token_json 安全写入指定账号隔离 keyring（stdin 传递，绝不进命令行）。"""
    aid = str(account_id or "").strip().lower() or DEFAULT_ACCOUNT_ID
    env = build_account_env(private_dir, aid)
    helper = (
        "import os, sys\n"
        "from colab_cli import auth as cli_auth\n"
        "data = sys.stdin.read()\n"
        "if not data.strip():\n"
        "    raise SystemExit('empty token')\n"
        "cli_auth._save_token_to_keyring(data)\n"
        "getter = getattr(cli_auth, '_get_token_from_keyring', None)\n"
        "if callable(getter) and not getter():\n"
        "    raise SystemExit('token readback empty')\n"
    )
    proc = subprocess.run(
        [resolve_colab_python(), "-B", "-c", helper],
        input=str(token_json),
        env=env,
        capture_output=True,
        text=True,
        timeout=35,
    )
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or f"rc={proc.returncode}").strip()
        raise RuntimeError(err[:240])
    # 加固 keyring 文件权限为 0600；非默认沙箱账号立刻做一次文件读回自检（杜绝写入成功但识别不到的静默失步）
    home = get_account_home(private_dir, aid)
    kr_paths = _account_plaintext_keyring_paths(home) if home is not None else _default_plaintext_keyring_paths()
    for kr_file in kr_paths:
        if kr_file.is_file():
            try:
                os.chmod(kr_file, 0o600)
            except OSError:
                pass
    if home is not None and not has_account_token(private_dir, aid):
        raise RuntimeError("OAuth 令牌写入后未能从账号隔离 keyring 读回，请检查 keyring 后端与目录权限")


def get_account_project_cache_path(private_dir, account_id):
    """返回指定账号的 GCP 项目缓存文件路径（default 在 private/，子账号在隔离 home 下）。"""
    aid, ok = parse_account_id(account_id)
    if not ok:
        raise ValueError(f"非法账号标识：{account_id!r}")
    if aid == DEFAULT_ACCOUNT_ID:
        return Path(private_dir) / "colab-api-project.txt"
    home = get_account_home(private_dir, aid)
    if home is None:
        return Path(private_dir) / "colab-api-project.txt"
    return home / "colab-api-project.txt"


def get_account_rate_cache_path(private_dir, account_id):
    """返回指定账号的 API 退避冷却文件路径（与 acquire-gpu.sh / slot_worker.py 严格一致）。"""
    aid, ok = parse_account_id(account_id)
    if not ok:
        raise ValueError(f"非法账号标识：{account_id!r}")
    if aid == DEFAULT_ACCOUNT_ID:
        return Path(private_dir) / ".colab-api-rate.json"
    return Path(private_dir) / f".colab-api-rate-{aid}.json"


def has_account_project_cache(private_dir, account_id):
    """检查指定账号是否存在本地 GCP 项目缓存文件（非法 ID 安全返回 False）。"""
    try:
        p = get_account_project_cache_path(private_dir, account_id)
        return p.is_file() and p.stat().st_size > 0
    except (OSError, ValueError):
        return False


def get_account_project_id(private_dir, account_id):
    """读取指定账号隔离保存的 GCP Quota Project ID（无则返回空字符串）。"""
    try:
        p = get_account_project_cache_path(private_dir, account_id)
        if p.is_file():
            return p.read_text(encoding="utf-8", errors="ignore").strip().splitlines()[0].strip()
    except (OSError, IndexError, ValueError):
        pass
    return ""


def set_account_project_id(private_dir, account_id, project_id):
    """原子写入或清空指定账号隔离的 GCP Quota Project ID（权限 0600）。"""
    aid, ok = parse_account_id(account_id)
    if not ok:
        raise ValueError(f"非法账号标识：{account_id!r}")
    p = get_account_project_cache_path(private_dir, aid)
    clean = str(project_id or "").strip()
    if not clean:
        try:
            p.unlink(missing_ok=True)
        except OSError:
            pass
        return ""
    if not is_valid_gcp_project_id(clean):
        raise ValueError("GCP 项目 ID 格式非法（需 6~30 位小写字母/数字/连字符，且以小写字母开头、字母或数字结尾）")
    p.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(p.parent, 0o700)
    except OSError:
        pass
    tmp = p.parent / f".{p.name}.tmp.{os.getpid()}.{threading.get_ident()}"
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(clean + "\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, 0o600)
        tmp.replace(p)
    except Exception:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    return clean


def get_account_readiness_path(private_dir, account_id):
    """返回指定账号准入检查缓存 JSON 路径（仅存非敏感状态与诊断摘要）。"""
    aid, ok = parse_account_id(account_id)
    if not ok:
        raise ValueError(f"非法账号标识：{account_id!r}")
    if aid == DEFAULT_ACCOUNT_ID:
        return Path(private_dir).expanduser().resolve() / "account-default-readiness.json"
    return _accounts_dir(private_dir) / aid / "readiness.json"


def load_account_readiness(private_dir, account_id):
    """读取指定账号持久化的准入检查记录（无或损坏返回空字典）。"""
    try:
        p = get_account_readiness_path(private_dir, account_id)
        if not p.is_file():
            return {}
        data = json.loads(p.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def save_account_readiness(private_dir, account_id, payload):
    """以 0600 原子写入指定账号的准入检查快照（严禁写入任何 OAuth 令牌）。"""
    p = get_account_readiness_path(private_dir, account_id)
    clean = dict(payload) if isinstance(payload, dict) else {}
    clean["updated_at"] = _now_iso()
    _write_json_0600(p, clean)
    return clean


def clear_account_readiness(private_dir, account_id):
    """清除指定账号持久化的准入检查快照。"""
    try:
        p = get_account_readiness_path(private_dir, account_id)
        if p.is_file():
            p.unlink(missing_ok=True)
            return True
    except (OSError, ValueError):
        pass
    return False


def has_account_rate_cache(private_dir, account_id):
    """检查指定账号是否存在本地 API 退避冷却文件（非法 ID 安全返回 False）。"""
    try:
        p = get_account_rate_cache_path(private_dir, account_id)
        return p.is_file() and p.stat().st_size > 0
    except (OSError, ValueError):
        return False


def clear_account_local_caches(private_dir, account_id, clear_project_cache=True):
    """清除指定账号的本地项目缓存与退避冷却文件，返回 (cleared_items, errors)（绝不触动 .ssh）。"""
    aid, ok = parse_account_id(account_id)
    if not ok:
        return [], [f"非法账号标识：{account_id}"]
    cleared_items = []
    errors = []
    if clear_project_cache:
        try:
            proj_path = get_account_project_cache_path(private_dir, aid)
            if proj_path.is_file():
                try:
                    proj_path.unlink()
                    cleared_items.append("colab-api-project.txt")
                except FileNotFoundError:
                    pass
                except OSError as exc:
                    errors.append(f"删除 {proj_path.name} 失败：{exc.strerror or type(exc).__name__}")
        except (OSError, ValueError) as exc:
            errors.append(f"定位项目缓存失败：{type(exc).__name__}")
    try:
        rate_path = get_account_rate_cache_path(private_dir, aid)
        if rate_path.is_file():
            try:
                rate_path.unlink()
                cleared_items.append("API 退避冷却状态")
            except FileNotFoundError:
                pass
            except OSError as exc:
                errors.append(f"删除 {rate_path.name} 失败：{exc.strerror or type(exc).__name__}")
    except (OSError, ValueError) as exc:
        errors.append(f"定位冷却缓存失败：{type(exc).__name__}")
    try:
        if clear_account_readiness(private_dir, aid):
            cleared_items.append("账号准入体检缓存")
    except Exception:
        pass
    return cleared_items, errors


def _strip_plaintext_keyring_token(kr_file: Path):
    """直接清理 PlaintextKeyring 文件中的 google-colab-cli oauth_token（同时兼容转义与未转义格式）。"""
    if not kr_file.is_file():
        return False, ""
    try:
        cp = configparser.ConfigParser(interpolation=None, strict=False)
        cp.read(str(kr_file), encoding="utf-8")
        sec_targets = _plaintext_keyring_section_match_set(_KEYRING_SERVICE_NAME)
        opt_targets = _plaintext_keyring_option_candidates(_KEYRING_USERNAME)
        removed_any = False
        for sec in list(cp.sections()):
            if sec.lower() not in sec_targets:
                continue
            for opt in opt_targets:
                if cp.has_option(sec, opt):
                    cp.remove_option(sec, opt)
                    removed_any = True
            if not cp.options(sec):
                cp.remove_section(sec)
        if not removed_any:
            return False, ""
        if not cp.sections():
            kr_file.unlink(missing_ok=True)
        else:
            tmp = kr_file.parent / f".{kr_file.name}.{os.getpid()}.{threading.get_ident()}.tmp"
            try:
                fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    cp.write(fh)
                os.chmod(tmp, 0o600)
                os.replace(tmp, kr_file)
                os.chmod(kr_file, 0o600)
            except Exception:
                try:
                    tmp.unlink(missing_ok=True)
                except OSError:
                    pass
                raise
        return True, ""
    except (OSError, UnicodeDecodeError, configparser.Error) as exc:
        return False, f"清理 keyring_pass.cfg 失败：{type(exc).__name__}"


def clear_account_oauth_token_detailed(private_dir, account_id):
    """清除指定非默认账号隔离 keyring 与遗留 token.json，返回 (cleared, error_msg)。
    若隔离 home 不存在则直接返回 (False, '')，绝不重建已删沙箱或触发 .ssh 生成。
    """
    aid, ok = parse_account_id(account_id)
    if not ok:
        return False, f"非法账号标识：{account_id}"
    if aid == DEFAULT_ACCOUNT_ID:
        return False, ""
    home = get_account_home(private_dir, aid)
    if home is None or not home.is_dir():
        return False, ""

    cleared = False
    errors = []
    kr_files = _account_plaintext_keyring_paths(home)
    legacy_file = home / ".config" / "colab-cli" / "token.json"

    # 1) 优先用隔离环境内的 keyring 删除（缺包时绝不崩溃，平滑回退直接文件清理）
    env = os.environ.copy()
    env["HOME"] = str(home)
    env["XDG_CONFIG_HOME"] = str(home / ".config")
    env["XDG_DATA_HOME"] = str(home / ".local" / "share")
    env["XDG_CACHE_HOME"] = str(home / ".cache")
    env["PYTHON_KEYRING_BACKEND"] = "keyrings.alt.file.PlaintextKeyring"
    helper = (
        "import os\n"
        "cleared = False\n"
        "err = ''\n"
        "svc, usr = 'google-colab-cli', 'oauth_token'\n"
        "try:\n"
        "    from colab_cli import auth as cli_auth\n"
        "    svc = getattr(cli_auth, 'KEYRING_SERVICE_NAME', svc)\n"
        "    usr = getattr(cli_auth, 'KEYRING_USERNAME', usr)\n"
        "except Exception:\n"
        "    pass\n"
        "try:\n"
        "    import keyring\n"
        "    from keyring.errors import PasswordDeleteError\n"
        "    try:\n"
        "        keyring.delete_password(svc, usr)\n"
        "        cleared = True\n"
        "    except PasswordDeleteError:\n"
        "        pass\n"
        "    except ImportError:\n"
        "        pass\n"
        "    except Exception as exc:\n"
        "        err = f'{type(exc).__name__}: {exc}'\n"
        "except ImportError:\n"
        "    pass\n"
        "print('CLEARED' if cleared else ('ERR:' + err if err else 'NONE'))\n"
    )
    try:
        proc = subprocess.run(
            [resolve_colab_python(), "-B", "-c", helper],
            env=env,
            capture_output=True,
            text=True,
            timeout=20,
        )
        out_line = (proc.stdout or "").strip()
        if proc.returncode == 0 and out_line == "CLEARED":
            cleared = True
        elif out_line.startswith("ERR:"):
            errors.append(out_line[4:].strip())
    except Exception as exc:
        errors.append(f"清理子账号 keyring 异常：{type(exc).__name__}")

    # 2) 兜底直接清理 PlaintextKeyring 文件（兼容缺 colab_cli/keyring 环境；绝不因后一文件成功而吞掉前一文件失败）
    strip_errors = []
    strip_cleared_any = False
    for kr_file in kr_files:
        if kr_file.is_file():
            stripped, strip_err = _strip_plaintext_keyring_token(kr_file)
            if stripped:
                cleared = True
                strip_cleared_any = True
            elif strip_err:
                strip_errors.append(strip_err)
    if strip_cleared_any and not strip_errors:
        errors.clear()
    elif strip_errors:
        errors.extend(strip_errors)

    # 3) 清理遗留 token.json
    if legacy_file.is_file():
        try:
            legacy_file.unlink()
            cleared = True
        except FileNotFoundError:
            pass
        except OSError as exc:
            errors.append(f"删除 token.json 失败：{exc.strerror or type(exc).__name__}")

    if errors:
        return cleared, "; ".join(errors)
    if has_account_token(private_dir, aid):
        return cleared, "子账号本地凭据仍存在，清除未生效"
    return cleared, ""


def clear_account_oauth_token(private_dir, account_id):
    """清除指定账号隔离 keyring 与遗留 token.json（绝不影响其他账号）。"""
    cleared, _err = clear_account_oauth_token_detailed(private_dir, account_id)
    return cleared


def run_colab_cli_for_account(private_dir, account_id, args, timeout=20):
    """在指定账号隔离沙箱中执行 colab CLI 命令，返回 (returncode, stdout, stderr)。"""
    env = build_account_env(private_dir, account_id)
    env.setdefault("COLAB_CLI_REQUEST_TIMEOUT", str(max(10, int(timeout))))
    cmd = ["colab"] + [str(a) for a in args]
    try:
        proc = subprocess.run(
            cmd,
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        return proc.returncode, proc.stdout or "", proc.stderr or ""
    except subprocess.TimeoutExpired:
        return 124, "", f"colab {' '.join(str(a) for a in args)} 超时 ({timeout}s)"
    except FileNotFoundError:
        return 127, "", "未找到 colab CLI 命令"
    except Exception as exc:
        return 1, "", f"{type(exc).__name__}: {exc}"
