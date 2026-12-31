#!/usr/bin/env python3
"""Colab GPU Console 在线版本检测与安全远程热更新模块（纯标准库）。

核心能力：
1. 定时/按需查询 GitHub Releases（无 Release 时回退 Tags）获取最新语义化版本；
2. 严格白名单 URL + 防路径穿越/符号链接/大小超限解压 + 仅覆盖托管代码路径（绝不触碰 private/）；
3. 更新前执行 requirements.txt 变更检测、Python 字节码与 Shell 语法预检；
4. 自动备份旧版代码，替换失败自动回滚；成功后回调触发热重启（保留运行中 GPU 会话无感续接）。
"""

import io
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime
from pathlib import Path

DEFAULT_UPDATE_REPO = "panda-z519/colab-gpu-console"
REPO_RE = re.compile(r"^[A-Za-z0-9._-]{1,80}/[A-Za-z0-9._-]{1,100}$")
SEMVER_RE = re.compile(r"^[vV]?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$")

DEFAULT_CHECK_INTERVAL_SEC = 1800
AUTO_UPDATE_FAIL_COOLDOWN_SEC = 6 * 3600
FORCE_CHECK_COOLDOWN_SEC = 10.0
MAX_TARBALL_BYTES = 32 * 1024 * 1024
MAX_EXTRACTED_BYTES = 64 * 1024 * 1024
MAX_TAR_MEMBERS = 600
MAX_BACKUP_KEEP = 2

DEPLOYING_STATE_FILENAME = ".deploying.json"
DEFAULT_DEPLOYING_TTL_SEC = 180
MIN_DEPLOYING_TTL_SEC = 15
MAX_DEPLOYING_TTL_SEC = 900
VALID_DEPLOYING_STAGES = frozenset({
    "starting",
    "downloading",
    "extracting",
    "verifying",
    "applying",
    "building",
    "restarting",
    "resuming_keepalive",
})
VALID_DEPLOYING_SOURCES = frozenset({"hot_update", "docker_deploy", "manual"})

_DEPLOY_BEARER_RE = re.compile(r"\b(Bearer)\s+[^\s\"',}]+", re.I)
_DEPLOY_SK_RE = re.compile(r"\bsk-[A-Za-z0-9_-]{8,}\b")
_DEPLOY_HF_RE = re.compile(r"hf_[A-Za-z0-9]{10,}")
_DEPLOY_GH_RE = re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{10,}|github_pat_[A-Za-z0-9_]{20,})\b")
_DEPLOY_GOOGLE_RE = re.compile(r"ya29\.[A-Za-z0-9._-]{8,}")
_DEPLOY_URL_CRED_RE = re.compile(r"(https?://)([^/\s:@]+):([^/\s@]+)@", re.I)
_DEPLOY_KV_SECRET_RE = re.compile(
    r"([\"']?(?:api[_-]?key|token|authorization|secret|password|passwd|access_token|refresh_token|client_secret|frp_token)[\"']?(?:\s*[:=]\s*|\s+)[\"']?)[^\s\"',}&]+",
    re.I,
)


def _redact_deploying_message(text):
    """对落盘至 .deploying.json 与 0644 公开维护镜像文件的提示文案做凭据脱敏。"""
    if not text:
        return ""
    s = str(text)
    s = _DEPLOY_URL_CRED_RE.sub(r"\1***:***@", s)
    s = _DEPLOY_BEARER_RE.sub(r"\1 ***", s)
    s = _DEPLOY_SK_RE.sub("sk-***", s)
    s = _DEPLOY_HF_RE.sub("hf_***", s)
    s = _DEPLOY_GH_RE.sub("gh_***", s)
    s = _DEPLOY_GOOGLE_RE.sub("ya29.***", s)
    return _DEPLOY_KV_SECRET_RE.sub(r"\1***", s).strip()

ALLOWED_DOWNLOAD_HOSTS = frozenset({
    "api.github.com",
    "github.com",
    "codeload.github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
})

MANAGED_DIR_PREFIXES = ("app/", "web/", "scripts/", "docs/")
MANAGED_ROOT_FILES = frozenset({
    "colab.sh",
    "README.md",
    "CHANGELOG.md",
    "SECURITY.md",
    "CONTRIBUTING.md",
    "CODE_OF_CONDUCT.md",
    "LICENSE",
    "requirements.txt",
    "Dockerfile",
    "docker-compose.yml",
})
EXECUTABLE_REL_PATHS = frozenset({
    "colab.sh",
    "scripts/ninfer/colab_api_assign.py",
})


class _SafeGitHubRedirectHandler(urllib.request.HTTPRedirectHandler):
    """仅允许跟随 GitHub 官方 HTTPS 域名重定向，并在跨主机跳转时剥离 Authorization 头。"""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        parsed = urllib.parse.urlparse(str(newurl or "").strip())
        host = (parsed.hostname or "").lower()
        try:
            port = parsed.port
        except ValueError:
            port = -1
        if (
            parsed.scheme != "https"
            or host not in ALLOWED_DOWNLOAD_HOSTS
            or port not in (None, 443)
            or parsed.username is not None
            or parsed.password is not None
        ):
            raise urllib.error.HTTPError(
                req.full_url,
                code,
                f"Blocked redirect to untrusted target: {host or 'unknown'}",
                headers,
                fp,
            )
        new_req = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new_req is not None:
            old_host = (urllib.parse.urlparse(req.full_url).hostname or "").lower()
            if old_host != host:
                for hdr_key in list(new_req.headers.keys()):
                    if hdr_key.lower() == "authorization":
                        del new_req.headers[hdr_key]
                for hdr_key in list(new_req.unredirected_hdrs.keys()):
                    if hdr_key.lower() == "authorization":
                        del new_req.unredirected_hdrs[hdr_key]
        return new_req


def _now_str():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def get_deploying_state_path(private_dir):
    return Path(private_dir) / DEPLOYING_STATE_FILENAME


def _get_maintenance_mirror_path():
    raw = (os.environ.get("COLAB_MAINTENANCE_MIRROR_FILE") or "").strip()
    if not raw or "\x00" in raw:
        return None
    try:
        return Path(raw).expanduser()
    except Exception:
        return None


def _atomic_write_json_file(target_path, payload, mode=0o600):
    target_path = Path(target_path)
    target_path.parent.mkdir(parents=True, exist_ok=True)
    if mode == 0o600:
        try:
            os.chmod(str(target_path.parent), 0o700)
        except OSError:
            pass
    tmp_path = target_path.parent / f".{target_path.name}.tmp.{os.getpid()}.{threading.get_ident()}"
    data = json.dumps(payload, ensure_ascii=False, indent=2) + "\n"
    fd = os.open(str(tmp_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(str(tmp_path), mode)
        tmp_path.replace(target_path)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _sync_maintenance_mirror(payload):
    mirror = _get_maintenance_mirror_path()
    if mirror is None:
        return
    try:
        if payload is None:
            mirror.unlink(missing_ok=True)
        else:
            _atomic_write_json_file(mirror, payload, mode=0o644)
    except OSError:
        pass


def _empty_deploying_state():
    return {
        "active": False,
        "stage": "",
        "source": "",
        "from_version": "",
        "target_version": "",
        "message": "",
        "started_at": 0,
        "updated_at": 0,
        "elapsed_sec": 0,
        "ttl_sec": 0,
    }


def read_deploying_state(private_dir, now_ts=None):
    """读取并校验 private/.deploying.json 更新维护状态；损坏或超 TTL 自动清理并返回非活跃态。"""
    p = get_deploying_state_path(private_dir)
    if not p.is_file():
        return _empty_deploying_state()
    now = int(time.time()) if now_ts is None else int(now_ts)
    try:
        raw = json.loads(p.read_text(encoding="utf-8"))
    except OSError:
        return _empty_deploying_state()
    except (json.JSONDecodeError, ValueError):
        clear_deploying_state(private_dir)
        return _empty_deploying_state()
    if not isinstance(raw, dict) or raw.get("active") is not True:
        clear_deploying_state(private_dir)
        return _empty_deploying_state()
    try:
        ttl = int(raw.get("ttl_sec") or DEFAULT_DEPLOYING_TTL_SEC)
    except (TypeError, ValueError):
        ttl = DEFAULT_DEPLOYING_TTL_SEC
    ttl = max(MIN_DEPLOYING_TTL_SEC, min(ttl, MAX_DEPLOYING_TTL_SEC))
    try:
        started_at = int(raw.get("started_at") or 0)
    except (TypeError, ValueError):
        started_at = 0
    try:
        updated_at = int(raw.get("updated_at") or started_at or 0)
    except (TypeError, ValueError):
        updated_at = started_at
    if started_at <= 0:
        started_at = updated_at
    if (
        updated_at <= 0
        or updated_at > now + 60
        or (now - updated_at) > ttl
        or (started_at > 0 and (now - started_at) > max(ttl * 2, 600))
    ):
        clear_deploying_state(private_dir)
        return _empty_deploying_state()
    stage = str(raw.get("stage") or "starting").strip().lower()
    if stage not in VALID_DEPLOYING_STAGES:
        stage = "restarting"
    source = str(raw.get("source") or "hot_update").strip().lower()
    if source not in VALID_DEPLOYING_SOURCES:
        source = "hot_update"
    return {
        "active": True,
        "stage": stage,
        "source": source,
        "from_version": str(raw.get("from_version") or "").strip()[:32],
        "target_version": str(raw.get("target_version") or "").strip()[:32],
        "message": _redact_deploying_message(raw.get("message") or "")[:240],
        "started_at": started_at,
        "updated_at": updated_at,
        "elapsed_sec": max(0, now - started_at),
        "ttl_sec": ttl,
    }


def write_deploying_state(
    private_dir,
    *,
    stage,
    source="hot_update",
    from_version="",
    target_version="",
    message="",
    ttl_sec=DEFAULT_DEPLOYING_TTL_SEC,
    started_at=None,
):
    """原子落盘脱敏更新中标记（0600），供热更新与宿主机 Docker 发布共享。"""
    now = int(time.time())
    eff_stage = str(stage or "starting").strip().lower()
    if eff_stage not in VALID_DEPLOYING_STAGES:
        eff_stage = "starting"
    eff_source = str(source or "hot_update").strip().lower()
    if eff_source not in VALID_DEPLOYING_SOURCES:
        eff_source = "hot_update"
    try:
        eff_ttl = max(MIN_DEPLOYING_TTL_SEC, min(int(ttl_sec), MAX_DEPLOYING_TTL_SEC))
    except (TypeError, ValueError):
        eff_ttl = DEFAULT_DEPLOYING_TTL_SEC
    eff_started = 0
    if started_at is not None:
        try:
            eff_started = int(started_at)
        except (TypeError, ValueError):
            eff_started = 0
    if eff_started <= 0:
        prev = read_deploying_state(private_dir, now_ts=now)
        if prev.get("active") and prev.get("source") == eff_source and prev.get("started_at", 0) > 0:
            eff_started = int(prev["started_at"])
        else:
            eff_started = now
    payload = {
        "active": True,
        "stage": eff_stage,
        "source": eff_source,
        "from_version": str(from_version or "").strip()[:32],
        "target_version": str(target_version or "").strip()[:32],
        "message": _redact_deploying_message(message)[:240],
        "started_at": eff_started,
        "updated_at": now,
        "ttl_sec": eff_ttl,
    }
    try:
        _atomic_write_json_file(get_deploying_state_path(private_dir), payload, mode=0o600)
        _sync_maintenance_mirror(payload)
    except OSError:
        pass
    return payload


def clear_deploying_state(private_dir):
    """清理更新中标记与宿主机镜像文件。"""
    try:
        get_deploying_state_path(private_dir).unlink(missing_ok=True)
    except OSError:
        pass
    _sync_maintenance_mirror(None)


def get_update_repo():
    raw = (os.environ.get("COLAB_UPDATE_REPO") or DEFAULT_UPDATE_REPO).strip()
    if REPO_RE.match(raw):
        owner, name = raw.split("/", 1)
        if owner not in (".", "..") and name not in (".", ".."):
            return raw
    return DEFAULT_UPDATE_REPO


def is_update_check_disabled():
    return (os.environ.get("COLAB_UPDATE_CHECK_DISABLED") or "").strip().lower() in ("1", "true", "yes", "on")


def get_check_interval_sec():
    raw = (os.environ.get("COLAB_UPDATE_CHECK_INTERVAL_SEC") or "").strip()
    try:
        val = int(raw) if raw else DEFAULT_CHECK_INTERVAL_SEC
    except ValueError:
        val = DEFAULT_CHECK_INTERVAL_SEC
    return max(300, min(val, 7 * 86400))


def parse_semver(version_str):
    """解析 SemVer 版本字符串，返回 (major, minor, patch, is_stable, prerelease_tuple) 或 None。"""
    s = str(version_str or "").strip()
    m = SEMVER_RE.match(s)
    if not m:
        return None
    major, minor, patch = int(m.group(1)), int(m.group(2)), int(m.group(3))
    pre_raw = m.group(4) or ""
    if not pre_raw:
        return (major, minor, patch, 1, ())
    pre_parts = []
    for tok in pre_raw.split("."):
        if tok.isdigit():
            pre_parts.append((0, int(tok), ""))
        else:
            pre_parts.append((1, 0, tok.lower()))
    return (major, minor, patch, 0, tuple(pre_parts))


def normalize_version(version_str):
    parsed = parse_semver(version_str)
    if not parsed:
        return str(version_str or "").strip().lstrip("vV")
    s = str(version_str or "").strip()
    return s[1:] if s[:1] in ("v", "V") else s


def is_newer_version(latest_str, current_str):
    """仅当 latest_str 与 current_str 均为合法 SemVer 且 latest > current 时返回 True。"""
    latest = parse_semver(latest_str)
    current = parse_semver(current_str)
    if not latest or not current:
        return False
    return latest > current


def is_trusted_download_url(url, repo):
    """校验归档下载地址必须来自指定仓库的官方 GitHub HTTPS 路径，且无端口/凭据段/路径穿越。"""
    parsed = urllib.parse.urlparse(str(url or "").strip())
    if parsed.scheme != "https":
        return False
    try:
        port = parsed.port
    except ValueError:
        return False
    if port not in (None, 443) or parsed.username is not None or parsed.password is not None:
        return False
    host = (parsed.hostname or "").lower()
    raw_path = parsed.path or ""
    decoded_path = urllib.parse.unquote(raw_path)
    if "\\" in raw_path or "\\" in decoded_path or "\x00" in decoded_path:
        return False
    if any(seg in (".", "..") for seg in raw_path.split("/") if seg):
        return False
    if any(seg in (".", "..") for seg in decoded_path.split("/") if seg):
        return False
    repo_low = repo.lower()
    path_low = decoded_path.lower()
    if host == "api.github.com" and path_low.startswith(f"/repos/{repo_low}/tarball/"):
        return True
    if host == "github.com" and path_low.startswith(f"/{repo_low}/archive/"):
        return True
    if host == "codeload.github.com" and path_low.startswith(f"/{repo_low}/"):
        return True
    return False


def sanitize_release_url(url, repo, tag=""):
    """校验 release 页面链接必须是指定 GitHub 仓库的 HTTPS 页面，防止 javascript: XSS 或钓鱼链接。"""
    fallback = f"https://github.com/{repo}/releases/tag/{urllib.parse.quote(tag)}" if tag else f"https://github.com/{repo}/releases"
    u = str(url or "").strip()
    if not u:
        return fallback
    parsed = urllib.parse.urlparse(u)
    try:
        port = parsed.port
    except ValueError:
        return fallback
    if (
        parsed.scheme != "https"
        or (parsed.hostname or "").lower() != "github.com"
        or port not in (None, 443)
        or parsed.username is not None
        or parsed.password is not None
    ):
        return fallback
    decoded_path = urllib.parse.unquote(parsed.path or "")
    if not decoded_path.lower().startswith(f"/{repo.lower()}/"):
        return fallback
    return u


def is_managed_rel_path(rel_path):
    """判断相对路径是否属于允许热更新覆盖的白名单代码/文档路径。"""
    if not rel_path or rel_path.startswith("/") or "\\" in rel_path or "\x00" in rel_path:
        return False
    parts = [p for p in rel_path.split("/") if p]
    if not parts or any(p in (".", "..") for p in parts):
        return False
    norm = "/".join(parts)
    if norm == "private" or norm.startswith("private/") or norm == ".git" or norm.startswith(".git/"):
        return False
    if norm in MANAGED_ROOT_FILES:
        return True
    return any(norm.startswith(prefix) for prefix in MANAGED_DIR_PREFIXES)


def _normalize_requirements_text(text):
    lines = []
    for raw in str(text or "").splitlines():
        line = raw.split("#", 1)[0].strip()
        if line:
            lines.append(line)
    return "\n".join(sorted(lines))


def detect_runtime_environment(root_dir):
    """探测当前运行环境（Docker / 本机 Git / 写权限 / 是否存在未提交修改）。"""
    root = Path(root_dir)
    is_docker = Path("/.dockerenv").exists()
    if not is_docker:
        try:
            cgroup = Path("/proc/1/cgroup").read_text(encoding="utf-8", errors="ignore")
            is_docker = ("docker" in cgroup) or ("containerd" in cgroup) or ("kubepods" in cgroup)
        except OSError:
            is_docker = False

    is_git_repo = (root / ".git").exists()
    git_dirty = False
    if is_git_repo:
        try:
            proc = subprocess.run(
                ["git", "status", "--porcelain"],
                cwd=str(root),
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                git_dirty = True
        except Exception:
            pass

    app_dir = root / "app"
    writable = os.access(str(root), os.W_OK) and os.access(str(app_dir), os.W_OK)
    can_hot_update = writable and (not git_dirty)
    block_reason = ""
    if not writable:
        block_reason = "当前程序目录无写入权限，请在宿主机手动拉取更新或重建镜像"
    elif git_dirty:
        block_reason = "检测到本地 Git 工作区存在未提交改动，为避免覆盖本地代码已暂停在线覆盖（请先提交或暂存）"

    upgrade_cmd = (
        "git pull && docker compose up -d --build"
        if is_docker
        else "git pull && pip install -r requirements.txt"
    )
    return {
        "is_docker": is_docker,
        "is_git_repo": is_git_repo,
        "git_dirty": git_dirty,
        "writable": writable,
        "can_hot_update": can_hot_update,
        "block_reason": block_reason,
        "upgrade_cmd": upgrade_cmd,
    }


def _http_get_json(url, user_agent, timeout=10.0):
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": user_agent,
        "X-GitHub-Api-Version": "2022-11-28",
    }
    gh_token = (os.environ.get("GITHUB_TOKEN") or "").strip()
    if gh_token:
        headers["Authorization"] = f"Bearer {gh_token}"
    req = urllib.request.Request(url, headers=headers)
    opener = urllib.request.build_opener(_SafeGitHubRedirectHandler())
    with opener.open(req, timeout=timeout) as resp:
        raw = resp.read(2 * 1024 * 1024)
        return json.loads(raw.decode("utf-8", errors="replace"))


_ORIG_HTTP_GET_JSON = _http_get_json


def _http_get_json_with_etag(url, user_agent, timeout=10.0, etag=""):
    """带 If-None-Match ETag 条件请求的 GitHub JSON 拉取（304 不消耗 GitHub API 限额）。"""
    if _http_get_json is not _ORIG_HTTP_GET_JSON:
        return _http_get_json(url, user_agent, timeout=timeout), "", False
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": user_agent,
        "X-GitHub-Api-Version": "2022-11-28",
    }
    if etag:
        headers["If-None-Match"] = str(etag)
    gh_token = (os.environ.get("GITHUB_TOKEN") or "").strip()
    if gh_token:
        headers["Authorization"] = f"Bearer {gh_token}"
    req = urllib.request.Request(url, headers=headers)
    opener = urllib.request.build_opener(_SafeGitHubRedirectHandler())
    try:
        with opener.open(req, timeout=timeout) as resp:
            resp_etag = str(resp.headers.get("ETag") or "").strip()
            raw = resp.read(2 * 1024 * 1024)
            return json.loads(raw.decode("utf-8", errors="replace")), resp_etag, False
    except urllib.error.HTTPError as exc:
        if exc.code == 304:
            return None, str(etag or ""), True
        raise


def _download_tarball(url, repo, user_agent, dest_path, timeout=45.0, max_bytes=MAX_TARBALL_BYTES):
    if not is_trusted_download_url(url, repo):
        raise ValueError("拒绝从非信任来源下载更新包")
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": user_agent,
    }
    gh_token = (os.environ.get("GITHUB_TOKEN") or "").strip()
    if gh_token:
        headers["Authorization"] = f"Bearer {gh_token}"
    req = urllib.request.Request(url, headers=headers)
    opener = urllib.request.build_opener(_SafeGitHubRedirectHandler())
    total = 0
    with opener.open(req, timeout=timeout) as resp, open(dest_path, "wb") as out:
        while True:
            chunk = resp.read(65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(f"更新包体积超过安全上限（{max_bytes // (1024 * 1024)} MiB）")
            out.write(chunk)
    if total == 0:
        raise ValueError("下载的更新包为空")
    return total


def safe_extract_managed_tarball(tar_path, stage_dir):
    """安全解压 GitHub 源码归档中属于白名单路径的文件到暂存目录，严防路径穿越与符号链接攻击。"""
    stage = Path(stage_dir).resolve()
    stage.mkdir(parents=True, exist_ok=True)
    extracted_files = []
    total_bytes = 0

    with tarfile.open(tar_path, "r:gz") as tf:
        members = tf.getmembers()
        if len(members) > MAX_TAR_MEMBERS:
            raise ValueError(f"归档文件数量超出安全上限（>{MAX_TAR_MEMBERS}）")
        for m in members:
            if m.issym() or m.islnk() or m.ischr() or m.isblk() or m.isfifo() or m.isdev():
                raise ValueError(f"归档包含不安全的特殊文件类型：{m.name}")
            orig_name = str(m.name or "")
            if not orig_name or orig_name.startswith("/") or "\\" in orig_name or "\x00" in orig_name:
                raise ValueError(f"归档包含非法路径：{m.name}")
            if any(seg == ".." for seg in orig_name.split("/")):
                raise ValueError(f"归档包含路径穿越片段：{m.name}")
            raw_name = orig_name
            while raw_name.startswith("./"):
                raw_name = raw_name[2:]
            if not raw_name or raw_name.startswith("/"):
                raise ValueError(f"归档包含非法路径：{m.name}")
            parts = [p for p in raw_name.split("/") if p]
            if any(p in (".", "..") for p in parts):
                raise ValueError(f"归档包含路径穿越片段：{m.name}")
            # GitHub tarball 顶层通常有一层 <owner>-<repo>-<sha>/ 前缀
            if len(parts) <= 1:
                continue
            rel = "/".join(parts[1:])
            if m.isdir():
                continue
            if not m.isfile():
                continue
            if not is_managed_rel_path(rel):
                continue
            if m.size < 0 or m.size > MAX_EXTRACTED_BYTES:
                raise ValueError(f"单文件体积异常：{rel}")
            total_bytes += m.size
            if total_bytes > MAX_EXTRACTED_BYTES:
                raise ValueError("解压总大小超过安全上限")
            target = (stage / rel).resolve()
            if not str(target).startswith(str(stage) + os.sep):
                raise ValueError(f"目标路径越界：{rel}")
            target.parent.mkdir(parents=True, exist_ok=True)
            src_fh = tf.extractfile(m)
            if src_fh is None:
                continue
            with src_fh, open(target, "wb") as dst_fh:
                shutil.copyfileobj(src_fh, dst_fh, length=65536)
            extracted_files.append(rel)

    if "app/server.py" not in extracted_files or "web/index.html" not in extracted_files:
        raise ValueError("更新包缺少核心文件（app/server.py 或 web/index.html），已终止应用")
    return sorted(extracted_files)


def _verify_staged_code(stage_dir, extracted_files):
    """替换前对暂存新代码执行 Python 字节码预检与 Shell 语法检查。"""
    stage = Path(stage_dir)
    py_files = [str(stage / rel) for rel in extracted_files if rel.endswith(".py")]
    if py_files:
        proc = subprocess.run(
            [sys.executable, "-B", "-m", "py_compile", *py_files],
            cwd=str(stage),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        if proc.returncode != 0:
            err = (proc.stderr or proc.stdout or "").strip()[:300]
            raise RuntimeError(f"新版本 Python 语法预检失败：{err}")

    bash_bin = shutil.which("bash")
    sh_files = [str(stage / rel) for rel in extracted_files if rel.endswith(".sh")]
    if bash_bin and sh_files:
        for sf in sh_files:
            proc = subprocess.run(
                [bash_bin, "-n", sf],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            if proc.returncode != 0:
                err = (proc.stderr or proc.stdout or "").strip()[:300]
                raise RuntimeError(f"新版本 Shell 脚本语法预检失败（{Path(sf).name}）：{err}")


def _cleanup_old_backups(backup_root, keep=MAX_BACKUP_KEEP):
    if not backup_root.is_dir():
        return
    dirs = sorted(
        [p for p in backup_root.iterdir() if p.is_dir()],
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    )
    for old in dirs[keep:]:
        shutil.rmtree(old, ignore_errors=True)


def _apply_staged_with_rollback(root_dir, private_dir, stage_dir, extracted_files, current_version):
    """将暂存区文件原子替换到项目目录；任何异常立即从备份目录自动回滚。"""
    root = Path(root_dir).resolve()
    backup_root = Path(private_dir) / ".update-backup"
    backup_dir = backup_root / f"{datetime.now().strftime('%Y%m%d-%H%M%S')}-v{normalize_version(current_version)}"
    backup_dir.mkdir(parents=True, exist_ok=True)

    backed_up = []
    created_new = []
    cur_tmp_dst = None
    try:
        for rel in extracted_files:
            dst = root / rel
            if dst.is_file():
                bkp = backup_dir / rel
                bkp.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(dst, bkp)
                backed_up.append(rel)
            else:
                created_new.append(rel)

        for rel in extracted_files:
            src = Path(stage_dir) / rel
            dst = root / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            cur_tmp_dst = dst.parent / f".{dst.name}.upd.{os.getpid()}"
            shutil.copy2(src, cur_tmp_dst)
            if rel in EXECUTABLE_REL_PATHS or rel.endswith(".sh"):
                mode = cur_tmp_dst.stat().st_mode
                os.chmod(cur_tmp_dst, mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
            cur_tmp_dst.replace(dst)
            cur_tmp_dst = None
    except Exception as exc:
        # 先清理残留临时文件与本次新建文件释放空间，再恢复原有备份
        if cur_tmp_dst is not None:
            try:
                cur_tmp_dst.unlink(missing_ok=True)
            except OSError:
                pass
        for rel in created_new:
            dst = root / rel
            try:
                if dst.is_file():
                    dst.unlink()
            except OSError:
                pass
        for rel in backed_up:
            bkp = backup_dir / rel
            dst = root / rel
            if bkp.is_file():
                try:
                    dst.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(bkp, dst)
                except OSError:
                    pass
        raise RuntimeError(f"写入更新文件失败并已自动回滚：{exc}") from exc

    _cleanup_old_backups(backup_root, keep=MAX_BACKUP_KEEP)
    return str(backup_dir)


class UpdateManager:
    """线程安全的在线版本检测与热更新编排器。"""

    def __init__(
        self,
        root_dir,
        private_dir,
        current_version,
        restart_callback=None,
        can_auto_update_callback=None,
        log_callback=None,
    ):
        self.root_dir = Path(root_dir).resolve()
        self.private_dir = Path(private_dir).resolve()
        self.current_version = normalize_version(current_version)
        self._restart_callback = restart_callback
        self._can_auto_update_callback = can_auto_update_callback
        self._log_callback = log_callback
        self._lock = threading.Lock()
        self._last_check_monotonic = 0.0
        self._last_force_monotonic = 0.0
        self._last_failed_auto_version = ""
        self._last_failed_auto_monotonic = 0.0
        self._last_etag = ""
        self._last_etag_repo = ""
        self._state_file = self.private_dir / "update-state.json"

        self._cache = {
            "enabled": not is_update_check_disabled(),
            "repo": get_update_repo(),
            "current_version": self.current_version,
            "latest_version": "",
            "latest_tag": "",
            "has_update": False,
            "release_name": "",
            "release_notes": "",
            "release_url": "",
            "tarball_url": "",
            "published_at": "",
            "checked_at": "",
            "error": "",
        }
        self._apply_state = {
            "in_progress": False,
            "stage": "idle",
            "message": "",
            "target_version": "",
            "requires_rebuild": False,
            "upgrade_cmd": "",
            "backup_dir": "",
            "updated_at": "",
            "error": "",
        }
        self._load_persisted_state()

    def _log(self, msg):
        if callable(self._log_callback):
            try:
                self._log_callback(msg)
                return
            except Exception:
                pass
        print(f"[updater] {msg}", flush=True)

    def _load_persisted_state(self):
        if not self._state_file.is_file():
            return
        try:
            data = json.loads(self._state_file.read_text(encoding="utf-8"))
            if isinstance(data, dict) and data.get("updated_at"):
                self._apply_state["updated_at"] = str(data.get("updated_at") or "")
        except Exception:
            pass

    def _save_persisted_state(self, from_ver, to_ver, backup_dir):
        try:
            self.private_dir.mkdir(parents=True, exist_ok=True)
            payload = {
                "from_version": from_ver,
                "to_version": to_ver,
                "backup_dir": backup_dir,
                "updated_at": _now_str(),
            }
            tmp = self._state_file.parent / f".{self._state_file.name}.tmp.{os.getpid()}"
            tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
            tmp.replace(self._state_file)
        except OSError:
            pass

    def _fetch_latest_release(self, repo, cached_etag=""):
        ua = f"colab-gpu-console/{self.current_version}"
        rel_url = f"https://api.github.com/repos/{repo}/releases/latest"
        try:
            data, resp_etag, not_modified = _http_get_json_with_etag(rel_url, ua, timeout=10.0, etag=cached_etag)
            if not_modified:
                return {"not_modified": True, "_etag": resp_etag or cached_etag}
            tag = str(data.get("tag_name") or "").strip()
            if tag and parse_semver(tag):
                tarball = str(data.get("tarball_url") or "").strip()
                if not tarball:
                    tarball = f"https://api.github.com/repos/{repo}/tarball/{urllib.parse.quote(tag)}"
                return {
                    "latest_tag": tag,
                    "latest_version": normalize_version(tag),
                    "release_name": str(data.get("name") or tag).strip(),
                    "release_notes": str(data.get("body") or "").strip()[:4000],
                    "release_url": sanitize_release_url(data.get("html_url"), repo, tag),
                    "tarball_url": tarball,
                    "published_at": str(data.get("published_at") or "").strip(),
                    "_etag": resp_etag,
                }
        except urllib.error.HTTPError as exc:
            if exc.code != 404:
                raise RuntimeError(f"GitHub API 返回 HTTP {exc.code}") from exc

        # 尚未发布 Release 时回退读取 Tags 中最高正式版 SemVer（过滤 alpha/beta/rc 预发布标签）
        tags_url = f"https://api.github.com/repos/{repo}/tags?per_page=15"
        tags = _http_get_json(tags_url, ua, timeout=10.0)
        best = None
        best_sv = None
        for item in tags if isinstance(tags, list) else []:
            tname = str(item.get("name") or "").strip()
            sv = parse_semver(tname)
            if sv and sv[3] == 1 and (best_sv is None or sv > best_sv):
                best_sv = sv
                best = item
        if not best:
            return {
                "latest_tag": f"v{self.current_version}",
                "latest_version": self.current_version,
                "release_name": f"v{self.current_version}",
                "release_notes": "",
                "release_url": sanitize_release_url("", repo),
                "tarball_url": "",
                "published_at": "",
                "_etag": "",
            }
        tag = str(best.get("name") or "").strip()
        tarball = str(best.get("tarball_url") or f"https://api.github.com/repos/{repo}/tarball/{urllib.parse.quote(tag)}").strip()
        return {
            "latest_tag": tag,
            "latest_version": normalize_version(tag),
            "release_name": tag,
            "release_notes": "",
            "release_url": sanitize_release_url("", repo, tag),
            "tarball_url": tarball,
            "published_at": "",
            "_etag": "",
        }

    def get_snapshot(self, auto_update_enabled=False, include_runtime=True, check_interval_sec=None):
        """零网络阻塞读取当前缓存的版本与更新进度摘要。"""
        with self._lock:
            cache_copy = dict(self._cache)
            apply_copy = dict(self._apply_state)
        cache_copy.pop("tarball_url", None)
        cache_copy["enabled"] = not is_update_check_disabled()
        cache_copy["repo"] = get_update_repo()
        cache_copy["current_version"] = self.current_version
        cache_copy["auto_update_enabled"] = bool(auto_update_enabled)
        cache_copy["check_interval_sec"] = (
            int(check_interval_sec) if check_interval_sec is not None else get_check_interval_sec()
        )
        cache_copy["apply_state"] = apply_copy
        if include_runtime:
            cache_copy["runtime"] = detect_runtime_environment(self.root_dir)
        return cache_copy

    def check_for_updates(self, force=False, auto_update_enabled=False, interval_sec=None):
        """检查远程最新版本（默认每 30 分钟按 ETag 304 零配额校验，force=True 时按短冷却强制请求）。"""
        if is_update_check_disabled():
            with self._lock:
                self._cache["enabled"] = False
                self._cache["error"] = ""
            return self.get_snapshot(auto_update_enabled=auto_update_enabled, check_interval_sec=interval_sec)

        repo = get_update_repo()
        now_mono = time.monotonic()
        with self._lock:
            if interval_sec is not None:
                eff_interval = 0 if int(interval_sec) <= 0 else max(300, min(int(interval_sec), 7 * 86400))
            else:
                eff_interval = get_check_interval_sec()
            if not force and eff_interval == 0:
                need_fetch = False
            elif not force and self._last_check_monotonic > 0 and (now_mono - self._last_check_monotonic) < eff_interval:
                need_fetch = False
            elif force and self._last_force_monotonic > 0 and (now_mono - self._last_force_monotonic) < FORCE_CHECK_COOLDOWN_SEC:
                need_fetch = False
            else:
                need_fetch = True
            cached_etag = (
                self._last_etag
                if (
                    self._last_etag
                    and self._last_etag_repo == repo
                    and self._cache.get("latest_version")
                    and not self._cache.get("error")
                )
                else ""
            )

        if not need_fetch:
            return self.get_snapshot(auto_update_enabled=auto_update_enabled, check_interval_sec=eff_interval)

        err_msg = ""
        info = None
        try:
            info = self._fetch_latest_release(repo, cached_etag=cached_etag)
        except Exception as exc:
            err_msg = f"检查远端版本失败：{exc}"

        with self._lock:
            self._last_check_monotonic = time.monotonic()
            if force:
                self._last_force_monotonic = self._last_check_monotonic
            self._cache["enabled"] = True
            self._cache["repo"] = repo
            self._cache["current_version"] = self.current_version
            self._cache["checked_at"] = _now_str()
            if info:
                new_etag = str(info.pop("_etag", "") or "")
                if info.get("not_modified"):
                    self._cache["error"] = ""
                    if new_etag:
                        self._last_etag = new_etag
                        self._last_etag_repo = repo
                else:
                    self._cache.update(info)
                    self._cache["has_update"] = is_newer_version(info["latest_version"], self.current_version)
                    self._cache["error"] = ""
                    self._last_etag = new_etag
                    self._last_etag_repo = repo if new_etag else ""
            else:
                self._cache["error"] = err_msg

        return self.get_snapshot(auto_update_enabled=auto_update_enabled, check_interval_sec=eff_interval)

    def _set_apply_state(self, **kwargs):
        now_ep = int(time.time())
        with self._lock:
            self._apply_state.update(kwargs)
            if self._apply_state.get("in_progress") or str(self._apply_state.get("stage") or "") == "restarting":
                if not int(self._apply_state.get("started_at") or 0):
                    self._apply_state["started_at"] = now_ep
                self._apply_state["updated_at_epoch"] = now_ep
            else:
                self._apply_state["started_at"] = 0
                self._apply_state["updated_at_epoch"] = 0
            snap = dict(self._apply_state)
        in_prog = bool(snap.get("in_progress"))
        stage = str(snap.get("stage") or "").strip().lower()
        if in_prog or stage == "restarting":
            write_deploying_state(
                self.private_dir,
                stage=stage or "starting",
                source="hot_update",
                from_version=self.current_version,
                target_version=str(snap.get("target_version") or "").strip(),
                message=str(snap.get("message") or "").strip(),
                ttl_sec=DEFAULT_DEPLOYING_TTL_SEC,
                started_at=int(snap.get("started_at") or now_ep),
            )
        elif stage in ("failed", "requires_rebuild", "done", "idle"):
            clear_deploying_state(self.private_dir)

    def _run_apply_job(self, repo, target_tag, target_version, tarball_url, upgrade_cmd):
        tmp_dir = Path(tempfile.mkdtemp(prefix="colab-console-update-"))
        try:
            self._set_apply_state(
                in_progress=True,
                stage="downloading",
                message=f"正在从 GitHub 下载 v{target_version} 更新包…",
                target_version=target_version,
                requires_rebuild=False,
                upgrade_cmd=upgrade_cmd,
                error="",
            )
            self._log(f"开始在线更新：v{self.current_version} -> v{target_version}（{repo}@{target_tag}）")
            tar_path = tmp_dir / "release.tar.gz"
            size_bytes = _download_tarball(
                tarball_url,
                repo=repo,
                user_agent=f"colab-gpu-console/{self.current_version}",
                dest_path=tar_path,
            )

            self._set_apply_state(
                stage="extracting",
                message=f"已下载 {size_bytes // 1024} KiB，正在执行安全校验与解压…",
            )
            stage_dir = tmp_dir / "stage"
            extracted_files = safe_extract_managed_tarball(tar_path, stage_dir)

            # 检测 requirements.txt 是否变更（避免缺第三方包导致热重启失败）
            old_req_file = self.root_dir / "requirements.txt"
            new_req_file = stage_dir / "requirements.txt"
            if new_req_file.is_file() and old_req_file.is_file():
                old_req = _normalize_requirements_text(old_req_file.read_text(encoding="utf-8", errors="ignore"))
                new_req = _normalize_requirements_text(new_req_file.read_text(encoding="utf-8", errors="ignore"))
                if old_req != new_req:
                    msg = f"新版本 v{target_version} 包含 Python 依赖变更（requirements.txt 已更新），请执行宿主机命令重建环境：{upgrade_cmd}"
                    self._log(msg)
                    self._set_apply_state(
                        in_progress=False,
                        stage="requires_rebuild",
                        message=msg,
                        requires_rebuild=True,
                        upgrade_cmd=upgrade_cmd,
                        error=msg,
                    )
                    return

            self._set_apply_state(
                stage="verifying",
                message=f"正在对 {len(extracted_files)} 个更新文件执行语法预检…",
            )
            _verify_staged_code(stage_dir, extracted_files)

            self._set_apply_state(
                stage="applying",
                message="语法预检通过，正在备份旧版并原子替换代码…",
            )
            backup_dir = _apply_staged_with_rollback(
                self.root_dir,
                self.private_dir,
                stage_dir,
                extracted_files,
                self.current_version,
            )
            self._save_persisted_state(self.current_version, target_version, backup_dir)
            self._log(f"代码已成功更新至 v{target_version}（旧版备份于 {backup_dir}），即将执行保留 GPU 的原地热重启")

            self._set_apply_state(
                in_progress=True,
                stage="restarting",
                message=f"已更新至 v{target_version}，正在原地热重启控制台（运行中的 GPU 实例保持不释放）…",
                backup_dir=backup_dir,
                updated_at=_now_str(),
                error="",
            )
            if callable(self._restart_callback):
                self._restart_callback(target_version)
            else:
                self._set_apply_state(
                    in_progress=False,
                    stage="done",
                    message=f"已更新至 v{target_version}，请手动重启服务生效。",
                )
        except Exception as exc:
            err = f"在线更新失败：{exc}"
            self._log(err)
            with self._lock:
                self._last_failed_auto_version = target_version
                self._last_failed_auto_monotonic = time.monotonic()
            self._set_apply_state(
                in_progress=False,
                stage="failed",
                message=err,
                error=err,
            )
        finally:
            shutil.rmtree(tmp_dir, ignore_errors=True)

    def start_update(self, force_check=True, async_run=True, auto_update_enabled=False):
        """发起在线远程更新任务；返回 (ok, status_code, message, snapshot)。"""
        if is_update_check_disabled():
            return False, 403, "当前环境已通过 COLAB_UPDATE_CHECK_DISABLED 禁用在线更新", self.get_snapshot(auto_update_enabled=auto_update_enabled)

        with self._lock:
            if self._apply_state.get("in_progress"):
                return False, 409, "已有在线更新任务正在进行中，请稍候", self.get_snapshot(auto_update_enabled=auto_update_enabled)

        runtime = detect_runtime_environment(self.root_dir)
        if not runtime["can_hot_update"]:
            return False, 400, runtime["block_reason"], self.get_snapshot(auto_update_enabled=auto_update_enabled)

        if force_check or not self._cache.get("checked_at"):
            self.check_for_updates(force=True, auto_update_enabled=auto_update_enabled)

        with self._lock:
            if self._apply_state.get("in_progress"):
                return False, 409, "已有在线更新任务正在进行中，请稍候", self.get_snapshot(auto_update_enabled=auto_update_enabled)
            has_update = bool(self._cache.get("has_update"))
            target_version = str(self._cache.get("latest_version") or "").strip()
            target_tag = str(self._cache.get("latest_tag") or "").strip()
            tarball_url = str(self._cache.get("tarball_url") or "").strip()
            repo = str(self._cache.get("repo") or get_update_repo()).strip()
            check_err = str(self._cache.get("error") or "").strip()
            if check_err and not target_version:
                return False, 502, check_err, self.get_snapshot(auto_update_enabled=auto_update_enabled)
            if not has_update:
                return False, 400, f"当前已是最新版本（v{self.current_version}），无需更新", self.get_snapshot(auto_update_enabled=auto_update_enabled)
            if not tarball_url or not is_trusted_download_url(tarball_url, repo):
                return False, 400, "远端版本缺少受信任的官方下载归档地址", self.get_snapshot(auto_update_enabled=auto_update_enabled)
            now_ep = int(time.time())
            self._apply_state.update({
                "in_progress": True,
                "stage": "starting",
                "message": f"准备更新至 v{target_version}…",
                "target_version": target_version,
                "requires_rebuild": False,
                "upgrade_cmd": runtime["upgrade_cmd"],
                "started_at": now_ep,
                "updated_at_epoch": now_ep,
                "error": "",
            })
        write_deploying_state(
            self.private_dir,
            stage="starting",
            source="hot_update",
            from_version=self.current_version,
            target_version=target_version,
            message=f"准备更新至 v{target_version}…",
            ttl_sec=DEFAULT_DEPLOYING_TTL_SEC,
        )

        if async_run:
            threading.Thread(
                target=self._run_apply_job,
                args=(repo, target_tag, target_version, tarball_url, runtime["upgrade_cmd"]),
                daemon=True,
                name="console-self-updater",
            ).start()
            return True, 202, f"已启动在线更新任务（v{self.current_version} → v{target_version}）", self.get_snapshot(auto_update_enabled=auto_update_enabled)

        self._run_apply_job(repo, target_tag, target_version, tarball_url, runtime["upgrade_cmd"])
        snap = self.get_snapshot(auto_update_enabled=auto_update_enabled)
        st = snap["apply_state"]
        ok = st.get("stage") in ("restarting", "done")
        code = 200 if ok else (409 if st.get("requires_rebuild") else 500)
        return ok, code, st.get("message") or ("更新完成" if ok else "更新失败"), snap

    def maybe_run_auto_update(self, auto_update_enabled, interval_sec=None):
        """后台巡检触发：仅当用户开启自动更新、检测到新版本且系统处于安全空闲态时自动执行。"""
        if not auto_update_enabled or is_update_check_disabled():
            return False
        snap = self.check_for_updates(force=False, auto_update_enabled=True, interval_sec=interval_sec)
        if not snap.get("has_update"):
            return False
        if snap.get("apply_state", {}).get("in_progress") or snap.get("apply_state", {}).get("requires_rebuild"):
            return False
        target_ver = str(snap.get("latest_version") or "").strip()
        with self._lock:
            if (
                target_ver
                and self._last_failed_auto_version == target_ver
                and self._last_failed_auto_monotonic > 0
                and (time.monotonic() - self._last_failed_auto_monotonic) < AUTO_UPDATE_FAIL_COOLDOWN_SEC
            ):
                return False
        if not snap.get("runtime", {}).get("can_hot_update"):
            return False
        if callable(self._can_auto_update_callback):
            try:
                if not self._can_auto_update_callback():
                    return False
            except Exception:
                return False
        ok, _, _, _ = self.start_update(force_check=False, async_run=True, auto_update_enabled=True)
        return ok
