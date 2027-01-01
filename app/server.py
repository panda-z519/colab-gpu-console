#!/usr/bin/env python3
"""Colab 自动化控制台服务（仅依赖 Python 标准库）

提供网页控制台与真实调度脚本的端到端控制、全链路可观测性与安全防护，
支持本机直接运行和 Docker 容器部署。
"""

import atexit
import base64
import configparser
import contextlib
import gzip
try:
    import fcntl
except ImportError:
    fcntl = None
import hashlib
import hmac
import http.client
import http.server
import inspect
import ipaddress
import json
import os
import re
import secrets
import select
import shutil
import signal
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path

_APP_DIR = str(Path(__file__).resolve().parent)
if _APP_DIR not in sys.path:
    sys.path.insert(0, _APP_DIR)

import account_pool  # noqa: E402
import console_auth  # noqa: E402
import gateway  # noqa: E402
import github_star  # noqa: E402
import model_catalog  # noqa: E402
import timing_history  # noqa: E402
import token_usage  # noqa: E402
import updater  # noqa: E402

MAX_MACHINES = account_pool.MAX_MACHINES

APP_VERSION = "6.10.3"
HOST = os.environ.get("COLAB_CONSOLE_HOST", "127.0.0.1")
PORT = int(os.environ.get("COLAB_CONSOLE_PORT", "18888"))
CONSOLE_AUTH_TOKEN = os.environ.get("COLAB_CONSOLE_AUTH_TOKEN", "").strip()
ROOT = Path(__file__).resolve().parent.parent


def _resolve_private_dir():
    raw = (os.environ.get("COLAB_PRIVATE_DIR") or "").strip()
    if raw:
        return Path(raw).expanduser().resolve()
    return ROOT / "private"


def is_dev_test_mode():
    """判断是否处于本地隔离测试模式（COLAB_DEV_TEST_MODE=1 时强制禁热更新、显式标识测试态）。"""
    return (os.environ.get("COLAB_DEV_TEST_MODE") or "").strip().lower() in ("1", "true", "yes", "on")


DEV_TEST_MODE = is_dev_test_mode()
PRIVATE_DIR = _resolve_private_dir()
LOG_DIR = PRIVATE_DIR / "logs"
CONFIG_FILE = PRIVATE_DIR / "console_config.json"
ACTIVE_PLAN_FILE = PRIVATE_DIR / "active-deploy-plan.json"
PAUSE_FILE = PRIVATE_DIR / "daily-window.paused"
PID_FILE = PRIVATE_DIR / "daily-window.pid"
META_FILE = PRIVATE_DIR / "daily-window.meta"
STATUS_FILE = PRIVATE_DIR / "daily-window.status"
WINNER_FILE = PRIVATE_DIR / "acquire-gpu.winner"
STOPPING_FILE = PRIVATE_DIR / "console.stop-requested"
EXPLICIT_STOP_FILE = PRIVATE_DIR / ".explicit-stop-release"
EXPLICIT_STOP_TTL_SECONDS = 120
RESUME_FILE = PRIVATE_DIR / ".resume-on-boot"
RESUME_MAX_AGE_SECONDS = 900
SLOTS_FILE = PRIVATE_DIR / "cluster-slots.json"
HOST_RUNTIME_DIR = Path(os.environ.get("COLAB_HOST_RUNTIME_DIR", "/host-runtime"))
META_PATCH_LOCK = threading.Lock()

GPU_SLUGS = model_catalog.VALID_GPU_IDS
GPU_SLUG_PATTERN = "|".join(re.escape(s) for s in GPU_SLUGS)

MAX_POST_BYTES = 65536
SESSION_NAME_RE = re.compile(r"^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,63}$")
ENDPOINT_ID_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{3,120}$")
_BEARER_SECRET_RE = re.compile(r"\b(Bearer)\s+[^\s\"',}]+", re.I)
_HF_TOKEN_SECRET_RE = re.compile(r"hf_[A-Za-z0-9]{10,}")
_GH_TOKEN_SECRET_RE = re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{10,}|github_pat_[A-Za-z0-9_]{20,})\b")
_GOOGLE_OAUTH_SECRET_RE = re.compile(r"ya29\.[A-Za-z0-9._-]{8,}")
_CGC_PAT_SECRET_RE = re.compile(r"\bcgc_pat_[A-Za-z0-9_-]{8,}\b")
_SK_COLAB_SECRET_RE = re.compile(r"\bsk-colab-[A-Za-z0-9_-]{8,}\b")
_CONSOLE_SID_SECRET_RE = re.compile(r"(\bcolab_console_sid\s*=\s*)[^\s;\"',}]+", re.I)
_SCRYPT_HASH_SECRET_RE = re.compile(r"\bscrypt\$\d+\$\d+\$\d+\$[A-Za-z0-9+/=]+\$[A-Za-z0-9+/=]+")
_PBKDF2_HASH_SECRET_RE = re.compile(r"\bpbkdf2_sha256\$\d+\$[A-Za-z0-9+/=]+\$[A-Za-z0-9+/=]+")
_QUOTED_KV_SECRET_RE = re.compile(
    r"([\"']?(?:api[_-]?key|token|authorization|session_secret|console_pat_hash|secret|password_hash|current_password|new_password|password|colab_console_sid)[\"']?\s*[:=]\s*)([\"'])(?:\\.|(?!\2)[^\\\r\n])*\2",
    re.I,
)
_KV_SECRET_RE = re.compile(
    r"([\"']?(?:api[_-]?key|token|authorization|session_secret|console_pat_hash|secret|password_hash|current_password|new_password|password|colab_console_sid)[\"']?(?:\s*[:=]\s*|\s+)[\"']?)[^\s\"',};]+",
    re.I,
)


def redact_secrets(text):
    """对返回前端或落盘的日志/输出做统一密钥脱敏。"""
    if not text:
        return ""
    s = _BEARER_SECRET_RE.sub(r"\1 ***", str(text))
    s = _HF_TOKEN_SECRET_RE.sub("hf_***", s)
    s = _GH_TOKEN_SECRET_RE.sub("gh_***", s)
    s = _GOOGLE_OAUTH_SECRET_RE.sub("ya29.***", s)
    s = _CGC_PAT_SECRET_RE.sub("cgc_pat_***", s)
    s = _SK_COLAB_SECRET_RE.sub("sk-colab-***", s)
    s = _CONSOLE_SID_SECRET_RE.sub(r"\1***", s)
    s = _SCRYPT_HASH_SECRET_RE.sub("scrypt$***", s)
    s = _PBKDF2_HASH_SECRET_RE.sub("pbkdf2_sha256$***", s)
    s = _QUOTED_KV_SECRET_RE.sub(r"\1\2***\2", s)
    return _KV_SECRET_RE.sub(r"\1***", s)


def _is_non_public_ip(ip_obj):
    if getattr(ip_obj, "ipv4_mapped", None) is not None:
        ip_obj = ip_obj.ipv4_mapped
    return (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """禁止 Webhook 请求跟随 3xx 重定向，防止重定向至内网/云元数据地址绕过 SSRF 防护。"""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, "Webhook redirect blocked for SSRF protection", headers, fp)


def validate_webhook_url(url, resolve_dns=False):
    """校验 Webhook 地址，拦截回环、内网与云元数据地址（防 SSRF）。"""
    u = str(url or "").strip()
    if not u:
        return False, "Webhook 地址不能为空"
    if len(u) > 512:
        return False, "Webhook 地址过长"
    parsed = urllib.parse.urlparse(u)
    if parsed.scheme not in ("http", "https"):
        return False, "仅支持 http:// 或 https:// Webhook 地址"
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        return False, "Webhook 缺少有效主机名"
    if host in ("localhost", "ip6-localhost", "ip6-loopback") or host.endswith((".localhost", ".local", ".internal")):
        return False, "出于防 SSRF 安全策略，禁止向本机或内网域名发送 Webhook"
    try:
        ip_obj = ipaddress.ip_address(host)
        if _is_non_public_ip(ip_obj):
            return False, "出于防 SSRF 安全策略，禁止向回环/内网/云元数据 IP 发送 Webhook"
        return True, ""
    except ValueError:
        pass
    if resolve_dns:
        try:
            infos = socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80), type=socket.SOCK_STREAM)
        except socket.gaierror:
            return False, f"无法解析 Webhook 主机名：{host}"
        if not infos:
            return False, f"Webhook 主机名无可用解析结果：{host}"
        for info in infos:
            addr = info[4][0]
            try:
                if _is_non_public_ip(ipaddress.ip_address(addr)):
                    return False, "Webhook 域名解析到了内网或保留地址，已拒绝发送"
            except ValueError:
                return False, "Webhook 解析地址异常"
    return True, ""

SOURCE_ZH = {
    "window": "调度",
    "acquire": "抢卡",
    "deploy": "部署",
    "keepalive": "保活",
    "host": "宿主机",
    "console": "控制台",
    "system": "系统",
}

TAG_ZH = {
    "RETRY": "重试",
    "START": "启动",
    "STOP": "停止",
    "ACQUIRE": "抢卡",
    "KEEPALIVE": "保活",
    "CACHE": "缓存",
    "HEALTHY": "就绪",
    "PAUSE": "暂停",
    "RESUME": "恢复",
    "CONFIG": "配置",
    "ERROR": "错误",
    "WARN": "告警",
    "INFO": "信息",
    "ACTION": "操作",
    "SYSTEM": "系统",
}

CACHE_STAGE_ZH = {
    "restore": "恢复",
    "unpack": "解压",
    "runtime": "运行环境恢复",
    "weights": "模型权重恢复",
    "drive": "原生云盘",
    "drive_api": "云盘直连下载",
    "hf": "HF 下载",
    "upload": "上传",
}

CACHE_RESULT_ZH = {
    "ok": "成功",
    "hit": "命中缓存",
    "hit_drive": "命中原生 Drive 缓存",
    "hit_drive_api": "命中云盘直连缓存",
    "hit_rclone": "命中 rclone 缓存",
    "downloaded": "下载完成",
    "miss": "未命中缓存",
    "skipped": "已跳过",
}


_KEEPALIVE_USAGE_B64_STRIP_RE = re.compile(r"\s*\busage_b64=[A-Za-z0-9_-]{4,32768}={0,2}")
_POST_RESTART_KA_GRACE_SEC = 45.0
_POST_RESTART_KA_GRACE_UNTIL = 0.0
_POST_RESTART_KA_LOCK = threading.Lock()


def _strip_internal_keepalive_tokens(text):
    """剥离保活日志/状态中仅供后台同步解析的 usage_b64=... 内部编码串，保持面向用户的展示清爽可读。"""
    s = str(text or "")
    if "usage_b64=" not in s:
        return s
    s = _KEEPALIVE_USAGE_B64_STRIP_RE.sub("", s)
    return re.sub(r"\s+([）)])", r"\1", s).strip()


def humanize_log_text(text):
    """将英文 CLI/脚本日志转译为易懂的简体中文提示，同时保留关键状态码与参数。"""
    s = _strip_internal_keepalive_tokens(text).strip()
    if not s:
        return ""

    # 1. 抢卡日志：[g4] OCCUPIED / CIRCUIT_OPEN ... / [a100_std] FAIL (连败 N 次，退避 Xs) ...
    m_occ = re.match(rf"^(?:\[({GPU_SLUG_PATTERN})\]\s+)?OCCUPIED\s+(.*)$", s, re.I)
    if m_occ:
        gpu = (m_occ.group(1) or "").upper()
        prefix = f"{gpu} " if gpu else ""
        return f"{prefix}已自动停止抢卡：{m_occ.group(2).strip()}"

    m_cb = re.match(rf"^(?:\[({GPU_SLUG_PATTERN})\]\s+)?CIRCUIT_OPEN\s+(.*)$", s, re.I)
    if m_cb:
        gpu = (m_cb.group(1) or "").upper()
        prefix = f"{gpu} " if gpu else ""
        return f"{prefix}自动熔断：{m_cb.group(2).strip()}"

    m = re.match(rf"^(?:\[({GPU_SLUG_PATTERN})\]\s+)?FAIL\s+(.*)$", s, re.I)
    if m:
        gpu = (m.group(1) or "").upper()
        prefix = f"{gpu} " if gpu else ""
        detail = m.group(2).strip()
        meta_prefix = ""
        m_meta = re.match(r"^(\(连败\s*\d+\s*次[^)]*\))\s*(.*)$", detail)
        if m_meta:
            meta_prefix = m_meta.group(1) + " "
            detail = m_meta.group(2).strip()
        dl = detail.lower()
        if "no_runtimes" in dl:
            return f"{prefix}{meta_prefix}当前无可用算力（Colab API 返回 NO_RUNTIMES，将按退避策略重试）"
        if "resource_exhausted" in dl or " 429" in dl or "code=429" in dl:
            return f"{prefix}{meta_prefix}触发 Colab API 创建频控（每分钟上限 2 次），将自动退避重试"
        if "project_error" in dl or "permission_denied" in dl:
            return f"{prefix}{meta_prefix}Colab API 项目权限未就绪，请检查 GCP 项目启用状态"
        if "http 503" in dl or "503" in dl:
            return f"{prefix}{meta_prefix}暂不可用（Colab 返回 HTTP 503，可能为该机型无货、区域容量枯竭或临时受限）"
        if any(k in dl for k in ("401", "403", "unauthorized", "credential", "token", "login", "auth")):
            return f"{prefix}{meta_prefix}申请失败：Colab 登录授权可能已过期，请重新执行 colab auth"
        if any(k in dl for k in ("quota", "limit", "usage limit")):
            return f"{prefix}{meta_prefix}申请失败：账号算力配额暂受限"
        if any(k in dl for k in ("_ssl", "ssl", "connection without response", "timed out", "timeout", "connectionerror", "remotedisconnected")):
            return f"{prefix}{meta_prefix}申请遇到网络波动（连接中断或超时）"
        return f"{prefix}{meta_prefix}申请失败（{detail[:260]}）"

    m = re.match(rf"^(?:\[({GPU_SLUG_PATTERN})\]\s+)?READY\s+session=(\S+)(.*)$", s, re.I)
    if m:
        gpu = (m.group(1) or "").upper()
        sess = m.group(2)
        return f"{gpu + ' ' if gpu else ''}抢卡成功，已分配云端会话「{sess}」"

    m = re.match(rf"^\[({GPU_SLUG_PATTERN})\]\s+(.*)$", s, re.I)
    if m:
        gpu = m.group(1).upper()
        rest = m.group(2).strip()
        if rest.startswith("申请中断"):
            return f"{gpu} {rest.replace('colab usage', '算力用量')}"

    # 2. 窗口启动与常驻进程日志中文化
    m = re.match(r"^窗口启动\s+pid=(\d+)\s+结束=(\S+)(?:\s+(\S+))?(.*)$", s)
    if m:
        pid_s, p1, p2, tail = m.group(1), m.group(2), m.group(3) or "", (m.group(4) or "").strip()
        if p1 == "forever" or p2 == "forever":
            end_zh = "不自动停止"
        else:
            day_zh = {"today": "今日", "tomorrow": "次日"}.get(p1, p1)
            end_zh = f"{day_zh} {p2} 自动收盘" if p2 else f"{day_zh} 自动收盘"
        extra = ""
        m_mode = re.search(r"机型=(\S+)", tail)
        if m_mode:
            mode_zh = {"g4": "仅 G4", "a100": "仅 A100", "auto": "G4/A100 双路"}.get(m_mode.group(1), m_mode.group(1))
            extra += f"，目标机型：{mode_zh}"
        m_limit = re.search(r"时长上限=(\d+)s", tail)
        if m_limit and int(m_limit.group(1)) > 0:
            extra += f"，在线上限：{int(m_limit.group(1)) // 60} 分钟"
        return f"调度窗口已启动（进程 {pid_s}，策略：{end_zh}{extra}）"

    m = re.match(r"^常驻进程开始[，,\s]*pid\s+(\d+)$", s)
    if m:
        return f"调度常驻守护已就绪（进程 {m.group(1)}）"

    m = re.match(r"^收到手动收盘[，,\s]*通知常驻进程\s+pid=(\d+)$", s)
    if m:
        return f"收到手动停止指令，正在通知调度进程（{m.group(1)}）优雅收盘"

    # 3. Colab CLI 英文输出
    m = re.match(r"^\[colab\]\s+Stopping session '([^']+)'\.\.\.$", s)
    if m:
        return f"正在通知 Colab 停止并释放会话「{m.group(1)}」…"
    if s == "[colab] Session terminated.":
        return "Colab 会话已成功终止释放"
    m = re.match(r"^\[colab\]\s+Session '([^']+)' not found\.$", s)
    if m:
        return f"云端未找到会话「{m.group(1)}」（可能已释放或被回收）"
    m = re.match(r"^\[colab\]\s+Creating session '([^']+)'\.\.\.$", s)
    if m:
        return f"正在向 Colab 申请创建会话「{m.group(1)}」…"
    m = re.match(r"^\[colab\]\s+Uploaded\s+'[^']+'\s+to\s+'([^']+)'$", s)
    if m:
        return f"已上传配置/脚本到远端 {m.group(1)}"
    if s.startswith("[colab] Upload failed:"):
        return "远端文件上传失败（Colab 节点返回异常，稍后将重试）"
    if s.startswith("[colab] --force: killing stale SSH sessions"):
        return "正在清理残留的远端 SSH 连接…"
    if s.startswith("[colab] Pruned "):
        return "已自动清理失效的本地会话记录"

    # 4. 缓存恢复结构化日志
    m = re.match(r"^(?:DEPLOYING\s+\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\s+)?CACHE\s+stage=(\S+)\s+asset=(\S+)\s+result=(\S+)\s+seconds=([0-9.]+)$", s)
    if m:
        st, asset, res, secs = m.group(1), m.group(2), m.group(3), m.group(4)
        st_zh = CACHE_STAGE_ZH.get(st, st)
        if res.startswith("fallback"):
            res_zh = "未命中，已回退备用源"
        else:
            res_zh = CACHE_RESULT_ZH.get(res, res)
        return f"缓存{st_zh}（{asset}）：{res_zh}，耗时 {secs} 秒"

    # 5. 保活日志去英文状态头
    m = re.match(r"^(START|ALIVE|GONE|UNKNOWN)\s+(.*)$", s)
    if m:
        kind, body = m.group(1), m.group(2).strip()
        if kind == "START":
            return body if body else "独立保活巡检已启动"
        if kind == "ALIVE":
            return body if body else "保活只读巡检在线"
        if kind == "GONE":
            return body if body else "检测到云端会话已下线"
        return body if body else "云端会话状态暂未确认"

    # 6. 远端守护循环心跳：05:14:57 serve True frpc True ...
    if re.search(r"\bserve\s+(True|False)\s+frpc\s+(True|False)\b", s):
        pairs = re.findall(r"serve\s+(True|False)\s+frpc\s+(True|False)", s)
        serve_ok, frpc_ok = pairs[-1]
        return f"远端守护巡检：推理引擎{'在线' if serve_ok == 'True' else '离线'}，frp 隧道{'在线' if frpc_ok == 'True' else '离线'}"

    # 7. 其他常见第三方英文提示
    if "rclone's shared Google Drive client_id" in s:
        return "提示：rclone 当前使用公共 Google Drive 客户端标识（属常规提示，不影响拉取缓存）"
    if s.startswith("TIMEOUT"):
        return s.replace("TIMEOUT", "等待超时", 1)
    if s.startswith("DEPLOYING "):
        return re.sub(r"^DEPLOYING\s+\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\s*", "部署进度：", s)
    if "Traceback (most recent call last)" in s:
        return "远端命令抛出异常回溯（Traceback，点击「显示原文」或悬停可看完整栈）"
    if s.startswith(("╭─", "╰─")):
        cleaned = s.strip("╭╰─╮╯ ")
        return cleaned if cleaned else ""
    if s.startswith("│"):
        cleaned = s.strip("│ ").strip()
        return cleaned[:240] if cleaned else ""

    return s

SESSION_CACHE_TTL = 15.0
SESSION_CACHE_LOCK = threading.Lock()
SESSION_CACHE = {
    "checked_monotonic": 0.0,
    "checked_at": "",
    "known": False,
    "items": [],
    "error": "",
    "consecutive_failures": 0,
    "refreshing": False,
}

STOP_LOCK = threading.Lock()
OP_LOCK = threading.Lock()
DIAG_LOCK = threading.Lock()
ACTIVE_OP_STATE = {"kind": ""}

# 性能基础设施：常驻探针线程池、进程内 colab_cli 互斥锁、文件解析缓存与日志轮转锁
PROBE_EXECUTOR = ThreadPoolExecutor(max_workers=8, thread_name_prefix="probe-worker")
_COLAB_CLI_LOCK = threading.Lock()
_FILE_CACHE_LOCK = threading.Lock()
_ENV_KV_CACHE = {}
_CONFIG_FILE_CACHE = {"key": None, "value": None}
_ACQUIRE_METRICS_CACHE = {}
_DEPLOY_SUBSTAGE_CACHE = {}
_DRIVE_CACHE_STATUS_CACHE = {"key": None, "value": None}
_HTML_ASSET_CACHE = {"key": None, "raw": b"", "gzip": b"", "etag": ""}
_API_LOGS_CACHE = {}
_LOG_ROTATE_LOCK = threading.Lock()
_HAS_PROCFS = os.path.isdir("/proc")

# 单飞事件映射，防止冷启动或并发强刷叠加多个外部子进程
_PROBE_EVENTS = {
    "session": None,
    "usage": None,
    "health": None,
    "vps": None,
}

LOG_ROTATE_MAX_BYTES = max(0, int(os.environ.get("COLAB_LOG_MAX_BYTES", str(20 * 1024 * 1024)) or 0))
LOG_ROTATE_KEEP_BYTES = max(256 * 1024, min(4 * 1024 * 1024, (LOG_ROTATE_MAX_BYTES // 10) if LOG_ROTATE_MAX_BYTES else 2 * 1024 * 1024))
GZIP_MIN_BYTES = 1024


def _file_sig(path):
    """获取文件轻量指纹 (mtime_ns, size)；不存在返回 None。"""
    try:
        st = os.stat(path)
        return (st.st_mtime_ns, st.st_size)
    except OSError:
        return None


def _fast_parse_ymdhms_ts(day_str, clock_str):
    """快速将 YYYY-MM-DD + HH:MM:SS 转为本地 Unix 时间戳，比 strptime 快 5~8 倍。"""
    try:
        return int(datetime(
            int(day_str[0:4]),
            int(day_str[5:7]),
            int(day_str[8:10]),
            int(clock_str[0:2]),
            int(clock_str[3:5]),
            int(clock_str[6:8]),
        ).timestamp())
    except (ValueError, IndexError, OverflowError):
        return 0


def _clone_config_dict(cfg):
    cloned = dict(cfg)
    if isinstance(cfg.get("gpuPool"), list):
        cloned["gpuPool"] = list(cfg["gpuPool"])
    sm = cfg.get("selectedModel")
    if isinstance(sm, dict):
        cloned["selectedModel"] = model_catalog._clone_model_dict(sm)
    ms = cfg.get("machines")
    if isinstance(ms, list):
        cloned_ms = []
        for item in ms:
            if not isinstance(item, dict):
                continue
            ci = dict(item)
            if isinstance(item.get("gpuPool"), list):
                ci["gpuPool"] = list(item["gpuPool"])
            m_sm = item.get("selectedModel")
            if isinstance(m_sm, dict):
                ci["selectedModel"] = model_catalog._clone_model_dict(m_sm)
            cloned_ms.append(ci)
        cloned["machines"] = cloned_ms
    return cloned


def rotate_log_if_needed(path, max_bytes=None, keep_bytes=None):
    """日志超限时原地截断保留末尾内容，保持 inode 不变，兼容外部 bash O_APPEND 持续追加。"""
    limit = LOG_ROTATE_MAX_BYTES if max_bytes is None else int(max_bytes)
    if limit <= 0:
        return False
    keep = LOG_ROTATE_KEEP_BYTES if keep_bytes is None else max(4096, int(keep_bytes))
    keep = min(keep, max(4096, limit // 2))
    p = Path(path)
    try:
        if p.is_symlink() or not p.is_file():
            return False
        size = p.stat().st_size
        if size <= limit:
            return False
    except OSError:
        return False
    with _LOG_ROTATE_LOCK:
        try:
            if p.is_symlink() or not p.is_file():
                return False
            size = p.stat().st_size
            if size <= limit:
                return False
            with open(p, "r+b") as f:
                f.seek(max(0, size - keep), os.SEEK_SET)
                tail = f.read()
                if b"\n" in tail:
                    tail = tail.split(b"\n", 1)[1]
                f.seek(0, os.SEEK_SET)
                f.write(tail)
                f.truncate(len(tail))
            return True
        except OSError:
            return False


def rotate_all_logs():
    """低频巡检 LOG_DIR 下全部日志，防止长期挂机导致磁盘与查询开销线性膨胀。"""
    if LOG_ROTATE_MAX_BYTES <= 0 or not LOG_DIR.is_dir():
        return 0
    rotated = 0
    try:
        for lf in LOG_DIR.glob("*.log"):
            if rotate_log_if_needed(lf):
                rotated += 1
    except OSError:
        pass
    return rotated


def _get_drive_scan(force=False, nonblocking=True):
    """统一调用 Drive 扫描入口：非强刷默认非阻塞读缓存，同时 100% 兼容测试 mock。"""
    fn = model_catalog.scan_drive_files
    if nonblocking and not force:
        try:
            sig = inspect.signature(fn)
            if "nonblocking" in sig.parameters:
                return fn(PRIVATE_DIR, force=False, nonblocking=True)
        except (TypeError, ValueError):
            pass
    return fn(PRIVATE_DIR, force=force)


def _build_drive_catalog(force=False, nonblocking=True):
    """统一调用 Drive 模型目录构建：非强刷默认非阻塞，兼容测试 mock。"""
    fn = model_catalog.build_drive_models_catalog
    if nonblocking and not force:
        try:
            sig = inspect.signature(fn)
            if "nonblocking" in sig.parameters:
                return fn(PRIVATE_DIR, force=False, nonblocking=True)
        except (TypeError, ValueError):
            pass
    return fn(PRIVATE_DIR, force=force)

USAGE_CACHE_TTL = 45.0
USAGE_CACHE_LOCK = threading.Lock()
USAGE_CACHE = {
    "checked_monotonic": 0.0,
    "checked_at": "",
    "known": False,
    "balance": None,
    "rate": None,
    "assignments": None,
    "error": "",
    "consecutive_failures": 0,
    "refreshing": False,
}

HEALTH_CACHE_TTL = 15.0
HEALTH_CACHE_LOCK = threading.Lock()
HEALTH_CACHE = {
    "checked_monotonic": 0.0,
    "checked_at": "",
    "known": False,
    "ok": False,
    "code": None,
    "url": "",
    "error": "",
    "refreshing": False,
}

VPS_CACHE_TTL = 30.0
VPS_CACHE_LOCK = threading.Lock()
VPS_CACHE = {
    "checked_monotonic": 0.0,
    "checked_at": "",
    "known": False,
    "ok": False,
    "host": "",
    "port": 7000,
    "latency_ms": None,
    "error": "",
    "refreshing": False,
}

NOTIFY_LOCK = threading.Lock()
NOTIFY_STATE = {
    "initialized": False,
    "has_machine": False,
    "public_ok": False,
    "circuit_open": False,
    "session": "",
}

DEFAULT_CONFIG = {
    "mode": "both",
    "gpuPool": ["g4", "a100"],
    "targetMachines": 1,
    "machines": [],
    "selectedModel": None,
    "driveModelsDir": "",
    "autoCacheDrive": True,
    "retryWait": 90,
    "maxRetryWait": 600,
    "circuitBreaker": 20,
    "reapply": True,
    "reapplyOnDeployRecycle": True,
    "autoStartEnabled": False,
    "autoStartHour": "09",
    "autoStartMinute": "00",
    "interval": 120,
    "keepaliveMode": "dual",
    "keepaliveTorchEnabled": True,
    "keepaliveTorchInterval": 300,
    "stopMode": "at",
    "stopDay": "today",
    "stopHour": "20",
    "stopMinute": "00",
    "stopDuration": 120,
    "maxConsumedCu": 0.0,
    "minRemainingCu": 0.0,
    "accountPolicies": {},
    "historyRetention": {
        "retentionDays": timing_history.DEFAULT_RETENTION_DAYS,
        "maxRecords": timing_history.DEFAULT_MAX_RECORDS,
        "autoPrune": True,
    },
    "injectStreamUsage": True,
    "stripInjectedUsage": True,
    "browserNotify": False,
    "webhookUrl": "",
    "autoUpdate": False,
    "updateCheckIntervalSec": 1800,
}


def clamp_int(value, low, high, fallback):
    try:
        num = int(float(value))
    except (TypeError, ValueError):
        return fallback
    return max(low, min(high, num))


def clamp_float(value, low, high, fallback, ndigits=2):
    try:
        num = float(value)
    except (TypeError, ValueError):
        return float(fallback)
    if not (num == num) or num in (float("inf"), float("-inf")):
        return float(fallback)
    return round(max(low, min(high, num)), ndigits)


def _derive_mode_from_pool(pool):
    if pool == ["g4"]:
        return "g4"
    if pool == ["a100"]:
        return "a100"
    if set(pool) == {"g4", "a100"}:
        return "both"
    return "custom"


def _validate_submitted_slot_model(row):
    if isinstance(row, dict) and not row.get("keepaliveOnly") and row.get("selectedModel") is not None:
        model_catalog.validate_raw_model_structure(row["selectedModel"])


def _validate_submitted_models(patch):
    """在首台覆盖顶层模型、宽松清洗参数前，检查请求中实际用于部署的模型。"""
    if not isinstance(patch, dict):
        return
    if patch.get("selectedModel") is not None:
        model_catalog.validate_raw_model_structure(patch["selectedModel"])
    rows = patch.get("machines")
    if isinstance(rows, list):
        for row in rows:
            _validate_submitted_slot_model(row)


def normalize_config(raw, *, migrate_legacy_llama_strings=False):
    """规范化策略配置：兼容历史 mode 字段与 v5.0 多机型池/模型/Drive 回传配置。"""
    src = raw if isinstance(raw, dict) else {}

    raw_pool = src.get("gpuPool")
    raw_mode = str(src.get("mode", "") or "").lower()

    gpu_pool = []
    if isinstance(raw_pool, list) and raw_pool:
        seen = set()
        for item in raw_pool:
            gid = str(item or "").strip().lower()
            if gid == "a100_hm":
                gid = "a100"
            if gid in model_catalog.GPU_BY_ID and gid not in seen:
                seen.add(gid)
                gpu_pool.append(gid)
    elif isinstance(raw_pool, str) and raw_pool.strip():
        seen = set()
        for item in raw_pool.split(","):
            gid = item.strip().lower()
            if gid == "a100_hm":
                gid = "a100"
            if gid in model_catalog.GPU_BY_ID and gid not in seen:
                seen.add(gid)
                gpu_pool.append(gid)

    if not gpu_pool:
        if raw_mode == "g4":
            gpu_pool = ["g4"]
        elif raw_mode == "a100":
            gpu_pool = ["a100"]
        else:
            gpu_pool = ["g4", "a100"]

    if raw_mode in ("both", "g4", "a100") and "gpuPool" not in src:
        mode = raw_mode
    else:
        mode = _derive_mode_from_pool(gpu_pool)

    # 全新部署保持干净初始态：未显式选择模型时为 None，不再强制预选私有内置模型
    raw_model = src.get("selectedModel")
    if isinstance(raw_model, dict) and raw_model:
        selected_model = model_catalog.normalize_selected_model(
            raw_model, migrate_legacy_llama_strings=migrate_legacy_llama_strings
        )
    else:
        selected_model = None
    drive_models_dir = model_catalog.sanitize_drive_models_dir(src.get("driveModelsDir"))

    stop_mode = str(src.get("stopMode", DEFAULT_CONFIG["stopMode"])).lower()
    if stop_mode == "manual":
        stop_mode = "forever"
    if stop_mode not in ("at", "duration", "forever"):
        stop_mode = DEFAULT_CONFIG["stopMode"]

    stop_day = str(src.get("stopDay", DEFAULT_CONFIG["stopDay"])).lower()
    if stop_day not in ("today", "tomorrow"):
        stop_day = "today"

    stop_hour = str(clamp_int(src.get("stopHour", 20), 0, 23, 20)).zfill(2)
    stop_minute = str(clamp_int(src.get("stopMinute", 0), 0, 59, 0)).zfill(2)
    auto_start_hour = str(clamp_int(src.get("autoStartHour", 9), 0, 23, 9)).zfill(2)
    auto_start_minute = str(clamp_int(src.get("autoStartMinute", 0), 0, 59, 0)).zfill(2)

    webhook = str(src.get("webhookUrl", "") or "").strip()
    if webhook:
        if len(webhook) > 512:
            webhook = webhook[:512]
        ok_wh, _ = validate_webhook_url(webhook, resolve_dns=False)
        if not ok_wh:
            webhook = ""

    retry_wait = clamp_int(src.get("retryWait", 90), 5, 600, 90)
    max_retry_wait = clamp_int(src.get("maxRetryWait", 600), max(retry_wait, 30), 1800, max(retry_wait, 600))
    circuit_breaker = clamp_int(src.get("circuitBreaker", 20), 0, 200, 20)
    target_machines = clamp_int(src.get("targetMachines", 1), 1, MAX_MACHINES, 1)
    keepalive_mode = str(src.get("keepaliveMode", "dual") or "dual").strip().lower()
    if keepalive_mode not in ("dual", "readonly"):
        keepalive_mode = "dual"
    keepalive_torch_interval = clamp_int(src.get("keepaliveTorchInterval", 300), 60, 1800, 300)

    # 异构多机清单规范化（最多 5 台，硬限制 1 个账号 1 台机器，每台可独立配置账号、机型池、模型与仅保活模式）
    raw_machines = src.get("machines")
    machines = []
    if isinstance(raw_machines, list) and raw_machines:
        for idx, item in enumerate(raw_machines[:MAX_MACHINES], start=1):
            if not isinstance(item, dict):
                continue
            m_pool = []
            seen_mp = set()
            r_mp = item.get("gpuPool")
            if isinstance(r_mp, list):
                for g in r_mp:
                    gid = str(g or "").strip().lower()
                    if gid == "a100_hm":
                        gid = "a100"
                    if gid in model_catalog.GPU_BY_ID and gid not in seen_mp:
                        seen_mp.add(gid)
                        m_pool.append(gid)
            if not m_pool:
                m_pool = list(gpu_pool) or ["g4"]
            m_ka_only = bool(item.get("keepaliveOnly", False))
            r_mod = None if m_ka_only else item.get("selectedModel")
            m_model = model_catalog.normalize_selected_model(
                r_mod, migrate_legacy_llama_strings=migrate_legacy_llama_strings
            ) if isinstance(r_mod, dict) and r_mod else None
            m_label = str(item.get("label") or f"机器 #{idx}").strip()[:32] or f"机器 #{idx}"
            m_auto_cache = bool(item.get("autoCacheDrive", src.get("autoCacheDrive", True)))
            m_account_id = account_pool.normalize_account_id(item.get("accountId"))
            machines.append({
                "slot_id": idx,
                "label": m_label,
                "accountId": m_account_id,
                "gpuPool": m_pool,
                "selectedModel": m_model,
                "keepaliveOnly": m_ka_only,
                "autoCacheDrive": m_auto_cache,
            })

    if machines:
        target_machines = len(machines)
        # 顶层字段与首台机器保持向后兼容同步
        gpu_pool = list(machines[0]["gpuPool"])
        mode = _derive_mode_from_pool(gpu_pool)
        if not machines[0]["keepaliveOnly"] and machines[0]["selectedModel"] is not None:
            selected_model = machines[0]["selectedModel"]
        elif len(machines) == 1 and machines[0]["keepaliveOnly"]:
            selected_model = None

    raw_upd_iv = src.get("updateCheckIntervalSec", DEFAULT_CONFIG["updateCheckIntervalSec"])
    try:
        upd_iv = int(float(raw_upd_iv))
    except (TypeError, ValueError):
        upd_iv = DEFAULT_CONFIG["updateCheckIntervalSec"]
    upd_iv = 0 if upd_iv <= 0 else max(300, min(upd_iv, 7 * 86400))

    # 按账号独立策略（CU 止损 + 每日定时开抢，未配置或 inherit 自动继承全局基准，100% 兼容老配置）
    raw_acct_pols = src.get("accountPolicies")
    acct_policies = {}
    if isinstance(raw_acct_pols, dict):
        for raw_aid, raw_pol in list(raw_acct_pols.items())[: account_pool.MAX_ACCOUNTS + 4]:
            aid_clean, ok_aid = account_pool.parse_account_id(raw_aid, default="")
            if not ok_aid or not aid_clean or not isinstance(raw_pol, dict):
                continue
            cu_mode = str(raw_pol.get("cuMode", "inherit") or "inherit").strip().lower()
            if cu_mode not in ("inherit", "custom", "off"):
                cu_mode = "inherit"
            as_mode = str(raw_pol.get("autoStartMode", "inherit") or "inherit").strip().lower()
            if as_mode not in ("inherit", "custom", "off"):
                as_mode = "inherit"
            acct_policies[aid_clean] = {
                "cuMode": cu_mode,
                "maxConsumedCu": clamp_float(raw_pol.get("maxConsumedCu", 0.0), 0.0, 10000.0, 0.0),
                "minRemainingCu": clamp_float(raw_pol.get("minRemainingCu", 0.0), 0.0, 10000.0, 0.0),
                "autoStartMode": as_mode,
                "autoStartHour": str(clamp_int(raw_pol.get("autoStartHour", auto_start_hour), 0, 23, int(auto_start_hour))).zfill(2),
                "autoStartMinute": str(clamp_int(raw_pol.get("autoStartMinute", auto_start_minute), 0, 59, int(auto_start_minute))).zfill(2),
            }

    return {
        "mode": mode,
        "gpuPool": gpu_pool,
        "targetMachines": target_machines,
        "machines": machines,
        "selectedModel": selected_model,
        "driveModelsDir": drive_models_dir,
        "autoCacheDrive": bool(src.get("autoCacheDrive", True)),
        "retryWait": retry_wait,
        "maxRetryWait": max_retry_wait,
        "circuitBreaker": circuit_breaker,
        "reapply": bool(src.get("reapply", True)),
        "reapplyOnDeployRecycle": bool(src.get("reapplyOnDeployRecycle", True)),
        "autoStartEnabled": bool(src.get("autoStartEnabled", False)),
        "autoStartHour": auto_start_hour,
        "autoStartMinute": auto_start_minute,
        "interval": clamp_int(src.get("interval", 120), 10, 1800, 120),
        "keepaliveMode": keepalive_mode,
        "keepaliveTorchEnabled": bool(src.get("keepaliveTorchEnabled", True)),
        "keepaliveTorchInterval": keepalive_torch_interval,
        "stopMode": stop_mode,
        "stopDay": stop_day,
        "stopHour": stop_hour,
        "stopMinute": stop_minute,
        "stopDuration": clamp_int(src.get("stopDuration", 120), 10, 1440, 120),
        "maxConsumedCu": clamp_float(src.get("maxConsumedCu", 0.0), 0.0, 10000.0, 0.0),
        "minRemainingCu": clamp_float(src.get("minRemainingCu", 0.0), 0.0, 10000.0, 0.0),
        "accountPolicies": acct_policies,
        "historyRetention": timing_history.normalize_retention_config(src.get("historyRetention")),
        "injectStreamUsage": bool(src.get("injectStreamUsage", True)),
        "stripInjectedUsage": bool(src.get("stripInjectedUsage", True)),
        "browserNotify": bool(src.get("browserNotify", False)),
        "webhookUrl": webhook,
        "autoUpdate": bool(src.get("autoUpdate", False)),
        "updateCheckIntervalSec": upd_iv,
    }


def resolve_account_cu_policy(cfg, account_id="default"):
    """解析指定账号实际生效的 CU 止损策略（支持 custom 独立覆盖 / off 单独关闭 / inherit 继承全局）。"""
    c = cfg if isinstance(cfg, dict) else {}
    aid = account_pool.normalize_account_id(account_id)
    global_max = clamp_float(c.get("maxConsumedCu", 0.0), 0.0, 10000.0, 0.0)
    global_min = clamp_float(c.get("minRemainingCu", 0.0), 0.0, 10000.0, 0.0)
    pols = c.get("accountPolicies") if isinstance(c.get("accountPolicies"), dict) else {}
    raw = pols.get(aid) if isinstance(pols.get(aid), dict) else None
    mode = str((raw or {}).get("cuMode") or "inherit").strip().lower()
    if mode == "off":
        return {"mode": "off", "max_consumed_cu": 0.0, "min_remaining_cu": 0.0, "enabled": False}
    if mode == "custom":
        mx = clamp_float((raw or {}).get("maxConsumedCu", 0.0), 0.0, 10000.0, 0.0)
        mn = clamp_float((raw or {}).get("minRemainingCu", 0.0), 0.0, 10000.0, 0.0)
        return {"mode": "custom", "max_consumed_cu": mx, "min_remaining_cu": mn, "enabled": bool(mx > 0 or mn > 0)}
    return {"mode": "inherit", "max_consumed_cu": global_max, "min_remaining_cu": global_min, "enabled": bool(global_max > 0 or global_min > 0)}


def resolve_account_auto_start_policy(cfg, account_id="default"):
    """解析指定账号实际生效的每日定时自动开抢策略（支持 custom 独立时刻 / off 单独关闭 / inherit 继承全局）。"""
    c = cfg if isinstance(cfg, dict) else {}
    aid = account_pool.normalize_account_id(account_id)
    g_en = bool(c.get("autoStartEnabled", False))
    g_h = str(clamp_int(c.get("autoStartHour", 9), 0, 23, 9)).zfill(2)
    g_m = str(clamp_int(c.get("autoStartMinute", 0), 0, 59, 0)).zfill(2)
    pols = c.get("accountPolicies") if isinstance(c.get("accountPolicies"), dict) else {}
    raw = pols.get(aid) if isinstance(pols.get(aid), dict) else None
    mode = str((raw or {}).get("autoStartMode") or "inherit").strip().lower()
    if mode == "off":
        return {"mode": "off", "enabled": False, "hour": g_h, "minute": g_m, "time_text": f"{g_h}:{g_m}"}
    if mode == "custom":
        h = str(clamp_int((raw or {}).get("autoStartHour", g_h), 0, 23, int(g_h))).zfill(2)
        m = str(clamp_int((raw or {}).get("autoStartMinute", g_m), 0, 59, int(g_m))).zfill(2)
        return {"mode": "custom", "enabled": True, "hour": h, "minute": m, "time_text": f"{h}:{m}"}
    return {"mode": "inherit", "enabled": g_en, "hour": g_h, "minute": g_m, "time_text": f"{g_h}:{g_m}"}


_CONFIG_LOCK = threading.RLock()


def load_config():
    with _CONFIG_LOCK:
        sig = _file_sig(CONFIG_FILE)
        if sig is None:
            return _clone_config_dict(DEFAULT_CONFIG)
        cache_key = (str(CONFIG_FILE), sig)
        with _FILE_CACHE_LOCK:
            if _CONFIG_FILE_CACHE["key"] == cache_key and _CONFIG_FILE_CACHE["value"] is not None:
                return _clone_config_dict(_CONFIG_FILE_CACHE["value"])
        try:
            data = json.loads(CONFIG_FILE.read_text(encoding="utf-8"))
            normalized = normalize_config(data, migrate_legacy_llama_strings=True)
            with _FILE_CACHE_LOCK:
                _CONFIG_FILE_CACHE["key"] = cache_key
                _CONFIG_FILE_CACHE["value"] = normalized
            return _clone_config_dict(normalized)
        except Exception:
            return _clone_config_dict(DEFAULT_CONFIG)


def save_config(cfg):
    clean = normalize_config(cfg)
    payload = json.dumps(clean, ensure_ascii=False, indent=2)
    with _CONFIG_LOCK:
        PRIVATE_DIR.mkdir(parents=True, exist_ok=True)
        tmp = CONFIG_FILE.with_name(f".{CONFIG_FILE.name}.tmp.{os.getpid()}.{threading.get_ident()}")
        fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(payload)
                fh.flush()
                try:
                    os.fsync(fh.fileno())
                except OSError:
                    pass
            os.chmod(tmp, 0o600)
            os.replace(tmp, CONFIG_FILE)
            os.chmod(CONFIG_FILE, 0o600)
        except Exception:
            try:
                tmp.unlink(missing_ok=True)
            except OSError:
                pass
            raise
        sig = _file_sig(CONFIG_FILE)
        with _FILE_CACHE_LOCK:
            _CONFIG_FILE_CACHE["key"] = (str(CONFIG_FILE), sig) if sig is not None else None
            _CONFIG_FILE_CACHE["value"] = _clone_config_dict(clean) if sig is not None else None
    return clean


def read_status_line():
    return read_status_file(STATUS_FILE)


def read_status_file(path):
    if not path.exists():
        return ""
    try:
        return path.read_text(encoding="utf-8", errors="ignore").strip()
    except OSError:
        return ""


def read_tail(path, max_bytes=65536):
    """只读取文件末尾若干字节，避免每次轮询加载超大日志。"""
    text, _ = read_tail_with_meta(path, max_bytes=max_bytes)
    return text


def read_tail_with_meta(path, max_bytes=65536):
    """读取文件末尾若干字节并返回 (文本, 是否发生字节截断)；截断时丢弃首段残缺半行。"""
    try:
        with open(path, "rb") as f:
            f.seek(0, os.SEEK_END)
            size = f.tell()
            truncated = size > max_bytes
            if truncated:
                f.seek(max(0, size - max_bytes), os.SEEK_SET)
                data = f.read()
                if b"\n" in data:
                    data = data.split(b"\n", 1)[1]
            else:
                f.seek(0, os.SEEK_SET)
                data = f.read()
        return data.decode("utf-8", errors="ignore"), truncated
    except OSError:
        return "", False


def read_env_kv(path):
    """内部只读解析 env 文件（带 mtime/size 缓存），绝不直接向前端序列化。"""
    sig = _file_sig(path)
    if sig is None:
        return {}
    key = (str(path), sig)
    with _FILE_CACHE_LOCK:
        cached = _ENV_KV_CACHE.get(key)
        if cached is not None:
            return dict(cached)
    result = {}
    try:
        for raw in Path(path).read_text(encoding="utf-8", errors="ignore").splitlines():
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            if line.startswith("export ") and "=" in line[7:]:
                line = line[7:].lstrip()
            k, val = line.split("=", 1)
            k = k.strip()
            val = val.strip().strip('"').strip("'")
            if k:
                result[k] = val
    except OSError:
        return {}
    with _FILE_CACHE_LOCK:
        if len(_ENV_KV_CACHE) > 64:
            _ENV_KV_CACHE.clear()
        _ENV_KV_CACHE[key] = dict(result)
    return result


def parse_status_timestamp(status_line):
    """从状态行中提取 YYYY-MM-DD HH:MM:SS 并转为时间戳。"""
    match = re.search(r"\b(\d{4}-\d{2}-\d{2}) (\d{2}:\d{2}:\d{2})\b", status_line or "")
    if not match:
        return 0
    return _fast_parse_ymdhms_ts(match.group(1), match.group(2))


def load_active_deploy_plan():
    if not ACTIVE_PLAN_FILE.is_file():
        return None
    try:
        data = json.loads(ACTIVE_PLAN_FILE.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except Exception:
        return None


def _canonical_model_identity(model_obj):
    """提取模型真实底层标识，用于区分“同模型多机均衡”与“不同模型意外撞名”。"""
    if not isinstance(model_obj, dict) or not model_obj:
        return None
    repo = str(model_obj.get("repo") or "").strip().lower()
    engine = str(model_obj.get("engine") or "").strip().lower()
    assets = model_obj.get("assets") if isinstance(model_obj.get("assets"), list) else []
    primary_name = ""
    if assets and isinstance(assets[0], dict):
        primary_name = str(assets[0].get("name") or assets[0].get("remote_path") or "").strip().lower()
    if not primary_name:
        primary_name = str(model_obj.get("file") or model_obj.get("id") or "").strip().lower()
    return (repo, primary_name, engine)


def detect_model_id_conflicts(machines):
    """检测多机编排中不同模型共用同一对外 model_id 的冲突（同模型多机允许重名自动负载均衡）。"""
    if not isinstance(machines, list) or len(machines) < 2:
        return []
    buckets = {}
    for idx, m in enumerate(machines[:MAX_MACHINES], start=1):
        if not isinstance(m, dict) or m.get("keepaliveOnly"):
            continue
        mod = m.get("selectedModel")
        if not isinstance(mod, dict) or not mod:
            continue
        mid = str(mod.get("model_id") or "").strip().lower()
        if not mid:
            continue
        label = str(m.get("label") or f"机器 #{idx}").strip() or f"机器 #{idx}"
        ident = _canonical_model_identity(mod)
        buckets.setdefault(mid, []).append((label, str(mod.get("name") or mid), ident))

    warnings = []
    for mid, items in buckets.items():
        distinct_idents = {it[2] for it in items}
        if len(distinct_idents) > 1:
            desc = " / ".join(f"{lbl}（{mname}）" for lbl, mname, _ in items)
            warnings.append(
                f"不同模型共用了相同的对外调用名 model_id「{mid}」：{desc}；网关会随机轮询导致串流，请为不同模型设置不同调用名"
            )
    return warnings


def evaluate_machines_config(
    machines, drive_map, strict=True, verify_remote_hf=False, allow_incomplete_draft=False, defer_model_errors=False
):
    """逐台校验异构多机清单的模型、显卡池及「硬限制 1 账号 1 机器」绑定，返回 (all_valid, errors, normalized_machines)。
    当 allow_incomplete_draft=True（仅草稿保存时）：允许存在尚未选定模型的草稿槽位落盘（仍严格校验账号存在/互斥与已选模型兼容性）。
    当 defer_model_errors=True（带配置补丁开抢时）：单台模型不兼容或 HF 校验失败不下沉为整单失败，交由门禁判该台 pending。
    """
    errors = []
    normalized = []
    accounts_list = account_pool.list_accounts(PRIVATE_DIR)
    accounts_by_id = {a["id"]: a for a in accounts_list}
    used_accounts = {}

    for idx, m in enumerate(machines[:MAX_MACHINES], start=1):
        slot_id_val = clamp_int((m or {}).get("slot_id"), 1, MAX_MACHINES, idx) if isinstance(m, dict) else idx
        label = str(m.get("label") or f"机器 #{slot_id_val}").strip() or f"机器 #{slot_id_val}"
        pool = [g for g in (m.get("gpuPool") or []) if g in model_catalog.GPU_BY_ID]
        ka_only = bool(m.get("keepaliveOnly", False))
        auto_cache = bool(m.get("autoCacheDrive", True))
        raw_acct = str(m.get("accountId") or "").strip().lower()
        acct_id = raw_acct or account_pool.DEFAULT_ACCOUNT_ID
        acct_errs = []

        if acct_id not in accounts_by_id:
            acct_errs.append(f"绑定的 Colab 账号「{acct_id}」不存在或已删除，请重新选择账号")
        elif acct_id in used_accounts:
            prev_label = used_accounts[acct_id]
            acct_name = accounts_by_id[acct_id].get("label") or acct_id
            acct_errs.append(
                f"与 {prev_label} 重复绑定了同一 Colab 账号「{acct_name}」；当前硬限制 1 账号 1 台机器，请在「账号与云盘」新增并绑定另一个 Google 账号"
            )
        else:
            used_accounts[acct_id] = label

        if acct_errs:
            errors.append(f"{label}：{'；'.join(acct_errs)}")

        if not pool:
            row_errs = acct_errs + ["请至少选择 1 张目标显卡"]
            if not allow_incomplete_draft:
                errors.append(f"{label}：请至少选择 1 张目标显卡")
            normalized.append({
                "slot_id": slot_id_val,
                "label": label,
                "accountId": acct_id,
                "gpuPool": [],
                "selectedModel": None if ka_only else m.get("selectedModel"),
                "keepaliveOnly": ka_only,
                "autoCacheDrive": auto_cache,
                "valid": False,
                "draft_incomplete": True,
                "errors": row_errs,
            })
            continue
        if ka_only:
            normalized.append({
                "slot_id": slot_id_val,
                "label": label,
                "accountId": acct_id,
                "gpuPool": pool,
                "selectedModel": None,
                "keepaliveOnly": True,
                "autoCacheDrive": auto_cache,
                "valid": len(acct_errs) == 0,
                "draft_incomplete": False,
                "errors": list(acct_errs),
            })
            continue
        raw_model = m.get("selectedModel")
        if raw_model is None:
            row_errs = acct_errs + ["尚未选择模型"]
            if not allow_incomplete_draft:
                errors.append(f"{label}：尚未选择模型（或开启「仅保活不部署」）")
            normalized.append({
                "slot_id": slot_id_val,
                "label": label,
                "accountId": acct_id,
                "gpuPool": pool,
                "selectedModel": None,
                "keepaliveOnly": False,
                "autoCacheDrive": auto_cache,
                "valid": False,
                "draft_incomplete": True,
                "errors": row_errs,
            })
            continue
        try:
            match = model_catalog.evaluate_strict_match(
                raw_model,
                pool,
                drive_files_by_name=drive_map,
                strict=strict,
                verify_remote_hf=verify_remote_hf,
                hf_token=_resolve_hf_token(),
            )
            m_errs = list(match.get("errors") or [])
        except ValueError as exc:
            if not defer_model_errors:
                raise
            m_errs = [str(exc) or "模型校验未通过"]
            match = {
                "valid": False,
                "errors": m_errs,
                "model": raw_model if isinstance(raw_model, dict) else None,
                "gpu_pool": pool,
            }
        if not match["valid"] and not defer_model_errors:
            errors.append(f"{label}：{'；'.join(m_errs or ['模型与所选显卡不兼容'])}")
        row_errs = acct_errs + m_errs
        model_errs_row = [] if match["valid"] else (m_errs or ["模型与所选显卡不兼容"])
        normalized.append({
            "slot_id": slot_id_val,
            "label": label,
            "accountId": acct_id,
            "gpuPool": list(match.get("gpu_pool") or pool),
            "selectedModel": match.get("model") if match.get("model") is not None else (raw_model if isinstance(raw_model, dict) else None),
            "keepaliveOnly": False,
            "autoCacheDrive": auto_cache,
            "valid": bool(match["valid"]) and len(acct_errs) == 0,
            "draft_incomplete": False,
            "errors": row_errs,
            "model_errors": model_errs_row,
            "match": match,
        })
    return len(errors) == 0, errors, normalized


def _uses_multi_account_or_hetero(cfg_machines):
    """判断是否应走多机/多账号校验与独立槽位编排（含单机绑定非默认账号）。"""
    if not isinstance(cfg_machines, list) or not cfg_machines:
        return False
    if len(cfg_machines) >= 2:
        return True
    return any(
        isinstance(m, dict)
        and (
            bool(m.get("keepaliveOnly"))
            or str(m.get("accountId") or account_pool.DEFAULT_ACCOUNT_ID).strip().lower() != account_pool.DEFAULT_ACCOUNT_ID
        )
        for m in cfg_machines
    )


def _check_account_cloud_occupied(account_id, usage_snap=None, cloud_snap=None, force=False):
    """检查指定 Colab 账号云端是否已存在运行中或未认领机器（受 1 账号 1 机硬限制不可再新开）。"""
    aid, ok = account_pool.parse_account_id(account_id)
    if not ok:
        return False, "", {"count": 0, "has_orphan": False, "items": []}
    u = usage_snap if isinstance(usage_snap, dict) else get_account_usage(aid, force=force)
    c = cloud_snap if isinstance(cloud_snap, dict) else get_account_cloud_sessions(aid, force=force)
    items = c.get("items") if isinstance(c.get("items"), list) else []
    assign_cnt = int(u.get("assignments") or 0) if u.get("known") else 0
    occ_cnt = max(len(items), assign_cnt)
    if occ_cnt <= 0:
        return False, "", {"count": 0, "has_orphan": False, "items": []}
    orphan_eps = [str(x.get("endpoint") or "").strip() for x in items if x.get("orphaned")]
    managed_names = [str(x.get("name") or "").strip() for x in items if not x.get("orphaned") and x.get("name")]
    parts = []
    if orphan_eps:
        parts.append("未认领实例 " + "、".join(e for e in orphan_eps if e))
    if managed_names:
        parts.append("受控实例 " + "、".join(managed_names))
    if not parts:
        parts.append(f"{assign_cnt} 台活跃实例")
    return True, "，".join(parts), {"count": occ_cnt, "has_orphan": bool(orphan_eps) or (assign_cnt > len(managed_names)), "items": items}


def save_active_deploy_plan(cfg):
    """启动时冻结本次运行的模型、机型池（含异构多机清单）与回传配置，运行中改配置绝不污染活跃任务。"""
    drive_scan_plan = model_catalog.scan_drive_files(PRIVATE_DIR, force=False)
    drive_files = drive_scan_plan.get("files") or []
    drive_map = {f["name"]: f for f in drive_files}
    drive_cfgd = _is_drive_configured(drive_scan_plan)
    cfg_machines = cfg.get("machines") if isinstance(cfg.get("machines"), list) else []

    if _uses_multi_account_or_hetero(cfg_machines):
        all_ok, m_errs, norm_machines = evaluate_machines_config(
            cfg_machines, drive_map, strict=True, verify_remote_hf=True
        )
        if not all_ok:
            raise ValueError("；".join(m_errs))
        frozen_machines = []
        union_pool = []
        for idx, nm in enumerate(norm_machines, start=1):
            for g in nm["gpuPool"]:
                if g not in union_pool:
                    union_pool.append(g)
            specs_by_gpu = {}
            eff_cache_m = bool(nm["autoCacheDrive"])
            if not nm["keepaliveOnly"] and nm["selectedModel"]:
                _, eff_cache_m, _ = _resolve_effective_drive_requirement(
                    nm["selectedModel"], nm["autoCacheDrive"], drive_cfgd
                )
                slot_cfg = dict(cfg)
                slot_cfg["gpuPool"] = list(nm["gpuPool"])
                slot_cfg["selectedModel"] = nm["selectedModel"]
                slot_cfg["autoCacheDrive"] = eff_cache_m
                for gid in nm["gpuPool"]:
                    specs_by_gpu[gid] = model_catalog.build_deploy_spec(
                        gid, slot_cfg, drive_files_by_name=drive_map
                    )
            frozen_machines.append({
                "slot_id": idx,
                "label": nm["label"],
                "accountId": nm.get("accountId") or account_pool.DEFAULT_ACCOUNT_ID,
                "gpuPool": list(nm["gpuPool"]),
                "selectedModel": nm["selectedModel"],
                "keepaliveOnly": nm["keepaliveOnly"],
                "autoCacheDrive": eff_cache_m,
                "internalPort": 18100 + idx,
                "specs_by_gpu": specs_by_gpu,
            })
        first_model = next((m["selectedModel"] for m in frozen_machines if m["selectedModel"]), None)
        plan = {
            "schema_version": 2,
            "gpuPool": union_pool or ["g4"],
            "selectedModel": first_model,
            "machines": frozen_machines,
            "autoCacheDrive": any(m["autoCacheDrive"] for m in frozen_machines),
            "frozen_at": datetime.now().isoformat(timespec="seconds"),
        }
    else:
        match = model_catalog.evaluate_strict_match(
            cfg.get("selectedModel"),
            cfg.get("gpuPool"),
            drive_files_by_name=drive_map,
            strict=True,
            verify_remote_hf=True,
            hf_token=_resolve_hf_token(),
        )
        if not match["valid"]:
            raise ValueError("；".join(match["errors"]))
        _, eff_cache_single, _ = _resolve_effective_drive_requirement(
            match["model"], cfg.get("autoCacheDrive", True), drive_cfgd
        )
        plan = {
            "schema_version": 1,
            "gpuPool": list(match["gpu_pool"]),
            "selectedModel": match["model"],
            "autoCacheDrive": eff_cache_single,
            "frozen_at": datetime.now().isoformat(timespec="seconds"),
        }
    PRIVATE_DIR.mkdir(parents=True, exist_ok=True)
    tmp = ACTIVE_PLAN_FILE.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(plan, ensure_ascii=False, indent=2), encoding="utf-8")
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    tmp.replace(ACTIVE_PLAN_FILE)
    return plan


# ===== 统一模型路由网关管理（对外固定单端口 :18080/v1，按 model 字段流式路由） =====
_MODEL_GATEWAY_LOCK = threading.Lock()
_MODEL_GATEWAY = None
_MODEL_GATEWAY_LAST_ERROR = ""
GATEWAY_AUTO_START = os.environ.get("COLAB_DISABLE_GATEWAY", "").strip().lower() not in ("1", "true", "yes")


def _pid_cmdline_matches(pid_val, keywords):
    """核验目标 PID 的命令行是否包含预期关键字，防止 PID 复用误杀无关进程。"""
    if not pid_val or pid_val <= 1:
        return False
    try:
        proc = subprocess.run(
            ["ps", "-o", "command=", "-p", str(pid_val)],
            stdin=subprocess.DEVNULL,
            text=True,
            capture_output=True,
            timeout=1.5,
        )
        cmd = (proc.stdout or "").strip().lower()
        if not cmd:
            return False
        return any(str(k).lower() in cmd for k in keywords)
    except Exception:
        return False


def build_gateway_routes():
    """从独立单槽 status.json、cluster-slots.json 与 active-deploy-plan.json 动态合成统一网关路由表（支持逐台热插拔）。"""
    routes = []
    seen_slots = set()
    active_workers = list_active_slot_workers()
    # 1. 优先读取存活中的独立单槽工作进程（slot-1..5.status.json），跳过已崩溃死进程的残留状态
    for sid in range(1, MAX_MACHINES + 1):
        if sid not in active_workers:
            continue
        st_path = PRIVATE_DIR / f"slot-{sid}.status.json"
        if not st_path.is_file():
            continue
        try:
            s = json.loads(st_path.read_text(encoding="utf-8"))
            if not isinstance(s, dict) or s.get("keepalive_only"):
                continue
            st_val = str(s.get("state") or "stopped")
            if st_val not in ("online", "deploying", "acquiring"):
                continue
            mid = str(s.get("model_id") or "").strip()
            mname = str(s.get("model_name") or mid).strip()
            if not mid and not mname:
                continue
            seen_slots.add(sid)
            s_mod = str(s.get("modality") or "").strip().lower() or model_catalog.classify_filename_modality(mname or mid)
            routes.append({
                "slot_id": sid,
                "label": str(s.get("label") or f"机器 #{sid}"),
                "session": str(s.get("session") or ""),
                "run_id": str(s.get("run_id") or ""),
                "account_id": account_pool.normalize_account_id(s.get("account_id")),
                "gpu": str(s.get("gpu") or s.get("preferred_gpu") or ""),
                "model_id": mid or mname,
                "model_name": mname or mid,
                "modality": s_mod,
                "engine": str(s.get("engine") or ""),
                "max_context": int(s.get("max_context") or 0),
                "aliases": [str(a).strip() for a in (s.get("aliases") or []) if str(a).strip()],
                "host": "127.0.0.1",
                "internal_port": int(s.get("internal_port") or (18100 + sid)),
                "state": st_val,
            })
        except Exception:
            pass
    # 2. 兼容传统多机编排器 cluster-slots.json
    if SLOTS_FILE.is_file():
        try:
            raw = json.loads(SLOTS_FILE.read_text(encoding="utf-8"))
            for s in (raw.get("slots") or []):
                if not isinstance(s, dict) or s.get("keepalive_only"):
                    continue
                sid = int(s.get("slot_id") or 0)
                if sid <= 0 or sid in seen_slots:
                    continue
                port = int(s.get("internal_port") or (18100 + sid))
                mid = str(s.get("model_id") or "").strip()
                mname = str(s.get("model_name") or mid).strip()
                if not mid and not mname:
                    continue
                seen_slots.add(sid)
                s_mod = str(s.get("modality") or "").strip().lower() or model_catalog.classify_filename_modality(mname or mid)
                routes.append({
                    "slot_id": sid,
                    "label": str(s.get("label") or f"机器 #{sid}"),
                    "session": str(s.get("session") or ""),
                    "run_id": str(s.get("run_id") or ""),
                    "account_id": account_pool.normalize_account_id(s.get("account_id")),
                    "gpu": str(s.get("gpu") or s.get("preferred_gpu") or ""),
                    "model_id": mid or mname,
                    "model_name": mname or mid,
                    "modality": s_mod,
                    "engine": str(s.get("engine") or ""),
                    "max_context": int(s.get("max_context") or 0),
                    "aliases": [str(a).strip() for a in (s.get("aliases") or []) if str(a).strip()],
                    "host": "127.0.0.1",
                    "internal_port": port,
                    "state": str(s.get("state") or "stopped"),
                })
        except Exception:
            pass
    if not routes:
        plan = load_active_deploy_plan()
        if isinstance(plan, dict) and isinstance(plan.get("machines"), list):
            for idx, m in enumerate(plan["machines"], start=1):
                if m.get("keepaliveOnly") or idx in seen_slots:
                    continue
                mod = m.get("selectedModel") or {}
                mid = str(mod.get("model_id") or mod.get("id") or "").strip()
                mname = str(mod.get("name") or mid).strip()
                if not mid and not mname:
                    continue
                routes.append({
                    "slot_id": idx,
                    "label": str(m.get("label") or f"机器 #{idx}"),
                    "session": "",
                    "gpu": (m.get("gpuPool") or [""])[0],
                    "model_id": mid or mname,
                    "model_name": mname or mid,
                    "modality": str(mod.get("modality") or "").strip().lower() or model_catalog.classify_filename_modality(mname or mid),
                    "engine": str(mod.get("engine") or ""),
                    "max_context": model_catalog.request_context_limit(mod),
                    "aliases": [str(a).strip() for a in (mod.get("aliases") or []) if str(a).strip()],
                    "host": "127.0.0.1",
                    "internal_port": int(m.get("internalPort") or (18100 + idx)),
                    "state": "planned",
                })
    return routes


# ===== 独立单槽工作进程管理（支持先申请 1 台、再随时单加第 2/3 台，或同时启动 2/3 台） =====
SLOT_OP_LOCK = threading.Lock()


def _is_pid_alive(pid_val):
    if not pid_val or pid_val <= 1:
        return False
    try:
        waited, _ = os.waitpid(pid_val, os.WNOHANG)
        if waited == pid_val:
            return False
    except OSError:
        pass
    try:
        os.kill(pid_val, 0)
        return True
    except PermissionError:
        return True
    except OSError:
        return False


def get_slot_worker_pid(slot_id):
    sid = clamp_int(slot_id, 1, MAX_MACHINES, 0)
    if sid <= 0:
        return None
    pf = PRIVATE_DIR / f"slot-{sid}.pid"
    if not pf.is_file():
        return None
    try:
        pid = int(pf.read_text(encoding="utf-8").strip())
    except (OSError, ValueError):
        return None
    if _is_pid_alive(pid):
        return pid
    try:
        pf.unlink(missing_ok=True)
    except OSError:
        pass
    return None


def list_active_slot_workers():
    active = {}
    for sid in range(1, MAX_MACHINES + 1):
        p = get_slot_worker_pid(sid)
        if p:
            active[sid] = p
    return active


def _configured_slot_ids(cfg):
    """返回当前配置中有效的槽位编号集合（1..MAX_MACHINES）。"""
    cfg = cfg if isinstance(cfg, dict) else {}
    machines = cfg.get("machines")
    if isinstance(machines, list) and machines:
        ids = set()
        for idx, item in enumerate(machines[:MAX_MACHINES], start=1):
            raw_sid = item.get("slot_id", idx) if isinstance(item, dict) else idx
            ids.add(clamp_int(raw_sid, 1, MAX_MACHINES, idx))
        return ids
    n = clamp_int(cfg.get("targetMachines", 1), 1, MAX_MACHINES, 1)
    return set(range(1, n + 1))


def _cleanup_orphan_slot_files(cfg=None, assume_locked=False):
    """缩减机器或删除账号后，安全清理已移出配置且无存活进程的残留槽位文件。"""
    def _do():
        # 在 SLOT_OP_LOCK 内优先重读最新落盘配置（锁序 SLOT_OP_LOCK -> _CONFIG_LOCK），避免锁外过期快照 TOCTOU 误删刚扩容槽位
        effective_cfg = load_config() if CONFIG_FILE.is_file() else cfg
        configured_ids = _configured_slot_ids(effective_cfg)
        active_workers = list_active_slot_workers()
        for sid in range(1, MAX_MACHINES + 1):
            if sid in configured_ids or sid in active_workers:
                continue
            for fname in (f"slot-{sid}.status.json", f"slot-{sid}.plan.json", f"slot-{sid}.paused"):
                try:
                    (PRIVATE_DIR / fname).unlink(missing_ok=True)
                except OSError:
                    pass

    if assume_locked:
        _do()
    else:
        with SLOT_OP_LOCK:
            _do()


def _get_running_slot_account_id(slot_id):
    for fname in (f"slot-{slot_id}.status.json", f"slot-{slot_id}.plan.json"):
        p = PRIVATE_DIR / fname
        if p.is_file():
            try:
                data = json.loads(p.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    aid = str(data.get("account_id") or data.get("accountId") or "").strip().lower()
                    if aid:
                        return aid
            except Exception:
                pass
    return account_pool.DEFAULT_ACCOUNT_ID


def _resolve_slot_config_from_cfg(slot_id, cfg, slot_override=None):
    sid = clamp_int(slot_id, 1, MAX_MACHINES, 1)
    if isinstance(slot_override, dict) and slot_override:
        base = dict(slot_override)
    else:
        ms = cfg.get("machines") if isinstance(cfg.get("machines"), list) else []
        found = next((m for m in ms if int(m.get("slot_id") or 0) == sid), None)
        if found is None and sid - 1 < len(ms):
            found = ms[sid - 1]
        if found is not None:
            base = dict(found)
        else:
            base = {
                "slot_id": sid,
                "label": f"机器 #{sid}",
                "accountId": account_pool.DEFAULT_ACCOUNT_ID,
                "gpuPool": list(cfg.get("gpuPool") or ["g4", "a100"]),
                "selectedModel": cfg.get("selectedModel"),
                "keepaliveOnly": False,
                "autoCacheDrive": bool(cfg.get("autoCacheDrive", True)),
            }
    base["slot_id"] = sid
    base["label"] = str(base.get("label") or f"机器 #{sid}").strip()[:32] or f"机器 #{sid}"
    base["accountId"] = account_pool.normalize_account_id(base.get("accountId"))
    return base


def _compute_stop_window_params(cfg):
    stop_mode = cfg.get("stopMode", "at")
    max_usage_seconds = 0
    end_epoch = 0
    if stop_mode == "at":
        sh = clamp_int(cfg.get("stopHour", 20), 0, 23, 20)
        sm = clamp_int(cfg.get("stopMinute", 0), 0, 59, 0)
        now_dt = datetime.now()
        target_dt = now_dt.replace(hour=sh, minute=sm, second=0, microsecond=0)
        if cfg.get("stopDay") == "tomorrow" or target_dt <= now_dt:
            target_dt = target_dt + timedelta(days=1)
        end_epoch = int(target_dt.timestamp())
    elif stop_mode == "duration":
        mins = clamp_int(cfg.get("stopDuration", 120), 10, 1440, 120)
        max_usage_seconds = mins * 60
    return end_epoch, max_usage_seconds


def start_independent_slot(slot_id, cfg, slot_override=None, request_host="", force_refresh_probes=False):
    """独立启动单个槽位工作进程（按槽位绑定的 Colab 账号沙箱运行，硬限制 1 账号 1 机器）。"""
    sid = clamp_int(slot_id, 1, MAX_MACHINES, 0)
    if sid <= 0:
        return False, f"无效的机器槽位编号（仅支持 1~{MAX_MACHINES}）", 400

    with SLOT_OP_LOCK:
        existing_pid = get_slot_worker_pid(sid)
        if existing_pid:
            return False, f"机器 #{sid} 已在运行中（PID: {existing_pid}），无需重复启动", 409

        legacy_pid, _ = get_running_process()
        if legacy_pid:
            return False, f"传统调度窗口正在运行（PID: {legacy_pid}），请先停止旧调度再改用单台独立申请", 409

        if is_stopping():
            return False, "全局停止仍在收尾，请等待确认完成后再启动", 409

        external = get_external_runtime()
        if external.get("available") and external.get("active"):
            return False, "宿主机调度窗口正在运行，网页启动已锁定，请先在宿主机执行 bash colab.sh stop", 409

        drive_scan = model_catalog.scan_drive_files(PRIVATE_DIR, force=False)
        drive_files = drive_scan.get("files") or []
        drive_map = {f["name"]: f for f in drive_files}

        slot_raw = _resolve_slot_config_from_cfg(sid, cfg, slot_override=slot_override)
        m_ok, m_errs, norm_list = evaluate_machines_config(
            [slot_raw], drive_map, strict=True, verify_remote_hf=bool(slot_override)
        )
        if not m_ok or not norm_list:
            return False, "；".join(m_errs) or f"机器 #{sid} 配置校验未通过", 400
        nm = norm_list[0]
        acct_id = nm.get("accountId") or account_pool.DEFAULT_ACCOUNT_ID
        acct_info = account_pool.get_account(PRIVATE_DIR, acct_id)
        if not acct_info:
            return False, f"{nm['label']} 绑定的 Colab 账号「{acct_id}」不存在，请先在「账号与云盘」新增并授权", 400
        acct_label = acct_info.get("label") or acct_id

        # 硬限制 1 账号 1 机器：禁止两台正在运行的槽位共用同一 Colab 账号
        for other_sid in list_active_slot_workers().keys():
            if other_sid == sid:
                continue
            if _get_running_slot_account_id(other_sid) == acct_id:
                return (
                    False,
                    f"Colab 账号「{acct_label}」正被运行中的机器 #{other_sid} 占用（硬限制 1 账号 1 机器），请为 {nm['label']} 绑定其他 Google 账号",
                    409,
                )

        # 校验该槽位绑定账号自身的 Colab 授权、云端占用、准入阻断与余额（多账号互不影响）
        usage_now = get_account_usage(acct_id, force=bool(force_refresh_probes))
        cloud_now = get_account_cloud_sessions(acct_id, force=bool(force_refresh_probes))
        auth_now = get_auth_health(cloud_now, usage_now)
        if not auth_now.get("ok", True):
            return False, f"账号「{acct_label}」Colab 授权异常：{auth_now.get('msg') or '请先完成该账号 Google 授权登录'}", 400
        occ, occ_detail, occ_info = _check_account_cloud_occupied(acct_id, usage_snap=usage_now, cloud_snap=cloud_now)
        if occ:
            return (
                False,
                f"Colab 账号「{acct_label}」云端已有 {occ_info['count']} 台运行中机器（{occ_detail}），受「1 账号 1 台机器」限制不可继续新开机器；请先接管/释放该实例，或将 {nm['label']} 切换到其他空闲账号",
                409,
            )
        if not usage_now.get("known") or float(usage_now.get("balance") or 0.0) <= 0:
            return False, f"账号「{acct_label}」Colab 算力余额未就绪：{usage_now.get('error') or '余额不足或尚未同步'}", 400
        min_rem_cu = resolve_account_cu_policy(cfg, acct_id)["min_remaining_cu"]
        cur_bal_val = float(usage_now.get("balance") or 0.0)
        if min_rem_cu > 0 and cur_bal_val <= min_rem_cu + 1e-6:
            return False, f"账号「{acct_label}」当前算力余额 {cur_bal_val:.2f} CU 已低于/达到最低剩余保护线 {min_rem_cu:.2f} CU，请调低该账号保护线或充值后再启动", 400
        tok_ok_start = bool(_has_local_colab_token()[1]) if acct_id == account_pool.DEFAULT_ACCOUNT_ID else account_pool.has_account_token(PRIVATE_DIR, acct_id)
        eff_cfg_for_readiness = cfg
        if isinstance(slot_override, dict) and slot_override and isinstance(cfg, dict):
            eff_cfg_for_readiness = dict(cfg)
            cur_ms = list(cfg.get("machines") or []) if isinstance(cfg.get("machines"), list) else []
            merged_slot_entry = {
                "slot_id": sid,
                "label": nm["label"],
                "accountId": acct_id,
                "gpuPool": list(nm["gpuPool"]),
                "selectedModel": nm["selectedModel"],
                "keepaliveOnly": bool(nm["keepaliveOnly"]),
                "autoCacheDrive": bool(nm["autoCacheDrive"]),
            }
            replaced = False
            new_ms = []
            for idx, m_item in enumerate(cur_ms[:MAX_MACHINES], start=1):
                if isinstance(m_item, dict) and clamp_int(m_item.get("slot_id", idx), 1, MAX_MACHINES, idx) == sid:
                    new_ms.append(merged_slot_entry)
                    replaced = True
                else:
                    new_ms.append(m_item)
            if not replaced:
                new_ms.append(merged_slot_entry)
            eff_cfg_for_readiness["machines"] = new_ms
        readiness_now = build_account_readiness(
            acct_id, usage_now, cloud_now, tok_ok_start, cfg=eff_cfg_for_readiness, cloud_occupied=occ, occ_reason=occ_detail
        )
        if readiness_now.get("status") == "checking":
            return False, f"账号「{acct_label}」正在执行准入与纯 CPU 连通性检测，请等待检测完成后再启动", 409
        if readiness_now.get("status") == "blocked" and readiness_now.get("blocker_code"):
            return False, f"账号「{acct_label}」未通过准入检查（{readiness_now.get('blocker_title') or readiness_now.get('blocker_code')}）：{readiness_now.get('blocker_detail') or '请前往账号池处理后重新检测'}", 400

        # 非纯保活槽位按需校验云盘：若用户未配置 Drive 且所选为纯 HF 模型，自动跳过云盘回传直接放行开抢
        effective_auto_cache = bool(nm["autoCacheDrive"])
        if not nm["keepaliveOnly"] and nm["selectedModel"]:
            mod = nm["selectedModel"]
            drive_cfgd = _is_drive_configured(drive_scan)
            need_drive, effective_auto_cache, auto_skipped = _resolve_effective_drive_requirement(
                mod, nm["autoCacheDrive"], drive_cfgd
            )
            if auto_skipped:
                _append_window_log(f"{nm['label']} 未配置 Google Drive，纯 HF 模型自动跳过云盘回传并直接开抢")
            if need_drive and not (drive_scan.get("available") and not drive_scan.get("stale")):
                return False, f"{nm['label']} 需要 Google Drive 云盘（{drive_scan.get('error') or '未连接'}），请先配置云盘或改选 HF 模型并关闭自动回传", 400
            if need_drive and effective_auto_cache:
                fit = model_catalog.evaluate_drive_storage_fit(
                    mod, drive_map, drive_scan.get("quota") or {"known": False}, auto_cache_drive=True
                )
                if fit.get("needed") and not fit.get("sufficient"):
                    return False, f"{nm['label']} 云盘空间不足：{fit.get('reason')}", 400

        specs_by_gpu = {}
        if not nm["keepaliveOnly"] and nm["selectedModel"]:
            slot_cfg_for_spec = dict(cfg)
            slot_cfg_for_spec["gpuPool"] = list(nm["gpuPool"])
            slot_cfg_for_spec["selectedModel"] = nm["selectedModel"]
            slot_cfg_for_spec["autoCacheDrive"] = effective_auto_cache
            for gid in nm["gpuPool"]:
                specs_by_gpu[gid] = model_catalog.build_deploy_spec(
                    gid, slot_cfg_for_spec, drive_files_by_name=drive_map
                )

        end_epoch, max_usage_seconds = _compute_stop_window_params(cfg)
        internal_port = 18100 + sid
        plan_payload = {
            "schema_version": 2,
            "slot_id": sid,
            "label": nm["label"],
            "accountId": acct_id,
            "accountLabel": acct_label,
            "gpuPool": list(nm["gpuPool"]),
            "selectedModel": nm["selectedModel"],
            "keepaliveOnly": nm["keepaliveOnly"],
            "autoCacheDrive": effective_auto_cache,
            "internalPort": internal_port,
            "specs_by_gpu": specs_by_gpu,
            "driveModelsDir": model_catalog._drive_models_dir(PRIVATE_DIR),
            "end_epoch": end_epoch,
            "max_usage_seconds": max_usage_seconds,
            "retryWait": cfg.get("retryWait", 90),
            "maxRetryWait": cfg.get("maxRetryWait", 600),
            "circuitBreaker": cfg.get("circuitBreaker", 20),
            "interval": cfg.get("interval", 120),
            "keepaliveMode": cfg.get("keepaliveMode", "dual"),
            "keepaliveTorchEnabled": cfg.get("keepaliveTorchEnabled", True),
            "keepaliveTorchInterval": cfg.get("keepaliveTorchInterval", 300),
            "reapply": cfg.get("reapply", True),
            "reapplyOnDeployRecycle": cfg.get("reapplyOnDeployRecycle", True),
            "frozen_at": datetime.now().isoformat(timespec="seconds"),
        }

        PRIVATE_DIR.mkdir(parents=True, exist_ok=True)
        plan_path = PRIVATE_DIR / f"slot-{sid}.plan.json"
        tmp_plan = plan_path.with_suffix(".json.tmp")
        tmp_plan.write_text(json.dumps(plan_payload, ensure_ascii=False, indent=2), encoding="utf-8")
        try:
            os.chmod(tmp_plan, 0o600)
        except OSError:
            pass
        tmp_plan.replace(plan_path)

        # 独立单槽默认拉起统一模型路由网关（:18080/v1），确保多账号多台卡全程汇聚单入口 0 断连
        gw_ok, gw_err = ensure_unified_gateway(force_start=True)
        if not gw_ok and gw_err and GATEWAY_AUTO_START:
            ep_now = resolve_endpoint_info(request_host=request_host)
            if ep_now.get("access_mode") == "local_forward":
                _append_window_log(f"警告：统一模型路由网关启动未就绪（{gw_err}）")

        worker_script = ROOT / "scripts" / "ninfer" / "slot_worker.py"
        if not worker_script.is_file():
            return False, "缺少独立槽位工作进程脚本 scripts/ninfer/slot_worker.py", 500

        pause_file = PRIVATE_DIR / f"slot-{sid}.paused"
        pause_file.unlink(missing_ok=True)
        LOG_DIR.mkdir(parents=True, exist_ok=True)
        worker_env = account_pool.build_account_env(PRIVATE_DIR, acct_id, base_env=os.environ.copy())
        try:
            with open(LOG_DIR / "daily-window.log", "a", encoding="utf-8") as lf:
                proc = subprocess.Popen(
                    ["python3", str(worker_script), "--slot", str(sid), "--plan", str(plan_path)],
                    cwd=str(ROOT),
                    env=worker_env,
                    stdin=subprocess.DEVNULL,
                    stdout=lf,
                    stderr=subprocess.STDOUT,
                    start_new_session=True,
                )
        except OSError as exc:
            return False, f"启动 {nm['label']} 工作进程失败：{exc}", 500

        # 写入初始 PID 与状态，确保前端下一拍立即看到「排队抢卡中」
        pid_file = PRIVATE_DIR / f"slot-{sid}.pid"
        pid_file.write_text(str(proc.pid), encoding="utf-8")
        now = int(time.time())
        init_status = {
            "slot_id": sid,
            "pid": proc.pid,
            "label": nm["label"],
            "account_id": acct_id,
            "account_label": acct_label,
            "state": "acquiring",
            "paused": False,
            "session": "",
            "gpu": "",
            "gpu_pool": list(nm["gpuPool"]),
            "preferred_gpu": nm["gpuPool"][0],
            "model_id": "" if nm["keepaliveOnly"] else str((nm["selectedModel"] or {}).get("model_id") or (nm["selectedModel"] or {}).get("id") or ""),
            "model_name": "仅保活（不部署模型）" if nm["keepaliveOnly"] else str((nm["selectedModel"] or {}).get("name") or ""),
            "modality": "" if nm["keepaliveOnly"] else str((nm["selectedModel"] or {}).get("modality") or ""),
            "engine": "" if nm["keepaliveOnly"] else str((nm["selectedModel"] or {}).get("engine") or ""),
            "keepalive_only": nm["keepaliveOnly"],
            "internal_port": internal_port,
            "round": 1,
            "run_started_at": now,
            "acquire_started_at": now,
            "acquired_at": 0,
            "online_since": 0,
            "attempts_round": 0,
            "fail_streak": 0,
            "next_retry_at": 0,
            "last_error": "",
            "quota_cap": False,
            "deploy_log": str(LOG_DIR / f"deploy-slot-{sid}.log"),
            "updated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        }
        (PRIVATE_DIR / f"slot-{sid}.status.json").write_text(
            json.dumps(init_status, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        _clear_cu_guard_alert()
        pool_txt = "/".join(g.upper() for g in nm["gpuPool"])
        target_txt = "仅保活" if nm["keepaliveOnly"] else ((nm["selectedModel"] or {}).get("name") or "模型")
        return True, f"已独立启动 {nm['label']}（账号：{acct_label}，PID {proc.pid}，机型 {pool_txt} → {target_txt}）", 200


def stop_independent_slot(slot_id):
    """仅优雅停止并释放指定单台槽位，绝不影响其他运行中的机器。"""
    sid = clamp_int(slot_id, 1, MAX_MACHINES, 0)
    if sid <= 0:
        return {"ok": False, "msg": "无效的槽位编号"}
    with SLOT_OP_LOCK:
        pid = get_slot_worker_pid(sid)
        st_path = PRIVATE_DIR / f"slot-{sid}.status.json"
        sess_name = ""
        if st_path.is_file():
            try:
                sdata = json.loads(st_path.read_text(encoding="utf-8"))
                sess_name = str(sdata.get("session") or "").strip()
            except Exception:
                sdata = {}
        else:
            sdata = {}

        if pid:
            slot_aid, _aid_ok = account_pool.parse_account_id(sdata.get("account_id"))
            if not _aid_ok:
                slot_aid = account_pool.DEFAULT_ACCOUNT_ID
            force_killed = False
            # 校验 PID 命令行属于 slot_worker（仅当命令行可查询且明确属于其他进程时拒绝误杀）
            can_signal = _pid_cmdline_matches(pid, ("slot_worker.py", "python")) or (not _is_pid_alive(pid))
            if can_signal:
                try:
                    os.killpg(os.getpgid(pid), signal.SIGTERM)
                except OSError:
                    try:
                        os.kill(pid, signal.SIGTERM)
                    except OSError:
                        pass
                # 等待 slot_worker 优雅退出，避免旧进程在 cleanup_session 期间与快速重启的新进程发生 PID/会话竞态
                wait_deadline = time.monotonic() + 4.5
                while time.monotonic() < wait_deadline and _is_pid_alive(pid):
                    time.sleep(0.15)
                if _is_pid_alive(pid) and _pid_cmdline_matches(pid, ("slot_worker.py", "python")):
                    force_killed = True
                    try:
                        os.killpg(os.getpgid(pid), signal.SIGKILL)
                    except OSError:
                        try:
                            os.kill(pid, signal.SIGKILL)
                        except OSError:
                            pass
                    kill_deadline = time.monotonic() + 1.5
                    while time.monotonic() < kill_deadline and _is_pid_alive(pid):
                        time.sleep(0.1)
            (PRIVATE_DIR / f"slot-{sid}.pid").unlink(missing_ok=True)
            (PRIVATE_DIR / f"slot-{sid}.paused").unlink(missing_ok=True)
            if isinstance(sdata, dict):
                sdata["state"] = "stopped"
                sdata["pid"] = 0
                sdata["session"] = ""
                sdata["updated_at"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                try:
                    st_path.write_text(json.dumps(sdata, ensure_ascii=False, indent=2), encoding="utf-8")
                except OSError:
                    pass
            if sess_name and SESSION_NAME_RE.match(sess_name):
                stop_session_keepalive(sess_name, account_id=slot_aid)
                stop_local_forward_pid(sess_name, account_id=slot_aid)
                if force_killed:
                    stop_single_instance(session_name=sess_name, account_id=slot_aid, _skip_slot_stop=True)
            # 释放该槽位后失效对应账号的云端/用量探针缓存，防止紧接着重启被 15s 旧缓存误判 409 占坑
            if slot_aid == account_pool.DEFAULT_ACCOUNT_ID:
                with SESSION_CACHE_LOCK:
                    SESSION_CACHE["checked_monotonic"] = 0.0
                with USAGE_CACHE_LOCK:
                    USAGE_CACHE["checked_monotonic"] = 0.0
            else:
                _invalidate_account_probe_cache(slot_aid)
            # 若已无任何活跃独立槽位且未运行传统多机调度，自动释放统一网关端口，避免切回单机模式 :18080 端口冲突
            if not list_active_slot_workers():
                legacy_pid, _ = get_running_process()
                if not legacy_pid:
                    stop_unified_gateway()
            _append_window_log(f"已触发单台停止：机器 #{sid}（PID {pid}，账号 {slot_aid}），其他槽位不受影响")
            return {"ok": True, "slot_id": sid, "msg": f"已提交停止并释放「机器 #{sid}」，其他机器继续正常运行"}

        if sess_name and SESSION_NAME_RE.match(sess_name):
            slot_aid, _aid_ok = account_pool.parse_account_id(sdata.get("account_id"))
            if not _aid_ok:
                slot_aid = account_pool.DEFAULT_ACCOUNT_ID
            res = stop_single_instance(session_name=sess_name, account_id=slot_aid, _skip_slot_stop=True)
            if isinstance(sdata, dict) and st_path.is_file():
                sdata["state"] = "stopped"
                sdata["session"] = ""
                sdata["updated_at"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                try:
                    st_path.write_text(json.dumps(sdata, ensure_ascii=False, indent=2), encoding="utf-8")
                except OSError:
                    pass
            return res

        if isinstance(sdata, dict) and sdata.get("state") == "blocked" and st_path.is_file():
            if not _reset_slot_blocked_file_unlocked(st_path, sdata):
                return {"ok": False, "slot_id": sid, "msg": f"清除机器 #{sid} 的历史阻断状态失败，请检查磁盘空间或文件权限"}
            return {"ok": True, "slot_id": sid, "msg": f"已清除机器 #{sid} 的历史阻断状态"}

        return {"ok": True, "slot_id": sid, "msg": f"机器 #{sid} 当前未在运行"}


def pause_independent_slot(slot_id, paused=True):
    sid = clamp_int(slot_id, 1, MAX_MACHINES, 0)
    if sid <= 0:
        return {"ok": False, "msg": "无效的槽位编号"}
    pid = get_slot_worker_pid(sid)
    if not pid:
        return {"ok": False, "msg": f"机器 #{sid} 当前未在运行"}
    pf = PRIVATE_DIR / f"slot-{sid}.paused"
    if paused:
        pf.write_text(datetime.now().isoformat(timespec="seconds"), encoding="utf-8")
        return {"ok": True, "slot_id": sid, "paused": True, "msg": f"已暂停「机器 #{sid}」的排队推进（保活不受影响）"}
    pf.unlink(missing_ok=True)
    return {"ok": True, "slot_id": sid, "paused": False, "msg": f"已恢复「机器 #{sid}」的调度推进"}


def stop_all_independent_slots():
    _disarm_all_keepalive_auto_reapply()
    stopped_ids = []
    for sid in range(1, MAX_MACHINES + 1):
        if get_slot_worker_pid(sid):
            stop_independent_slot(sid)
            stopped_ids.append(sid)
    if not list_active_slot_workers():
        stop_unified_gateway()
    return stopped_ids


def _is_drive_configured(drive_scan=None):
    """判断用户是否实际配置了 Google Drive（存在含 [gdrive] 的 rclone.conf 或已实时可用）。"""
    if isinstance(drive_scan, dict) and drive_scan.get("available"):
        return True
    rclone_path = PRIVATE_DIR / "credentials" / "rclone.conf"
    if not rclone_path.is_file():
        return False
    try:
        return "[gdrive]" in rclone_path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return False


def _resolve_effective_drive_requirement(model_obj, requested_auto_cache, drive_configured):
    """统一判定模型是否必须依赖 Google Drive，及是否实际启用回传。

    当用户从未配置 Google Drive 且所选为纯 Hugging Face 模型时，自动跳过后台云盘回传并直接放行开抢，
    避免用户因默认的 autoCacheDrive=True 而被误拦；已配置 Drive 但满盘/故障或所选为云盘模型时保持严格拦截。
    """
    has_model = isinstance(model_obj, dict) and bool(model_obj.get("file") or model_obj.get("assets") or model_obj.get("id"))
    source = str((model_obj or {}).get("source") or "").lower()
    has_repo = bool(str((model_obj or {}).get("repo") or "").strip())
    is_builtin = bool((model_obj or {}).get("builtin"))
    drive_hit = str((model_obj or {}).get("drive_status") or "") == "hit"
    is_pure_hf = has_model and (source == "hf" or has_repo) and not is_builtin and not drive_hit

    if is_pure_hf and not drive_configured:
        return False, False, True
    eff_cache = bool(requested_auto_cache)
    need_drive = eff_cache or (has_model and not is_pure_hf)
    return need_drive, eff_cache, False


_NINFER_ENV_LOCK = threading.Lock()


def _resolve_hf_token_info():
    """按统一优先级读取可选 HF_TOKEN 及其来源：环境变量 → ninfer.env（绝不回传明文给前端）。"""
    tok = os.environ.get("HF_TOKEN", "").strip()
    if tok:
        return tok, "env"
    env_file = PRIVATE_DIR / "credentials" / "ninfer.env"
    if env_file.is_file():
        kv = read_env_kv(env_file)
        if kv.get("HF_TOKEN"):
            return str(kv["HF_TOKEN"]).strip(), "file"
    return "", "none"


def _resolve_hf_token():
    """按统一优先级读取可选 HF_TOKEN：环境变量 → ninfer.env（绝不回传明文给前端）。"""
    tok, _ = _resolve_hf_token_info()
    return tok


def _mask_hf_token(token):
    tok = str(token or "").strip()
    if not tok:
        return ""
    if len(tok) <= 8:
        return "hf_***" if tok.startswith("hf_") else "***"
    return f"{tok[:5]}***{tok[-3:]}"


_CONSOLE_AUTH_LOCK = threading.Lock()
_CONSOLE_AUTH_MANAGERS = {}
_CONSOLE_AUTH_BOOTSTRAPPED = False


def get_console_auth():
    """按当前 PRIVATE_DIR 动态获取并缓存 ConsoleAuthManager（隔离单测补丁 PRIVATE_DIR 时完全隔离）。"""
    pdir = Path(PRIVATE_DIR).expanduser().resolve()
    key = str(pdir)
    with _CONSOLE_AUTH_LOCK:
        mgr = _CONSOLE_AUTH_MANAGERS.get(key)
        if mgr is None:
            if len(_CONSOLE_AUTH_MANAGERS) >= 32:
                _CONSOLE_AUTH_MANAGERS.clear()
            mgr = console_auth.ConsoleAuthManager(pdir)
            _CONSOLE_AUTH_MANAGERS[key] = mgr
        return mgr


def _is_console_login_active():
    """判断当前是否启用控制台内置登录门禁（兼顾生产默认 Fail-Closed 与裸 Handler 历史单测兼容）。"""
    if console_auth.is_auth_disabled_by_env():
        return False
    mgr = get_console_auth()
    if _CONSOLE_AUTH_BOOTSTRAPPED:
        cfg = mgr.ensure_initialized()
        return bool(cfg.get("enabled", True))
    if mgr.has_existing_config_or_env():
        cfg = mgr.ensure_initialized()
        return bool(cfg.get("enabled", True))
    return False


def _summarize_user_agent(ua):
    raw = str(ua or "").strip()
    if not raw:
        return ""
    low = raw.lower()
    if "edg/" in low:
        browser = "Edge"
    elif "chrome/" in low or "crios/" in low:
        browser = "Chrome"
    elif "firefox/" in low or "fxios/" in low:
        browser = "Firefox"
    elif "safari/" in low:
        browser = "Safari"
    elif "curl/" in low:
        browser = "curl"
    else:
        browser = "Client"
    if "mac os" in low or "macintosh" in low:
        os_name = "macOS"
    elif "iphone" in low or "ipad" in low:
        os_name = "iOS"
    elif "android" in low:
        os_name = "Android"
    elif "windows" in low:
        os_name = "Windows"
    elif "linux" in low:
        os_name = "Linux"
    else:
        os_name = ""
    return f"{browser} / {os_name}" if os_name else browser


def _resolve_gateway_api_token_info():
    """按统一优先级读取推理 API_TOKEN 及其来源：env → ninfer.env → api.env → local-api.token → none。"""
    tok = os.environ.get("API_TOKEN", "").strip()
    if tok:
        return {"token": tok, "source": "env", "rotatable": False, "configured": True}
    for env_name in ("ninfer.env", "api.env"):
        env_file = PRIVATE_DIR / "credentials" / env_name
        if env_file.is_file():
            kv = read_env_kv(env_file)
            val = str(kv.get("API_TOKEN") or "").strip()
            if val:
                return {"token": val, "source": env_name, "rotatable": True, "configured": True}
    local_tok = resolve_local_api_token()
    if local_tok:
        return {"token": local_tok, "source": "local-api.token", "rotatable": True, "configured": True}
    return {"token": "", "source": "none", "rotatable": True, "configured": False}


def _resolve_gateway_api_token():
    """按统一优先级读取推理 API_TOKEN：环境变量 → ninfer.env → api.env → local-api.token。"""
    return _resolve_gateway_api_token_info()["token"]


def _sync_running_gateway_api_token():
    """热更新运行中统一网关的推理 API_TOKEN，使网页保存后无需重启即刻生效。"""
    tok = _resolve_gateway_api_token()
    with _MODEL_GATEWAY_LOCK:
        if _MODEL_GATEWAY is not None:
            _MODEL_GATEWAY.api_token = tok


def rotate_gateway_api_token():
    """轮换推理网关 API_TOKEN（环境变量来源只读拒绝 400；文件来源 0600 原子写回并热同步运行中网关）。"""
    with _NINFER_ENV_LOCK:
        info = _resolve_gateway_api_token_info()
        if info["source"] == "env":
            return {
                "ok": False,
                "status": 400,
                "msg": "当前 API_TOKEN 由只读环境变量注入，不支持网页轮换；请在容器或宿主机环境变量中修改后重启服务",
            }
        new_token = console_auth.generate_gateway_api_token()
        src = info["source"]
        cred_dir = PRIVATE_DIR / "credentials"
        if src in ("ninfer.env", "api.env"):
            env_path = cred_dir / src
            raw_lines = []
            if env_path.is_file():
                try:
                    raw_lines = env_path.read_text(encoding="utf-8", errors="ignore").splitlines()
                except OSError:
                    raw_lines = []
            replaced = False
            out_lines = []
            api_line_re = re.compile(r"^(\s*(?:export\s+)?)API_TOKEN\s*=")
            for line in raw_lines:
                m = api_line_re.match(line)
                if m:
                    if not replaced:
                        out_lines.append(f"{m.group(1)}API_TOKEN='{new_token}'")
                        replaced = True
                    # 若历史文件存在重复 API_TOKEN 定义行则一并收口去重
                else:
                    out_lines.append(line)
            if not replaced:
                out_lines.append(f"API_TOKEN='{new_token}'")
            _write_private_file_0600(env_path, "\n".join(out_lines) + "\n")
            target_source = src
        else:
            tok_path = cred_dir / "local-api.token"
            _write_private_file_0600(tok_path, new_token + "\n")
            target_source = "local-api.token"
    _sync_running_gateway_api_token()
    _append_window_log(f"已轮换推理网关 API_TOKEN（来源：{target_source}）并热同步至运行中网关")
    return {
        "ok": True,
        "status": 200,
        "source": target_source,
        "masked_key": console_auth.mask_secret_key(new_token),
        "key": new_token,
        "msg": f"已生成新的推理 API 密钥并写入 {target_source}，网关已热生效",
    }


def _resolve_local_llm_port():
    """读取本机/容器内部推理网关转发端口（默认 18080）。"""
    return int(resolve_endpoint_info().get("local_port") or 18080)


_REMOTE_USAGE_SYNC_LOCK = threading.Lock()
_REMOTE_USAGE_APPLY_LOCK = threading.RLock()
_REMOTE_USAGE_SEEN_B64 = {}
_REMOTE_USAGE_SEEN_ST = {}
_REMOTE_USAGE_STATUS_FILE_SIG = {}
_REMOTE_PROXY_UPGRADE_LOCK = threading.Lock()
_REMOTE_PROXY_UPGRADE_COOLDOWN = {}
_REMOTE_PROXY_UPGRADE_INFLIGHT = set()
_KEEPALIVE_RELOAD_LOCK = threading.Lock()
_KEEPALIVE_RELOAD_COOLDOWN = {}
_KEEPALIVE_RELOAD_INFLIGHT = set()
REMOTE_PROXY_AUTO_UPGRADE_COOLDOWN_SEC = 600.0
KEEPALIVE_AUTO_RELOAD_COOLDOWN_SEC = 180.0


def _resolve_gateway_usage_options():
    """读取 OpenAI 流式透明统计注入与尾块剥离策略。"""
    try:
        cfg = load_config()
    except Exception:
        cfg = DEFAULT_CONFIG
    return {
        "inject_stream_usage": bool(cfg.get("injectStreamUsage", True)),
        "strip_injected_usage": bool(cfg.get("stripInjectedUsage", True)),
    }


def _build_token_usage_retention_cfg(cfg):
    """构造 Token 用量专用保留策略：仅透传 retentionDays/autoPrune，避免被抢占历史的 maxRecords(1000) 压低默认 5000 上限。"""
    hist_ret = timing_history.normalize_retention_config((cfg or {}).get("historyRetention"))
    return {
        "retentionDays": hist_ret["retentionDays"],
        "maxEvents": token_usage.DEFAULT_MAX_EVENTS,
        "autoPrune": hist_ret["autoPrune"],
    }


def _resolve_slot_meta_for_session(session_name, account_id="default"):
    """按 (account_id, session_name) 匹配活跃槽位元数据，补齐 slot_id / run_id / engine / model_id。"""
    sess = str(session_name or "").strip()
    aid = account_pool.normalize_account_id(account_id)
    if not sess:
        return {}
    for sid in range(1, MAX_MACHINES + 1):
        st_path = PRIVATE_DIR / f"slot-{sid}.status.json"
        if not st_path.is_file():
            continue
        try:
            s = json.loads(st_path.read_text(encoding="utf-8"))
        except Exception:
            continue
        if not isinstance(s, dict):
            continue
        s_sess = str(s.get("session") or "").strip()
        s_aid = account_pool.normalize_account_id(s.get("account_id"))
        if s_sess == sess and s_aid == aid:
            return {
                "slot_id": sid,
                "run_id": str(s.get("run_id") or "").strip(),
                "engine": str(s.get("engine") or "").strip(),
                "model_id": str(s.get("model_id") or s.get("model_name") or "").strip(),
                "account_id": aid,
                "session_name": sess,
            }
    if SLOTS_FILE.is_file():
        try:
            raw = json.loads(SLOTS_FILE.read_text(encoding="utf-8"))
            for s in (raw.get("slots") or []):
                if not isinstance(s, dict):
                    continue
                s_sess = str(s.get("session") or "").strip()
                s_aid = account_pool.normalize_account_id(s.get("account_id"))
                if s_sess == sess and s_aid == aid:
                    return {
                        "slot_id": clamp_int(s.get("slot_id"), 1, MAX_MACHINES, 0),
                        "run_id": str(s.get("run_id") or "").strip(),
                        "engine": str(s.get("engine") or "").strip(),
                        "model_id": str(s.get("model_id") or s.get("model_name") or "").strip(),
                        "account_id": aid,
                        "session_name": sess,
                    }
        except Exception:
            pass
    return {"account_id": aid, "session_name": sess}


def _record_gateway_usage_event(event):
    """安全将本地统一网关采集到的单笔脱敏用量写入 SQLite，绝不抛出异常阻断请求转发。"""
    try:
        cfg = load_config()
        ret_cfg = _build_token_usage_retention_cfg(cfg)
        token_usage.record_usage_event(
            event,
            db_path=timing_history.get_db_path(PRIVATE_DIR),
            retention_cfg=ret_cfg,
        )
    except Exception:
        pass


def _prune_cooldown_dict_locked(cooldown_map, now_m, max_size=64, max_age_sec=3600.0):
    """清理过期的冷却时间戳条目并控制上限，防止长期运行字典无限增长。"""
    if len(cooldown_map) < max_size:
        return
    expired = [k for k, ts in cooldown_map.items() if ts <= 0.0 or (now_m - ts) >= max_age_sec]
    for k in expired:
        cooldown_map.pop(k, None)
    if len(cooldown_map) >= max_size:
        oldest = sorted(cooldown_map.items(), key=lambda kv: kv[1])[: max(1, len(cooldown_map) - max_size // 2)]
        for k, _ in oldest:
            cooldown_map.pop(k, None)


def _split_keepalive_scoped_key(ka_key):
    """安全拆分 keepalive 隔离键：仅当 `--` 前缀属于已注册的非默认账号时拆分，防止主账号含 `--` 会话名被误拆并创建孤儿沙箱。"""
    key = str(ka_key or "").strip()
    if not key:
        return None, ""
    if "--" in key:
        aid_cand, sess_cand = key.split("--", 1)
        aid_norm, ok_id = account_pool.parse_account_id(aid_cand)
        if ok_id and aid_norm != account_pool.DEFAULT_ACCOUNT_ID and SESSION_NAME_RE.match(sess_cand):
            try:
                known_non_default = {
                    str(a.get("id") or "").strip().lower()
                    for a in account_pool.list_accounts(PRIVATE_DIR)
                    if isinstance(a, dict) and str(a.get("id") or "").strip().lower() != account_pool.DEFAULT_ACCOUNT_ID
                }
            except Exception:
                known_non_default = set()
            if aid_norm in known_non_default:
                return aid_norm, sess_cand
    if SESSION_NAME_RE.match(key):
        return account_pool.DEFAULT_ACCOUNT_ID, key
    return None, ""


@contextlib.contextmanager
def _keepalive_flock_context(ka_key):
    """与 slot_worker.py 共享的按会话文件锁，消除杀旧保活与巡检拉新保活之间的跨进程双跑竞态。"""
    if fcntl is None or not ka_key:
        yield
        return
    PRIVATE_DIR.mkdir(parents=True, exist_ok=True)
    lock_path = PRIVATE_DIR / f".keepalive-{ka_key}.lock"
    fh = None
    try:
        fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
        fh = os.fdopen(fd, "a+", encoding="utf-8")
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
    except OSError:
        if fh is not None:
            try:
                fh.close()
            except OSError:
                pass
            fh = None
    try:
        yield
    finally:
        if fh is not None:
            try:
                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
            except OSError:
                pass
            try:
                fh.close()
            except OSError:
                pass


def _resolve_frozen_keepalive_params(session_name, account_id="default"):
    """优先从活跃槽位冻结计划 slot-<sid>.plan.json 读取保活参数，避免重载时被全局配置漂移覆盖。"""
    cfg = load_config()
    params = {
        "interval": clamp_int(cfg.get("interval", 120), 10, 1800, 120),
        "keepaliveMode": "readonly" if str(cfg.get("keepaliveMode", "dual")).lower() == "readonly" else "dual",
        "keepaliveTorchEnabled": bool(cfg.get("keepaliveTorchEnabled", True)),
        "keepaliveTorchInterval": clamp_int(cfg.get("keepaliveTorchInterval", 300), 60, 1800, 300),
    }
    meta = _resolve_slot_meta_for_session(session_name, account_id=account_id)
    sid = int(meta.get("slot_id") or 0)
    if 1 <= sid <= MAX_MACHINES:
        plan_path = PRIVATE_DIR / f"slot-{sid}.plan.json"
        if plan_path.is_file():
            try:
                plan = json.loads(plan_path.read_text(encoding="utf-8"))
                if isinstance(plan, dict):
                    if plan.get("keepaliveInterval") is not None or plan.get("interval") is not None:
                        params["interval"] = clamp_int(
                            plan.get("keepaliveInterval", plan.get("interval", params["interval"])),
                            10,
                            1800,
                            params["interval"],
                        )
                    if "keepaliveMode" in plan:
                        params["keepaliveMode"] = (
                            "readonly" if str(plan.get("keepaliveMode") or "dual").lower() == "readonly" else "dual"
                        )
                    if "keepaliveTorchEnabled" in plan:
                        params["keepaliveTorchEnabled"] = bool(plan.get("keepaliveTorchEnabled"))
                    if "keepaliveTorchInterval" in plan:
                        params["keepaliveTorchInterval"] = clamp_int(
                            plan.get("keepaliveTorchInterval"),
                            60,
                            1800,
                            params["keepaliveTorchInterval"],
                        )
            except Exception:
                pass
    return params


def _is_vps_frp_mode():
    try:
        return resolve_endpoint_info().get("access_mode") != "local_forward"
    except Exception:
        return False


def _collect_online_non_keepalive_sessions():
    """收集当前所有处于在线态且非「仅保活」的会话列表，用于 VPS+FRP 远端用量同步与代理热升级。"""
    seen = set()
    excluded_keepalive_only = set()
    sessions = []

    def _mark_excluded(aid_raw, sess_raw):
        sess = str(sess_raw or "").strip()
        if not sess or not SESSION_NAME_RE.match(sess):
            return
        aid, ok = account_pool.parse_account_id(aid_raw)
        if not ok:
            return
        excluded_keepalive_only.add(account_pool.account_scoped_key(aid, sess))

    def _add(aid_raw, sess_raw, slot_meta=None):
        sess = str(sess_raw or "").strip()
        if not sess or not SESSION_NAME_RE.match(sess):
            return
        aid, ok = account_pool.parse_account_id(aid_raw)
        if not ok:
            return
        skey = account_pool.account_scoped_key(aid, sess)
        if skey in seen or skey in excluded_keepalive_only:
            return
        seen.add(skey)
        meta = dict(slot_meta) if isinstance(slot_meta, dict) else _resolve_slot_meta_for_session(sess, account_id=aid)
        meta["session_name"] = sess
        meta["account_id"] = aid
        sessions.append((aid, sess, meta))

    for sid in range(1, MAX_MACHINES + 1):
        st_path = PRIVATE_DIR / f"slot-{sid}.status.json"
        if not st_path.is_file():
            continue
        try:
            s = json.loads(st_path.read_text(encoding="utf-8"))
        except Exception:
            continue
        if not isinstance(s, dict):
            continue
        sess = str(s.get("session") or "").strip()
        aid = s.get("account_id") or account_pool.DEFAULT_ACCOUNT_ID
        if s.get("keepalive_only"):
            _mark_excluded(aid, sess)
            continue
        if str(s.get("state") or "").strip().lower() != "online":
            continue
        if not sess:
            continue
        if get_slot_worker_pid(sid) or is_keepalive_running(sess, account_id=aid):
            _add(aid, sess, {
                "slot_id": sid,
                "run_id": str(s.get("run_id") or "").strip(),
                "engine": str(s.get("engine") or "").strip(),
                "model_id": str(s.get("model_id") or s.get("model_name") or "").strip(),
            })

    if SLOTS_FILE.is_file():
        try:
            raw = json.loads(SLOTS_FILE.read_text(encoding="utf-8"))
            for s in (raw.get("slots") or []):
                if not isinstance(s, dict):
                    continue
                sess = str(s.get("session") or "").strip()
                aid = s.get("account_id") or account_pool.DEFAULT_ACCOUNT_ID
                if s.get("keepalive_only"):
                    _mark_excluded(aid, sess)
                    continue
                if str(s.get("state") or "").strip().lower() != "online":
                    continue
                if sess and is_keepalive_running(sess, account_id=aid):
                    _add(aid, sess, {
                        "slot_id": clamp_int(s.get("slot_id"), 1, MAX_MACHINES, 0),
                        "run_id": str(s.get("run_id") or "").strip(),
                        "engine": str(s.get("engine") or "").strip(),
                        "model_id": str(s.get("model_id") or s.get("model_name") or "").strip(),
                    })
        except Exception:
            pass

    # 兼容传统单机或独立接管保活在线会话（仅在确有运行中保活进程且未被标记为仅保活时纳入）
    if PRIVATE_DIR.is_dir():
        for pid_path in sorted(PRIVATE_DIR.glob("keepalive-*.pid")):
            ka_key = pid_path.name[len("keepalive-"):-len(".pid")]
            if not ka_key or ka_key in excluded_keepalive_only:
                continue
            aid_norm, sess_p = _split_keepalive_scoped_key(ka_key)
            if not aid_norm or not sess_p:
                continue
            if is_keepalive_running(sess_p, account_id=aid_norm):
                _add(aid_norm, sess_p)
    return sessions


def _is_keepalive_pid_for_session(pid_val, session_name):
    """精确校验 PID 为存活中的目标会话 keepalive.sh 进程（按首位置参数严格匹配，杜绝跨会话或宽泛 bash 误杀）。"""
    try:
        kp = int(pid_val)
    except (TypeError, ValueError):
        return False
    sess = str(session_name or "").strip()
    if kp <= 1 or not sess or not SESSION_NAME_RE.match(sess):
        return False
    sess_pat = re.compile(rf"(?:^|[\s/])keepalive\.sh\s+{re.escape(sess)}(?:\s|$)")
    procfs_info = _procfs_read_pid_state_cmd(kp)
    if procfs_info is not None:
        state, command = procfs_info
        return state != "MISSING" and "Z" not in state and "X" not in state and bool(sess_pat.search(command))
    try:
        proc = subprocess.run(
            ["ps", "-o", "stat=,args=", "-p", str(kp)],
            stdin=subprocess.DEVNULL,
            text=True,
            capture_output=True,
            timeout=2,
        )
        out = (proc.stdout or "").strip()
        if not out:
            return False
        parts = out.split(None, 1)
        st_str = parts[0].upper() if parts else ""
        cmd_str = parts[1] if len(parts) > 1 else ""
        return ("Z" not in st_str) and ("X" not in st_str) and bool(sess_pat.search(cmd_str))
    except (OSError, subprocess.SubprocessError):
        return False


def _terminate_pid_safely(kp, sig):
    """安全终止目标进程组或单进程，绝不向控制台自身进程组发信号。"""
    try:
        my_pgid = os.getpgrp()
    except OSError:
        my_pgid = -1
    try:
        target_pgid = os.getpgid(kp)
    except OSError:
        target_pgid = -1
    if target_pgid > 1 and target_pgid != my_pgid:
        try:
            os.killpg(target_pgid, sig)
            return True
        except OSError:
            pass
    try:
        os.kill(kp, sig)
        return True
    except OSError:
        return False


def _reload_stale_keepalive_for_session(session_name, account_id="default", force=False, pre_claimed=False):
    """无损重载过旧的 keepalive.sh 进程（持锁防 TOCTOU、跨进程 flock 防双跑、继承槽位冻结参数、绝不释放 GPU 或撤防续抢）。"""
    sess = str(session_name or "").strip()
    if not sess or not SESSION_NAME_RE.match(sess):
        return False, "invalid_session"
    aid, ok_id = account_pool.parse_account_id(account_id)
    if not ok_id:
        return False, "invalid_account"
    ka_script = ROOT / "scripts" / "ninfer" / "keepalive.sh"
    if not ka_script.is_file():
        return False, "missing_script"
    ka_key = account_pool.account_scoped_key(aid, sess)
    pid_path = PRIVATE_DIR / f"keepalive-{ka_key}.pid"

    now_m = time.monotonic()
    claimed = bool(pre_claimed)
    with _KEEPALIVE_RELOAD_LOCK:
        if not claimed:
            if ka_key in _KEEPALIVE_RELOAD_INFLIGHT:
                return False, "in_progress"
            last_ts = _KEEPALIVE_RELOAD_COOLDOWN.get(ka_key, 0.0)
            if not force and last_ts > 0.0 and (now_m - last_ts) < KEEPALIVE_AUTO_RELOAD_COOLDOWN_SEC:
                return False, "cooldown"
            _prune_cooldown_dict_locked(_KEEPALIVE_RELOAD_COOLDOWN, now_m)
            _KEEPALIVE_RELOAD_INFLIGHT.add(ka_key)
            claimed = True

    try:
        if is_stopping() or _is_explicit_stop_active():
            return False, "stopping"

        with _keepalive_flock_context(ka_key):
            if is_stopping() or _is_explicit_stop_active():
                return False, "stopping"
            if not pid_path.is_file():
                return False, "not_running"
            try:
                kp = int(pid_path.read_text(encoding="utf-8").strip())
            except (OSError, ValueError):
                return False, "bad_pid"
            if not _is_keepalive_pid_for_session(kp, sess):
                return False, "not_keepalive"

            if not force:
                try:
                    script_mtime = ka_script.stat().st_mtime
                    pid_mtime = pid_path.stat().st_mtime
                    if pid_mtime + 1.5 >= script_mtime:
                        # 兜底：仅当健康探活已是 health=200 且仍完全缺少 usage_b64/usage_st 时判为旧版脚本，避免模型加载中/仅保活反复重载
                        st_path = PRIVATE_DIR / f"keepalive-{ka_key}.status"
                        st_txt = st_path.read_text(encoding="utf-8", errors="ignore") if st_path.is_file() else ""
                        is_legacy_healthy_line = (
                            st_txt.startswith("ALIVE ")
                            and ("health=200" in st_txt)
                            and ("usage_b64=" not in st_txt)
                            and ("usage_st=" not in st_txt)
                        )
                        if not is_legacy_healthy_line:
                            return False, "already_fresh"
                except OSError:
                    pass

            with _KEEPALIVE_RELOAD_LOCK:
                _KEEPALIVE_RELOAD_COOLDOWN[ka_key] = time.monotonic()

            if not _terminate_pid_safely(kp, signal.SIGTERM):
                return False, "kill_failed"

            # 等待 5.5s 覆盖 keepalive.sh 内部 run_with_hard_timeout (3s+2s) 优雅清理窗口，避免遗留孤儿 colab exec 与 .ka-out.*
            deadline = time.monotonic() + 5.5
            while time.monotonic() < deadline:
                if not _is_keepalive_pid_for_session(kp, sess):
                    break
                time.sleep(0.15)
            if _is_keepalive_pid_for_session(kp, sess):
                _terminate_pid_safely(kp, signal.SIGKILL)
                kill_deadline = time.monotonic() + 1.5
                while time.monotonic() < kill_deadline:
                    if not _is_keepalive_pid_for_session(kp, sess):
                        break
                    time.sleep(0.1)
            if _is_keepalive_pid_for_session(kp, sess):
                return False, "old_still_alive"

            try:
                if pid_path.is_file():
                    cur_txt = pid_path.read_text(encoding="utf-8", errors="ignore").strip()
                    if cur_txt == str(kp):
                        pid_path.unlink(missing_ok=True)
            except OSError:
                pass

            if is_stopping() or _is_explicit_stop_active():
                return False, "stopping"

            ka_params = _resolve_frozen_keepalive_params(sess, account_id=aid)
            interval = ka_params["interval"]
            env = account_pool.build_account_env(PRIVATE_DIR, aid) if aid != account_pool.DEFAULT_ACCOUNT_ID else os.environ.copy()
            env["COLAB_PRIVATE_DIR"] = str(PRIVATE_DIR)
            env["COLAB_ACCOUNT_ID"] = aid
            env["KEEPALIVE_MODE"] = ka_params["keepaliveMode"]
            env["KEEPALIVE_TORCH_ENABLED"] = "true" if ka_params["keepaliveTorchEnabled"] else "false"
            env["KEEPALIVE_TORCH_INTERVAL"] = str(ka_params["keepaliveTorchInterval"])
            LOG_DIR.mkdir(parents=True, exist_ok=True)
            try:
                child = subprocess.Popen(
                    ["bash", str(ka_script), sess, str(interval)],
                    cwd=str(ROOT),
                    env=env,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    start_new_session=True,
                )
                # 后台轻量收割退出态，避免由 server.py 派生的保活进程退出后残留 <defunct> 僵尸
                threading.Thread(target=child.wait, daemon=True, name=f"ka-reap-{ka_key[:20]}").start()
            except OSError as exc:
                return False, f"spawn_failed:{exc}"

            # 持锁短等新版 keepalive.sh 落盘新 PID 文件，彻底封闭 slot_worker 并发双拉窗口
            pid_wait_end = time.monotonic() + 0.6
            child_pid_str = str(getattr(child, "pid", "") or "")
            while child_pid_str and time.monotonic() < pid_wait_end:
                try:
                    if pid_path.is_file() and pid_path.read_text(encoding="utf-8", errors="ignore").strip() == child_pid_str:
                        break
                except OSError:
                    pass
                if child.poll() is not None:
                    break
                time.sleep(0.05)

        with _REMOTE_USAGE_SYNC_LOCK:
            _REMOTE_USAGE_SEEN_B64.pop(ka_key, None)
            _REMOTE_USAGE_SEEN_ST.pop(ka_key, None)
        _append_window_log(f"热更新后已无损重载会话「{sess}」（账号：{aid}）的保活脚本（未释放显卡）")
        return True, "reloaded"
    finally:
        if claimed:
            with _KEEPALIVE_RELOAD_LOCK:
                _KEEPALIVE_RELOAD_INFLIGHT.discard(ka_key)


def _reload_stale_keepalives_after_restart(force_all=False):
    """启动/热重启后扫描并无损重载所有过旧的 keepalive.sh 进程（绝不释放 GPU 或撤销续抢布防）。"""
    reloaded = []
    if not PRIVATE_DIR.is_dir():
        return reloaded
    for pid_path in sorted(PRIVATE_DIR.glob("keepalive-*.pid")):
        ka_key = pid_path.name[len("keepalive-"):-len(".pid")]
        if not ka_key:
            continue
        aid_p, sess_p = _split_keepalive_scoped_key(ka_key)
        if not aid_p or not sess_p:
            continue
        ok, _reason = _reload_stale_keepalive_for_session(sess_p, account_id=aid_p, force=force_all)
        if ok:
            reloaded.append(ka_key)
    return reloaded


def _parse_remote_usage_probe_output(raw_out):
    """从远端探针标准输出解析 USAGE_SYNC_JSON={...} 或 USAGE_SYNC_STATUS=<code>。"""
    snap = None
    status_code = ""
    for line in str(raw_out or "").splitlines():
        s = line.strip()
        if s.startswith("USAGE_SYNC_JSON="):
            try:
                obj = json.loads(s[len("USAGE_SYNC_JSON="):])
                if isinstance(obj, dict):
                    snap = obj
            except Exception:
                pass
        elif s.startswith("USAGE_SYNC_STATUS="):
            status_code = s[len("USAGE_SYNC_STATUS="):].strip()
    return snap, status_code


def _sync_or_upgrade_remote_compat_proxy(session_name, account_id="default", force=False, allow_upgrade=True):
    """探测远端 /_compat/usage-stats；若为 200 直接入账，若为 404 且允许则无感热升 /content/compat_proxy.py（绝不重启推理引擎）。"""
    sess = str(session_name or "").strip()
    if not sess or not SESSION_NAME_RE.match(sess):
        return {"ok": False, "action": "invalid_session", "msg": "会话名称无效"}
    aid, ok_id = account_pool.parse_account_id(account_id)
    if not ok_id:
        return {"ok": False, "action": "invalid_account", "msg": "账号标识无效"}
    sync_key = account_pool.account_scoped_key(aid, sess)
    now_m = time.monotonic()

    with _REMOTE_PROXY_UPGRADE_LOCK:
        if sync_key in _REMOTE_PROXY_UPGRADE_INFLIGHT:
            return {"ok": False, "action": "in_progress", "msg": f"会话「{sess}」正在同步远端统计代理，请稍候"}
        last_ts = _REMOTE_PROXY_UPGRADE_COOLDOWN.get(sync_key, 0.0)
        if not force and last_ts > 0.0 and (now_m - last_ts) < REMOTE_PROXY_AUTO_UPGRADE_COOLDOWN_SEC:
            return {"ok": False, "action": "cooldown", "msg": "自动热升级冷却中"}
        _prune_cooldown_dict_locked(_REMOTE_PROXY_UPGRADE_COOLDOWN, now_m)
        _REMOTE_PROXY_UPGRADE_INFLIGHT.add(sync_key)
        _REMOTE_PROXY_UPGRADE_COOLDOWN[sync_key] = now_m

    try:
        env = account_pool.build_account_env(PRIVATE_DIR, aid) if aid != account_pool.DEFAULT_ACCOUNT_ID else os.environ.copy()
        env["COLAB_PRIVATE_DIR"] = str(PRIVATE_DIR)
        env["COLAB_ACCOUNT_ID"] = aid

        probe_py = (
            "import json, os, urllib.error, urllib.request\n"
            "spec = {}\n"
            "if os.path.isfile('/content/deploy-spec.json'):\n"
            "    try:\n"
            "        spec = json.loads(open('/content/deploy-spec.json', encoding='utf-8').read())\n"
            "    except Exception:\n"
            "        spec = {}\n"
            "if isinstance(spec, dict) and spec and spec.get('compat_proxy') is not True:\n"
            "    print('USAGE_SYNC_STATUS=proxy_disabled')\n"
            "    raise SystemExit(0)\n"
            "try:\n"
            "    with urllib.request.urlopen('http://127.0.0.1:18080/_compat/usage-stats', timeout=3) as r:\n"
            "        raw = r.read(65536).decode('utf-8', 'replace')\n"
            "        parsed = json.loads(raw)\n"
            "        print('USAGE_SYNC_STATUS=200')\n"
            "        print('USAGE_SYNC_JSON=' + json.dumps(parsed, ensure_ascii=False, separators=(',', ':')))\n"
            "except urllib.error.HTTPError as e:\n"
            "    print(f'USAGE_SYNC_STATUS=http{e.code}')\n"
            "except Exception as e:\n"
            "    print(f'USAGE_SYNC_STATUS=err:{type(e).__name__}')\n"
        )
        probe_b64 = base64.b64encode(probe_py.encode("utf-8")).decode("ascii")
        probe_cmd = account_pool.build_colab_ssh_cmd(
            sess,
            [f"python3 -c \"import base64;exec(base64.b64decode('{probe_b64}'))\""],
            env=env,
        )
        p1 = subprocess.run(probe_cmd, env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=28, check=False)
        snap, st_code = _parse_remote_usage_probe_output(p1.stdout)
        if st_code == "proxy_disabled":
            return {
                "ok": True,
                "action": "skipped_no_proxy",
                "session": sess,
                "account_id": aid,
                "msg": f"会话「{sess}」当前推理引擎未启用 compat_proxy（如 vLLM-Omni），无需同步远端统计代理",
            }
        if snap and str(snap.get("boot_id") or "").strip():
            meta = _resolve_slot_meta_for_session(sess, account_id=aid)
            meta["session_name"] = sess
            meta["account_id"] = aid
            res = token_usage.apply_remote_usage_snapshot(
                sync_key=sync_key,
                boot_id=str(snap.get("boot_id") or ""),
                snapshot=snap,
                meta=meta,
                db_path=timing_history.get_db_path(PRIVATE_DIR),
            )
            return {
                "ok": bool(res.get("ok")),
                "action": "synced",
                "session": sess,
                "account_id": aid,
                "applied": bool(res.get("applied")),
                "msg": f"会话「{sess}」已同步远端用量快照" if res.get("ok") else f"会话「{sess}」远端快照落库降级：{redact_secrets(res.get('error') or '')[:80]}",
            }

        if st_code != "http404" or not allow_upgrade:
            err_detail = st_code or f"ssh_rc={p1.returncode}"
            err_msg = f"远端节点「{sess}」用量探活未就绪（{redact_secrets(err_detail)[:80]}）"
            token_usage.record_remote_sync_error(sync_key, err_msg, db_path=timing_history.get_db_path(PRIVATE_DIR))
            return {"ok": False, "action": "probe_failed", "session": sess, "account_id": aid, "msg": err_msg}

        local_proxy = ROOT / "scripts" / "ninfer" / "compat_proxy.py"
        if not local_proxy.is_file():
            err_msg = "本地缺少 scripts/ninfer/compat_proxy.py，无法同步远端统计代理"
            token_usage.record_remote_sync_error(sync_key, err_msg, db_path=timing_history.get_db_path(PRIVATE_DIR))
            return {"ok": False, "action": "missing_local_proxy", "session": sess, "account_id": aid, "msg": err_msg}

        # 原子上传新版 compat_proxy.py 至临时文件，绝不覆盖半成品
        up = subprocess.run(
            ["colab", "upload", "-s", sess, str(local_proxy), "/content/.compat_proxy.py.new"],
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=35,
            check=False,
        )
        if up.returncode != 0:
            err_msg = f"上传新版 compat_proxy.py 到「{sess}」失败：{redact_secrets(up.stderr or up.stdout or '')[:100]}"
            token_usage.record_remote_sync_error(sync_key, err_msg, db_path=timing_history.get_db_path(PRIVATE_DIR))
            return {"ok": False, "action": "upload_failed", "session": sess, "account_id": aid, "msg": err_msg}

        # 远端语法预检 + 核验 compat_proxy 与 supervise.py 存活 + 强制备份成功才覆写 + 先验 JSON 与 boot_id 再删备份（超时自动回滚）
        swap_py = (
            "import json, os, py_compile, shutil, subprocess, sys, time, urllib.error, urllib.request\n"
            "tmp = '/content/.compat_proxy.py.new'\n"
            "dst = '/content/compat_proxy.py'\n"
            "bak = '/content/.compat_proxy.py.bak'\n"
            "spec_p = '/content/deploy-spec.json'\n"
            "try:\n"
            "    py_compile.compile(tmp, doraise=True)\n"
            "except Exception as e:\n"
            "    try: os.unlink(tmp)\n"
            "    except OSError: pass\n"
            "    print(f'USAGE_SYNC_STATUS=compile_err:{type(e).__name__}')\n"
            "    raise SystemExit(2)\n"
            "try:\n"
            "    spec = json.loads(open(spec_p, encoding='utf-8').read())\n"
            "except Exception:\n"
            "    spec = {}\n"
            "if not isinstance(spec, dict) or spec.get('compat_proxy') is not True:\n"
            "    try: os.unlink(tmp)\n"
            "    except OSError: pass\n"
            "    print('USAGE_SYNC_STATUS=proxy_disabled')\n"
            "    raise SystemExit(3)\n"
            "sup = subprocess.run(['pgrep', '-f', '[p]ython3 /content/supervise\\\\.py'], capture_output=True)\n"
            "if sup.returncode != 0:\n"
            "    try: os.unlink(tmp)\n"
            "    except OSError: pass\n"
            "    print('USAGE_SYNC_STATUS=no_supervise')\n"
            "    raise SystemExit(4)\n"
            "has_bak = False\n"
            "if os.path.isfile(dst):\n"
            "    try:\n"
            "        shutil.copy2(dst, bak)\n"
            "        has_bak = True\n"
            "    except OSError:\n"
            "        try: os.unlink(tmp)\n"
            "        except OSError: pass\n"
            "        print('USAGE_SYNC_STATUS=backup_err')\n"
            "        raise SystemExit(6)\n"
            "os.replace(tmp, dst)\n"
            "subprocess.run(['pkill', '-TERM', '-f', '[p]ython3 /content/compat_proxy\\\\.py'], check=False)\n"
            "deadline = time.monotonic() + 22.0\n"
            "last_st = 'wait_timeout'\n"
            "while time.monotonic() < deadline:\n"
            "    time.sleep(1.0)\n"
            "    try:\n"
            "        with urllib.request.urlopen('http://127.0.0.1:18080/_compat/usage-stats', timeout=2) as r:\n"
            "            if getattr(r, 'status', 200) == 200:\n"
            "                raw = r.read(65536).decode('utf-8', 'replace')\n"
            "                parsed = json.loads(raw)\n"
            "                if isinstance(parsed, dict) and str(parsed.get('boot_id') or '').strip():\n"
            "                    if has_bak:\n"
            "                        try: os.unlink(bak)\n"
            "                        except OSError: pass\n"
            "                    print('USAGE_SYNC_STATUS=200')\n"
            "                    print('USAGE_SYNC_JSON=' + json.dumps(parsed, ensure_ascii=False, separators=(',', ':')))\n"
            "                    raise SystemExit(0)\n"
            "                last_st = 'invalid_json'\n"
            "    except urllib.error.HTTPError as e:\n"
            "        last_st = f'http{e.code}'\n"
            "    except Exception as e:\n"
            "        last_st = f'err:{type(e).__name__}'\n"
            "if has_bak and os.path.isfile(bak):\n"
            "    try:\n"
            "        os.replace(bak, dst)\n"
            "        subprocess.run(['pkill', '-TERM', '-f', '[p]ython3 /content/compat_proxy\\\\.py'], check=False)\n"
            "    except OSError:\n"
            "        pass\n"
            "print(f'USAGE_SYNC_STATUS={last_st}')\n"
            "raise SystemExit(5)\n"
        )
        swap_b64 = base64.b64encode(swap_py.encode("utf-8")).decode("ascii")
        swap_cmd = account_pool.build_colab_ssh_cmd(
            sess,
            [f"python3 -c \"import base64;exec(base64.b64decode('{swap_b64}'))\""],
            env=env,
        )
        sw = subprocess.run(
            swap_cmd,
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=45,
            check=False,
        )
        snap2, st2 = _parse_remote_usage_probe_output(sw.stdout)
        if st2 == "proxy_disabled":
            return {
                "ok": True,
                "action": "skipped_no_proxy",
                "session": sess,
                "account_id": aid,
                "msg": f"会话「{sess}」当前推理引擎未启用 compat_proxy，已跳过",
            }
        if snap2 and str(snap2.get("boot_id") or "").strip():
            meta = _resolve_slot_meta_for_session(sess, account_id=aid)
            meta["session_name"] = sess
            meta["account_id"] = aid
            res2 = token_usage.apply_remote_usage_snapshot(
                sync_key=sync_key,
                boot_id=str(snap2.get("boot_id") or ""),
                snapshot=snap2,
                meta=meta,
                db_path=timing_history.get_db_path(PRIVATE_DIR),
            )
            if not res2.get("ok"):
                err_db = f"远端「{sess}」统计代理已热升，但本地落库降级：{redact_secrets(res2.get('error') or '')[:80]}"
                return {"ok": False, "action": "db_degraded", "session": sess, "account_id": aid, "msg": err_db}
            _append_window_log(f"已为在线实例「{sess}」无感热升级远端统计代理 compat_proxy.py（推理引擎零中断）")
            return {"ok": True, "action": "upgraded", "session": sess, "account_id": aid, "msg": f"已为「{sess}」无感热升级远端统计代理，后续公网请求将自动采集 AI 用量"}

        err_msg = f"远端「{sess}」热升级统计代理未完成（{redact_secrets(st2 or f'rc={sw.returncode}')[:80]}），可稍后重试或重新部署该机器"
        token_usage.record_remote_sync_error(sync_key, err_msg, db_path=timing_history.get_db_path(PRIVATE_DIR))
        return {"ok": False, "action": "upgrade_failed", "session": sess, "account_id": aid, "msg": err_msg}
    except Exception as exc:
        err_msg = f"同步远端统计代理异常：{redact_secrets(str(exc))[:120]}"
        token_usage.record_remote_sync_error(sync_key, err_msg, db_path=timing_history.get_db_path(PRIVATE_DIR))
        return {"ok": False, "action": "error", "session": sess, "account_id": aid, "msg": err_msg}
    finally:
        with _REMOTE_PROXY_UPGRADE_LOCK:
            _REMOTE_PROXY_UPGRADE_INFLIGHT.discard(sync_key)


def _sync_remote_usage_from_keepalive_detail(detail, session_name, account_id="default", slot_meta=None):
    """从保活状态尾段解析 usage_b64=... 或 usage_st=... 并按 boot_id 单调差值入账（仅补录 VPS+FRP 未经本地网关的流量）。"""
    if not detail or not session_name:
        return None
    detail_str = str(detail)
    aid, ok_id = account_pool.parse_account_id(account_id)
    if not ok_id:
        return None
    sync_key = account_pool.account_scoped_key(aid, session_name)

    m_u = re.search(r"\busage_b64=([A-Za-z0-9_-]{8,32768}={0,2})(?![A-Za-z0-9_=-])", detail_str)
    if not m_u:
        m_st = re.search(r"\busage_st=([a-zA-Z0-9_.-]{1,32})\b", detail_str)
        if not m_st:
            return None
        st_val = m_st.group(1).lower()
        # wait/empty 属正常过渡态或零请求空态，不告警、不触发降级
        if st_val in ("wait", "empty"):
            return None
        if not _is_vps_frp_mode():
            return None
        if st_val == "http404":
            meta_check = slot_meta if isinstance(slot_meta, dict) else _resolve_slot_meta_for_session(session_name, account_id=aid)
            if str((meta_check or {}).get("engine") or "").strip().lower() == "vllm-omni":
                return None
        with _REMOTE_USAGE_SYNC_LOCK:
            if _REMOTE_USAGE_SEEN_ST.get(sync_key) == st_val:
                return None
            if len(_REMOTE_USAGE_SEEN_ST) >= 64:
                _REMOTE_USAGE_SEEN_ST.clear()
            _REMOTE_USAGE_SEEN_ST[sync_key] = st_val
        if st_val == "http404":
            token_usage.record_remote_sync_error(
                sync_key,
                f"远端节点「{session_name}」运行着热更新前的旧版 compat_proxy（缺少 /_compat/usage-stats），正在后台无感热升级统计代理（不中断模型）或可点击右侧立即同步",
                db_path=timing_history.get_db_path(PRIVATE_DIR),
            )
            threading.Thread(
                target=_sync_or_upgrade_remote_compat_proxy,
                args=(session_name,),
                kwargs={"account_id": aid, "force": False, "allow_upgrade": True},
                daemon=True,
                name=f"remote-proxy-upgrade-{sync_key[:24]}",
            ).start()
        elif st_val == "readonly":
            token_usage.record_remote_sync_error(
                sync_key,
                "当前保活为「纯只读」模式，VPS + FRP 公网流量不会回传 AI 用量；请前往「设置」切换为「双保险真保活」",
                db_path=timing_history.get_db_path(PRIVATE_DIR),
            )
        else:
            token_usage.record_remote_sync_error(
                sync_key,
                f"远端节点「{session_name}」用量回传暂不可用（状态：{st_val}），请点击右侧「同步远端代理」排查",
                db_path=timing_history.get_db_path(PRIVATE_DIR),
            )
        return None

    b64_tok = m_u.group(1)
    # 串行化单笔 usage_b64 入账与去重缓存更新：
    # 1) 杜绝并发 /api/usage/summary + /api/usage/events 命中未提交缓存而读到旧数据；
    # 2) 仅在 apply_remote_usage_snapshot 返回 ok=True 后才缓存 b64_tok，失败时绝不永久吞心跳。
    with _REMOTE_USAGE_APPLY_LOCK:
        with _REMOTE_USAGE_SYNC_LOCK:
            _REMOTE_USAGE_SEEN_ST.pop(sync_key, None)
            if _REMOTE_USAGE_SEEN_B64.get(sync_key) == b64_tok:
                return None
        try:
            raw_tok = b64_tok.rstrip("=")
            padded = raw_tok + ("=" * ((4 - len(raw_tok) % 4) % 4))
            raw_bytes = base64.urlsafe_b64decode(padded.encode("ascii"))
            if len(raw_bytes) > 65536:
                return None
            snap = json.loads(raw_bytes.decode("utf-8"))
            if not isinstance(snap, dict):
                return None
            boot_id = str(snap.get("boot_id") or "").strip()
            if not boot_id:
                return None
            meta = dict(slot_meta) if isinstance(slot_meta, dict) else _resolve_slot_meta_for_session(session_name, account_id=aid)
            meta.setdefault("session_name", session_name)
            meta.setdefault("account_id", aid)
            res = token_usage.apply_remote_usage_snapshot(
                sync_key=sync_key,
                boot_id=boot_id,
                snapshot=snap,
                meta=meta,
                db_path=timing_history.get_db_path(PRIVATE_DIR),
            )
            if isinstance(res, dict) and res.get("ok") is True:
                with _REMOTE_USAGE_SYNC_LOCK:
                    if len(_REMOTE_USAGE_SEEN_B64) >= 64 and sync_key not in _REMOTE_USAGE_SEEN_B64:
                        _REMOTE_USAGE_SEEN_B64.pop(next(iter(_REMOTE_USAGE_SEEN_B64)), None)
                    _REMOTE_USAGE_SEEN_B64[sync_key] = b64_tok
            return res
        except Exception as exc:
            err_txt = redact_secrets(str(exc))[:120]
            token_usage.record_remote_sync_error(
                sync_key,
                f"远端心跳用量快照解析失败：{err_txt}",
                db_path=timing_history.get_db_path(PRIVATE_DIR),
            )
            return {"ok": False, "applied": False, "error": err_txt}


def _sync_all_keepalive_usage_snapshots():
    """扫描 PRIVATE_DIR/keepalive-*.status 中最新 ALIVE 心跳并落库 usage_b64/usage_st。

    解耦「仅首页轮询 /api/status 才入账」的同步盲区：AI 用量工作台读取与后台 15s 守护循环均可调用；
    1) 先按 (st_ino, st_mtime_ns, st_size) 短接，未变更时不读 accounts.json、不读状态文件、不写库；
    2) 在 _REMOTE_USAGE_APPLY_LOCK 内串行提交并仅在同步成功时更新文件签名，避免失败吞心跳与并发读未提交。
    """
    if not PRIVATE_DIR.is_dir():
        return 0
    synced = 0
    with _REMOTE_USAGE_APPLY_LOCK:
        try:
            status_files = sorted(PRIVATE_DIR.glob("keepalive-*.status"))
        except OSError:
            return 0
        for st_path in status_files:
            name = st_path.name
            if not (name.startswith("keepalive-") and name.endswith(".status")):
                continue
            ka_key = name[len("keepalive-"):-len(".status")]
            if not ka_key:
                continue
            try:
                st = st_path.stat()
                sig = (int(st.st_ino), int(st.st_mtime_ns), int(st.st_size))
            except OSError:
                continue
            cache_key = str(st_path)
            with _REMOTE_USAGE_SYNC_LOCK:
                if _REMOTE_USAGE_STATUS_FILE_SIG.get(cache_key) == sig:
                    continue
            aid_norm, sess_name = _split_keepalive_scoped_key(ka_key)
            if not aid_norm or not sess_name:
                continue
            # 已删除非默认账号的残留 keepalive-<acct>--<sess>.status 若无对应活跃 PID，跳过以免误标为 default 账号
            if (
                "--" in ka_key
                and aid_norm == account_pool.DEFAULT_ACCOUNT_ID
                and sess_name == ka_key
                and not (PRIVATE_DIR / f"keepalive-{ka_key}.pid").is_file()
            ):
                continue
            try:
                with st_path.open("r", encoding="utf-8", errors="replace") as fh:
                    raw_txt = fh.read(65536).strip()
            except OSError:
                continue
            can_cache_sig = True
            m_head = re.match(
                r"^ALIVE\s+\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\s+(.*)$",
                raw_txt,
            )
            if m_head:
                detail = m_head.group(1).strip()
                if "usage_b64=" in detail or "usage_st=" in detail:
                    res = _sync_remote_usage_from_keepalive_detail(detail, sess_name, account_id=aid_norm)
                    if isinstance(res, dict) and res.get("ok") is False:
                        can_cache_sig = False
                    elif isinstance(res, dict) and res.get("applied"):
                        synced += 1
            if can_cache_sig:
                with _REMOTE_USAGE_SYNC_LOCK:
                    prev_sig = _REMOTE_USAGE_STATUS_FILE_SIG.get(cache_key)
                    if prev_sig is None or prev_sig[1] <= sig[1]:
                        if len(_REMOTE_USAGE_STATUS_FILE_SIG) >= 64 and cache_key not in _REMOTE_USAGE_STATUS_FILE_SIG:
                            _REMOTE_USAGE_STATUS_FILE_SIG.pop(next(iter(_REMOTE_USAGE_STATUS_FILE_SIG)), None)
                        _REMOTE_USAGE_STATUS_FILE_SIG[cache_key] = sig
    return synced


def _collect_active_usage_run_ids(cluster_info=None):
    """收集当前活跃运行中的槽位 run_id 列表，用于「本轮」口径聚合。"""
    rids = []
    if isinstance(cluster_info, dict):
        for s in (cluster_info.get("slots") or []):
            if not isinstance(s, dict):
                continue
            rid = str(s.get("run_id") or "").strip()
            st = str(s.get("state") or "").strip().lower()
            if rid and st in ("online", "deploying", "acquiring", "running"):
                if rid not in rids:
                    rids.append(rid)
    if not rids:
        for sid in range(1, MAX_MACHINES + 1):
            st_path = PRIVATE_DIR / f"slot-{sid}.status.json"
            if not st_path.is_file():
                continue
            try:
                s = json.loads(st_path.read_text(encoding="utf-8"))
                if isinstance(s, dict):
                    rid = str(s.get("run_id") or "").strip()
                    st = str(s.get("state") or "").strip().lower()
                    if rid and st in ("online", "deploying", "acquiring", "running") and rid not in rids:
                        rids.append(rid)
            except Exception:
                pass
    return rids


def _resolve_current_round_cu(round_usage=None):
    if isinstance(round_usage, dict) and round_usage.get("available") and round_usage.get("consumed_cu") is not None:
        try:
            val = float(round_usage["consumed_cu"])
            if val > 0:
                return val
        except (TypeError, ValueError):
            pass
    return None


def _decorate_remote_sync_status(remote_sync):
    """在 VPS+FRP 模式下，若存在在线模型机器但尚未收到任何远端统计快照，补充清晰可操作的降级提示。"""
    out = dict(remote_sync) if isinstance(remote_sync, dict) else {
        "degraded": False,
        "message": "",
        "last_sync_at": 0,
        "entries": [],
    }
    if out.get("degraded"):
        return out
    if _is_vps_frp_mode() and int(out.get("last_sync_at") or 0) <= 0:
        online_sessions = _collect_online_non_keepalive_sessions()
        if online_sessions:
            sess_names = "、".join(s for _, s, _ in online_sessions[:3])
            out["degraded"] = True
            out["message"] = (
                f"检测到 VPS + FRP 在线实例（{sess_names}）尚未回传 AI 用量（热更新前启动的保活或远端 compat_proxy 为旧版本），"
                "请点击右侧「同步远端代理」无感升级（不中断模型），或等待下一轮心跳"
            )
    return out


def build_token_usage_status_snapshot(cluster_info=None, round_usage=None):
    """构建 /api/status 返回的轻量 token_usage 实时摘要（合并 SQLite 本轮统计与网关内存并发）。"""
    active_rids = _collect_active_usage_run_ids(cluster_info)
    round_cu = _resolve_current_round_cu(round_usage)
    db_path = timing_history.get_db_path(PRIVATE_DIR)
    try:
        summary = token_usage.query_usage_summary(
            range_key="round",
            active_run_ids=active_rids if active_rids else None,
            round_cu=round_cu,
            db_path=db_path,
        )
    except Exception:
        summary = {
            "totals": {},
            "by_slot": [],
            "remote_sync": {"degraded": False, "message": "", "last_sync_at": 0},
        }
    totals = dict(summary.get("totals") or {})
    by_slot_map = {}
    for item in (summary.get("by_slot") or []):
        if isinstance(item, dict) and item.get("slot_id") is not None:
            sid_key = str(item["slot_id"])
            entry = dict(item)
            entry.setdefault("in_flight", 0)
            by_slot_map[sid_key] = entry

    in_flight_total = 0
    with _MODEL_GATEWAY_LOCK:
        gw = _MODEL_GATEWAY
    if gw is not None and hasattr(gw, "snapshot_usage_summary"):
        try:
            live = gw.snapshot_usage_summary() or {}
            in_flight_total = int(live.get("in_flight_total") or 0)
            live_by_slot = live.get("by_slot") if isinstance(live.get("by_slot"), dict) else {}
            for sid_k, lv in live_by_slot.items():
                sk = str(sid_k)
                if sk in by_slot_map:
                    by_slot_map[sk]["in_flight"] = int((lv or {}).get("in_flight") or 0)
                elif int((lv or {}).get("in_flight") or 0) > 0:
                    by_slot_map[sk] = {
                        "slot_id": int(sid_k) if str(sid_k).isdigit() else 0,
                        "requests": int((lv or {}).get("requests") or 0),
                        "total_tokens": int((lv or {}).get("total_tokens") or 0),
                        "input_tokens": int((lv or {}).get("input_tokens") or 0),
                        "cache_read_tokens": int((lv or {}).get("cache_read_tokens") or 0),
                        "cache_creation_tokens": int((lv or {}).get("cache_creation_tokens") or 0),
                        "output_tokens": int((lv or {}).get("output_tokens") or 0),
                        "cache_hit_rate": (lv or {}).get("cache_hit_rate"),
                        "avg_decode_tps": (lv or {}).get("avg_decode_tps"),
                        "ttft_hit_ms": (lv or {}).get("ttft_hit_ms"),
                        "affinity_hit_rate": (lv or {}).get("affinity_hit_rate"),
                        "fallback_retries": int((lv or {}).get("fallback_retries") or 0),
                        "in_flight": int((lv or {}).get("in_flight") or 0),
                    }
        except Exception:
            pass

    totals["in_flight"] = in_flight_total
    remote_sync = _decorate_remote_sync_status(summary.get("remote_sync"))
    return {
        "available": True,
        "active_run_ids": active_rids,
        "round": totals,
        "by_slot": by_slot_map,
        "remote_sync": {
            "degraded": bool(remote_sync.get("degraded", False)),
            "message": str(remote_sync.get("message") or ""),
            "last_sync_at": int(remote_sync.get("last_sync_at") or 0),
        },
    }


def ensure_unified_gateway(force_start=False):
    """在本地转发模式下确保统一模型路由网关运行在 LOCAL_FORWARD_PORT（单机/多机统一收口以采集实时 Token 与缓存统计）。"""
    global _MODEL_GATEWAY, _MODEL_GATEWAY_LAST_ERROR
    if not GATEWAY_AUTO_START:
        return False, "已通过环境变量禁用统一网关"
    ep = resolve_endpoint_info()
    if ep.get("access_mode") != "local_forward":
        return False, "VPS FRP 模式下由公网 FRP 负责转发"
    # 兼容旧版单机传统调度（daily-window.sh 直接占用 18080 时不强抢端口）
    if not force_start and get_running_process()[0]:
        return False, "旧单机调度正在占用直连端口"
    cfg = load_config()
    need = force_start or len(cfg.get("machines") or []) >= 1 or int(cfg.get("targetMachines") or 1) >= 1
    if not need:
        return False, "单机直连模式"
    port = int(ep.get("local_port") or 18080)
    bind_host = (os.environ.get("COLAB_GATEWAY_BIND") or os.environ.get("LOCAL_FORWARD_BIND") or "127.0.0.1").strip() or "127.0.0.1"
    api_token = _resolve_gateway_api_token()
    with _MODEL_GATEWAY_LOCK:
        if _MODEL_GATEWAY is not None and _MODEL_GATEWAY.is_running and _MODEL_GATEWAY.port == port:
            _MODEL_GATEWAY_LAST_ERROR = ""
            return True, ""
        if _MODEL_GATEWAY is not None:
            _MODEL_GATEWAY.stop()
            _MODEL_GATEWAY = None
        gw = gateway.UnifiedModelGateway(
            build_gateway_routes,
            bind_host=bind_host,
            port=port,
            api_token=api_token,
            usage_recorder=_record_gateway_usage_event,
            usage_options_provider=_resolve_gateway_usage_options,
        )
        ok, err = gw.start()
        if ok:
            _MODEL_GATEWAY = gw
            _MODEL_GATEWAY_LAST_ERROR = ""
        else:
            _MODEL_GATEWAY_LAST_ERROR = err or f"端口 {port} 启动失败"
        return ok, err


def stop_unified_gateway():
    global _MODEL_GATEWAY, _MODEL_GATEWAY_LAST_ERROR
    with _MODEL_GATEWAY_LOCK:
        if _MODEL_GATEWAY is not None:
            _MODEL_GATEWAY.stop()
            _MODEL_GATEWAY = None
        _MODEL_GATEWAY_LAST_ERROR = ""


def get_gateway_status():
    ep = resolve_endpoint_info()
    routes = build_gateway_routes()
    with _MODEL_GATEWAY_LOCK:
        gw = _MODEL_GATEWAY
        last_err = (gw.last_error if gw else "") or _MODEL_GATEWAY_LAST_ERROR
    return {
        "mode": "unified_gateway" if (gw and gw.is_running) else "direct",
        "active": bool(gw and gw.is_running),
        "port": int(ep.get("local_port") or 18080),
        "error": last_err,
        "route_count": len(routes),
        "routes": routes,
    }


def _parse_opt_float(val):
    if val is None:
        return None
    s = str(val).strip()
    if not s:
        return None
    try:
        v = float(s)
        return v if v >= 0 else None
    except (TypeError, ValueError):
        return None


def patch_runtime_meta(updates):
    """线程安全地增量更新 daily-window.meta 中的指定键值（不覆盖脚本维护的其它字段）。"""
    if not updates or not META_FILE.is_file():
        return False
    with META_PATCH_LOCK:
        try:
            lines = META_FILE.read_text(encoding="utf-8", errors="ignore").splitlines()
            kv = {}
            order = []
            for ln in lines:
                if "=" in ln:
                    k, v = ln.split("=", 1)
                    if k not in kv:
                        order.append(k)
                    kv[k] = v
            changed = False
            for k, v in updates.items():
                sv = "" if v is None else str(v)
                if kv.get(k) != sv:
                    if k not in kv:
                        order.append(k)
                    kv[k] = sv
                    changed = True
            if not changed:
                return False
            tmp = META_FILE.parent / f".{META_FILE.name}.tmp.{os.getpid()}.{threading.get_ident()}"
            tmp.write_text("\n".join(f"{k}={kv[k]}" for k in order) + "\n", encoding="utf-8")
            tmp.replace(META_FILE)
            return True
        except OSError:
            return False


def compute_round_usage(runtime_meta, usage, running=False):
    """计算本轮消耗算力（CU）：优先实测余额差值，无起点或中途充值自动回退速率估算，停机冻结。"""
    base = {
        "available": False,
        "consumed_cu": None,
        "source": "none",
        "is_estimated": False,
        "start_balance": None,
        "current_balance": None,
        "rate": None,
        "used_seconds": 0,
        "recharged_detected": False,
        "detail": "暂无本轮算力消耗记录",
    }
    if not isinstance(runtime_meta, dict):
        return base

    used_seconds = max(0, int(runtime_meta.get("used_seconds") or 0))
    start_bal = runtime_meta.get("start_balance")
    last_rate = runtime_meta.get("last_rate")
    frozen_cu = runtime_meta.get("final_consumed_cu")

    usage = usage if isinstance(usage, dict) else {}
    cur_bal = usage.get("balance") if (usage.get("known") and usage.get("balance") is not None) else None
    cur_rate = usage.get("rate") if (usage.get("known") and (usage.get("rate") or 0) > 0) else None
    eff_rate = cur_rate if (cur_rate and cur_rate > 0) else (last_rate if (last_rate and last_rate > 0) else None)

    base.update({
        "start_balance": round(start_bal, 2) if start_bal is not None else None,
        "current_balance": round(cur_bal, 2) if cur_bal is not None else None,
        "rate": round(eff_rate, 2) if eff_rate is not None else None,
        "used_seconds": used_seconds,
    })

    if not running and frozen_cu is not None:
        val = round(max(0.0, float(frozen_cu)), 2)
        base.update({
            "available": True,
            "consumed_cu": val,
            "source": "frozen",
            "is_estimated": False,
            "detail": f"本轮已收盘冻结：{val:.2f} CU",
        })
        return base

    if start_bal is not None and cur_bal is not None:
        if cur_bal > start_bal + 0.05:
            base["recharged_detected"] = True
        else:
            diff = round(max(0.0, start_bal - cur_bal), 2)
            base.update({
                "available": True,
                "consumed_cu": diff,
                "source": "balance_diff",
                "is_estimated": False,
                "detail": f"按实测余额差值计算：本轮起始 {start_bal:.2f} → 当前 {cur_bal:.2f} CU",
            })
            return base

    if used_seconds > 0 and eff_rate and eff_rate > 0:
        est = round((used_seconds / 3600.0) * eff_rate, 2)
        reason = "检测到本轮中途余额增加（可能已充值），已自动按在线时长 × 速率估算" if base["recharged_detected"] else "按本轮累计在线时长 × 消耗速率估算"
        base.update({
            "available": True,
            "consumed_cu": est,
            "source": "rate_estimate",
            "is_estimated": True,
            "detail": f"{reason}（{eff_rate:.2f} CU/hr）",
        })
        return base

    if running and start_bal is not None and used_seconds == 0:
        base.update({
            "available": True,
            "consumed_cu": 0.0,
            "source": "balance_diff",
            "is_estimated": False,
            "detail": f"本轮起始余额 {start_bal:.2f} CU，等待计费中",
        })
        return base

    return base


def read_runtime_meta(running=True, stopped_at_ts=0):
    """读取 daily-window.sh 落盘的真实运行期元数据。"""
    raw = read_env_kv(META_FILE)
    if not raw:
        return None
    mode_map = {"auto": "both", "g4": "g4", "a100": "a100"}
    raw_mode = raw.get("MODE", "auto")
    raw_pool_str = (raw.get("GPU_POOL") or "").strip()
    if raw_pool_str:
        gpu_pool = [
            ("a100" if g == "a100_hm" else g)
            for g in (s.strip().lower() for s in raw_pool_str.split(","))
            if ("a100" if g == "a100_hm" else g) in model_catalog.GPU_BY_ID
        ]
    else:
        gpu_pool = ["g4"] if raw_mode == "g4" else (["a100"] if raw_mode == "a100" else ["g4", "a100"])
    if not gpu_pool:
        gpu_pool = ["g4", "a100"]

    max_usage = clamp_int(raw.get("MAX_USAGE_SECONDS", 0), 0, 86400 * 7, 0)
    end_spec = raw.get("END_SPEC", "forever")
    end_day = raw.get("END_DAY", "today")
    if max_usage > 0:
        stop_mode = "duration"
        stop_hour, stop_minute = "20", "00"
    elif end_spec == "forever":
        stop_mode = "forever"
        stop_hour, stop_minute = "20", "00"
    else:
        stop_mode = "at"
        parts = end_spec.split(":")
        stop_hour = parts[0].zfill(2) if len(parts) == 2 else "20"
        stop_minute = parts[1].zfill(2) if len(parts) == 2 else "00"

    run_started_at = clamp_int(raw.get("RUN_STARTED_AT", 0), 0, 2**31 - 1, 0)
    acquire_started_at = clamp_int(raw.get("ACQUIRE_STARTED_AT", run_started_at), 0, 2**31 - 1, run_started_at)
    run_stopped_at = clamp_int(raw.get("RUN_STOPPED_AT", 0), 0, 2**31 - 1, 0)
    online_since = clamp_int(raw.get("ONLINE_SINCE", 0), 0, 2**31 - 1, 0)
    accumulated = clamp_int(raw.get("ACCUMULATED_USAGE_SECONDS", 0), 0, 86400 * 30, 0)
    now_ts = int(time.time())
    if running:
        used_seconds = accumulated + (max(0, now_ts - online_since) if online_since > 0 else 0)
        elapsed_seconds = max(0, now_ts - run_started_at) if run_started_at > 0 else 0
    else:
        end_ts = run_stopped_at or stopped_at_ts
        used_seconds = accumulated + (max(0, end_ts - online_since) if (online_since > 0 and end_ts > 0) else 0)
        elapsed_seconds = max(0, end_ts - run_started_at) if (run_started_at > 0 and end_ts > 0) else 0

    retry_wait_meta = clamp_int(raw.get("RETRY_WAIT", 90), 5, 600, 90)
    max_retry_meta = clamp_int(raw.get("MAX_RETRY_WAIT", max(retry_wait_meta, 600)), max(retry_wait_meta, 30), 1800, max(retry_wait_meta, 600))
    cb_meta = clamp_int(raw.get("CIRCUIT_BREAKER", 20), 0, 200, 20)
    target_machines_meta = clamp_int(raw.get("TARGET_MACHINES", 1), 1, 3, 1)
    ka_mode_meta = str(raw.get("KEEPALIVE_MODE", "dual") or "dual").strip().lower()
    if ka_mode_meta not in ("dual", "readonly"):
        ka_mode_meta = "dual"
    ka_torch_enabled_meta = str(raw.get("KEEPALIVE_TORCH_ENABLED", "true")).lower() == "true"
    ka_torch_interval_meta = clamp_int(raw.get("KEEPALIVE_TORCH_INTERVAL", 300), 60, 1800, 300)
    start_balance = _parse_opt_float(raw.get("START_BALANCE"))
    last_rate = _parse_opt_float(raw.get("LAST_RATE"))
    final_consumed_cu = _parse_opt_float(raw.get("FINAL_CONSUMED_CU"))
    active_plan = load_active_deploy_plan()
    return {
        "run_started_at": run_started_at,
        "acquire_started_at": acquire_started_at,
        "run_stopped_at": run_stopped_at,
        "elapsed_seconds": elapsed_seconds,
        "online_since": online_since,
        "used_seconds": used_seconds,
        "max_usage_seconds": max_usage,
        "start_balance": start_balance,
        "last_rate": last_rate,
        "final_consumed_cu": final_consumed_cu,
        "round": clamp_int(raw.get("ROUND", 1), 1, 9999, 1),
        "target_machines": target_machines_meta,
        "active_plan": active_plan,
        "active_policy": {
            "mode": mode_map.get(raw_mode, _derive_mode_from_pool(gpu_pool)),
            "gpuPool": gpu_pool,
            "targetMachines": target_machines_meta,
            "selectedModel": (active_plan or {}).get("selectedModel"),
            "autoCacheDrive": (active_plan or {}).get("autoCacheDrive", True),
            "retryWait": retry_wait_meta,
            "maxRetryWait": max_retry_meta,
            "circuitBreaker": cb_meta,
            "interval": clamp_int(raw.get("KEEPALIVE_INTERVAL", 120), 10, 1800, 120),
            "keepaliveMode": ka_mode_meta,
            "keepaliveTorchEnabled": ka_torch_enabled_meta,
            "keepaliveTorchInterval": ka_torch_interval_meta,
            "reapply": str(raw.get("REAPPLY_ON_RECYCLE", "true")).lower() == "true",
            "reapplyOnDeployRecycle": str(raw.get("REAPPLY_ON_DEPLOY_RECYCLE", "true")).lower() == "true",
            "stopMode": stop_mode,
            "stopDay": end_day if end_day in ("today", "tomorrow") else "today",
            "stopHour": stop_hour,
            "stopMinute": stop_minute,
            "stopDuration": max(1, max_usage // 60) if max_usage > 0 else 120,
            "endSpec": end_spec,
        },
    }


def is_slot_config_dirty(slot_id, cfg):
    """按独立槽位维度判断当前已保存配置是否与该槽位正在运行的 plan.json 不一致。"""
    sid = clamp_int(slot_id, 1, MAX_MACHINES, 0)
    if sid <= 0 or not get_slot_worker_pid(sid):
        return False
    plan_path = PRIVATE_DIR / f"slot-{sid}.plan.json"
    if not plan_path.is_file():
        return False
    try:
        plan = json.loads(plan_path.read_text(encoding="utf-8"))
    except Exception:
        return False
    if not isinstance(plan, dict):
        return False
    cur = _resolve_slot_config_from_cfg(sid, cfg or {})
    plan_acct = str(plan.get("accountId") or account_pool.DEFAULT_ACCOUNT_ID).strip().lower() or account_pool.DEFAULT_ACCOUNT_ID
    cur_acct = str(cur.get("accountId") or account_pool.DEFAULT_ACCOUNT_ID).strip().lower() or account_pool.DEFAULT_ACCOUNT_ID
    if plan_acct != cur_acct:
        return True
    if bool(plan.get("keepaliveOnly", False)) != bool(cur.get("keepaliveOnly", False)):
        return True
    if list(plan.get("gpuPool") or []) != list(cur.get("gpuPool") or []):
        return True
    if not bool(cur.get("keepaliveOnly", False)):
        pm = plan.get("selectedModel") if isinstance(plan.get("selectedModel"), dict) else {}
        cm = cur.get("selectedModel") if isinstance(cur.get("selectedModel"), dict) else {}
        for k in ("id", "file", "repo", "model_id"):
            if str(pm.get(k) or "").strip() != str(cm.get(k) or "").strip():
                return True
        if int(pm.get("max_context") or 0) != int(cm.get("max_context") or 0):
            return True
        if (pm.get("engine_args") or {}) != (cm.get("engine_args") or {}):
            return True
    for k in ("retryWait", "maxRetryWait", "circuitBreaker", "interval", "keepaliveMode", "keepaliveTorchEnabled", "keepaliveTorchInterval", "reapply", "reapplyOnDeployRecycle"):
        if k in plan and (cfg or {}).get(k) is not None and plan.get(k) != (cfg or {}).get(k):
            return True
    return False


def _resolve_restart_models(sid, cfg, slot_override, *, validate_config):
    """重启前统一校验待保存配置和实际启动行。允许其他槽位保留未选模型的草稿。"""
    files = _get_drive_scan(force=False, nonblocking=True).get("files") or []
    drive_map = {f["name"]: f for f in files}
    if validate_config or not slot_override:
        machines = cfg.get("machines") or []
        if machines:
            rows = machines if validate_config else [row for row in machines if row["slot_id"] == sid]
        else:
            rows = [_resolve_slot_config_from_cfg(sid, cfg)]
        missing_hf_size = any(
            asset.get("repo") and not asset.get("size")
            for row in rows
            for asset in (row.get("selectedModel") or {}).get("assets", [])
        )
        ok, errors, resolved = evaluate_machines_config(
            rows, drive_map, strict=True, verify_remote_hf=missing_hf_size, allow_incomplete_draft=True,
        )
        if not ok:
            raise ValueError("；".join(errors))
        target = next((row for row in resolved if row["slot_id"] == sid), None)
        if not slot_override and (not target or not target["valid"]):
            raise ValueError(f"机器 #{sid} 配置不完整，请选择模型与显卡或开启仅保活")
        for row, result in zip(rows, resolved):
            row["selectedModel"] = result["selectedModel"]
            if not machines or row["slot_id"] == 1:
                cfg["selectedModel"] = result["selectedModel"]

    if slot_override:
        # 临时覆盖只用于本次启动，不写入持久化配置。与 start_independent_slot 的远端校验保持一致。
        row = _resolve_slot_config_from_cfg(sid, cfg, slot_override)
        ok, errors, resolved = evaluate_machines_config([row], drive_map, strict=True, verify_remote_hf=True)
        if not ok:
            raise ValueError("；".join(errors))
        row["selectedModel"] = resolved[0]["selectedModel"]
        return row
    return None


def restart_independent_slot(slot_id, cfg, slot_override=None, request_host=""):
    """仅重启单个独立槽位以应用新配置，不影响其他运行中的机器（强刷目标账号云端探针防 409 旧缓存误拦）。"""
    sid = clamp_int(slot_id, 1, MAX_MACHINES, 0)
    if sid <= 0:
        return False, f"无效的机器槽位编号（仅支持 1~{MAX_MACHINES}）", 400
    if get_slot_worker_pid(sid):
        stop_res = stop_independent_slot(sid)
        if not stop_res.get("ok"):
            return False, f"停止机器 #{sid} 旧进程未确认：{stop_res.get('msg') or '请重试'}", 409
    ok, msg, st = start_independent_slot(
        sid, cfg, slot_override=slot_override, request_host=request_host, force_refresh_probes=True
    )
    return ok, (f"已重启机器 #{sid} 应用新配置：{msg}" if ok else f"旧进程已停，但重新启动机器 #{sid} 失败：{msg}"), st


def is_policy_dirty(cfg, runtime_meta):
    """判断已保存的配置是否与当前运行中策略（含机型池、台数、保活模式与回传开关）不一致。"""
    if not runtime_meta:
        return False
    ap = runtime_meta.get("active_policy") or {}
    keys = [
        "mode", "targetMachines", "retryWait", "maxRetryWait", "circuitBreaker",
        "interval", "keepaliveMode", "keepaliveTorchEnabled", "keepaliveTorchInterval",
        "reapply", "reapplyOnDeployRecycle", "stopMode",
    ]
    if any(cfg.get(k) != ap.get(k) for k in keys):
        return True
    if list(cfg.get("gpuPool") or []) != list(ap.get("gpuPool") or []):
        return True
    active_model = ap.get("selectedModel")
    if isinstance(active_model, dict):
        cur_model = cfg.get("selectedModel") or {}
        if (cur_model.get("id") != active_model.get("id")) or (cur_model.get("file") != active_model.get("file")):
            return True
        if bool(cfg.get("autoCacheDrive", True)) != bool(ap.get("autoCacheDrive", True)):
            return True
    if cfg.get("stopMode") == "at":
        return any(cfg.get(k) != ap.get(k) for k in ("stopDay", "stopHour", "stopMinute"))
    if cfg.get("stopMode") == "duration":
        return cfg.get("stopDuration") != ap.get("stopDuration")
    return False


def _procfs_read_pid_state_cmd(pid):
    """在 Linux /proc 下微秒级读取进程状态与命令行，彻底消除 ps 子进程 fork。"""
    if not _HAS_PROCFS:
        return None
    try:
        stat_txt = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8", errors="ignore")
        rparen = stat_txt.rfind(")")
        if rparen < 0:
            return None
        rest = stat_txt[rparen + 1 :].lstrip()
        if not rest:
            return None
        state = rest.split(None, 1)[0].upper()
        cmd_raw = Path(f"/proc/{pid}/cmdline").read_bytes()
        command = cmd_raw.replace(b"\x00", b" ").decode("utf-8", errors="ignore").strip()
        return state, command
    except OSError:
        return ("MISSING", "")


def _procfs_find_matching(needle, parent_pid=None):
    """在 Linux /proc 下扫描匹配子进程或命令行（零 pgrep fork）。"""
    if not _HAS_PROCFS:
        return None
    try:
        for entry in os.scandir("/proc"):
            if not entry.name.isdigit():
                continue
            if parent_pid is not None:
                try:
                    stat_txt = Path(entry.path, "stat").read_text(encoding="utf-8", errors="ignore")
                    rparen = stat_txt.rfind(")")
                    if rparen < 0:
                        continue
                    fields = stat_txt[rparen + 1 :].split()
                    if len(fields) < 2 or int(fields[1]) != parent_pid:
                        continue
                    if "Z" in fields[0].upper() or "X" in fields[0].upper():
                        continue
                except (OSError, ValueError):
                    continue
            try:
                cmd = Path(entry.path, "cmdline").read_bytes().replace(b"\x00", b" ").decode("utf-8", errors="ignore")
            except OSError:
                continue
            if not cmd:
                continue
            if isinstance(needle, re.Pattern):
                if needle.search(cmd):
                    return True
            elif needle in cmd:
                return True
        return False
    except OSError:
        return None


def get_running_process():
    """只把仍在执行 daily-window.sh _run 的非僵尸进程视为运行中。"""
    if not PID_FILE.exists():
        return None, False
    try:
        pid_str = PID_FILE.read_text(encoding="utf-8").strip()
        if not pid_str.isdigit():
            return None, False
        pid = int(pid_str)
        procfs_info = _procfs_read_pid_state_cmd(pid)
        if procfs_info is not None:
            state, command = procfs_info
            if state == "MISSING" or "Z" in state or "X" in state:
                return None, False
            if "daily-window.sh" not in command or "_run" not in command:
                return None, False
            return pid, bool(PAUSE_FILE.exists() or "T" in state)
        proc = subprocess.run(
            ["ps", "-p", str(pid), "-o", "pid=,stat=,command="],
            text=True,
            capture_output=True,
            timeout=2,
        )
        parts = proc.stdout.strip().split(None, 2)
        if len(parts) < 3 or parts[0] != str(pid):
            return None, False
        state, command = parts[1].upper(), parts[2]
        if "Z" in state or "X" in state:
            return None, False
        if "daily-window.sh" not in command or "_run" not in command:
            return None, False
        return pid, bool(PAUSE_FILE.exists() or "T" in state)
    except (OSError, ValueError, subprocess.SubprocessError):
        return None, False


def parse_sessions_output(output):
    """解析只读 colab sessions 输出；支持识别孤儿会话 [?] 及其真实 endpoint ID。"""
    items = []
    saw_known_marker = False
    saw_empty = False
    seen = set()
    for raw_line in output.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("[colab] Pruned "):
            continue
        if line == "[colab] No active sessions found on server.":
            saw_known_marker = True
            saw_empty = True
            continue
        matched = re.match(
            r"^\[([^\]]+)\]\s+(\S+)\s+\|\s+Hardware:\s+([^|]+)\|(?:\s+Shape:\s+([^|]+)\|)?",
            line,
        )
        if not matched:
            return False, [], "会话列表格式无法确认"
        name = matched.group(1).strip()
        endpoint = matched.group(2).strip()
        hw = matched.group(3).strip().upper()
        shape = (matched.group(4) or "").strip().upper()
        dedup_key = (name, endpoint) if name == "?" else (name, "")
        if dedup_key in seen:
            return False, [], "会话列表中存在重复项"
        seen.add(dedup_key)
        saw_known_marker = True
        orphaned = (name == "?")
        short_ep = endpoint[-8:] if len(endpoint) > 8 else endpoint
        items.append({
            "name": name,
            "endpoint": endpoint,
            "hardware": hw,
            "shape": shape,
            "orphaned": orphaned,
            "display_name": f"未登记 {hw} 实例（{short_ep}）" if orphaned else name,
        })
    if not saw_known_marker or (saw_empty and items):
        return False, [], "会话列表未包含可确认标记或内容矛盾"
    return True, items, ""


def _snapshot_session_cache():
    return {
        "known": SESSION_CACHE["known"],
        "items": [dict(item) for item in SESSION_CACHE["items"]],
        "checked_at": SESSION_CACHE["checked_at"],
        "error": SESSION_CACHE["error"],
        "consecutive_failures": SESSION_CACHE["consecutive_failures"],
    }


def _inprocess_probe_enabled():
    val = (os.environ.get("COLAB_PROBE_INPROCESS") or "1").strip().lower()
    return val not in ("0", "false", "no", "off")


def _get_inprocess_colab_client_non_interactive(cli_state):
    """在已持有 _COLAB_CLI_LOCK 时安全获取 colab_cli.client，严禁未授权时触发交互式 input() 卡死。"""
    import builtins

    if getattr(cli_state, "_client", None) is not None:
        return cli_state.client

    # 先快速检查是否已存在本地 OAuth 凭据，未授权直接跳过避免刷出 OAuth URL 或等待 stdin
    try:
        from colab_cli import auth as cli_auth
        has_token = False
        getter = getattr(cli_auth, "_get_token_from_keyring", None)
        if callable(getter) and getter():
            has_token = True
        legacy_path = getattr(cli_auth, "LEGACY_TOKEN_PATH", "")
        if not has_token and legacy_path and os.path.exists(legacy_path):
            has_token = True
        if not has_token:
            return None
    except Exception:
        pass

    # 双保险：调用期间拦截任何企图阻塞等待终端输入的 input()
    orig_input = builtins.input

    def _deny_input(*_args, **_kwargs):
        raise EOFError("non-interactive colab_cli probe blocked input()")

    builtins.input = _deny_input
    try:
        return cli_state.client
    finally:
        builtins.input = orig_input


def _query_cloud_sessions_inprocess():
    """第三阶段优化：进程内直接通过 colab_cli 查询分配列表，避免每次冷启 Python 解释器。

    若 colab_cli 未安装、未授权、接口变动或调用异常，返回 None 以无缝回退至 CLI 子进程。
    """
    if not _inprocess_probe_enabled():
        return None
    try:
        from colab_cli.common import state as cli_state
    except Exception:
        return None
    try:
        with _COLAB_CLI_LOCK:
            client = _get_inprocess_colab_client_non_interactive(cli_state)
            if client is None:
                return None
            assignments = client.list_assignments()
            try:
                from colab_cli.state import StateStore
                store_map = StateStore().list() or {}
            except Exception:
                store_map = cli_state.store.list() or {}
        ep_to_name = {}
        for s_name, s_obj in store_map.items():
            ep_val = str(getattr(s_obj, "endpoint", "") or "").strip()
            if ep_val and ep_val not in ep_to_name:
                ep_to_name[ep_val] = str(s_name)
        items = []
        seen = set()
        for a in assignments or []:
            endpoint = str(getattr(a, "endpoint", "") or "").strip()
            if not endpoint:
                continue
            name = ep_to_name.get(endpoint, "?")
            raw_acc = getattr(getattr(a, "accelerator", None), "value", getattr(a, "accelerator", ""))
            hw = str(raw_acc or "CPU").strip().upper()
            if "." in hw:
                hw = hw.split(".")[-1]
            if hw == "NONE":
                hw = "CPU"
            raw_shape = getattr(a, "machine_shape", None)
            if raw_shape is None:
                raw_shape = getattr(a, "shape", None)
            shape = str(getattr(raw_shape, "name", raw_shape or "")).strip().upper()
            dedup_key = (name, endpoint) if name == "?" else (name, "")
            if dedup_key in seen:
                return False, [], "会话列表中存在重复项"
            seen.add(dedup_key)
            orphaned = (name == "?")
            short_ep = endpoint[-8:] if len(endpoint) > 8 else endpoint
            items.append({
                "name": name,
                "endpoint": endpoint,
                "hardware": hw,
                "shape": shape,
                "orphaned": orphaned,
                "display_name": f"未登记 {hw} 实例（{short_ep}）" if orphaned else name,
            })
        return True, items, ""
    except Exception:
        return None


def _query_colab_usage_inprocess():
    """第三阶段优化：进程内直接查询 colab_cli 算力余额，异常或接口不匹配时返回 None 自动回退 CLI。"""
    if not _inprocess_probe_enabled():
        return None
    try:
        from colab_cli.common import state as cli_state
    except Exception:
        return None
    try:
        with _COLAB_CLI_LOCK:
            client = _get_inprocess_colab_client_non_interactive(cli_state)
            if client is None:
                return None
            # google-colab-cli 0.8.1 真实方法名为 get_consumption_user_info()，同时兼容 ccu_info/user_info
            getter = (
                getattr(client, "get_consumption_user_info", None)
                or getattr(client, "get_ccu_info", None)
                or getattr(client, "get_user_info", None)
            )
            if not callable(getter):
                return None
            info = getter()
            assignments = None
            if hasattr(info, "assignments_count"):
                assignments = int(getattr(info, "assignments_count"))
            elif hasattr(info, "active_assignments"):
                assignments = int(getattr(info, "active_assignments"))
            elif isinstance(info, dict) and ("assignments_count" in info or "active_assignments" in info):
                assignments = int(info.get("assignments_count") if "assignments_count" in info else info.get("active_assignments"))
            if assignments is None:
                assignments = len(client.list_assignments() or [])
        if isinstance(info, dict):
            bal_raw = info.get("paid_compute_units_balance", info.get("current_balance", info.get("balance")))
            rate_raw = info.get("consumption_rate_hourly", info.get("usage_rate", info.get("rate")))
        else:
            bal_raw = getattr(
                info,
                "paid_compute_units_balance",
                getattr(info, "current_balance", getattr(info, "balance", None)),
            )
            rate_raw = getattr(info, "consumption_rate_hourly", getattr(info, "usage_rate", getattr(info, "rate", None)))
        if bal_raw is None or rate_raw is None:
            return None
        return {
            "known": True,
            "balance": float(bal_raw),
            "rate": float(rate_raw),
            "assignments": int(assignments),
            "error": "",
        }
    except Exception:
        return None


def _run_probe_singleflight(probe_key, lock, cache_dict, refresh_fn_name, ev):
    """统一执行单飞探针刷新并在结束时仅按当前事件归属原子复位 refreshing 与唤醒等待者。"""
    try:
        return globals()[refresh_fn_name]()
    finally:
        with lock:
            if _PROBE_EVENTS.get(probe_key) is ev:
                cache_dict["refreshing"] = False
                _PROBE_EVENTS[probe_key] = None
        ev.set()


def _start_probe_async(probe_key, lock, cache_dict, refresh_fn_name):
    """在已持有对应 lock 的上下文内安全派生后台单飞刷新线程，启动失败时兜底复位状态。"""
    ev = threading.Event()
    cache_dict["refreshing"] = True
    _PROBE_EVENTS[probe_key] = ev
    try:
        threading.Thread(
            target=_run_probe_singleflight,
            args=(probe_key, lock, cache_dict, refresh_fn_name, ev),
            daemon=True,
        ).start()
    except Exception:
        if _PROBE_EVENTS.get(probe_key) is ev:
            cache_dict["refreshing"] = False
            _PROBE_EVENTS[probe_key] = None
        ev.set()


def _refresh_cloud_sessions():
    with SESSION_CACHE_LOCK:
        start_epoch = SESSION_CACHE.get("epoch", 0)
    inproc = _query_cloud_sessions_inprocess()
    if inproc is not None:
        known, items, error = inproc
    else:
        try:
            proc = subprocess.run(
                ["colab", "sessions"],
                stdin=subprocess.DEVNULL,
                text=True,
                capture_output=True,
                timeout=15,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            known, items, error = False, [], f"查询不可用（{type(exc).__name__}）"
        else:
            if proc.returncode == 0:
                known, items, error = parse_sessions_output(proc.stdout)
            else:
                hint = (proc.stderr or proc.stdout or "").strip().splitlines()
                tail = hint[-1][:120] if hint else ""
                known, items = False, []
                error = f"查询返回码 {proc.returncode}" + (f"：{tail}" if tail else "")
    checked_at = datetime.now().strftime("%H:%M:%S")
    with SESSION_CACHE_LOCK:
        if SESSION_CACHE.get("epoch", 0) != start_epoch:
            return _snapshot_session_cache()
        failures = 0 if known else SESSION_CACHE["consecutive_failures"] + 1
        SESSION_CACHE.update({
            "checked_monotonic": time.monotonic(),
            "checked_at": checked_at,
            "known": known,
            "items": items,
            "error": error,
            "consecutive_failures": failures,
        })
        if _PROBE_EVENTS["session"] is None:
            SESSION_CACHE["refreshing"] = False
        return _snapshot_session_cache()


def get_cloud_sessions(force=False):
    """读取云端活跃会话，带短缓存、Singleflight 单飞去重与后台异步刷新。"""
    now = time.monotonic()
    wait_event = None
    own_event = None
    with SESSION_CACHE_LOCK:
        cached = SESSION_CACHE
        if not force and cached["checked_monotonic"]:
            if now - cached["checked_monotonic"] >= SESSION_CACHE_TTL and not cached["refreshing"]:
                _start_probe_async("session", SESSION_CACHE_LOCK, SESSION_CACHE, "_refresh_cloud_sessions")
            return _snapshot_session_cache()
        if cached["refreshing"] and _PROBE_EVENTS["session"] is not None:
            wait_event = _PROBE_EVENTS["session"]
        else:
            own_event = threading.Event()
            cached["refreshing"] = True
            _PROBE_EVENTS["session"] = own_event
    if wait_event is not None:
        wait_event.wait(timeout=18.0)
        with SESSION_CACHE_LOCK:
            return _snapshot_session_cache()
    return _run_probe_singleflight("session", SESSION_CACHE_LOCK, SESSION_CACHE, "_refresh_cloud_sessions", own_event)


def has_child_process(pid, needle):
    if not pid:
        return False
    procfs_res = _procfs_find_matching(needle, parent_pid=int(pid))
    if procfs_res is not None:
        return procfs_res
    try:
        proc = subprocess.run(
            ["pgrep", "-P", str(pid), "-f", needle],
            text=True,
            capture_output=True,
            timeout=2,
        )
        return proc.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def is_keepalive_running(session_name="", account_id="default"):
    """检测独立会话（setsid）运行的保活进程（按账号命名空间隔离）。"""
    aid, ok = account_pool.parse_account_id(account_id)
    if not ok:
        return False
    ka_key = account_pool.account_scoped_key(aid, session_name) if session_name else ""
    if session_name:
        pid_path = PRIVATE_DIR / f"keepalive-{ka_key}.pid"
        if pid_path.exists():
            try:
                kp = int(pid_path.read_text(encoding="utf-8").strip())
                procfs_info = _procfs_read_pid_state_cmd(kp)
                if procfs_info is not None:
                    state, command = procfs_info
                    if state != "MISSING" and "Z" not in state and "X" not in state and "keepalive.sh" in command:
                        return True
                else:
                    proc = subprocess.run(
                        ["ps", "-p", str(kp), "-o", "stat=,command="],
                        text=True,
                        capture_output=True,
                        timeout=2,
                    )
                    out = proc.stdout.strip()
                    if out and "Z" not in out.split()[0].upper() and "keepalive.sh" in out:
                        return True
            except (OSError, ValueError, subprocess.SubprocessError):
                pass
        if aid != account_pool.DEFAULT_ACCOUNT_ID:
            return False
    pattern = rf"keepalive\.sh {re.escape(session_name)}(\s|$)" if session_name else "keepalive.sh"
    procfs_res = _procfs_find_matching(re.compile(pattern))
    if procfs_res is not None:
        return procfs_res
    try:
        proc = subprocess.run(
            ["pgrep", "-f", pattern],
            text=True,
            capture_output=True,
            timeout=2,
        )
        return proc.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def parse_keepalive_info(active_sess, pid, cfg, account_id="default"):
    """解析保活状态，兼容双保险内核+Torch新格式、带计数格式与旧只读格式（按账号隔离）。"""
    aid, ok = account_pool.parse_account_id(account_id)
    if not ok:
        aid = account_pool.DEFAULT_ACCOUNT_ID
    is_valid_sess = bool(active_sess and active_sess != "?" and SESSION_NAME_RE.match(active_sess))
    ka_key = account_pool.account_scoped_key(aid, active_sess) if is_valid_sess else ""
    running_proc = (is_keepalive_running(active_sess, account_id=aid) if is_valid_sess else False) or (
        has_child_process(pid, "keepalive.sh") if (is_valid_sess and aid == account_pool.DEFAULT_ACCOUNT_ID) else False
    )
    cfg_mode = str((cfg or {}).get("keepaliveMode", "dual") or "dual").lower()
    cfg_torch = bool((cfg or {}).get("keepaliveTorchEnabled", True))
    default_mode_label = (
        "双保险真保活（内核+Torch）"
        if (cfg_mode == "dual" and cfg_torch)
        else ("双保险真保活（仅内核）" if cfg_mode == "dual" else "只读查询会话列表")
    )
    info = {
        "status": "IDLE",
        "count": 0,
        "last_beat": "-",
        "next_beat": "-",
        "mode": default_mode_label,
        "mode_code": cfg_mode,
        "torch_enabled": cfg_torch,
        "torch_info": "",
        "free_vram": "",
        "remote_health": "",
        "exec_ok": True,
        "process_running": running_proc,
        "started_at": 0,
        "elapsed_seconds": 0,
        "vm_boot_at": 0,
        "vm_uptime_seconds": 0,
        "detail": "",
    }
    if not is_valid_sess:
        return info

    kp_log_cache = [None]

    def _get_kp_log_lines():
        if kp_log_cache[0] is None:
            kp_log_path = LOG_DIR / f"keepalive-{ka_key}.log"
            if kp_log_path.exists():
                kp_log_cache[0] = read_tail(kp_log_path, max_bytes=65536).splitlines()
            else:
                kp_log_cache[0] = []
        return kp_log_cache[0]

    def _parse_local_ts(ts_str):
        try:
            return int(datetime.strptime(ts_str, "%Y-%m-%d %H:%M:%S").timestamp())
        except (ValueError, OverflowError, OSError):
            return 0

    def _resolve_ka_started_at(kind_val="", last_ts_str=""):
        # 1. 优先从 keepalive-<ka_key>.log 最后一条 START 记录读取精确启动时刻（单次调用仅读一次）
        lines_to_scan = _get_kp_log_lines()
        if lines_to_scan:
            for ln in reversed(lines_to_scan):
                m_start = re.match(r"^(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})\s+START\b", ln.strip())
                if m_start:
                    ts = _parse_local_ts(m_start.group(1))
                    if ts > 0:
                        return ts
        # 2. 若状态文件本身为 START，直接使用状态时间戳
        if kind_val == "START" and last_ts_str:
            ts = _parse_local_ts(last_ts_str)
            if ts > 0:
                return ts
        # 3. 回退读取运行中 PID 文件的创建时间（mtime）
        if running_proc:
            pid_path = PRIVATE_DIR / f"keepalive-{ka_key}.pid"
            try:
                if pid_path.is_file():
                    mt = int(pid_path.stat().st_mtime)
                    if mt > 0:
                        return mt
            except OSError:
                pass
        # 4. 兜底：若 ALIVE 且保活仍在跑，回退到最近一次心跳时间避免时钟恒为 0
        if kind_val == "ALIVE" and running_proc and last_ts_str:
            ts = _parse_local_ts(last_ts_str)
            if ts > 0:
                return ts
        return 0

    kp_file = PRIVATE_DIR / f"keepalive-{ka_key}.status"
    if not kp_file.exists():
        if running_proc:
            info["status"] = "STARTING"
            st_ts = _resolve_ka_started_at()
            if st_ts > 0:
                info["started_at"] = st_ts
                info["elapsed_seconds"] = max(0, int(time.time()) - st_ts)
        return info

    txt = kp_file.read_text(encoding="utf-8", errors="ignore").strip()
    if not txt:
        return info

    head_match = re.match(
        r"^(ALIVE|START|GONE|UNKNOWN)\s+(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})\s*(.*)$",
        txt,
    )
    if not head_match:
        return info

    kind, last_time_str, detail = head_match.group(1), head_match.group(2), head_match.group(3).strip()
    info["detail"] = _strip_internal_keepalive_tokens(detail)
    info["last_beat"] = last_time_str.split(" ")[-1]

    # 解析双保险内核 + Torch 结构化字段
    if "mode=readonly" in detail or "只读" in detail:
        info["mode_code"] = "readonly"
        info["mode"] = "只读查询会话列表"
    elif "mode=dual" in detail or "双保险" in detail:
        info["mode_code"] = "dual"
        m_torch = re.search(r"\btorch=([^\s）)]+)", detail)
        m_free = re.search(r"\bfree=([^\s）)]+)", detail)
        m_hlth = re.search(r"\bhealth=([^\s）)]+)", detail)
        if m_torch:
            info["torch_info"] = m_torch.group(1)
        if m_free and m_free.group(1) != "-":
            info["free_vram"] = m_free.group(1)
        if m_hlth:
            info["remote_health"] = m_hlth.group(1)
        if "exec_warn=" in detail:
            info["exec_ok"] = False
        if info["torch_info"] and info["torch_info"] not in ("off", "none"):
            info["mode"] = "双保险真保活（内核+Torch）"
        else:
            info["mode"] = "双保险真保活（内核+通道）"
    m_up = re.search(r"\buptime=(\d+)\b", detail)
    parsed_uptime_sec = int(m_up.group(1)) if m_up else 0
    if kind == "ALIVE":
        if "usage_b64=" in detail or "usage_st=" in detail:
            _sync_remote_usage_from_keepalive_detail(detail, active_sess, account_id=aid)
        elif running_proc and ("health=200" in detail) and _is_vps_frp_mode():
            # 热更新前启动的旧版 keepalive.sh 在 health=200 时仍不输出 usage_b64/usage_st，锁内先占位再启线程防并发多建与开机前 180s 假冷却
            now_m = time.monotonic()
            can_spawn = False
            with _KEEPALIVE_RELOAD_LOCK:
                last_ts = _KEEPALIVE_RELOAD_COOLDOWN.get(ka_key, 0.0)
                if ka_key not in _KEEPALIVE_RELOAD_INFLIGHT and (
                    last_ts <= 0.0 or (now_m - last_ts) >= KEEPALIVE_AUTO_RELOAD_COOLDOWN_SEC
                ):
                    _prune_cooldown_dict_locked(_KEEPALIVE_RELOAD_COOLDOWN, now_m)
                    _KEEPALIVE_RELOAD_INFLIGHT.add(ka_key)
                    _KEEPALIVE_RELOAD_COOLDOWN[ka_key] = now_m
                    can_spawn = True
            if can_spawn:
                try:
                    threading.Thread(
                        target=_reload_stale_keepalive_for_session,
                        args=(active_sess,),
                        kwargs={"account_id": aid, "force": False, "pre_claimed": True},
                        daemon=True,
                        name=f"ka-reload-{ka_key[:24]}",
                    ).start()
                except Exception:
                    with _KEEPALIVE_RELOAD_LOCK:
                        _KEEPALIVE_RELOAD_INFLIGHT.discard(ka_key)

    cnt_match = re.search(r"第\s*(\d+)\s*次", detail)
    count = int(cnt_match.group(1)) if cnt_match else 0

    if kind == "ALIVE" and count == 0:
        # 兼容旧格式：从 keepalive-<sess>.log 最后一次 START 之后统计 ALIVE 次数
        kp_log_lines = _get_kp_log_lines()
        if kp_log_lines:
            start_idx = 0
            for idx, line in enumerate(kp_log_lines):
                if " START " in line:
                    start_idx = idx
            count = sum(1 for line in kp_log_lines[start_idx:] if " ALIVE " in line)
        if count == 0:
            count = 1

    info["count"] = count
    if kind == "ALIVE":
        info["status"] = "ONLINE" if (running_proc or pid) else "STALE"
    elif kind == "START":
        info["status"] = "STARTING" if running_proc else "IDLE"
    elif kind == "GONE":
        info["status"] = "GONE"
    else:
        info["status"] = "UNKNOWN"

    if running_proc and info["status"] in ("ONLINE", "STARTING"):
        st_ts = _resolve_ka_started_at(kind_val=kind, last_ts_str=last_time_str)
        if st_ts > 0:
            info["started_at"] = st_ts
            info["elapsed_seconds"] = max(0, int(time.time()) - st_ts)
        max_valid_uptime = 48 * 3600
        vm_boot_at = 0
        if 0 < parsed_uptime_sec <= max_valid_uptime:
            beat_ts = _parse_local_ts(last_time_str) or int(time.time())
            if beat_ts > parsed_uptime_sec:
                vm_boot_at = beat_ts - parsed_uptime_sec
        elif kind == "ALIVE":
            # 若偶发单轮 exec_warn 缺 uptime=，从本轮 START 之后最近一条含 uptime= 的心跳回溯，避免时钟回跳
            lines_scan = _get_kp_log_lines()
            if lines_scan:
                for ln in reversed(lines_scan):
                    s_ln = ln.strip()
                    if re.match(r"^\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\s+START\b", s_ln):
                        break
                    m_prev = re.match(r"^(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})\s+ALIVE\b.*\buptime=(\d+)\b", s_ln)
                    if m_prev:
                        p_up = int(m_prev.group(2))
                        p_ts = _parse_local_ts(m_prev.group(1))
                        if 0 < p_up <= max_valid_uptime and p_ts > p_up:
                            vm_boot_at = p_ts - p_up
                            break
        if vm_boot_at > 0:
            info["vm_boot_at"] = vm_boot_at
            info["vm_uptime_seconds"] = max(parsed_uptime_sec, int(time.time()) - vm_boot_at)
    elif (not running_proc) or info["status"] in ("STALE", "GONE", "IDLE"):
        info["remote_health"] = ""

    if kind in ("ALIVE", "START") and running_proc:
        try:
            last_dt = datetime.strptime(last_time_str, "%Y-%m-%d %H:%M:%S")
            next_dt = last_dt + timedelta(seconds=int(cfg.get("interval", 120)))
            info["next_beat"] = next_dt.strftime("%H:%M:%S")
        except Exception:
            pass
    return info


def is_stopping():
    if not STOPPING_FILE.exists():
        return False
    try:
        age = time.time() - STOPPING_FILE.stat().st_mtime
    except OSError:
        return False
    if age > 300:
        try:
            STOPPING_FILE.unlink(missing_ok=True)
        except OSError:
            pass
        return False
    return True


def watch_stop_process(proc):
    try:
        proc.wait()
    finally:
        pid, _ = get_running_process()
        if not pid:
            try:
                STOPPING_FILE.unlink(missing_ok=True)
            except OSError:
                pass


_ACQUIRE_LINE_RE = re.compile(
    rf"^(\d{{4}}-\d{{2}}-\d{{2}}) (\d{{2}}:\d{{2}}:\d{{2}}) \[({GPU_SLUG_PATTERN})\] (.*)$"
)
_STREAK_RE = re.compile(r"连败\s*(\d+)\s*次")
_WAIT_RE = re.compile(r"退避\s*(\d+)s")
_CB_STREAK_RE = re.compile(r"连续失败\s*(\d+)\s*次")
_START_POOL_RE = re.compile(r"机型池\s*([a-z0-9,]+)")


def parse_acquire_log_metrics(log_path, slugs=GPU_SLUGS, since_epoch=0, default_interval=90):
    """解析抢卡日志（带文件指纹缓存 + 快速时间解析），输出尝试次数、连败数、退避间隔与熔断态。"""
    today = datetime.now().strftime("%Y-%m-%d")
    slug_tuple = tuple(slugs)
    sig = _file_sig(log_path)
    cache_key = (str(log_path), sig, today, slug_tuple, int(since_epoch or 0), int(default_interval or 90))
    with _FILE_CACHE_LOCK:
        cached = _ACQUIRE_METRICS_CACHE.get(cache_key)
        if cached is not None:
            return {k: dict(v) for k, v in cached.items()}

    text = read_tail(log_path, max_bytes=262144) if sig is not None else ""
    per_slug = {}
    for slug in slug_tuple:
        per_slug[slug] = {
            "attempts_today": 0,
            "attempts_round": 0,
            "fail_streak": 0,
            "last_error": "",
            "last_error_zh": "",
            "last_attempt_at": "",
            "next_retry_at": 0,
            "retry_interval": default_interval,
            "explicit_wait": 0,
            "circuit_open": False,
            "circuit_reason": "",
        }

    times_by_slug = {slug: [] for slug in slug_tuple}
    for raw in text.splitlines():
        m = _ACQUIRE_LINE_RE.match(raw.strip())
        if not m:
            continue
        day, clock, slug, body = m.group(1), m.group(2), m.group(3), m.group(4)
        if slug not in per_slug:
            continue
        ts_epoch = _fast_parse_ymdhms_ts(day, clock)
        if ts_epoch <= 0:
            continue

        is_today = (day == today)
        is_round = (since_epoch > 0 and ts_epoch >= since_epoch - 5)
        entry = per_slug[slug]

        if body.startswith("START"):
            if is_round or (since_epoch == 0 and is_today):
                reset_slugs = {slug}
                m_pool = _START_POOL_RE.search(body)
                if m_pool:
                    for ps in m_pool.group(1).split(","):
                        ps_clean = ps.strip().lower()
                        if ps_clean in per_slug:
                            reset_slugs.add(ps_clean)
                for rs in reset_slugs:
                    re_entry = per_slug[rs]
                    re_entry["fail_streak"] = 0
                    re_entry["last_error"] = ""
                    re_entry["last_error_zh"] = ""
                    re_entry["last_attempt_at"] = ""
                    re_entry["explicit_wait"] = 0
                    re_entry["next_retry_at"] = 0
                    re_entry["circuit_open"] = False
                    re_entry["circuit_reason"] = ""
                    times_by_slug[rs].clear()
        elif body.startswith("FAIL"):
            if is_today:
                entry["attempts_today"] += 1
            if is_round:
                entry["attempts_round"] += 1
            if is_round or (since_epoch == 0 and is_today):
                m_streak = _STREAK_RE.search(body)
                if m_streak:
                    entry["fail_streak"] = int(m_streak.group(1))
                else:
                    entry["fail_streak"] += 1
                entry["last_error"] = body[:600]
                entry["last_error_zh"] = humanize_log_text(f"[{slug}] {body}")
                entry["last_attempt_at"] = clock
                entry["circuit_open"] = False
                entry["circuit_reason"] = ""
                entry["explicit_wait"] = 0
                m_wait = _WAIT_RE.search(body)
                if m_wait:
                    entry["explicit_wait"] = int(m_wait.group(1))
                times_by_slug[slug].append(ts_epoch)
        elif body.startswith("OCCUPIED"):
            if is_round or (since_epoch == 0 and is_today):
                entry["fail_streak"] = 0
                entry["last_error"] = body[len("OCCUPIED"):].strip()[:400]
                entry["last_error_zh"] = body[len("OCCUPIED"):].strip()[:400] or "检测到同账号云端已有在线实例，已自动停止本端抢卡"
                entry["last_attempt_at"] = clock
                entry["explicit_wait"] = 0
                entry["next_retry_at"] = 0
                entry["circuit_open"] = False
                entry["circuit_reason"] = ""
                times_by_slug[slug].clear()
        elif body.startswith("CIRCUIT_OPEN"):
            if is_round or (since_epoch == 0 and is_today):
                m_cb_streak = _CB_STREAK_RE.search(body)
                if m_cb_streak:
                    entry["fail_streak"] = int(m_cb_streak.group(1))
                entry["circuit_open"] = True
                entry["circuit_reason"] = body[len("CIRCUIT_OPEN"):].strip()[:300]
                entry["last_attempt_at"] = clock
        elif body.startswith("READY"):
            if is_today:
                entry["attempts_today"] += 1
            if is_round:
                entry["attempts_round"] += 1
            if is_round or (since_epoch == 0 and is_today):
                entry["fail_streak"] = 0
                entry["last_error"] = ""
                entry["last_error_zh"] = ""
                entry["last_attempt_at"] = clock
                entry["explicit_wait"] = 0
                entry["circuit_open"] = False
                entry["circuit_reason"] = ""
                times_by_slug[slug].append(ts_epoch)

    for slug, ts_list in times_by_slug.items():
        entry = per_slug[slug]
        explicit_wait = entry.pop("explicit_wait", 0)
        if ts_list and entry["fail_streak"] > 0 and not entry["circuit_open"]:
            if explicit_wait > 0:
                entry["retry_interval"] = explicit_wait
            else:
                recent = ts_list[-4:]
                gaps = [
                    max(5, cur - prev)
                    for prev, cur in zip(recent, recent[1:])
                ]
                if gaps:
                    entry["retry_interval"] = int(sum(gaps) / len(gaps))
            entry["next_retry_at"] = ts_list[-1] + entry["retry_interval"]

    with _FILE_CACHE_LOCK:
        if len(_ACQUIRE_METRICS_CACHE) > 32:
            _ACQUIRE_METRICS_CACHE.clear()
        _ACQUIRE_METRICS_CACHE[cache_key] = {k: dict(v) for k, v in per_slug.items()}
    return per_slug


def get_external_runtime():
    """探测宿主机侧调度窗口（经只读挂载），同时统计 G4 与 A100 抢卡尝试。"""
    result = {
        "available": False,
        "active": False,
        "phase": "",
        "status_line": "",
        "attempts_today": 0,
        "fail_streak": 0,
        "last_error": "",
        "next_retry_at": 0,
        "retry_interval": 90,
        "log_age_seconds": None,
        "note": "",
    }
    if not HOST_RUNTIME_DIR.is_dir():
        return result
    result["available"] = True

    status_line = read_status_file(HOST_RUNTIME_DIR / "daily-window.status")
    result["status_line"] = status_line
    result["phase"] = status_line.split(None, 1)[0] if status_line else ""

    log_age = None
    for log_name in ("daily-window.log", "acquire-gpu.log", "deploy-unified.log", "deploy-g4.log", "deploy-a100.log"):
        log_path = HOST_RUNTIME_DIR / "logs" / log_name
        if not log_path.exists():
            continue
        try:
            age = time.time() - log_path.stat().st_mtime
        except OSError:
            continue
        if log_age is None or age < log_age:
            log_age = age
    result["log_age_seconds"] = round(log_age) if log_age is not None else None
    result["active"] = result["phase"] in ("PHASE", "RUNNING", "STOP_PENDING")

    metrics = parse_acquire_log_metrics(
        HOST_RUNTIME_DIR / "logs" / "acquire-gpu.log",
        slugs=GPU_SLUGS,
    )
    result["attempts_today"] = sum(metrics[s]["attempts_today"] for s in GPU_SLUGS)
    result["fail_streak"] = max((metrics[s]["fail_streak"] for s in GPU_SLUGS), default=0)
    latest_slug = max(GPU_SLUGS, key=lambda s: metrics[s]["next_retry_at"])
    result["last_error"] = metrics[latest_slug]["last_error"] or next((metrics[s]["last_error"] for s in GPU_SLUGS if metrics[s]["last_error"]), "")
    result["last_error_zh"] = metrics[latest_slug]["last_error_zh"] or next((metrics[s]["last_error_zh"] for s in GPU_SLUGS if metrics[s]["last_error_zh"]), "")
    result["next_retry_at"] = metrics[latest_slug]["next_retry_at"]
    result["retry_interval"] = metrics[latest_slug]["retry_interval"]

    if result["active"] and log_age is not None and log_age > 600:
        result["note"] = "宿主机状态显示运行中，但最近 10 分钟无新日志，请核对窗口是否仍在推进"
    return result


def _snapshot_cache(cache_dict):
    return {k: v for k, v in cache_dict.items() if k not in ("checked_monotonic", "refreshing", "epoch")}


def _refresh_colab_usage():
    with USAGE_CACHE_LOCK:
        start_epoch = USAGE_CACHE.get("epoch", 0)
    result = {
        "checked_at": datetime.now().strftime("%H:%M:%S"),
        "known": False,
        "balance": None,
        "rate": None,
        "assignments": None,
        "error": "",
    }
    inproc = _query_colab_usage_inprocess()
    if inproc is not None:
        result.update(inproc)
    else:
        try:
            proc = subprocess.run(
                ["colab", "usage"],
                stdin=subprocess.DEVNULL,
                text=True,
                capture_output=True,
                timeout=15,
            )
            if proc.returncode == 0:
                balance = re.findall(
                    r"^Current balance: (\d+(?:\.\d+)?) compute units$", proc.stdout, re.M
                )
                rate = re.findall(r"^Usage rate: (\d+(?:\.\d+)?)/hr$", proc.stdout, re.M)
                assigns = re.findall(r"^Active assignments: (\d+)$", proc.stdout, re.M)
                if len(balance) == 1 and len(rate) == 1 and len(assigns) == 1:
                    result.update(
                        known=True,
                        balance=float(balance[0]),
                        rate=float(rate[0]),
                        assignments=int(assigns[0]),
                    )
                else:
                    result["error"] = "用量输出格式无法确认"
            else:
                hint = (proc.stderr or proc.stdout or "").strip().splitlines()
                tail = hint[-1][:120] if hint else ""
                result["error"] = f"查询返回码 {proc.returncode}" + (f"：{tail}" if tail else "")
        except (OSError, subprocess.SubprocessError) as exc:
            result["error"] = f"查询不可用（{type(exc).__name__}）"
    with USAGE_CACHE_LOCK:
        if USAGE_CACHE.get("epoch", 0) != start_epoch:
            return _snapshot_cache(USAGE_CACHE)
        failures = 0 if result["known"] else USAGE_CACHE["consecutive_failures"] + 1
        result["consecutive_failures"] = failures
        USAGE_CACHE.update(result)
        USAGE_CACHE["checked_monotonic"] = time.monotonic()
        if _PROBE_EVENTS["usage"] is None:
            USAGE_CACHE["refreshing"] = False
        return _snapshot_cache(USAGE_CACHE)


def get_colab_usage(force=False):
    """只读查询算力余额与消耗速率，带短缓存、Singleflight 单飞去重与后台异步刷新。"""
    now = time.monotonic()
    wait_event = None
    own_event = None
    with USAGE_CACHE_LOCK:
        if not force and USAGE_CACHE["checked_monotonic"]:
            if now - USAGE_CACHE["checked_monotonic"] >= USAGE_CACHE_TTL and not USAGE_CACHE["refreshing"]:
                _start_probe_async("usage", USAGE_CACHE_LOCK, USAGE_CACHE, "_refresh_colab_usage")
            return _snapshot_cache(USAGE_CACHE)
        if USAGE_CACHE["refreshing"] and _PROBE_EVENTS["usage"] is not None:
            wait_event = _PROBE_EVENTS["usage"]
        else:
            own_event = threading.Event()
            USAGE_CACHE["refreshing"] = True
            _PROBE_EVENTS["usage"] = own_event
    if wait_event is not None:
        wait_event.wait(timeout=18.0)
        with USAGE_CACHE_LOCK:
            return _snapshot_cache(USAGE_CACHE)
    return _run_probe_singleflight("usage", USAGE_CACHE_LOCK, USAGE_CACHE, "_refresh_colab_usage", own_event)


_EXTRA_ACCOUNT_PROBE_LOCK = threading.Lock()
_EXTRA_ACCOUNT_PROBE_CACHE = {}  # account_id -> {"usage": ..., "cloud": ..., "ts": float}
_EXTRA_ACCOUNT_PROBE_EPOCH = {}  # account_id -> int (单调递增，防退登后在途探针回灌旧余额)
_EXTRA_ACCOUNT_PROBE_TTL = 20.0


def _invalidate_account_probe_cache(account_id=None):
    with _EXTRA_ACCOUNT_PROBE_LOCK:
        if account_id is None:
            for k in list(_EXTRA_ACCOUNT_PROBE_EPOCH.keys()) + list(_EXTRA_ACCOUNT_PROBE_CACHE.keys()):
                _EXTRA_ACCOUNT_PROBE_EPOCH[k] = _EXTRA_ACCOUNT_PROBE_EPOCH.get(k, 0) + 1
            _EXTRA_ACCOUNT_PROBE_CACHE.clear()
        else:
            key = str(account_id).strip().lower()
            _EXTRA_ACCOUNT_PROBE_EPOCH[key] = _EXTRA_ACCOUNT_PROBE_EPOCH.get(key, 0) + 1
            _EXTRA_ACCOUNT_PROBE_CACHE.pop(key, None)


def _probe_extra_account_cli(account_id):
    """在非默认账号隔离沙箱内通过子进程查询 usage 与 sessions（100% 线程安全，不污染主账号）。"""
    aid = str(account_id or "").strip().lower()
    now_str = datetime.now().strftime("%H:%M:%S")
    usage_res = {
        "checked_at": now_str,
        "known": False,
        "balance": None,
        "rate": None,
        "assignments": None,
        "error": "",
    }
    cloud_res = {
        "checked_at": now_str,
        "known": False,
        "items": [],
        "error": "",
    }
    if not account_pool.has_account_token(PRIVATE_DIR, aid):
        usage_res["error"] = "尚未完成 Google 授权登录"
        cloud_res["known"] = True
        return usage_res, cloud_res

    rc_u, out_u, err_u = account_pool.run_colab_cli_for_account(PRIVATE_DIR, aid, ["usage"], timeout=15)
    if rc_u == 0:
        bal = re.findall(r"^Current balance: (\d+(?:\.\d+)?) compute units$", out_u, re.M)
        rate = re.findall(r"^Usage rate: (\d+(?:\.\d+)?)/hr$", out_u, re.M)
        assigns = re.findall(r"^Active assignments: (\d+)$", out_u, re.M)
        if len(bal) == 1 and len(rate) == 1 and len(assigns) == 1:
            usage_res.update(
                known=True,
                balance=float(bal[0]),
                rate=float(rate[0]),
                assignments=int(assigns[0]),
            )
        else:
            usage_res["error"] = "用量输出格式无法确认"
    else:
        hint = (err_u or out_u or "").strip().splitlines()
        tail = hint[-1][:120] if hint else ""
        usage_res["error"] = f"查询返回码 {rc_u}" + (f"：{tail}" if tail else "")

    rc_s, out_s, err_s = account_pool.run_colab_cli_for_account(PRIVATE_DIR, aid, ["sessions"], timeout=15)
    if rc_s == 0:
        known_s, items_s, err_msg_s = parse_sessions_output(out_s)
        cloud_res.update(known=known_s, items=items_s, error=err_msg_s)
    else:
        hint = (err_s or out_s or "").strip().splitlines()
        tail = hint[-1][:120] if hint else ""
        cloud_res["error"] = f"查询返回码 {rc_s}" + (f"：{tail}" if tail else "")
    return usage_res, cloud_res


_EXTRA_ACCOUNT_PROBE_INFLIGHT = {}


def _copy_extra_snapshot(cached):
    return dict(cached["usage"]), {
        **cached["cloud"],
        "items": [dict(x) for x in cached["cloud"].get("items") or []],
    }


def _run_extra_account_probe_and_store(aid, ev=None):
    with _EXTRA_ACCOUNT_PROBE_LOCK:
        start_epoch = _EXTRA_ACCOUNT_PROBE_EPOCH.get(aid, 0)
    try:
        usage_res, cloud_res = _probe_extra_account_cli(aid)
        if account_pool.get_account(PRIVATE_DIR, aid) is not None and account_pool.has_account_token(PRIVATE_DIR, aid):
            with _EXTRA_ACCOUNT_PROBE_LOCK:
                if _EXTRA_ACCOUNT_PROBE_EPOCH.get(aid, 0) == start_epoch:
                    _EXTRA_ACCOUNT_PROBE_CACHE[aid] = {
                        "usage": dict(usage_res),
                        "cloud": {**cloud_res, "items": [dict(x) for x in cloud_res.get("items") or []]},
                        "ts": time.monotonic(),
                    }
        return usage_res, cloud_res
    finally:
        with _EXTRA_ACCOUNT_PROBE_LOCK:
            if ev is not None and _EXTRA_ACCOUNT_PROBE_INFLIGHT.get(aid) is ev:
                _EXTRA_ACCOUNT_PROBE_INFLIGHT.pop(aid, None)
            if ev is not None:
                ev.set()


def _get_extra_account_snapshot(account_id, force=False):
    """非默认账号探针缓存：支持 Singleflight 单飞与过期后台异步刷新，绝不阻塞 HTTP 线程池。"""
    aid, ok = account_pool.parse_account_id(account_id)
    if not ok or aid == account_pool.DEFAULT_ACCOUNT_ID:
        return (
            {"known": False, "balance": None, "rate": None, "assignments": 0, "error": "无效账号"},
            {"known": False, "items": [], "error": "无效账号"},
        )
    now = time.monotonic()
    if not force:
        wait_ev = None
        cached_stale = None
        should_bg = False
        bg_ev = None
        with _EXTRA_ACCOUNT_PROBE_LOCK:
            cached = _EXTRA_ACCOUNT_PROBE_CACHE.get(aid)
            if cached and (now - cached["ts"]) < _EXTRA_ACCOUNT_PROBE_TTL:
                return _copy_extra_snapshot(cached)
            if cached:
                cached_stale = _copy_extra_snapshot(cached)
                if aid not in _EXTRA_ACCOUNT_PROBE_INFLIGHT:
                    bg_ev = threading.Event()
                    _EXTRA_ACCOUNT_PROBE_INFLIGHT[aid] = bg_ev
                    should_bg = True
            else:
                existing_ev = _EXTRA_ACCOUNT_PROBE_INFLIGHT.get(aid)
                if existing_ev is not None:
                    wait_ev = existing_ev
                else:
                    bg_ev = threading.Event()
                    _EXTRA_ACCOUNT_PROBE_INFLIGHT[aid] = bg_ev
                    should_bg = True

        if cached_stale is not None:
            if should_bg and bg_ev is not None:
                threading.Thread(
                    target=_run_extra_account_probe_and_store, args=(aid, bg_ev), daemon=True
                ).start()
            return cached_stale

        if wait_ev is not None:
            wait_ev.wait(timeout=18.0)
            with _EXTRA_ACCOUNT_PROBE_LOCK:
                c2 = _EXTRA_ACCOUNT_PROBE_CACHE.get(aid)
                if c2:
                    return _copy_extra_snapshot(c2)
            return (
                {"known": False, "balance": None, "rate": None, "assignments": 0, "error": "探针刷新中"},
                {"known": False, "items": [], "error": "探针刷新中"},
            )
        return _run_extra_account_probe_and_store(aid, bg_ev)

    return _run_extra_account_probe_and_store(aid, None)


def get_account_usage(account_id, force=False):
    aid, ok = account_pool.parse_account_id(account_id)
    if not ok:
        return {"known": False, "balance": None, "rate": None, "assignments": 0, "error": "无效账号标识"}
    if aid == account_pool.DEFAULT_ACCOUNT_ID:
        return get_colab_usage(force=force)
    u, _ = _get_extra_account_snapshot(aid, force=force)
    return u


def get_account_cloud_sessions(account_id, force=False):
    aid, ok = account_pool.parse_account_id(account_id)
    if not ok:
        return {"known": False, "items": [], "error": "无效账号标识"}
    if aid == account_pool.DEFAULT_ACCOUNT_ID:
        return get_cloud_sessions(force=force)
    _, c = _get_extra_account_snapshot(aid, force=force)
    return c


_ACCOUNT_BLOCKER_META = {
    "NO_AUTH": {
        "title": "未授权登录",
        "detail": "该账号尚未完成 Google Colab 网页授权登录",
        "fix_label": "去授权登录",
        "fix_url": "",
    },
    "AUTH_EXPIRED": {
        "title": "授权已过期",
        "detail": "该账号 Colab 登录凭据已过期或被吊销，请重新网页授权",
        "fix_label": "重新授权",
        "fix_url": "",
    },
    "NO_GCP_PROJECT": {
        "title": "缺少 GCP 工作区项目",
        "detail": "该 Google 账号下未检测到可用的 ACTIVE GCP 项目，无法调用官方 Colab API；请先在 Google Cloud 创建项目或手动填入已有 Project ID",
        "fix_label": "去创建 GCP 项目",
        "fix_url": "https://console.cloud.google.com/projectcreate",
    },
    "API_NOT_ENABLED": {
        "title": "未启用 Colab API",
        "detail": "目标 GCP 项目未启用 colaboratory.googleapis.com 服务，请启用后点重新检测",
        "fix_label": "去启用 Colab API",
        "fix_url": "https://console.cloud.google.com/apis/library/colaboratory.googleapis.com",
    },
    "WORKSPACE_BLOCKED": {
        "title": "组织策略禁止访问",
        "detail": "当前 Google Workspace 组织/教育账号管理员限制了 Colab API，请联系管理员放行或换用个人账号",
        "fix_label": "查看账号说明",
        "fix_url": "https://colab.research.google.com/",
    },
    "BILLING_PENDING": {
        "title": "账单或预授权保证金未就绪",
        "detail": "该账号 Google Pay 账单、预授权保证金或付费配置尚未生效，请在官网核对后点重新检测",
        "fix_label": "检查 Colab 账单",
        "fix_url": "https://colab.research.google.com/signup",
    },
    "ZERO_BALANCE": {
        "title": "算力余额不足（0 CU）",
        "detail": "当前余额为 0 CU（免费层无法稳跑高配 GPU），请充值计算单元或订阅 Colab Pro/Pay-As-You-Go",
        "fix_label": "去购买算力单元",
        "fix_url": "https://colab.research.google.com/signup",
    },
    "BELOW_CU_FLOOR": {
        "title": "低于最低 CU 保底线",
        "detail": "当前账号余额已低于或达到设定的最低剩余 CU 保底线，请调低保底线或充值",
        "fix_label": "调整 CU 保底线",
        "fix_url": "",
    },
    "VERIFICATION_REQUIRED": {
        "title": "需在官网完成安全验证/条款确认",
        "detail": "Google 触发了安全验证或服务条款确认（如人机验证/首次确认），请用该账号打开 Colab 网页手动连接一次后点重新检测",
        "fix_label": "打开 Colab 验证",
        "fix_url": "https://colab.research.google.com/",
    },
    "GPU_TIER_INELIGIBLE": {
        "title": "当前套餐不支持所选高配卡",
        "detail": "当前账号订阅层级无权申请该高配 GPU，请升级订阅或改选兼容卡型",
        "fix_label": "查看 Colab 套餐",
        "fix_url": "https://colab.research.google.com/signup",
    },
    "CLOUD_OCCUPIED": {
        "title": "云端已有运行中实例",
        "detail": "受 1 账号 1 机硬限制，请先接管/释放云端已有实例或换其他空闲账号",
        "fix_label": "去管理云端实例",
        "fix_url": "",
    },
}

_DEFERRED_ORPHANS_LOCK = threading.Lock()
_ONBOARDING_INFLIGHT_LOCK = threading.Lock()
_ONBOARDING_INFLIGHT = set()
_ONBOARDING_INFLIGHT_TOKENS = {}
_ONBOARDING_PROGRESS = {}


def _release_onboarding_slot(aid, run_token):
    """按运行令牌精确释放占坑与进度，防止双层 finally 误清后续新启动线程的状态。"""
    with _ONBOARDING_INFLIGHT_LOCK:
        cur_tok = _ONBOARDING_INFLIGHT_TOKENS.get(aid)
        if cur_tok is not None and cur_tok is not run_token:
            return
        _ONBOARDING_INFLIGHT.discard(aid)
        _ONBOARDING_INFLIGHT_TOKENS.pop(aid, None)
        _ONBOARDING_PROGRESS.pop(aid, None)


def _set_onboarding_progress(account_id, step, total, stage, label, msg, reset_started=False):
    """线程安全地更新指定账号后台准入检测的实时分步进度。"""
    aid, ok = account_pool.parse_account_id(account_id)
    if not ok:
        return
    now_mono = time.monotonic()
    with _ONBOARDING_INFLIGHT_LOCK:
        prev = _ONBOARDING_PROGRESS.get(aid) or {}
        started_mono = now_mono if (reset_started or not prev.get("started_mono")) else prev["started_mono"]
        _ONBOARDING_PROGRESS[aid] = {
            "step": int(step),
            "total": int(total),
            "stage": str(stage or ""),
            "label": str(label or ""),
            "msg": str(msg or ""),
            "started_mono": started_mono,
            "updated_at": datetime.now().strftime("%H:%M:%S"),
        }


def _get_onboarding_progress(account_id):
    """返回指定账号正在进行中的分步检测进度快照（非进行中返回 None）。"""
    aid, ok = account_pool.parse_account_id(account_id)
    if not ok:
        return None
    with _ONBOARDING_INFLIGHT_LOCK:
        if aid not in _ONBOARDING_INFLIGHT:
            return None
        prog = _ONBOARDING_PROGRESS.get(aid)
        if not prog:
            return {
                "step": 1,
                "total": 3,
                "stage": "sync_usage",
                "label": "同步算力余额与云端状态",
                "msg": "步骤 1/3：正在同步账号余额与云端实例…",
                "elapsed_s": 0,
                "updated_at": datetime.now().strftime("%H:%M:%S"),
            }
        elapsed = max(0, int(round(time.monotonic() - float(prog.get("started_mono") or time.monotonic()))))
        return {
            "step": int(prog.get("step") or 1),
            "total": int(prog.get("total") or 3),
            "stage": str(prog.get("stage") or ""),
            "label": str(prog.get("label") or ""),
            "msg": str(prog.get("msg") or ""),
            "elapsed_s": elapsed,
            "updated_at": str(prog.get("updated_at") or ""),
        }


def _classify_account_blocker_text(err_text):
    """将 Colab API / CLI 原始报错映射为结构化阻断码（无匹配返回空字符串）。"""
    low = str(err_text or "").lower()
    if not low:
        return ""
    if any(k in low for k in ("captcha", "recaptcha", "are you still there", "verification required", "human verification", "terms of service", "tos_not_accepted", "abuse", "account_restricted", "challenge")):
        return "VERIFICATION_REQUIRED"
    if any(k in low for k in ("no active gcp", "没有可用的 active gcp", "user_project_missing", "project_error", "无法列举 gcp 项目")):
        return "NO_GCP_PROJECT"
    if any(k in low for k in ("service_disabled", "colaboratory.googleapis.com has not been used", "未能启用", "未能在账号 gcp 项目", "api has not been used")):
        return "API_NOT_ENABLED"
    if any(k in low for k in ("workspace", "organization policy", "org policy", "admin has disabled", "domain policy")):
        return "WORKSPACE_BLOCKED"
    if any(k in low for k in ("billing_disabled", "payment_required", "billing account", "pre-authorization", "payment profile", "billing not enabled")):
        return "BILLING_PENDING"
    if any(k in low for k in ("insufficient compute units", "compute units exhausted", "out of compute units", "0 compute units", "balance is 0", "not enough compute units")):
        return "ZERO_BALANCE"
    if any(k in low for k in ("auth_error", "unauthenticated", "invalid_grant", "token expired", "401", "keyring")):
        return "AUTH_EXPIRED"
    if ("permission_denied" in low or "403" in low) and any(k in low for k in ("accelerator", "tier", "subscription", "plan", "eligible", "not allowed", "gpu")):
        return "GPU_TIER_INELIGIBLE"
    return ""


def _deferred_orphans_path():
    return PRIVATE_DIR / "deferred-orphans.json"


def _orphan_storage_key(account_id, endpoint):
    aid, ok = account_pool.parse_account_id(account_id)
    if not ok:
        return ""
    ep = str(endpoint or "").strip()
    if not ep:
        return ""
    return f"{aid}::{ep}"


def load_deferred_orphans():
    """读取后端跨端持久化的「暂不处理」外部孤儿实例列表。"""
    with _DEFERRED_ORPHANS_LOCK:
        p = _deferred_orphans_path()
        if not p.is_file():
            return []
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
        except Exception:
            return []
        raw_items = data.get("items") if isinstance(data, dict) else (data if isinstance(data, list) else [])
        clean = []
        seen = set()
        for it in raw_items or []:
            if not isinstance(it, dict):
                continue
            aid, ok = account_pool.parse_account_id(it.get("account_id"))
            ep = str(it.get("endpoint") or "").strip()
            if not ok or not ep or len(ep) > 160:
                continue
            k = f"{aid}::{ep}"
            if k in seen:
                continue
            seen.add(k)
            clean.append({
                "key": k,
                "account_id": aid,
                "endpoint": ep,
                "deferred_at": str(it.get("deferred_at") or ""),
            })
        return clean


def _save_deferred_orphans_unlocked(items):
    p = _deferred_orphans_path()
    payload = {"version": 1, "items": items}
    _write_private_file_0600(p, json.dumps(payload, ensure_ascii=False, indent=2) + "\n")


def set_deferred_orphan(account_id, endpoint, deferred=True):
    """新增或移除后端跨端持久化的「暂不处理」外部孤儿实例标记。"""
    aid, ok_id = account_pool.parse_account_id(account_id)
    if not ok_id:
        return {"ok": False, "msg": "无效的账号标识"}
    ep = str(endpoint or "").strip()
    if not ep or len(ep) > 160 or any(ch in ep for ch in ("\r", "\n", " ")):
        return {"ok": False, "msg": "无效的外部实例 Endpoint 标识"}
    target_key = f"{aid}::{ep}"
    with _DEFERRED_ORPHANS_LOCK:
        items = []
        p = _deferred_orphans_path()
        if p.is_file():
            try:
                raw = json.loads(p.read_text(encoding="utf-8"))
                items = [x for x in (raw.get("items") if isinstance(raw, dict) else []) if isinstance(x, dict)]
            except Exception:
                items = []
        kept = [x for x in items if str(x.get("key") or "") != target_key]
        if deferred:
            kept.append({
                "key": target_key,
                "account_id": aid,
                "endpoint": ep,
                "deferred_at": datetime.now().isoformat(timespec="seconds"),
            })
        _save_deferred_orphans_unlocked(kept)
    return {
        "ok": True,
        "deferred": bool(deferred),
        "key": target_key,
        "deferred_orphans": kept,
        "msg": "已写入跨端「暂不处理」记忆（换设备不再弹窗，云端消失后自动清理）" if deferred else "已恢复显示该外部未纳管实例",
    }


def prune_deferred_orphans(machine_items, known_account_ids=None):
    """当对应账号云端探针明确 known 时，自动清理云端已彻底消失的过期暂不处理记录。"""
    known_set = {str(x).strip().lower() for x in (known_account_ids or []) if str(x).strip()}
    if not known_set:
        return load_deferred_orphans()
    live_orphan_keys = set()
    for it in (machine_items or []):
        if not isinstance(it, dict) or not it.get("orphaned"):
            continue
        k = _orphan_storage_key(it.get("account_id"), it.get("endpoint"))
        if k:
            live_orphan_keys.add(k)
    with _DEFERRED_ORPHANS_LOCK:
        p = _deferred_orphans_path()
        if not p.is_file():
            return []
        try:
            raw = json.loads(p.read_text(encoding="utf-8"))
            items = [x for x in (raw.get("items") if isinstance(raw, dict) else []) if isinstance(x, dict)]
        except Exception:
            return []
        kept = []
        changed = False
        for it in items:
            aid = str(it.get("account_id") or "default").strip().lower() or "default"
            k = str(it.get("key") or _orphan_storage_key(aid, it.get("endpoint")))
            if aid in known_set and k not in live_orphan_keys:
                changed = True
                continue
            kept.append(it)
        if changed:
            _save_deferred_orphans_unlocked(kept)
        return kept


def clear_deferred_orphans_for_account(account_id):
    """账号登出或删除时同步清理该账号的跨端暂不处理记录。"""
    aid, ok_id = account_pool.parse_account_id(account_id)
    if not ok_id:
        return
    with _DEFERRED_ORPHANS_LOCK:
        p = _deferred_orphans_path()
        if not p.is_file():
            return
        try:
            raw = json.loads(p.read_text(encoding="utf-8"))
            items = [x for x in (raw.get("items") if isinstance(raw, dict) else []) if isinstance(x, dict)]
        except Exception:
            return
        kept = [x for x in items if str(x.get("account_id") or "default").strip().lower() != aid]
        if len(kept) != len(items):
            _save_deferred_orphans_unlocked(kept)


def _extract_slot_blocked_gpus(sdata):
    """提取槽位触发 GPU_TIER_INELIGIBLE 阻断时的目标显卡集合（兼容旧版 status.json 与 a100/a100_std 映射）。

    优先级：
    1) 新版权威字段 blocker_gpu（精确到 slug，区分 a100 与 a100_std）；
    2) last_error 中经 GPU 白名单校验的 `allocating <accel>`（绝不用多卡池首选 preferred_gpu 覆盖实际触发 403 的卡型，
       亦绝不把 `allocating runtime/gpu/resources` 等自然语言词误当成显卡标识导致误放行）；
    3) 仅当旧版 gpu_pool 长度 <= 1（非多卡池）且 preferred_gpu 合法时回退；多卡池无法确定具体卡型时返回空集。
    """
    if not isinstance(sdata, dict):
        return set()
    valid_gpus = {str(k).strip().lower() for k in model_catalog.GPU_BY_ID.keys()}
    explicit = str(sdata.get("blocker_gpu") or "").strip().lower()
    if explicit in valid_gpus:
        return {explicit}
    raw_pool = sdata.get("gpu_pool")
    prev_pool = (
        [str(g).strip().lower() for g in raw_pool if str(g).strip().lower() in valid_gpus]
        if isinstance(raw_pool, list)
        else []
    )
    last_err = str(sdata.get("last_error") or "")
    for m in re.finditer(r"\ballocating\s+([a-z0-9_]+)\b", last_err, flags=re.I):
        accel = str(m.group(1) or "").strip().lower()
        if accel == "a100":
            # slot_worker.py 中 a100 与 a100_std 传给 Colab API 的加速器名均为 A100
            matched = {g for g in prev_pool if g in ("a100", "a100_std")}
            return matched if matched else {"a100", "a100_std"}
        if accel in valid_gpus:
            return {accel}
    if len(prev_pool) <= 1:
        pref = str(sdata.get("preferred_gpu") or (prev_pool[0] if prev_pool else "")).strip().lower()
        if pref in valid_gpus:
            return {pref}
    return set()


def _configured_slot_spec_for_blocker_check(sid, cfg):
    if not isinstance(cfg, dict):
        return None
    machines = cfg.get("machines")
    if isinstance(machines, list) and machines:
        for idx, m in enumerate(machines[:MAX_MACHINES], start=1):
            if not isinstance(m, dict):
                continue
            m_sid = clamp_int(m.get("slot_id", idx), 1, MAX_MACHINES, idx)
            if m_sid == sid:
                return m
        return None
    if sid == 1 and isinstance(cfg.get("gpuPool"), list):
        return {
            "slot_id": 1,
            "accountId": account_pool.DEFAULT_ACCOUNT_ID,
            "gpuPool": list(cfg.get("gpuPool") or []),
        }
    return None


def _is_slot_blocker_stale_for_config(sid, sdata, cfg):
    """判断已停止槽位的历史 blocked 记录是否已因改配（移除不兼容卡型/改绑账号/删槽）而过期。"""
    if not isinstance(sdata, dict) or sdata.get("state") != "blocked":
        return False
    if not isinstance(cfg, dict):
        return False
    spec = _configured_slot_spec_for_blocker_check(sid, cfg)
    if spec is None:
        has_machines = bool(isinstance(cfg.get("machines"), list) and cfg.get("machines"))
        has_single_pool = isinstance(cfg.get("gpuPool"), list)
        return has_machines or has_single_pool
    slot_aid = str(sdata.get("account_id") or account_pool.DEFAULT_ACCOUNT_ID).strip().lower() or account_pool.DEFAULT_ACCOUNT_ID
    cfg_aid = str(spec.get("accountId") or account_pool.DEFAULT_ACCOUNT_ID).strip().lower() or account_pool.DEFAULT_ACCOUNT_ID
    if cfg_aid != slot_aid:
        return True
    if str(sdata.get("blocker_code") or "").strip() == "GPU_TIER_INELIGIBLE":
        cur_pool = {str(g).strip().lower() for g in (spec.get("gpuPool") or []) if str(g).strip()}
        blocked_gpus = _extract_slot_blocked_gpus(sdata)
        if blocked_gpus:
            return blocked_gpus.isdisjoint(cur_pool)
        prev_pool = {str(g).strip().lower() for g in (sdata.get("gpu_pool") or []) if str(g).strip()}
        if prev_pool and cur_pool != prev_pool:
            return True
    return False


def _reset_slot_blocked_file_unlocked(st_path: Path, sdata: dict) -> bool:
    """在已持有 SLOT_OP_LOCK 的前提下，以 0600 权限原子重置已退出槽位的阻断状态文件。"""
    updated = dict(sdata)
    updated["state"] = "stopped"
    updated["pid"] = 0
    updated["session"] = ""
    updated["blocker_code"] = ""
    updated["blocker_title"] = ""
    updated["blocker_action"] = ""
    updated["blocker_gpu"] = ""
    updated["last_error"] = ""
    updated["updated_at"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    payload = json.dumps(updated, ensure_ascii=False, indent=2).encode("utf-8")
    tmp_st = st_path.with_name(f"{st_path.name}.tmp")
    fd = None
    try:
        fd = os.open(str(tmp_st), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.fchmod(fd, 0o600)
        except (AttributeError, OSError):
            pass
        fh = os.fdopen(fd, "wb")
        fd = None
        with fh:
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_st, st_path)
        sdata.clear()
        sdata.update(updated)
        return True
    except OSError:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            tmp_st.unlink(missing_ok=True)
        except OSError:
            pass
        return False


def _clear_slot_blocked_status_files(*, slot_ids=None, account_id=None, only_stale_for_cfg=None, assume_locked=False):
    """原子清理已退出槽位状态文件中的过期/已修复 Fail-Fast 阻断，防止账号与槽位永久死锁。"""
    target_aid = None
    if account_id is not None:
        parsed_aid, ok_aid = account_pool.parse_account_id(account_id)
        if not ok_aid:
            return []
        target_aid = parsed_aid
    if slot_ids is not None:
        sids = []
        for x in slot_ids:
            if isinstance(x, bool):
                continue
            try:
                iv = int(x)
            except (TypeError, ValueError):
                continue
            if 1 <= iv <= MAX_MACHINES and iv not in sids:
                sids.append(iv)
    else:
        sids = list(range(1, MAX_MACHINES + 1))

    def _do():
        eff_stale_cfg = only_stale_for_cfg
        if eff_stale_cfg is not None and CONFIG_FILE.is_file():
            try:
                eff_stale_cfg = load_config()
            except Exception:
                eff_stale_cfg = only_stale_for_cfg
        cleared = []
        for sid in sids:
            if get_slot_worker_pid(sid):
                continue
            st_path = PRIVATE_DIR / f"slot-{sid}.status.json"
            if not st_path.is_file():
                continue
            try:
                sdata = json.loads(st_path.read_text(encoding="utf-8"))
            except Exception:
                continue
            if not isinstance(sdata, dict) or sdata.get("state") != "blocked":
                continue
            s_aid = str(sdata.get("account_id") or account_pool.DEFAULT_ACCOUNT_ID).strip().lower() or account_pool.DEFAULT_ACCOUNT_ID
            if target_aid is not None and s_aid != target_aid:
                continue
            if eff_stale_cfg is not None and not _is_slot_blocker_stale_for_config(sid, sdata, eff_stale_cfg):
                continue
            if _reset_slot_blocked_file_unlocked(st_path, sdata):
                cleared.append(sid)
        return cleared

    if assume_locked:
        return _do()
    with SLOT_OP_LOCK:
        return _do()


def _find_slot_blocked_state_for_account(account_id, cfg=None):
    """从独立槽位状态文件中读取目标账号最新一次仍有效的 Fail-Fast 阻断记录（自动忽略已改配过期的阻断）。"""
    aid = str(account_id or "default").strip().lower() or "default"
    eff_cfg = cfg if isinstance(cfg, dict) else None
    if eff_cfg is None:
        try:
            eff_cfg = load_config()
        except Exception:
            eff_cfg = None
    for sid in range(1, MAX_MACHINES + 1):
        st_path = PRIVATE_DIR / f"slot-{sid}.status.json"
        if not st_path.is_file():
            continue
        try:
            sdata = json.loads(st_path.read_text(encoding="utf-8"))
        except Exception:
            continue
        if not isinstance(sdata, dict):
            continue
        s_aid = str(sdata.get("account_id") or "default").strip().lower() or "default"
        if s_aid == aid and sdata.get("state") == "blocked" and sdata.get("blocker_code"):
            if not get_slot_worker_pid(sid) and eff_cfg is not None and _is_slot_blocker_stale_for_config(sid, sdata, eff_cfg):
                continue
            return {
                "blocker_code": str(sdata.get("blocker_code") or ""),
                "blocker_title": str(sdata.get("blocker_title") or ""),
                "blocker_detail": str(sdata.get("last_error") or sdata.get("blocker_action") or ""),
            }
    return None


def build_account_readiness(account_id, usage_snap, cloud_snap, token_present, cfg=None, cloud_occupied=False, occ_reason=""):
    """聚合构建账号 L1–L6 结构化准入就绪度（决定是否可在槽位下拉框选择与启动；非法 ID 绝不回退 default）。"""
    aid, ok_aid = account_pool.parse_account_id(account_id)
    if not ok_aid:
        return {
            "ready": False,
            "selectable": False,
            "status": "blocked",
            "checking": False,
            "blocker_code": "INVALID_ACCOUNT",
            "blocker_title": "非法账号标识",
            "blocker_detail": "账号标识格式非法，无法读取准入状态",
            "fix_label": "",
            "fix_url": "",
            "gcp_project": "",
            "api_enabled": False,
            "cpu_check": {"status": "idle", "msg": "", "checked_at": ""},
            "checked_at": "",
        }
    saved = account_pool.load_account_readiness(PRIVATE_DIR, aid)
    gcp_project = account_pool.get_account_project_id(PRIVATE_DIR, aid) or str(saved.get("gcp_project") or "")
    cpu_check = saved.get("cpu_check") if isinstance(saved.get("cpu_check"), dict) else {"status": "idle", "msg": "", "checked_at": ""}
    with _ONBOARDING_INFLIGHT_LOCK:
        checking_now = aid in _ONBOARDING_INFLIGHT
    check_progress = _get_onboarding_progress(aid) if checking_now else None
    if checking_now and cpu_check.get("status") != "running":
        cpu_check = {
            **cpu_check,
            "status": "running",
            "msg": (check_progress or {}).get("msg") or "正在自动检测 GCP 工作区与纯 CPU 零扣费连通性…",
        }

    auth_h = get_auth_health(cloud_snap or {}, usage_snap or {})
    u_known = bool((usage_snap or {}).get("known"))
    try:
        bal = float((usage_snap or {}).get("balance")) if (u_known and (usage_snap or {}).get("balance") is not None) else None
    except (TypeError, ValueError):
        bal = None
    min_rem_cu = resolve_account_cu_policy(cfg, aid)["min_remaining_cu"]

    blocker_code = ""
    blocker_detail = ""
    err_blob = f"{(usage_snap or {}).get('error', '')} {(cloud_snap or {}).get('error', '')}".strip()

    if not token_present and not u_known:
        blocker_code = "NO_AUTH"
    elif checking_now:
        # 正在执行实时准入检测时，暂不沿用上次残留阻断红框，避免与「检测中…」状态自相矛盾
        blocker_code = ""
        blocker_detail = ""
    elif not auth_h.get("ok", True):
        blocker_code = _classify_account_blocker_text(err_blob) or "AUTH_EXPIRED"
        blocker_detail = auth_h.get("msg") or err_blob
    elif u_known and bal is not None and bal <= 0:
        # 若此前探测记录了账单待验证则优先提示账单，否则提示 0 CU
        if saved.get("blocker_code") == "BILLING_PENDING":
            blocker_code = "BILLING_PENDING"
            blocker_detail = str(saved.get("blocker_detail") or "")
        else:
            blocker_code = "ZERO_BALANCE"
    elif u_known and bal is not None and min_rem_cu > 0 and bal <= min_rem_cu + 1e-6:
        blocker_code = "BELOW_CU_FLOOR"
        blocker_detail = f"当前余额 {bal:.2f} CU 已低于/达到最低保底线 {min_rem_cu:.2f} CU"
    elif saved.get("blocker_code"):
        blocker_code = str(saved.get("blocker_code") or "")
        blocker_detail = str(saved.get("blocker_detail") or "")
    else:
        slot_blk = _find_slot_blocked_state_for_account(aid, cfg=cfg)
        if slot_blk:
            blocker_code = slot_blk["blocker_code"]
            blocker_detail = slot_blk["blocker_detail"]

    if not blocker_code and not checking_now and not u_known and err_blob:
        inferred = _classify_account_blocker_text(err_blob)
        if inferred:
            blocker_code = inferred
            blocker_detail = err_blob

    meta = _ACCOUNT_BLOCKER_META.get(blocker_code, {})
    if blocker_code:
        status = "blocked"
        ready = False
        selectable = False
    elif checking_now:
        status = "checking"
        ready = False
        selectable = False
    elif cloud_occupied:
        status = "occupied"
        ready = False
        # 已通过 L1-L5 仅云端有实例时允许查看但启动阶段按 1 账号 1 机保护
        selectable = True
        meta = _ACCOUNT_BLOCKER_META["CLOUD_OCCUPIED"]
        blocker_detail = occ_reason or meta["detail"]
    elif not u_known:
        status = "unknown"
        ready = False
        selectable = bool(token_present)
        blocker_detail = err_blob or "正在同步账号算力余额"
    else:
        status = "ready"
        ready = True
        selectable = True

    return {
        "ready": ready,
        "selectable": selectable,
        "status": status,
        "checking": checking_now,
        "check_progress": check_progress,
        "blocker_code": blocker_code if blocker_code else ("CLOUD_OCCUPIED" if cloud_occupied else ""),
        "blocker_title": meta.get("title", "") if (blocker_code or cloud_occupied) else "",
        "blocker_detail": blocker_detail or meta.get("detail", ""),
        "fix_label": meta.get("fix_label", ""),
        "fix_url": meta.get("fix_url", ""),
        "gcp_project": gcp_project,
        "api_enabled": bool(saved.get("api_enabled", bool(gcp_project))),
        "cpu_check": cpu_check,
        "last_probe_msg": str(saved.get("last_probe_msg") or ""),
        "checked_at": str(saved.get("updated_at") or ""),
    }


def _save_account_readiness_if_exists(aid, payload):
    """写盘前复核账号仍存在，防止后台探针在账号删除后重建孤儿目录与 readiness.json。"""
    if account_pool.get_account(PRIVATE_DIR, aid) is None:
        return None
    return account_pool.save_account_readiness(PRIVATE_DIR, aid, payload)


def run_account_readiness_probe(account_id="default", project_override="", run_cpu_check=True, _reserved_token=None):
    """在指定账号隔离沙箱内执行 L1–L6 准入检查 + 可选纯 CPU 零扣费实测，结果持久化至 readiness.json。"""
    aid, ok_id = account_pool.parse_account_id(account_id)
    if not ok_id:
        return {"ok": False, "msg": "无效的账号标识"}
    acct = account_pool.get_account(PRIVATE_DIR, aid)
    if not acct:
        if _reserved_token is not None:
            _release_onboarding_slot(aid, _reserved_token)
        return {"ok": False, "msg": f"未找到账号：{aid}"}

    total_steps = 3 if run_cpu_check else 2
    run_token = _reserved_token
    with _ONBOARDING_INFLIGHT_LOCK:
        if run_token is None:
            if aid in _ONBOARDING_INFLIGHT:
                return {"ok": False, "checking": True, "account_id": aid, "msg": f"账号「{acct['label']}」准入检测正在进行中，请稍候…"}
            run_token = object()
            _ONBOARDING_INFLIGHT.add(aid)
            _ONBOARDING_INFLIGHT_TOKENS[aid] = run_token
    _set_onboarding_progress(
        aid, 1, total_steps, "sync_usage",
        "同步算力余额与云端实例",
        f"步骤 1/{total_steps}：正在同步「{acct['label']}」的算力余额与云端实例状态…",
        reset_started=True,
    )
    prev_saved_rd = account_pool.load_account_readiness(PRIVATE_DIR, aid)
    try:
        # 1) 刷新账号余额与云端会话
        if aid == account_pool.DEFAULT_ACCOUNT_ID:
            usage = get_colab_usage(force=True)
            cloud = get_cloud_sessions(force=True)
            _, tok_ok = _has_local_colab_token()
        else:
            _invalidate_account_probe_cache(aid)
            usage, cloud = _get_extra_account_snapshot(aid, force=True)
            tok_ok = account_pool.has_account_token(PRIVATE_DIR, aid)

        if not tok_ok and not usage.get("known"):
            snap = {
                "blocker_code": "NO_AUTH",
                "blocker_detail": "尚未完成 Google 授权登录",
                "gcp_project": "",
                "api_enabled": False,
                "last_probe_msg": "该账号尚未完成 Google 授权登录",
                "cpu_check": {"status": "idle", "msg": "未登录，跳过实测", "checked_at": datetime.now().strftime("%H:%M:%S")},
            }
            _save_account_readiness_if_exists(aid, snap)
            return {"ok": False, "account_id": aid, "msg": "该账号尚未登录授权", "readiness": snap}

        # 2) 零扣费 L2/L3/L4 探测（GCP 工作区 + Colab API + 订阅）
        _set_onboarding_progress(
            aid, 2, total_steps, "probe_gcp",
            "探测 GCP 工作区与 Colab API",
            f"步骤 2/{total_steps}：正在探测 GCP 工作区项目与 Colab API 权限…",
        )
        api_script = ROOT / "scripts" / "ninfer" / "colab_api_assign.py"
        env = account_pool.build_account_env(PRIVATE_DIR, aid)
        cmd = [account_pool.resolve_colab_python(), str(api_script), "--probe-readiness"]
        if str(project_override or "").strip():
            cmd += ["--project", str(project_override).strip()]
        probe_res = {"ok": False, "blocker_code": "", "detail": "", "gcp_project": "", "api_enabled": False}
        try:
            proc = subprocess.run(cmd, env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=45)
            out_txt = (proc.stdout or "").strip()
            if out_txt:
                last_line = out_txt.splitlines()[-1].strip()
                parsed = json.loads(last_line)
                if isinstance(parsed, dict):
                    probe_res = parsed
            else:
                err_txt = (proc.stderr or "").strip()
                probe_res["detail"] = redact_secrets(err_txt[:240]) or f"探针返回码 {proc.returncode}"
                probe_res["blocker_code"] = _classify_account_blocker_text(err_txt) or ("NO_GCP_PROJECT" if proc.returncode != 0 else "")
        except subprocess.TimeoutExpired:
            probe_res["detail"] = "探测 GCP 工作区与 Colab API 超时"
        except Exception as exc:
            probe_res["detail"] = f"执行准入探针异常：{type(exc).__name__}"

        now_hms = datetime.now().strftime("%H:%M:%S")
        if not probe_res.get("ok"):
            b_code = str(probe_res.get("blocker_code") or "NO_GCP_PROJECT")
            detail_msg = redact_secrets(str(probe_res.get("detail") or "")) or "账号工作区/API 未通过检测"
            snap = {
                "blocker_code": b_code,
                "blocker_detail": detail_msg,
                "gcp_project": str(probe_res.get("gcp_project") or account_pool.get_account_project_id(PRIVATE_DIR, aid)),
                "api_enabled": bool(probe_res.get("api_enabled")),
                "last_probe_msg": detail_msg,
                "cpu_check": {"status": "idle", "msg": "工作区/API 未通过，未执行纯 CPU 实测", "checked_at": now_hms},
            }
            _save_account_readiness_if_exists(aid, snap)
            _append_window_log(f"账号「{acct['label']}」准入检测未通过（{b_code}）：{detail_msg[:140]}")
            return {"ok": False, "account_id": aid, "msg": detail_msg, "readiness": snap}

        gcp_pid = str(probe_res.get("gcp_project") or account_pool.get_account_project_id(PRIVATE_DIR, aid))
        prev_cpu = prev_saved_rd.get("cpu_check") if isinstance(prev_saved_rd.get("cpu_check"), dict) else {}
        snap = {
            "blocker_code": "",
            "blocker_detail": "",
            "gcp_project": gcp_pid,
            "api_enabled": True,
            "last_probe_msg": f"GCP 工作区 {gcp_pid} 与 Colab API 已就绪" if gcp_pid else "GCP 工作区与 Colab API 已就绪",
            "cpu_check": prev_cpu if (not run_cpu_check and prev_cpu.get("status") == "passed") else {"status": "idle", "msg": "", "checked_at": now_hms},
        }

        # 3) 若开启自动纯 CPU 零扣费实测（A1）：先核查云端是否已有活跃机，有则安全跳过绝不冲撞 1 账号 1 机
        occ, occ_reason, _ = _check_account_cloud_occupied(aid, usage_snap=usage, cloud_snap=cloud)
        if run_cpu_check:
            if occ:
                snap["cpu_check"] = {
                    "status": "skipped_occupied",
                    "msg": f"云端已有运行中实例（{occ_reason}），已跳过纯 CPU 实测防冲突",
                    "checked_at": now_hms,
                }
                snap["last_probe_msg"] = snap["cpu_check"]["msg"]
            else:
                _set_onboarding_progress(
                    aid, 3, total_steps, "cpu_diag",
                    "纯 CPU 零扣费实测验证",
                    f"步骤 3/{total_steps}：正在申请纯 CPU 实例验证连通性（零 GPU 扣费，测完立即释放）…",
                )
                _save_account_readiness_if_exists(aid, {
                    **snap,
                    "cpu_check": {"status": "running", "msg": "正在执行纯 CPU 零扣费实测验证…", "checked_at": now_hms},
                })
                diag = run_connectivity_diag(target="cpu", account_id=aid)

                def _is_diag_lock_busy(d):
                    m = str((d or {}).get("msg") or "")
                    return (not (d or {}).get("ok")) and ("已有连通性自检正在执行" in m or "调度正在启动中" in m)

                if _is_diag_lock_busy(diag):
                    for _wait_try in range(6):
                        if account_pool.get_account(PRIVATE_DIR, aid) is None:
                            break
                        _set_onboarding_progress(
                            aid, 3, total_steps, "cpu_diag",
                            "等待连通性自检通道",
                            f"步骤 3/{total_steps}：另一项自检或启动任务正在执行，等待通道释放（第 {_wait_try + 1}/6 次）…",
                        )
                        time.sleep(3)
                        if account_pool.get_account(PRIVATE_DIR, aid) is None:
                            break
                        diag = run_connectivity_diag(target="cpu", account_id=aid)
                        if not _is_diag_lock_busy(diag):
                            break
                if diag.get("ok") and diag.get("passed"):
                    snap["cpu_check"] = {
                        "status": "passed",
                        "msg": f"纯 CPU 零扣费实测通过（{diag.get('duration_s', 0)}s，已立即释放）",
                        "duration_s": diag.get("duration_s", 0),
                        "checked_at": datetime.now().strftime("%H:%M:%S"),
                    }
                    snap["last_probe_msg"] = snap["cpu_check"]["msg"]
                elif _is_diag_lock_busy(diag):
                    # 通道持续繁忙时绝不覆盖原有 passed 记录，也不误判为失败
                    if prev_cpu.get("status") == "passed":
                        snap["cpu_check"] = dict(prev_cpu)
                    else:
                        snap["cpu_check"] = {
                            "status": "skipped_busy",
                            "msg": "另一项自检/启动正在占用通道，GCP 工作区与 API 已通过，可稍后点「重检/验机」补跑纯 CPU 实测",
                            "checked_at": datetime.now().strftime("%H:%M:%S"),
                        }
                    snap["last_probe_msg"] = snap["cpu_check"]["msg"]
                else:
                    diag_text = f"{diag.get('diagnosis') or ''} {diag.get('detail') or ''} {diag.get('msg') or ''}"
                    b_code = _classify_account_blocker_text(diag_text)
                    fail_msg = redact_secrets(str(diag.get("diagnosis") or diag.get("msg") or "纯 CPU 实测未通过"))[:240]
                    if b_code:
                        snap["blocker_code"] = b_code
                        snap["blocker_detail"] = fail_msg
                    snap["cpu_check"] = {
                        "status": "failed",
                        "msg": fail_msg,
                        "duration_s": diag.get("duration_s", 0),
                        "checked_at": datetime.now().strftime("%H:%M:%S"),
                    }
                    snap["last_probe_msg"] = fail_msg

        _save_account_readiness_if_exists(aid, snap)
        if not snap.get("blocker_code"):
            # 已定契约（1B）：账号主动重检通过后一并清除该账号已退出槽位的全部历史阻断（含账号级阻断
            # 与 GPU_TIER_INELIGIBLE），兼作用户升级 Colab 订阅套餐后的显式手动解锁入口。
            _clear_slot_blocked_status_files(account_id=aid)
        final_msg = snap.get("last_probe_msg") or snap["cpu_check"].get("msg") or probe_res.get("detail") or "账号准入检测完成"
        _append_window_log(f"账号「{acct['label']}」准入检测完成：{final_msg[:140]}")
        return {
            "ok": not bool(snap.get("blocker_code")),
            "account_id": aid,
            "msg": final_msg,
            "readiness": snap,
        }
    finally:
        _release_onboarding_slot(aid, run_token)


def trigger_account_onboarding_check(account_id="default", run_cpu_check=True):
    """后台异步触发新账号授权后的 L1–L6 准入检查 + 纯 CPU 零扣费实测（不阻塞 HTTP 返回）。"""
    if str(os.environ.get("COLAB_DISABLE_AUTO_ONBOARDING_CHECK") or "").strip().lower() in ("1", "true", "yes"):
        return False
    aid, ok_id = account_pool.parse_account_id(account_id)
    if not ok_id:
        return False
    acct = account_pool.get_account(PRIVATE_DIR, aid)
    if acct is None:
        return False
    acct_lbl = acct.get("label") or aid
    total_steps = 3 if run_cpu_check else 2
    run_token = object()
    with _ONBOARDING_INFLIGHT_LOCK:
        if aid in _ONBOARDING_INFLIGHT:
            return False
        _ONBOARDING_INFLIGHT.add(aid)
        _ONBOARDING_INFLIGHT_TOKENS[aid] = run_token
        _ONBOARDING_PROGRESS[aid] = {
            "step": 1,
            "total": total_steps,
            "stage": "sync_usage",
            "label": "同步算力余额与云端实例",
            "msg": f"步骤 1/{total_steps}：正在同步「{acct_lbl}」的算力余额与云端实例状态…",
            "started_mono": time.monotonic(),
            "updated_at": datetime.now().strftime("%H:%M:%S"),
        }

    def _worker():
        try:
            run_account_readiness_probe(aid, run_cpu_check=run_cpu_check, _reserved_token=run_token)
        except Exception as exc:
            _append_window_log(f"账号「{acct_lbl}」后台准入检测异常：{type(exc).__name__}")
        finally:
            _release_onboarding_slot(aid, run_token)

    threading.Thread(target=_worker, daemon=True).start()
    return True


def set_account_gcp_project(account_id, project_id, verify=True, run_cpu_check=False):
    """为指定账号手动配置并校验独立 GCP Quota Project ID（隔离写盘，绝不污染主账号）。"""
    aid, ok_id = account_pool.parse_account_id(account_id)
    if not ok_id:
        return {"ok": False, "msg": "无效的账号标识"}
    if account_pool.get_account(PRIVATE_DIR, aid) is None:
        return {"ok": False, "msg": f"未找到账号：{aid}"}
    clean_pid = str(project_id or "").strip()
    try:
        account_pool.set_account_project_id(PRIVATE_DIR, aid, clean_pid)
    except ValueError as exc:
        return {"ok": False, "msg": str(exc)}
    if not clean_pid:
        account_pool.clear_account_readiness(PRIVATE_DIR, aid)
        _clear_slot_blocked_status_files(account_id=aid)
        return {"ok": True, "msg": f"已清除账号 {aid} 的手动 GCP 项目设置，下次将重新自动发现", "accounts": get_accounts_overview(load_config())}
    if verify:
        res = run_account_readiness_probe(aid, project_override=clean_pid, run_cpu_check=bool(run_cpu_check))
        res["accounts"] = get_accounts_overview(load_config())
        return res
    return {"ok": True, "msg": f"已保存账号 {aid} 的 GCP 项目：{clean_pid}", "gcp_project": clean_pid, "accounts": get_accounts_overview(load_config())}


def get_accounts_overview(cfg=None, force=False, default_usage=None, default_cloud=None):
    """汇总所有已登记 Colab 账号的状态、余额、活跃实例数与已绑定机器槽位（严禁回显任何令牌）。"""
    accounts = account_pool.list_accounts(PRIVATE_DIR)
    machines = (cfg or {}).get("machines") if isinstance((cfg or {}).get("machines"), list) else []
    bound_map = {}
    for idx, m in enumerate(machines[:MAX_MACHINES], start=1):
        if not isinstance(m, dict):
            continue
        aid = account_pool.normalize_account_id(m.get("accountId"))
        bound_map.setdefault(aid, []).append(int(m.get("slot_id") or idx))

    active_workers = list_active_slot_workers()
    running_acct_slots = {}
    for sid in active_workers.keys():
        raid = _get_running_slot_account_id(sid)
        running_acct_slots.setdefault(raid, []).append(sid)

    cli_installed, def_token_present = _has_local_colab_token()
    overview = []
    for acct in accounts:
        aid = acct["id"]
        if aid == account_pool.DEFAULT_ACCOUNT_ID:
            u = default_usage if isinstance(default_usage, dict) else get_colab_usage(force=force)
            c = default_cloud if isinstance(default_cloud, dict) else get_cloud_sessions(force=force)
            tok_ok = bool(def_token_present)
        else:
            tok_ok = account_pool.has_account_token(PRIVATE_DIR, aid)
            if tok_ok:
                u, c = _get_extra_account_snapshot(aid, force=force)
            else:
                u = {"known": False, "balance": None, "rate": None, "assignments": 0, "error": "尚未授权登录"}
                c = {"known": True, "items": [], "error": ""}
        authorized = bool(u.get("known") or (c.get("known") and tok_ok) or tok_ok)
        occ, occ_reason, occ_info = _check_account_cloud_occupied(aid, usage_snap=u, cloud_snap=c)
        email_val = (acct.get("email") or "").strip()
        has_proj_cache = account_pool.has_account_project_cache(PRIVATE_DIR, aid)
        has_rate_cache = account_pool.has_account_rate_cache(PRIVATE_DIR, aid)
        local_state_items = []
        if tok_ok:
            local_state_items.append("keyring OAuth 令牌")
        if email_val:
            local_state_items.append("账号邮箱记录")
        if has_proj_cache:
            local_state_items.append("colab-api-project.txt")
        if has_rate_cache:
            local_state_items.append("API 退避冷却状态")
        has_any_local = bool(local_state_items or authorized)
        readiness_obj = build_account_readiness(
            aid, u, c, tok_ok, cfg=cfg, cloud_occupied=occ, occ_reason=occ_reason
        )
        overview.append({
            "id": aid,
            "label": acct["label"],
            "email": email_val,
            "is_default": bool(acct.get("is_default")),
            "cli_installed": cli_installed,
            "token_present": tok_ok,
            "authorized": authorized,
            "has_project_cache": has_proj_cache,
            "gcp_project": readiness_obj.get("gcp_project") or "",
            "has_rate_cache": has_rate_cache,
            "has_any_local_state": has_any_local,
            "local_state_items": local_state_items,
            "known": bool(u.get("known")),
            "cloud_known": bool(c.get("known")),
            "balance": u.get("balance"),
            "rate": u.get("rate"),
            "assignments": u.get("assignments") if u.get("assignments") is not None else len(c.get("items") or []),
            "cloud_occupied": occ,
            "cloud_occupied_reason": occ_reason,
            "has_orphan": bool(occ_info.get("has_orphan")),
            "error": "" if u.get("known") else (u.get("error") or c.get("error") or ""),
            "bound_slot_ids": bound_map.get(aid, []),
            "running_slot_ids": running_acct_slots.get(aid, []),
            "readiness": readiness_obj,
        })
    return overview


def delete_colab_account_safe(account_id, abort_if_bound=False):
    """安全删除非默认 Colab 账号：持 SLOT_OP_LOCK + _CONFIG_LOCK 防 TOCTOU 竞态，清理遗留配置引用与探针缓存。"""
    aid, ok_id = account_pool.parse_account_id(account_id, default="")
    if not ok_id or not aid:
        return {"ok": False, "msg": "非法账号标识"}
    if aid == account_pool.DEFAULT_ACCOUNT_ID:
        return {"ok": False, "msg": "默认主账号不可删除（可使用「清除登录态」清除授权）"}
    with SLOT_OP_LOCK:
        blockers = _get_account_running_blockers(aid)
        if blockers["stopping"]:
            return {"ok": False, "code": "system_stopping", "msg": "控制台正在执行全局停止释放流程，请等待停止完成后再删除账号"}
        if blockers["reasons"]:
            return {"ok": False, "code": "account_running", "msg": f"该账号正被运行中的{'、'.join(blockers['reasons'])}使用，请先停止后再删除账号"}
        with _CONFIG_LOCK:
            cur_cfg = load_config()
            cur_ms = cur_cfg.get("machines") if isinstance(cur_cfg.get("machines"), list) else []
            is_bound = any(isinstance(m, dict) and str(m.get("accountId") or "").strip().lower() == aid for m in cur_ms)
            if abort_if_bound and is_bound:
                return {"ok": False, "code": "account_bound", "msg": f"账号 {aid} 已绑定到机器槽位，跳过移除"}
            ok, msg = account_pool.delete_account(PRIVATE_DIR, aid)
            if ok:
                _disarm_account_keepalive_auto_reapply(aid)
                _cancel_colab_oauth_flows_for_account(aid)
                _invalidate_account_probe_cache(aid)
                account_pool.clear_account_local_caches(PRIVATE_DIR, aid, clear_project_cache=True)
                clear_deferred_orphans_for_account(aid)
                _clear_cu_guard_baseline(account_id=aid)
                _clear_slot_blocked_status_files(account_id=aid, assume_locked=True)
                if is_bound:
                    kept_ms = [m for m in cur_ms if not (isinstance(m, dict) and str(m.get("accountId") or "").strip().lower() == aid)]
                    if not kept_ms:
                        first_m = dict(cur_ms[0])
                        first_m["accountId"] = account_pool.DEFAULT_ACCOUNT_ID
                        first_m["slot_id"] = 1
                        kept_ms = [first_m]
                    else:
                        if not list_active_slot_workers():
                            for i_m, m_obj in enumerate(kept_ms, start=1):
                                m_obj["slot_id"] = i_m
                    cur_cfg["machines"] = kept_ms
                    cur_cfg["targetMachines"] = len(kept_ms)
                    save_config(cur_cfg)
                    _cleanup_orphan_slot_files(cur_cfg, assume_locked=True)
                    _clear_slot_blocked_status_files(only_stale_for_cfg=cur_cfg, assume_locked=True)
                _append_window_log(msg)
    return {"ok": ok, "msg": msg, "accounts": get_accounts_overview(load_config())}


def resolve_local_api_token():
    """在未配 ninfer.env 的无 VPS 本机直连模式下，读取持久化随机本地令牌（绝不暴露给前端）。"""
    tok_file = PRIVATE_DIR / "credentials" / "local-api.token"
    if tok_file.is_file():
        try:
            return tok_file.read_text(encoding="utf-8", errors="ignore").strip()
        except OSError:
            pass
    return ""


_SAFE_DISPLAY_HOST_RE = re.compile(r"^(?:\[[0-9a-fA-F:]+\]|[A-Za-z0-9](?:[A-Za-z0-9._-]{0,251}[A-Za-z0-9])?)$")


def _extract_display_host(request_host):
    """从 HTTP Host / X-Forwarded-Host 中安全提取展示主机名（去除端口与非法字符）。"""
    raw = str(request_host or "").strip()
    if not raw:
        return ""
    raw = raw.split(",", 1)[0].strip()
    if not raw or any(ch in raw for ch in ("\r", "\n", "/", "\\", " ", "@", "?", "#")):
        return ""
    if raw.startswith("["):
        end = raw.find("]")
        if end < 0:
            return ""
        host = raw[: end + 1]
    else:
        host = raw.rsplit(":", 1)[0] if ":" in raw else raw
    host = host.strip()
    if not host or not _SAFE_DISPLAY_HOST_RE.fullmatch(host):
        return ""
    return host


def resolve_endpoint_info(request_host="", request_proto=""):
    """读取对话入口摘要（VPS 公网固定域名 vs 免 VPS 按当前访问主机动态展示，绝不暴露密钥）。"""
    kv = read_env_kv(PRIVATE_DIR / "credentials" / "ninfer.env")
    vps_host = (kv.get("VPS_HOST") or "").strip()
    frp_token = (kv.get("FRP_TOKEN") or "").strip()
    subdomain = (kv.get("LLM_SUBDOMAIN") or "").strip()
    model_id = (kv.get("MODEL_ID") or "").strip()
    local_port = clamp_int(
        kv.get("LOCAL_FORWARD_PORT") or os.environ.get("COLAB_LOCAL_LLM_PORT") or 18080,
        1024,
        65535,
        18080,
    )
    has_vps_frp = bool(vps_host and frp_token and subdomain)
    if has_vps_frp:
        return {
            "access_mode": "vps_frp",
            "access_label": "VPS 固定公网",
            "access_hint": f"给 AI 客户端填的固定地址：https://{subdomain}/v1（未开机显示 502 属正常待机）",
            "subdomain": subdomain,
            "display_host": subdomain,
            "health_url": f"https://{subdomain}/health",
            "base_url": f"https://{subdomain}",
            "vps_host": vps_host,
            "local_port": local_port,
            "model_id": model_id,
            "env_ready": bool(kv.get("API_TOKEN")),
        }
    display_host = _extract_display_host(request_host) or "127.0.0.1"
    raw_host_first = str(request_host or "").split(",", 1)[0].strip()
    explicit_port = ""
    if raw_host_first:
        if raw_host_first.startswith("[") and "]:" in raw_host_first:
            explicit_port = raw_host_first.rsplit("]:", 1)[1].strip()
        elif not raw_host_first.startswith("[") and ":" in raw_host_first:
            explicit_port = raw_host_first.rsplit(":", 1)[1].strip()
    has_explicit_port = bool(explicit_port)
    valid_explicit_port = ""
    if explicit_port.isdigit():
        p_num = int(explicit_port)
        if 1 <= p_num <= 65535:
            valid_explicit_port = str(p_num)
    proto = str(request_proto or "").strip().lower()
    is_loopback = display_host.lower() in ("127.0.0.1", "localhost", "[::1]", "::1")
    # 通过 HTTPS 或反向代理标准端口域名访问时，直接复用同域名 /v1（无需暴露 :18080；非标准 HTTPS 端口如 :8443 予以保留）
    if proto == "https" or (raw_host_first and not has_explicit_port and not is_loopback):
        scheme = "https" if proto == "https" else "http"
        host_with_port = (
            f"{display_host}:{valid_explicit_port}"
            if (scheme == "https" and valid_explicit_port and valid_explicit_port != "443")
            else display_host
        )
        base_url = f"{scheme}://{host_with_port}"
        return {
            "access_mode": "local_forward",
            "access_label": "同域名反代直连",
            "access_hint": f"已通过当前域名同端口透传推理接口：{base_url}/v1（免暴露 18080 端口，支持 Cloudflare / Nginx）",
            "subdomain": host_with_port,
            "display_host": display_host,
            "health_url": f"http://127.0.0.1:{local_port}/health",
            "base_url": base_url,
            "vps_host": "",
            "local_port": local_port,
            "model_id": model_id,
            "env_ready": True,
        }
    return {
        "access_mode": "local_forward",
        "access_label": "本机直连转发",
        "access_hint": f"未配置 VPS/域名，已自动按当前访问入口映射：http://{display_host}:{local_port}/v1（免域名免 VPS）",
        "subdomain": f"{display_host}:{local_port}",
        "display_host": display_host,
        "health_url": f"http://127.0.0.1:{local_port}/health",
        "base_url": f"http://{display_host}:{local_port}",
        "vps_host": "",
        "local_port": local_port,
        "model_id": model_id,
        "env_ready": True,
    }


def _refresh_public_health():
    ep = resolve_endpoint_info()
    result = {
        "checked_at": datetime.now().strftime("%H:%M:%S"),
        "known": False,
        "ok": False,
        "code": None,
        "url": ep["health_url"],
        "error": "",
    }
    try:
        req = urllib.request.Request(
            ep["health_url"],
            headers={"User-Agent": f"colab-gpu-console/{APP_VERSION} (health probe)"},
        )
        with urllib.request.urlopen(req, timeout=4) as resp:
            result.update(known=True, ok=(resp.status == 200), code=resp.status)
    except urllib.error.HTTPError as exc:
        result.update(known=True, ok=False, code=exc.code)
    except Exception as exc:
        result["error"] = type(exc).__name__
    with HEALTH_CACHE_LOCK:
        HEALTH_CACHE.update(result)
        HEALTH_CACHE["checked_monotonic"] = time.monotonic()
        if _PROBE_EVENTS["health"] is None:
            HEALTH_CACHE["refreshing"] = False
        return _snapshot_cache(HEALTH_CACHE)


def get_public_health(force=False):
    """检查公网推理服务健康端点（带短缓存、Singleflight 单飞去重与后台异步刷新）。"""
    now = time.monotonic()
    wait_event = None
    own_event = None
    with HEALTH_CACHE_LOCK:
        if not force and HEALTH_CACHE["checked_monotonic"]:
            if now - HEALTH_CACHE["checked_monotonic"] >= HEALTH_CACHE_TTL and not HEALTH_CACHE["refreshing"]:
                _start_probe_async("health", HEALTH_CACHE_LOCK, HEALTH_CACHE, "_refresh_public_health")
            return _snapshot_cache(HEALTH_CACHE)
        if HEALTH_CACHE["refreshing"] and _PROBE_EVENTS["health"] is not None:
            wait_event = _PROBE_EVENTS["health"]
        else:
            own_event = threading.Event()
            HEALTH_CACHE["refreshing"] = True
            _PROBE_EVENTS["health"] = own_event
    if wait_event is not None:
        wait_event.wait(timeout=8.0)
        with HEALTH_CACHE_LOCK:
            return _snapshot_cache(HEALTH_CACHE)
    return _run_probe_singleflight("health", HEALTH_CACHE_LOCK, HEALTH_CACHE, "_refresh_public_health", own_event)


def _refresh_vps_tunnel_status():
    ep = resolve_endpoint_info()
    vps_host = ep["vps_host"]
    result = {
        "checked_at": datetime.now().strftime("%H:%M:%S"),
        "mode": ep["access_mode"],
        "known": False,
        "ok": False,
        "host": vps_host,
        "port": 7000 if ep["access_mode"] == "vps_frp" else ep["local_port"],
        "latency_ms": None,
        "error": "",
    }
    if ep["access_mode"] == "local_forward":
        result.update(
            known=True,
            ok=True,
            host="127.0.0.1",
            latency_ms=0.0,
            error="",
        )
    else:
        t0 = time.monotonic()
        try:
            with socket.create_connection((vps_host, 7000), timeout=3):
                result.update(
                    known=True,
                    ok=True,
                    latency_ms=round((time.monotonic() - t0) * 1000, 1),
                )
        except OSError as exc:
            result.update(
                known=True,
                ok=False,
                error=f"7000 端口不可达（{type(exc).__name__}），请检查 VPS frps 与防火墙",
            )
    with VPS_CACHE_LOCK:
        VPS_CACHE.update(result)
        VPS_CACHE["checked_monotonic"] = time.monotonic()
        if _PROBE_EVENTS["vps"] is None:
            VPS_CACHE["refreshing"] = False
        return _snapshot_cache(VPS_CACHE)


def get_vps_tunnel_status(force=False):
    """探测 VPS 侧 frps 7000/tcp 控制端口连通性（带短缓存、Singleflight 单飞去重与后台异步刷新）。"""
    now = time.monotonic()
    wait_event = None
    own_event = None
    with VPS_CACHE_LOCK:
        if not force and VPS_CACHE["checked_monotonic"]:
            if now - VPS_CACHE["checked_monotonic"] >= VPS_CACHE_TTL and not VPS_CACHE["refreshing"]:
                _start_probe_async("vps", VPS_CACHE_LOCK, VPS_CACHE, "_refresh_vps_tunnel_status")
            return _snapshot_cache(VPS_CACHE)
        if VPS_CACHE["refreshing"] and _PROBE_EVENTS["vps"] is not None:
            wait_event = _PROBE_EVENTS["vps"]
        else:
            own_event = threading.Event()
            VPS_CACHE["refreshing"] = True
            _PROBE_EVENTS["vps"] = own_event
    if wait_event is not None:
        wait_event.wait(timeout=8.0)
        with VPS_CACHE_LOCK:
            return _snapshot_cache(VPS_CACHE)
    return _run_probe_singleflight("vps", VPS_CACHE_LOCK, VPS_CACHE, "_refresh_vps_tunnel_status", own_event)


def fetch_status_probes(force=False):
    """拉取四项外部探针：热缓存非强刷直取零排队，冷启动或强刷复用常驻线程池并行执行。"""
    if not force:
        all_warm = bool(
            SESSION_CACHE["checked_monotonic"]
            and USAGE_CACHE["checked_monotonic"]
            and HEALTH_CACHE["checked_monotonic"]
            and VPS_CACHE["checked_monotonic"]
        )
        if all_warm:
            return {
                "cloud": get_cloud_sessions(False),
                "usage": get_colab_usage(False),
                "public_health": get_public_health(False),
                "vps_tunnel": get_vps_tunnel_status(False),
            }
    f_cloud = PROBE_EXECUTOR.submit(get_cloud_sessions, force)
    f_usage = PROBE_EXECUTOR.submit(get_colab_usage, force)
    f_health = PROBE_EXECUTOR.submit(get_public_health, force)
    f_vps = PROBE_EXECUTOR.submit(get_vps_tunnel_status, force)
    return {
        "cloud": f_cloud.result(),
        "usage": f_usage.result(),
        "public_health": f_health.result(),
        "vps_tunnel": f_vps.result(),
    }


def get_drive_cache_status():
    """真实读取本地 rclone 凭据状态与最近一次部署缓存恢复记录（带文件指纹缓存）。"""
    rclone_path = PRIVATE_DIR / "credentials" / "rclone.conf"
    env_path = PRIVATE_DIR / "credentials" / "ninfer.env"
    log_sigs = []
    for log_name in ("deploy-unified.log", "deploy-g4.log", "deploy-a100.log"):
        for base in (LOG_DIR, HOST_RUNTIME_DIR / "logs"):
            lf = base / log_name
            log_sigs.append((str(lf), _file_sig(lf)))
    cache_key = (str(rclone_path), _file_sig(rclone_path), str(env_path), _file_sig(env_path), tuple(log_sigs))
    with _FILE_CACHE_LOCK:
        if _DRIVE_CACHE_STATUS_CACHE["key"] == cache_key and _DRIVE_CACHE_STATUS_CACHE["value"] is not None:
            cached_val = _DRIVE_CACHE_STATUS_CACHE["value"]
            return {
                **cached_val,
                "rclone_remotes": list(cached_val["rclone_remotes"]),
                "last_cache": dict(cached_val["last_cache"]) if cached_val["last_cache"] else None,
            }

    rclone_ready = False
    rclone_remotes = []
    if rclone_path.is_file():
        try:
            text = rclone_path.read_text(encoding="utf-8", errors="ignore")
            rclone_remotes = re.findall(r"^\[([^\]]+)\]", text, re.M)
            rclone_ready = "gdrive" in rclone_remotes
        except OSError:
            pass

    ep = resolve_endpoint_info()

    last_cache = None
    for log_name in ("deploy-unified.log", "deploy-g4.log", "deploy-a100.log"):
        for base in (LOG_DIR, HOST_RUNTIME_DIR / "logs"):
            lf = base / log_name
            if not lf.is_file():
                continue
            tail = read_tail(lf, max_bytes=65536)
            matches = re.findall(
                r"CACHE stage=(\S+) asset=(\S+) result=(\S+) seconds=([0-9.]+)",
                tail,
            )
            if matches:
                stage, asset, res, secs = matches[-1]
                mtime = datetime.fromtimestamp(lf.stat().st_mtime).strftime("%m-%d %H:%M")
                last_cache = {
                    "stage": stage,
                    "asset": asset,
                    "result": res,
                    "seconds": float(secs),
                    "updated_at": mtime,
                }
                break
        if last_cache:
            break

    if rclone_ready:
        channel_text = "原生 Drive + 云盘直连 API（零 rclone 防风控）就绪"
        channel_state = "ready"
    else:
        channel_text = "仅原生 Drive / HF 备用（未配置本地 rclone.conf [gdrive]）"
        channel_state = "degraded"

    res_obj = {
        "env_ready": ep["env_ready"],
        "rclone_ready": rclone_ready,
        "rclone_remotes": rclone_remotes,
        "channel_state": channel_state,
        "channel_text": channel_text,
        "last_cache": last_cache,
    }
    with _FILE_CACHE_LOCK:
        _DRIVE_CACHE_STATUS_CACHE["key"] = cache_key
        _DRIVE_CACHE_STATUS_CACHE["value"] = {
            **res_obj,
            "rclone_remotes": list(rclone_remotes),
            "last_cache": dict(last_cache) if last_cache else None,
        }
    return res_obj


def detect_deploy_substage(session_name="", min_mtime=0, allow_completed=True, log_override=None):
    """从最近部署日志推断细分部署阶段（带文件指纹缓存）；支持 min_mtime 与 allow_completed 防旧日志串台。"""
    if session_name == "?":
        return ""
    if log_override is not None:
        candidates = [Path(log_override)]
    else:
        candidates = [LOG_DIR / "deploy-unified.log"]
        slug = re.sub(r"-ninfer(?:-\d+)?$", "", (session_name or "").lower())
        if slug in model_catalog.GPU_BY_ID:
            candidates.insert(0, LOG_DIR / f"deploy-{slug}.log")
        elif "a100" in (session_name or "").lower():
            candidates.append(LOG_DIR / "deploy-a100.log")
        else:
            candidates.append(LOG_DIR / "deploy-g4.log")

    lf = None
    best_mtime = 0.0
    for cand in candidates:
        if not cand.is_file():
            continue
        try:
            mt = cand.stat().st_mtime
        except OSError:
            continue
        if min_mtime and mt < (float(min_mtime) - 5.0):
            continue
        if time.time() - mt <= 3600 and mt >= best_mtime:
            best_mtime = mt
            lf = cand
    if lf is None:
        return ""
    lf_sig = _file_sig(lf)
    cache_key = (str(lf), lf_sig, int(min_mtime or 0), bool(allow_completed))
    with _FILE_CACHE_LOCK:
        cached_sub = _DEPLOY_SUBSTAGE_CACHE.get(cache_key)
        if cached_sub is not None:
            return cached_sub

    tail = read_tail(lf, max_bytes=32768)
    lines = [line.strip() for line in tail.splitlines() if line.strip()]
    if not lines:
        return ""
    # 反向定位最近一次部署批次起点，截断之前的历史追加日志，彻底杜绝跨轮/重试串台
    batch_start = 0
    for idx in range(len(lines) - 1, -1, -1):
        ln = lines[idx]
        if ("已生成 deploy-spec.json" in ln) or ("使用指定 deploy-spec.json" in ln) or ("渲染并上传配置" in ln):
            batch_start = idx
            break
    batch_lines = lines[batch_start:]
    if min_mtime:
        filtered = []
        keep_following = False
        for ln in batch_lines:
            ts_v = parse_status_timestamp(ln)
            if ts_v > 0:
                keep_following = ts_v >= (int(min_mtime) - 5)
            if keep_following or ts_v == 0:
                filtered.append(ln)
        if filtered:
            batch_lines = filtered
        else:
            return ""
    recent_lines = batch_lines[-30:]
    detected = ""
    # 倒序扫描最新真实阶段信号，忽略纯文件上传提示，彻底避免上传 supervise.py 误判为“拉起守护”
    for line in reversed(recent_lines):
        if line.startswith("[colab] Uploaded "):
            continue
        if "部署完成，公网健康检查通过" in line or "本机直连转发健康检查通过" in line:
            detected = "部署完成，入口健康检查通过" if allow_completed else ""
            break
        if "DEPLOY_FAILED" in line or "远程部署失败" in line or "部署失败" in line:
            detected = "远端部署报错，请查日志"
            break
        if "后台回传 Drive" in line:
            detected = "推理在线，后台回传 Drive 中"
            break
        if "新批次后端已就绪" in line or ("后端已就绪" in line and "验证公网" in line):
            detected = "后端就绪，验证对话链路"
            break
        if "SUPERVISING:" in line or "启动 supervise.py" in line:
            detected = "拉起推理引擎与隧道守护"
            break
        m_build = re.search(r"\[(\d+/\d+)\]\s+(?:Building|Linking)\b", line)
        if m_build:
            detected = f"正在编译推理引擎（{m_build.group(1)}）"
            break
        if "回退源码编译" in line or "cmake" in line.lower():
            detected = "缓存未命中，源码编译中"
            break
        if "CACHE stage=drive_api" in line or "CACHE stage=rclone" in line or "CACHE stage=drive" in line:
            detected = "从 Google 云盘极速拉取缓存"
            break
        if "CACHE stage=hf" in line or "hf download" in line or "Downloaded" in line:
            detected = "从 Hugging Face 下载权重"
            break
        if "开始恢复" in line or "CACHE source_plan" in line or "CACHE stage=" in line:
            detected = "核对云盘缓存与权重"
            break
        if "下载 llama-server" in line or "llama-server" in line:
            detected = "准备 llama.cpp 推理引擎"
            break
        if "安装 rclone" in line or "下载并校验官方 rclone" in line or "安装 frpc" in line or "安装 zstd" in line:
            detected = "安装系统依赖与隧道"
            break
        if "启动远程部署" in line:
            detected = "已下发远端脚本，等待启动"
            break
        if "渲染并上传配置" in line or "已生成云盘直连凭据" in line:
            detected = "渲染并上传配置与凭据"
            break
    with _FILE_CACHE_LOCK:
        if len(_DEPLOY_SUBSTAGE_CACHE) > 32:
            _DEPLOY_SUBSTAGE_CACHE.clear()
        _DEPLOY_SUBSTAGE_CACHE[cache_key] = detected
    return detected


def get_auth_health(cloud, usage):
    """识别 Colab CLI OAuth 授权失效或持续查询失败。"""
    err_blob = f"{cloud.get('error', '')} {usage.get('error', '')}".lower()
    auth_keywords = ("auth", "token", "credential", "login", "unauthorized", "401", "expired", "keyring")
    if any(k in err_blob for k in auth_keywords):
        return {
            "ok": False,
            "state": "auth_error",
            "msg": "Colab 登录凭据可能已过期，请在宿主机执行 docker compose run --rm colab-gpu-console colab sessions 重新授权。",
        }
    if not cloud.get("known") and not usage.get("known") and (
        cloud.get("consecutive_failures", 0) >= 2 or usage.get("consecutive_failures", 0) >= 2
    ):
        return {
            "ok": False,
            "state": "degraded",
            "msg": f"连续无法查询 Colab 账户状态（{cloud.get('error') or usage.get('error')}），请检查网络或重新执行 colab auth。",
        }
    return {"ok": True, "state": "ok", "msg": ""}


def send_webhook_async(webhook_url, title, body):
    """后台异步发送 Webhook 通知（兼容通用 JSON / 飞书 / 钉钉，内置防 SSRF 校验）。"""
    ok_static, _ = validate_webhook_url(webhook_url, resolve_dns=False)
    if not ok_static:
        return

    def _worker():
        ok_dns, _ = validate_webhook_url(webhook_url, resolve_dns=True)
        if not ok_dns:
            return
        text = f"[Colab 控制台] {title}\n{body}"
        if "feishu" in webhook_url or "larksuite" in webhook_url:
            payload = {"msg_type": "text", "content": {"text": text}}
        elif "dingtalk" in webhook_url:
            payload = {"msgtype": "text", "text": {"content": text}}
        else:
            payload = {
                "title": f"Colab 控制台：{title}",
                "text": text,
                "content": text,
                "timestamp": datetime.now().isoformat(timespec="seconds"),
            }
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        req = urllib.request.Request(
            webhook_url,
            data=data,
            headers={
                "Content-Type": "application/json; charset=utf-8",
                "User-Agent": f"colab-gpu-console/{APP_VERSION}",
            },
            method="POST",
        )
        try:
            opener = urllib.request.build_opener(_NoRedirectHandler())
            with opener.open(req, timeout=8):
                pass
        except Exception:
            pass

    threading.Thread(target=_worker, daemon=True).start()


def maybe_dispatch_notifications(cfg, has_machine, session_text, public_ok, circuit_open=False, circuit_msg=""):
    webhook = cfg.get("webhookUrl") or ""
    with NOTIFY_LOCK:
        if not NOTIFY_STATE["initialized"]:
            NOTIFY_STATE.update(
                initialized=True,
                has_machine=has_machine,
                public_ok=public_ok,
                circuit_open=circuit_open,
                session=session_text,
            )
            return
        prev_machine = NOTIFY_STATE["has_machine"]
        prev_public = NOTIFY_STATE["public_ok"]
        prev_circuit = NOTIFY_STATE.get("circuit_open", False)
        prev_sess = NOTIFY_STATE["session"]
        NOTIFY_STATE.update(
            has_machine=has_machine,
            public_ok=public_ok,
            circuit_open=circuit_open,
            session=session_text,
        )

    if not webhook:
        return
    active_plan = load_active_deploy_plan()
    model_title = (
        ((active_plan or {}).get("selectedModel") or {}).get("name")
        or (cfg.get("selectedModel") or {}).get("name")
        or resolve_endpoint_info()["model_id"]
    )
    if has_machine and not prev_machine:
        send_webhook_async(webhook, "已抢到 GPU 实例", f"会话 {session_text} 已上线，正在自动部署 {model_title}。")
    elif public_ok and not prev_public:
        ep = resolve_endpoint_info()
        send_webhook_async(webhook, "推理服务已上线", f"公网健康检查通过：{ep['base_url']}（模型 {model_title}）。")
    elif prev_machine and not has_machine:
        send_webhook_async(webhook, "GPU 会话已下线", f"原会话 {prev_sess} 已结束或被回收。")
    elif circuit_open and not prev_circuit:
        send_webhook_async(
            webhook,
            "抢卡连续失败已熔断",
            circuit_msg or "连续抢卡失败已达到熔断阈值并自动停止，建议在控制台执行轻量连通性自检或切换机型/时段。",
        )


def build_acquire_alert(
    pid,
    status_line,
    g4_status,
    a100_status,
    acquire_metrics,
    cfg,
    runtime_meta=None,
    has_existing_machine=False,
    status_by_slug=None,
):
    """综合判断连续失败预警或自动熔断状态，按生效机型池精准判定，避免跨轮误报。"""
    active_policy = (runtime_meta.get("active_policy") if isinstance(runtime_meta, dict) else None) or cfg
    raw_pool = active_policy.get("gpuPool")
    if isinstance(raw_pool, list) and raw_pool:
        active_slugs = tuple(g for g in raw_pool if g in model_catalog.GPU_BY_ID)
    else:
        eff_mode = str(active_policy.get("mode", cfg.get("mode", "both"))).lower()
        active_slugs = ("g4",) if eff_mode == "g4" else (("a100",) if eff_mode == "a100" else ("g4", "a100"))
    cb_limit = int(active_policy.get("circuitBreaker", cfg.get("circuitBreaker", 20)))

    merged_status = dict(status_by_slug or {})
    merged_status.setdefault("g4", g4_status or "")
    merged_status.setdefault("a100", a100_status or "")
    metrics_by_slug = {s: (acquire_metrics.get(s) or {}) for s in active_slugs}
    max_streak = max((int(m.get("fail_streak") or 0) for m in metrics_by_slug.values()), default=0)

    sl = status_line or ""
    normal_stop_reasons = ("手动收盘", "到结束时刻", "达到累计使用时长上限", "收到停止信号")
    is_normal_stop = sl.startswith("STOPPED") and any(r in sl for r in normal_stop_reasons)

    explicit_occupied_stop = "同账号云端已有在线实例" in sl
    any_active_occupied = bool(active_slugs) and any(
        (merged_status.get(s) or "").startswith("OCCUPIED") for s in active_slugs
    )
    if not pid and (explicit_occupied_stop or (not is_normal_stop and any_active_occupied)):
        return {
            "level": "warn",
            "circuit_open": False,
            "occupied_stop": True,
            "fail_streak": max_streak,
            "threshold": cb_limit,
            "title": "已自动停止抢卡：该账号云端已有在线实例",
            "msg": "检测到当前 Google 账号已在别处（如本地电脑或其他设备）占用在线机器，为防重复抢卡已自动停止本端调度且未改动外部机器。如需在本端纳管，请前往「云端已有实例」点击接管，或切换其他账号后再开抢。",
        }

    explicit_circuit_stop = "连续抢卡失败触发熔断" in sl
    all_active_files_open = bool(active_slugs) and all(
        (merged_status.get(s) or "").startswith("CIRCUIT_OPEN") for s in active_slugs
    )
    circuit_open = (
        not pid
        and not has_existing_machine
        and (explicit_circuit_stop or (not is_normal_stop and all_active_files_open))
    )

    if circuit_open:
        reason = next(
            (metrics_by_slug[s].get("circuit_reason") for s in active_slugs if metrics_by_slug[s].get("circuit_reason")),
            "",
        ) or "连续抢卡失败达到阈值，已停止盲目重试"
        reason = reason.rstrip("。；;")
        if "连通性自检" in reason:
            alert_msg = f"{reason}。"
        else:
            alert_msg = f"{reason}。建议先点击「连通性自检」确认账号与通道是否正常，或切换机型/错峰再试。"
        return {
            "level": "danger",
            "circuit_open": True,
            "fail_streak": max_streak,
            "threshold": cb_limit,
            "title": f"连续失败已自动熔断停止{f'（连败 {max_streak} 次）' if max_streak else ''}",
            "msg": alert_msg,
        }

    warn_threshold = max(5, min(10, cb_limit // 2)) if cb_limit > 0 else 10
    if pid and not has_existing_machine and max_streak >= warn_threshold:
        tail = f"；达到 {cb_limit} 次将自动熔断停止" if cb_limit > 0 else ""
        return {
            "level": "warn",
            "circuit_open": False,
            "fail_streak": max_streak,
            "threshold": cb_limit,
            "title": f"目标机型持续分配失败（已连败 {max_streak} 次）",
            "msg": f"系统已自动拉长退避间隔以降低限流风险{tail}。如需区分“单机型无货”还是“账号/网络受限”，可停止后执行「连通性自检」。",
        }

    return {
        "level": "none",
        "circuit_open": False,
        "fail_streak": max_streak,
        "threshold": cb_limit,
        "title": "",
        "msg": "",
    }


def resolve_assign_backend():
    """判断当前抢卡通道（默认优先官方 Colab API v1beta 异步分配）。"""
    env_mode = (os.environ.get("COLAB_ASSIGN_BACKEND") or "api").strip().lower()
    api_script = ROOT / "scripts" / "ninfer" / "colab_api_assign.py"
    if env_mode != "cli" and api_script.is_file():
        return "colab-api-v1beta", api_script
    return "colab-cli-tunnel", None


def run_connectivity_diag(target="cpu", account_id="default"):
    """单次轻量连通性自检（CPU/T4/G4/A100，支持按 account_id 沙箱隔离）：优先走官方 Colab API，建完立即释放并复查零残留。"""
    target = str(target or "cpu").strip().lower()
    if target not in ("cpu", "t4", "g4", "a100"):
        return {"ok": False, "msg": "仅支持 cpu、t4、g4 或 a100 连通性自检"}
    aid, ok_id = account_pool.parse_account_id(account_id)
    if not ok_id:
        return {"ok": False, "msg": "无效的账号标识"}
    acct_obj = account_pool.get_account(PRIVATE_DIR, aid)
    if acct_obj is None:
        return {"ok": False, "msg": f"未找到账号：{aid}"}
    acct_label = acct_obj.get("label") or aid

    if not DIAG_LOCK.acquire(blocking=False):
        busy_msg = (
            "调度正在启动中，请稍后再执行连通性自检"
            if ACTIVE_OP_STATE.get("kind") == "start"
            else "已有连通性自检正在执行，请等待本次完成"
        )
        return {"ok": False, "msg": busy_msg}

    ACTIVE_OP_STATE["kind"] = "diag"
    try:
        if is_stopping():
            return {"ok": False, "msg": "系统正在停止释放中，请等待完成后再执行连通性自检"}
        # 仅检查目标账号自身是否忙碌，不再因其他账号在跑槽位而阻塞空闲账号自检
        if aid == account_pool.DEFAULT_ACCOUNT_ID:
            pid, _ = get_running_process()
            if pid:
                return {"ok": False, "msg": "调度窗口正在运行或停止中，请先停止调度后再执行连通性自检"}
        running_slots_for_aid = _running_slots_for_account(aid)
        if running_slots_for_aid:
            slots_txt = "、".join(f"机器 #{s}" for s in running_slots_for_aid)
            return {"ok": False, "msg": f"账号「{acct_label}」正被运行中的 {slots_txt} 使用，请先停止该台或改选其他空闲账号自检"}

        before = get_cloud_sessions(force=True) if aid == account_pool.DEFAULT_ACCOUNT_ID else get_account_cloud_sessions(aid, force=True)
        if before.get("known") and before.get("items"):
            names = "、".join(item["name"] for item in before["items"])
            return {"ok": False, "msg": f"检测到账号「{acct_label}」云端已有活跃机器（{names}），账号通道本身已在线，无需再做自检"}

        sess_name = f"diag-probe-{target}"
        backend_name, api_script = resolve_assign_backend()
        if api_script is not None:
            cmd = [account_pool.resolve_colab_python(), str(api_script), "-s", sess_name, "--timeout", "95"]
            if target != "cpu":
                cmd += ["--gpu", target.upper()]
            run_timeout = 105
        else:
            cmd = ["colab", "new", "-s", sess_name]
            if target != "cpu":
                cmd += ["--gpu", target.upper()]
            run_timeout = 55
        env = account_pool.build_account_env(PRIVATE_DIR, aid) if aid != account_pool.DEFAULT_ACCOUNT_ID else os.environ.copy()
        env["COLAB_ACCOUNT_ID"] = aid
        env["COLAB_CLI_ASSIGN_RETRIES"] = "0"
        env["COLAB_CLI_REQUEST_TIMEOUT"] = "45"

        t0 = time.monotonic()
        passed = False
        raw_out = ""
        rc = -1
        released = False
        stop_note = ""
        try:
            proc = subprocess.run(
                cmd,
                stdin=subprocess.DEVNULL,
                text=True,
                capture_output=True,
                timeout=run_timeout,
                env=env,
            )
            rc = proc.returncode
            raw_out = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
            passed = (rc == 0) or ("Session READY" in raw_out)
        except subprocess.TimeoutExpired:
            raw_out = f"单次申请超时（超过 {run_timeout} 秒未返回）"
        except (OSError, subprocess.SubprocessError) as exc:
            raw_out = f"调用分配命令失败（{type(exc).__name__}）"
        duration_s = round(time.monotonic() - t0, 1)

        # 只要成功或超时不确定，一律强制尝试释放，确保零残留
        attempted_stop = passed or (rc == -1)
        if attempted_stop:
            try:
                stop_proc = subprocess.run(
                    ["colab", "stop", "-s", sess_name],
                    stdin=subprocess.DEVNULL,
                    text=True,
                    capture_output=True,
                    timeout=30,
                    env=env if aid != account_pool.DEFAULT_ACCOUNT_ID else None,
                )
                stop_out = ((stop_proc.stdout or "") + " " + (stop_proc.stderr or "")).strip()
                released = (stop_proc.returncode == 0) or ("not found" in stop_out.lower())
                stop_note = "已立即释放" if released else f"释放返回码 {stop_proc.returncode}"
            except (OSError, subprocess.SubprocessError) as exc:
                stop_note = f"释放异常（{type(exc).__name__}）"

        after = get_cloud_sessions(force=True) if aid == account_pool.DEFAULT_ACCOUNT_ID else get_account_cloud_sessions(aid, force=True)
        remaining_count = len(after.get("items") or []) if after.get("known") else -1
        actual_released = (released and remaining_count == 0) if attempted_stop else (remaining_count == 0)
        clean_out = re.sub(r"\s+", " ", raw_out).strip()[:400]

        residual_warning = ""
        if remaining_count > 0:
            residual_warning = (
                f" ⚠️ 警告：复查发现云端仍有 {remaining_count} 台活跃会话"
                f"{f'（{stop_note}）' if stop_note else ''}，请立即点击「停止并释放」或核对 colab usage！"
            )
        elif attempted_stop and (not released or remaining_count < 0):
            residual_warning = (
                f" ⚠️ 警告：释放或云端复查未完全确认（{stop_note or '会话列表未知'}），请点「刷新探针」确认无残留。"
            )

        target_labels = {
            "cpu": "纯 CPU（零 GPU 扣费）",
            "t4": "T4 GPU（秒停）",
            "g4": "G4 GPU（官方 API 异步分配·秒停）",
            "a100": "A100 GPU（官方 API 异步分配·秒停）",
        }
        target_label = target_labels[target]
        detected_blocker = ""
        if passed:
            diagnosis = (
                f"账号「{acct_label}」通过 {backend_name} 通道，{target_label}在 {duration_s} 秒内分配成功并{stop_note or '已释放'}。"
                "说明该账号授权、工作区、官方 API 通道与出口网络完全正常，可直接通过控制台全自动抢卡与部署。"
                + residual_warning
            )
            summary_line = (
                f"连通性自检通过（账号={acct_label}，{target.upper()}/{backend_name}，耗时 {duration_s}s，云端残留 "
                f"{remaining_count if remaining_count >= 0 else '未知'} 台）"
            )
        else:
            detected_blocker = _classify_account_blocker_text(clean_out)
            if "no_runtimes" in clean_out.lower():
                diagnosis = (
                    f"账号「{acct_label}」{target_label}收到官方 Colab API 明确回执 NO_RUNTIMES（耗时 {duration_s}s）："
                    "说明 API 通道与账号完全正常，只是该机型当前机房暂时无空闲卡。"
                    + residual_warning
                )
            elif "503" in clean_out:
                diagnosis = (
                    f"{target_label}返回 HTTP 503（耗时 {duration_s}s）。"
                    "若走老 CLI 通道可能撞 30s 网关超时，请确认已启用官方 Colab API 通道。"
                    + residual_warning
                )
            elif detected_blocker and detected_blocker in _ACCOUNT_BLOCKER_META:
                bmeta = _ACCOUNT_BLOCKER_META[detected_blocker]
                diagnosis = f"账号「{acct_label}」{target_label}未通过（{bmeta['title']}）：{bmeta['detail']}（原始回执：{clean_out[:160]}）" + residual_warning
            elif any(k in clean_out.lower() for k in ("401", "403", "auth", "token", "login", "credential", "permission_denied")):
                diagnosis = f"账号「{acct_label}」{target_label}鉴权或项目权限未通过，请重新执行 colab auth 或检查 GCP 项目。" + residual_warning
            else:
                diagnosis = f"账号「{acct_label}」{target_label}申请未通过（耗时 {duration_s}s）：{clean_out or '无详细输出'}" + residual_warning
            summary_line = f"连通性自检未通过（账号={acct_label}，{target.upper()}/{backend_name}，耗时 {duration_s}s）：{clean_out[:180]}"

        # 同步更新目标账号的持久化准入记录（纯 CPU 通过或命中明确阻断时立即生效）
        try:
            prev_rd = account_pool.load_account_readiness(PRIVATE_DIR, aid)
            now_hms = datetime.now().strftime("%H:%M:%S")
            if passed:
                account_pool.save_account_readiness(PRIVATE_DIR, aid, {
                    **prev_rd,
                    "blocker_code": "",
                    "blocker_detail": "",
                    "gcp_project": account_pool.get_account_project_id(PRIVATE_DIR, aid) or str(prev_rd.get("gcp_project") or ""),
                    "api_enabled": True,
                    "cpu_check": (
                        {"status": "passed", "msg": f"{target_label} 实测通过（{duration_s}s）", "duration_s": duration_s, "checked_at": now_hms}
                        if target == "cpu"
                        else prev_rd.get("cpu_check", {"status": "passed", "msg": f"{target_label} 实测通过", "checked_at": now_hms})
                    ),
                })
            elif detected_blocker:
                account_pool.save_account_readiness(PRIVATE_DIR, aid, {
                    **prev_rd,
                    "blocker_code": detected_blocker,
                    "blocker_detail": redact_secrets(diagnosis[:260]),
                    "cpu_check": {"status": "failed", "msg": redact_secrets(diagnosis[:220]), "duration_s": duration_s, "checked_at": now_hms},
                })
        except Exception:
            pass

        try:
            LOG_DIR.mkdir(parents=True, exist_ok=True)
            with open(LOG_DIR / "daily-window.log", "a", encoding="utf-8") as lf:
                lf.write(f"{datetime.now().strftime('%Y-%m-%d %H:%M:%S')} {summary_line}\n")
        except OSError:
            pass

        return {
            "ok": True,
            "passed": passed,
            "account_id": aid,
            "account_label": acct_label,
            "blocker_code": detected_blocker,
            "target": target,
            "target_label": target_label,
            "backend": backend_name,
            "duration_s": duration_s,
            "released": actual_released,
            "remaining_count": remaining_count,
            "diagnosis": diagnosis,
            "detail": clean_out,
            "msg": summary_line,
        }
    finally:
        ACTIVE_OP_STATE["kind"] = ""
        DIAG_LOCK.release()


# 按机器开抢门禁：账号阻断码 → 修复入口枚举（前端据此生成就地修复按钮，见 OpenSpec per-machine-preflight design D2）
_SLOT_GATE_AUTH_CODES = ("NO_AUTH", "AUTH_EXPIRED", "INVALID_ACCOUNT")
_SLOT_GATE_FIX_BY_BLOCKER = {
    "NO_AUTH": "auth",
    "AUTH_EXPIRED": "auth",
    "INVALID_ACCOUNT": "auth",
    "NO_GCP_PROJECT": "gcp_project",
    "API_NOT_ENABLED": "gcp_project",
    "ZERO_BALANCE": "balance",
    "BELOW_CU_FLOOR": "balance",
    "BILLING_PENDING": "balance",
    "WORKSPACE_BLOCKED": "admission",
    "VERIFICATION_REQUIRED": "admission",
    "GPU_TIER_INELIGIBLE": "admission",
}
SLOT_GATE_FIX_VALUES = ("", "auth", "gcp_project", "balance", "admission", "model", "drive", "drive_or_hf", "drive_space")
SLOT_GATE_CHECK_LABELS = (
    ("auth", "账号授权"),
    ("admission", "账号准入"),
    ("model", "模型与显卡"),
    ("source", "模型来源"),
)


def _slot_gate_check(check_id, state, detail, fix=""):
    label = dict(SLOT_GATE_CHECK_LABELS).get(check_id, check_id)
    return {
        "id": check_id,
        "label": label,
        "state": state if state in ("ok", "fail", "wait") else "fail",
        "detail": redact_secrets(str(detail or "")),
        "fix": fix if fix in SLOT_GATE_FIX_VALUES else "",
    }


def _synth_default_account_from_probes(auth_health, usage, cfg):
    """未传入账号池概况时（旧调用方），按主账号探针快照合成与 get_accounts_overview 同形的最小账号视图。"""
    usage = usage if isinstance(usage, dict) else {}
    known = bool(usage.get("known"))
    try:
        bal = float(usage.get("balance")) if (known and usage.get("balance") is not None) else None
    except (TypeError, ValueError):
        bal = None
    min_rem_cu = clamp_float((cfg or {}).get("minRemainingCu", 0.0), 0.0, 10000.0, 0.0)
    code = ""
    detail = ""
    if not (auth_health or {}).get("ok", True):
        code = "AUTH_EXPIRED"
        detail = (auth_health or {}).get("msg") or "Colab 登录授权异常"
    elif known and bal is not None and bal <= 0:
        code = "ZERO_BALANCE"
    elif known and bal is not None and min_rem_cu > 0 and bal <= min_rem_cu + 1e-6:
        code = "BELOW_CU_FLOOR"
    if code:
        status = "blocked"
    elif not known:
        status = "unknown"
        detail = str(usage.get("error") or "")
    else:
        status = "ready"
    meta = _ACCOUNT_BLOCKER_META.get(code, {})
    return {
        "id": account_pool.DEFAULT_ACCOUNT_ID,
        "label": "主账号",
        "email": "",
        "token_present": bool((auth_health or {}).get("ok", True)),
        "authorized": bool((auth_health or {}).get("ok", True)),
        "known": known,
        "balance": bal,
        "cloud_occupied": False,
        "cloud_occupied_reason": "",
        "error": "" if known else str(usage.get("error") or ""),
        "readiness": {
            "ready": status == "ready",
            "status": status,
            "blocker_code": code,
            "blocker_title": meta.get("title", ""),
            "blocker_detail": detail or meta.get("detail", ""),
        },
    }


def evaluate_slot_gate(machine, account_obj, drive_ctx, cfg, running_slot_ids=None, legacy_pid=None):
    """纯函数：按单台机器自己绑定的账号、模型显卡与模型来源，给出 4 项就绪检查与状态（互不影响其他机器）。

    machine：{slot_id, label, accountId, gpuPool, selectedModel, keepaliveOnly, autoCacheDrive,
              account_errors?, model_errors?, model_draft?, model_ok_override?}
    account_obj：get_accounts_overview 的单项（含 readiness），账号不存在时为 None。
    drive_ctx：{configured, available, stale, error, files_map, quota}。
    返回 D2 契约的 slot_gate（status ∈ running/cloud_managed/ready/pending，checks[].state ∈ ok/fail/wait）。
    """
    m = machine if isinstance(machine, dict) else {}
    sid = clamp_int(m.get("slot_id"), 1, MAX_MACHINES, 1)
    label = str(m.get("label") or f"机器 #{sid}").strip() or f"机器 #{sid}"
    aid = account_pool.normalize_account_id(m.get("accountId"))
    acct = account_obj if isinstance(account_obj, dict) else None
    rd = (acct or {}).get("readiness") if isinstance((acct or {}).get("readiness"), dict) else {}
    a_label = str((acct or {}).get("label") or aid)
    a_email = str((acct or {}).get("email") or "")
    min_rem_cu = resolve_account_cu_policy(cfg, aid)["min_remaining_cu"]
    running_set = {int(x) for x in (running_slot_ids or []) if str(x).isdigit() or isinstance(x, int)}

    raw_code = str(rd.get("blocker_code") or "")
    code = "" if raw_code == "CLOUD_OCCUPIED" else raw_code
    occupied = bool((acct or {}).get("cloud_occupied"))
    known = bool((acct or {}).get("known"))
    try:
        bal = float((acct or {}).get("balance")) if (known and (acct or {}).get("balance") is not None) else None
    except (TypeError, ValueError):
        bal = None

    # 1. 账号授权
    acct_errs = [str(e) for e in (m.get("account_errors") or []) if e]
    if acct is None:
        auth_chk = _slot_gate_check("auth", "fail", f"绑定的账号「{aid}」不存在或已删除，请重新选择账号", "auth")
    elif acct_errs:
        auth_chk = _slot_gate_check("auth", "fail", "；".join(acct_errs), "")
    elif code in _SLOT_GATE_AUTH_CODES:
        meta = _ACCOUNT_BLOCKER_META.get(code, {})
        title = rd.get("blocker_title") or meta.get("title") or "账号未授权"
        b_detail = rd.get("blocker_detail") or meta.get("detail") or ""
        auth_chk = _slot_gate_check("auth", "fail", f"{a_label}：{title}" + (f"（{b_detail}）" if b_detail and b_detail != title else ""), "auth")
    elif not ((acct or {}).get("token_present") or (acct or {}).get("authorized") or known):
        auth_chk = _slot_gate_check("auth", "fail", f"{a_label} 尚未完成 Colab 网页授权登录", "auth")
    else:
        auth_chk = _slot_gate_check("auth", "ok", f"{a_label} 已授权" + (f"（{a_email}）" if a_email else ""))

    # 2. 账号准入（授权未通过时无法判断）
    if auth_chk["state"] != "ok":
        adm_chk = _slot_gate_check("admission", "wait", "需先完成账号授权")
    elif code == "ZERO_BALANCE":
        adm_chk = _slot_gate_check("admission", "fail", f"{a_label} Colab 算力余额为 0 CU，无法申请 GPU", "balance")
    elif code == "BELOW_CU_FLOOR":
        bal_txt = f"{bal:.2f}" if bal is not None else "?"
        adm_chk = _slot_gate_check(
            "admission", "fail",
            f"{a_label} 当前余额 {bal_txt} CU 已低于/达到最低剩余保护线 {min_rem_cu:.2f} CU（可在设置中调低保护线）",
            "balance",
        )
    elif code:
        meta = _ACCOUNT_BLOCKER_META.get(code, {})
        title = rd.get("blocker_title") or meta.get("title") or "未通过准入检查"
        b_detail = rd.get("blocker_detail") or meta.get("detail") or ""
        adm_chk = _slot_gate_check(
            "admission", "fail",
            f"{a_label}：{title}" + (f"（{b_detail}）" if b_detail and b_detail != title else ""),
            _SLOT_GATE_FIX_BY_BLOCKER.get(code, "admission"),
        )
    elif rd.get("status") == "checking":
        adm_chk = _slot_gate_check("admission", "fail", f"{a_label} 正在自动检测准入（GCP 工作区与纯 CPU 实测），请稍候", "")
    elif not known or bal is None:
        err_txt = str((acct or {}).get("error") or rd.get("blocker_detail") or "").strip()
        adm_chk = _slot_gate_check(
            "admission", "fail",
            f"尚未读到 {a_label} 的 Colab 算力余额" + (f"（{err_txt}）" if err_txt else "") + "，请先刷新检测",
            "admission",
        )
    elif bal <= 0:
        adm_chk = _slot_gate_check("admission", "fail", f"{a_label} Colab 算力余额为 0 CU，无法申请 GPU", "balance")
    elif min_rem_cu > 0 and bal <= min_rem_cu + 1e-6:
        adm_chk = _slot_gate_check(
            "admission", "fail",
            f"{a_label} 当前余额 {bal:.2f} CU 已低于/达到最低剩余保护线 {min_rem_cu:.2f} CU（可在设置中调低保护线）",
            "balance",
        )
    else:
        floor_txt = f" · 保护线 {min_rem_cu:.1f} CU" if min_rem_cu > 0 else ""
        adm_chk = _slot_gate_check("admission", "ok", f"余额 {bal:.1f} CU{floor_txt}")

    # 3. 模型与显卡
    pool = [g for g in (m.get("gpuPool") or []) if g]
    ka_only = bool(m.get("keepaliveOnly"))
    sel_model = m.get("selectedModel") if isinstance(m.get("selectedModel"), dict) else None
    has_model = bool(sel_model and (sel_model.get("id") or sel_model.get("file") or sel_model.get("name") or sel_model.get("assets")))
    model_errs = [str(e) for e in (m.get("model_errors") or []) if e]
    if not pool:
        model_chk = _slot_gate_check("model", "fail", "尚未选择显卡池", "model")
    elif not ka_only and not has_model:
        model_chk = _slot_gate_check("model", "fail", "尚未选择模型（或开启「仅保活」）", "model")
    elif model_errs and not ka_only:
        model_chk = _slot_gate_check("model", "fail", "；".join(model_errs), "model")
    else:
        pool_txt = "/".join(str(g).upper() for g in pool)
        target_txt = "仅保活（不部署模型）" if ka_only else str((sel_model or {}).get("name") or (sel_model or {}).get("id") or "已选模型")
        model_chk = _slot_gate_check("model", "ok", f"{pool_txt} → {target_txt}")

    # 4. 模型来源（只阻断真正依赖云盘的机器）
    dctx = drive_ctx if isinstance(drive_ctx, dict) else {}
    needs_drive = False
    if model_chk["state"] != "ok":
        source_chk = _slot_gate_check("source", "wait", "需先选择模型与显卡")
    elif ka_only:
        source_chk = _slot_gate_check("source", "ok", "仅保活，无需模型来源")
    else:
        need_drive, eff_cache, auto_skipped = _resolve_effective_drive_requirement(
            sel_model or {}, bool(m.get("autoCacheDrive", True)), bool(dctx.get("configured"))
        )
        needs_drive = bool(need_drive)
        d_avail = bool(dctx.get("available"))
        d_stale = bool(dctx.get("stale"))
        d_err = str(dctx.get("error") or "").strip()
        has_repo = bool(str((sel_model or {}).get("repo") or "").strip()) or str((sel_model or {}).get("source") or "").lower() == "hf"
        if not need_drive:
            source_chk = _slot_gate_check(
                "source", "ok",
                "HF 直下（未配置云盘，自动跳过回传）" if auto_skipped else "HF 直下，无需云盘",
            )
        elif d_avail and not d_stale:
            fit = model_catalog.evaluate_drive_storage_fit(
                sel_model or {}, dctx.get("files_map") or {}, dctx.get("quota") or {"known": False}, auto_cache_drive=bool(eff_cache)
            )
            if fit.get("needed") and not fit.get("sufficient"):
                source_chk = _slot_gate_check("source", "fail", fit.get("reason") or "云盘剩余空间不足", "drive_space")
            else:
                source_chk = _slot_gate_check("source", "ok", "云盘已连接" + ("，将顺手回传一份" if eff_cache else ""))
        elif d_avail and d_stale:
            source_chk = _slot_gate_check(
                "source", "fail",
                f"云盘实时扫描失败（暂用快照：{d_err or '限流/超时'}），请刷新云盘" + ("，或关闭回传改用 HF 直下" if has_repo else ""),
                "drive_or_hf" if has_repo else "drive",
            )
        else:
            source_chk = _slot_gate_check(
                "source", "fail",
                f"该模型需要云盘，但云盘未连接（{d_err or '未配置'}）" + ("；可连接云盘，或关闭回传改用 HF 直下" if has_repo else "；请先连接云盘"),
                "drive_or_hf" if has_repo else "drive",
            )

    checks = [auth_chk, adm_chk, model_chk, source_chk]
    has_fail = any(c["state"] == "fail" for c in checks)
    legacy_locked = bool(legacy_pid and sid not in running_set)
    if sid in running_set:
        status = "running"
    elif legacy_locked:
        status = "pending"
    elif occupied:
        status = "cloud_managed"
    elif not has_fail:
        status = "ready"
    else:
        status = "pending"

    if legacy_locked:
        first_blocker = f"旧单机调度正在运行（PID {legacy_pid}），请先停止旧调度后再使用多机独立槽位申请此台"
    elif status == "cloud_managed":
        occ_reason = str((acct or {}).get("cloud_occupied_reason") or "").strip()
        first_blocker = f"云端管理中：{a_label} 云端已有实例" + (f"（{occ_reason}）" if occ_reason else "") + "，受 1 账号 1 机限制无法新开"
    elif status == "pending":
        first_blocker = next(c["detail"] for c in checks if c["state"] == "fail")
    else:
        first_blocker = ""

    account_ok = auth_chk["state"] == "ok" and adm_chk["state"] == "ok" and not occupied
    if account_ok:
        account_reason = f"{a_label} 已就绪 ({bal or 0:.1f} CU)"
    elif occupied and auth_chk["state"] == "ok" and adm_chk["state"] == "ok":
        account_reason = f"{label}（{a_label}）云端已有运行中实例"
    else:
        bad = auth_chk if auth_chk["state"] != "ok" else adm_chk
        account_reason = f"{label}：{bad['detail']}"
    if account_ok:
        blocker_code = ""
    elif raw_code:
        blocker_code = raw_code
    elif occupied:
        blocker_code = "CLOUD_OCCUPIED"
    else:
        blocker_code = ""

    return {
        "slot_id": sid,
        "label": label,
        "account_id": aid,
        "account_label": a_label,
        "account_email": a_email,
        "status": status,
        "ready": status == "ready",
        "legacy_locked": legacy_locked,
        "legacy_pid": int(legacy_pid) if legacy_locked and str(legacy_pid).isdigit() else None,
        "account_ok": account_ok,
        "account_reason": redact_secrets(account_reason),
        "blocker_code": blocker_code,
        "model_ok": model_chk["state"] == "ok",
        "needs_drive": needs_drive,
        "first_blocker": redact_secrets(first_blocker),
        "checks": checks,
    }


def _build_gate_machines(cfg, model_match, drive_files_map, slot_model_errors=None):
    """组装门禁要逐台评估的机器列表：多机/多账号按 machines 逐台；旧单机配置合成 1 台绑定主账号的机器。"""
    cfg = cfg or {}
    cfg_machines = cfg.get("machines") if isinstance(cfg.get("machines"), list) else []
    extra_model_errs_map = slot_model_errors if isinstance(slot_model_errors, dict) else {}
    if _uses_multi_account_or_hetero(cfg_machines):
        _, _, norm_ms = evaluate_machines_config(
            cfg_machines, drive_files_map, strict=False, verify_remote_hf=False, allow_incomplete_draft=True
        )
        known_ids = {a["id"] for a in account_pool.list_accounts(PRIVATE_DIR)}
        used = {}
        out = []
        for idx, nm in enumerate(norm_ms, start=1):
            raw_m = cfg_machines[idx - 1] if idx - 1 < len(cfg_machines) and isinstance(cfg_machines[idx - 1], dict) else {}
            sid = nm.get("slot_id") or idx
            aid = nm.get("accountId") or account_pool.DEFAULT_ACCOUNT_ID
            acct_errs = []
            if aid in known_ids:
                if aid in used:
                    acct_errs.append(f"与机器 #{used[aid]} 重复绑定同一账号，请换绑")
                else:
                    used[aid] = sid
            match = nm.get("match") if isinstance(nm.get("match"), dict) else {}
            sel = nm.get("selectedModel") if isinstance(nm.get("selectedModel"), dict) else None
            if sel is None and isinstance(raw_m.get("selectedModel"), dict) and not nm.get("keepaliveOnly"):
                sel = raw_m.get("selectedModel")
            base_m_errs = [] if match.get("valid", True) else list(match.get("errors") or ["模型与所选显卡不兼容"])
            injected_m_errs = [str(e) for e in (extra_model_errs_map.get(sid) or []) if e]
            out.append({
                "slot_id": sid,
                "label": nm.get("label"),
                "accountId": aid,
                "gpuPool": list(nm.get("gpuPool") or []),
                "selectedModel": sel,
                "keepaliveOnly": bool(nm.get("keepaliveOnly")),
                "autoCacheDrive": bool(nm.get("autoCacheDrive", True)),
                "account_errors": acct_errs,
                "model_errors": injected_m_errs or base_m_errs,
            })
        return out, False

    # 旧单机配置：合成 1 台编号为 1、绑定主账号的机器，模型显卡沿用调用方给出的匹配结果
    first = cfg_machines[0] if cfg_machines and isinstance(cfg_machines[0], dict) else {}
    mm = model_match if isinstance(model_match, dict) else {}
    pool = list(mm.get("gpu_pool") or [])
    match_model = mm.get("model") if isinstance(mm.get("model"), dict) else None
    src_model = (
        match_model
        or (first.get("selectedModel") if isinstance(first.get("selectedModel"), dict) else None)
        or (cfg.get("selectedModel") if isinstance(cfg.get("selectedModel"), dict) else None)
    )
    model_errs = []
    if mm.get("unselected") or not (match_model or src_model):
        src_model = None
    elif not mm.get("valid") or not pool:
        model_errs = list(mm.get("errors") or ["模型与所选显卡不兼容"])
    return [{
        "slot_id": 1,
        "label": str(first.get("label") or "机器 #1"),
        "accountId": account_pool.DEFAULT_ACCOUNT_ID,
        "gpuPool": pool or list(first.get("gpuPool") or cfg.get("gpuPool") or []),
        "selectedModel": src_model,
        "keepaliveOnly": False,
        "autoCacheDrive": bool(first.get("autoCacheDrive", cfg.get("autoCacheDrive", True))) if first else bool(cfg.get("autoCacheDrive", True)),
        "account_errors": [],
        "model_errors": model_errs,
    }], True


def _exclude_legacy_managed_occupation(accounts_overview, cfg, usage_snap, cloud_snap):
    """save_and_restart 且存在自家 legacy pid 时，仅排除主账号自家受控实例造成的占用；若存在外部孤儿机绝不排除。"""
    if not isinstance(accounts_overview, list):
        return accounts_overview
    out = []
    for item in accounts_overview:
        if (
            isinstance(item, dict)
            and str(item.get("id") or "").lower() == account_pool.DEFAULT_ACCOUNT_ID
            and item.get("cloud_occupied")
            and not item.get("has_orphan")
        ):
            cloned = dict(item)
            cloned["cloud_occupied"] = False
            cloned["cloud_occupied_reason"] = ""
            cloned["readiness"] = build_account_readiness(
                account_pool.DEFAULT_ACCOUNT_ID,
                usage_snap,
                cloud_snap,
                bool(item.get("token_present")),
                cfg=cfg,
                cloud_occupied=False,
                occ_reason="",
            )
            out.append(cloned)
        else:
            out.append(item)
    return out


def evaluate_preflight_gate(
    cfg, auth_health, usage, drive_scan, vps_tunnel, model_match, endpoint_info,
    accounts_overview=None, running_slot_ids=None, slot_model_errors=None, legacy_pid=None,
):
    """按机器开抢门禁：逐台独立判定（账号授权/准入/模型显卡/模型来源），只有共享资源（访问通道）失败才全局阻断。

    `ready` = 无全局阻断且至少 1 台机器可开抢；保留 summary/blockers/checks/slot_gates/accounts_summary 旧字段。
    """
    cfg = cfg or {}
    acct_list = list(accounts_overview) if isinstance(accounts_overview, list) and accounts_overview else []
    acct_map = {str(a.get("id") or "").lower(): a for a in acct_list if isinstance(a, dict) and a.get("id")}
    overview_given = bool(acct_map)
    if not overview_given:
        acct_map = {account_pool.DEFAULT_ACCOUNT_ID: _synth_default_account_from_probes(auth_health, usage, cfg)}
    min_rem_cu = clamp_float(cfg.get("minRemainingCu", 0.0), 0.0, 10000.0, 0.0)

    if running_slot_ids is None:
        try:
            running_slot_ids = sorted(list_active_slot_workers().keys())
        except Exception:
            running_slot_ids = []
    running_ids = sorted({int(x) for x in running_slot_ids if str(x).isdigit() or isinstance(x, int)})

    # 共享云盘上下文（各机器按自身需求取用）
    drive_quota = (drive_scan or {}).get("quota") or {"known": False}
    drive_files_map = {f["name"]: f for f in ((drive_scan or {}).get("files") or []) if isinstance(f, dict) and f.get("name")}
    drive_ctx = {
        "configured": _is_drive_configured(drive_scan),
        "available": bool((drive_scan or {}).get("available")),
        "stale": bool((drive_scan or {}).get("stale")),
        "error": str((drive_scan or {}).get("error") or "").strip(),
        "files_map": drive_files_map,
        "quota": drive_quota,
    }

    gate_machines, is_legacy = _build_gate_machines(
        cfg, model_match, drive_files_map, slot_model_errors=slot_model_errors
    )
    slot_gates = []
    for gm in gate_machines:
        aid = account_pool.normalize_account_id(gm.get("accountId"))
        acct_obj = acct_map.get(aid)
        if acct_obj is None and not overview_given and aid != account_pool.DEFAULT_ACCOUNT_ID:
            # 旧调用方未传账号池概况：非默认账号状态未知，保守视为未授权（真实入口均已统一传入概况）
            acct_obj = {"id": aid, "label": aid, "known": False, "token_present": False, "readiness": {"status": "unknown", "blocker_code": "NO_AUTH", "blocker_title": "账号状态未同步", "blocker_detail": "请刷新账号池检测"}}
        slot_gates.append(evaluate_slot_gate(gm, acct_obj, drive_ctx, cfg, running_ids, legacy_pid=legacy_pid))

    counts = {"running": 0, "ready": 0, "pending": 0, "cloud_managed": 0, "total": len(slot_gates)}
    for g in slot_gates:
        counts[g["status"]] = counts.get(g["status"], 0) + 1
    ready_slot_ids = [g["slot_id"] for g in slot_gates if g["status"] == "ready"]
    drive_dependents = [g["slot_id"] for g in slot_gates if g.get("needs_drive")]

    # 共享资源：本地服务（能响应即在线）、访问通道（仅 VPS 公网模式需检测）、云盘（只影响依赖它的机器）
    access_mode = (endpoint_info or {}).get("access_mode") or "local_forward"
    if access_mode == "vps_frp":
        vps_ok = bool((vps_tunnel or {}).get("known") and (vps_tunnel or {}).get("ok"))
        if vps_ok:
            lat = (vps_tunnel or {}).get("latency_ms")
            access_detail = f"VPS 隧道通畅（7000 · {lat}ms → {(endpoint_info or {}).get('base_url')}）"
        else:
            access_detail = (vps_tunnel or {}).get("error") or "VPS 7000 穿透端口不可达，请检查 VPS 或移除 VPS 配置改走本机直连"
    else:
        vps_ok = True
        access_detail = f"免 VPS 本机转发模式就绪（{(endpoint_info or {}).get('base_url')}/v1）"
    access_detail = redact_secrets(access_detail)

    drive_live = drive_ctx["available"] and not drive_ctx["stale"]
    if drive_live:
        drive_state = "ok"
        w_cnt = sum(1 for f in ((drive_scan or {}).get("files") or []) if isinstance(f, dict) and f.get("kind") == "weight")
        free_suffix = f" · 剩 {drive_quota.get('free_text')}" if drive_quota.get("known") else ""
        drive_shared_detail = f"云盘已连接（{w_cnt} 个权重{free_suffix}）"
    elif drive_dependents:
        drive_state = "warn"
        drive_shared_detail = (
            f"云盘实时扫描失败（{drive_ctx['error'] or '限流/超时'}）" if drive_ctx["available"] else f"云盘未连接（{drive_ctx['error'] or '未配置'}）"
        ) + f"，影响机器 #{'、#'.join(str(x) for x in drive_dependents)}"
    else:
        drive_state = "idle"
        drive_shared_detail = "未连接（当前没有机器依赖云盘）" if not drive_ctx["available"] else "云盘扫描暂不可用（当前没有机器依赖云盘）"
    drive_shared_detail = redact_secrets(drive_shared_detail)

    shared = {
        "service": {"state": "ok", "detail": "本地控制台服务在线"},
        "access": {"state": "ok" if vps_ok else "err", "mode": access_mode, "detail": access_detail},
        "drive": {"state": drive_state, "detail": drive_shared_detail, "dependents": drive_dependents},
    }
    global_blockers = [] if vps_ok else [redact_secrets(f"通道未通：{access_detail}")]
    global_blocked = bool(global_blockers)
    ready = (not global_blocked) and bool(ready_slot_ids)

    # 旧结构 checks（colab / drive / model_gpu / access）继续输出，供旧调用方展示
    accounts_summary = {
        "total": len(acct_list) or 1,
        "ready": 0,
        "blocked": 0,
        "occupied": 0,
        "total_balance": 0.0,
        "bound_ready": sum(1 for g in slot_gates if g["account_ok"]),
        "bound_total": len(slot_gates),
    }
    for a in acct_list:
        rd = a.get("readiness") if isinstance(a.get("readiness"), dict) else {}
        st_a = rd.get("status") or ("ready" if (a.get("known") and float(a.get("balance") or 0) > 0) else "blocked")
        if st_a in ("ready", "occupied", "blocked"):
            accounts_summary[st_a] += 1
        if a.get("known") and a.get("balance") is not None:
            try:
                accounts_summary["total_balance"] = round(accounts_summary["total_balance"] + float(a["balance"]), 2)
            except (TypeError, ValueError):
                pass

    acct_bad = [g for g in slot_gates if not g["account_ok"]]
    colab_ok = accounts_summary["bound_ready"] > 0
    if is_legacy:
        g1 = slot_gates[0]
        if colab_ok:
            bal_v = (acct_map.get(account_pool.DEFAULT_ACCOUNT_ID) or {}).get("balance")
            colab_detail = f"账号已连接，余额 {float(bal_v or 0):.1f} CU"
        else:
            bad_c = next((c for c in g1["checks"][:2] if c["state"] == "fail"), None)
            colab_detail = bad_c["detail"] if bad_c else g1["account_reason"]
    elif colab_ok and not acct_bad:
        colab_detail = f"已绑 {len(slot_gates)}/{len(slot_gates)} 个账号全部就绪（池内总余额 {accounts_summary['total_balance']:.1f} CU）"
    elif colab_ok:
        colab_detail = f"已绑 {accounts_summary['bound_ready']}/{len(slot_gates)} 个账号就绪（待处理：{'；'.join(g['account_reason'] for g in acct_bad[:2])}）"
    else:
        colab_detail = "；".join(g["account_reason"] for g in acct_bad[:2]) or "当前绑定账号均未就绪，请在账号池完成授权/充值/工作区配置"

    dep_src = [next(c for c in g["checks"] if c["id"] == "source") for g in slot_gates if g.get("needs_drive")]
    dep_fail = [c for c in dep_src if c["state"] == "fail"]
    if not drive_dependents:
        drive_ok, drive_level = True, ("ok" if drive_live else "skip")
        drive_detail = drive_shared_detail if drive_live else "当前没有机器依赖云盘（纯 HF 直下或未开启回传），免云盘放行"
    elif dep_fail:
        drive_ok = False
        drive_level = "warn" if (drive_ctx["available"] and drive_ctx["stale"]) else "err"
        drive_detail = dep_fail[0]["detail"]
    else:
        drive_ok, drive_level, drive_detail = True, "ok", drive_shared_detail

    model_ok_gates = [g for g in slot_gates if g["model_ok"]]
    if model_ok_gates and len(model_ok_gates) == len(slot_gates):
        match_detail = (
            f"已就绪 {len(slot_gates)} 台机器任务（统一网关按 model 自动路由）" if not is_legacy
            else f"已匹配 {len(gate_machines[0].get('gpuPool') or [])} 张兼容显卡（严格不降级）"
        )
    elif model_ok_gates:
        match_detail = f"{len(model_ok_gates)}/{len(slot_gates)} 台模型与显卡就绪（其余机器待选模型，不影响就绪机器开抢）"
    else:
        bad_m = next((c for g in slot_gates for c in g["checks"] if c["id"] == "model" and c["state"] == "fail"), None)
        match_detail = bad_m["detail"] if bad_m else "请至少为 1 台机器选定兼容模型与显卡（或开启仅保活）"

    checks = [
        {"id": "colab", "label": "Colab 账号与余额" if is_legacy else "Colab 账号池", "required": True, "ok": colab_ok, "level": "ok" if colab_ok else "err", "detail": redact_secrets(colab_detail)},
        {"id": "drive", "label": "Google Drive 云盘", "required": bool(drive_dependents), "ok": drive_ok, "level": drive_level, "detail": redact_secrets(drive_detail)},
        {"id": "model_gpu", "label": "模型与显卡匹配", "required": True, "ok": bool(model_ok_gates), "level": "ok" if model_ok_gates else "err", "detail": redact_secrets(match_detail)},
        {"id": "access", "label": "对话入口通道", "required": True, "ok": vps_ok, "level": "ok" if vps_ok else "err", "detail": redact_secrets(access_detail)},
    ]

    parts = [f"{counts['ready']} 台可开抢"]
    if counts["pending"]:
        parts.append(f"{counts['pending']} 台待处理")
    if counts["cloud_managed"]:
        parts.append(f"{counts['cloud_managed']} 台云端管理中")
    if counts["running"]:
        parts.append(f"{counts['running']} 台运行中")
    if global_blocked:
        summary = global_blockers[0]
    elif ready:
        summary = " · ".join(parts)
    else:
        first_pending = next((g for g in slot_gates if g["status"] == "pending"), None)
        first_other = next((g for g in slot_gates if g["status"] in ("cloud_managed", "running")), None)
        if first_pending:
            summary = f"暂无可开抢机器：{first_pending['label']}：{first_pending['first_blocker']}"
        elif first_other:
            summary = f"暂无可开抢机器：{first_other['label']}" + (f"：{first_other['first_blocker']}" if first_other["first_blocker"] else " 运行中")
        else:
            summary = "暂无可开抢机器，请先添加并配置机器"

    return {
        "ready": ready,
        "summary": redact_secrets(summary),
        "blockers": list(global_blockers),
        "checks": checks,
        "slot_gates": slot_gates,
        "accounts_summary": accounts_summary,
        "counts": counts,
        "ready_slot_ids": ready_slot_ids,
        "global_blocked": global_blocked,
        "global_blockers": list(global_blockers),
        "legacy_pid": int(legacy_pid) if legacy_pid and str(legacy_pid).isdigit() else None,
        "shared": shared,
    }


def _slot_skip_reason(gate):
    st = (gate or {}).get("status")
    if st == "running":
        return "已在运行中"
    if st == "cloud_managed":
        return (gate or {}).get("first_blocker") or "云端管理中"
    return (gate or {}).get("first_blocker") or "未就绪"


def launch_ready_slots(cfg, preflight, request_host=""):
    """批量开抢：只对门禁判定为 ready 的机器调用 start_independent_slot（逐台实时校验兜底），其余记入 skipped。"""
    started, skipped, codes = [], [], []
    ready_ids = set((preflight or {}).get("ready_slot_ids") or [])
    for g in (preflight or {}).get("slot_gates") or []:
        sid = g.get("slot_id")
        lbl = g.get("label") or f"机器 #{sid}"
        if sid not in ready_ids:
            skipped.append({"slot_id": sid, "label": lbl, "status": g.get("status") or "pending", "reason": _slot_skip_reason(g)})
            continue
        ok_m, msg_m, code_m = start_independent_slot(sid, cfg, request_host=request_host)
        if ok_m:
            started.append(sid)
        else:
            codes.append(int(code_m or 400))
            skipped.append({"slot_id": sid, "label": lbl, "status": "start_failed", "reason": redact_secrets(str(msg_m or "启动失败"))})
    fail_status = 409 if (codes and all(c == 409 for c in codes)) else 400
    return started, skipped, fail_status


def format_skipped_text(skipped):
    return redact_secrets("；".join(f"{s.get('label')}：{s.get('reason')}" for s in (skipped or [])))


def _resolve_selftest_target_modality(model_id, models_data=None, active_plan=None, cfg=None, routes=None):
    """按 /v1/models 元数据 → 路由表 → 冻结部署计划 → 配置文件顺序解析目标模型模态，未知默认回退 text。"""
    target = str(model_id or "").strip().lower()
    valid_mods = {"text", "vision", "image", "video"}

    def _norm_mod(raw_mod, raw_eng=""):
        m = str(raw_mod or "").strip().lower()
        if m in valid_mods:
            return m
        e = str(raw_eng or "").strip().lower()
        if e == "sd.cpp":
            return "image"
        return ""

    # 1) 优先匹配 /v1/models 返回的统一网关元数据（x_modality / x_engine）
    if isinstance(models_data, list):
        matched_entry = None
        for item in models_data:
            if not isinstance(item, dict):
                continue
            mid = str(item.get("id") or "").strip().lower()
            if target and mid == target:
                matched_entry = item
                break
        if matched_entry is None and len(models_data) == 1 and isinstance(models_data[0], dict):
            matched_entry = models_data[0]
        if matched_entry:
            mod = _norm_mod(matched_entry.get("x_modality") or matched_entry.get("modality"), matched_entry.get("x_engine") or matched_entry.get("engine"))
            if mod:
                return mod

    # 2) 查在线/已注册网关槽位路由表
    if isinstance(routes, list):
        for r in routes:
            if not isinstance(r, dict):
                continue
            rmid = str(r.get("model_id") or "").strip().lower()
            aliases = [str(a or "").strip().lower() for a in (r.get("aliases") or [])]
            if target and (rmid == target or target in aliases):
                mod = _norm_mod(r.get("modality"), r.get("engine"))
                if mod:
                    return mod

    # 3) 查冻结部署计划与当前配置中的多机/主选模型
    for src in (active_plan, cfg):
        if not isinstance(src, dict):
            continue
        candidates = []
        machines = src.get("machines")
        if isinstance(machines, list):
            for m in machines:
                if isinstance(m, dict) and isinstance(m.get("selectedModel"), dict):
                    candidates.append(m["selectedModel"])
        if isinstance(src.get("selectedModel"), dict):
            candidates.append(src["selectedModel"])
        for sel_m in candidates:
            smid = str(sel_m.get("model_id") or sel_m.get("id") or "").strip().lower()
            if target and smid == target:
                mod = _norm_mod(sel_m.get("modality"), sel_m.get("engine"))
                if mod:
                    return mod
        if not target and candidates:
            mod = _norm_mod(candidates[0].get("modality"), candidates[0].get("engine"))
            if mod:
                return mod

    # 4) 兜底：无本地配置与网关扩展字段时（如直连单机 vLLM-Omni），借模型名启发式识别视频/生图模型
    if target:
        inferred = model_catalog.classify_filename_modality(target)
        if inferred in ("video", "image"):
            return inferred

    return "text"


def _format_selftest_http_error(exc, stage_label):
    """结合上游 HTTP 错误响应体识别 Nginx 401 拦截与表单协议错误（全量脱敏）。"""
    snippet = ""
    try:
        raw = exc.read(4096)
        if raw:
            snippet = redact_secrets(raw.decode("utf-8", errors="ignore"))
    except Exception:
        snippet = ""
    finally:
        try:
            exc.close()
        except Exception:
            pass
    low = snippet.lower()
    if exc.code == 401 and ("<center>nginx</center>" in low or ("<html" in low and "401 authorization required" in low)):
        return f"{stage_label}被上游 Nginx 拦截（HTTP 401）：请核对 VPS Nginx 配置中的 API_TOKEN 是否与控制台一致，并执行 nginx -t && systemctl reload nginx"
    if exc.code == 400 and "body.prompt" in low and "field required" in low:
        return f"{stage_label}失败（HTTP 400）：上游视频接口要求 multipart/form-data 表单提交（curl -F）"
    return f"{stage_label}失败（HTTP {exc.code}）"


def run_inference_selftest(requested_model=""):
    """在后端使用本机凭据按模型模态执行真实推理验收（文本对话 / 异步视频表单入队+轮询 / 生图）。"""
    kv = read_env_kv(PRIVATE_DIR / "credentials" / "ninfer.env")
    ep = resolve_endpoint_info()
    base_url = ep["base_url"]
    token = (kv.get("API_TOKEN") or "").strip() or resolve_local_api_token()
    active_plan = load_active_deploy_plan()
    cfg = load_config()
    model_id = (
        str(requested_model or "").strip()
        or ((active_plan or {}).get("selectedModel") or {}).get("model_id")
        or (cfg.get("selectedModel") or {}).get("model_id")
        or kv.get("MODEL_ID")
        or ""
    )
    if not token:
        return {"ok": False, "msg": "缺少 API_TOKEN（请先上线模型或在 ninfer.env 中配置），无法发起带鉴权的推理验收"}

    base_headers = {
        "Authorization": f"Bearer {token}",
        "User-Agent": f"colab-gpu-console/{APP_VERSION} (inference selftest)",
    }
    json_headers = {
        **base_headers,
        "Content-Type": "application/json",
    }

    models_result = {"ok": False, "code": None, "models": [], "error": ""}
    models_data = []
    t0 = time.monotonic()
    try:
        req = urllib.request.Request(f"{base_url}/v1/models", headers=json_headers)
        with urllib.request.urlopen(req, timeout=10) as resp:
            body = json.loads(resp.read().decode("utf-8", errors="ignore"))
            models_data = [m for m in body.get("data", []) if isinstance(m, dict) and m.get("id")]
            ids = [m.get("id") for m in models_data]
            models_result = {
                "ok": resp.status == 200,
                "code": resp.status,
                "models": ids,
                "latency_ms": round((time.monotonic() - t0) * 1000),
                "error": "",
            }
            if ids and model_id not in ids:
                model_id = ids[0]
    except urllib.error.HTTPError as exc:
        models_result["code"] = exc.code
        models_result["error"] = f"HTTP {exc.code}"
        err_msg = _format_selftest_http_error(exc, "/v1/models 校验")
        if err_msg.endswith(f"（HTTP {exc.code}）"):
            err_msg = f"/v1/models 校验失败（HTTP {exc.code}），后端可能尚未就绪或密钥不匹配"
        return {
            "ok": False,
            "msg": err_msg,
            "endpoint": base_url,
            "models_check": models_result,
        }
    except Exception as exc:
        models_result["error"] = type(exc).__name__
        return {
            "ok": False,
            "msg": f"无法连接 {base_url}/v1/models（{type(exc).__name__}）",
            "endpoint": base_url,
            "models_check": models_result,
        }

    try:
        routes_snapshot = build_gateway_routes()
    except Exception:
        routes_snapshot = []
    modality = _resolve_selftest_target_modality(
        model_id,
        models_data=models_data,
        active_plan=active_plan,
        cfg=cfg,
        routes=routes_snapshot,
    )

    if modality == "video":
        mp_body, mp_ct = gateway.encode_multipart_form_fields([
            ("model", model_id),
            ("prompt", "a simple rotating geometric cube, smooth motion"),
            ("width", "832"),
            ("height", "480"),
            ("num_frames", "1"),
            ("fps", "16"),
        ])
        video_headers = {**base_headers, "Content-Type": mp_ct}
        t1 = time.monotonic()
        try:
            req = urllib.request.Request(
                f"{base_url}/v1/videos",
                data=mp_body,
                headers=video_headers,
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=30) as resp:
                v_body = json.loads(resp.read().decode("utf-8", errors="ignore"))
            if not isinstance(v_body, dict):
                v_body = {}
            vid = str(v_body.get("id") or "").strip()
            v_status = redact_secrets(str(v_body.get("status") or "queued").strip())[:64] or "queued"
            if not vid or not gateway._is_valid_video_task_id(vid):
                return {
                    "ok": False,
                    "msg": "异步视频接口返回缺少合法任务 ID",
                    "endpoint": base_url,
                    "model": model_id,
                    "modality": "video",
                    "models_check": models_result,
                }
            # 紧接验证 GET /v1/videos/{id} 异步进度查询链路
            poll_req = urllib.request.Request(f"{base_url}/v1/videos/{vid}", headers=base_headers)
            with urllib.request.urlopen(poll_req, timeout=15) as poll_resp:
                p_body = json.loads(poll_resp.read().decode("utf-8", errors="ignore"))
                if isinstance(p_body, dict) and p_body.get("status"):
                    v_status = redact_secrets(str(p_body.get("status")).strip())[:64] or v_status
            latency = round((time.monotonic() - t1) * 1000)
            return {
                "ok": True,
                "msg": f"异步视频接口验收通过（模型 {model_id}，耗时 {latency} ms）",
                "endpoint": base_url,
                "model": model_id,
                "modality": "video",
                "video_id": vid,
                "latency_ms": latency,
                "reply": f"任务 {vid} 已入队（status={v_status}），表单提交与轮询链路均正常",
                "models_check": models_result,
            }
        except urllib.error.HTTPError as exc:
            return {
                "ok": False,
                "msg": _format_selftest_http_error(exc, "视频生成接口验收"),
                "endpoint": base_url,
                "model": model_id,
                "modality": "video",
                "models_check": models_result,
            }
        except Exception as exc:
            return {
                "ok": False,
                "msg": f"视频生成接口验收异常（{type(exc).__name__}）",
                "endpoint": base_url,
                "model": model_id,
                "modality": "video",
                "models_check": models_result,
            }

    if modality == "image":
        img_payload = json.dumps({
            "model": model_id,
            "prompt": "a minimal geometric icon on plain background",
            "size": "512x512",
            "n": 1,
        }).encode("utf-8")
        t1 = time.monotonic()
        try:
            req = urllib.request.Request(
                f"{base_url}/v1/images/generations",
                data=img_payload,
                headers=json_headers,
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=60) as resp:
                i_body = json.loads(resp.read().decode("utf-8", errors="ignore"))
            items = i_body.get("data") if isinstance(i_body, dict) else None
            if not isinstance(items, list) or not items:
                return {
                    "ok": False,
                    "msg": "生图接口返回缺少有效图片数据",
                    "endpoint": base_url,
                    "model": model_id,
                    "modality": "image",
                    "models_check": models_result,
                }
            latency = round((time.monotonic() - t1) * 1000)
            return {
                "ok": True,
                "msg": f"图片生成验收通过（模型 {model_id}，耗时 {latency} ms）",
                "endpoint": base_url,
                "model": model_id,
                "modality": "image",
                "latency_ms": latency,
                "reply": f"已成功返回 {len(items)} 张测试图片",
                "models_check": models_result,
            }
        except urllib.error.HTTPError as exc:
            return {
                "ok": False,
                "msg": _format_selftest_http_error(exc, "生图推理请求"),
                "endpoint": base_url,
                "model": model_id,
                "modality": "image",
                "models_check": models_result,
            }
        except Exception as exc:
            return {
                "ok": False,
                "msg": f"生图推理请求异常（{type(exc).__name__}）",
                "endpoint": base_url,
                "model": model_id,
                "modality": "image",
                "models_check": models_result,
            }

    chat_payload = json.dumps({
        "model": model_id,
        "messages": [{"role": "user", "content": "请只回复：OK"}],
        "max_tokens": 16,
        "temperature": 0,
    }).encode("utf-8")
    t1 = time.monotonic()
    try:
        req = urllib.request.Request(
            f"{base_url}/v1/chat/completions",
            data=chat_payload,
            headers=json_headers,
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=25) as resp:
            body = json.loads(resp.read().decode("utf-8", errors="ignore"))
            choice = (body.get("choices") or [{}])[0]
            msg = choice.get("message") or {}
            reply = (msg.get("content") or msg.get("reasoning_content") or "").strip()
            latency = round((time.monotonic() - t1) * 1000)
            return {
                "ok": True,
                "msg": f"真实推理验收通过（模型 {model_id}，耗时 {latency} ms）",
                "endpoint": base_url,
                "model": model_id,
                "modality": modality,
                "latency_ms": latency,
                "reply": reply[:200] or "(空回复)",
                "models_check": models_result,
            }
    except urllib.error.HTTPError as exc:
        return {
            "ok": False,
            "msg": _format_selftest_http_error(exc, "对话推理请求"),
            "endpoint": base_url,
            "model": model_id,
            "modality": modality,
            "models_check": models_result,
        }
    except Exception as exc:
        return {
            "ok": False,
            "msg": f"对话推理请求异常（{type(exc).__name__}）",
            "endpoint": base_url,
            "model": model_id,
            "modality": modality,
            "models_check": models_result,
        }


def fetch_remote_logs(session_name, kind, account_id="default"):
    """按需只读拉取 Colab 远端日志或 GPU 显存信息，绝不拼接任意用户输入（支持多账号）。"""
    if not session_name or not SESSION_NAME_RE.match(session_name):
        return False, "", "无效的会话名称"
    aid, ok_id = account_pool.parse_account_id(account_id)
    if not ok_id:
        return False, "", "无效的账号标识"
    cmd_map = {
        "deploy": "tail -n 80 /content/logs/deploy-unified.log /content/logs/deploy-g4.log /content/logs/deploy-a100.log 2>/dev/null || echo '暂无远端部署日志'",
        "serve": "tail -n 80 /content/logs/serve.log 2>/dev/null || echo '暂无推理引擎日志'",
        "frpc": "tail -n 80 /content/logs/frpc.log 2>/dev/null || echo '暂无隧道客户端日志'",
        "gpu": "nvidia-smi 2>/dev/null || echo '未检测到 GPU'; echo '--- PROCESSES ---'; pgrep -af 'ninfer-serve|llama-server|frpc|supervise|rclone' 2>/dev/null || echo '无守护进程'",
    }
    remote_cmd = cmd_map.get(kind)
    if not remote_cmd:
        return False, "", f"不支持的远端日志类型：{kind}"
    try:
        proc_env = account_pool.build_account_env(PRIVATE_DIR, aid) if aid != account_pool.DEFAULT_ACCOUNT_ID else None
        ssh_cmd = account_pool.build_colab_ssh_cmd(
            session_name,
            ["bash", "-lc", remote_cmd],
            env=proc_env,
        )
        proc = subprocess.run(
            ssh_cmd,
            stdin=subprocess.DEVNULL,
            env=proc_env,
            text=True,
            capture_output=True,
            timeout=18,
        )
        output = redact_secrets((proc.stdout or "").strip())
        if proc.returncode != 0 and not output:
            err = (proc.stderr or "").strip().splitlines()
            return False, "", f"远端读取失败（rc={proc.returncode}）：{redact_secrets(err[-1][:120]) if err else '请稍后重试'}"
        return True, output or "(空)", ""
    except subprocess.TimeoutExpired:
        return False, "", "远端 SSH 读取超时（Colab 侧可能正被部署连接占用）"
    except (OSError, subprocess.SubprocessError) as exc:
        return False, "", f"远端读取不可用（{type(exc).__name__}）"


def start_window_with_config(cfg):
    """使用规范化配置拉起 daily-window.sh，启动前严格校验模型与机型兼容并冻结部署方案。"""
    try:
        frozen_plan = save_active_deploy_plan(cfg)
    except ValueError as exc:
        return False, f"模型与机型校验未通过：{exc}"

    stop_mode = cfg.get("stopMode", "at")
    max_usage_seconds = 0
    if stop_mode == "at":
        sh = str(cfg.get("stopHour", "20")).zfill(2)
        sm = str(cfg.get("stopMinute", "00")).zfill(2)
        close_time = f"{sh}:{sm}"
        end_day = "tomorrow" if cfg.get("stopDay") == "tomorrow" else "today"
        now_dt = datetime.now()
        try:
            target_dt = now_dt.replace(hour=int(sh), minute=int(sm), second=0, microsecond=0)
        except ValueError:
            target_dt = None
        if end_day == "today" and (target_dt is None or target_dt <= now_dt):
            end_day = "tomorrow"
    elif stop_mode == "duration":
        # 排队和部署等待不计入使用时长；采用 forever 窗口 + MAX_USAGE_SECONDS 精准计费收盘，彻底避免跨零点拒启
        mins = clamp_int(cfg.get("stopDuration", 120), 10, 1440, 120)
        max_usage_seconds = mins * 60
        close_time = "forever"
        end_day = "today"
    else:
        close_time = "forever"
        end_day = "today"

    gpu_pool = list(frozen_plan.get("gpuPool") or cfg.get("gpuPool") or ["g4", "a100"])
    mode_map = {"both": "auto", "g4": "g4", "a100": "a100"}
    mode = mode_map.get(cfg.get("mode", "both"), "pool")
    frozen_machines = frozen_plan.get("machines") if isinstance(frozen_plan.get("machines"), list) else []
    target_machines = len(frozen_machines) if frozen_machines else clamp_int(cfg.get("targetMachines", 1), 1, MAX_MACHINES, 1)
    if target_machines >= 2:
        ensure_unified_gateway(force_start=True)

    env = os.environ.copy()
    env["DRIVE_MODELS_DIR"] = model_catalog._drive_models_dir(PRIVATE_DIR)
    env["GPU_POOL"] = ",".join(gpu_pool)
    env["TARGET_MACHINES"] = str(target_machines)
    env["ACQUIRE_INTERVAL"] = str(cfg.get("retryWait", 90))
    env["ACQUIRE_MAX_INTERVAL"] = str(cfg.get("maxRetryWait", 600))
    env["ACQUIRE_CIRCUIT_BREAKER"] = str(cfg.get("circuitBreaker", 20))
    env["KEEPALIVE_INTERVAL"] = str(cfg.get("interval", 120))
    env["KEEPALIVE_MODE"] = str(cfg.get("keepaliveMode", "dual"))
    env["KEEPALIVE_TORCH_ENABLED"] = "true" if cfg.get("keepaliveTorchEnabled", True) else "false"
    env["KEEPALIVE_TORCH_INTERVAL"] = str(cfg.get("keepaliveTorchInterval", 300))
    env["REAPPLY_ON_RECYCLE"] = "true" if cfg.get("reapply", True) else "false"
    env["REAPPLY_ON_DEPLOY_RECYCLE"] = "true" if cfg.get("reapplyOnDeployRecycle", True) else "false"
    env["MAX_USAGE_SECONDS"] = str(max_usage_seconds)
    with USAGE_CACHE_LOCK:
        if USAGE_CACHE.get("known") and USAGE_CACHE.get("balance") is not None:
            env["START_BALANCE"] = f"{float(USAGE_CACHE['balance']):.4f}"
        if USAGE_CACHE.get("known") and (USAGE_CACHE.get("rate") or 0) > 0:
            env["LAST_RATE"] = f"{float(USAGE_CACHE['rate']):.4f}"

    cmd = ["bash", str(ROOT / "scripts" / "ninfer" / "daily-window.sh"), "start", close_time, mode, end_day]
    with tempfile.TemporaryDirectory() as tmp_dir:
        out_path = os.path.join(tmp_dir, "start.out")
        with open(out_path, "wb") as out_file:
            p = subprocess.Popen(
                cmd,
                cwd=str(ROOT),
                env=env,
                start_new_session=True,
                stdout=out_file,
                stderr=subprocess.STDOUT,
            )
        resident_pid = None
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline:
            resident_pid, _ = get_running_process()
            if resident_pid:
                break
            if p.poll() is not None:
                break
            time.sleep(0.3)
        if PAUSE_FILE.exists():
            PAUSE_FILE.unlink(missing_ok=True)
        _disarm_all_keepalive_auto_reapply()
        if resident_pid:
            _clear_cu_guard_alert()
            desc_end = (
                f"累计在线 {max_usage_seconds // 60} 分钟"
                if max_usage_seconds > 0
                else (f"{end_day} {close_time}" if close_time != "forever" else "不自动停止")
            )
            pool_desc = "+".join(g.upper() for g in gpu_pool)
            model_name = (frozen_plan.get("selectedModel") or {}).get("name") or ""
            return True, f"已启动自动化调度窗口 (PID: {resident_pid}, 机型: {pool_desc}, 模型: {model_name}, 停止策略: {desc_end})"
        reason = ""
        try:
            reason = Path(out_path).read_text(encoding="utf-8", errors="ignore").strip()
        except OSError:
            pass
        return False, f"调度窗口未能启动：{reason or '启动脚本已退出但未说明原因，请查看容器日志'}"


AUTO_START_LOCK = threading.Lock()
AUTO_START_STATE = {
    "last_checked": "",
    "last_status": "",
    "last_msg": "",
    "last_triggered": "",
}


def _auto_start_marker_path(account_id=None):
    aid, ok = account_pool.parse_account_id(account_id) if account_id else ("", False)
    if ok and aid:
        return PRIVATE_DIR / f"auto-start-{aid}.last"
    return PRIVATE_DIR / "auto-start.last"


def _append_window_log(msg):
    try:
        LOG_DIR.mkdir(parents=True, exist_ok=True)
        wf = LOG_DIR / "daily-window.log"
        with open(wf, "a", encoding="utf-8") as f:
            f.write(f"{datetime.now().strftime('%Y-%m-%d %H:%M:%S')} {redact_secrets(msg)}\n")
        rotate_log_if_needed(wf)
    except OSError:
        pass


def _has_per_account_auto_start_override(cfg):
    pols = (cfg or {}).get("accountPolicies")
    if not isinstance(pols, dict):
        return False
    return any(
        isinstance(v, dict) and str(v.get("autoStartMode") or "inherit").strip().lower() in ("custom", "off")
        for v in pols.values()
    )


def get_auto_start_status(cfg):
    marker = read_status_file(_auto_start_marker_path())
    h = str(cfg.get("autoStartHour", "09")).zfill(2)
    m = str(cfg.get("autoStartMinute", "00")).zfill(2)
    accts = account_pool.list_accounts(PRIVATE_DIR)
    per_account = {}
    enabled_cnt = 0
    for acct in accts:
        aid = acct["id"]
        pol = resolve_account_auto_start_policy(cfg, aid)
        if pol["enabled"]:
            enabled_cnt += 1
        acct_marker = read_status_file(_auto_start_marker_path(aid)) or (marker if pol["mode"] == "inherit" else "")
        per_account[aid] = {
            **pol,
            "label": acct.get("label") or aid,
            "last_triggered": acct_marker,
        }
    return {
        "enabled": bool(cfg.get("autoStartEnabled", False)) or enabled_cnt > 0,
        "global_enabled": bool(cfg.get("autoStartEnabled", False)),
        "per_account_mode": _has_per_account_auto_start_override(cfg),
        "enabled_count": enabled_cnt,
        "total_count": len(accts),
        "hour": h,
        "minute": m,
        "time_text": f"{h}:{m}",
        "per_account": per_account,
        "last_triggered": marker or AUTO_START_STATE.get("last_triggered", ""),
        "last_status": AUTO_START_STATE.get("last_status", ""),
        "last_msg": AUTO_START_STATE.get("last_msg", ""),
    }


def _maybe_trigger_per_account_auto_start(now, cfg):
    """按账号维度独立判断每日定时自动启动：各账号各自时刻窗口、各自当日防重标记、互不阻塞。"""
    accts = account_pool.list_accounts(PRIVATE_DIR)
    global_marker = read_status_file(_auto_start_marker_path())
    due_accounts = []
    any_enabled = False
    for acct in accts:
        aid = acct["id"]
        pol = resolve_account_auto_start_policy(cfg, aid)
        if not pol["enabled"]:
            continue
        any_enabled = True
        sh = clamp_int(pol["hour"], 0, 23, 9)
        sm = clamp_int(pol["minute"], 0, 59, 0)
        target_dt = now.replace(hour=sh, minute=sm, second=0, microsecond=0)
        delta_sec = (now - target_dt).total_seconds()
        if delta_sec < 0 or delta_sec >= 300:
            continue
        tkey = f"{now.strftime('%Y-%m-%d')} {pol['time_text']}"
        mpath = _auto_start_marker_path(aid)
        if read_status_file(mpath) == tkey or (pol["mode"] == "inherit" and global_marker == tkey):
            continue
        due_accounts.append((acct, pol, tkey, mpath))

    if not any_enabled:
        AUTO_START_STATE["last_status"] = "disabled"
        AUTO_START_STATE["last_msg"] = ""
        return {"status": "disabled"}
    if not due_accounts:
        return {"status": "waiting"}

    pid, _ = get_running_process()
    ext = get_external_runtime()
    if pid or is_stopping() or (ext.get("available") and ext.get("active")):
        PRIVATE_DIR.mkdir(parents=True, exist_ok=True)
        for _acct, _pol, tkey, mpath in due_accounts:
            mpath.write_text(tkey + "\n", encoding="utf-8")
        AUTO_START_STATE["last_status"] = "skipped_busy"
        AUTO_START_STATE["last_msg"] = "按账号定时开抢已略过（当前存在旧单机/宿主机调度或正在停机）"
        return {"status": "skipped_busy"}

    if not DIAG_LOCK.acquire(blocking=False):
        return {"status": "busy_lock"}

    ACTIVE_OP_STATE["kind"] = "auto_start"
    try:
        probes = fetch_status_probes()
        cloud = probes["cloud"]
        drive_scan = model_catalog.scan_drive_files(PRIVATE_DIR, force=False)
        drive_map = {f["name"]: f for f in (drive_scan.get("files") or [])}
        model_match = model_catalog.evaluate_strict_match(
            cfg.get("selectedModel"), cfg.get("gpuPool"), drive_files_by_name=drive_map
        )
        auth_health = get_auth_health(cloud, probes["usage"])
        endpoint_info = resolve_endpoint_info()
        accounts_overview_auto = get_accounts_overview(
            cfg, force=False, default_usage=probes["usage"], default_cloud=cloud
        )
        running_ids_auto = sorted(list_active_slot_workers().keys())
        preflight = evaluate_preflight_gate(
            cfg, auth_health, probes["usage"], drive_scan, probes["vps_tunnel"], model_match, endpoint_info,
            accounts_overview=accounts_overview_auto,
            running_slot_ids=running_ids_auto,
            legacy_pid=pid,
        )
        PRIVATE_DIR.mkdir(parents=True, exist_ok=True)
        started_all = []
        skipped_all = []
        triggered_labels = []
        for acct, pol, tkey, mpath in due_accounts:
            aid = acct["id"]
            albl = acct.get("label") or aid
            mpath.write_text(tkey + "\n", encoding="utf-8")
            AUTO_START_STATE["last_triggered"] = tkey
            if preflight.get("global_blocked"):
                reason = "；".join(preflight.get("blockers") or []) or "全局通道未就绪"
                skipped_all.append({"account_id": aid, "label": albl, "reason": reason})
                _append_window_log(f"定时启动（{albl} {tkey}）未通过全局门禁：{reason}")
                continue
            acct_gates = [g for g in (preflight.get("slot_gates") or []) if g.get("account_id") == aid]
            if not acct_gates:
                skipped_all.append({"account_id": aid, "label": albl, "reason": "未绑定任何机器槽位"})
                _append_window_log(f"定时启动（{albl} {tkey}）已略过：该账号未绑定机器槽位")
                continue
            sub_preflight = {
                **preflight,
                "slot_gates": acct_gates,
                "ready_slot_ids": [g["slot_id"] for g in acct_gates if g.get("status") == "ready"],
            }
            if not sub_preflight["ready_slot_ids"]:
                reasons = format_skipped_text([{"label": g.get("label"), "reason": _slot_skip_reason(g)} for g in acct_gates])
                skipped_all.append({"account_id": aid, "label": albl, "reason": reasons})
                _append_window_log(f"定时启动（{albl} {tkey}）已略过：{reasons}")
                continue
            s_ids, sk_items, _ = launch_ready_slots(cfg, sub_preflight)
            started_all.extend(s_ids)
            skipped_all.extend(sk_items)
            if s_ids:
                triggered_labels.append(f"{albl}(#{','.join(str(x) for x in s_ids)})")
                _append_window_log(f"定时启动（{albl} {tkey}）成功：已启动机器 #{'、#'.join(str(x) for x in s_ids)}")
            else:
                r_txt = format_skipped_text(sk_items) or "启动失败"
                _append_window_log(f"定时启动（{albl} {tkey}）未启动：{r_txt}")

        if started_all:
            msg_ok = redact_secrets(f"按账号定时启动成功：{'、'.join(triggered_labels)}")
            AUTO_START_STATE["last_status"] = "triggered"
            AUTO_START_STATE["last_msg"] = msg_ok
            return {"status": "triggered", "msg": msg_ok, "started": started_all, "skipped": skipped_all}
        msg_skip = redact_secrets("按账号定时启动未拉起机器：" + (format_skipped_text(skipped_all) or "暂无就绪槽位"))
        AUTO_START_STATE["last_status"] = "blocked"
        AUTO_START_STATE["last_msg"] = msg_skip
        return {"status": "blocked", "msg": msg_skip, "started": [], "skipped": skipped_all}
    finally:
        ACTIVE_OP_STATE["kind"] = ""
        DIAG_LOCK.release()


def maybe_trigger_auto_start(now_dt=None):
    """检查每日定时自动启动策略：支持按账号独立定时或全局统一时刻，同日同时刻防重。"""
    with AUTO_START_LOCK:
        now = now_dt or datetime.now()
        AUTO_START_STATE["last_checked"] = now.strftime("%H:%M:%S")
        cfg = load_config()
        if _has_per_account_auto_start_override(cfg):
            return _maybe_trigger_per_account_auto_start(now, cfg)
        if not cfg.get("autoStartEnabled", False):
            AUTO_START_STATE["last_status"] = "disabled"
            AUTO_START_STATE["last_msg"] = ""
            return {"status": "disabled"}

        sh = clamp_int(cfg.get("autoStartHour", 9), 0, 23, 9)
        sm = clamp_int(cfg.get("autoStartMinute", 0), 0, 59, 0)
        target_dt = now.replace(hour=sh, minute=sm, second=0, microsecond=0)
        delta_sec = (now - target_dt).total_seconds()
        # 仅在设定时刻后的 5 分钟窗口内触发，防止容器晚起跨时段误触
        if delta_sec < 0 or delta_sec >= 300:
            return {"status": "waiting"}

        trigger_key = f"{now.strftime('%Y-%m-%d')} {str(sh).zfill(2)}:{str(sm).zfill(2)}"
        marker_path = _auto_start_marker_path()
        if read_status_file(marker_path) == trigger_key:
            AUTO_START_STATE["last_triggered"] = trigger_key
            return {"status": "already_triggered", "key": trigger_key}

        cfg_ms_auto = cfg.get("machines") if isinstance(cfg.get("machines"), list) else []
        multi_auto = _uses_multi_account_or_hetero(cfg_ms_auto)
        pid, _ = get_running_process()
        active_slots_auto = list_active_slot_workers()
        ext = get_external_runtime()
        # 旧单机传统调度窗口在跑、正在停止、宿主机在跑、或旧单机模式下已有独立槽位在跑时整体略过；
        # 多机模式下允许跳过已运行槽位、继续启动其余就绪机器（与手动开抢规则一致）。
        if pid or is_stopping() or (ext.get("available") and ext.get("active")) or (not multi_auto and active_slots_auto):
            PRIVATE_DIR.mkdir(parents=True, exist_ok=True)
            marker_path.write_text(trigger_key + "\n", encoding="utf-8")
            AUTO_START_STATE["last_triggered"] = trigger_key
            AUTO_START_STATE["last_status"] = "skipped_busy"
            AUTO_START_STATE["last_msg"] = f"定时启动 {trigger_key} 已略过（已有运行中调度）"
            return {"status": "skipped_busy", "key": trigger_key}

        if not DIAG_LOCK.acquire(blocking=False):
            return {"status": "busy_lock"}

        ACTIVE_OP_STATE["kind"] = "auto_start"
        try:
            probes = fetch_status_probes()
            cloud = probes["cloud"]
            # 旧单机配置沿用「主账号云端已有机器则整体略过」；多机/多账号按机器判定（运行中/云端管理中单独跳过）
            if not multi_auto and cloud.get("known") and cloud.get("items"):
                PRIVATE_DIR.mkdir(parents=True, exist_ok=True)
                marker_path.write_text(trigger_key + "\n", encoding="utf-8")
                AUTO_START_STATE["last_triggered"] = trigger_key
                AUTO_START_STATE["last_status"] = "skipped_has_machine"
                AUTO_START_STATE["last_msg"] = f"定时启动 {trigger_key} 已略过（云端已有在线显卡）"
                return {"status": "skipped_has_machine", "key": trigger_key}

            drive_scan = model_catalog.scan_drive_files(PRIVATE_DIR, force=False)
            drive_map = {f["name"]: f for f in (drive_scan.get("files") or [])}
            model_match = model_catalog.evaluate_strict_match(
                cfg.get("selectedModel"), cfg.get("gpuPool"), drive_files_by_name=drive_map
            )
            auth_health = get_auth_health(cloud, probes["usage"])
            endpoint_info = resolve_endpoint_info()
            accounts_overview_auto = get_accounts_overview(
                cfg, force=False, default_usage=probes["usage"], default_cloud=cloud
            )
            running_ids_auto = sorted(list_active_slot_workers().keys())
            preflight = evaluate_preflight_gate(
                cfg, auth_health, probes["usage"], drive_scan, probes["vps_tunnel"], model_match, endpoint_info,
                accounts_overview=accounts_overview_auto,
                running_slot_ids=running_ids_auto,
            )
            PRIVATE_DIR.mkdir(parents=True, exist_ok=True)
            marker_path.write_text(trigger_key + "\n", encoding="utf-8")
            AUTO_START_STATE["last_triggered"] = trigger_key

            if not preflight.get("ready"):
                gates_auto = preflight.get("slot_gates") or []
                if not preflight.get("global_blocked") and gates_auto and all(g.get("status") == "running" for g in gates_auto):
                    msg_busy = redact_secrets(f"定时启动 {trigger_key} 已略过（全部机器已在运行中）")
                    AUTO_START_STATE["last_status"] = "skipped_busy"
                    AUTO_START_STATE["last_msg"] = msg_busy
                    _append_window_log(msg_busy)
                    return {"status": "skipped_busy", "key": trigger_key, "msg": msg_busy}
                not_ready = [
                    {"label": g.get("label"), "reason": _slot_skip_reason(g)}
                    for g in gates_auto if g.get("status") != "ready"
                ]
                reason = "；".join(preflight.get("blockers") or []) or preflight.get("summary") or "前置检测未通过"
                if not preflight.get("global_blocked") and not_ready:
                    reason = f"暂无可开抢机器（{format_skipped_text(not_ready)}）"
                reason = redact_secrets(reason)
                AUTO_START_STATE["last_status"] = "blocked"
                AUTO_START_STATE["last_msg"] = redact_secrets(f"定时启动 {trigger_key} 未通过前置门禁：{reason}")
                _append_window_log(AUTO_START_STATE["last_msg"])
                return {"status": "blocked", "msg": reason}

            if multi_auto:
                started_a, skipped_a, _ = launch_ready_slots(cfg, preflight)
                ok_a = bool(started_a)
                msg_a = (
                    f"已启动 {len(started_a)} 台机器（#{'、#'.join(str(x) for x in started_a)}）"
                    if started_a else "未启动任何机器"
                )
                if skipped_a:
                    msg_a += f"；跳过 {len(skipped_a)} 台：{format_skipped_text(skipped_a)}"
                msg_a = redact_secrets(msg_a)
                AUTO_START_STATE["last_status"] = "triggered" if ok_a else "failed"
                AUTO_START_STATE["last_msg"] = redact_secrets(f"定时启动 {trigger_key}：{'成功' if ok_a else '失败'}（{msg_a}）")
                _append_window_log(AUTO_START_STATE["last_msg"])
                return {
                    "status": "triggered" if ok_a else "failed",
                    "msg": msg_a,
                    "key": trigger_key,
                    "started": started_a,
                    "skipped": skipped_a,
                }

            ok, msg = start_window_with_config(cfg)
            msg = redact_secrets(msg)
            AUTO_START_STATE["last_status"] = "triggered" if ok else "failed"
            AUTO_START_STATE["last_msg"] = redact_secrets(f"定时启动 {trigger_key}：{'成功' if ok else '失败'}（{msg}）")
            _append_window_log(AUTO_START_STATE["last_msg"])
            return {"status": "triggered" if ok else "failed", "msg": msg, "key": trigger_key}
        finally:
            ACTIVE_OP_STATE["kind"] = ""
            DIAG_LOCK.release()


_ACTIVE_HTTPD = None
_SERVER_REEXEC_REQUESTED = threading.Event()
_UPDATE_MANAGER_LOCK = threading.Lock()
_UPDATE_MANAGER = None
_UPDATE_MANAGER_KEY = None
_GITHUB_STAR_MANAGER_LOCK = threading.Lock()
_GITHUB_STAR_MANAGER = None
_GITHUB_STAR_MANAGER_KEY = None


def _is_auto_update_enabled(cfg=None):
    """优先使用 console_config.json 中显式保存的 autoUpdate；若尚未显式写入该键，则回退 COLAB_AUTO_UPDATE 环境变量。"""
    if is_dev_test_mode():
        return False
    explicit_set = False
    if CONFIG_FILE.is_file():
        try:
            raw_file = json.loads(CONFIG_FILE.read_text(encoding="utf-8"))
            if isinstance(raw_file, dict) and "autoUpdate" in raw_file:
                explicit_set = True
        except Exception:
            pass
    c = cfg if isinstance(cfg, dict) else load_config()
    if explicit_set:
        return bool(c.get("autoUpdate", False))
    env_flag = (os.environ.get("COLAB_AUTO_UPDATE") or "").strip().lower() in ("1", "true", "yes", "on")
    return bool(c.get("autoUpdate", False)) or env_flag


def _is_safe_for_auto_update():
    """仅当未处于抢卡、部署、自检或停止操作中时允许空闲自动热更新。"""
    if is_stopping() or _is_explicit_stop_active():
        return False
    if ACTIVE_OP_STATE.get("kind"):
        return False
    pid, _ = get_running_process()
    if pid and (has_child_process(pid, "acquire-gpu.sh") or has_child_process(pid, "deploy-unified.sh")):
        return False
    try:
        if SLOTS_FILE.is_file():
            slots_data = json.loads(SLOTS_FILE.read_text(encoding="utf-8"))
            for item in slots_data.get("slots") or []:
                if str(item.get("state") or "") in ("acquiring", "deploying", "stopping"):
                    return False
    except Exception:
        pass
    return True


def _request_process_hot_restart(target_version=""):
    """延迟 0.6s 确保更新接口响应发完后立即拒流，再执行保留 GPU 的原地热重启。"""
    def _worker():
        time.sleep(0.6)
        _SERVER_REEXEC_REQUESTED.set()
        try:
            stop_unified_gateway()
        except Exception:
            pass
        try:
            _prepare_hot_restart_detach()
        except Exception:
            pass
        httpd = _ACTIVE_HTTPD
        if httpd is not None:
            try:
                httpd.shutdown()
            except Exception:
                pass

    threading.Thread(target=_worker, daemon=True, name="console-hot-reexec").start()


def _log_updater_event(message):
    try:
        LOG_DIR.mkdir(parents=True, exist_ok=True)
        lf = LOG_DIR / "console-update.log"
        stamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        with open(lf, "a", encoding="utf-8") as fh:
            fh.write(f"{stamp} {redact_secrets(message)}\n")
    except OSError:
        pass
    print(f"[updater] {redact_secrets(message)}", flush=True)


def get_update_manager():
    """获取或按当前 ROOT/PRIVATE_DIR 重建线程安全的在线更新管理器。"""
    global _UPDATE_MANAGER, _UPDATE_MANAGER_KEY
    key = (str(ROOT), str(PRIVATE_DIR), str(APP_VERSION))
    with _UPDATE_MANAGER_LOCK:
        if _UPDATE_MANAGER is None or _UPDATE_MANAGER_KEY != key:
            _UPDATE_MANAGER = updater.UpdateManager(
                root_dir=ROOT,
                private_dir=PRIVATE_DIR,
                current_version=APP_VERSION,
                restart_callback=_request_process_hot_restart,
                can_auto_update_callback=_is_safe_for_auto_update,
                log_callback=_log_updater_event,
            )
            _UPDATE_MANAGER_KEY = key
        return _UPDATE_MANAGER


def get_github_star_manager():
    """获取或按当前 PRIVATE_DIR 重建线程安全的 GitHub 点赞管理器。"""
    global _GITHUB_STAR_MANAGER, _GITHUB_STAR_MANAGER_KEY
    key = str(PRIVATE_DIR)
    with _GITHUB_STAR_MANAGER_LOCK:
        if _GITHUB_STAR_MANAGER is None or _GITHUB_STAR_MANAGER_KEY != key:
            _GITHUB_STAR_MANAGER = github_star.GitHubStarManager(private_dir=PRIVATE_DIR)
            _GITHUB_STAR_MANAGER_KEY = key
        return _GITHUB_STAR_MANAGER


def _get_update_check_interval_sec(cfg=None):
    """优先使用 console_config.json 中显式保存的 updateCheckIntervalSec；否则回退环境变量或默认 30 分钟。"""
    explicit_set = False
    if CONFIG_FILE.is_file():
        try:
            raw_file = json.loads(CONFIG_FILE.read_text(encoding="utf-8"))
            if isinstance(raw_file, dict) and "updateCheckIntervalSec" in raw_file:
                explicit_set = True
        except Exception:
            pass
    if explicit_set:
        c = cfg if isinstance(cfg, dict) else load_config()
        val = int(c.get("updateCheckIntervalSec", 1800))
        return 0 if val <= 0 else max(300, min(val, 7 * 86400))
    return updater.get_check_interval_sec()


def _update_check_daemon():
    """后台非阻塞检查远端新版本（默认每 30 分钟按 ETag 304 零配额检查）；若开启自动更新则在安全空闲态自动热更新。"""
    if is_dev_test_mode():
        return
    time.sleep(4.0)
    while not _SERVER_REEXEC_REQUESTED.is_set():
        if is_dev_test_mode():
            return
        sleep_sec = 300
        try:
            cfg = load_config()
            auto_on = _is_auto_update_enabled(cfg)
            interval_sec = _get_update_check_interval_sec(cfg)
            mgr = get_update_manager()
            if interval_sec > 0:
                if auto_on:
                    mgr.maybe_run_auto_update(auto_update_enabled=True, interval_sec=interval_sec)
                else:
                    mgr.check_for_updates(force=False, auto_update_enabled=False, interval_sec=interval_sec)
            sleep_sec = max(60, min(interval_sec if interval_sec > 0 else 300, 600))
        except Exception:
            pass
        for _ in range(int(sleep_sec // 5)):
            if _SERVER_REEXEC_REQUESTED.is_set():
                return
            time.sleep(5)


CU_GUARD_LOCK = threading.Lock()
_CU_GUARD_FILE_LOCK = threading.Lock()


def _cu_guard_last_path():
    return PRIVATE_DIR / "cu-guard.last.json"


def _cu_guard_baseline_path():
    return PRIVATE_DIR / "cu-guard.baseline.json"


def _read_cu_guard_alert():
    with _CU_GUARD_FILE_LOCK:
        p = _cu_guard_last_path()
        if not p.is_file():
            return None
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else None
        except Exception:
            return None


def _write_cu_guard_alert(payload):
    with _CU_GUARD_FILE_LOCK:
        try:
            _write_private_file_0600(_cu_guard_last_path(), json.dumps(payload, ensure_ascii=False, indent=2) + "\n")
        except OSError:
            pass


def _clear_cu_guard_alert():
    with _CU_GUARD_FILE_LOCK:
        try:
            _cu_guard_last_path().unlink(missing_ok=True)
        except OSError:
            pass


def dismiss_cu_guard_alert():
    with CU_GUARD_LOCK:
        cur = _read_cu_guard_alert()
        if cur:
            cur["dismissed"] = True
            cur["dismissed_at"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            _write_cu_guard_alert(cur)
        return {"ok": True, "msg": "已忽略 CU 止损提醒"}


def _read_cu_guard_baseline_store_unlocked():
    p = _cu_guard_baseline_path()
    if not p.is_file():
        return {}
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            return {}
        if isinstance(data.get("accounts"), dict):
            return {k: dict(v) for k, v in data["accounts"].items() if isinstance(v, dict)}
        if data.get("start_balance") is not None:
            return {account_pool.DEFAULT_ACCOUNT_ID: dict(data)}
        return {}
    except Exception:
        return {}


def _read_cu_guard_baseline_store():
    """读取全部账号的 CU 止损基线字典（纯叶子锁保护，向后兼容旧版单账号顶层 start_balance 结构）。"""
    with _CU_GUARD_FILE_LOCK:
        return _read_cu_guard_baseline_store_unlocked()


def _read_cu_guard_baseline(account_id=None):
    aid = str(account_id or account_pool.DEFAULT_ACCOUNT_ID).strip().lower() or account_pool.DEFAULT_ACCOUNT_ID
    store = _read_cu_guard_baseline_store()
    entry = store.get(aid)
    return dict(entry) if isinstance(entry, dict) else None


def _write_cu_guard_baseline(payload, account_id=None):
    aid = str(account_id or account_pool.DEFAULT_ACCOUNT_ID).strip().lower() or account_pool.DEFAULT_ACCOUNT_ID
    with _CU_GUARD_FILE_LOCK:
        try:
            store = _read_cu_guard_baseline_store_unlocked()
            store[aid] = dict(payload) if isinstance(payload, dict) else {}
            out_obj = {"version": 2, "accounts": store}
            if account_pool.DEFAULT_ACCOUNT_ID in store:
                out_obj["start_balance"] = store[account_pool.DEFAULT_ACCOUNT_ID].get("start_balance")
                out_obj["recorded_at"] = store[account_pool.DEFAULT_ACCOUNT_ID].get("recorded_at")
            _write_private_file_0600(_cu_guard_baseline_path(), json.dumps(out_obj, ensure_ascii=False, indent=2) + "\n")
        except OSError:
            pass


def _clear_cu_guard_baseline(account_id=None):
    with _CU_GUARD_FILE_LOCK:
        if account_id is None:
            try:
                _cu_guard_baseline_path().unlink(missing_ok=True)
            except OSError:
                pass
            return
        aid = str(account_id or account_pool.DEFAULT_ACCOUNT_ID).strip().lower() or account_pool.DEFAULT_ACCOUNT_ID
        store = _read_cu_guard_baseline_store_unlocked()
        if aid not in store:
            return
        store.pop(aid, None)
        if not store:
            try:
                _cu_guard_baseline_path().unlink(missing_ok=True)
            except OSError:
                pass
            return
        try:
            out_obj = {"version": 2, "accounts": store}
            if account_pool.DEFAULT_ACCOUNT_ID in store:
                out_obj["start_balance"] = store[account_pool.DEFAULT_ACCOUNT_ID].get("start_balance")
                out_obj["recorded_at"] = store[account_pool.DEFAULT_ACCOUNT_ID].get("recorded_at")
            _write_private_file_0600(_cu_guard_baseline_path(), json.dumps(out_obj, ensure_ascii=False, indent=2) + "\n")
        except OSError:
            pass


def _compute_cu_guard_consumed(pid, runtime_meta, usage, account_id="default"):
    """为 CU 止损守卫计算指定账号当前活跃运行期的真实已消耗 CU（按账号独立基线，跨抢卡/上线/扩容保留累计基线）。"""
    aid = str(account_id or account_pool.DEFAULT_ACCOUNT_ID).strip().lower() or account_pool.DEFAULT_ACCOUNT_ID
    cur_bal = usage.get("balance") if (isinstance(usage, dict) and usage.get("known") and usage.get("balance") is not None) else None
    if pid and aid == account_pool.DEFAULT_ACCOUNT_ID:
        ru = compute_round_usage(runtime_meta, usage, running=True)
        if ru.get("available") and ru.get("consumed_cu") is not None:
            return float(ru["consumed_cu"]), ru.get("source") or "runtime_meta"
        return None, "none"

    if cur_bal is None:
        return None, "none"
    cur_bal_f = float(cur_bal)
    base = _read_cu_guard_baseline(account_id=aid)
    if not base or base.get("start_balance") is None:
        _write_cu_guard_baseline({
            "start_balance": round(cur_bal_f, 4),
            "recorded_at": int(time.time()),
        }, account_id=aid)
        return 0.0, "baseline_init"
    start_bal_f = float(base["start_balance"])
    if cur_bal_f > start_bal_f + 0.05:
        # 检测到中途充值，刷新该账号起点防止误判或负消耗
        _write_cu_guard_baseline({
            "start_balance": round(cur_bal_f, 4),
            "recorded_at": int(time.time()),
        }, account_id=aid)
        return 0.0, "recharged_reset"
    return round(max(0.0, start_bal_f - cur_bal_f), 2), "baseline_diff"


def get_cu_guard_status(cfg, round_usage=None, usage=None, accounts_overview=None):
    """构建前端展示用的 CU 算力止损状态摘要（含按账号明细 per_account）。"""
    max_cons = clamp_float((cfg or {}).get("maxConsumedCu", 0.0), 0.0, 10000.0, 0.0)
    min_rem = clamp_float((cfg or {}).get("minRemainingCu", 0.0), 0.0, 10000.0, 0.0)
    alert = _read_cu_guard_alert()
    if alert and alert.get("dismissed"):
        alert = None
    cur_bal = None
    if isinstance(usage, dict) and usage.get("known") and usage.get("balance") is not None:
        try:
            cur_bal = round(float(usage["balance"]), 2)
        except (TypeError, ValueError):
            cur_bal = None
    consumed = None
    if isinstance(round_usage, dict) and round_usage.get("available") and round_usage.get("consumed_cu") is not None:
        try:
            consumed = round(float(round_usage["consumed_cu"]), 2)
        except (TypeError, ValueError):
            consumed = None
    baseline_store = _read_cu_guard_baseline_store()
    def_base = baseline_store.get(account_pool.DEFAULT_ACCOUNT_ID)
    if consumed is None and cur_bal is not None and def_base and def_base.get("start_balance") is not None:
        diff = float(def_base["start_balance"]) - cur_bal
        if diff >= -0.05:
            consumed = round(max(0.0, diff), 2)

    per_account = []
    enabled_account_count = 0
    if isinstance(accounts_overview, list):
        for a in accounts_overview:
            if not isinstance(a, dict):
                continue
            aid = str(a.get("id") or "default").lower()
            a_bal = None
            if a.get("known") and a.get("balance") is not None:
                try:
                    a_bal = round(float(a["balance"]), 2)
                except (TypeError, ValueError):
                    a_bal = None
            a_rate = None
            if a.get("known") and a.get("rate") is not None:
                try:
                    a_rate = round(float(a["rate"]), 2)
                except (TypeError, ValueError):
                    a_rate = None
            a_cons = consumed if aid == account_pool.DEFAULT_ACCOUNT_ID else None
            a_base = baseline_store.get(aid)
            if a_cons is None and a_bal is not None and a_base and a_base.get("start_balance") is not None:
                diff_a = float(a_base["start_balance"]) - a_bal
                if diff_a >= -0.05:
                    a_cons = round(max(0.0, diff_a), 2)
            a_cu_pol = resolve_account_cu_policy(cfg, aid)
            a_as_pol = resolve_account_auto_start_policy(cfg, aid)
            if a_cu_pol["enabled"]:
                enabled_account_count += 1
            per_account.append({
                "account_id": aid,
                "label": a.get("label") or aid,
                "email": a.get("email") or "",
                "authorized": bool(a.get("authorized")),
                "known": bool(a.get("known")),
                "balance": a_bal,
                "rate": a_rate,
                "consumed_cu": a_cons,
                "running_slot_ids": list(a.get("running_slot_ids") or []),
                "bound_slot_ids": list(a.get("bound_slot_ids") or []),
                "assignments": int(a.get("assignments") or 0),
                "cu_mode": a_cu_pol["mode"],
                "cu_enabled": a_cu_pol["enabled"],
                "max_consumed_cu": a_cu_pol["max_consumed_cu"],
                "min_remaining_cu": a_cu_pol["min_remaining_cu"],
                "auto_start": a_as_pol,
            })

    if isinstance(accounts_overview, list):
        any_custom_cu = any(p["cu_enabled"] for p in per_account)
        total_acct_cnt = len(per_account)
    else:
        all_accts_cu = account_pool.list_accounts(PRIVATE_DIR)
        enabled_account_count = sum(1 for a in all_accts_cu if resolve_account_cu_policy(cfg, a["id"])["enabled"])
        any_custom_cu = enabled_account_count > 0
        total_acct_cnt = len(all_accts_cu)
    return {
        "enabled": bool(max_cons > 0 or min_rem > 0 or any_custom_cu),
        "scope": "per_account",
        "max_consumed_cu": max_cons,
        "min_remaining_cu": min_rem,
        "enabled_account_count": enabled_account_count,
        "total_account_count": total_acct_cnt,
        "current_balance": cur_bal,
        "current_consumed": consumed,
        "per_account": per_account,
        "last_trigger": alert,
    }


def _execute_cu_guard_stop(cfg, kind, reason, cur_bal, consumed_cu, account_id=None):
    """命中 CU 止损阈值后精准停机并释放目标账号的受控算力（支持按账号隔离止损，绝不误杀其他余额充裕账号）。"""
    target_aid = str(account_id).strip().lower() if account_id else ""
    eff_pol = resolve_account_cu_policy(cfg, target_aid or account_pool.DEFAULT_ACCOUNT_ID)
    max_cons = eff_pol["max_consumed_cu"]
    min_rem = eff_pol["min_remaining_cu"]
    acct_obj = account_pool.get_account(PRIVATE_DIR, target_aid) if target_aid else None
    target_label = (acct_obj or {}).get("label") or (target_aid or "全部账号")

    with STOP_LOCK:
        if is_stopping():
            return {"status": "already_stopping", "reason": reason}
        pid, _ = get_running_process()
        active_slots = list_active_slot_workers()
        if active_slots:
            if target_aid:
                for sid in list(active_slots.keys()):
                    if _get_running_slot_account_id(sid) == target_aid:
                        stop_independent_slot(sid)
            else:
                stop_all_independent_slots()

        stop_legacy = (not target_aid) or (target_aid == account_pool.DEFAULT_ACCOUNT_ID)
        cloud_now = (
            get_cloud_sessions(force=True)
            if (not target_aid or target_aid == account_pool.DEFAULT_ACCOUNT_ID)
            else get_account_cloud_sessions(target_aid, force=True)
        )
        managed_items = [it for it in (cloud_now.get("items") or []) if not it.get("orphaned")] if cloud_now.get("known") else []

        if stop_legacy and (pid is not None or WINNER_FILE.exists()):
            wake_paused_process(pid)
            if consumed_cu is not None:
                try:
                    patch_runtime_meta({"FINAL_CONSUMED_CU": f"{float(consumed_cu):.2f}"})
                except Exception:
                    pass
            _write_explicit_stop_marker(f"action=cu_guard kind={kind} account={target_aid or 'default'} pid={pid or '-'}")
            RESUME_FILE.unlink(missing_ok=True)
            STOPPING_FILE.write_text(
                f"{datetime.now().isoformat(timespec='seconds')} cu_guard pid={pid or '-'}",
                encoding="utf-8",
            )
            stop_script = str(ROOT / "scripts" / "ninfer" / "daily-window.sh")
            proc = subprocess.Popen(
                ["bash", stop_script, "stop"],
                cwd=str(ROOT),
                start_new_session=True,
            )
            threading.Thread(target=watch_stop_process, args=(proc,), daemon=True).start()
            if PAUSE_FILE.exists():
                PAUSE_FILE.unlink(missing_ok=True)
        elif managed_items:
            eff_aid = target_aid or account_pool.DEFAULT_ACCOUNT_ID
            for item in managed_items:
                sname = str(item.get("name") or "").strip()
                ep = str(item.get("endpoint") or "").strip()
                if sname:
                    if eff_aid == account_pool.DEFAULT_ACCOUNT_ID:
                        stop_session_keepalive(sname)
                    else:
                        stop_session_keepalive(sname, account_id=eff_aid)
                if eff_aid == account_pool.DEFAULT_ACCOUNT_ID:
                    stop_single_instance(session_name=sname, endpoint=ep)
                else:
                    stop_single_instance(session_name=sname, endpoint=ep, account_id=eff_aid)

        if target_aid:
            _disarm_account_keepalive_auto_reapply(target_aid)
        else:
            _disarm_all_keepalive_auto_reapply()

    _clear_cu_guard_baseline(account_id=target_aid if target_aid else None)
    payload = {
        "triggered_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "kind": kind,
        "account_id": target_aid or account_pool.DEFAULT_ACCOUNT_ID,
        "account_label": target_label,
        "reason": reason,
        "balance": round(float(cur_bal), 2) if cur_bal is not None else None,
        "consumed_cu": round(float(consumed_cu), 2) if consumed_cu is not None else None,
        "max_consumed_cu": max_cons,
        "min_remaining_cu": min_rem,
        "dismissed": False,
    }
    _write_cu_guard_alert(payload)
    _append_window_log(f"【CU 止损保护 · {target_label}】{reason}，已精准停止并释放该账号受控显卡")
    wh = str(cfg.get("webhookUrl") or "").strip()
    if wh:
        send_webhook_async(wh, f"CU 算力止损保护已触发（{target_label}）", f"{reason}。系统已精准停止并释放该账号受控显卡以防继续扣费。")
    return {"status": "triggered", "kind": kind, "account_id": target_aid or account_pool.DEFAULT_ACCOUNT_ID, "reason": reason}


def maybe_enforce_cu_guard():
    """后台周期按账号独立核查 CU 消耗上限与最低剩余保底线；首次命中后强制实时复查该账号余额再精准止损，防缓存误杀与其他账号连坐。"""
    if not CU_GUARD_LOCK.acquire(blocking=False):
        return {"status": "busy"}
    try:
        cfg = load_config()
        all_accts = account_pool.list_accounts(PRIVATE_DIR)
        any_guard_enabled = any(resolve_account_cu_policy(cfg, a["id"])["enabled"] for a in all_accts)
        if not any_guard_enabled:
            return {"status": "disabled"}
        if is_stopping() or _is_explicit_stop_active():
            return {"status": "stopping"}

        pid, _ = get_running_process()
        active_slots = list_active_slot_workers()
        active_account_ids = []

        if pid:
            active_account_ids.append(account_pool.DEFAULT_ACCOUNT_ID)
        for sid in active_slots.keys():
            raid = _get_running_slot_account_id(sid)
            if raid not in active_account_ids:
                active_account_ids.append(raid)
        for acct in all_accts:
            aid = acct["id"]
            if aid in active_account_ids:
                continue
            if aid == account_pool.DEFAULT_ACCOUNT_ID:
                c_snap = get_cloud_sessions(force=False)
            elif account_pool.has_account_token(PRIVATE_DIR, aid):
                c_snap = get_account_cloud_sessions(aid, force=False)
            else:
                continue
            managed_m = [it for it in (c_snap.get("items") or []) if not it.get("orphaned")] if c_snap.get("known") else []
            if managed_m:
                active_account_ids.append(aid)

        # 清理已彻底空闲账号的旧基线
        active_set = set(active_account_ids)
        for base_aid in list(_read_cu_guard_baseline_store().keys()):
            if base_aid not in active_set:
                _clear_cu_guard_baseline(account_id=base_aid)

        if not active_account_ids:
            _clear_cu_guard_baseline()
            return {"status": "idle"}

        triggered_results = []
        last_status = {"status": "ok"}
        runtime_meta = read_runtime_meta(running=bool(pid)) if pid else None

        for aid in active_account_ids:
            a_pol = resolve_account_cu_policy(cfg, aid)
            max_cons = a_pol["max_consumed_cu"]
            min_rem = a_pol["min_remaining_cu"]
            if max_cons <= 0 and min_rem <= 0:
                continue
            acct_obj = account_pool.get_account(PRIVATE_DIR, aid) or {"label": aid}
            acct_label = acct_obj.get("label") or aid
            usage = get_colab_usage(force=False) if aid == account_pool.DEFAULT_ACCOUNT_ID else get_account_usage(aid, force=False)
            if not usage.get("known") or usage.get("balance") is None:
                if len(active_account_ids) == 1:
                    return {"status": "usage_unknown"}
                continue

            cur_bal = float(usage["balance"])
            consumed_cu, _ = _compute_cu_guard_consumed(
                pid if aid == account_pool.DEFAULT_ACCOUNT_ID else None,
                runtime_meta if aid == account_pool.DEFAULT_ACCOUNT_ID else None,
                usage,
                account_id=aid,
            )

            hit_min = bool(min_rem > 0 and cur_bal <= min_rem + 1e-6)
            hit_max = bool(max_cons > 0 and consumed_cu is not None and consumed_cu >= max_cons - 1e-6)
            if not hit_min and not hit_max:
                last_status = {"status": "ok", "account_id": aid, "balance": cur_bal, "consumed_cu": consumed_cu}
                continue

            # 二次强制实时复查该账号余额，避免缓存延迟或瞬态错误导致误释放
            fresh_usage = get_colab_usage(force=True) if aid == account_pool.DEFAULT_ACCOUNT_ID else get_account_usage(aid, force=True)
            if not fresh_usage.get("known") or fresh_usage.get("balance") is None:
                if len(active_account_ids) == 1:
                    return {"status": "recheck_unknown"}
                continue
            fresh_bal = float(fresh_usage["balance"])
            fresh_consumed, _ = _compute_cu_guard_consumed(
                pid if aid == account_pool.DEFAULT_ACCOUNT_ID else None,
                runtime_meta if aid == account_pool.DEFAULT_ACCOUNT_ID else None,
                fresh_usage,
                account_id=aid,
            )

            if min_rem > 0 and fresh_bal <= min_rem + 1e-6:
                reason = f"账号「{acct_label}」当前算力余额 {fresh_bal:.2f} CU 已降至最低剩余保护线 {min_rem:.2f} CU"
                res_t = _execute_cu_guard_stop(cfg, "min_remaining", reason, fresh_bal, fresh_consumed, account_id=aid)
                triggered_results.append(res_t)
            elif max_cons > 0 and fresh_consumed is not None and fresh_consumed >= max_cons - 1e-6:
                reason = f"账号「{acct_label}」本轮已消耗 {fresh_consumed:.2f} CU，已达到最大消耗上限 {max_cons:.2f} CU"
                res_t = _execute_cu_guard_stop(cfg, "max_consumed", reason, fresh_bal, fresh_consumed, account_id=aid)
                triggered_results.append(res_t)
            else:
                last_status = {"status": "recheck_ok", "account_id": aid, "balance": fresh_bal, "consumed_cu": fresh_consumed}

        if triggered_results:
            return triggered_results[0]
        return last_status
    finally:
        CU_GUARD_LOCK.release()


def _auto_start_daemon():
    last_rotate_mono = 0.0
    disabled_cfg_sig = None
    while not _SERVER_REEXEC_REQUESTED.is_set():
        try:
            if _SERVER_REEXEC_REQUESTED.is_set():
                return
            cur_sig = _file_sig(CONFIG_FILE)
            # 配置未变化且上次已确认关闭定时启动时，直接跳过解析与锁竞争
            if disabled_cfg_sig is None or cur_sig != disabled_cfg_sig:
                res = maybe_trigger_auto_start()
                if res.get("status") == "disabled":
                    disabled_cfg_sig = cur_sig
                else:
                    disabled_cfg_sig = None
            maybe_enforce_cu_guard()
            maybe_reapply_gone_keepalive()
            _sync_all_keepalive_usage_snapshots()
            now_mono = time.monotonic()
            if now_mono - last_rotate_mono >= 600.0:
                last_rotate_mono = now_mono
                rotate_all_logs()
        except Exception:
            pass
        time.sleep(15)


def _infer_gpu_slug_from_item(item):
    """根据云端会话名称、硬件型号与内存规格推断标准 gpu_slug（g4/h100/a100/a100_std/l4/t4）。"""
    name_low = str((item or {}).get("name") or "").strip().lower()
    hw_low = str((item or {}).get("hardware") or "").strip().lower()
    shape_up = str((item or {}).get("shape") or "").strip().upper()
    slug = re.sub(r"-ninfer(?:-\d+)?$", "", name_low)
    if slug in model_catalog.GPU_BY_ID:
        return slug
    if "h100" in hw_low:
        return "h100"
    if "a100" in hw_low:
        if "std" in name_low or (shape_up and "HIGH" not in shape_up):
            return "a100_std"
        return "a100"
    if "l4" in hw_low:
        return "l4"
    if "t4" in hw_low:
        return "t4"
    if "g4" in hw_low:
        return "g4"
    return "g4"


_KEEPALIVE_REAPPLY_LOCK = threading.Lock()


def _keepalive_meta_path(sess_name, account_id="default"):
    ka_key = account_pool.account_scoped_key(account_id, sess_name)
    return PRIVATE_DIR / f"keepalive-{ka_key}.meta.json"


def _arm_keepalive_auto_reapply(sess_name, account_id="default"):
    """记录独立保活实例的自动续抢布防状态（仅在 24h 强退/被平台回收退出时触发，人工停止会撤防）。"""
    try:
        meta_path = _keepalive_meta_path(sess_name, account_id=account_id)
        payload = {
            "session": str(sess_name),
            "account_id": str(account_id or account_pool.DEFAULT_ACCOUNT_ID),
            "armed": True,
            "armed_at": time.time(),
            "retries": 0,
        }
        _write_private_file_0600(meta_path, json.dumps(payload, ensure_ascii=False))
    except OSError:
        pass


def _disarm_keepalive_auto_reapply(sess_name, account_id="default"):
    try:
        _keepalive_meta_path(sess_name, account_id=account_id).unlink(missing_ok=True)
    except OSError:
        pass


def _disarm_account_keepalive_auto_reapply(account_id="default"):
    aid, ok_id = account_pool.parse_account_id(account_id)
    if not ok_id:
        return
    try:
        for p in PRIVATE_DIR.glob("keepalive-*.meta.json"):
            matched = False
            try:
                meta = json.loads(p.read_text(encoding="utf-8"))
                if isinstance(meta, dict):
                    m_aid, m_ok = account_pool.parse_account_id(meta.get("account_id"))
                    matched = m_ok and m_aid == aid
            except (OSError, json.JSONDecodeError):
                name = p.name
                matched = ("--" not in name) if aid == account_pool.DEFAULT_ACCOUNT_ID else name.startswith(f"keepalive-{aid}--")
            if matched:
                p.unlink(missing_ok=True)
    except OSError:
        pass


def _disarm_all_keepalive_auto_reapply():
    try:
        for p in PRIVATE_DIR.glob("keepalive-*.meta.json"):
            p.unlink(missing_ok=True)
    except OSError:
        pass


def _resolve_reapply_slot_for_account(cfg, aid):
    """查找指定账号应接棒续抢的目标机器槽位（优先已绑定槽位；default 兼容单机槽位 #1）。"""
    machines = cfg.get("machines") if isinstance(cfg.get("machines"), list) else []
    for idx, m in enumerate(machines, start=1):
        if not isinstance(m, dict):
            continue
        m_aid = account_pool.normalize_account_id(m.get("accountId"))
        if m_aid == aid:
            return clamp_int(m.get("slot_id", idx), 1, MAX_MACHINES, idx)
    if aid == account_pool.DEFAULT_ACCOUNT_ID:
        return 1
    return 0


def maybe_reapply_gone_keepalive():
    """后台守护巡检：若「独立保活」托管的机器因 24h 上限或平台回收掉线（GONE）且 reapply=true，自动按配置接棒续抢。"""
    if not _KEEPALIVE_REAPPLY_LOCK.acquire(blocking=False):
        return {"status": "busy"}
    try:
        if is_stopping() or _is_explicit_stop_active():
            return {"status": "stopping"}
        try:
            meta_files = sorted(PRIVATE_DIR.glob("keepalive-*.meta.json"))
        except OSError:
            return {"status": "idle"}
        if not meta_files:
            return {"status": "idle"}

        cfg = load_config()
        if not cfg.get("reapply", True):
            return {"status": "reapply_disabled"}

        triggered = []
        for meta_path in meta_files:
            try:
                meta = json.loads(meta_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                meta_path.unlink(missing_ok=True)
                continue
            if not isinstance(meta, dict) or not meta.get("armed"):
                meta_path.unlink(missing_ok=True)
                continue

            sess = str(meta.get("session") or "").strip()
            aid, ok_id = account_pool.parse_account_id(meta.get("account_id"))
            if not sess or not SESSION_NAME_RE.match(sess) or not ok_id:
                meta_path.unlink(missing_ok=True)
                continue

            # 保活进程仍在运行，说明实例尚未退场
            if is_keepalive_running(sess, account_id=aid):
                continue

            # 仅在对应状态文件明确写出 GONE 且晚于本次布防时刻时才触发续抢（避免旧残留状态误判）
            ka_key = account_pool.account_scoped_key(aid, sess)
            st_path = PRIVATE_DIR / f"keepalive-{ka_key}.status"
            if not st_path.is_file():
                continue
            try:
                st_mtime = st_path.stat().st_mtime
                st_line = st_path.read_text(encoding="utf-8", errors="ignore").strip()
            except OSError:
                continue
            armed_at = float(meta.get("armed_at") or 0.0)
            if not st_line.startswith("GONE") or (armed_at > 0 and st_mtime < armed_at - 2.0):
                continue

            # 若该账号已有运行中槽位或传统调度接管，说明无需再触发，直接撤防
            if _running_slots_for_account(aid):
                meta_path.unlink(missing_ok=True)
                continue
            if aid == account_pool.DEFAULT_ACCOUNT_ID:
                leg_pid, _ = get_running_process()
                ext = get_external_runtime()
                if leg_pid or (isinstance(ext, dict) and ext.get("available") and ext.get("active")):
                    meta_path.unlink(missing_ok=True)
                    continue

            # 检查该账号是否存在可用目标槽位
            target_sid = _resolve_reapply_slot_for_account(cfg, aid)
            if target_sid <= 0:
                meta_path.unlink(missing_ok=True)
                _append_window_log(f"【自动续抢跳过】独立保活实例「{sess}」（账号：{aid}）已下线，但该账号未绑定任何机器槽位")
                continue

            # 触发前强制刷新该账号云端会话/用量缓存，避免过时缓存把刚下线的旧实例误判为“云端占用”
            if aid == account_pool.DEFAULT_ACCOUNT_ID:
                get_cloud_sessions(force=True)
                get_colab_usage(force=True)
            else:
                _invalidate_account_probe_cache(aid)

            # 跨慢探针 TOCTOU 二次复核：若探针期间用户已人工停机/撤防/删号或重建了新保活，绝不误抢
            if not meta_path.is_file() or is_stopping() or _is_explicit_stop_active():
                continue
            try:
                cur_meta = json.loads(meta_path.read_text(encoding="utf-8"))
                if not isinstance(cur_meta, dict) or not cur_meta.get("armed") or float(cur_meta.get("armed_at") or 0.0) != armed_at:
                    continue
            except (OSError, json.JSONDecodeError):
                continue

            ok_start, msg_start, code_start = start_independent_slot(target_sid, cfg)
            if ok_start:
                meta_path.unlink(missing_ok=True)
                _append_window_log(
                    f"【24h 强退/下线自动续抢】检测到独立保活实例「{sess}」（账号：{aid}）已下线，"
                    f"已按当前配置自动启动机器 #{target_sid} 续抢并部署"
                )
                wh = str(cfg.get("webhookUrl") or "").strip()
                if wh:
                    send_webhook_async(
                        wh,
                        f"已自动续抢：{sess} 下线接棒",
                        f"独立保活实例「{sess}」到达 24h 上限或被平台回收下线，控制台已按配置自动启动机器 #{target_sid} 重新抢卡。",
                    )
                triggered.append({"session": sess, "account_id": aid, "slot_id": target_sid})
                continue

            retries = int(meta.get("retries") or 0) + 1
            # 刚满 24h 下线时 Google 后端可能需要 15~60s 完成配额释放；遇 409 允许最多重试 4 次
            # 写回前复核文件仍存在且未停机，严禁复活已被人工撤防删除的 meta.json
            if code_start == 409 and retries < 5 and meta_path.is_file() and not is_stopping() and not _is_explicit_stop_active():
                meta["retries"] = retries
                try:
                    _write_private_file_0600(meta_path, json.dumps(meta, ensure_ascii=False))
                except OSError:
                    pass
                _append_window_log(
                    f"【自动续抢重试 {retries}/4】独立保活实例「{sess}」已下线，暂遇冲突（{msg_start}），15 秒后自动重试"
                )
            else:
                meta_path.unlink(missing_ok=True)
                if not is_stopping() and not _is_explicit_stop_active():
                    _append_window_log(
                        f"【自动续抢中止】独立保活实例「{sess}」（账号：{aid}）已下线，尝试自动启动机器 #{target_sid} 失败：{msg_start}"
                    )
        return {"status": "triggered" if triggered else "checked", "triggered": triggered}
    finally:
        _KEEPALIVE_REAPPLY_LOCK.release()


def start_session_keepalive(sess_name, cfg=None, account_id="default"):
    """为单个已纳管会话独立启动双保险真保活（按账号隔离沙箱，绝不重装或触动机器内现有服务）。"""
    sess = str(sess_name or "").strip()
    if not sess or not SESSION_NAME_RE.match(sess):
        return False, "会话名称格式无效"
    aid, ok_id = account_pool.parse_account_id(account_id)
    if not ok_id:
        return False, "无效的账号标识"
    if is_keepalive_running(sess, account_id=aid):
        if not _keepalive_meta_path(sess, account_id=aid).is_file():
            _arm_keepalive_auto_reapply(sess, account_id=aid)
        return True, f"会话「{sess}」的防回收保活已在运行中"
    ka_script = ROOT / "scripts" / "ninfer" / "keepalive.sh"
    if not ka_script.is_file():
        return False, "缺少保活脚本 scripts/ninfer/keepalive.sh"
    cfg = cfg or load_config()
    interval = clamp_int(cfg.get("interval", 120), 10, 1800, 120)
    env = account_pool.build_account_env(PRIVATE_DIR, aid) if aid != account_pool.DEFAULT_ACCOUNT_ID else os.environ.copy()
    env["COLAB_ACCOUNT_ID"] = aid
    env["KEEPALIVE_MODE"] = "readonly" if str(cfg.get("keepaliveMode", "dual")).lower() == "readonly" else "dual"
    env["KEEPALIVE_TORCH_ENABLED"] = "true" if cfg.get("keepaliveTorchEnabled", True) else "false"
    env["KEEPALIVE_TORCH_INTERVAL"] = str(clamp_int(cfg.get("keepaliveTorchInterval", 300), 60, 1800, 300))
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    PRIVATE_DIR.mkdir(parents=True, exist_ok=True)
    # 清理同名会话残留的历史 GONE 状态文件，防止新保活进程落盘 START 前的极窄窗口误触发续抢
    ka_key = account_pool.account_scoped_key(aid, sess)
    old_st_path = PRIVATE_DIR / f"keepalive-{ka_key}.status"
    if old_st_path.is_file():
        try:
            if old_st_path.read_text(encoding="utf-8", errors="ignore").strip().startswith("GONE"):
                old_st_path.unlink(missing_ok=True)
        except OSError:
            pass
    try:
        subprocess.Popen(
            ["bash", str(ka_script), sess, str(interval)],
            cwd=str(ROOT),
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
    except OSError as exc:
        return False, f"启动独立保活失败：{exc}"
    _arm_keepalive_auto_reapply(sess, account_id=aid)
    _append_window_log(f"已为已有实例「{sess}」（账号：{aid}）独立开启防回收保活（模式 {env['KEEPALIVE_MODE']}，每 {interval}s，不改动机器现有服务）")
    return True, f"已为「{sess}」开启双保险防回收保活（每 {interval}s 巡检，不动现有服务）"


def stop_session_keepalive(sess_name, account_id="default"):
    """温和停止单个会话的独立保活进程并清理 PID 文件（按账号命名空间隔离，并同步撤防自动续抢）。"""
    sess = str(sess_name or "").strip()
    if not sess or not SESSION_NAME_RE.match(sess):
        return False
    aid, ok_id = account_pool.parse_account_id(account_id)
    if not ok_id:
        return False
    _disarm_keepalive_auto_reapply(sess, account_id=aid)
    ka_key = account_pool.account_scoped_key(aid, sess)
    pid_path = PRIVATE_DIR / f"keepalive-{ka_key}.pid"
    stopped = False
    if pid_path.is_file():
        try:
            kp = int(pid_path.read_text(encoding="utf-8").strip())
            if kp > 1 and _pid_cmdline_matches(kp, ("keepalive.sh", "bash")):
                try:
                    os.killpg(os.getpgid(kp), signal.SIGTERM)
                    stopped = True
                except OSError:
                    try:
                        os.kill(kp, signal.SIGTERM)
                        stopped = True
                    except OSError:
                        pass
        except (OSError, ValueError):
            pass
        try:
            pid_path.unlink(missing_ok=True)
        except OSError:
            pass
    return stopped


def stop_local_forward_pid(session_name, account_id="default"):
    """安全停止指定会话对应的本机 SSH 端口转发进程并清理 PID 文件（按账号命名空间隔离）。"""
    sess = str(session_name or "").strip()
    if not sess or not SESSION_NAME_RE.match(sess):
        return False
    aid, ok_id = account_pool.parse_account_id(account_id)
    if not ok_id:
        return False
    fwd_key = account_pool.account_scoped_key(aid, sess)
    fwd_path = PRIVATE_DIR / f"local-forward-{fwd_key}.pid"
    if not fwd_path.is_file():
        return False
    stopped = False
    try:
        fp = int(fwd_path.read_text(encoding="utf-8").strip())
        if fp > 1 and _pid_cmdline_matches(fp, ("ssh", "colab")):
            try:
                os.kill(fp, signal.SIGTERM)
                stopped = True
            except OSError:
                pass
    except (OSError, ValueError):
        pass
    try:
        fwd_path.unlink(missing_ok=True)
    except OSError:
        pass
    return stopped


def adopt_orphan_session(endpoint, start_deploy=False, start_keepalive=False, account_id="default"):
    """认领云端未登记的孤儿会话 [?] 到指定账号的本地 StateStore，带并发锁、Endpoint 去重与规格精确映射。"""
    ep = str(endpoint or "").strip()
    if not ep or not ENDPOINT_ID_RE.fullmatch(ep):
        return {"ok": False, "msg": "无效的云端实例 Endpoint ID"}
    aid, ok_id = account_pool.parse_account_id(account_id)
    if not ok_id:
        return {"ok": False, "msg": "无效的账号标识"}
    acct_info = account_pool.get_account(PRIVATE_DIR, aid)
    if not acct_info:
        return {"ok": False, "msg": f"未找到账号：{aid}"}

    if aid != account_pool.DEFAULT_ACCOUNT_ID:
        # 非默认账号通过隔离沙箱子进程认领，杜绝污染主账号 StateStore
        helper = (
            "import json, sys\n"
            "from colab_cli.common import state as cli_state\n"
            "from colab_cli.state import SessionState\n"
            "ep = sys.argv[1]\n"
            "assignments = cli_state.client.list_assignments()\n"
            "target = next((a for a in assignments if getattr(a, 'endpoint', '') == ep), None)\n"
            "if not target:\n"
            "    print(json.dumps({'ok': False, 'msg': f'云端未找到实例 {ep}（可能已释放或被回收）'}))\n"
            "    raise SystemExit(0)\n"
            "raw_acc = getattr(target.accelerator, 'value', target.accelerator)\n"
            "acc = str(raw_acc or 'G4').upper().split('.')[-1]\n"
            "raw_shape = getattr(target, 'machine_shape', None)\n"
            "if raw_shape is None: raw_shape = getattr(target, 'shape', None)\n"
            "is_high = 'HIGH' in str(getattr(raw_shape, 'name', raw_shape or 'STANDARD')).upper()\n"
            "shape_str = 'HIGH_RAM' if is_high else 'STANDARD'\n"
            "slug = ('a100' if is_high else 'a100_std') if acc == 'A100' else (acc.lower() if acc in ('G4','H100','L4','T4') else 'g4')\n"
            "existing = cli_state.store.list() or {}\n"
            "sess_name = next((n for n, o in existing.items() if getattr(o, 'endpoint', '') == ep), '')\n"
            "if not sess_name:\n"
            "    cands = [f'{slug}-ninfer'] + [f'{slug}-ninfer-{i}' for i in range(2, 16)]\n"
            "    sess_name = next((c for c in cands if c not in existing), '')\n"
            "if not sess_name:\n"
            "    print(json.dumps({'ok': False, 'msg': f'本地 {slug} 会话槽位已满'}))\n"
            "    raise SystemExit(0)\n"
            "rpi = target.runtime_proxy_info\n"
            "v_val = getattr(target.variant, 'value', target.variant)\n"
            "variant_str = {0: 'DEFAULT', 1: 'GPU', 2: 'TPU'}.get(v_val, 'GPU')\n"
            "cli_state.store.add(SessionState(name=sess_name, token=rpi.token, url=rpi.url, endpoint=ep, token_expires_at=rpi.expires_at(), variant=variant_str, accelerator=acc, machine_shape=shape_str))\n"
            "print(json.dumps({'ok': True, 'session': sess_name, 'endpoint': ep, 'hardware': acc, 'slug': slug}))\n"
        )
        env = account_pool.build_account_env(PRIVATE_DIR, aid)
        try:
            proc = subprocess.run([account_pool.resolve_colab_python(), "-B", "-c", helper, ep], env=env, capture_output=True, text=True, timeout=30)
            res = json.loads((proc.stdout or "").strip().splitlines()[-1]) if proc.returncode == 0 and (proc.stdout or "").strip() else {"ok": False, "msg": (proc.stderr or "认领失败")[:160]}
        except Exception as exc:
            return {"ok": False, "msg": f"跨账号认领孤儿实例失败：{type(exc).__name__}"}
        if not res.get("ok"):
            return res
        _invalidate_account_probe_cache(aid)
        get_account_cloud_sessions(aid, force=True)
        sess_name = res["session"]
        _append_window_log(f"已为账号「{acct_info['label']}」认领孤儿实例 {ep} 为受控会话「{sess_name}」")
        extra_msg = ""
        if start_keepalive:
            ok_ka, msg_ka = start_session_keepalive(sess_name, load_config(), account_id=aid)
            extra_msg = f"；{msg_ka}" if ok_ka else f"；认领成功但开启保活失败：{msg_ka}"
        elif start_deploy:
            extra_msg = "；已完成纳管，请点击该实例旁的「复用部署」在该账号下部署模型"
        return {
            "ok": True,
            "account_id": aid,
            "session": sess_name,
            "endpoint": ep,
            "hardware": res.get("hardware", ""),
            "slug": res.get("slug", "g4"),
            "msg": f"已为账号「{acct_info['label']}」接管云端实例为受控会话「{sess_name}」{extra_msg}",
        }

    with OP_LOCK:
        try:
            from colab_cli.common import state as cli_state
            from colab_cli.state import SessionState
        except Exception as exc:
            return {"ok": False, "msg": f"无法加载 colab_cli 组件：{type(exc).__name__}"}

        try:
            with _COLAB_CLI_LOCK:
                assignments = cli_state.client.list_assignments()
        except Exception as exc:
            return {"ok": False, "msg": f"查询云端分配列表失败：{type(exc).__name__}"}

        target = next((a for a in assignments if getattr(a, "endpoint", "") == ep), None)
        if not target:
            get_cloud_sessions(force=True)
            return {"ok": False, "msg": f"云端未找到实例 {ep}（可能已释放或被回收）"}

        raw_acc = getattr(target.accelerator, "value", target.accelerator)
        acc = str(raw_acc or "G4").upper()
        if "." in acc:
            acc = acc.split(".")[-1]
        # google-colab-cli ListedAssignment 真实字段名为 machine_shape（兼容回退 shape）
        raw_shape = getattr(target, "machine_shape", None)
        if raw_shape is None:
            raw_shape = getattr(target, "shape", None)
        shape_name = str(getattr(raw_shape, "name", raw_shape or "STANDARD")).upper()
        is_high = "HIGH" in shape_name
        shape_str = "HIGH_RAM" if is_high else "STANDARD"
        if acc == "A100":
            slug = "a100" if is_high else "a100_std"
        elif acc in ("G4", "H100", "L4", "T4"):
            slug = acc.lower()
        else:
            slug = "g4"

        with _COLAB_CLI_LOCK:
            existing = cli_state.store.list() or {}
            # 若该 endpoint 已登记过，直接复用原会话名，绝不重复写入多个本地条目
            already_named = next(
                (name for name, obj in existing.items() if getattr(obj, "endpoint", "") == ep),
                "",
            )
            if already_named:
                sess_name = already_named
            else:
                candidates = [f"{slug}-ninfer"] + [f"{slug}-ninfer-{idx}" for idx in range(2, 16)]
                sess_name = next((c for c in candidates if c not in existing), "")
                if not sess_name:
                    return {"ok": False, "msg": f"本地 {slug} 会话槽位已满，请先清理无用会话后重试"}

            rpi = target.runtime_proxy_info
            v_val = getattr(target.variant, "value", target.variant)
            variant_str = {0: "DEFAULT", 1: "GPU", 2: "TPU"}.get(v_val, "GPU")
            st = SessionState(
                name=sess_name,
                token=rpi.token,
                url=rpi.url,
                endpoint=ep,
                token_expires_at=rpi.expires_at(),
                variant=variant_str,
                accelerator=acc,
                machine_shape=shape_str,
            )
            cli_state.store.add(st)
        get_cloud_sessions(force=True)
        _append_window_log(f"已认领云端孤儿实例 {ep}（{acc}/{shape_str}）为受控会话「{sess_name}」")

    deploy_msg = ""
    if start_keepalive:
        ok_ka, msg_ka = start_session_keepalive(sess_name, load_config())
        deploy_msg = f"；{msg_ka}" if ok_ka else f"；认领成功但开启保活失败：{msg_ka}"
    elif start_deploy:
        pid, _ = get_running_process()
        ext = get_external_runtime()
        if pid or list_active_slot_workers() or is_stopping() or (ext.get("available") and ext.get("active")):
            deploy_msg = "；当前已有调度运行或停止中，已跳过自动启动窗口"
        else:
            cfg = load_config()
            if not cfg.get("selectedModel"):
                deploy_msg = "；已先完成纳管，请先在下方选好模型后再点击「复用部署」"
            elif slug not in (cfg.get("gpuPool") or []):
                deploy_msg = f"；该实例机型（{slug.upper()}）不在当前所选机型池内，请在面板切换兼容模型后点「复用部署」"
            elif not DIAG_LOCK.acquire(blocking=False):
                deploy_msg = "；当前存在并发自检/启动任务，请稍后手动点击「复用部署」"
            else:
                try:
                    ok_s, msg_s = start_window_with_config(cfg)
                    deploy_msg = f"；{msg_s}" if ok_s else f"；认领成功但启动部署未通过：{msg_s}"
                finally:
                    DIAG_LOCK.release()

    return {
        "ok": True,
        "session": sess_name,
        "endpoint": ep,
        "hardware": acc,
        "slug": slug,
        "msg": f"已接管云端实例为受控会话「{sess_name}」{deploy_msg}",
    }


def stop_single_instance(session_name="", endpoint="", account_id="default", _skip_slot_stop=False):
    """精准释放指定账号下的单台云端实例（支持受控会话名或孤儿 Endpoint ID），不影响其他账号与机器。"""
    sess = str(session_name or "").strip()
    ep = str(endpoint or "").strip()
    aid, ok_id = account_pool.parse_account_id(account_id)
    if not ok_id:
        return {"ok": False, "msg": "无效的账号标识"}
    if sess:
        if not SESSION_NAME_RE.match(sess):
            return {"ok": False, "msg": "会话名称格式无效"}
        target = sess
        label = f"受控会话「{sess}」"
    elif ep:
        if not ENDPOINT_ID_RE.fullmatch(ep):
            return {"ok": False, "msg": "无效的云端实例 Endpoint ID"}
        target = ep
        label = f"未纳管实例 {ep}"
    else:
        return {"ok": False, "msg": "请指定要释放的会话名或 Endpoint ID"}

    if sess:
        _disarm_keepalive_auto_reapply(sess, account_id=aid)
        if not _skip_slot_stop:
            # 若有独立槽位正在托管该会话，先停止对应 slot_worker，防止 45s 后被自动重抢
            for sid in range(1, MAX_MACHINES + 1):
                st_p = PRIVATE_DIR / f"slot-{sid}.status.json"
                if not st_p.is_file():
                    continue
                try:
                    sd = json.loads(st_p.read_text(encoding="utf-8"))
                    sd_aid, _sd_ok = account_pool.parse_account_id(sd.get("account_id"))
                    if isinstance(sd, dict) and str(sd.get("session") or "").strip() == sess and _sd_ok and sd_aid == aid:
                        if get_slot_worker_pid(sid):
                            stop_independent_slot(sid)
                except Exception:
                    pass
        stop_session_keepalive(sess, account_id=aid)
        stop_local_forward_pid(sess, account_id=aid)
    try:
        proc_env = account_pool.build_account_env(PRIVATE_DIR, aid) if aid != account_pool.DEFAULT_ACCOUNT_ID else None
        proc = subprocess.run(
            ["colab", "stop", "-s", target],
            stdin=subprocess.DEVNULL,
            env=proc_env,
            text=True,
            capture_output=True,
            timeout=35,
        )
        out = ((proc.stdout or "") + " " + (proc.stderr or "")).strip()
        ok = (proc.returncode == 0) or ("not found" in out.lower())
    except (OSError, subprocess.SubprocessError) as exc:
        return {"ok": False, "msg": f"释放 {label} 失败（{type(exc).__name__}）"}

    if aid != account_pool.DEFAULT_ACCOUNT_ID:
        _invalidate_account_probe_cache(aid)
    after = get_account_cloud_sessions(aid, force=True)
    still_there = any(
        (sess and it.get("name") == sess) or (ep and it.get("endpoint") == ep)
        for it in (after.get("items") or [])
    )
    if ok and not still_there:
        _append_window_log(f"已单独释放云端实例：{target}（账号：{aid}）")
        return {"ok": True, "msg": f"已单独释放 {label}，该实例计费已停止"}
    return {"ok": False, "msg": f"释放指令已发送但复查仍未确认（{out[:120] or '请刷新检查'}）"}


def stop_orphan_session(endpoint, account_id="default"):
    """按 Endpoint ID 通过 `colab stop -s <endpoint>` 强制释放指定账号下的云端孤儿会话 [?]，立即停止扣费。"""
    ep = str(endpoint or "").strip()
    if not ep or not ENDPOINT_ID_RE.fullmatch(ep):
        return {"ok": False, "msg": "无效的云端实例 Endpoint ID"}
    aid, ok_id = account_pool.parse_account_id(account_id)
    if not ok_id:
        return {"ok": False, "msg": "无效的账号标识"}
    current = get_account_cloud_sessions(aid, force=True)
    if current.get("known"):
        matched = [it for it in (current.get("items") or []) if it.get("endpoint") == ep]
        if matched and not matched[0].get("orphaned"):
            return {"ok": False, "msg": f"实例 {ep} 已是受控会话「{matched[0].get('name')}」，请使用常规停止释放按钮"}
    try:
        proc_env = account_pool.build_account_env(PRIVATE_DIR, aid) if aid != account_pool.DEFAULT_ACCOUNT_ID else None
        proc = subprocess.run(
            ["colab", "stop", "-s", ep],
            stdin=subprocess.DEVNULL,
            env=proc_env,
            text=True,
            capture_output=True,
            timeout=35,
        )
        out = ((proc.stdout or "") + " " + (proc.stderr or "")).strip()
        ok = (proc.returncode == 0) or ("not found" in out.lower())
    except (OSError, subprocess.SubprocessError) as exc:
        return {"ok": False, "msg": f"释放孤儿实例失败（{type(exc).__name__}）"}
    if aid != account_pool.DEFAULT_ACCOUNT_ID:
        _invalidate_account_probe_cache(aid)
    after = get_account_cloud_sessions(aid, force=True)
    still_there = any(it.get("endpoint") == ep for it in (after.get("items") or []))
    if ok and not still_there:
        _append_window_log(f"已按 Endpoint 强制释放孤儿实例 {ep}（账号：{aid}）")
        return {"ok": True, "msg": f"已释放云端孤儿实例 {ep}，计费已停止"}
    return {"ok": False, "msg": f"释放指令已发送但复查仍未确认（{out[:120] or '请刷新检查'}）"}


_HISTORY_HOUSEKEEP_LOCK = threading.Lock()
_HISTORY_HOUSEKEEP_STATE = {"last_stale_ts": 0.0, "last_prune_ts": 0.0}


def _enrich_slot_stage_timings(item):
    """为槽位状态对象增量补全 run_id 与两级 stage_timings（兼容老状态文件与实时部署子阶段解析）。"""
    if not isinstance(item, dict):
        return item
    now_ts = int(time.time())
    st = str(item.get("state") or "").strip().lower()
    existing = item.get("stage_timings") if isinstance(item.get("stage_timings"), dict) else {}
    acq_start = int(item.get("acquire_started_at") or (existing.get("acquire") or {}).get("started_at") or 0)
    acq_at = int(item.get("acquired_at") or (existing.get("acquire") or {}).get("ended_at") or 0)
    dep_start = int(item.get("deploy_started_at") or (existing.get("deploy") or {}).get("started_at") or acq_at or 0)
    on_since = int(item.get("online_since") or (existing.get("online") or {}).get("started_at") or 0)
    paused_s = int(item.get("paused_seconds") or (existing.get("acquire") or {}).get("paused_seconds") or 0)
    dep_retries = int(item.get("deploy_retries") or (existing.get("deploy") or {}).get("retries") or 0)
    dlog = str(item.get("deploy_log") or "").strip()
    if not dlog:
        sid = int(item.get("slot_id") or 1)
        cand = LOG_DIR / f"deploy-slot-{sid}.log"
        if cand.is_file():
            dlog = str(cand)
        elif (LOG_DIR / "deploy-unified.log").is_file():
            dlog = str(LOG_DIR / "deploy-unified.log")
    if acq_start > 0 or acq_at > 0 or on_since > 0 or existing:
        item["stage_timings"] = timing_history.build_stage_timings(
            state=st or "stopped",
            acquire_started_at=acq_start,
            acquired_at=acq_at,
            deploy_started_at=dep_start,
            online_since=on_since,
            paused_seconds=paused_s,
            keepalive_only=bool(item.get("keepalive_only")),
            attempts_round=int(item.get("attempts_round") or 0),
            deploy_retries=dep_retries,
            deploy_log_path=dlog or None,
            now_ts=now_ts,
        )
    else:
        item.setdefault("stage_timings", {})
    item.setdefault("run_id", "")
    item.setdefault("paused_seconds", paused_s)
    item.setdefault("deploy_retries", dep_retries)
    return item


def _maybe_housekeep_timing_history(active_slot_run_ids, cfg, force=False):
    """低频执行僵尸活跃记录封口与基于 TTL/条数上限的自动清理。"""
    now_mono = time.monotonic()
    do_stale = False
    do_prune = False
    with _HISTORY_HOUSEKEEP_LOCK:
        if force or (now_mono - _HISTORY_HOUSEKEEP_STATE["last_stale_ts"] >= 60.0):
            _HISTORY_HOUSEKEEP_STATE["last_stale_ts"] = now_mono
            do_stale = True
        if force or (now_mono - _HISTORY_HOUSEKEEP_STATE["last_prune_ts"] >= 3600.0):
            _HISTORY_HOUSEKEEP_STATE["last_prune_ts"] = now_mono
            do_prune = True
    db_path = timing_history.get_db_path(PRIVATE_DIR)
    if do_stale:
        timing_history.close_stale_active_runs(active_slot_run_ids=active_slot_run_ids, db_path=db_path)
    if do_prune:
        ret = timing_history.normalize_retention_config((cfg or {}).get("historyRetention"))
        if ret.get("autoPrune"):
            try:
                timing_history.prune_history(mode="expired", retention_cfg=ret, dry_run=False, db_path=db_path)
            except Exception as exc:
                sys.stderr.write(f"[timing_history] 自动清理降级跳过（{redact_secrets(str(exc))[:140]}）\n")


def read_cluster_slots(pid, cfg, runtime_meta, machine_items, public_health, keepalive_info, phase_raw="", pos=0, deploy_substage=""):
    """构建统一的多机集群槽位视图（优先聚合独立单槽 slot-*.status.json，其次兼容 cluster-slots.json 与单机视图）。"""
    active_workers = list_active_slot_workers()
    configured_ids = _configured_slot_ids(cfg)
    indep_slots = []
    active_slot_run_ids = {}
    has_indep_files = False
    for sid in range(1, MAX_MACHINES + 1):
        st_path = PRIVATE_DIR / f"slot-{sid}.status.json"
        wpid = active_workers.get(sid)
        if not wpid and sid not in configured_ids:
            continue
        if st_path.is_file() or wpid:
            has_indep_files = True
            sdata = {}
            if st_path.is_file():
                try:
                    sdata = json.loads(st_path.read_text(encoding="utf-8"))
                except Exception:
                    sdata = {}
            if not isinstance(sdata, dict):
                sdata = {}
            item = dict(sdata)
            item["slot_id"] = sid
            item["running"] = bool(wpid)
            item["pid"] = wpid or 0
            item["paused"] = (PRIVATE_DIR / f"slot-{sid}.paused").is_file()
            item["config_dirty"] = is_slot_config_dirty(sid, cfg) if wpid else False
            if wpid:
                active_slot_run_ids[sid] = str(item.get("run_id") or "")
            if not wpid and item.get("state") in ("online", "acquiring", "deploying", "paused"):
                item["state"] = "stopped"
                item["session"] = ""
                item["online_since"] = 0
            elif not wpid and item.get("state") == "blocked" and _is_slot_blocker_stale_for_config(sid, item, cfg):
                item["state"] = "stopped"
                item["session"] = ""
                item["blocker_code"] = ""
                item["blocker_title"] = ""
                item["blocker_action"] = ""
                item["blocker_gpu"] = ""
                item["last_error"] = ""
            sn = str(item.get("session") or "")
            slot_aid_item = str(item.get("account_id") or account_pool.DEFAULT_ACCOUNT_ID).strip().lower() or account_pool.DEFAULT_ACCOUNT_ID
            if sn and sn != "?":
                item["keepalive"] = parse_keepalive_info(sn, wpid or pid, cfg, account_id=slot_aid_item)
                dlog = item.get("deploy_log")
                if item.get("state") == "deploying" and dlog:
                    item["deploy_substage"] = detect_deploy_substage(
                        sn,
                        min_mtime=item.get("acquired_at") or 0,
                        allow_completed=False,
                        log_override=dlog,
                    )
            else:
                item["keepalive"] = None
            _enrich_slot_stage_timings(item)
            indep_slots.append(item)

    if has_indep_files and (active_workers or any(x.get("state") in ("online", "deploying", "acquiring", "paused", "quota_cap", "circuit_open", "blocked") for x in indep_slots)):
        _maybe_housekeep_timing_history(active_slot_run_ids, cfg)
        total_ids = configured_ids | {x["slot_id"] for x in indep_slots}
        total_n = max(1, min(MAX_MACHINES, len(total_ids)))
        return {
            "mode": "independent_slots",
            "target_machines": total_n,
            "active_slot_ids": sorted(active_workers.keys()),
            "online_count": sum(1 for x in indep_slots if x.get("state") == "online"),
            "deploying_count": sum(1 for x in indep_slots if x.get("state") == "deploying"),
            "acquiring_count": sum(1 for x in indep_slots if x.get("state") in ("acquiring", "paused")),
            "quota_cap_count": sum(1 for x in indep_slots if x.get("state") == "quota_cap"),
            "blocked_count": sum(1 for x in indep_slots if x.get("state") == "blocked"),
            "slots": indep_slots,
        }

    target_n = int(
        (runtime_meta or {}).get("target_machines")
        or ((runtime_meta or {}).get("active_policy") or {}).get("targetMachines")
        or cfg.get("targetMachines", 1)
    )
    target_n = max(1, min(MAX_MACHINES, target_n))
    slots_path = PRIVATE_DIR / "cluster-slots.json"
    if slots_path.is_file() and (pid or target_n > 1):
        try:
            raw = json.loads(slots_path.read_text(encoding="utf-8"))
            if isinstance(raw, dict) and isinstance(raw.get("slots"), list) and raw["slots"]:
                slots = []
                for s in raw["slots"]:
                    item = dict(s)
                    if pid and item.get("state") in ("acquiring", "deploying", "online", "paused"):
                        active_slot_run_ids[int(item.get("slot_id") or 1)] = str(item.get("run_id") or "")
                    sn = str(item.get("session") or "")
                    if sn and sn != "?":
                        item["keepalive"] = parse_keepalive_info(sn, pid, cfg)
                        dlog = item.get("deploy_log")
                        if item.get("state") == "deploying" and dlog:
                            item["deploy_substage"] = detect_deploy_substage(
                                sn,
                                min_mtime=item.get("acquired_at") or 0,
                                allow_completed=False,
                                log_override=dlog,
                            )
                    else:
                        item["keepalive"] = None
                    _enrich_slot_stage_timings(item)
                    slots.append(item)
                _maybe_housekeep_timing_history(active_slot_run_ids, cfg)
                return {
                    "target_machines": int(raw.get("target_machines") or target_n),
                    "online_count": sum(1 for x in slots if x.get("state") == "online"),
                    "deploying_count": sum(1 for x in slots if x.get("state") == "deploying"),
                    "acquiring_count": sum(1 for x in slots if x.get("state") == "acquiring"),
                    "quota_cap_count": sum(1 for x in slots if x.get("state") == "quota_cap"),
                    "slots": slots,
                }
        except Exception:
            pass

    if not pid:
        _maybe_housekeep_timing_history(active_slot_run_ids, cfg)

    # 单机模式或未落盘 cluster-slots.json 时合成统一槽位对象
    non_orphan = [m for m in (machine_items or []) if not m.get("orphaned")]
    first_m = non_orphan[0] if non_orphan else None
    first_ka = (
        first_m.get("keepalive")
        if (first_m and isinstance(first_m.get("keepalive"), dict) and first_m["keepalive"].get("status") != "UNMANAGED")
        else keepalive_info
    )
    acq_started = int((runtime_meta or {}).get("acquire_started_at") or (runtime_meta or {}).get("run_started_at") or 0) if pid else 0
    rm_online_since = int((runtime_meta or {}).get("online_since") or 0) if pid else 0
    ka_boot_at = int((first_ka or {}).get("vm_boot_at") or 0)
    ka_started_at = int((first_ka or {}).get("started_at") or 0)
    ka_online_since = ka_boot_at if ka_boot_at > 0 else ka_started_at
    # 正式调度运行中严格以 runtime_meta.online_since 为准（防止部署期提前走表）；仅独立接管态回退到保活/开机时间
    slot_online_since = (rm_online_since if pid else ka_online_since) if first_m else 0
    standalone_ka_on = bool(first_m and not pid and isinstance(first_ka, dict) and first_ka.get("process_running"))
    if first_m and (pos >= 5 or public_health.get("ok") or standalone_ka_on):
        st = "online"
    elif first_m and pid:
        st = "deploying"
    elif first_m:
        st = "idle"
    elif pid:
        st = "acquiring"
    else:
        st = "stopped"
    # 独立接管态优先按同账号+同非空会话+同开机轮次安全恢复 slot-*.status.json 的真实阶段耗时，绝不套用陈旧 daily-window.meta
    hist_slot = {}
    if first_m and not pid:
        fm_sess = str(first_m.get("name") or "").strip()
        fm_aid = account_pool.normalize_account_id(first_m.get("account_id"))
        if fm_sess:
            now_ep = int(time.time())
            best_score = None
            for cand_sid in range(1, MAX_MACHINES + 1):
                st_path = PRIVATE_DIR / f"slot-{cand_sid}.status.json"
                if not st_path.is_file():
                    continue
                try:
                    cand = json.loads(st_path.read_text(encoding="utf-8"))
                    if not isinstance(cand, dict):
                        continue
                    if str(cand.get("session") or "").strip() != fm_sess:
                        continue
                    cand_aid = account_pool.normalize_account_id(cand.get("account_id"))
                    if cand_aid != fm_aid:
                        continue
                    ref_ts = clamp_int(cand.get("acquired_at"), 0, 2**31 - 1, 0) or clamp_int(cand.get("online_since"), 0, 2**31 - 1, 0)
                    if ref_ts <= 0:
                        continue
                    if ka_boot_at > 0:
                        diff = abs(ref_ts - ka_boot_at)
                        if diff > 3600:
                            continue
                        score = (diff, -ref_ts)
                    else:
                        age = now_ep - ref_ts
                        if age < 0 or age > 86400:
                            continue
                        score = (age, -ref_ts)
                    if best_score is None or score < best_score:
                        best_score = score
                        hist_slot = cand
                except Exception:
                    continue
    hist_acq_start = clamp_int(hist_slot.get("acquire_started_at"), 0, 2**31 - 1, 0) if hist_slot else 0
    hist_acq_at = clamp_int(hist_slot.get("acquired_at"), 0, 2**31 - 1, 0) if hist_slot else 0
    hist_dep_start = clamp_int(hist_slot.get("deploy_started_at"), 0, 2**31 - 1, hist_acq_at) if hist_slot else 0
    hist_on_since = clamp_int(hist_slot.get("online_since"), 0, 2**31 - 1, 0) if hist_slot else 0
    if hist_slot and hist_on_since > 0 and (hist_dep_start <= 0 or hist_on_since >= hist_dep_start):
        slot_online_since = hist_on_since
    slot_one = {
        "slot_id": 1,
        "state": st,
        "standalone": bool(first_m and not pid),
        "session": first_m["name"] if first_m else "",
        "endpoint": (first_m.get("endpoint") or "") if first_m else "",
        "gpu": (first_m.get("gpu_slug") or _infer_gpu_slug_from_item(first_m)) if first_m else ((cfg.get("gpuPool") or ["g4"])[0]),
        "gpu_short": (first_m.get("gpu_short") or "") if first_m else "",
        "round": clamp_int(hist_slot.get("round") if hist_slot else (runtime_meta or {}).get("round"), 1, 100000, 1),
        "run_id": str(hist_slot.get("run_id") or ""),
        "model_id": str(hist_slot.get("model_id") or ""),
        "keepalive_only": bool(hist_slot.get("keepalive_only", False)) if hist_slot else False,
        "acquire_started_at": hist_acq_start if hist_slot else acq_started,
        "acquired_at": hist_acq_at if hist_slot else 0,
        "deploy_started_at": hist_dep_start if hist_slot else 0,
        "attempts_round": clamp_int(hist_slot.get("attempts_round"), 0, 1000000, 0) if hist_slot else 0,
        "paused_seconds": clamp_int(hist_slot.get("paused_seconds"), 0, 86400 * 30, 0) if hist_slot else 0,
        "deploy_retries": clamp_int(hist_slot.get("deploy_retries"), 0, 1000, 0) if hist_slot else 0,
        "online_since": slot_online_since,
        "vm_boot_at": ka_boot_at if first_m else 0,
        "deploy_substage": deploy_substage if st == "deploying" else "",
        "keepalive": first_ka if first_m else None,
        "quota_cap": False,
        "last_error": "",
    }
    _enrich_slot_stage_timings(slot_one)
    return {
        "target_machines": target_n,
        "online_count": 1 if st == "online" else 0,
        "deploying_count": 1 if st == "deploying" else 0,
        "acquiring_count": 1 if st == "acquiring" else 0,
        "quota_cap_count": 0,
        "slots": [slot_one],
    }


def _graceful_shutdown_in_flight_acquirers():
    """容器收到 SIGTERM 时优雅取消在途抢卡进程（防止半途分配泄漏成孤儿机），但不关停已在线机器。"""
    for pat in ("colab_api_assign.py", "acquire-gpu.sh"):
        try:
            subprocess.run(["pkill", "-TERM", "-f", pat], stdin=subprocess.DEVNULL, capture_output=True, timeout=3)
        except Exception:
            pass


def _write_resume_marker_fallback(paused=False):
    """在容器收到 SIGTERM 时写入兜底热重启续接标记，确保新容器启动后可自动接管保活。"""
    try:
        raw = read_env_kv(META_FILE)
        lines = [
            f"DETACHED_AT={int(time.time())}",
            f"END_EPOCH={raw.get('END_EPOCH', '0')}",
            f"MODE={raw.get('MODE', 'auto')}",
            f"TARGET_MACHINES={raw.get('TARGET_MACHINES', '1')}",
            f"PAUSED={'1' if (paused or PAUSE_FILE.exists()) else '0'}",
        ]
        RESUME_FILE.parent.mkdir(parents=True, exist_ok=True)
        tmp = RESUME_FILE.parent / f".{RESUME_FILE.name}.tmp.{os.getpid()}"
        tmp.write_text("\n".join(lines) + "\n", encoding="utf-8")
        tmp.replace(RESUME_FILE)
    except OSError:
        pass


def _is_explicit_stop_active():
    """检查显式释放标记是否在 120s 有效期内，过期自动清理防止误伤热发版。"""
    if not EXPLICIT_STOP_FILE.is_file():
        return False
    now = time.time()
    try:
        first = EXPLICIT_STOP_FILE.read_text(encoding="utf-8", errors="ignore").splitlines()[0].strip()
        if first.isdigit() and len(first) >= 9:
            age = now - int(first)
            if -10 <= age <= EXPLICIT_STOP_TTL_SECONDS:
                return True
            EXPLICIT_STOP_FILE.unlink(missing_ok=True)
            return False
    except Exception:
        pass
    try:
        if (now - EXPLICIT_STOP_FILE.stat().st_mtime) <= EXPLICIT_STOP_TTL_SECONDS:
            return True
    except OSError:
        return False
    EXPLICIT_STOP_FILE.unlink(missing_ok=True)
    return False


def _write_explicit_stop_marker(meta_note=""):
    """写入带当前 epoch 时间戳的显式释放标记。"""
    content = f"{int(time.time())}\n{meta_note}\n" if meta_note else f"{int(time.time())}\n"
    EXPLICIT_STOP_FILE.parent.mkdir(parents=True, exist_ok=True)
    EXPLICIT_STOP_FILE.write_text(content, encoding="utf-8")


def _prepare_hot_restart_detach():
    """容器热重启/发版停机编排：若存在活跃调度且非显式停止，通知其无损脱离（严禁释放显卡）。"""
    pid, is_paused = get_running_process()
    if pid and not is_stopping() and not _is_explicit_stop_active():
        wake_paused_process(pid)
        _write_resume_marker_fallback(paused=is_paused)
        try:
            os.kill(pid, signal.SIGTERM)
        except OSError:
            pass
        deadline = time.monotonic() + 6.0
        while time.monotonic() < deadline:
            alive_pid, _ = get_running_process()
            if not alive_pid:
                break
            time.sleep(0.2)
    _graceful_shutdown_in_flight_acquirers()


def _has_preserved_session_for_resume():
    """检查本地是否存在热重启前保留的在线/部署中会话记录。"""
    if WINNER_FILE.is_file() and WINNER_FILE.read_text(encoding="utf-8", errors="ignore").strip():
        return True
    if SLOTS_FILE.is_file():
        try:
            data = json.loads(SLOTS_FILE.read_text(encoding="utf-8"))
            for item in data.get("slots") or []:
                if (item.get("session") or "").strip() and (item.get("state") or "") in ("online", "deploying"):
                    return True
        except Exception:
            pass
    return False


def _mark_post_restart_keepalive_grace(seconds=_POST_RESTART_KA_GRACE_SEC):
    global _POST_RESTART_KA_GRACE_UNTIL
    try:
        dur = max(0.0, float(seconds))
    except (TypeError, ValueError):
        dur = _POST_RESTART_KA_GRACE_SEC
    with _POST_RESTART_KA_LOCK:
        _POST_RESTART_KA_GRACE_UNTIL = max(_POST_RESTART_KA_GRACE_UNTIL, time.monotonic() + dur)


def _get_post_restart_keepalive_grace_remaining():
    with _POST_RESTART_KA_LOCK:
        rem = _POST_RESTART_KA_GRACE_UNTIL - time.monotonic()
    return max(0, int(rem + 0.999)) if rem > 0 else 0


def _resume_standalone_keepalives_after_restart():
    """新容器或热重启启动时，自动为已布防（keepalive-*.meta.json）的独立保活会话恢复 keepalive.sh，避免升级重启后误报保活中断。"""
    if is_stopping() or _is_explicit_stop_active():
        return {"resumed": [], "skipped": "explicit_stop"}
    resumed = []
    skipped = []
    try:
        meta_files = sorted(PRIVATE_DIR.glob("keepalive-*.meta.json"))
    except OSError:
        meta_files = []
    if not meta_files:
        return {"resumed": resumed, "skipped": skipped}
    try:
        cfg = load_config()
    except Exception:
        cfg = {}
    valid_aids = {account_pool.DEFAULT_ACCOUNT_ID}
    try:
        for acct in account_pool.list_accounts(PRIVATE_DIR):
            aid_item = str((acct or {}).get("id") or "").strip().lower()
            if aid_item:
                valid_aids.add(aid_item)
    except Exception:
        pass
    for mp in meta_files:
        try:
            meta = json.loads(mp.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError, ValueError):
            skipped.append({"file": mp.name, "reason": "bad_json"})
            continue
        if not isinstance(meta, dict) or meta.get("armed") is not True:
            skipped.append({"file": mp.name, "reason": "not_armed"})
            continue
        sess = str(meta.get("session") or "").strip()
        aid, ok_id = account_pool.parse_account_id(meta.get("account_id"))
        if not sess or not SESSION_NAME_RE.match(sess) or not ok_id or aid not in valid_aids:
            skipped.append({"file": mp.name, "reason": "invalid_target"})
            continue
        if is_keepalive_running(sess, account_id=aid):
            skipped.append({"session": sess, "account_id": aid, "reason": "already_running"})
            continue
        ka_key = account_pool.account_scoped_key(aid, sess)
        st_path = PRIVATE_DIR / f"keepalive-{ka_key}.status"
        if st_path.is_file():
            try:
                st_txt = st_path.read_text(encoding="utf-8", errors="ignore").strip()
                if st_txt == "GONE" or st_txt.startswith("GONE "):
                    skipped.append({"session": sess, "account_id": aid, "reason": "already_gone"})
                    continue
            except OSError:
                pass
        ok_start, msg_start = start_session_keepalive(sess, cfg=cfg, account_id=aid)
        if ok_start:
            resumed.append({"session": sess, "account_id": aid, "msg": msg_start})
            print(f"[hot-resume] 已自动恢复独立保活：{sess}（账号：{aid}）", flush=True)
        else:
            skipped.append({"session": sess, "account_id": aid, "reason": msg_start})
    if resumed:
        _mark_post_restart_keepalive_grace()
    return {"resumed": resumed, "skipped": skipped}


def _get_maintenance_snapshot(keepalive_info=None, cloud_items=None):
    """合成当前脱敏更新/维护态快照（融合磁盘 .deploying.json、内存热更新进度与重启后保活恢复宽限期）。"""
    disk = updater.read_deploying_state(PRIVATE_DIR)
    active = bool(disk.get("active"))
    stage = str(disk.get("stage") or "")
    source = str(disk.get("source") or "")
    from_ver = str(disk.get("from_version") or APP_VERSION)
    target_ver = str(disk.get("target_version") or "")
    message = str(disk.get("message") or "")
    started_at = int(disk.get("started_at") or 0)
    updated_at = int(disk.get("updated_at") or 0)
    elapsed_sec = int(disk.get("elapsed_sec") or 0)
    ttl_sec = int(disk.get("ttl_sec") or 0)

    if not is_dev_test_mode():
        try:
            snap = get_update_manager().get_snapshot(auto_update_enabled=False, include_runtime=False)
            apply_st = snap.get("apply_state") if isinstance(snap, dict) else {}
            if isinstance(apply_st, dict) and (apply_st.get("in_progress") or apply_st.get("stage") == "restarting"):
                now = int(time.time())
                mem_started = int(apply_st.get("started_at") or started_at or now)
                mem_updated = int(apply_st.get("updated_at_epoch") or mem_started)
                mem_ttl = ttl_sec or updater.DEFAULT_DEPLOYING_TTL_SEC
                if (now - mem_updated) <= mem_ttl and (now - mem_started) <= max(mem_ttl * 2, 600):
                    active = True
                    stage = str(apply_st.get("stage") or stage or "starting")
                    source = "hot_update"
                    from_ver = APP_VERSION
                    target_ver = str(apply_st.get("target_version") or target_ver or "")
                    message = str(apply_st.get("message") or message or "正在执行在线更新…")
                    started_at = mem_started
                    updated_at = mem_updated
                    elapsed_sec = max(0, now - started_at)
                    ttl_sec = mem_ttl
        except Exception:
            pass

    grace_rem = 0 if (is_stopping() or _is_explicit_stop_active()) else _get_post_restart_keepalive_grace_remaining()
    ka_recovering = False
    if grace_rem > 0:
        recovering_states = ("STARTING", "IDLE", "STALE")
        if isinstance(keepalive_info, dict) and str(keepalive_info.get("status") or "") in recovering_states:
            ka_recovering = True
        elif isinstance(cloud_items, list):
            for it in cloud_items:
                ka = it.get("keepalive") if isinstance(it, dict) else None
                if isinstance(ka, dict) and str(ka.get("status") or "") in recovering_states:
                    ka_recovering = True
                    break
        else:
            try:
                for mp in PRIVATE_DIR.glob("keepalive-*.meta.json"):
                    try:
                        mdata = json.loads(mp.read_text(encoding="utf-8"))
                    except (OSError, json.JSONDecodeError, ValueError):
                        continue
                    if not isinstance(mdata, dict) or mdata.get("armed") is not True:
                        continue
                    st_f = PRIVATE_DIR / (mp.name[: -len(".meta.json")] + ".status")
                    if st_f.is_file():
                        head = st_f.read_text(encoding="utf-8", errors="ignore").strip()
                        if not (head == "GONE" or head.startswith("GONE ") or head.startswith("ALIVE ")):
                            ka_recovering = True
                            break
                    else:
                        ka_recovering = True
                        break
            except OSError:
                pass

    safe_msg = redact_secrets(message)[:240] if (active and message) else ""
    return {
        "active": bool(active),
        "stage": stage,
        "source": source,
        "from_version": from_ver if active else "",
        "target_version": target_ver if active else "",
        "message": safe_msg,
        "started_at": started_at if active else 0,
        "updated_at": updated_at if active else 0,
        "elapsed_sec": elapsed_sec if active else 0,
        "ttl_sec": ttl_sec if active else 0,
        "keepalive_recovering": bool(ka_recovering),
        "keepalive_grace_remaining_sec": grace_rem if ka_recovering else 0,
    }


_STARTUP_KEEPALIVE_RECOVERY_LOCK = threading.Lock()


def _run_startup_keepalive_recovery(max_age_seconds=RESUME_MAX_AGE_SECONDS):
    """启动时串行执行保活自愈：先重载旧保活脚本，再补拉独立保活与续接调度，杜绝并发双起 keepalive.sh。"""
    with _STARTUP_KEEPALIVE_RECOVERY_LOCK:
        reloaded = []
        try:
            reloaded = _reload_stale_keepalives_after_restart()
            if reloaded:
                _mark_post_restart_keepalive_grace()
        except Exception as exc:
            print(f"[hot-resume] 启动重载旧保活脚本异常（继续执行独立保活恢复）：{exc}", flush=True)
        resume_res = _auto_resume_after_restart(max_age_seconds=max_age_seconds)
        return {"reloaded": reloaded, "resume": resume_res}


def _auto_resume_after_restart(max_age_seconds=RESUME_MAX_AGE_SECONDS):
    """新容器启动时检测热重启标记：在有效窗口内自动无损续接调度与独立保活，并在完成后收口更新维护标记。"""
    deploy_state = updater.read_deploying_state(PRIVATE_DIR)
    should_clear_deploy = bool(
        deploy_state.get("active")
        and not (deploy_state.get("source") == "docker_deploy" and deploy_state.get("stage") == "building")
        and (
            deploy_state.get("stage") in ("restarting", "resuming_keepalive")
            or deploy_state.get("source") == "hot_update"
        )
    )
    if should_clear_deploy:
        updater.write_deploying_state(
            PRIVATE_DIR,
            stage="resuming_keepalive",
            source=deploy_state.get("source") or "hot_update",
            from_version=deploy_state.get("from_version") or "",
            target_version=deploy_state.get("target_version") or APP_VERSION,
            message=f"已切换至 v{APP_VERSION}，正在恢复云端实例保活心跳…",
            ttl_sec=deploy_state.get("ttl_sec") or updater.DEFAULT_DEPLOYING_TTL_SEC,
            started_at=deploy_state.get("started_at") or None,
        )

    standalone_res = _resume_standalone_keepalives_after_restart()
    legacy_res = {"resumed": False, "reason": "no_marker"}

    if RESUME_FILE.is_file():
        marker = read_env_kv(RESUME_FILE)
        if is_stopping() or _is_explicit_stop_active():
            RESUME_FILE.unlink(missing_ok=True)
            legacy_res = {"resumed": False, "reason": "explicit_stop"}
        else:
            now = int(time.time())
            detached_at = clamp_int(marker.get("DETACHED_AT", 0), 0, 2**31 - 1, 0)
            existing_pid, _ = get_running_process()
            end_epoch = clamp_int(marker.get("END_EPOCH", 0), 0, 2**31 - 1, 0)
            was_paused = str(marker.get("PAUSED", "0")).strip() == "1"
            if detached_at <= 0 or (now - detached_at) > max(1, int(max_age_seconds)):
                RESUME_FILE.unlink(missing_ok=True)
                legacy_res = {"resumed": False, "reason": "expired"}
            elif existing_pid:
                RESUME_FILE.unlink(missing_ok=True)
                legacy_res = {"resumed": False, "reason": "already_running"}
            elif end_epoch > 0 and now >= end_epoch:
                RESUME_FILE.unlink(missing_ok=True)
                legacy_res = {"resumed": False, "reason": "window_closed"}
            elif was_paused and not _has_preserved_session_for_resume():
                RESUME_FILE.unlink(missing_ok=True)
                legacy_res = {"resumed": False, "reason": "was_paused_idle"}
            elif not META_FILE.is_file():
                RESUME_FILE.unlink(missing_ok=True)
                legacy_res = {"resumed": False, "reason": "no_meta"}
            else:
                try:
                    res = subprocess.run(
                        ["bash", str(ROOT / "scripts" / "ninfer" / "daily-window.sh"), "resume"],
                        cwd=str(ROOT),
                        stdin=subprocess.DEVNULL,
                        capture_output=True,
                        text=True,
                        timeout=15,
                    )
                    RESUME_FILE.unlink(missing_ok=True)
                    msg = (res.stdout or res.stderr or "").strip()
                    if res.returncode == 0:
                        print(f"[hot-resume] 热重启自动接管成功：{msg}", flush=True)
                        legacy_res = {"resumed": True, "reason": "ok", "msg": msg}
                    else:
                        print(f"[hot-resume] 热重启续接未拉起（rc={res.returncode}）：{msg}", flush=True)
                        legacy_res = {"resumed": False, "reason": "resume_failed", "msg": msg}
                except Exception as exc:
                    RESUME_FILE.unlink(missing_ok=True)
                    legacy_res = {"resumed": False, "reason": f"error:{type(exc).__name__}"}

    if should_clear_deploy:
        updater.clear_deploying_state(PRIVATE_DIR)

    if standalone_res.get("resumed"):
        return {
            "resumed": True,
            "reason": legacy_res.get("reason") if legacy_res.get("resumed") else "standalone_keepalive",
            "standalone_resumed": standalone_res["resumed"],
            "legacy": legacy_res,
        }
    return {**legacy_res, "standalone_resumed": []}


def wake_paused_process(pid):
    """在停止前唤醒可能被 SIGSTOP 挂起的进程组，防止 SIGTERM 无响应卡死。"""
    if not pid:
        return
    try:
        groups = subprocess.run(
            ["ps", "-o", "pgid=", "-p", str(pid)],
            text=True,
            capture_output=True,
            timeout=1,
        ).stdout.split()
        if groups:
            os.killpg(int(groups[0]), signal.SIGCONT)
    except Exception:
        pass
    try:
        os.kill(pid, signal.SIGCONT)
    except Exception:
        pass


# 账号与云盘前端直配：短期 OAuth 会话状态（10 分钟过期自动清理，绝不落盘明文）
_OAUTH_FLOWS_LOCK = threading.Lock()
_OAUTH_FLOW_TTL = 600.0
_COLAB_OAUTH_FLOWS = {}
_DRIVE_OAUTH_FLOWS = {}


def _prune_oauth_flows(store):
    now = time.monotonic()
    expired = [k for k, v in store.items() if (now - v.get("created", 0.0)) > _OAUTH_FLOW_TTL]
    for k in expired:
        store.pop(k, None)
    while len(store) > 8:
        oldest = min(store.items(), key=lambda kv: kv[1].get("created", 0.0))[0]
        store.pop(oldest, None)


def _write_private_file_0600(path, content):
    """原子写入 0600 权限敏感凭据文件，并立即清理相关文件缓存。"""
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(p.parent, 0o700)
    except OSError:
        pass
    tmp = p.with_name(f".{p.name}.tmp.{os.getpid()}.{threading.get_ident()}")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
            fh.flush()
            try:
                os.fsync(fh.fileno())
            except OSError:
                pass
        os.chmod(tmp, 0o600)
        os.replace(tmp, p)
        os.chmod(p, 0o600)
    except Exception:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    with _FILE_CACHE_LOCK:
        _ENV_KV_CACHE.clear()
        _DRIVE_CACHE_STATUS_CACHE.update({"key": None, "value": None})


def _extract_oauth_code(raw):
    """兼容用户直接粘贴授权码，或粘贴 Google 重定向后的完整回调 URL。"""
    s = str(raw or "").strip()
    if not s:
        return ""
    if "://" in s or "code=" in s:
        try:
            parsed = urllib.parse.urlparse(s if "://" in s else f"http://local/?{s.lstrip('?')}")
            qs = urllib.parse.parse_qs(parsed.query)
            if qs.get("code") and qs["code"][0].strip():
                return qs["code"][0].strip()
        except Exception:
            pass
    return s.splitlines()[0].strip()


def _has_local_colab_token():
    """非交互检查本地是否已保存 Colab OAuth 凭据。"""
    try:
        from colab_cli import auth as cli_auth
        getter = getattr(cli_auth, "_get_token_from_keyring", None)
        if callable(getter) and getter():
            return True, True
        legacy_path = getattr(cli_auth, "LEGACY_TOKEN_PATH", "")
        if legacy_path and os.path.exists(legacy_path):
            return True, True
        return True, False
    except Exception:
        return False, False


def _reset_colab_caches():
    with SESSION_CACHE_LOCK:
        ev = _PROBE_EVENTS.get("session")
        _PROBE_EVENTS["session"] = None
        if ev is not None:
            ev.set()
        SESSION_CACHE.update({
            "checked_monotonic": 0.0,
            "checked_at": "",
            "known": False,
            "items": [],
            "error": "",
            "consecutive_failures": 0,
            "refreshing": False,
            "epoch": SESSION_CACHE.get("epoch", 0) + 1,
        })
    with USAGE_CACHE_LOCK:
        ev = _PROBE_EVENTS.get("usage")
        _PROBE_EVENTS["usage"] = None
        if ev is not None:
            ev.set()
        USAGE_CACHE.update({
            "checked_monotonic": 0.0,
            "checked_at": "",
            "known": False,
            "balance": None,
            "rate": None,
            "assignments": None,
            "error": "",
            "consecutive_failures": 0,
            "refreshing": False,
            "epoch": USAGE_CACHE.get("epoch", 0) + 1,
        })


def _reset_drive_cache_state():
    with model_catalog.DRIVE_INDEX_LOCK:
        next_gen = model_catalog._DRIVE_REFRESH_STATE.get("generation", 0) + 1
        ev = model_catalog._DRIVE_REFRESH_STATE.get("event")
        model_catalog._DRIVE_REFRESH_STATE.update({
            "refreshing": False,
            "conf_path": "",
            "event": None,
            "generation": next_gen,
        })
        if ev is not None:
            ev.set()
        model_catalog.DRIVE_INDEX_CACHE.update({
            "checked_monotonic": 0.0,
            "checked_at": "",
            "available": False,
            "stale": False,
            "files": [],
            "quota": {"known": False},
            "error": "",
            "conf_path": "",
            "generation": next_gen,
        })
    with _FILE_CACHE_LOCK:
        _DRIVE_CACHE_STATUS_CACHE.update({"key": None, "value": None})


def get_setup_status(request_host="", request_proto=""):
    """汇总前端配置中心所需的安全状态摘要（严禁回显任何 token/secret）。"""
    cli_installed, token_present = _has_local_colab_token()
    with USAGE_CACHE_LOCK:
        usage_snap = _snapshot_cache(USAGE_CACHE)
    with SESSION_CACHE_LOCK:
        cloud_snap = _snapshot_session_cache()

    rclone_path = PRIVATE_DIR / "credentials" / "rclone.conf"
    rclone_configured = False
    has_custom_drive_client = False
    if rclone_path.is_file():
        try:
            cp = configparser.ConfigParser(interpolation=None)
            cp.read(rclone_path, encoding="utf-8")
            if "gdrive" in cp and (cp["gdrive"].get("token") or "").strip():
                rclone_configured = True
                has_custom_drive_client = bool((cp["gdrive"].get("client_id") or "").strip())
        except Exception:
            pass

    drive_dir = model_catalog._drive_models_dir(PRIVATE_DIR)
    drive_snap = _get_drive_scan(force=False, nonblocking=True)
    snap_file_exists = model_catalog._drive_snapshot_file(PRIVATE_DIR).is_file()
    rclone_file_exists = rclone_path.is_file()
    cur_cfg_for_drive = load_config()
    custom_dir_val = model_catalog.sanitize_drive_models_dir(cur_cfg_for_drive.get("driveModelsDir"))
    custom_dir_set = bool(custom_dir_val and custom_dir_val != "LLM_Models")
    with _DRIVE_QUICK_AUTH_LOCK:
        quick_session_active = bool(
            _DRIVE_QUICK_AUTH_SESSION is not None
            and _DRIVE_QUICK_AUTH_SESSION.get("status") in ("pending", "exchanging")
        )
    with _OAUTH_FLOWS_LOCK:
        _prune_oauth_flows(_DRIVE_OAUTH_FLOWS)
        drive_oauth_active = bool(_DRIVE_OAUTH_FLOWS)
    drive_local_items = []
    if rclone_file_exists:
        drive_local_items.append("credentials/rclone.conf")
    if snap_file_exists:
        drive_local_items.append("drive-index-cache.json")
    if custom_dir_set:
        drive_local_items.append(f"自定义目录: {custom_dir_val}")
    if quick_session_active or drive_oauth_active:
        drive_local_items.append("进行中的 Drive 授权流")
    drive_has_any_local = bool(rclone_configured or drive_local_items)

    kv = read_env_kv(PRIVATE_DIR / "credentials" / "ninfer.env")
    hf_tok = _resolve_hf_token()
    ep = resolve_endpoint_info(request_host=request_host, request_proto=request_proto)
    return {
        "ok": True,
        "colab": {
            "cli_installed": cli_installed,
            "token_present": token_present,
            "authorized": bool(usage_snap.get("known") or cloud_snap.get("known") or token_present),
            "balance": usage_snap.get("balance"),
            "rate": usage_snap.get("rate"),
            "error": usage_snap.get("error") or cloud_snap.get("error") or "",
        },
        "accounts": get_accounts_overview(cur_cfg_for_drive, force=False, default_usage=usage_snap, default_cloud=cloud_snap),
        "max_accounts": account_pool.MAX_ACCOUNTS,
        "drive": {
            "rclone_installed": bool(shutil.which("rclone")),
            "configured": rclone_configured,
            "rclone_file_exists": rclone_file_exists,
            "snapshot_present": snap_file_exists,
            "custom_dir_set": custom_dir_set,
            "quick_session_active": quick_session_active or drive_oauth_active,
            "has_any_local_state": drive_has_any_local,
            "local_state_items": drive_local_items,
            "has_custom_client": has_custom_drive_client,
            "drive_dir": drive_dir,
            "available": bool(drive_snap.get("available")),
            "stale": bool(drive_snap.get("stale")),
            "error": drive_snap.get("error") or "",
            "quota": drive_snap.get("quota") or {"known": False},
        },
        "hf": {
            "configured": bool(hf_tok),
            "masked": _mask_hf_token(hf_tok),
        },
        "vps": {
            "mode": "vps" if ep["access_mode"] == "vps_frp" else "local",
            "access_mode": ep["access_mode"],
            "base_url": ep["base_url"],
            "display_host": ep["display_host"],
            "vps_host": (kv.get("VPS_HOST") or "").strip(),
            "llm_subdomain": (kv.get("LLM_SUBDOMAIN") or "").strip(),
            "local_port": ep["local_port"],
            "has_frp_token": bool((kv.get("FRP_TOKEN") or "").strip()),
            "has_api_token": bool((kv.get("API_TOKEN") or "").strip()),
            "has_hf_token": bool(hf_tok),
            "hf_token_masked": _mask_hf_token(hf_tok),
        },
    }


def setup_colab_start(account_id="default"):
    """生成官方 Google Colab OAuth 授权链接，供用户在浏览器点开登录获取授权码（支持多账号）。"""
    aid, ok_id = account_pool.parse_account_id(account_id)
    if not ok_id:
        return {"ok": False, "msg": "无效的账号标识"}
    acct = account_pool.get_account(PRIVATE_DIR, aid)
    if not acct:
        return {"ok": False, "msg": f"未找到 Colab 账号槽位：{aid}，请先新增账号"}
    try:
        from importlib import resources as _resources
        from colab_cli import auth as cli_auth
        from google_auth_oauthlib.flow import InstalledAppFlow
    except Exception as exc:
        return {
            "ok": False,
            "msg": f"当前运行环境未安装 google-colab-cli 依赖（{type(exc).__name__}），请在 Docker 容器内使用网页授权",
        }

    client_config = None
    cfg_path = os.path.expanduser("~/.colab-cli-oauth-config.json")
    if os.path.exists(cfg_path):
        try:
            with open(cfg_path, "r", encoding="utf-8") as fh:
                client_config = json.load(fh)
        except Exception:
            client_config = None
    if not client_config:
        try:
            res_file = _resources.files("colab_cli").joinpath("oauth_config.json")
            if res_file.is_file():
                client_config = json.loads(res_file.read_text(encoding="utf-8"))
        except Exception as exc:
            return {"ok": False, "msg": f"读取 colab_cli 内置 OAuth 配置失败：{type(exc).__name__}"}
    if not client_config:
        return {"ok": False, "msg": "未找到 colab_cli OAuth 客户端配置"}

    try:
        scopes = getattr(cli_auth, "PUBLIC_SCOPES", None)
        redirect_uri = getattr(cli_auth, "REMOTE_REDIRECT_URI", "https://sdk.cloud.google.com/applicationdefaultauthcode.html")
        flow = InstalledAppFlow.from_client_config(client_config, scopes)
        flow.redirect_uri = redirect_uri
        auth_url, _ = flow.authorization_url(prompt="select_account consent", token_usage="remote")
    except Exception as exc:
        return {"ok": False, "msg": f"生成 Google 授权链接失败：{type(exc).__name__}"}

    flow_id = secrets.token_urlsafe(18)
    with _OAUTH_FLOWS_LOCK:
        _prune_oauth_flows(_COLAB_OAUTH_FLOWS)
        _COLAB_OAUTH_FLOWS[flow_id] = {"flow": flow, "created": time.monotonic(), "account_id": aid}
    return {
        "ok": True,
        "flow_id": flow_id,
        "account_id": aid,
        "account_label": acct["label"],
        "auth_url": auth_url,
        "msg": f"请点击打开 Google 授权链接（目标账号：{acct['label']}），选择对应 Google 账号同意后复制授权码粘贴到下方",
    }


def setup_colab_finish(flow_id, raw_code):
    """使用用户粘贴的 Google 授权码换取凭据、写入目标账号隔离 keyring 并立即刷新探针。"""
    fid = str(flow_id or "").strip()
    code = _extract_oauth_code(raw_code)
    if not fid:
        return {"ok": False, "msg": "缺少授权会话标识，请先点击「生成 Google 授权链接」"}
    if not code:
        return {"ok": False, "msg": "请先粘贴 Google 页面返回的授权码"}

    with _OAUTH_FLOWS_LOCK:
        _prune_oauth_flows(_COLAB_OAUTH_FLOWS)
        entry = _COLAB_OAUTH_FLOWS.get(fid)
        if not entry:
            return {"ok": False, "msg": "该授权会话已过期（超过 10 分钟），请重新点击生成授权链接"}
        if entry.get("in_flight"):
            return {"ok": False, "msg": "授权码正在校验中，请勿重复点击"}
        entry["in_flight"] = True

    aid, ok_id = account_pool.parse_account_id(entry.get("account_id"))
    if not ok_id:
        with _OAUTH_FLOWS_LOCK:
            _COLAB_OAUTH_FLOWS.pop(fid, None)
        return {"ok": False, "msg": "无效的授权目标账号"}
    acct = account_pool.get_account(PRIVATE_DIR, aid)
    if not acct:
        with _OAUTH_FLOWS_LOCK:
            _COLAB_OAUTH_FLOWS.pop(fid, None)
        return {"ok": False, "msg": f"目标账号「{aid}」已被删除，请重新新增账号后再授权"}

    try:
        from colab_cli import auth as cli_auth
        from colab_cli.common import state as cli_state
    except Exception as exc:
        with _OAUTH_FLOWS_LOCK:
            if fid in _COLAB_OAUTH_FLOWS:
                _COLAB_OAUTH_FLOWS[fid]["in_flight"] = False
        return {"ok": False, "msg": f"加载 colab_cli 组件失败：{type(exc).__name__}"}

    flow = entry["flow"]
    detected_email = ""
    try:
        flow.oauth2session.scope = None
        token = flow.fetch_token(code=code)
        flow.oauth2session.scope = token.get("scope")
        creds = flow.credentials
        detected_email = account_pool.extract_email_from_credentials(creds)
        # 写盘前持 SLOT_OP_LOCK 二次复核 flow 未被并发清除且目标账号未被删除（杜绝 TOCTOU 凭据复活与重建孤儿沙箱）
        with SLOT_OP_LOCK:
            with _OAUTH_FLOWS_LOCK:
                if fid not in _COLAB_OAUTH_FLOWS:
                    return {"ok": False, "msg": "该 Colab 授权会话已被清除或取消，请重新生成链接后再绑定"}
            if account_pool.get_account(PRIVATE_DIR, aid) is None:
                with _OAUTH_FLOWS_LOCK:
                    _COLAB_OAUTH_FLOWS.pop(fid, None)
                return {"ok": False, "msg": f"目标账号「{aid}」已被删除，已中止写入凭据"}
            if aid == account_pool.DEFAULT_ACCOUNT_ID:
                with _COLAB_CLI_LOCK:
                    cli_auth._save_token_to_keyring(creds.to_json())
                    cli_state._client = None
            else:
                account_pool.save_account_oauth_token(PRIVATE_DIR, aid, creds.to_json())
            with _OAUTH_FLOWS_LOCK:
                _COLAB_OAUTH_FLOWS.pop(fid, None)
            if detected_email:
                account_pool.update_account(PRIVATE_DIR, aid, email=detected_email)
    except Exception as exc:
        with _OAUTH_FLOWS_LOCK:
            if fid in _COLAB_OAUTH_FLOWS:
                _COLAB_OAUTH_FLOWS[fid]["in_flight"] = False
        return {"ok": False, "msg": f"授权码换取凭据失败（请检查授权码是否完整或已过期）：{redact_secrets(str(exc)[:180])}"}

    if aid == account_pool.DEFAULT_ACCOUNT_ID:
        _reset_colab_caches()
        probes = fetch_status_probes(force=True)
        usage = probes["usage"]
        cloud = probes["cloud"]
    else:
        _invalidate_account_probe_cache(aid)
        usage, cloud = _get_extra_account_snapshot(aid, force=True)

    email_tag = f"（{detected_email}）" if detected_email else ""
    account_pool.clear_account_readiness(PRIVATE_DIR, aid)
    _clear_slot_blocked_status_files(account_id=aid)
    onboarding_started = trigger_account_onboarding_check(aid, run_cpu_check=True)
    _append_window_log(f"已通过网页配置中心完成 Colab 账号「{acct['label']}」{email_tag} OAuth 授权绑定")
    if usage.get("known"):
        msg = f"账号「{acct['label']}」{email_tag}绑定成功！当前算力余额 {usage['balance']} CU（活跃 {usage.get('assignments', 0)} 台）"
    else:
        u_err = redact_secrets(str(usage.get("error") or "")).strip()
        msg = f"账号「{acct['label']}」{email_tag}授权凭据已保存" + (f"（余额同步中：{u_err[:80]}）" if u_err else "，正在刷新账户状态")
    if onboarding_started:
        msg += "；后台已自动启动 GCP 工作区探测与纯 CPU 零扣费实测验证"
    return {
        "ok": True,
        "account_id": aid,
        "email": detected_email,
        "onboarding_started": onboarding_started,
        "msg": msg,
        "usage": usage,
        "cloud": cloud,
        "accounts": get_accounts_overview(load_config()),
    }


def _parse_bool_param(data, key, default):
    """严格解析请求体布尔参数：缺省或 null 返回 default；仅接受 bool / 0|1 / 合法布尔字符串，拒绝类型混淆。"""
    if not isinstance(data, dict) or key not in data or data[key] is None:
        return bool(default), True
    val = data[key]
    if isinstance(val, bool):
        return val, True
    if isinstance(val, int) and val in (0, 1):
        return bool(val), True
    if isinstance(val, str):
        low = val.strip().lower()
        if low in ("true", "1", "yes", "on"):
            return True, True
        if low in ("false", "0", "no", "off"):
            return False, True
    return bool(default), False


def _parse_optional_account_id(data):
    """严格解析可选 account_id：缺省/null/空串兼容回退 default；非字符串（如 0/false/[]）直接拒绝。"""
    if not isinstance(data, dict) or "account_id" not in data or data["account_id"] is None:
        return account_pool.DEFAULT_ACCOUNT_ID, True
    raw = data["account_id"]
    if not isinstance(raw, str):
        return "", False
    if raw.strip() == "":
        return account_pool.DEFAULT_ACCOUNT_ID, True
    return account_pool.parse_account_id(raw)


def _running_slots_for_account(aid):
    """返回当前正使用指定 Colab 账号的运行中独立槽位编号列表。"""
    sids = []
    for sid in sorted(list_active_slot_workers().keys()):
        if _get_running_slot_account_id(sid) == aid:
            sids.append(sid)
    return sids


def _active_keepalive_sessions_for_account(aid):
    """扫描 PRIVATE_DIR/keepalive-*.pid，返回归属指定账号且进程仍存活的独立保活会话名列表。"""
    active = []
    try:
        candidates = list(PRIVATE_DIR.glob("keepalive-*.pid"))
    except OSError:
        return active
    prefix_extra = f"keepalive-{aid}--"
    for p in candidates:
        name = p.name
        if aid == account_pool.DEFAULT_ACCOUNT_ID:
            if "--" in name:
                continue
            sess_label = name[len("keepalive-"):-len(".pid")]
        else:
            if not name.startswith(prefix_extra):
                continue
            sess_label = name[len(prefix_extra):-len(".pid")]
        try:
            pid = int(p.read_text(encoding="utf-8", errors="ignore").strip())
            if _is_pid_alive(pid):
                active.append(sess_label or name)
        except (OSError, ValueError):
            continue
    return active


def _get_account_running_blockers(aid):
    """统一检测指定 Colab 账号的活跃运行占用（含独立槽位、传统调度、宿主机窗口、全局停机与独立保活进程）。"""
    stopping = bool(is_stopping())
    running_sids = _running_slots_for_account(aid)
    reasons = [f"机器 #{s}" for s in running_sids]
    if aid == account_pool.DEFAULT_ACCOUNT_ID:
        try:
            legacy_pid, _ = get_running_process()
            if legacy_pid:
                reasons.append("调度窗口")
        except Exception:
            pass
        try:
            ext = get_external_runtime()
            if isinstance(ext, dict) and ext.get("available") and ext.get("active"):
                reasons.append("宿主机调度窗口")
        except Exception:
            pass
    ka_sessions = _active_keepalive_sessions_for_account(aid)
    if ka_sessions:
        reasons.append(f"独立保活({', '.join(ka_sessions[:2])})")
    return {
        "stopping": stopping,
        "running_slot_ids": running_sids,
        "reasons": reasons,
    }


def _cancel_colab_oauth_flows_for_account(aid):
    """取消目标账号全部进行中的 OAuth 授权会话，返回取消数量。"""
    removed = 0
    with _OAUTH_FLOWS_LOCK:
        stale_keys = [k for k, v in _COLAB_OAUTH_FLOWS.items() if (v or {}).get("account_id") == aid]
        for k in stale_keys:
            _COLAB_OAUTH_FLOWS.pop(k, None)
            removed += 1
    return removed


def setup_colab_logout(account_id="default", clear_project_cache=True, force=False):
    """清除指定 Colab 账号的本地登录态与缓存（全运行态防护 + 锁内复核 + 异常透出，绝不影响其他账号）。"""
    aid, ok_id = account_pool.parse_account_id(account_id)
    if not ok_id:
        return {"ok": False, "status": 400, "msg": "无效的账号标识"}

    with SLOT_OP_LOCK:
        acct = account_pool.get_account(PRIVATE_DIR, aid)
        if not acct:
            return {"ok": False, "status": 400, "msg": f"未找到账号：{aid}"}

        blockers = _get_account_running_blockers(aid)
        if blockers["stopping"]:
            return {
                "ok": False,
                "status": 409,
                "code": "system_stopping",
                "account_id": aid,
                "msg": "控制台正在执行全局停止并释放云端 GPU，为防云端实例失联扣费，停止完成前禁止清除任何账号凭据",
            }
        if blockers["reasons"] and not force:
            reasons_txt = "、".join(blockers["reasons"])
            return {
                "ok": False,
                "status": 409,
                "code": "account_running",
                "account_id": aid,
                "running_slot_ids": blockers["running_slot_ids"],
                "msg": f"账号「{acct['label']}」正被运行中的 {reasons_txt} 使用，请先停止后再清除或勾选强制清除本地凭据",
            }

        cleared = False
        cleared_items = []
        errors = []
        _disarm_account_keepalive_auto_reapply(aid)
        canceled_flows = _cancel_colab_oauth_flows_for_account(aid)
        if canceled_flows:
            cleared_items.append("进行中的 OAuth 授权流")

        if aid == account_pool.DEFAULT_ACCOUNT_ID:
            with _COLAB_CLI_LOCK:
                svc, usr = "google-colab-cli", "oauth_token"
                legacy_path = os.path.expanduser("~/.config/colab-cli/token.json")
                try:
                    from colab_cli import auth as cli_auth
                    from colab_cli.common import state as cli_state
                    svc = getattr(cli_auth, "KEYRING_SERVICE_NAME", svc)
                    usr = getattr(cli_auth, "KEYRING_USERNAME", usr)
                    legacy_path = getattr(cli_auth, "LEGACY_TOKEN_PATH", "") or legacy_path
                    cli_state._client = None
                except ImportError:
                    pass
                except Exception as exc:
                    errors.append(f"重置 colab_cli 状态失败：{type(exc).__name__}")

                kr_backend_err = ""
                try:
                    import keyring as _kr
                    from keyring.errors import PasswordDeleteError
                    try:
                        _kr.delete_password(svc, usr)
                        cleared = True
                        cleared_items.append("keyring OAuth 令牌")
                    except PasswordDeleteError:
                        pass
                    except Exception as exc:
                        kr_backend_err = f"清除系统 keyring 失败：{type(exc).__name__}"
                except ImportError:
                    pass

                plain_cleared = False
                for kr_plain in account_pool._default_plaintext_keyring_paths():
                    if kr_plain.is_file():
                        stripped, strip_err = account_pool._strip_plaintext_keyring_token(kr_plain)
                        if stripped:
                            cleared = True
                            plain_cleared = True
                            if "keyring OAuth 令牌" not in cleared_items:
                                cleared_items.append("keyring OAuth 令牌")
                        elif strip_err:
                            errors.append(strip_err)

                if kr_backend_err and not (plain_cleared and not account_pool.has_account_token(PRIVATE_DIR, aid)):
                    errors.append(kr_backend_err)

                if legacy_path and os.path.exists(legacy_path):
                    try:
                        os.unlink(legacy_path)
                        cleared = True
                        if "keyring OAuth 令牌" not in cleared_items:
                            cleared_items.append("token.json 令牌")
                    except FileNotFoundError:
                        pass
                    except OSError as exc:
                        errors.append(f"删除 token.json 失败：{exc.strerror or type(exc).__name__}")
            _reset_colab_caches()
            if account_pool.has_account_token(PRIVATE_DIR, aid):
                errors.append("默认主账号本地凭据仍残留，未能彻底清除")
        else:
            tok_cleared, tok_err = account_pool.clear_account_oauth_token_detailed(PRIVATE_DIR, aid)
            if tok_cleared:
                cleared = True
                cleared_items.append("keyring OAuth 令牌")
            if tok_err:
                errors.append(tok_err)
            _invalidate_account_probe_cache(aid)

        cache_cleared, cache_errs = account_pool.clear_account_local_caches(
            PRIVATE_DIR, aid, clear_project_cache=bool(clear_project_cache)
        )
        cleared_items.extend(cache_cleared)
        errors.extend(cache_errs)
        clear_deferred_orphans_for_account(aid)
        _clear_cu_guard_baseline(account_id=aid)
        _clear_slot_blocked_status_files(account_id=aid, assume_locked=True)

        had_email = bool((acct.get("email") or "").strip())
        ok_u, msg_u, _ = account_pool.update_account(PRIVATE_DIR, aid, email="")
        if ok_u:
            if had_email:
                cleared_items.append("账号邮箱记录")
        else:
            errors.append(msg_u or "清空账号邮箱记录失败")

    if errors:
        err_desc = "；".join(errors)
        _append_window_log(f"清除 Colab 账号「{acct['label']}」本地登录态失败：{err_desc}")
        return {
            "ok": False,
            "status": 500,
            "account_id": aid,
            "cleared": bool(cleared or cleared_items),
            "cleared_items": cleared_items,
            "errors": errors,
            "msg": f"清除账号「{acct['label']}」部分或全部失败：{err_desc}",
            "accounts": get_accounts_overview(load_config()),
        }

    items_desc = f"（已清除：{'、'.join(cleared_items)}）" if cleared_items else ""
    _append_window_log(f"已通过网页配置中心清除 Colab 账号「{acct['label']}」本地登录态{items_desc}")
    return {
        "ok": True,
        "account_id": aid,
        "cleared": bool(cleared or cleared_items),
        "cleared_items": cleared_items,
        "msg": f"已清除账号「{acct['label']}」本地登录态与缓存{items_desc}",
        "accounts": get_accounts_overview(load_config()),
    }


def setup_colab_logout_all(skip_running=True, clear_project_cache=True, remove_empty_extra=False):
    """批量清除多账号池内所有 Colab 账号的本地登录态，默认自动保护正在运行机器的账号，不吞失败。"""
    if is_stopping():
        return {
            "ok": False,
            "status": 409,
            "code": "system_stopping",
            "msg": "控制台正在执行全局停止释放流程，请等待停止完成后再清空账号登录态",
            "accounts": get_accounts_overview(load_config()),
        }
    accounts = account_pool.list_accounts(PRIVATE_DIR)
    cleared_accounts = []
    skipped_running = []
    failed_accounts = []
    removed_accounts = []
    remove_failed_accounts = []

    for acct in accounts:
        aid = acct["id"]
        res = setup_colab_logout(
            account_id=aid,
            clear_project_cache=bool(clear_project_cache),
            force=not bool(skip_running),
        )
        if res.get("ok"):
            cleared_accounts.append({"id": aid, "label": acct["label"], "cleared_items": res.get("cleared_items") or []})
        elif res.get("code") == "account_running":
            skipped_running.append({
                "id": aid,
                "label": acct["label"],
                "running_slot_ids": res.get("running_slot_ids") or [],
            })
        elif res.get("code") == "system_stopping":
            return {
                "ok": False,
                "status": 409,
                "code": "system_stopping",
                "cleared_accounts": cleared_accounts,
                "skipped_running_accounts": skipped_running,
                "failed_accounts": failed_accounts,
                "removed_accounts": removed_accounts,
                "remove_failed_accounts": remove_failed_accounts,
                "msg": res.get("msg") or "控制台正在执行全局停止释放流程，已中止批量清除",
                "accounts": get_accounts_overview(load_config()),
            }
        else:
            failed_accounts.append({"id": aid, "label": acct["label"], "msg": res.get("msg") or "清除失败"})

    if remove_empty_extra:
        blocked_ids = {s["id"] for s in skipped_running} | {f["id"] for f in failed_accounts}
        for acct in accounts:
            aid = acct["id"]
            if aid == account_pool.DEFAULT_ACCOUNT_ID or aid in blocked_ids:
                continue
            del_res = delete_colab_account_safe(aid, abort_if_bound=True)
            if del_res.get("ok"):
                removed_accounts.append({"id": aid, "label": acct["label"]})
            elif del_res.get("code") not in ("account_bound", "account_running"):
                remove_failed_accounts.append({"id": aid, "label": acct["label"], "msg": del_res.get("msg") or "删除失败"})

    parts = [f"已清除 {len(cleared_accounts)} 个账号本地登录态"]
    if skipped_running:
        skip_names = "、".join(s["label"] for s in skipped_running)
        parts.append(f"已自动跳过运行中账号：{skip_names}")
    if removed_accounts:
        parts.append(f"已移除 {len(removed_accounts)} 个空闲子账号槽位")
    if failed_accounts:
        parts.append(f"{len(failed_accounts)} 个账号清除失败")
    if remove_failed_accounts:
        parts.append(f"{len(remove_failed_accounts)} 个子槽位移除失败")
    msg = "；".join(parts)
    has_failure = bool(failed_accounts or remove_failed_accounts)
    _append_window_log(f"批量清理 Colab 账号池：{msg}")
    res_obj = {
        "ok": not has_failure,
        "cleared_accounts": cleared_accounts,
        "skipped_running_accounts": skipped_running,
        "failed_accounts": failed_accounts,
        "removed_accounts": removed_accounts,
        "remove_failed_accounts": remove_failed_accounts,
        "msg": msg,
        "accounts": get_accounts_overview(load_config()),
    }
    if has_failure:
        res_obj["status"] = 500
    return res_obj


_RCLONE_SAFE_DRIVE_KEYS = ("scope", "client_id", "client_secret", "team_drive", "root_folder_id")
_ENV_KEY_RE = re.compile(r"^[A-Z][A-Z0-9_]*$")
_SAFE_HOSTNAME_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$")


def _has_control_or_newline(val):
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in str(val or ""))


def _is_safe_env_secret(val):
    s = str(val or "")
    if not s or len(s) > 512 or _has_control_or_newline(s):
        return False
    return not any(ch in s for ch in ("'", '"', "$", "`", "\\", " ", "\t"))


def _is_safe_host_or_ip(val, *, allow_private_ip=True):
    s = str(val or "").strip()
    if not s or len(s) > 253 or _has_control_or_newline(s):
        return False
    if any(ch in s for ch in ("/", "?", "#", "@", ":", " ", "\t", "$", "`", "\\", "'", '"')):
        return False
    try:
        ip_obj = ipaddress.ip_address(s)
        if ip_obj.is_link_local or ip_obj.is_unspecified or ip_obj.is_multicast:
            return False
        if not allow_private_ip and (ip_obj.is_private or ip_obj.is_loopback):
            return False
        return True
    except ValueError:
        pass
    return bool(_SAFE_HOSTNAME_RE.match(s))


def _build_rclone_gdrive_conf(token_obj, client_id="", client_secret="", extra_fields=None):
    """构造标准安全 [gdrive] rclone.conf 文本（仅允许白名单安全字段，杜绝 INI 注入与任意文件读取键）。"""
    fields = {"type": "drive", "scope": "drive"}
    if isinstance(extra_fields, dict):
        for k in _RCLONE_SAFE_DRIVE_KEYS:
            v = str(extra_fields.get(k) or "").strip()
            if not v:
                continue
            if _has_control_or_newline(v):
                raise ValueError(f"{k} 不能包含换行或控制字符")
            fields[k] = v
    cid = str(client_id or "").strip()
    csec = str(client_secret or "").strip()
    for label, val in (("client_id", cid), ("client_secret", csec)):
        if val and _has_control_or_newline(val):
            raise ValueError(f"{label} 不能包含换行或控制字符")
    if cid:
        fields["client_id"] = cid
    if csec:
        fields["client_secret"] = csec
    lines = ["[gdrive]"]
    for k in ("type", "scope", "client_id", "client_secret", "team_drive", "root_folder_id"):
        if fields.get(k):
            lines.append(f"{k} = {fields[k]}")
    lines.append(f"token = {json.dumps(token_obj, ensure_ascii=False, separators=(',', ':'))}")
    return "\n".join(lines) + "\n"


def _persist_drive_dir_in_config(drive_dir_raw):
    if drive_dir_raw is None:
        return model_catalog._drive_models_dir(PRIVATE_DIR)
    clean_dir = model_catalog.sanitize_drive_models_dir(drive_dir_raw)
    if str(drive_dir_raw).strip() and not clean_dir:
        raise ValueError("云盘目录名无效（仅支持单层目录名，禁止包含 / \\ .. 或换行）")
    with _CONFIG_LOCK:
        cfg = load_config()
        cfg["driveModelsDir"] = clean_dir
        save_config(cfg)
    return clean_dir or model_catalog._drive_models_dir(PRIVATE_DIR)


def setup_drive_save(data):
    """通过粘贴/上传 rclone.conf 或 token JSON 配置 Google Drive 并立即实测连通。"""
    raw_conf = str(data.get("raw_conf") or "").strip()
    token_json_raw = str(data.get("token_json") or "").strip()
    client_id = str(data.get("client_id") or "").strip()
    client_secret = str(data.get("client_secret") or "").strip()
    drive_dir_in = data.get("drive_dir")
    conf_path = PRIVATE_DIR / "credentials" / "rclone.conf"

    try:
        effective_dir = _persist_drive_dir_in_config(drive_dir_in)
    except ValueError as exc:
        return {"ok": False, "msg": str(exc)}

    final_conf = ""
    if raw_conf:
        if len(raw_conf) > 32768:
            return {"ok": False, "msg": "rclone.conf 内容过大（上限 32KB）"}
        # 若用户直接把纯 JSON token 贴进了 rclone.conf 框，智能自动识别为 token_json
        if raw_conf.startswith("{") and raw_conf.endswith("}"):
            token_json_raw = raw_conf
        else:
            cp = configparser.ConfigParser(interpolation=None)
            try:
                cp.read_string(raw_conf)
            except configparser.Error as exc:
                return {"ok": False, "msg": f"rclone.conf 格式解析失败：{str(exc)[:140]}"}
            target_sec = "gdrive" if "gdrive" in cp else ""
            if not target_sec:
                drive_secs = [s for s in cp.sections() if (cp[s].get("type") or "").strip().lower() == "drive"]
                if len(drive_secs) == 1:
                    target_sec = drive_secs[0]
                else:
                    return {"ok": False, "msg": "rclone.conf 中未找到 [gdrive] 配置段（或唯一的 type = drive 配置段）"}
            sec = cp[target_sec]
            raw_tok = (sec.get("token") or "").strip()
            if not raw_tok:
                return {"ok": False, "msg": f"[{target_sec}] 中缺少 token 字段"}
            try:
                tok_obj = json.loads(raw_tok)
                if not isinstance(tok_obj, dict) or not (tok_obj.get("access_token") or tok_obj.get("refresh_token")):
                    raise ValueError("token 缺少 access_token/refresh_token")
            except Exception as exc:
                return {"ok": False, "msg": f"rclone.conf 的 token JSON 格式无效：{exc}"}
            extra = {}
            for k in _RCLONE_SAFE_DRIVE_KEYS:
                if k in sec and str(sec.get(k) or "").strip():
                    extra[k] = str(sec.get(k)).strip()
            try:
                final_conf = _build_rclone_gdrive_conf(
                    tok_obj,
                    client_id=client_id,
                    client_secret=client_secret,
                    extra_fields=extra,
                )
            except ValueError as exc:
                return {"ok": False, "msg": str(exc)}

    if not final_conf and token_json_raw:
        try:
            tok_obj = json.loads(token_json_raw)
            if not isinstance(tok_obj, dict) or not (tok_obj.get("access_token") or tok_obj.get("refresh_token")):
                raise ValueError("JSON 中缺少 access_token 或 refresh_token")
            final_conf = _build_rclone_gdrive_conf(tok_obj, client_id=client_id, client_secret=client_secret)
        except Exception as exc:
            return {"ok": False, "msg": f"Token JSON 格式无效（请粘贴 rclone authorize 输出的大括号 JSON）：{exc}"}

    if final_conf:
        _cancel_active_drive_quick_session()
        with _DRIVE_CRED_WRITE_LOCK:
            _write_private_file_0600(conf_path, final_conf)
    elif not conf_path.is_file():
        return {"ok": False, "msg": "请粘贴 rclone.conf 原文、上传文件或粘贴 Token JSON"}

    # 无论更新凭据还是仅修改云盘目录名，均清空旧磁盘快照防止串显旧目录模型
    try:
        model_catalog._drive_snapshot_file(PRIVATE_DIR).unlink(missing_ok=True)
    except OSError:
        pass

    _reset_drive_cache_state()
    scan = model_catalog.scan_drive_files(PRIVATE_DIR, force=True)
    _append_window_log(f"已通过网页配置中心更新 Google Drive 配置（目录 gdrive:{effective_dir}）")
    if scan.get("available") and not scan.get("stale"):
        w_cnt = sum(1 for f in (scan.get("files") or []) if f.get("kind") == "weight")
        free_txt = (scan.get("quota") or {}).get("free_text") or ""
        msg = f"Google Drive 连接成功！目录 {effective_dir} 扫描到 {w_cnt} 个模型权重" + (f"（云盘剩余 {free_txt}）" if free_txt else "")
        return {"ok": True, "saved": True, "verified": True, "msg": msg, "drive": scan}
    return {
        "ok": False,
        "saved": True,
        "verified": False,
        "msg": f"配置已保存，但实时连接测试未通过：{scan.get('error') or '请核对凭据或网络'}",
        "drive": scan,
    }


def setup_drive_oauth_start(data, callback_url):
    """基于用户自建 Google OAuth Client 生成标准 PKCE 授权链接（支持本机自动回调或粘贴授权码）。"""
    client_id = str(data.get("client_id") or "").strip()
    client_secret = str(data.get("client_secret") or "").strip()
    drive_dir_in = data.get("drive_dir")
    if not client_id or not client_secret:
        return {"ok": False, "msg": "请同时填写 Google OAuth Client ID 与 Client Secret"}
    if any(ch in client_id or ch in client_secret for ch in ("\r", "\n", " ")):
        return {"ok": False, "msg": "Client ID 或 Client Secret 格式无效"}

    try:
        effective_dir = _persist_drive_dir_in_config(drive_dir_in)
    except ValueError as exc:
        return {"ok": False, "msg": str(exc)}

    state_id = secrets.token_urlsafe(20)
    code_verifier = secrets.token_urlsafe(48)
    challenge_bytes = hashlib.sha256(code_verifier.encode("ascii")).digest()
    code_challenge = base64.urlsafe_b64encode(challenge_bytes).decode("ascii").rstrip("=")
    # 强制使用服务端计算的控制台回调 URL，拒绝客户端任意 redirect_uri 注入
    redirect_uri = str(callback_url or "http://127.0.0.1:18888/api/setup/drive/oauth/callback").strip()
    parsed_cb = urllib.parse.urlparse(redirect_uri)
    if parsed_cb.scheme not in ("http", "https") or not parsed_cb.netloc or _has_control_or_newline(redirect_uri):
        return {"ok": False, "msg": "无效的 OAuth 回调地址"}

    params = urllib.parse.urlencode({
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "response_type": "code",
        "scope": "https://www.googleapis.com/auth/drive",
        "access_type": "offline",
        "prompt": "consent",
        "state": state_id,
        "code_challenge": code_challenge,
        "code_challenge_method": "S256",
    })
    auth_url = f"https://accounts.google.com/o/oauth2/v2/auth?{params}"
    with _OAUTH_FLOWS_LOCK:
        _prune_oauth_flows(_DRIVE_OAUTH_FLOWS)
        _DRIVE_OAUTH_FLOWS[state_id] = {
            "client_id": client_id,
            "client_secret": client_secret,
            "redirect_uri": redirect_uri,
            "code_verifier": code_verifier,
            "drive_dir": effective_dir,
            "created": time.monotonic(),
            "done": False,
        }
    return {
        "ok": True,
        "state": state_id,
        "auth_url": auth_url,
        "redirect_uri": redirect_uri,
        "msg": "请打开下方 Google 授权链接同意访问 Drive；本机访问将自动完成回调，远程访问可把跳转后的完整地址栏粘贴到下方",
    }


def setup_drive_oauth_exchange(state_id, raw_code):
    """用 Google OAuth 授权码换取 Drive Token 并自动生成 [gdrive] rclone.conf。"""
    sid = str(state_id or "").strip()
    code = _extract_oauth_code(raw_code)
    if not sid:
        return {"ok": False, "msg": "缺少授权 state，请重新生成 Drive 授权链接"}
    if not code:
        return {"ok": False, "msg": "请粘贴 Google 回调地址栏或授权码"}

    with _OAUTH_FLOWS_LOCK:
        _prune_oauth_flows(_DRIVE_OAUTH_FLOWS)
        entry = _DRIVE_OAUTH_FLOWS.get(sid)
        if not entry:
            return {"ok": False, "msg": "Drive 授权会话已过期（超过 10 分钟），请重新生成授权链接"}
        if entry.get("done"):
            return {"ok": True, "msg": "该 Drive 授权已完成，无需重复提交"}
        if entry.get("in_flight"):
            return {"ok": False, "msg": "Drive 授权正在处理中，请勿重复提交"}
        entry["in_flight"] = True

    form_data = urllib.parse.urlencode({
        "client_id": entry["client_id"],
        "client_secret": entry["client_secret"],
        "code": code,
        "code_verifier": entry["code_verifier"],
        "grant_type": "authorization_code",
        "redirect_uri": entry["redirect_uri"],
    }).encode("utf-8")
    req = urllib.request.Request(
        "https://oauth2.googleapis.com/token",
        data=form_data,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            tok_resp = json.loads(resp.read().decode("utf-8", errors="ignore"))
    except urllib.error.HTTPError as exc:
        with _OAUTH_FLOWS_LOCK:
            if sid in _DRIVE_OAUTH_FLOWS:
                _DRIVE_OAUTH_FLOWS[sid]["in_flight"] = False
        err_body = exc.read().decode("utf-8", errors="ignore")[:200]
        return {"ok": False, "msg": f"Google Token 换取失败（HTTP {exc.code}）：{redact_secrets(err_body)}"}
    except Exception as exc:
        with _OAUTH_FLOWS_LOCK:
            if sid in _DRIVE_OAUTH_FLOWS:
                _DRIVE_OAUTH_FLOWS[sid]["in_flight"] = False
        return {"ok": False, "msg": f"连接 Google OAuth 失败：{type(exc).__name__}"}

    access_token = str(tok_resp.get("access_token") or "").strip()
    refresh_token = str(tok_resp.get("refresh_token") or "").strip()
    if not access_token:
        with _OAUTH_FLOWS_LOCK:
            if sid in _DRIVE_OAUTH_FLOWS:
                _DRIVE_OAUTH_FLOWS[sid]["in_flight"] = False
        return {"ok": False, "msg": "Google 未返回有效 access_token，请重试"}
    expires_in = clamp_int(tok_resp.get("expires_in"), 60, 86400, 3599)
    expiry_iso = (datetime.now(timezone.utc) + timedelta(seconds=expires_in)).strftime("%Y-%m-%dT%H:%M:%SZ")
    rclone_tok = {
        "access_token": access_token,
        "token_type": str(tok_resp.get("token_type") or "Bearer"),
        "refresh_token": refresh_token,
        "expiry": expiry_iso,
    }
    conf_text = _build_rclone_gdrive_conf(
        rclone_tok,
        client_id=entry["client_id"],
        client_secret=entry["client_secret"],
    )
    with _DRIVE_CRED_WRITE_LOCK:
        with _OAUTH_FLOWS_LOCK:
            if sid not in _DRIVE_OAUTH_FLOWS:
                return {"ok": False, "msg": "Drive 授权会话已被清除或取消，请重新发起授权"}
            _DRIVE_OAUTH_FLOWS[sid]["done"] = True
            _DRIVE_OAUTH_FLOWS.pop(sid, None)
        _cancel_active_drive_quick_session()
        _write_private_file_0600(PRIVATE_DIR / "credentials" / "rclone.conf", conf_text)
        try:
            model_catalog._drive_snapshot_file(PRIVATE_DIR).unlink(missing_ok=True)
        except OSError:
            pass

    _reset_drive_cache_state()
    scan = model_catalog.scan_drive_files(PRIVATE_DIR, force=True)
    _append_window_log(f"已通过网页 OAuth 完成 Google Drive 绑定（目录 gdrive:{entry['drive_dir']}）")
    if scan.get("available") and not scan.get("stale"):
        w_cnt = sum(1 for f in (scan.get("files") or []) if f.get("kind") == "weight")
        free_txt = (scan.get("quota") or {}).get("free_text") or ""
        msg = f"Google Drive 网页授权成功！目录 {entry['drive_dir']} 发现 {w_cnt} 个模型权重" + (f"（剩 {free_txt}）" if free_txt else "")
        return {"ok": True, "saved": True, "verified": True, "msg": msg, "drive": scan}
    return {
        "ok": False,
        "saved": True,
        "verified": False,
        "msg": f"Drive OAuth 凭据已保存，但实时扫描测试未通过：{scan.get('error') or '请点击刷新重试'}",
        "drive": scan,
    }


_DRIVE_QUICK_AUTH_LOCK = threading.Lock()
_DRIVE_QUICK_START_LOCK = threading.Lock()
_DRIVE_CRED_WRITE_LOCK = threading.Lock()
_DRIVE_QUICK_AUTH_SESSION = None
_DRIVE_QUICK_AUTH_TTL = 600


def _close_proc_pipes(proc):
    for pipe in (getattr(proc, "stdout", None), getattr(proc, "stderr", None)):
        if pipe is not None:
            try:
                pipe.close()
            except Exception:
                pass


def _stop_drive_quick_session(session, close_pipes=None):
    """安全终止托管中的 rclone authorize 子进程，防止僵尸进程、端口残留与并发关管道竞态。"""
    if not isinstance(session, dict):
        return
    with _DRIVE_QUICK_AUTH_LOCK:
        session["cancelled"] = True
        watched = bool(session.get("watched"))
    proc = session.get("proc")
    if proc is not None:
        try:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=1.5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=1.5)
        except Exception:
            pass
        # 仅当进程尚未移交给 watcher 线程时由调用方关闭管道；已移交时交由 watcher finally 统一关闭
        should_close = (not watched) if close_pipes is None else bool(close_pipes)
        if should_close:
            _close_proc_pipes(proc)
    ev = session.get("done_event")
    if ev is not None:
        ev.set()


def _cancel_active_drive_quick_session():
    """原子移除并终止当前活跃的一键 Drive 授权会话。"""
    global _DRIVE_QUICK_AUTH_SESSION
    with _DRIVE_QUICK_AUTH_LOCK:
        old = _DRIVE_QUICK_AUTH_SESSION
        _DRIVE_QUICK_AUTH_SESSION = None
    if old is not None:
        _stop_drive_quick_session(old)
    return old is not None


def _cleanup_drive_quick_auth():
    _cancel_active_drive_quick_session()


atexit.register(_cleanup_drive_quick_auth)


def _extract_rclone_authorize_token(stdout_text):
    """从 rclone authorize 的 stdout 中提取包含 access_token/refresh_token 的 JSON 对象。"""
    text = str(stdout_text or "")
    candidates = []
    m = re.search(r"--->\s*(\{[\s\S]*?\})\s*<---", text)
    if m:
        candidates.append(m.group(1).strip())
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("{") and s.endswith("}"):
            candidates.append(s)
    for raw in candidates:
        try:
            obj = json.loads(raw)
        except Exception:
            continue
        if isinstance(obj, dict) and (obj.get("access_token") or obj.get("refresh_token")):
            return obj
    return None


def _finalize_drive_quick_token(session, tok_obj):
    """把 rclone authorize 换取的 token 写入 0600 rclone.conf 并实时验证连通性（与解绑互斥并复核 cancelled）。"""
    conf_text = _build_rclone_gdrive_conf(tok_obj)
    with _DRIVE_CRED_WRITE_LOCK:
        with _DRIVE_QUICK_AUTH_LOCK:
            if session.get("cancelled"):
                return False, False, "该授权会话已取消", None
        _write_private_file_0600(PRIVATE_DIR / "credentials" / "rclone.conf", conf_text)
        try:
            model_catalog._drive_snapshot_file(PRIVATE_DIR).unlink(missing_ok=True)
        except OSError:
            pass
    _reset_drive_cache_state()
    scan = model_catalog.scan_drive_files(PRIVATE_DIR, force=True)
    drive_dir = session.get("drive_dir") or model_catalog._drive_models_dir(PRIVATE_DIR)
    _append_window_log(f"已通过网页一键授权完成 Google Drive 绑定（目录 gdrive:{drive_dir}）")
    if scan.get("available") and not scan.get("stale"):
        w_cnt = sum(1 for f in (scan.get("files") or []) if f.get("kind") == "weight")
        free_txt = (scan.get("quota") or {}).get("free_text") or ""
        msg = (
            f"Google Drive 一键授权成功！目录 {drive_dir} 扫描到 {w_cnt} 个模型权重"
            + (f"（云盘剩余 {free_txt}）" if free_txt else "")
        )
        return True, True, msg, scan
    return (
        False,
        False,
        f"Drive 授权凭据已保存，但实时扫描未通过：{scan.get('error') or '请点击刷新重试'}",
        scan,
    )


def _watch_drive_quick_auth(session):
    """后台监听托管的 rclone authorize 子进程，支持本机自动回调与远程回放双路径。"""
    proc = session["proc"]
    remaining = max(5.0, _DRIVE_QUICK_AUTH_TTL - (time.monotonic() - session["created"]))
    try:
        try:
            out, err = proc.communicate(timeout=remaining)
            rc = proc.returncode
        except subprocess.TimeoutExpired:
            _stop_drive_quick_session(session, close_pipes=False)
            with _DRIVE_QUICK_AUTH_LOCK:
                if session.get("status") in ("pending", "exchanging"):
                    session["status"] = "expired"
                    session["msg"] = "本次一键授权已超时（超过 10 分钟），请重新点击生成授权链接"
            return
        except Exception as exc:
            with _DRIVE_QUICK_AUTH_LOCK:
                if not session.get("cancelled") and session.get("status") in ("pending", "exchanging"):
                    session["status"] = "failed"
                    session["msg"] = f"读取授权结果异常：{type(exc).__name__}"
            return

        with _DRIVE_QUICK_AUTH_LOCK:
            if session.get("cancelled"):
                return

        if rc == 0:
            tok_obj = _extract_rclone_authorize_token(out)
            if tok_obj:
                try:
                    ok, verified, msg, scan = _finalize_drive_quick_token(session, tok_obj)
                except Exception as exc:
                    ok, verified, msg, scan = False, False, f"保存 Drive 配置失败：{redact_secrets(str(exc)[:160])}", None
                with _DRIVE_QUICK_AUTH_LOCK:
                    if not session.get("cancelled"):
                        session["status"] = "succeeded" if ok else "failed"
                        session["verified"] = verified
                        session["saved"] = True if verified or scan is not None else False
                        session["msg"] = msg
                        session["drive"] = scan
                return
            with _DRIVE_QUICK_AUTH_LOCK:
                if not session.get("cancelled"):
                    session["status"] = "failed"
                    session["msg"] = "rclone 授权已结束但未返回有效 Token，请重新点击生成链接再试"
            return

        err_tail = ""
        for ln in reversed((err or "").splitlines()):
            s = ln.strip()
            if s and not s.startswith(("Usage:", "Flags:", "--", "-")):
                err_tail = s
                break
        safe_err = redact_secrets(err_tail[:180]) if err_tail else f"退出码 {rc}"
        with _DRIVE_QUICK_AUTH_LOCK:
            if not session.get("cancelled"):
                session["status"] = "failed"
                session["msg"] = f"Google Drive 授权未完成（{safe_err}），请重新生成链接再试"
    finally:
        _close_proc_pipes(proc)
        session["done_event"].set()


def setup_drive_quick_start(data=None):
    """托管内置 rclone authorize 启动零配置 Google Drive 一键网页授权（免装软件、免 Google Cloud）。"""
    global _DRIVE_QUICK_AUTH_SESSION
    payload = data if isinstance(data, dict) else {}
    drive_dir_in = payload.get("drive_dir")
    try:
        effective_dir = _persist_drive_dir_in_config(drive_dir_in)
    except ValueError as exc:
        return {"ok": False, "msg": str(exc)}

    rclone_bin = shutil.which("rclone") or ""
    if not rclone_bin:
        return {
            "ok": False,
            "msg": "当前运行环境未安装 rclone，请展开下方「高级方式」手动导入 rclone.conf 或使用自建 OAuth",
        }

    # 串行化启动，杜绝并发调用拉起多个 rclone 导致孤儿进程与 53682 端口争抢
    with _DRIVE_QUICK_START_LOCK:
        if _cancel_active_drive_quick_session():
            time.sleep(0.1)

        try:
            proc = subprocess.Popen(
                [rclone_bin, "authorize", "drive", "--auth-no-open-browser"],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                bufsize=1,
            )
        except OSError as exc:
            return {"ok": False, "msg": f"启动内置 rclone 授权服务失败：{type(exc).__name__}"}

        local_link = ""
        err_lines = []
        deadline = time.monotonic() + 8.0
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                rem = ""
                try:
                    rem = proc.stderr.read() or ""
                except Exception:
                    pass
                if rem:
                    err_lines.extend(rem.splitlines())
                break
            try:
                ready, _, _ = select.select([proc.stderr], [], [], 0.2)
            except Exception:
                ready = []
            if ready:
                line = proc.stderr.readline()
                if not line:
                    continue
                err_lines.append(line.strip())
                m = re.search(r"(http://127\.0\.0\.1:(\d+)/auth\?\S+)", line)
                if m:
                    local_link = m.group(1)
                    break

        if not local_link:
            _stop_drive_quick_session({"proc": proc}, close_pipes=True)
            joined = " ".join(err_lines)
            if "address already in use" in joined.lower() or "bind" in joined.lower():
                return {
                    "ok": False,
                    "msg": "本机 53682 授权端口被其他 rclone 进程占用，请先关闭终端里残留的 rclone 命令后重试",
                }
            return {
                "ok": False,
                "msg": f"未能拉起内置 rclone 授权地址：{redact_secrets(joined[-180:] or '等待超时')}",
            }

        parsed_local = urllib.parse.urlparse(local_link)
        local_port = parsed_local.port or 53682
        opener = urllib.request.build_opener(_NoRedirectHandler)
        google_url = ""
        try:
            resp = opener.open(local_link, timeout=5)
            resp.close()
        except urllib.error.HTTPError as exc:
            if exc.code in (301, 302, 303, 307, 308):
                google_url = str(exc.headers.get("Location") or "").strip()
            try:
                exc.close()
            except Exception:
                pass
        except Exception as exc:
            _stop_drive_quick_session({"proc": proc}, close_pipes=True)
            return {"ok": False, "msg": f"提取 Google 授权链接失败：{type(exc).__name__}"}

        if not google_url.startswith("https://accounts.google.com/"):
            _stop_drive_quick_session({"proc": proc}, close_pipes=True)
            return {"ok": False, "msg": "未能获取到有效的 Google 官方授权链接，请重试"}

        qs = urllib.parse.parse_qs(urllib.parse.urlparse(google_url).query)
        state = (qs.get("state") or [""])[0].strip()
        if not state:
            _stop_drive_quick_session({"proc": proc}, close_pipes=True)
            return {"ok": False, "msg": "Google 授权链接缺少 state 参数，请重试"}

        session_id = secrets.token_urlsafe(18)
        session = {
            "session_id": session_id,
            "state": state,
            "local_port": local_port,
            "auth_url": google_url,
            "drive_dir": effective_dir,
            "proc": proc,
            "created": time.monotonic(),
            "status": "pending",
            "verified": False,
            "saved": False,
            "msg": "等待你在浏览器完成 Google 授权…",
            "drive": None,
            "cancelled": False,
            "watched": True,
            "done_event": threading.Event(),
        }
        with _DRIVE_QUICK_AUTH_LOCK:
            _DRIVE_QUICK_AUTH_SESSION = session

        t = threading.Thread(target=_watch_drive_quick_auth, args=(session,), daemon=True, name="drive-quick-auth")
        t.start()

        return {
            "ok": True,
            "session_id": session_id,
            "auth_url": google_url,
            "local_callback_port": local_port,
            "msg": "授权链接已生成！点开登录并同意即可：本机运行会自动完成；Docker / 远程部署请复制跳转后的浏览器地址栏粘回下方",
        }


def setup_drive_quick_status(session_id):
    """查询当前一键 Drive 授权会话状态（强制匹配非空 session_id）。"""
    sid = str(session_id or "").strip()
    if not sid:
        return {"ok": True, "status": "idle", "msg": "缺少授权会话标识"}
    with _DRIVE_QUICK_AUTH_LOCK:
        sess = _DRIVE_QUICK_AUTH_SESSION
        if not sess or not hmac.compare_digest(str(sess.get("session_id") or ""), sid):
            return {"ok": True, "status": "idle", "msg": "当前没有匹配的进行中授权会话"}
        return {
            "ok": True,
            "session_id": sess["session_id"],
            "status": sess["status"],
            "verified": bool(sess.get("verified")),
            "saved": bool(sess.get("saved")),
            "msg": sess.get("msg") or "",
            "drive": sess.get("drive"),
        }


def setup_drive_quick_finish(session_id, raw_input):
    """接收远程/Docker 场景粘贴的 127.0.0.1:53682 回调地址或授权码，在后端内部安全回放给托管的 rclone 进程。"""
    sid = str(session_id or "").strip()
    raw = str(raw_input or "").strip()
    if not sid:
        return {"ok": False, "msg": "缺少授权会话标识，请先点击「生成 Google Drive 授权链接」"}
    with _DRIVE_QUICK_AUTH_LOCK:
        sess = _DRIVE_QUICK_AUTH_SESSION
        if not sess or not hmac.compare_digest(str(sess.get("session_id") or ""), sid):
            return {"ok": False, "msg": "该授权会话已过期或未启动，请先点击「生成 Google Drive 授权链接」"}
        if sess.get("status") == "succeeded":
            return {
                "ok": True,
                "saved": True,
                "verified": bool(sess.get("verified")),
                "msg": sess.get("msg") or "Google Drive 授权已完成",
                "drive": sess.get("drive"),
            }
        if sess.get("status") in ("failed", "expired"):
            return {"ok": False, "msg": sess.get("msg") or "授权会话已结束，请重新生成链接"}
        if sess.get("status") == "exchanging":
            return {"ok": False, "msg": "正在向 Google 换取凭据，请稍候…"}

    code = _extract_oauth_code(raw)
    if not code or _has_control_or_newline(code) or len(code) > 512:
        return {"ok": False, "msg": "请粘贴跳转后的完整浏览器地址栏（含 code=...）或 Google 授权码"}

    # 若用户粘贴了完整回调 URL，校验其中的 state 必须与当前会话一致
    if "://" in raw and "state=" in raw:
        try:
            parsed_in = urllib.parse.urlparse(raw)
            qs_in = urllib.parse.parse_qs(parsed_in.query)
            in_state = (qs_in.get("state") or [""])[0].strip()
            if in_state and not hmac.compare_digest(in_state, sess["state"]):
                return {"ok": False, "msg": "粘贴的回调链接与当前授权会话不匹配，请确认复制的是最新一次打开的授权页地址"}
        except Exception:
            pass

    with _DRIVE_QUICK_AUTH_LOCK:
        if sess.get("status") == "succeeded":
            return {
                "ok": True,
                "saved": True,
                "verified": bool(sess.get("verified")),
                "msg": sess.get("msg") or "Google Drive 授权已完成",
                "drive": sess.get("drive"),
            }
        sess["status"] = "exchanging"
        sess["msg"] = "正在向 Google 换取 Drive 凭据并测试连通…"

    # 严格固定仅向本机回环 rclone 监听端口回放，零 SSRF 风险
    cb_url = (
        f"http://127.0.0.1:{int(sess['local_port'])}/"
        f"?state={urllib.parse.quote(sess['state'], safe='')}"
        f"&code={urllib.parse.quote(code, safe='')}"
    )
    try:
        with urllib.request.urlopen(cb_url, timeout=15) as resp:
            resp.read(4096)
    except Exception as exc:
        # 若此时本机自动回调刚刚抢先完成导致端口已关闭，直接走下方等待结果即可
        if not sess["done_event"].is_set():
            with _DRIVE_QUICK_AUTH_LOCK:
                if sess.get("status") == "exchanging":
                    sess["status"] = "pending"
                    sess["msg"] = "等待授权回调…"
            return {"ok": False, "msg": f"提交授权码到内置 rclone 失败（{type(exc).__name__}），请重新生成链接再试"}

    if not sess["done_event"].wait(timeout=25.0):
        return {"ok": False, "msg": "换取 Google 凭据超时（25s），请检查服务器能否访问 Google 后重试"}

    with _DRIVE_QUICK_AUTH_LOCK:
        ok = sess.get("status") == "succeeded"
        return {
            "ok": ok,
            "saved": bool(sess.get("saved")),
            "verified": bool(sess.get("verified")),
            "msg": sess.get("msg") or ("Google Drive 授权成功" if ok else "Google Drive 授权失败"),
            "drive": sess.get("drive"),
        }


def setup_drive_clear(disable_auto_cache=True, reset_drive_dir=False):
    """清除 Google Drive 授权与本地缓存：全互斥防竞态、异常显式透出、落盘成功后再记计数。"""
    cleared_items = []
    errors = []
    disabled_auto_cache_count = 0
    reset_dir_done = False

    with _DRIVE_CRED_WRITE_LOCK:
        # 删文件前先递增缓存代际，封堵在途后台扫描线程写回旧 drive-index-cache.json 的极窄窗口
        _reset_drive_cache_state()
        if _cancel_active_drive_quick_session():
            cleared_items.append("进行中的 Drive 一键授权流")
        with _OAUTH_FLOWS_LOCK:
            if _DRIVE_OAUTH_FLOWS:
                _DRIVE_OAUTH_FLOWS.clear()
                cleared_items.append("进行中的 Drive OAuth 授权流")
        conf_path = PRIVATE_DIR / "credentials" / "rclone.conf"
        snap_path = model_catalog._drive_snapshot_file(PRIVATE_DIR)
        if conf_path.is_file():
            try:
                conf_path.unlink()
                cleared_items.append("credentials/rclone.conf")
            except FileNotFoundError:
                pass
            except OSError as exc:
                errors.append(f"删除 rclone.conf 失败：{exc.strerror or type(exc).__name__}")
        if snap_path.is_file():
            try:
                snap_path.unlink()
                cleared_items.append("drive-index-cache.json")
            except FileNotFoundError:
                pass
            except OSError as exc:
                errors.append(f"删除 drive-index-cache.json 失败：{exc.strerror or type(exc).__name__}")

        if disable_auto_cache or reset_drive_dir:
            with _CONFIG_LOCK:
                try:
                    cur_cfg = load_config()
                    changed = False
                    pending_disabled = 0
                    pending_reset_old_dir = ""
                    if disable_auto_cache:
                        if cur_cfg.get("autoCacheDrive"):
                            cur_cfg["autoCacheDrive"] = False
                            pending_disabled += 1
                            changed = True
                        machines = cur_cfg.get("machines")
                        if isinstance(machines, list):
                            for m in machines:
                                if isinstance(m, dict) and m.get("autoCacheDrive"):
                                    m["autoCacheDrive"] = False
                                    pending_disabled += 1
                                    changed = True
                    if reset_drive_dir:
                        old_dir = model_catalog.sanitize_drive_models_dir(cur_cfg.get("driveModelsDir"))
                        if old_dir and old_dir != "LLM_Models":
                            cur_cfg.pop("driveModelsDir", None)
                            pending_reset_old_dir = old_dir
                            changed = True
                        elif "driveModelsDir" in cur_cfg:
                            cur_cfg.pop("driveModelsDir", None)
                            changed = True
                    if changed:
                        save_config(cur_cfg)
                    disabled_auto_cache_count = pending_disabled
                    if pending_reset_old_dir:
                        reset_dir_done = True
                        cleared_items.append(f"自定义目录({pending_reset_old_dir}→LLM_Models)")
                except Exception as exc:
                    errors.append(f"更新配置失败：{type(exc).__name__}")

    _reset_drive_cache_state()
    if errors:
        err_desc = "；".join(errors)
        _append_window_log(f"清除 Google Drive 状态失败：{err_desc}")
        return {
            "ok": False,
            "status": 500,
            "cleared_items": cleared_items,
            "errors": errors,
            "disabled_auto_cache_count": disabled_auto_cache_count,
            "reset_drive_dir": reset_dir_done,
            "config": load_config(),
            "msg": f"清除 Google Drive 状态部分或全部失败：{err_desc}",
        }

    parts = ["已清除 Google Drive 授权与本地缓存"]
    if disabled_auto_cache_count:
        parts.append("并已同步关闭自动回传云盘开关")
    if reset_dir_done:
        parts.append("目录名已恢复为 LLM_Models")
    msg = "，".join(parts)
    _append_window_log(f"已通过网页配置中心清除 Google Drive 状态：{msg}")
    return {
        "ok": True,
        "cleared_items": cleared_items,
        "disabled_auto_cache_count": disabled_auto_cache_count,
        "reset_drive_dir": reset_dir_done,
        "config": load_config(),
        "msg": msg,
    }


def setup_vps_save(data, request_host="", request_proto=""):
    """网页配置对话访问入口（免 VPS 本机直连转发 vs VPS + FRP 公网固定域名）。"""
    mode = str(data.get("mode") or "local").strip().lower()
    if mode not in ("local", "vps"):
        return {"ok": False, "msg": "访问模式仅支持 local 或 vps"}

    env_path = PRIVATE_DIR / "credentials" / "ninfer.env"
    with _NINFER_ENV_LOCK:
        kv = read_env_kv(env_path)
        default_local_port = clamp_int(
            kv.get("LOCAL_FORWARD_PORT") or os.environ.get("COLAB_LOCAL_LLM_PORT") or 18080,
            1024,
            65535,
            18080,
        )
        local_port = clamp_int(data.get("local_port", default_local_port), 1024, 65535, default_local_port)
        kv["LOCAL_FORWARD_PORT"] = str(local_port)

        api_token = str(data.get("api_token") or "").strip()
        if api_token:
            if not _is_safe_env_secret(api_token):
                return {"ok": False, "msg": "API_TOKEN 含非法字符（禁止空格、引号、$、`、\\ 或换行）"}
            kv["API_TOKEN"] = api_token

        hf_changed = False
        if bool(data.get("clear_hf_token")):
            kv.pop("HF_TOKEN", None)
            hf_changed = True
        else:
            hf_token = str(data.get("hf_token") or "").strip()
            if hf_token:
                if not _is_safe_env_secret(hf_token):
                    return {"ok": False, "msg": "HF_TOKEN 含非法字符（禁止空格、引号、$、`、\\ 或换行）"}
                kv["HF_TOKEN"] = hf_token
                hf_changed = True

        if mode == "local":
            for k in ("VPS_HOST", "FRP_TOKEN", "LLM_SUBDOMAIN"):
                kv.pop(k, None)
        else:
            vps_host = str(data.get("vps_host") or "").strip()
            llm_subdomain = str(data.get("llm_subdomain") or "").strip()
            frp_token = str(data.get("frp_token") or "").strip() or (kv.get("FRP_TOKEN") or "").strip()
            if not _is_safe_host_or_ip(vps_host, allow_private_ip=True):
                return {"ok": False, "msg": "VPS_HOST 必须是合法 IP 或域名（禁止路径、端口、空格或 Shell 特殊字符）"}
            if not _is_safe_host_or_ip(llm_subdomain, allow_private_ip=False):
                return {"ok": False, "msg": "LLM_SUBDOMAIN 必须是合法公网域名或公网 IP（禁止路径、空格或内网地址）"}
            if not _is_safe_env_secret(frp_token):
                return {"ok": False, "msg": "FRP_TOKEN 必填且不能包含空格、引号、$、`、\\ 或换行"}
            kv["VPS_HOST"] = vps_host
            kv["LLM_SUBDOMAIN"] = llm_subdomain
            kv["FRP_TOKEN"] = frp_token

        # 使用 bash 单引号写盘并严格校验键名与值，彻底杜绝 . "$ENV_FILE" 时的命令替换注入
        lines = ["# 由 Colab GPU 控制台网页配置中心生成（0600 权限）"]
        for k in sorted(kv.keys()):
            if not _ENV_KEY_RE.match(str(k)):
                continue
            v = str(kv[k]).strip()
            if "'" in v or _has_control_or_newline(v):
                return {"ok": False, "msg": f"环境变量 {k} 包含非法单引号或换行符"}
            lines.append(f"{k}='{v}'")
        _write_private_file_0600(env_path, "\n".join(lines) + "\n")

    if hf_changed:
        model_catalog.clear_hf_meta_cache()
    _sync_running_gateway_api_token()
    vps_res = get_vps_tunnel_status(force=True)
    health_res = get_public_health(force=True)
    ep = resolve_endpoint_info(request_host=request_host, request_proto=request_proto)
    _append_window_log(f"已更新对话访问入口模式为 {ep['access_label']}（{ep['base_url']}）")
    cur_hf, hf_src = _resolve_hf_token_info()
    return {
        "ok": True,
        "msg": f"已保存为【{ep['access_label']}】模式：{ep['base_url']}/v1",
        "endpoint": ep,
        "vps_tunnel": vps_res,
        "public_health": health_res,
        "hf": {
            "configured": bool(cur_hf),
            "masked": _mask_hf_token(cur_hf),
            "source": hf_src,
            "env_override": hf_src == "env",
        },
    }


def setup_hf_token_save(data):
    """独立保存或清空可选 HF_TOKEN（0600 落盘 ninfer.env，严禁回显明文）。"""
    env_path = PRIVATE_DIR / "credentials" / "ninfer.env"
    is_clear = bool(data.get("clear"))
    with _NINFER_ENV_LOCK:
        kv = read_env_kv(env_path)
        if is_clear:
            kv.pop("HF_TOKEN", None)
            action_msg = "已清空可选 HF_TOKEN，恢复纯免登录公开模型模式"
        else:
            hf_token = str(data.get("hf_token") or "").strip()
            if not hf_token:
                return {"ok": False, "msg": "请输入有效的 Hugging Face Access Token（如 hf_...）"}
            if not _is_safe_env_secret(hf_token):
                return {"ok": False, "msg": "HF_TOKEN 含非法字符（禁止空格、引号、$、`、\\ 或换行）"}
            kv["HF_TOKEN"] = hf_token
            action_msg = "已安全保存可选 HF_TOKEN（0600 权限，可用于解锁 FLUX/SD3.5 等门控模型）"

        lines = ["# 由 Colab GPU 控制台网页配置中心生成（0600 权限）"]
        for k in sorted(kv.keys()):
            if not _ENV_KEY_RE.match(str(k)):
                continue
            v = str(kv[k]).strip()
            if "'" in v or _has_control_or_newline(v):
                return {"ok": False, "msg": f"环境变量 {k} 包含非法单引号或换行符"}
            lines.append(f"{k}='{v}'")
        _write_private_file_0600(env_path, "\n".join(lines) + "\n")
    model_catalog.clear_hf_meta_cache()
    cur_tok, hf_src = _resolve_hf_token_info()
    if hf_src == "env":
        if is_clear:
            action_msg = "已清除 ninfer.env 中的 HF_TOKEN，但当前进程环境变量 HF_TOKEN 仍在生效；如需彻底清除请移除环境变量并重启服务"
        else:
            action_msg = "已写入 ninfer.env，但当前进程环境变量 HF_TOKEN 优先级更高；如需生效新令牌请移除环境变量后重启"
    _append_window_log(action_msg)
    return {
        "ok": True,
        "msg": action_msg,
        "hf": {
            "configured": bool(cur_tok),
            "masked": _mask_hf_token(cur_tok),
            "source": hf_src,
            "env_override": hf_src == "env",
        },
    }


_V1_PROXY_SEM = threading.BoundedSemaphore(32)


class ConsoleHandler(http.server.BaseHTTPRequestHandler):
    """严格白名单路由处理器：绝不向 HTTP 暴露磁盘静态目录。"""

    protocol_version = "HTTP/1.1"
    server_version = f"ColabGpuConsole/{APP_VERSION}"

    def setup(self):
        super().setup()
        # HTTP/1.1 持久连接空闲超时，避免空闲 Keep-Alive 占住工作线程
        try:
            self.request.settimeout(15.0)
        except OSError:
            pass

    def log_message(self, format, *args):
        # 减少高频 /api/status 轮询刷屏，只记录错误与写操作
        if args and isinstance(args[0], str) and ("POST " in args[0] or "403" in str(args[1:]) or "401" in str(args[1:])):
            super().log_message(format, *args)

    def send_security_headers(self):
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "same-origin")

    def _strict_trust_proxy_headers(self):
        """仅当显式开启 COLAB_TRUST_PROXY_HEADERS=1 时信任代理 IP/协议头（防止回环或直连伪造 XFF 绕过限流）。"""
        return (os.environ.get("COLAB_TRUST_PROXY_HEADERS") or "").strip().lower() in ("1", "true", "yes", "on")

    @staticmethod
    def _normalize_client_ip(raw_ip):
        val = str(raw_ip or "").strip().strip("[]")
        if not val or len(val) > 64 or _has_control_or_newline(val):
            return ""
        try:
            ip_obj = ipaddress.ip_address(val)
            if getattr(ip_obj, "ipv4_mapped", None) is not None:
                ip_obj = ip_obj.ipv4_mapped
            return str(ip_obj)
        except ValueError:
            return ""

    def _get_client_ip(self):
        peer_ip = ""
        try:
            peer_ip = self._normalize_client_ip(self.client_address[0] or "") or str(self.client_address[0] or "").strip()
        except Exception:
            peer_ip = "unknown"
        if self._strict_trust_proxy_headers():
            # 优先使用可信反代覆写的 X-Real-IP，否则合并多条 X-Forwarded-For 并取最右侧可信反代追加项
            xri_all = self.headers.get_all("X-Real-IP") if hasattr(self.headers, "get_all") else None
            xri_raw = (xri_all[-1] if xri_all else (self.headers.get("X-Real-IP") or ""))
            xri = self._normalize_client_ip(xri_raw)
            if xri:
                return xri
            xff_all = self.headers.get_all("X-Forwarded-For") if hasattr(self.headers, "get_all") else None
            xff = ",".join(xff_all) if xff_all else (self.headers.get("X-Forwarded-For") or "")
            xff = xff.strip()
            if xff:
                for part in reversed(xff.split(",")):
                    norm = self._normalize_client_ip(part)
                    if norm:
                        return norm
        return peer_ip or "unknown"

    def _is_https_request(self):
        if hasattr(self.connection, "cipher"):
            return True
        if self._strict_trust_proxy_headers():
            proto_all = self.headers.get_all("X-Forwarded-Proto") if hasattr(self.headers, "get_all") else None
            raw_proto = ",".join(proto_all) if proto_all else (self.headers.get("X-Forwarded-Proto") or "")
            raw_p = raw_proto.rsplit(",", 1)[-1].strip().lower()
            if raw_p == "https":
                return True
        return False

    def _get_cookie(self, name):
        cookie_hdrs = self.headers.get_all("Cookie") if hasattr(self.headers, "get_all") else None
        if not cookie_hdrs:
            single = self.headers.get("Cookie")
            cookie_hdrs = [single] if single else []
        for cookie_hdr in cookie_hdrs:
            for part in str(cookie_hdr or "").split(";"):
                k, sep, v = part.strip().partition("=")
                if sep and k.strip() == name:
                    return urllib.parse.unquote(v.strip())
        return ""

    def _build_session_cookie_header(self, token, max_age):
        parts = [
            f"{console_auth.SESSION_COOKIE_NAME}={token}",
            "HttpOnly",
            "SameSite=Lax",
            "Path=/",
            f"Max-Age={int(max_age)}",
        ]
        if self._is_https_request():
            parts.append("Secure")
        return "; ".join(parts)

    def _build_clear_session_cookie_header(self):
        parts = [
            f"{console_auth.SESSION_COOKIE_NAME}=",
            "HttpOnly",
            "SameSite=Lax",
            "Path=/",
            "Max-Age=0",
        ]
        if self._is_https_request():
            parts.append("Secure")
        return "; ".join(parts)

    def _build_clear_legacy_token_cookie_header(self):
        parts = [
            "colab_console_token=",
            "SameSite=Lax",
            "Path=/",
            "Max-Age=0",
        ]
        if self._is_https_request():
            parts.append("Secure")
        return "; ".join(parts)

    def _send_redirect(self, location, status=302):
        self.send_response(status)
        self.send_security_headers()
        self.send_header("Location", location)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _trust_proxy_headers(self):
        if (os.environ.get("COLAB_TRUST_PROXY_HEADERS") or "").strip().lower() in ("1", "true", "yes", "on"):
            return True
        peer_ip = ""
        try:
            peer_ip = str(self.client_address[0] or "").strip()
        except Exception:
            peer_ip = ""
        return peer_ip in ("127.0.0.1", "::1", "::ffff:127.0.0.1")

    def _get_request_host(self):
        if self._trust_proxy_headers():
            fwd = (self.headers.get("X-Forwarded-Host") or "").strip()
            if fwd:
                return fwd
        return (self.headers.get("Host") or "").strip()

    def _get_request_proto(self):
        proto = "http"
        if self._trust_proxy_headers():
            raw_p = (self.headers.get("X-Forwarded-Proto") or "").split(",", 1)[0].strip().lower()
            if raw_p in ("http", "https"):
                proto = raw_p
        return proto

    def _get_request_origin(self):
        proto = self._get_request_proto()
        host_hdr = self._get_request_host().split(",", 1)[0].strip()
        if not host_hdr or any(ch in host_hdr for ch in ("\r", "\n", "/", "\\", " ", "@")):
            host_hdr = f"127.0.0.1:{PORT}"
        return f"{proto}://{host_hdr}"

    def _is_valid_v1_proxy_path(self, raw_path):
        if not raw_path or "\r" in raw_path or "\n" in raw_path or "\x00" in raw_path:
            return False
        parsed = urllib.parse.urlsplit(raw_path)
        p = parsed.path or ""
        # 同步校验原始路径与多层 URL 解码后的路径，严防 %2e%2e / %5c 等编码穿越
        decoded = urllib.parse.unquote(urllib.parse.unquote(p))
        for candidate in (p, decoded):
            if not candidate.startswith("/v1/") or len(candidate) <= 4:
                return False
            if "\\" in candidate or "\x00" in candidate or _has_control_or_newline(candidate):
                return False
            if ".." in candidate.split("/"):
                return False
        return True

    def _proxy_v1_to_local_gateway(self, method):
        """将同端口 /v1/* OpenAI 兼容推理请求流式透传至本机统一网关（127.0.0.1:local_port），支持反代无端口直连。"""
        if not self._is_valid_v1_proxy_path(self.path):
            self.send_json({"error": {"message": "无效的 /v1 接口路径", "type": "invalid_request_error"}}, status=404, close_conn=True)
            return

        if method == "OPTIONS":
            self.send_response(204)
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Authorization, Content-Type, x-api-key, X-Session-Id, X-Claude-Session-Id")
            self.send_header("Content-Length", "0")
            self.send_header("Connection", "close")
            self.end_headers()
            return

        # 入口层强制校验推理 API_TOKEN：
        # 1) 已配置 API_TOKEN（含 ninfer.env / api.env / local-api.token）则强制 Bearer 或 x-api-key 校验；
        # 2) 公网已启用控制台口令（CONSOLE_AUTH_TOKEN 非空）或控制台内置登录门禁激活但尚未配任何 API_TOKEN 时，Fail-Closed 拒绝匿名裸奔访问。
        api_token = _resolve_gateway_api_token()
        console_token = (os.environ.get("COLAB_CONSOLE_AUTH_TOKEN") or CONSOLE_AUTH_TOKEN or "").strip()
        if not api_token and (console_token or _is_console_login_active()):
            self.send_json(
                {
                    "error": {
                        "message": "公网反代 /v1 接口尚未配置推理 API_TOKEN，请先在控制台第 3 步或安全与密钥设置中配置 API_TOKEN 后再调用",
                        "type": "authentication_error",
                    }
                },
                status=401,
                close_conn=True,
            )
            return
        if api_token:
            auth = str(self.headers.get("Authorization") or "").strip()
            bearer_ok = auth.lower().startswith("bearer ") and hmac.compare_digest(auth[7:].strip(), api_token)
            x_api_key = str(self.headers.get("x-api-key") or "").strip()
            x_key_ok = bool(x_api_key) and hmac.compare_digest(x_api_key, api_token)
            if not (bearer_ok or x_key_ok):
                self.send_json(
                    {"error": {"message": "缺少或无效的 API Token（Authorization: Bearer ... 或 x-api-key）", "type": "authentication_error"}},
                    status=401,
                    close_conn=True,
                )
                return

        if not _V1_PROXY_SEM.acquire(blocking=False):
            self.send_json(
                {"error": {"message": "推理代理并发请求已满，请稍后重试", "type": "overloaded"}},
                status=503,
                close_conn=True,
            )
            return

        try:
            is_media = gateway.is_media_v1_path(self.path)
            max_body_bytes = gateway.MAX_MEDIA_REQUEST_BODY_BYTES if is_media else gateway.MAX_REQUEST_BODY_BYTES
            upstream_timeout = gateway.UPSTREAM_MEDIA_TIMEOUT_SEC if is_media else gateway.UPSTREAM_STREAM_TIMEOUT_SEC
            try:
                self.connection.settimeout(max(120.0, upstream_timeout) if is_media else 30.0)
            except OSError:
                pass
            body = b""
            if method == "POST":
                te = (self.headers.get("Transfer-Encoding") or "").lower()
                if "chunked" in te:
                    body, err_msg, err_status = gateway.read_chunked_body(self.rfile, max_body_bytes)
                    if err_msg:
                        err_type = "request_timeout" if err_status == 408 else "invalid_request_error"
                        self.send_json({"error": {"message": err_msg, "type": err_type}}, status=err_status, close_conn=True)
                        return
                else:
                    cl_raw = self.headers.get("Content-Length")
                    if cl_raw:
                        try:
                            cl = int(cl_raw)
                        except ValueError:
                            self.send_json({"error": {"message": "无效的 Content-Length", "type": "invalid_request_error"}}, status=400, close_conn=True)
                            return
                        if cl < 0 or cl > max_body_bytes:
                            self.send_json(
                                {"error": {"message": f"请求体超出限制（最大 {max_body_bytes // (1024 * 1024)} MiB）", "type": "invalid_request_error"}},
                                status=413,
                                close_conn=True,
                            )
                            return
                        try:
                            body = self.rfile.read(cl) if cl > 0 else b""
                        except (socket.timeout, TimeoutError):
                            self.send_json(
                                {"error": {"message": "读取推理请求体超时", "type": "request_timeout"}},
                                status=408,
                                close_conn=True,
                            )
                            return
                        if cl > 0 and len(body) < cl:
                            self.send_json(
                                {"error": {"message": "推理请求体不完整（客户端提前断开连接）", "type": "invalid_request_error"}},
                                status=400,
                                close_conn=True,
                            )
                            return

            local_port = _resolve_local_llm_port()
            fwd_headers = {}
            for k, v in self.headers.items():
                low = k.lower()
                if low in gateway.HOP_BY_HOP_HEADERS or low in ("content-length", "cookie"):
                    continue
                fwd_headers[k] = v
            fwd_headers["Host"] = f"127.0.0.1:{local_port}"
            if method == "POST":
                fwd_headers["Content-Length"] = str(len(body))
            fwd_headers["Connection"] = "close"

            conn = None
            headers_sent = False
            try:
                try:
                    self.connection.settimeout(upstream_timeout)
                except OSError:
                    pass
                conn = http.client.HTTPConnection("127.0.0.1", int(local_port), timeout=upstream_timeout)
                conn.request(method, self.path, body=(body if method == "POST" else None), headers=fwd_headers)
                up_resp = conn.getresponse()
                self.send_response(up_resp.status, up_resp.reason)
                is_stream = False
                has_content_len = False
                for hk, hv in up_resp.getheaders():
                    low = hk.lower()
                    if low in gateway.HOP_BY_HOP_HEADERS:
                        continue
                    if low == "content-type" and "text/event-stream" in hv.lower():
                        is_stream = True
                    if low == "content-length":
                        has_content_len = True
                    self.send_header(hk, hv)
                no_body_status = up_resp.status in (204, 304)
                use_chunked = (not has_content_len) and (not no_body_status)
                if use_chunked:
                    self.send_header("Transfer-Encoding", "chunked")
                if is_stream:
                    self.send_header("Cache-Control", "no-cache")
                self.send_header("Connection", "close")
                self.end_headers()
                headers_sent = True
                if not no_body_status:
                    read_fn = getattr(up_resp, "read1", None) or up_resp.read
                    chunk_sz = 1024 if is_stream else (65536 if is_media else 8192)
                    while True:
                        chunk = read_fn(chunk_sz)
                        if not chunk:
                            break
                        if use_chunked:
                            self.wfile.write(f"{len(chunk):x}\r\n".encode("ascii") + chunk + b"\r\n")
                        else:
                            self.wfile.write(chunk)
                        self.wfile.flush()
                    if use_chunked:
                        self.wfile.write(b"0\r\n\r\n")
                        self.wfile.flush()
                self.close_connection = True
            except (BrokenPipeError, ConnectionResetError):
                self.close_connection = True
            except Exception:
                if not headers_sent:
                    self.send_json(
                        {"error": {"message": "当前没有在线的模型推理后端，请先在控制台启动对应机器", "type": "service_unavailable"}},
                        status=503,
                        close_conn=True,
                    )
                else:
                    self.close_connection = True
            finally:
                if conn:
                    try:
                        conn.close()
                    except Exception:
                        pass
        finally:
            _V1_PROXY_SEM.release()

    def do_OPTIONS(self):
        url = urllib.parse.urlparse(self.path)
        if url.path.startswith("/v1/"):
            self._proxy_v1_to_local_gateway("OPTIONS")
            return
        self.send_json({"ok": False, "msg": "Method Not Allowed"}, status=405, close_conn=True)

    def do_DELETE(self):
        url = urllib.parse.urlparse(self.path)
        if url.path.startswith("/v1/"):
            self._proxy_v1_to_local_gateway("DELETE")
            return
        self.send_json({"ok": False, "msg": "Method Not Allowed"}, status=405, close_conn=True)

    def _client_accepts_gzip(self):
        ae = (self.headers.get("Accept-Encoding") or "").lower()
        for part in ae.split(","):
            seg = part.strip()
            if not seg:
                continue
            enc, _, params = seg.partition(";")
            if enc.strip() != "gzip":
                continue
            q_val = 1.0
            for p in params.split(";"):
                k, _, v = p.strip().partition("=")
                if k.strip() == "q":
                    try:
                        q_val = float(v.strip())
                    except ValueError:
                        q_val = 0.0
            return q_val > 0.0
        return False

    def _etag_matches(self, etag):
        if not etag:
            return False
        inm = (self.headers.get("If-None-Match") or "").strip()
        if not inm:
            return False
        if inm == "*":
            return True
        norm = etag.removeprefix("W/").strip()
        for part in inm.split(","):
            if part.strip().removeprefix("W/").strip() == norm:
                return True
        return False

    def _send_encoded_bytes(self, raw_bytes, content_type, status=200, cache_control="no-store", etag=None, gzip_bytes=None, extra_headers=None, close_conn=False):
        if status == 200 and etag and self._etag_matches(etag):
            self.send_response(304)
            self.send_security_headers()
            self.send_header("Cache-Control", cache_control)
            self.send_header("ETag", etag)
            self.send_header("Vary", "Accept-Encoding")
            if close_conn:
                self.close_connection = True
                self.send_header("Connection", "close")
            self.end_headers()
            return
        use_gzip = self._client_accepts_gzip() and (gzip_bytes is not None or len(raw_bytes) >= GZIP_MIN_BYTES)
        body = (gzip_bytes if gzip_bytes is not None else gzip.compress(raw_bytes, compresslevel=5)) if use_gzip else raw_bytes
        self.send_response(status)
        self.send_security_headers()
        self.send_header("Content-Type", content_type)
        self.send_header("Cache-Control", cache_control)
        if etag:
            self.send_header("ETag", etag)
        if use_gzip:
            self.send_header("Content-Encoding", "gzip")
        self.send_header("Vary", "Accept-Encoding")
        if close_conn:
            self.close_connection = True
            self.send_header("Connection", "close")
        if extra_headers:
            for hk, hv in extra_headers:
                self.send_header(hk, hv)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def send_json(self, data, status=200, etag=None, cache_control="no-store", close_conn=False, extra_headers=None):
        raw = json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        self._send_encoded_bytes(
            raw,
            "application/json; charset=utf-8",
            status=status,
            cache_control=cache_control,
            etag=etag,
            extra_headers=extra_headers,
            close_conn=close_conn,
        )

    def _authenticate_request(self):
        """统一校验请求身份：colab_console_sid Session Cookie → 控制台 PAT → COLAB_CONSOLE_AUTH_TOKEN。"""
        login_active = _is_console_login_active()
        expected = (os.environ.get("COLAB_CONSOLE_AUTH_TOKEN") or CONSOLE_AUTH_TOKEN or "").strip()

        if login_active:
            sid = self._get_cookie(console_auth.SESSION_COOKIE_NAME)
            if sid:
                sess = get_console_auth().validate_session(sid)
                if sess is not None:
                    return True, "session", sess

        auth_hdr = (self.headers.get("Authorization") or "").strip()
        bearer_or_hdr = ""
        if auth_hdr.lower().startswith("bearer "):
            bearer_or_hdr = auth_hdr[7:].strip()
        if not bearer_or_hdr:
            bearer_or_hdr = (self.headers.get("X-Console-Token") or "").strip()

        if login_active and bearer_or_hdr:
            if get_console_auth().verify_pat(bearer_or_hdr):
                return True, "pat", None

        if expected:
            candidate = bearer_or_hdr
            if not candidate:
                candidate = self._get_cookie("colab_console_token")
            if candidate and hmac.compare_digest(candidate.encode("utf-8"), expected.encode("utf-8")):
                return True, "env_token", None

        if not login_active and not expected:
            return True, "open", None

        return False, "none", None

    def check_console_auth(self, close_on_fail=False):
        """控制台统一鉴权：Session Cookie → 控制台 PAT → COLAB_CONSOLE_AUTH_TOKEN。"""
        ok, kind, sess = self._authenticate_request()
        if ok:
            self._auth_kind = kind
            self._auth_session = sess
            return True
        expected = (os.environ.get("COLAB_CONSOLE_AUTH_TOKEN") or CONSOLE_AUTH_TOKEN or "").strip()
        login_active = _is_console_login_active()
        if expected and not login_active:
            msg = "未授权：请提供有效的控制台访问令牌（COLAB_CONSOLE_AUTH_TOKEN）"
        else:
            msg = "未授权：请先登录控制台或提供有效的控制台访问令牌"
        self.send_json(
            {
                "ok": False,
                "msg": msg,
                "login_required": bool(login_active),
                "auth_mode": "session" if login_active else "token",
            },
            status=401,
            close_conn=close_on_fail,
        )
        return False

    def validate_write_request(self, require_auth=True):
        """写接口鉴权、CSRF 与内容类型防护；提前拒绝时关闭持久连接防止未消费请求体串包。"""
        if _SERVER_REEXEC_REQUESTED.is_set():
            self.send_json({"ok": False, "msg": "控制台正在执行在线更新热重启，请稍候重试"}, status=503, close_conn=True)
            return False
        if require_auth and not self.check_console_auth(close_on_fail=True):
            return False
        ctype = (self.headers.get("Content-Type") or "").lower()
        if not ctype.startswith("application/json"):
            self.send_json({"ok": False, "msg": "写请求必须使用 application/json"}, status=415, close_conn=True)
            return False

        host_header = _extract_display_host(self.headers.get("Host") or "").strip("[]").lower()
        allowed_hosts = {"127.0.0.1", "localhost", "::1", "[::1]"}
        if host_header:
            allowed_hosts.add(host_header)
        if self._trust_proxy_headers():
            fwd_host = _extract_display_host(self.headers.get("X-Forwarded-Host") or "").strip("[]").lower()
            if fwd_host:
                allowed_hosts.add(fwd_host)

        for hdr_name in ("Origin", "Referer"):
            val = (self.headers.get(hdr_name) or "").strip()
            if not val:
                continue
            parsed = urllib.parse.urlparse(val)
            origin_host = (parsed.hostname or "").lower()
            if origin_host not in allowed_hosts:
                self.send_json({"ok": False, "msg": f"拒绝跨站写请求（{hdr_name} 校验未通过）"}, status=403, close_conn=True)
                return False
        return True

    def do_GET(self):
        url = urllib.parse.urlparse(self.path)
        path = url.path

        if path == "/login":
            if not _is_console_login_active():
                self._send_redirect("/", status=302)
                return
            ok_auth, _, _ = self._authenticate_request()
            if ok_auth:
                self._send_redirect("/", status=302)
                return
            login_html = ROOT / "web" / "login.html"
            if not login_html.is_file():
                self.send_json({"ok": False, "msg": "找不到登录页面 web/login.html"}, status=500, cache_control="no-store")
                return
            try:
                raw_login = login_html.read_bytes()
            except OSError:
                self.send_json({"ok": False, "msg": "读取登录页面 web/login.html 失败"}, status=500, cache_control="no-store")
                return
            self._send_encoded_bytes(
                raw_login,
                "text/html; charset=utf-8",
                status=200,
                cache_control="no-store",
            )
            return

        if path in ("/", "/index.html", "/console"):
            if _is_console_login_active():
                ok_auth, _, _ = self._authenticate_request()
                if not ok_auth:
                    self._send_redirect("/login", status=302)
                    return
            target_html = ROOT / "web" / "index.html"
            sig = _file_sig(target_html)
            if sig is None:
                self.send_json({"ok": False, "msg": "找不到前端页面 web/index.html"}, status=500)
                return
            html_key = (str(target_html), sig)
            with _FILE_CACHE_LOCK:
                if _HTML_ASSET_CACHE["key"] == html_key:
                    raw_html = _HTML_ASSET_CACHE["raw"]
                    gz_html = _HTML_ASSET_CACHE["gzip"]
                    etag_html = _HTML_ASSET_CACHE["etag"]
                else:
                    raw_html = None
            if raw_html is None:
                try:
                    raw_html = target_html.read_bytes()
                except OSError:
                    self.send_json({"ok": False, "msg": "读取前端页面 web/index.html 失败"}, status=500)
                    return
                gz_html = gzip.compress(raw_html, compresslevel=6)
                etag_html = f'"{hashlib.sha256(raw_html).hexdigest()[:16]}"'
                with _FILE_CACHE_LOCK:
                    _HTML_ASSET_CACHE.update({
                        "key": html_key,
                        "raw": raw_html,
                        "gzip": gz_html,
                        "etag": etag_html,
                    })
            # 使用 no-cache + ETag：浏览器每次刷新向本地服务端校验，未改直接 304 秒开，改过立刻更新
            self._send_encoded_bytes(
                raw_html,
                "text/html; charset=utf-8",
                status=200,
                cache_control="no-cache",
                etag=etag_html,
                gzip_bytes=gz_html,
            )
            return

        if path == "/healthz":
            maint = _get_maintenance_snapshot()
            self.send_json({
                "ok": True,
                "service": "colab-gpu-console",
                "version": APP_VERSION,
                "updating": bool(maint.get("active")),
                "maintenance": maint,
            })
            return

        if path.startswith("/v1/"):
            self._proxy_v1_to_local_gateway("GET")
            return

        # Google OAuth 回调不带自定义 Token 头，依靠一次性高熵 state 校验防伪造
        if path == "/api/setup/drive/oauth/callback":
            self.handle_api_drive_oauth_callback(url.query)
            return

        if path.startswith("/api/") and not self.check_console_auth():
            return

        if path == "/api/auth/me":
            if _is_console_login_active():
                payload = get_console_auth().get_public_status(session_info=getattr(self, "_auth_session", None))
            else:
                payload = {
                    "ok": True,
                    "auth_enabled": False,
                    "username": "",
                    "using_default_password": False,
                    "session_expires_at": 0,
                    "config_path": "credentials/console_auth.json",
                    "rate_limit": {
                        "max_failures": console_auth.RATE_LIMIT_MAX_FAILURES,
                        "lockout_min": console_auth.RATE_LIMIT_LOCKOUT_SEC // 60,
                    },
                }
            self.send_json(payload, status=200, cache_control="no-store")
            return

        if path == "/api/auth/api-keys":
            qs = urllib.parse.parse_qs(url.query)
            reveal = str((qs.get("reveal") or ["0"])[0]).strip().lower() in ("1", "true", "yes")
            gw_info = _resolve_gateway_api_token_info()
            gw_tok = gw_info["token"]
            gateway_payload = {
                "configured": gw_info["configured"],
                "source": gw_info["source"],
                "rotatable": gw_info["rotatable"],
                "masked_key": console_auth.mask_secret_key(gw_tok) if gw_tok else "",
                "base_url_path": "/v1",
            }
            if reveal:
                gateway_payload["key"] = gw_tok
            mgr = get_console_auth()
            if _is_console_login_active() or mgr.auth_file.is_file():
                pat_info = mgr.get_pat_status()
            else:
                pat_info = {"enabled": False, "prefix": "", "created_at": 0}
            env_token_active = bool((os.environ.get("COLAB_CONSOLE_AUTH_TOKEN") or CONSOLE_AUTH_TOKEN or "").strip())
            self.send_json(
                {
                    "ok": True,
                    "gateway": gateway_payload,
                    "console_pat": {
                        "enabled": bool(pat_info.get("enabled", False)),
                        "prefix": str(pat_info.get("prefix") or ""),
                        "created_at": int(pat_info.get("created_at") or 0),
                        "env_token_active": env_token_active,
                    },
                },
                status=200,
                cache_control="no-store",
            )
            return

        if path == "/api/setup/status":
            self.send_json(get_setup_status(request_host=self._get_request_host(), request_proto=self._get_request_proto()))
            return

        if path == "/api/accounts":
            qs = urllib.parse.parse_qs(url.query)
            force_a = str((qs.get("force") or ["0"])[0]).strip().lower() in ("1", "true", "yes")
            self.send_json({
                "ok": True,
                "max_accounts": account_pool.MAX_ACCOUNTS,
                "max_machines": MAX_MACHINES,
                "accounts": get_accounts_overview(load_config(), force=force_a),
            })
            return

        if path == "/api/setup/drive/quick/status":
            qs = urllib.parse.parse_qs(url.query)
            sid = (qs.get("session_id") or [""])[0]
            self.send_json(setup_drive_quick_status(sid))
            return

        if path == "/api/status":
            self.handle_api_status()
            return

        if path == "/api/logs":
            self.handle_api_logs(url.query)
            return

        if path == "/api/config":
            self.send_json({"ok": True, "config": load_config()})
            return

        if path == "/api/catalog":
            self.handle_api_catalog(url.query)
            return

        if path == "/api/drive-models":
            self.handle_api_drive_models(url.query)
            return

        if path == "/api/hf/search":
            self.handle_api_hf_search(url.query)
            return

        if path == "/api/hf/files":
            self.handle_api_hf_files(url.query)
            return

        if path == "/api/remote-logs":
            self.handle_api_remote_logs(url.query)
            return

        if path == "/api/history/runs":
            self.handle_api_history_runs(url.query)
            return

        if path == "/api/history/export":
            self.handle_api_history_export(url.query)
            return

        if path == "/api/usage/summary":
            self.handle_api_usage_summary(url.query)
            return

        if path == "/api/usage/events":
            self.handle_api_usage_events(url.query)
            return

        if path == "/api/usage/export":
            self.handle_api_usage_export(url.query)
            return

        if path == "/api/update/status":
            if is_dev_test_mode():
                self.send_json({
                    "ok": True,
                    "update": {
                        "enabled": False,
                        "dev_test_mode": True,
                        "current_version": APP_VERSION,
                        "has_update": False,
                        "latest_version": "",
                        "msg": "当前为本地测试模式（COLAB_DEV_TEST_MODE=1），已硬禁在线检查更新与发版热重启",
                    },
                })
                return
            qs = urllib.parse.parse_qs(url.query)
            force = str((qs.get("force") or ["0"])[0]).strip().lower() in ("1", "true", "yes")
            cfg = load_config()
            snap = get_update_manager().check_for_updates(
                force=force,
                auto_update_enabled=_is_auto_update_enabled(cfg),
                interval_sec=_get_update_check_interval_sec(cfg),
            )
            self.send_json({"ok": True, "update": snap})
            return

        if path == "/api/github/star/status":
            qs = urllib.parse.parse_qs(url.query)
            force = str((qs.get("force") or ["0"])[0]).strip().lower() in ("1", "true", "yes")
            snap = get_github_star_manager().get_status(force=force)
            self.send_json({"ok": True, "star": snap})
            return

        # 严格 404，绝不回落到静态目录读取 private/credentials/* 等敏感文件
        self.send_json({"ok": False, "msg": "Not Found"}, status=404)

    def do_POST(self):
        url = urllib.parse.urlparse(self.path)
        if url.path.startswith("/v1/"):
            self._proxy_v1_to_local_gateway("POST")
            return

        require_auth = url.path not in ("/api/auth/login", "/api/auth/logout")
        if not self.validate_write_request(require_auth=require_auth):
            return

        if (self.headers.get("Transfer-Encoding") or "").strip():
            self.send_json(
                {"ok": False, "msg": "不支持 Transfer-Encoding 分块请求，请使用 Content-Length"},
                status=501,
                close_conn=True,
            )
            return

        try:
            length = int(self.headers.get("Content-Length", 0))
        except ValueError:
            self.send_json({"ok": False, "msg": "无效的 Content-Length"}, status=400, close_conn=True)
            return
        if length < 0 or length > MAX_POST_BYTES:
            self.send_json({"ok": False, "msg": "请求体超出大小限制"}, status=413, close_conn=True)
            return

        body = self.rfile.read(length).decode("utf-8", errors="ignore") if length else "{}"
        try:
            data = json.loads(body) if body.strip() else {}
            if not isinstance(data, dict):
                raise ValueError("body must be JSON object")
        except Exception:
            self.send_json({"ok": False, "msg": "请求体不是合法 JSON 对象"}, status=400)
            return

        if url.path == "/api/auth/login":
            if not _is_console_login_active():
                self.send_json({"ok": False, "msg": "控制台内置登录门禁当前未启用"}, status=400, cache_control="no-store")
                return
            username = data.get("username", "")
            password = data.get("password", "")
            remember = bool(data.get("remember", False))
            client_ip = self._get_client_ip()
            mgr = get_console_auth()
            res = mgr.verify_login(username, password, client_ip)
            if res["status"] == 429:
                retry_after = int(res.get("retry_after") or 60)
                self.send_json(
                    {"ok": False, "msg": res["msg"], "retry_after": retry_after},
                    status=429,
                    cache_control="no-store",
                    extra_headers=[("Retry-After", str(retry_after))],
                )
                return
            if not res["ok"]:
                self.send_json(
                    {
                        "ok": False,
                        "msg": res["msg"],
                        "remaining_attempts": int(res.get("remaining_attempts", 0)),
                    },
                    status=401,
                    cache_control="no-store",
                )
                return
            old_sid = self._get_cookie(console_auth.SESSION_COOKIE_NAME)
            if old_sid:
                mgr.revoke_session(old_sid)
            ua_hint = _summarize_user_agent(self.headers.get("User-Agent") or "")
            sess = mgr.create_session(res["username"], remember=remember, ua_hint=ua_hint)
            cookie_hdr = self._build_session_cookie_header(sess["token"], sess["max_age"])
            self.send_json(
                {
                    "ok": True,
                    "username": res["username"],
                    "must_change_default": bool(res["using_default_password"]),
                    "expires_at": int(sess["expires_at"]),
                },
                status=200,
                cache_control="no-store",
                extra_headers=[("Set-Cookie", cookie_hdr)],
            )
            return

        if url.path == "/api/auth/logout":
            sid = self._get_cookie(console_auth.SESSION_COOKIE_NAME)
            if sid:
                get_console_auth().revoke_session(sid)
            self.send_json(
                {"ok": True},
                status=200,
                cache_control="no-store",
                extra_headers=[
                    ("Set-Cookie", self._build_clear_session_cookie_header()),
                    ("Set-Cookie", self._build_clear_legacy_token_cookie_header()),
                ],
            )
            return

        if url.path == "/api/auth/logout-all":
            if not _is_console_login_active():
                self.send_json({"ok": False, "msg": "控制台内置登录门禁当前未启用"}, status=400, cache_control="no-store")
                return
            include_current = bool(data.get("include_current", False))
            cur_sid = self._get_cookie(console_auth.SESSION_COOKIE_NAME)
            revoked = get_console_auth().revoke_all_sessions(except_token="" if include_current else cur_sid)
            extra = (
                [
                    ("Set-Cookie", self._build_clear_session_cookie_header()),
                    ("Set-Cookie", self._build_clear_legacy_token_cookie_header()),
                ]
                if include_current
                else None
            )
            self.send_json(
                {"ok": True, "revoked": revoked},
                status=200,
                cache_control="no-store",
                extra_headers=extra,
            )
            return

        if url.path == "/api/auth/credentials":
            if not _is_console_login_active():
                self.send_json({"ok": False, "msg": "控制台内置登录门禁当前未启用"}, status=400, cache_control="no-store")
                return
            cur_sid = self._get_cookie(console_auth.SESSION_COOKIE_NAME)
            res = get_console_auth().update_credentials(
                current_password=data.get("current_password", ""),
                new_username=data.get("username"),
                new_password=data.get("new_password"),
                revoke_other_sessions=bool(data.get("revoke_other_sessions", True)),
                current_token=cur_sid,
                client_ip=self._get_client_ip(),
            )
            if not res["ok"]:
                st_err = int(res.get("status") or 400)
                extra_err = None
                payload_err = {"ok": False, "msg": res["msg"]}
                if st_err == 429:
                    ra = int(res.get("retry_after") or 60)
                    payload_err["retry_after"] = ra
                    extra_err = [("Retry-After", str(ra))]
                self.send_json(
                    payload_err,
                    status=st_err,
                    cache_control="no-store",
                    extra_headers=extra_err,
                )
                return
            extra = None
            ns = res.get("new_session")
            if isinstance(ns, dict) and ns.get("token"):
                extra = [("Set-Cookie", self._build_session_cookie_header(ns["token"], ns["max_age"]))]
            self.send_json(
                {
                    "ok": True,
                    "username": res["username"],
                    "using_default_password": bool(res["using_default_password"]),
                    "msg": res["msg"],
                },
                status=200,
                cache_control="no-store",
                extra_headers=extra,
            )
            return

        if url.path == "/api/auth/api-keys/rotate-gateway":
            res = rotate_gateway_api_token()
            st_code = int(res.pop("status", 200))
            self.send_json(res, status=st_code, cache_control="no-store")
            return

        if url.path == "/api/auth/api-keys/pat":
            if not _is_console_login_active():
                self.send_json({"ok": False, "msg": "控制台内置登录门禁当前未启用"}, status=400, cache_control="no-store")
                return
            action = str(data.get("action") or "").strip().lower()
            mgr = get_console_auth()
            if action == "generate":
                res = mgr.generate_pat()
                self.send_json(
                    {
                        "ok": True,
                        "enabled": True,
                        "token": res["token"],
                        "prefix": res["prefix"],
                        "created_at": res["created_at"],
                    },
                    status=200,
                    cache_control="no-store",
                )
                return
            if action == "revoke":
                mgr.revoke_pat()
                self.send_json({"ok": True, "enabled": False}, status=200, cache_control="no-store")
                return
            self.send_json(
                {"ok": False, "msg": "无效的操作类型（仅支持 generate 或 revoke）"},
                status=400,
                cache_control="no-store",
            )
            return

        if url.path == "/api/history/retention":
            self.handle_api_history_retention(data)
            return

        if url.path == "/api/history/prune":
            self.handle_api_history_prune(data)
            return

        if url.path == "/api/usage/prune":
            self.handle_api_usage_prune(data)
            return

        if url.path == "/api/usage/sync-remote":
            self.handle_api_usage_sync_remote(data)
            return

        if url.path == "/api/config":
            cfg = load_config()
            patch = data.get("config") if isinstance(data.get("config"), dict) else data
            if "mode" in patch and "gpuPool" not in patch:
                cfg.pop("gpuPool", None)
                if "selectedModel" not in patch:
                    cfg.pop("selectedModel", None)
            # 当旧配置含 machines 但调用方仅 patch 顶层字段（未传 machines）时，同步更新首台机器避免被 normalize_config 静默吞掉
            if "machines" not in patch and isinstance(cfg.get("machines"), list) and cfg["machines"]:
                m0 = dict(cfg["machines"][0])
                if "gpuPool" in patch and isinstance(patch["gpuPool"], list):
                    m0["gpuPool"] = list(patch["gpuPool"])
                if "selectedModel" in patch:
                    m0["selectedModel"] = patch["selectedModel"]
                if "autoCacheDrive" in patch:
                    m0["autoCacheDrive"] = bool(patch["autoCacheDrive"])
                cfg["machines"] = [m0] + list(cfg["machines"][1:])
            has_custom_model = (
                ("selectedModel" in patch and patch.get("selectedModel") is not None)
                or ("machines" in patch and isinstance(patch.get("machines"), list) and bool(patch["machines"]))
            )
            cfg.update(patch)
            try:
                _validate_submitted_models(patch)
                candidate = normalize_config(cfg)
                drive_files = _get_drive_scan(force=False, nonblocking=True).get("files") or []
                drive_map = {f["name"]: f for f in drive_files}
                cfg_machines = candidate.get("machines") if isinstance(candidate.get("machines"), list) else []
                if _uses_multi_account_or_hetero(cfg_machines):
                    all_ok, m_errs, norm_machines = evaluate_machines_config(
                        cfg_machines,
                        drive_map,
                        strict=True,
                        verify_remote_hf=bool("machines" in patch),
                        allow_incomplete_draft=True,
                    )
                    if not all_ok:
                        self.send_json({"ok": False, "msg": "；".join(m_errs)}, status=400)
                        return
                    candidate["machines"] = [
                        {
                            "slot_id": nm["slot_id"],
                            "label": nm["label"],
                            "accountId": nm.get("accountId") or account_pool.DEFAULT_ACCOUNT_ID,
                            "gpuPool": nm["gpuPool"],
                            "selectedModel": nm["selectedModel"],
                            "keepaliveOnly": nm["keepaliveOnly"],
                            "autoCacheDrive": nm["autoCacheDrive"],
                        }
                        for nm in norm_machines
                    ]
                    candidate["targetMachines"] = len(candidate["machines"])
                    match = (norm_machines[0].get("match") if norm_machines else None) or model_catalog.evaluate_strict_match(
                        candidate.get("selectedModel"), candidate.get("gpuPool"), drive_files_by_name=drive_map, strict=False
                    )
                    raw_selected = None
                else:
                    raw_selected = (
                        patch.get("selectedModel")
                        if ("selectedModel" in patch and patch.get("selectedModel") is not None)
                        else candidate.get("selectedModel")
                    )
                    if raw_selected is not None:
                        match = model_catalog.evaluate_strict_match(
                            raw_selected,
                            candidate.get("gpuPool"),
                            drive_files_by_name=drive_map,
                            strict=True,
                            verify_remote_hf=has_custom_model,
                            hf_token=_resolve_hf_token(),
                        )
                    else:
                        match = model_catalog.evaluate_strict_match(
                            None,
                            candidate.get("gpuPool"),
                            drive_files_by_name=drive_map,
                            strict=False,
                        )
            except ValueError as exc:
                self.send_json({"ok": False, "msg": str(exc)}, status=400)
                return
            if raw_selected is not None and not match["valid"]:
                self.send_json({
                    "ok": False,
                    "msg": "；".join(match["errors"]),
                    "match": match,
                }, status=400)
                return
            candidate["selectedModel"] = match["model"]
            if isinstance(candidate.get("machines"), list) and len(candidate["machines"]) == 1 and not candidate["machines"][0].get("keepaliveOnly"):
                candidate["machines"][0]["selectedModel"] = match["model"]
            saved = save_config(candidate)
            _cleanup_orphan_slot_files(saved)
            _clear_slot_blocked_status_files(only_stale_for_cfg=saved)
            id_warnings = detect_model_id_conflicts(saved.get("machines"))
            save_msg = (
                f"策略配置已保存（注意：{'；'.join(id_warnings)}）"
                if id_warnings
                else "策略配置已成功持久化"
            )
            self.send_json({
                "ok": True,
                "msg": save_msg,
                "config": saved,
                "match": match,
                "warnings": id_warnings,
            })
            return

        if url.path == "/api/setup/colab/start":
            aid_val, ok_aid = _parse_optional_account_id(data)
            if not ok_aid:
                self.send_json({"ok": False, "msg": "无效的账号标识（account_id 必须为合法字符串）"}, status=400)
                return
            res = setup_colab_start(account_id=aid_val)
            self.send_json(res, status=200 if res.get("ok") else 400)
            return

        if url.path == "/api/setup/colab/finish":
            res = setup_colab_finish(data.get("flow_id"), data.get("code"))
            self.send_json(res, status=200 if res.get("ok") else 400)
            return

        if url.path == "/api/setup/colab/logout":
            aid_val, ok_aid = _parse_optional_account_id(data)
            if not ok_aid:
                self.send_json({"ok": False, "msg": "无效的账号标识（account_id 必须为合法字符串）"}, status=400)
                return
            clear_proj, ok_b1 = _parse_bool_param(data, "clear_project_cache", True)
            force_flag, ok_b2 = _parse_bool_param(data, "force", False)
            if not (ok_b1 and ok_b2):
                self.send_json({"ok": False, "msg": "参数类型错误：clear_project_cache 与 force 必须为布尔值"}, status=400)
                return
            res = setup_colab_logout(
                account_id=aid_val,
                clear_project_cache=clear_proj,
                force=force_flag,
            )
            status_code = int(res.pop("status", 0) or (200 if res.get("ok") else 400))
            self.send_json(res, status=status_code)
            return

        if url.path == "/api/setup/colab/logout-all":
            skip_run, ok_b1 = _parse_bool_param(data, "skip_running", True)
            clear_proj, ok_b2 = _parse_bool_param(data, "clear_project_cache", True)
            remove_extra, ok_b3 = _parse_bool_param(data, "remove_empty_extra", False)
            if not (ok_b1 and ok_b2 and ok_b3):
                self.send_json({"ok": False, "msg": "参数类型错误：布尔参数不合法"}, status=400)
                return
            res = setup_colab_logout_all(
                skip_running=skip_run,
                clear_project_cache=clear_proj,
                remove_empty_extra=remove_extra,
            )
            status_code = int(res.pop("status", 0) or (200 if res.get("ok") else 400))
            self.send_json(res, status=status_code)
            return

        if url.path == "/api/accounts/add":
            ok_a, msg_a, acct_obj = account_pool.add_account(PRIVATE_DIR, label=data.get("label") or "")
            self.send_json(
                {
                    "ok": ok_a,
                    "msg": msg_a,
                    "account": acct_obj,
                    "accounts": get_accounts_overview(load_config()),
                    "max_accounts": account_pool.MAX_ACCOUNTS,
                },
                status=200 if ok_a else 400,
            )
            return

        if url.path == "/api/accounts/rename":
            ok_r, msg_r, acct_obj = account_pool.update_account(
                PRIVATE_DIR, data.get("account_id") or "default", label=data.get("label")
            )
            self.send_json(
                {"ok": ok_r, "msg": msg_r, "account": acct_obj, "accounts": get_accounts_overview(load_config())},
                status=200 if ok_r else 400,
            )
            return

        if url.path == "/api/accounts/delete":
            res = delete_colab_account_safe(data.get("account_id"))
            self.send_json(res, status=200 if res.get("ok") else 400)
            return

        if url.path == "/api/accounts/project":
            aid, ok_aid = _parse_optional_account_id(data)
            if not ok_aid:
                self.send_json({"ok": False, "msg": "无效的账号标识（account_id 必须为合法字符串）"}, status=400)
                return
            proj_id = data.get("project_id") or ""
            verify_flag, ok_vf = _parse_bool_param(data, "verify", True)
            run_cpu_flag, ok_cf = _parse_bool_param(data, "run_cpu_check", False)
            if not ok_vf or not ok_cf:
                self.send_json({"ok": False, "msg": "布尔参数格式错误"}, status=400)
                return
            res = set_account_gcp_project(aid, proj_id, verify=verify_flag, run_cpu_check=run_cpu_flag)
            self.send_json(res, status=200 if res.get("ok") else 400)
            return

        if url.path == "/api/accounts/check-readiness":
            aid, ok_aid = _parse_optional_account_id(data)
            if not ok_aid:
                self.send_json({"ok": False, "msg": "无效的账号标识（account_id 必须为合法字符串）"}, status=400)
                return
            if account_pool.get_account(PRIVATE_DIR, aid) is None:
                self.send_json({"ok": False, "msg": f"未找到账号：{aid}"}, status=404)
                return
            run_cpu_flag, ok_cf = _parse_bool_param(data, "run_cpu_check", True)
            async_flag, ok_af = _parse_bool_param(data, "async", False)
            if not ok_cf or not ok_af:
                self.send_json({"ok": False, "msg": "布尔参数格式错误"}, status=400)
                return
            if async_flag:
                started = trigger_account_onboarding_check(aid, run_cpu_check=run_cpu_flag)
                self.send_json({
                    "ok": True,
                    "started": started,
                    "account_id": aid,
                    "msg": "已启动后台账号准入与纯 CPU 零扣费实测" if started else "该账号准入检测正在进行中",
                    "accounts": get_accounts_overview(load_config()),
                })
                return
            res = run_account_readiness_probe(aid, run_cpu_check=run_cpu_flag)
            res["accounts"] = get_accounts_overview(load_config())
            self.send_json(res, status=200 if res.get("ok") else 400)
            return

        if url.path == "/api/setup/drive/quick/start":
            res = setup_drive_quick_start(data)
            self.send_json(res, status=200 if res.get("ok") else 400)
            return

        if url.path == "/api/setup/drive/quick/finish":
            res = setup_drive_quick_finish(data.get("session_id"), data.get("code"))
            self.send_json(res, status=200 if res.get("ok") else 400)
            return

        if url.path == "/api/setup/drive/save":
            res = setup_drive_save(data)
            self.send_json(res, status=200 if res.get("ok") else 400)
            return

        if url.path == "/api/setup/drive/oauth/start":
            cb_url = f"{self._get_request_origin()}/api/setup/drive/oauth/callback"
            res = setup_drive_oauth_start(data, cb_url)
            self.send_json(res, status=200 if res.get("ok") else 400)
            return

        if url.path == "/api/setup/drive/oauth/finish":
            res = setup_drive_oauth_exchange(data.get("state"), data.get("code"))
            self.send_json(res, status=200 if res.get("ok") else 400)
            return

        if url.path == "/api/setup/drive/clear":
            disable_ac, ok_b1 = _parse_bool_param(data, "disable_auto_cache", True)
            reset_dir, ok_b2 = _parse_bool_param(data, "reset_drive_dir", False)
            if not (ok_b1 and ok_b2):
                self.send_json({"ok": False, "msg": "参数类型错误：disable_auto_cache 与 reset_drive_dir 必须为布尔值"}, status=400)
                return
            res = setup_drive_clear(
                disable_auto_cache=disable_ac,
                reset_drive_dir=reset_dir,
            )
            status_code = int(res.pop("status", 0) or (200 if res.get("ok") else 500))
            self.send_json(res, status=status_code)
            return

        if url.path == "/api/setup/vps/save":
            res = setup_vps_save(data, request_host=self._get_request_host(), request_proto=self._get_request_proto())
            self.send_json(res, status=200 if res.get("ok") else 400)
            return

        if url.path == "/api/setup/hf-token":
            res = setup_hf_token_save(data)
            self.send_json(res, status=200 if res.get("ok") else 400)
            return

        if url.path == "/api/match-preview":
            self.handle_api_match_preview(data)
            return

        if url.path == "/api/model/upgrade":
            self.handle_api_model_upgrade(data)
            return

        if url.path == "/api/update/apply":
            if is_dev_test_mode():
                self.send_json(
                    {
                        "ok": False,
                        "msg": "当前为本地测试模式（COLAB_DEV_TEST_MODE=1），已硬禁在线热更新与发版操作",
                        "update": {
                            "enabled": False,
                            "dev_test_mode": True,
                            "current_version": APP_VERSION,
                            "has_update": False,
                        },
                    },
                    status=403,
                )
                return
            force_check = bool(data.get("force_check", True))
            ok, st_code, msg, snap = get_update_manager().start_update(
                force_check=force_check,
                async_run=True,
                auto_update_enabled=_is_auto_update_enabled(),
            )
            self.send_json({"ok": ok, "msg": msg, "update": snap}, status=st_code)
            return

        if url.path in ("/api/github/star/instant", "/api/github/star/start"):
            res = get_github_star_manager().instant_star()
            if res.get("msg"):
                res["msg"] = redact_secrets(res["msg"])
            self.send_json(res, status=200)
            return

        if url.path == "/api/action":
            self.handle_api_action(data)
            return

        self.send_json({"ok": False, "msg": "Not Found"}, status=404)

    def handle_api_action(self, data):
        action = data.get("action")
        if action in ("start", "save_and_restart", "start_slot", "start_slots", "restart_slot"):
            try:
                _validate_submitted_models(data.get("config"))
                if action in ("start_slot", "restart_slot"):
                    _validate_submitted_slot_model(data.get("slot_config"))
            except ValueError as exc:
                self.send_json({"ok": False, "msg": str(exc)}, status=400)
                return
        pid, _ = get_running_process()

        if action == "start":
            if not DIAG_LOCK.acquire(blocking=False):
                busy_msg = (
                    "连通性自检正在执行中，请等待自检完成后再启动调度"
                    if ACTIVE_OP_STATE.get("kind") == "diag"
                    else "调度启动正在进行中，请勿重复点击"
                )
                self.send_json({"ok": False, "msg": busy_msg})
                return
            ACTIVE_OP_STATE["kind"] = "start"
            try:
                pid, _ = get_running_process()
                if pid:
                    self.send_json({"ok": False, "msg": f"调度进程已在运行 (PID: {pid})"})
                    return
                if is_stopping():
                    self.send_json({"ok": False, "msg": "上一轮停止仍在收尾，请等待确认完成后再启动"})
                    return
                external = get_external_runtime()
                if external["available"] and external["active"]:
                    self.send_json({
                        "ok": False,
                        "msg": (
                            f"宿主机调度窗口正在运行（{external['status_line'] or '进行中'}），"
                            "网页启动已锁定，避免双入口并行抢卡；请沿用宿主机窗口，"
                            "或先在宿主机执行 bash colab.sh stop 再改用网页入口"
                        ),
                    })
                    return
                cfg = load_config()
                has_config_patch = "config" in data and data.get("config") is not None
                if has_config_patch and not isinstance(data.get("config"), dict):
                    self.send_json({"ok": False, "msg": "config 字段必须为对象"}, status=400)
                    return
                patch = data.get("config") if isinstance(data.get("config"), dict) else None
                if patch is not None and "machines" in patch and patch["machines"] is not None and not isinstance(patch["machines"], list):
                    self.send_json({"ok": False, "msg": "machines 字段必须为数组"}, status=400)
                    return
                candidate = None
                has_custom_model = False
                if patch is not None:
                    merged_cfg = dict(cfg)
                    if "mode" in patch and "gpuPool" not in patch:
                        merged_cfg.pop("gpuPool", None)
                        if "selectedModel" not in patch:
                            merged_cfg.pop("selectedModel", None)
                    has_custom_model = "selectedModel" in patch
                    merged_cfg.update(patch)
                    try:
                        candidate = normalize_config(merged_cfg)
                    except ValueError as exc:
                        self.send_json({"ok": False, "msg": str(exc)}, status=400)
                        return
                    # 在 normalize_config 之后再判定是否走多机/多账号分支；前端显式传 prefer_slots=true 时单机也统一走独立槽位
                    prefer_slots_flag = bool(data.get("prefer_slots"))
                    use_multi = prefer_slots_flag or _uses_multi_account_or_hetero(candidate.get("machines"))
                else:
                    prefer_slots_flag = bool(data.get("prefer_slots"))
                    use_multi = prefer_slots_flag or _uses_multi_account_or_hetero(cfg.get("machines"))

                active_indep_start = list_active_slot_workers()
                if active_indep_start and not use_multi:
                    ids_txt = "、".join(f"#{k}" for k in sorted(active_indep_start))
                    self.send_json({"ok": False, "msg": f"独立单槽机器（{ids_txt}）正在运行，请直接在「多机任务编排」单台启停或先全部停止"}, status=409)
                    return
                session_info = get_cloud_sessions(force=True)
                if not use_multi and session_info["known"] and session_info["items"]:
                    names = "、".join(item["name"] for item in session_info["items"])
                    self.send_json({
                        "ok": False,
                        "msg": f"检测到已有活跃机器（{names}），可直接点击「重新部署」或先停止释放后再启动调度",
                    })
                    return

                drive_scan = model_catalog.scan_drive_files(PRIVATE_DIR, force=False)
                drive_files = drive_scan.get("files") or []
                drive_map = {f["name"]: f for f in drive_files}
                slot_model_errors_start = {}
                if patch is not None:
                    try:
                        cand_machines = candidate.get("machines") if isinstance(candidate.get("machines"), list) else []
                        if use_multi and cand_machines:
                            # 允许草稿槽位存在；单台模型不兼容或 HF 校验失败下沉为该台 pending，仅账号重复绑定等结构性错误整单 400
                            m_ok, m_errs, norm_ms = evaluate_machines_config(
                                cand_machines, drive_map, strict=True, verify_remote_hf=bool("machines" in patch),
                                allow_incomplete_draft=True, defer_model_errors=True,
                            )
                            if not m_ok:
                                self.send_json({"ok": False, "msg": "；".join(m_errs)}, status=400)
                                return
                            for nm in norm_ms:
                                if nm.get("model_errors"):
                                    slot_model_errors_start[nm["slot_id"]] = list(nm["model_errors"])
                            candidate["machines"] = [
                                {
                                    "slot_id": nm["slot_id"],
                                    "label": nm["label"],
                                    "accountId": nm.get("accountId") or account_pool.DEFAULT_ACCOUNT_ID,
                                    "gpuPool": nm["gpuPool"],
                                    "selectedModel": nm["selectedModel"],
                                    "keepaliveOnly": nm["keepaliveOnly"],
                                    "autoCacheDrive": nm["autoCacheDrive"],
                                }
                                for nm in norm_ms
                            ]
                            match = (norm_ms[0].get("match") if norm_ms else None) or model_catalog.evaluate_strict_match(
                                candidate.get("selectedModel"), candidate.get("gpuPool"), drive_files_by_name=drive_map, strict=False
                            )
                        else:
                            match = model_catalog.evaluate_strict_match(
                                patch.get("selectedModel") if has_custom_model else candidate.get("selectedModel"),
                                candidate.get("gpuPool"),
                                drive_files_by_name=drive_map,
                                strict=True,
                                verify_remote_hf=has_custom_model or bool(patch.get("machines")),
                                hf_token=_resolve_hf_token(),
                            )
                            if not match["valid"]:
                                self.send_json({"ok": False, "msg": "；".join(match["errors"]), "match": match}, status=400)
                                return
                            candidate["selectedModel"] = match["model"]
                    except ValueError as exc:
                        self.send_json({"ok": False, "msg": str(exc)}, status=400)
                        return
                    cfg = save_config(candidate)
                    _cleanup_orphan_slot_files(cfg)
                    _clear_slot_blocked_status_files(only_stale_for_cfg=cfg)
                else:
                    match = model_catalog.evaluate_strict_match(
                        cfg.get("selectedModel"),
                        cfg.get("gpuPool"),
                        drive_files_by_name=drive_map,
                        strict=False,
                    )
                # 开抢前置门禁（按机器判定 + 共享资源全局阻断）：统一传入账号池概况，多账号不再退回主账号余额分支
                usage_now = get_colab_usage(force=False)
                vps_now = get_vps_tunnel_status(force=False)
                auth_now = get_auth_health(session_info, usage_now)
                accounts_overview_start = get_accounts_overview(
                    cfg, force=False, default_usage=usage_now, default_cloud=session_info
                )
                running_ids_start = sorted(list_active_slot_workers().keys())
                preflight = evaluate_preflight_gate(
                    cfg, auth_now, usage_now, drive_scan, vps_now, match, resolve_endpoint_info(request_host=self._get_request_host()),
                    accounts_overview=accounts_overview_start,
                    running_slot_ids=running_ids_start,
                    slot_model_errors=slot_model_errors_start,
                    legacy_pid=get_running_process()[0],
                )
                if preflight.get("global_blocked") or not preflight.get("ready_slot_ids"):
                    blocked_skips = [
                        {
                            "slot_id": g.get("slot_id"),
                            "label": g.get("label"),
                            "status": g.get("status"),
                            "reason": (preflight["summary"] if g.get("status") == "ready" else _slot_skip_reason(g)),
                        }
                        for g in (preflight.get("slot_gates") or [])
                    ]
                    self.send_json(
                        {
                            "ok": False,
                            "msg": f"开抢前置检测未通过：{preflight['summary']}",
                            "preflight": preflight,
                            "started": [],
                            "skipped": blocked_skips,
                        },
                        status=400,
                    )
                    return
                if use_multi:
                    started_s, skipped_s, fail_status_s = launch_ready_slots(
                        cfg, preflight, request_host=self._get_request_host()
                    )
                    if not started_s:
                        self.send_json({
                            "ok": False,
                            "msg": format_skipped_text(skipped_s) or "启动失败",
                            "config": cfg,
                            "preflight": preflight,
                            "started": [],
                            "skipped": skipped_s,
                        }, status=fail_status_s)
                        return
                    msg_all = f"已启动 {len(started_s)} 台就绪机器（#{'、#'.join(str(x) for x in started_s)}）"
                    if skipped_s:
                        msg_all += f"；跳过 {len(skipped_s)} 台：" + format_skipped_text(skipped_s)
                    self.send_json({
                        "ok": True,
                        "msg": msg_all,
                        "config": cfg,
                        "preflight": preflight,
                        "started": started_s,
                        "skipped": skipped_s,
                    })
                    return
                # 二次兜底检查：调用旧单机启动前再核查一次独立槽位，防止并发或边界输入绕过 409
                active_indep_final = list_active_slot_workers()
                if active_indep_final:
                    ids_txt = "、".join(f"#{k}" for k in sorted(active_indep_final))
                    self.send_json({"ok": False, "msg": f"独立单槽机器（{ids_txt}）正在运行，请直接在「多机任务编排」单台启停或先全部停止"}, status=409)
                    return
                # 兜底防漏：旧单机启动前再核查主账号云端是否存在未纳管外部孤儿机，严守 1 账号 1 机上限
                occ_def, occ_detail_def, occ_info_def = _check_account_cloud_occupied(
                    account_pool.DEFAULT_ACCOUNT_ID, usage_snap=usage_now, cloud_snap=session_info
                )
                if occ_def and occ_info_def.get("has_orphan"):
                    self.send_json(
                        {
                            "ok": False,
                            "msg": f"Colab 主账号云端已有 {occ_info_def['count']} 台运行中机器（{occ_detail_def}），受「1 账号 1 台机器」限制不可继续新开机器；请先接管/释放该实例，或切换到其他空闲 Colab 账号",
                            "config": cfg,
                        },
                        status=409,
                    )
                    return
                ok, msg = start_window_with_config(cfg)
                self.send_json({"ok": ok, "msg": msg, "config": cfg, "preflight": preflight, "started": [1] if ok else [], "skipped": []})
                return
            finally:
                ACTIVE_OP_STATE["kind"] = ""
                DIAG_LOCK.release()

        if action == "save_and_restart":
            if not DIAG_LOCK.acquire(blocking=False):
                busy_msg = (
                    "连通性自检正在执行中，请等待自检完成后再保存并重启"
                    if ACTIVE_OP_STATE.get("kind") == "diag"
                    else "调度启动正在进行中，请稍后再试"
                )
                self.send_json({"ok": False, "msg": busy_msg})
                return
            ACTIVE_OP_STATE["kind"] = "start"
            try:
                if is_stopping():
                    self.send_json({"ok": False, "msg": "上一轮停止仍在收尾，请等待确认完成后再保存并重启"})
                    return
                active_indep_restart = list_active_slot_workers()
                if active_indep_restart:
                    ids_txt = "、".join(f"#{k}" for k in sorted(active_indep_restart))
                    self.send_json({"ok": False, "msg": f"独立单槽机器（{ids_txt}）正在运行，请直接在「多机任务编排」单台控制或先全部停止后再全局重启"}, status=409)
                    return
                external = get_external_runtime()
                if external["available"] and external["active"]:
                    self.send_json({
                        "ok": False,
                        "msg": (
                            f"宿主机调度窗口正在运行（{external['status_line'] or '进行中'}），"
                            "为防止双入口并行扣费已拦截重启；请先在宿主机执行 bash colab.sh stop"
                        ),
                    })
                    return
                cfg = load_config()
                has_custom_model = False
                patch = {}
                if "config" in data and data.get("config") is not None:
                    if not isinstance(data.get("config"), dict):
                        self.send_json({"ok": False, "msg": "config 字段必须为对象"}, status=400)
                        return
                    patch = data["config"]
                    if "machines" in patch and patch["machines"] is not None and not isinstance(patch["machines"], list):
                        self.send_json({"ok": False, "msg": "machines 字段必须为数组"}, status=400)
                        return
                    if "mode" in patch and "gpuPool" not in patch:
                        cfg.pop("gpuPool", None)
                        if "selectedModel" not in patch:
                            cfg.pop("selectedModel", None)
                    has_custom_model = "selectedModel" in patch
                    cfg.update(patch)
                slot_model_errors_restart = {}
                try:
                    candidate = normalize_config(cfg)
                    drive_scan = model_catalog.scan_drive_files(PRIVATE_DIR, force=False)
                    drive_files = drive_scan.get("files") or []
                    drive_map = {f["name"]: f for f in drive_files}
                    cand_machines = candidate.get("machines") if isinstance(candidate.get("machines"), list) else []
                    multi_restart = _uses_multi_account_or_hetero(cand_machines)
                    if multi_restart:
                        m_ok, m_errs, norm_ms = evaluate_machines_config(
                            cand_machines, drive_map, strict=True, verify_remote_hf=bool("machines" in patch),
                            allow_incomplete_draft=True, defer_model_errors=True,
                        )
                        if not m_ok:
                            self.send_json({"ok": False, "msg": "；".join(m_errs)}, status=400)
                            return
                        for nm in norm_ms:
                            if nm.get("model_errors"):
                                slot_model_errors_restart[nm["slot_id"]] = list(nm["model_errors"])
                        candidate["machines"] = [
                            {
                                "slot_id": nm["slot_id"],
                                "label": nm["label"],
                                "accountId": nm.get("accountId") or account_pool.DEFAULT_ACCOUNT_ID,
                                "gpuPool": nm["gpuPool"],
                                "selectedModel": nm["selectedModel"],
                                "keepaliveOnly": nm["keepaliveOnly"],
                                "autoCacheDrive": nm["autoCacheDrive"],
                            }
                            for nm in norm_ms
                        ]
                        candidate["targetMachines"] = len(candidate["machines"])
                        match = (norm_ms[0].get("match") if norm_ms else None) or model_catalog.evaluate_strict_match(
                            candidate.get("selectedModel"), candidate.get("gpuPool"), drive_files_by_name=drive_map, strict=False
                        )
                    else:
                        match = model_catalog.evaluate_strict_match(
                            patch.get("selectedModel") if has_custom_model else candidate.get("selectedModel"),
                            candidate.get("gpuPool"),
                            drive_files_by_name=drive_map,
                            strict=True,
                            verify_remote_hf=has_custom_model or bool(patch.get("machines")),
                            hf_token=_resolve_hf_token(),
                        )
                        if not match["valid"]:
                            self.send_json({"ok": False, "msg": "；".join(match["errors"]), "match": match}, status=400)
                            return
                        candidate["selectedModel"] = match["model"]
                except ValueError as exc:
                    self.send_json({"ok": False, "msg": str(exc)}, status=400)
                    return
                cfg = save_config(candidate)
                _cleanup_orphan_slot_files(cfg)
                _clear_slot_blocked_status_files(only_stale_for_cfg=cfg)
                pid, _ = get_running_process()
                cloud_now = get_cloud_sessions(force=False)
                usage_now = get_colab_usage(force=False)
                vps_now = get_vps_tunnel_status(force=False)
                auth_now = get_auth_health(cloud_now, usage_now)
                accounts_overview_restart = get_accounts_overview(
                    cfg, force=False, default_usage=usage_now, default_cloud=cloud_now
                )
                # 存在自家运行中的 legacy pid 时，重启会先停旧调度释放自家受控实例，
                # 因此仅排除主账号自家受控占用（外部未纳管孤儿机仍保留 cloud_managed 拦截，绝不误杀）。
                if pid:
                    accounts_overview_restart = _exclude_legacy_managed_occupation(
                        accounts_overview_restart, cfg, usage_now, cloud_now
                    )
                preflight = evaluate_preflight_gate(
                    cfg, auth_now, usage_now, drive_scan, vps_now, match, resolve_endpoint_info(request_host=self._get_request_host()),
                    accounts_overview=accounts_overview_restart,
                    running_slot_ids=[],
                    slot_model_errors=slot_model_errors_restart,
                )
                if preflight.get("global_blocked") or not preflight.get("ready_slot_ids"):
                    self.send_json(
                        {
                            "ok": False,
                            "msg": f"配置已保存，但开抢前置检测未通过：{preflight['summary']}",
                            "config": cfg,
                            "preflight": preflight,
                        },
                        status=400,
                    )
                    return
                if pid:
                    wake_paused_process(pid)
                    if PAUSE_FILE.exists():
                        PAUSE_FILE.unlink(missing_ok=True)
                    _write_explicit_stop_marker("action=save_and_restart")
                    RESUME_FILE.unlink(missing_ok=True)
                    try:
                        stop_res = subprocess.run(
                            ["bash", str(ROOT / "scripts" / "ninfer" / "daily-window.sh"), "stop"],
                            cwd=str(ROOT),
                            capture_output=True,
                            text=True,
                            timeout=90,
                        )
                    finally:
                        EXPLICIT_STOP_FILE.unlink(missing_ok=True)
                    if stop_res.returncode != 0:
                        tail = (stop_res.stdout or stop_res.stderr or "").strip().splitlines()
                        hint = tail[-1][:140] if tail else f"退出码 {stop_res.returncode}"
                        self.send_json({
                            "ok": False,
                            "msg": f"配置已保存，但停止旧调度未确认（{hint}），已中止重启避免双机并发",
                            "config": cfg,
                        })
                        return
                else:
                    session_info = get_cloud_sessions(force=True)
                    if not multi_restart and session_info["known"] and session_info["items"]:
                        names = "、".join(item["name"] for item in session_info["items"])
                        self.send_json({
                            "ok": False,
                            "msg": f"配置已保存，但云端仍有活跃机器（{names}）；请先点「停止并释放」或「重新部署」",
                            "config": cfg,
                        })
                        return
                if multi_restart:
                    started_s, skipped_s, fail_status_s = launch_ready_slots(
                        cfg, preflight, request_host=self._get_request_host()
                    )
                    if not started_s:
                        self.send_json({
                            "ok": False,
                            "msg": "配置已保存，但重启未启动任何机器：" + (format_skipped_text(skipped_s) or "启动失败"),
                            "config": cfg,
                            "preflight": preflight,
                            "started": [],
                            "skipped": skipped_s,
                        }, status=fail_status_s)
                        return
                    msg_all = f"配置已保存。已启动 {len(started_s)} 台就绪机器（#{'、#'.join(str(x) for x in started_s)}）"
                    if skipped_s:
                        msg_all += f"；跳过 {len(skipped_s)} 台：" + format_skipped_text(skipped_s)
                    self.send_json({
                        "ok": True,
                        "msg": msg_all,
                        "config": cfg,
                        "preflight": preflight,
                        "started": started_s,
                        "skipped": skipped_s,
                    })
                    return
                ok, msg = start_window_with_config(cfg)
                self.send_json({"ok": ok, "msg": f"配置已保存。{msg}", "config": cfg, "started": [1] if ok else [], "skipped": []})
                return
            finally:
                ACTIVE_OP_STATE["kind"] = ""
                DIAG_LOCK.release()

        if action == "stop":
            with STOP_LOCK:
                if is_stopping():
                    self.send_json({
                        "ok": True,
                        "stopping": True,
                        "msg": "停止和释放流程正在执行，无需重复点击",
                    })
                    return
                # 无论当前是独立保活、独立槽位还是传统调度，人工点击全局停止必须立即撤防所有独立保活自动续抢
                _disarm_all_keepalive_auto_reapply()
                session_info = get_cloud_sessions(force=pid is None)
                status_line = read_status_line()
                has_machine = session_info["known"] and bool(session_info["items"])
                active_indep = list_active_slot_workers()
                if active_indep:
                    stop_all_independent_slots()
                needs_release = (
                    pid is not None
                    or bool(active_indep)
                    or WINNER_FILE.exists()
                    or has_machine
                    or status_line.startswith("STOP_PENDING")
                )
                if not needs_release:
                    if PAUSE_FILE.exists():
                        PAUSE_FILE.unlink(missing_ok=True)
                    self.send_json({
                        "ok": True,
                        "stopping": False,
                        "msg": "当前没有运行中的调度或活跃机器",
                    })
                    return
                # 若此前处于暂停状态，先 SIGCONT 唤醒进程组，确保 daily-window.sh stop 立刻生效
                wake_paused_process(pid)
                try:
                    rm_pre = read_runtime_meta(running=bool(pid))
                    ru_pre = compute_round_usage(rm_pre, get_colab_usage(force=False), running=bool(pid))
                    if ru_pre.get("available") and ru_pre.get("consumed_cu") is not None:
                        patch_runtime_meta({"FINAL_CONSUMED_CU": f"{float(ru_pre['consumed_cu']):.2f}"})
                except Exception:
                    pass
                _clear_cu_guard_baseline()
                _write_explicit_stop_marker(f"action=stop pid={pid or '-'}")
                RESUME_FILE.unlink(missing_ok=True)
                STOPPING_FILE.write_text(
                    f"{datetime.now().isoformat(timespec='seconds')} pid={pid or '-'}",
                    encoding="utf-8",
                )
                stop_script = str(ROOT / "scripts" / "ninfer" / "daily-window.sh")
                proc = subprocess.Popen(
                    ["bash", stop_script, "stop"],
                    cwd=str(ROOT),
                    start_new_session=True,
                )
                threading.Thread(target=watch_stop_process, args=(proc,), daemon=True).start()
            if PAUSE_FILE.exists():
                PAUSE_FILE.unlink(missing_ok=True)
            self.send_json({
                "ok": True,
                "stopping": True,
                "msg": "已提交停止与释放请求，正在等待后台确认",
            })
            return

        if action == "pause":
            if not pid:
                self.send_json({"ok": False, "msg": "无正在运行的调度进程"})
                return
            PAUSE_FILE.write_text(f"PAUSED at {datetime.now().isoformat(timespec='seconds')}", encoding="utf-8")
            try:
                groups = subprocess.run(
                    ["ps", "-o", "pgid=", "-p", str(pid)],
                    text=True,
                    capture_output=True,
                    timeout=1,
                ).stdout.split()
                if groups:
                    os.killpg(int(groups[0]), signal.SIGSTOP)
            except Exception:
                try:
                    os.kill(pid, signal.SIGSTOP)
                except Exception:
                    pass
            self.send_json({"ok": True, "msg": f"已挂起调度推进 (PID: {pid})；独立保活进程不受影响"})
            return

        if action == "resume":
            if not pid:
                self.send_json({"ok": False, "msg": "无正在运行的调度进程"})
                return
            if PAUSE_FILE.exists():
                PAUSE_FILE.unlink(missing_ok=True)
            wake_paused_process(pid)
            self.send_json({"ok": True, "msg": f"已恢复调度推进 (PID: {pid})"})
            return

        if action == "redeploy":
            aid, ok_id = account_pool.parse_account_id(data.get("account_id"))
            if not ok_id:
                self.send_json({"ok": False, "msg": "无效的账号标识"}, status=400)
                return
            with OP_LOCK:
                session_info = get_account_cloud_sessions(aid, force=True)
                managed_list = [it for it in (session_info.get("items") or []) if not it.get("orphaned")]
                if not session_info["known"] or not managed_list:
                    self.send_json({"ok": False, "msg": "未检测到受控在线机器（请先在「云端已有实例」中接管该机器后再复用部署）"})
                    return
                req_sess = str(data.get("session") or "").strip()
                if req_sess:
                    if not SESSION_NAME_RE.match(req_sess):
                        self.send_json({"ok": False, "msg": "指定的会话名称格式异常"}, status=400)
                        return
                    target = next((it for it in managed_list if it.get("name") == req_sess), None)
                    if not target:
                        self.send_json({"ok": False, "msg": f"未找到受控在线会话「{req_sess}」，请先刷新实例列表"}, status=404)
                        return
                else:
                    target = managed_list[0]
                sess_name = target["name"]
                if not SESSION_NAME_RE.match(sess_name):
                    self.send_json({"ok": False, "msg": "在线会话名称格式异常"}, status=400)
                    return
                slug = _infer_gpu_slug_from_item(target)
                unified_script = ROOT / "scripts" / "ninfer" / "deploy-unified.sh"
                cfg = load_config()
                spec_path_env = ""
                # 防止并发触发多个 deploy-unified.sh 互相覆盖 /content/deploy-spec.json 或互相抢断 SSH
                redeploy_lock = PRIVATE_DIR / "redeploy.pid"
                if redeploy_lock.is_file():
                    try:
                        prev_pid = int(redeploy_lock.read_text(encoding="utf-8").strip() or "0")
                    except ValueError:
                        prev_pid = 0
                    prev_alive = False
                    if prev_pid > 1:
                        try:
                            waited, _ = os.waitpid(prev_pid, os.WNOHANG)
                            reaped = waited == prev_pid
                        except OSError:
                            reaped = False
                        if not reaped:
                            try:
                                os.kill(prev_pid, 0)
                                prev_alive = True
                            except PermissionError:
                                prev_alive = True
                            except OSError:
                                prev_alive = False
                    if prev_alive:
                        self.send_json({"ok": False, "msg": f"已有免释放部署正在执行中（PID {prev_pid}），请等待当前批次完成"}, status=409)
                        return
                try:
                    if unified_script.is_file():
                        try:
                            redeploy_drive_scan = model_catalog.scan_drive_files(PRIVATE_DIR, force=False)
                            drive_files = redeploy_drive_scan.get("files") or []
                            redeploy_cfg = dict(cfg)
                            _, eff_redeploy_cache, _ = _resolve_effective_drive_requirement(
                                cfg.get("selectedModel"),
                                cfg.get("autoCacheDrive", True),
                                _is_drive_configured(redeploy_drive_scan),
                            )
                            redeploy_cfg["autoCacheDrive"] = eff_redeploy_cache
                            spec = model_catalog.build_deploy_spec(
                                slug,
                                redeploy_cfg,
                                drive_files_by_name={f["name"]: f for f in drive_files},
                            )
                        except ValueError as exc:
                            self.send_json({"ok": False, "msg": f"当前所选模型与在线机器 {sess_name} ({slug}) 不兼容：{exc}"}, status=400)
                            return
                        PRIVATE_DIR.mkdir(parents=True, exist_ok=True)
                        fd_spec, spec_tmp = tempfile.mkstemp(prefix="deploy-spec-", suffix=".json", dir=str(PRIVATE_DIR))
                        spec_path_env = spec_tmp
                        with os.fdopen(fd_spec, "w", encoding="utf-8") as sf:
                            sf.write(json.dumps(spec, ensure_ascii=False, indent=2))
                        script = unified_script
                    else:
                        script = ROOT / "scripts" / "ninfer" / f"deploy-{slug}.sh"
                        if not script.is_file():
                            self.send_json({"ok": False, "msg": f"缺少部署脚本 deploy-{slug}.sh"})
                            return
                    env = account_pool.build_account_env(PRIVATE_DIR, aid) if aid != account_pool.DEFAULT_ACCOUNT_ID else os.environ.copy()
                    env["COLAB_ACCOUNT_ID"] = aid
                    env["DRIVE_MODELS_DIR"] = model_catalog._drive_models_dir(PRIVATE_DIR)
                    env["NINFER_SESSION"] = sess_name
                    env["NINFER_GPU_ID"] = slug
                    if spec_path_env:
                        env["NINFER_DEPLOY_SPEC"] = spec_path_env
                    LOG_DIR.mkdir(parents=True, exist_ok=True)
                    with open(LOG_DIR / "daily-window.log", "a", encoding="utf-8") as log_file:
                        log_file.write(f"{datetime.now().strftime('%Y-%m-%d %H:%M:%S')} 网页触发免释放重新部署：{sess_name} ({slug}，账号 {aid})\n")
                        log_file.flush()
                        proc = subprocess.Popen(
                            ["bash", str(script)],
                            cwd=str(ROOT),
                            env=env,
                            stdout=log_file,
                            stderr=subprocess.STDOUT,
                            start_new_session=True,
                        )
                    PRIVATE_DIR.mkdir(parents=True, exist_ok=True)
                    redeploy_lock.write_text(str(proc.pid), encoding="utf-8")
                except Exception as exc:
                    if spec_path_env:
                        Path(spec_path_env).unlink(missing_ok=True)
                    self.send_json({"ok": False, "msg": f"启动重新部署进程失败：{exc}"}, status=500)
                    return
            self.send_json({"ok": True, "msg": f"已为在线实例 {sess_name} 触发免释放重新部署，请关注日志进度"})
            return

        if action == "restart_supervise":
            aid, ok_id = account_pool.parse_account_id(data.get("account_id"))
            if not ok_id:
                self.send_json({"ok": False, "msg": "无效的账号标识"}, status=400)
                return
            session_info = get_account_cloud_sessions(aid, force=True)
            managed_list = [it for it in (session_info.get("items") or []) if not it.get("orphaned")]
            if not session_info["known"] or not managed_list:
                self.send_json({"ok": False, "msg": "未检测到受控在线机器，无法重启内核守护"})
                return
            req_sess = str(data.get("session") or "").strip()
            if req_sess:
                target = next((it for it in managed_list if it.get("name") == req_sess), None)
                if not target:
                    self.send_json({"ok": False, "msg": f"未找到受控在线会话「{req_sess}」"}, status=404)
                    return
                sess_name = target["name"]
            else:
                sess_name = managed_list[0]["name"]
            if not SESSION_NAME_RE.match(sess_name):
                self.send_json({"ok": False, "msg": "会话名称格式异常"})
                return

            proc_env_rs = account_pool.build_account_env(PRIVATE_DIR, aid) if aid != account_pool.DEFAULT_ACCOUNT_ID else None

            def _restart_worker():
                LOG_DIR.mkdir(parents=True, exist_ok=True)
                with open(LOG_DIR / "daily-window.log", "a", encoding="utf-8") as lf:
                    lf.write(f"{datetime.now().strftime('%Y-%m-%d %H:%M:%S')} 网页触发重启内核守护：{sess_name}（账号 {aid}）\n")
                    lf.flush()
                    subprocess.run(["colab", "restart-kernel", "-s", sess_name], env=proc_env_rs, stdout=lf, stderr=lf, timeout=60)
                    subprocess.Popen(
                        ["colab", "exec", "-s", sess_name, "-f", str(ROOT / "scripts" / "ninfer" / "supervise.py"), "--timeout", "86400"],
                        env=proc_env_rs,
                        stdout=lf,
                        stderr=lf,
                        start_new_session=True,
                    )

            threading.Thread(target=_restart_worker, daemon=True).start()
            self.send_json({"ok": True, "msg": f"已下发内核守护重启指令（{sess_name}），约 20~60 秒后恢复公网健康"})
            return

        if action == "adopt_orphan":
            ep = str(data.get("endpoint") or "").strip()
            aid, ok_id = account_pool.parse_account_id(data.get("account_id"))
            if not ok_id:
                self.send_json({"ok": False, "msg": "无效的账号标识"}, status=400)
                return
            start_deploy = bool(data.get("start_deploy", False))
            start_keepalive = bool(data.get("start_keepalive", False))
            result = adopt_orphan_session(ep, start_deploy=start_deploy, start_keepalive=start_keepalive, account_id=aid)
            self.send_json(result, status=200 if result.get("ok") else 400)
            return

        if action == "start_keepalive":
            aid, ok_id = account_pool.parse_account_id(data.get("account_id"))
            if not ok_id:
                self.send_json({"ok": False, "msg": "无效的账号标识"}, status=400)
                return
            req_sess = str(data.get("session") or "").strip()
            session_info = get_account_cloud_sessions(aid, force=False)
            managed_list = [it for it in (session_info.get("items") or []) if not it.get("orphaned")]
            if not req_sess and managed_list:
                req_sess = managed_list[0]["name"]
            if not req_sess or not SESSION_NAME_RE.match(req_sess):
                self.send_json({"ok": False, "msg": "未找到可开启保活的受控会话，请先接管该实例"}, status=400)
                return
            if session_info.get("known") and not any(it.get("name") == req_sess for it in managed_list):
                self.send_json({"ok": False, "msg": f"未找到受控在线会话「{req_sess}」，请先刷新实例列表"}, status=404)
                return
            ok_ka, msg_ka = start_session_keepalive(req_sess, load_config(), account_id=aid)
            self.send_json({"ok": ok_ka, "session": req_sess, "account_id": aid, "msg": msg_ka}, status=200 if ok_ka else 400)
            return

        if action == "stop_keepalive":
            aid, ok_id = account_pool.parse_account_id(data.get("account_id"))
            if not ok_id:
                self.send_json({"ok": False, "msg": "无效的账号标识"}, status=400)
                return
            req_sess = str(data.get("session") or "").strip()
            if not req_sess or not SESSION_NAME_RE.match(req_sess):
                self.send_json({"ok": False, "msg": "无效的会话名"}, status=400)
                return
            stopped = stop_session_keepalive(req_sess, account_id=aid)
            self.send_json({"ok": True, "stopped": stopped, "msg": f"已停止「{req_sess}」的保活守护" if stopped else f"「{req_sess}」当前未运行独立保活"})
            return

        if action == "start_slot":
            sid = clamp_int(data.get("slot_id"), 1, MAX_MACHINES, 0)
            cfg = load_config()
            candidate_cfg = cfg
            if isinstance(data.get("config"), dict):
                merged = dict(cfg)
                merged.update(data["config"])
                try:
                    candidate_cfg = normalize_config(merged)
                except ValueError as exc:
                    self.send_json({"ok": False, "slot_id": sid, "msg": str(exc)}, status=400)
                    return
            slot_override = data.get("slot_config") if isinstance(data.get("slot_config"), dict) else None
            try:
                ok, msg, st_code = start_independent_slot(sid, candidate_cfg, slot_override=slot_override, request_host=self._get_request_host())
            except ValueError as exc:
                self.send_json({"ok": False, "slot_id": sid, "msg": str(exc)}, status=400)
                return
            if ok and isinstance(data.get("config"), dict):
                cand_ms = candidate_cfg.get("machines") if isinstance(candidate_cfg.get("machines"), list) else []
                saved_slot_cfg = None
                if _uses_multi_account_or_hetero(cand_ms):
                    drive_files_v = _get_drive_scan(force=False, nonblocking=True).get("files") or []
                    all_ok_v, _, _ = evaluate_machines_config(cand_ms, {f["name"]: f for f in drive_files_v}, strict=False, verify_remote_hf=False)
                    if all_ok_v:
                        saved_slot_cfg = save_config(candidate_cfg)
                else:
                    saved_slot_cfg = save_config(candidate_cfg)
                if saved_slot_cfg is not None:
                    _cleanup_orphan_slot_files(saved_slot_cfg)
                    _clear_slot_blocked_status_files(only_stale_for_cfg=saved_slot_cfg)
            self.send_json({"ok": ok, "slot_id": sid, "msg": msg}, status=st_code)
            return

        if action == "start_slots":
            cfg = load_config()
            candidate_cfg = cfg
            if isinstance(data.get("config"), dict):
                merged = dict(cfg)
                merged.update(data["config"])
                try:
                    candidate_cfg = normalize_config(merged)
                except ValueError as exc:
                    self.send_json({"ok": False, "msg": str(exc)}, status=400)
                    return
            raw_ids = data.get("slot_ids")
            if isinstance(raw_ids, list) and raw_ids:
                target_ids = [clamp_int(x, 1, MAX_MACHINES, 0) for x in raw_ids]
                target_ids = [x for x in dict.fromkeys(target_ids) if x > 0]
            else:
                ms = candidate_cfg.get("machines") if isinstance(candidate_cfg.get("machines"), list) and candidate_cfg.get("machines") else [{"slot_id": 1}]
                target_ids = [int(m.get("slot_id") or (i + 1)) for i, m in enumerate(ms[:MAX_MACHINES])]
            started = []
            skipped = []
            errors = []
            for sid in target_ids:
                if get_slot_worker_pid(sid):
                    skipped.append(sid)
                    continue
                try:
                    ok, msg, _ = start_independent_slot(sid, candidate_cfg, request_host=self._get_request_host())
                except ValueError as exc:
                    ok, msg = False, str(exc)
                if ok:
                    started.append(sid)
                else:
                    errors.append(f"机器 #{sid}：{msg}")
            if started and isinstance(data.get("config"), dict):
                cand_ms = candidate_cfg.get("machines") if isinstance(candidate_cfg.get("machines"), list) else []
                saved_slots_cfg = None
                if _uses_multi_account_or_hetero(cand_ms):
                    drive_files_v = _get_drive_scan(force=False, nonblocking=True).get("files") or []
                    all_ok_v, _, _ = evaluate_machines_config(cand_ms, {f["name"]: f for f in drive_files_v}, strict=False, verify_remote_hf=False)
                    if all_ok_v:
                        saved_slots_cfg = save_config(candidate_cfg)
                else:
                    saved_slots_cfg = save_config(candidate_cfg)
                if saved_slots_cfg is not None:
                    _cleanup_orphan_slot_files(saved_slots_cfg)
                    _clear_slot_blocked_status_files(only_stale_for_cfg=saved_slots_cfg)
            if not started and errors:
                self.send_json({"ok": False, "started": started, "skipped": skipped, "errors": errors, "msg": "；".join(errors)}, status=400)
                return
            summary_parts = []
            if started:
                summary_parts.append(f"已同时启动 {len(started)} 台机器（#{'、#'.join(str(x) for x in started)}）")
            if skipped:
                summary_parts.append(f"已略过运行中的 #{'、#'.join(str(x) for x in skipped)}")
            if errors:
                summary_parts.append(f"部分未启动：{'；'.join(errors)}")
            self.send_json({
                "ok": True,
                "started": started,
                "skipped": skipped,
                "errors": errors,
                "msg": "；".join(summary_parts) or "所有目标机器均已在运行中",
            })
            return

        if action == "stop_slot":
            sid = clamp_int(data.get("slot_id"), 1, MAX_MACHINES, 0)
            result = stop_independent_slot(sid)
            self.send_json(result, status=200 if result.get("ok") else 400)
            return

        if action == "restart_slot":
            sid = clamp_int(data.get("slot_id"), 1, MAX_MACHINES, 0)
            patch = data.get("config") if isinstance(data.get("config"), dict) else None
            slot_override = data.get("slot_config") if isinstance(data.get("slot_config"), dict) else None
            try:
                if sid <= 0:
                    raise ValueError(f"无效的机器槽位编号（仅支持 1~{MAX_MACHINES}）")
                previous = load_config()
                candidate_cfg = normalize_config({**previous, **patch}) if patch is not None else previous
                slot_override = _resolve_restart_models(
                    sid, candidate_cfg, slot_override, validate_config=patch is not None,
                )
                if patch is not None:
                    # HF 查询不占用配置锁。保存前确认未发生并发修改，避免覆盖其他请求。
                    with _CONFIG_LOCK:
                        if load_config() != previous:
                            self.send_json({"ok": False, "slot_id": sid, "msg": "配置已变更，请刷新后重试"}, status=409)
                            return
                        candidate_cfg = save_config(candidate_cfg)
                    # 严守 SLOT_OP_LOCK -> _CONFIG_LOCK 锁序，释放配置锁后清理。
                    _cleanup_orphan_slot_files(candidate_cfg)
                    _clear_slot_blocked_status_files(only_stale_for_cfg=candidate_cfg)
                ok_rs, msg_rs, st_rs = restart_independent_slot(
                    sid, candidate_cfg, slot_override=slot_override, request_host=self._get_request_host(),
                )
            except ValueError as exc:
                ok_rs, msg_rs, st_rs = False, str(exc), 400
            self.send_json({"ok": ok_rs, "slot_id": sid, "msg": msg_rs}, status=st_rs)
            return

        if action == "defer_orphan":
            aid, ok_aid = _parse_optional_account_id(data)
            if not ok_aid:
                self.send_json({"ok": False, "msg": "无效的账号标识（account_id 必须为合法字符串）"}, status=400)
                return
            ep = data.get("endpoint") or ""
            def_flag, ok_df = _parse_bool_param(data, "deferred", True)
            if not ok_df:
                self.send_json({"ok": False, "msg": "deferred 参数必须为布尔值"}, status=400)
                return
            res = set_deferred_orphan(aid, ep, deferred=def_flag)
            self.send_json(res, status=200 if res.get("ok") else 400)
            return

        if action in ("pause_slot", "resume_slot"):
            sid = clamp_int(data.get("slot_id"), 1, MAX_MACHINES, 0)
            result = pause_independent_slot(sid, paused=(action == "pause_slot"))
            self.send_json(result, status=200 if result.get("ok") else 400)
            return

        if action == "stop_instance":
            sess = str(data.get("session") or "").strip()
            ep = str(data.get("endpoint") or "").strip()
            aid = str(data.get("account_id") or "default").strip() or "default"
            result = stop_single_instance(session_name=sess, endpoint=ep, account_id=aid)
            self.send_json(result, status=200 if result.get("ok") else 400)
            return

        if action == "stop_orphan":
            ep = str(data.get("endpoint") or "").strip()
            aid = str(data.get("account_id") or "default").strip() or "default"
            result = stop_orphan_session(ep, account_id=aid)
            self.send_json(result, status=200 if result.get("ok") else 400)
            return

        if action == "test_inference":
            req_model = str(data.get("model") or "").strip()
            result = run_inference_selftest(requested_model=req_model)
            self.send_json(result)
            return

        if action == "diag_connectivity":
            target = str(data.get("target") or "cpu").lower()
            aid, ok_aid = _parse_optional_account_id(data)
            if not ok_aid:
                self.send_json({"ok": False, "msg": "无效的账号标识（account_id 必须为合法字符串）"}, status=400)
                return
            result = run_connectivity_diag(target=target, account_id=aid)
            self.send_json(result)
            return

        if action == "refresh_probes":
            fetch_status_probes(force=True)
            for _a in account_pool.list_accounts(PRIVATE_DIR):
                if _a["id"] != account_pool.DEFAULT_ACCOUNT_ID:
                    _invalidate_account_probe_cache(_a["id"])
            self.send_json({"ok": True, "msg": "已强制刷新全部账号会话、余额、VPS 隧道与公网健康探针"})
            return

        if action == "dismiss_cu_guard":
            self.send_json(dismiss_cu_guard_alert())
            return

        if action == "test_webhook":
            cfg = load_config()
            url_override = str(data.get("webhookUrl") or cfg.get("webhookUrl") or "").strip()
            ok_wh, wh_err = validate_webhook_url(url_override, resolve_dns=True)
            if not ok_wh:
                self.send_json({"ok": False, "msg": wh_err})
                return
            send_webhook_async(url_override, "测试通知", "这是一条来自 Colab 自动化控制台的连通性测试消息。")
            self.send_json({"ok": True, "msg": "已发送测试通知，请在目标端查收"})
            return

        self.send_json({"ok": False, "msg": f"未知操作: {action}"})

    def handle_api_drive_oauth_callback(self, query):
        """本机浏览器 Google Drive OAuth 回调：验证 state 后自动落盘并展示简洁中文结果页。"""
        parsed = urllib.parse.parse_qs(query)
        err = (parsed.get("error", [""])[0] or "").strip()
        state_id = (parsed.get("state", [""])[0] or "").strip()
        code = (parsed.get("code", [""])[0] or "").strip()
        if err:
            ok, msg = False, f"Google 授权已取消或被拒绝（{err}）"
        else:
            res = setup_drive_oauth_exchange(state_id, code)
            ok, msg = bool(res.get("ok")), str(res.get("msg") or "")
        safe_msg = (
            msg.replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
            .replace('"', "&quot;")
        )
        title = "Google Drive 授权成功" if ok else "Google Drive 授权未完成"
        badge_bg = "#16a34a" if ok else "#dc2626"
        html_body = (
            "<!doctype html><html lang='zh-CN'><head><meta charset='utf-8'>"
            f"<title>{title}</title>"
            "<style>body{font-family:-apple-system,BlinkMacSystemFont,'PingFang SC',sans-serif;background:#0f172a;color:#e2e8f0;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;}"
            ".card{background:#1e293b;border:1px solid #334155;border-radius:14px;padding:28px 32px;max-width:460px;box-shadow:0 20px 50px rgba(0,0,0,.35);}"
            f".badge{{display:inline-block;background:{badge_bg};color:#fff;padding:4px 10px;border-radius:999px;font-size:12px;font-weight:700;margin-bottom:12px;}}"
            "h1{font-size:18px;margin:0 0 10px;}p{font-size:14px;line-height:1.6;color:#cbd5e1;margin:0 0 18px;}"
            "button{background:#2563eb;color:#fff;border:0;border-radius:8px;padding:9px 16px;font-size:13px;font-weight:600;cursor:pointer;}</style></head>"
            f"<body><div class='card'><div class='badge'>{'✓ 已完成' if ok else '✗ 失败'}</div>"
            f"<h1>{title}</h1><p>{safe_msg}</p>"
            "<button onclick='window.close()'>关闭本页并返回控制台</button></div></body></html>"
        ).encode("utf-8")
        self._send_encoded_bytes(html_body, "text/html; charset=utf-8", status=200 if ok else 400, cache_control="no-store")

    def handle_api_catalog(self, query):
        parsed = urllib.parse.parse_qs(query)
        force = (parsed.get("force", ["0"])[0] or "0") == "1"
        drive = _build_drive_catalog(force=force, nonblocking=not force)
        cfg = load_config()
        match = model_catalog.evaluate_strict_match(
            cfg.get("selectedModel"),
            cfg.get("gpuPool"),
            drive_files_by_name=drive["files_by_name"],
        )
        recommended_models = model_catalog.recommend_models_for_gpus(
            cfg.get("gpuPool"),
            drive["models"],
        )
        self.send_json({
            "ok": True,
            "gpus": model_catalog.GPU_CATALOG,
            "modality_meta": model_catalog.MODALITY_META,
            "hf_token_configured": bool(_resolve_hf_token()),
            "drive": {
                "available": drive["available"],
                "stale": bool(drive.get("stale")),
                "refreshing": bool(drive.get("refreshing")),
                "drive_dir": drive.get("drive_dir") or model_catalog._drive_models_dir(PRIVATE_DIR),
                "checked_at": drive["checked_at"],
                "error": drive["error"],
                "quota": drive.get("quota") or {"known": False},
                "files": drive["files"],
                "runtimes": drive["runtimes"],
                "models": drive["models"],
            },
            "current_match": match,
            "recommended_models": recommended_models,
        })

    def handle_api_drive_models(self, query):
        parsed = urllib.parse.parse_qs(query)
        force = (parsed.get("force", ["0"])[0] or "0") == "1"
        drive = _build_drive_catalog(force=force, nonblocking=not force)
        self.send_json({
            "ok": True,
            "available": drive["available"],
            "stale": bool(drive.get("stale")),
            "refreshing": bool(drive.get("refreshing")),
            "checked_at": drive["checked_at"],
            "error": drive["error"],
            "quota": drive.get("quota") or {"known": False},
            "files": drive["files"],
            "runtimes": drive["runtimes"],
            "models": drive["models"],
        })

    def handle_api_hf_search(self, query):
        parsed = urllib.parse.parse_qs(query)
        q = (parsed.get("q", [""])[0] or "").strip()
        fmt = (parsed.get("format", ["all"])[0] or "all").lower()
        modality = (parsed.get("modality", ["all"])[0] or "all").strip().lower()
        limit = clamp_int((parsed.get("limit") or [15])[0], 1, 30, 15)
        drive_files = _get_drive_scan(force=False, nonblocking=True).get("files") or []
        drive_map = {f["name"]: f for f in drive_files}
        hf_token = _resolve_hf_token()
        res = model_catalog.search_hf_models(
            q,
            fmt=fmt,
            limit=limit,
            drive_files_by_name=drive_map,
            modality=modality,
            hf_token=hf_token,
        )
        res["hf_token_configured"] = bool(hf_token)
        self.send_json(res)

    def handle_api_hf_files(self, query):
        parsed = urllib.parse.parse_qs(query)
        repo = (parsed.get("repo", [""])[0] or "").strip()
        drive_files = _get_drive_scan(force=False, nonblocking=True).get("files") or []
        drive_map = {f["name"]: f for f in drive_files}
        hf_token = _resolve_hf_token()
        res = model_catalog.list_hf_model_files(repo, drive_files_by_name=drive_map, hf_token=hf_token)
        res["hf_token_configured"] = bool(hf_token)
        self.send_json(res)

    def handle_api_match_preview(self, data):
        cfg = load_config()
        drive = _build_drive_catalog(force=False, nonblocking=True)
        selected_model = data.get("selectedModel") if isinstance(data.get("selectedModel"), dict) else cfg.get("selectedModel")
        gpu_pool = data.get("gpuPool") if isinstance(data.get("gpuPool"), list) else cfg.get("gpuPool")
        try:
            match = model_catalog.evaluate_strict_match(
                selected_model,
                gpu_pool,
                drive_files_by_name=drive["files_by_name"],
                strict=selected_model is not None,
            )
        except ValueError as exc:
            self.send_json({"ok": False, "msg": str(exc)}, status=400)
            return
        recommended_models = model_catalog.recommend_models_for_gpus(
            match["gpu_pool"],
            drive["models"],
        )
        self.send_json({
            "ok": True,
            "match": match,
            "recommended_models": recommended_models,
        })

    def _parse_history_query_filters(self, query):
        parsed = urllib.parse.parse_qs(query or "")
        slot_raw = str((parsed.get("slot_id") or [""])[0] or "").strip()
        if slot_raw and slot_raw.lower() != "all":
            if not re.match(r"^\d+$", slot_raw) or not (1 <= int(slot_raw) <= MAX_MACHINES):
                return None, f"无效的机器槽位编号：{slot_raw}"
        gpu_raw = str((parsed.get("gpu") or [""])[0] or "").strip().lower()
        if gpu_raw and gpu_raw != "all" and not re.match(r"^[a-z0-9_-]{1,24}$", gpu_raw):
            return None, f"无效的机型筛选参数：{gpu_raw}"
        status_raw = str((parsed.get("status") or [""])[0] or "").strip().lower()
        if status_raw and status_raw != "all" and status_raw not in timing_history.ALL_STATUSES:
            return None, f"无效的状态筛选参数：{status_raw}"
        model_raw = str((parsed.get("model") or [""])[0] or "").strip()[:120]
        days_raw = str((parsed.get("days") or [""])[0] or "").strip()
        limit_raw = str((parsed.get("limit") or ["50"])[0] or "50").strip()
        offset_raw = str((parsed.get("offset") or ["0"])[0] or "0").strip()
        return {
            "slot_id": slot_raw or "all",
            "gpu": gpu_raw or "all",
            "status": status_raw or "all",
            "model": model_raw,
            "days": days_raw,
            "limit": clamp_int(limit_raw, 1, 200, 50),
            "offset": clamp_int(offset_raw, 0, 100000, 0),
        }, ""

    def handle_api_history_runs(self, query):
        filters, err = self._parse_history_query_filters(query)
        if err:
            self.send_json({"ok": False, "msg": err}, status=400)
            return
        cfg = load_config()
        ret_cfg = timing_history.normalize_retention_config(cfg.get("historyRetention"))
        try:
            data = timing_history.query_history_runs(
                filters,
                db_path=timing_history.get_db_path(PRIVATE_DIR),
                retention_cfg=ret_cfg,
            )
            self.send_json({"ok": True, **data})
        except Exception as exc:
            self.send_json({"ok": False, "msg": f"历史存储读取失败：{redact_secrets(str(exc))[:160]}"}, status=503)

    def handle_api_history_export(self, query):
        filters, err = self._parse_history_query_filters(query)
        if err:
            self.send_json({"ok": False, "msg": err}, status=400)
            return
        cfg = load_config()
        ret_cfg = timing_history.normalize_retention_config(cfg.get("historyRetention"))
        try:
            payload = timing_history.export_history_runs(
                filters,
                db_path=timing_history.get_db_path(PRIVATE_DIR),
                retention_cfg=ret_cfg,
            )
            raw = json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8")
            self.send_response(200)
            self.send_security_headers()
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Disposition", 'attachment; filename="colab-acquire-history.json"')
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
        except Exception as exc:
            self.send_json({"ok": False, "msg": f"导出失败：{redact_secrets(str(exc))[:160]}"}, status=503)

    @staticmethod
    def _parse_strict_bool(val, default=False):
        if isinstance(val, bool):
            return val
        if isinstance(val, (int, float)) and val in (0, 1):
            return bool(val)
        if isinstance(val, str):
            low = val.strip().lower()
            if low in ("1", "true", "yes", "on"):
                return True
            if low in ("0", "false", "no", "off", ""):
                return False
        return bool(default)

    def handle_api_history_retention(self, data):
        raw_days = data.get("retentionDays", data.get("retention_days"))
        raw_max = data.get("maxRecords", data.get("max_records"))
        raw_auto = data.get("autoPrune", data.get("auto_prune", True))
        try:
            if raw_days is not None:
                if isinstance(raw_days, bool):
                    raise ValueError("bool not allowed")
                d_val = int(raw_days)
                if not (timing_history.MIN_RETENTION_DAYS <= d_val <= timing_history.MAX_RETENTION_DAYS):
                    self.send_json(
                        {"ok": False, "msg": f"保留天数须在 {timing_history.MIN_RETENTION_DAYS}..{timing_history.MAX_RETENTION_DAYS} 之间"},
                        status=400,
                    )
                    return
            if raw_max is not None:
                if isinstance(raw_max, bool):
                    raise ValueError("bool not allowed")
                m_val = int(raw_max)
                if not (timing_history.MIN_MAX_RECORDS <= m_val <= timing_history.MAX_MAX_RECORDS):
                    self.send_json(
                        {"ok": False, "msg": f"最大条数须在 {timing_history.MIN_MAX_RECORDS}..{timing_history.MAX_MAX_RECORDS} 之间"},
                        status=400,
                    )
                    return
        except (TypeError, ValueError):
            self.send_json({"ok": False, "msg": "保留天数与最大条数必须为整数"}, status=400)
            return

        cfg = load_config()
        cur = timing_history.normalize_retention_config(cfg.get("historyRetention"))
        merged = timing_history.normalize_retention_config({
            "retentionDays": cur["retentionDays"] if raw_days is None else int(raw_days),
            "maxRecords": cur["maxRecords"] if raw_max is None else int(raw_max),
            "autoPrune": self._parse_strict_bool(raw_auto, default=True),
        })
        cfg["historyRetention"] = merged
        saved = save_config(cfg)
        prune_res = None
        if merged["autoPrune"]:
            try:
                prune_res = timing_history.prune_history(
                    mode="expired",
                    retention_cfg=merged,
                    dry_run=False,
                    db_path=timing_history.get_db_path(PRIVATE_DIR),
                )
            except Exception as exc:
                self.send_json({
                    "ok": True,
                    "retention": saved["historyRetention"],
                    "prune": None,
                    "msg": f"保留策略已保存（即时清理暂被跳过：{redact_secrets(str(exc))[:120]}）",
                })
                return
        self.send_json({
            "ok": True,
            "retention": saved["historyRetention"],
            "prune": prune_res,
            "msg": "历史保留策略已保存",
        })

    def handle_api_history_prune(self, data):
        mode = str(data.get("mode") or "expired").strip().lower()
        run_id = str(data.get("run_id") or "").strip()
        if run_id and not data.get("mode"):
            mode = "single"
        if mode not in ("expired", "all", "single"):
            self.send_json({"ok": False, "msg": f"不支持的清理模式：{mode}"}, status=400)
            return
        if mode == "single" and not re.match(r"^[A-Za-z0-9_.:-]{3,96}$", run_id):
            self.send_json({"ok": False, "msg": "缺少或无效的 run_id"}, status=400)
            return
        dry_run = self._parse_strict_bool(data.get("dry_run", False), default=False)
        cfg = load_config()
        ret_cfg = timing_history.normalize_retention_config(cfg.get("historyRetention"))
        try:
            res = timing_history.prune_history(
                mode=mode,
                retention_cfg=ret_cfg,
                run_id=run_id,
                dry_run=dry_run,
                db_path=timing_history.get_db_path(PRIVATE_DIR),
            )
        except Exception as exc:
            self.send_json({"ok": False, "msg": f"清理历史失败：{redact_secrets(str(exc))[:160]}"}, status=503)
            return
        if res.get("protected_active"):
            self.send_json({**res, "ok": False, "msg": "该记录正在运行或在线中，受保护不可删除"}, status=409)
            return
        self.send_json({
            **res,
            "msg": (f"预演完成：预计清理 {res['matched']} 条终态记录" if dry_run else f"清理完成：已删除 {res['deleted']} 条终态记录"),
        })

    def _parse_usage_query_filters(self, query):
        parsed = urllib.parse.parse_qs(query or "")
        range_raw = str((parsed.get("range") or ["round"])[0] or "round").strip().lower()
        if range_raw not in ("round", "today", "7d", "30d", "all"):
            return None, f"无效的时间范围参数：{range_raw}"
        slot_raw = str((parsed.get("slot") or ["all"])[0] or "all").strip().lower()
        slot_val = None
        if slot_raw not in ("", "all"):
            try:
                sid = int(slot_raw)
                if not (1 <= sid <= MAX_MACHINES):
                    raise ValueError("out of range")
                slot_val = sid
            except ValueError:
                return None, f"无效的机器筛选参数：{slot_raw}"
        proto_raw = str((parsed.get("protocol") or ["all"])[0] or "all").strip().lower()
        if proto_raw not in ("", "all", "messages", "chat", "responses", "media", "other"):
            return None, f"无效的协议筛选参数：{proto_raw}"
        proto_val = None if proto_raw in ("", "all") else proto_raw
        model_raw = str((parsed.get("model") or [""])[0] or "").strip()[:180]
        fmt_raw = str((parsed.get("format") or ["json"])[0] or "json").strip().lower()
        if fmt_raw not in ("json", "csv"):
            return None, f"无效的导出格式：{fmt_raw}"
        gran_raw = str((parsed.get("granularity") or ["auto"])[0] or "auto").strip().lower()
        if gran_raw not in ("auto", "hour", "day"):
            return None, f"无效的时间粒度参数：{gran_raw}"
        status_raw = str((parsed.get("status") or ["all"])[0] or "all").strip().lower()
        if status_raw not in ("all", "ok", "error", "cache_hit", "cache_miss", "fallback", "abort", "affinity_miss"):
            return None, f"无效的状态筛选参数：{status_raw}"
        sort_raw = str((parsed.get("sort") or ["ts_desc"])[0] or "ts_desc").strip().lower()
        if sort_raw not in ("ts_desc", "ts_asc", "tokens_desc", "tokens_asc", "hit_desc", "hit_asc", "ttft_desc", "ttft_asc", "tps_desc", "tps_asc"):
            return None, f"无效的排序参数：{sort_raw}"
        q_raw = str((parsed.get("q") or [""])[0] or "").strip()[:120]
        limit_raw = str((parsed.get("limit") or ["50"])[0] or "50").strip()
        offset_raw = str((parsed.get("offset") or ["0"])[0] or "0").strip()
        return {
            "range": range_raw,
            "slot_id": slot_val,
            "model_id": model_raw or None,
            "protocol": proto_val,
            "format": fmt_raw,
            "granularity": gran_raw,
            "status": status_raw,
            "sort": sort_raw,
            "q": q_raw or None,
            "limit": clamp_int(limit_raw, 1, 200, 50),
            "offset": clamp_int(offset_raw, 0, 100000, 0),
        }, ""

    def _resolve_usage_round_context(self, range_key):
        active_rids = _collect_active_usage_run_ids() if range_key == "round" else None
        round_cu = None
        if range_key == "round":
            try:
                pid_val = get_running_process()[0]
                active_workers = list_active_slot_workers()
                usage = get_colab_usage(force=False)
                if active_workers and not pid_val:
                    # 独立槽位模式与 /api/status 口径对齐：按默认账号活跃槽位实际占用时长估算，绝不借用旧 daily-window.meta
                    now_ep = int(time.time())
                    indep_billable_sec = 0
                    for sid in sorted(active_workers.keys()):
                        st_path = PRIVATE_DIR / f"slot-{sid}.status.json"
                        if not st_path.is_file():
                            continue
                        try:
                            sdata = json.loads(st_path.read_text(encoding="utf-8"))
                        except Exception:
                            continue
                        if not isinstance(sdata, dict):
                            continue
                        if str(sdata.get("state") or "") not in ("online", "deploying"):
                            continue
                        if account_pool.normalize_account_id(sdata.get("account_id")) != account_pool.DEFAULT_ACCOUNT_ID:
                            continue
                        sl_since = (
                            clamp_int(sdata.get("acquired_at"), 0, 2**31 - 1, 0)
                            or clamp_int(sdata.get("online_since"), 0, 2**31 - 1, 0)
                        )
                        if sl_since > 0:
                            indep_billable_sec += max(0, now_ep - sl_since)
                    ru = compute_round_usage({"used_seconds": indep_billable_sec} if indep_billable_sec > 0 else None, usage, running=True)
                else:
                    rm = read_runtime_meta(running=bool(pid_val))
                    ru = compute_round_usage(rm, usage, running=bool(pid_val))
                round_cu = _resolve_current_round_cu(ru)
            except Exception:
                round_cu = None
        return (active_rids if active_rids else None), round_cu

    def handle_api_usage_summary(self, query):
        filters, err = self._parse_usage_query_filters(query)
        if err:
            self.send_json({"ok": False, "msg": err}, status=400)
            return
        try:
            _sync_all_keepalive_usage_snapshots()
        except Exception:
            pass
        active_rids, round_cu = self._resolve_usage_round_context(filters["range"])
        try:
            data = token_usage.query_usage_summary(
                range_key=filters["range"],
                slot_id=filters["slot_id"],
                model_id=filters["model_id"],
                protocol=filters["protocol"],
                active_run_ids=active_rids,
                round_cu=round_cu,
                granularity=filters["granularity"],
                db_path=timing_history.get_db_path(PRIVATE_DIR),
            )
            with _MODEL_GATEWAY_LOCK:
                gw = _MODEL_GATEWAY
            if gw is not None and hasattr(gw, "snapshot_usage_summary"):
                try:
                    live = gw.snapshot_usage_summary() or {}
                    data.setdefault("totals", {})["in_flight"] = int(live.get("in_flight_total") or 0)
                    live_by_slot = live.get("by_slot") if isinstance(live.get("by_slot"), dict) else {}
                    for item in (data.get("by_slot") or []):
                        if isinstance(item, dict):
                            sk = str(item.get("slot_id") or "")
                            item["in_flight"] = int((live_by_slot.get(sk) or {}).get("in_flight") or 0)
                except Exception:
                    pass
            data["remote_sync"] = _decorate_remote_sync_status(data.get("remote_sync"))
            self.send_json({"ok": True, **data})
        except Exception as exc:
            self.send_json({"ok": False, "msg": f"Token 用量汇总读取失败：{redact_secrets(str(exc))[:160]}"}, status=503)

    def handle_api_usage_events(self, query):
        filters, err = self._parse_usage_query_filters(query)
        if err:
            self.send_json({"ok": False, "msg": err}, status=400)
            return
        try:
            _sync_all_keepalive_usage_snapshots()
        except Exception:
            pass
        active_rids, _ = self._resolve_usage_round_context(filters["range"])
        try:
            data = token_usage.query_usage_events(
                range_key=filters["range"],
                slot_id=filters["slot_id"],
                model_id=filters["model_id"],
                protocol=filters["protocol"],
                active_run_ids=active_rids,
                q=filters["q"],
                status_filter=filters["status"],
                sort_by=filters["sort"],
                limit=filters["limit"],
                offset=filters["offset"],
                db_path=timing_history.get_db_path(PRIVATE_DIR),
            )
            self.send_json({"ok": True, **data})
        except Exception as exc:
            self.send_json({"ok": False, "msg": f"Token 请求流水读取失败：{redact_secrets(str(exc))[:160]}"}, status=503)

    def handle_api_usage_export(self, query):
        filters, err = self._parse_usage_query_filters(query)
        if err:
            self.send_json({"ok": False, "msg": err}, status=400)
            return
        try:
            _sync_all_keepalive_usage_snapshots()
        except Exception:
            pass
        active_rids, _ = self._resolve_usage_round_context(filters["range"])
        try:
            ctype, raw = token_usage.export_usage_data(
                fmt=filters["format"],
                range_key=filters["range"],
                slot_id=filters["slot_id"],
                model_id=filters["model_id"],
                protocol=filters["protocol"],
                active_run_ids=active_rids,
                db_path=timing_history.get_db_path(PRIVATE_DIR),
            )
            ext = "csv" if filters["format"] == "csv" else "json"
            self.send_response(200)
            self.send_security_headers()
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Disposition", f'attachment; filename="colab-token-usage.{ext}"')
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
        except Exception as exc:
            self.send_json({"ok": False, "msg": f"导出 Token 用量失败：{redact_secrets(str(exc))[:160]}"}, status=503)

    def handle_api_usage_prune(self, data):
        mode = str(data.get("mode") or "expired").strip().lower()
        if mode not in ("expired", "all"):
            self.send_json({"ok": False, "msg": f"不支持的用量清理模式：{mode}"}, status=400)
            return
        dry_run = self._parse_strict_bool(data.get("dry_run", True), default=True)
        keep_rollups = self._parse_strict_bool(data.get("keep_rollups", True), default=True)
        cfg = load_config()
        ret_cfg = _build_token_usage_retention_cfg(cfg)
        try:
            res = token_usage.prune_usage_events(
                mode=mode,
                retention_cfg=ret_cfg,
                dry_run=dry_run,
                keep_rollups=keep_rollups,
                db_path=timing_history.get_db_path(PRIVATE_DIR),
            )
        except Exception as exc:
            self.send_json({"ok": False, "msg": f"清理 Token 明细失败：{redact_secrets(str(exc))[:160]}"}, status=503)
            return
        self.send_json({
            **res,
            "msg": (
                f"预演完成：预计清理 {res['matched']} 条明细（约 {max(0, int(res.get('estimated_freed_bytes') or 0)) // 1024} KB）"
                if dry_run
                else f"清理完成：已删除 {res['deleted']} 条明细"
            ),
        })

    def handle_api_usage_sync_remote(self, data):
        """手动无损重载旧版保活脚本，并对 VPS+FRP 在线实例并发同步/无感热升远端 compat_proxy.py（绝不重启推理引擎）。"""
        if not _is_vps_frp_mode():
            self.send_json({
                "ok": True,
                "reloaded_keepalives": [],
                "upgraded": 0,
                "synced": 0,
                "skipped": 0,
                "failed": 0,
                "results": [],
                "msg": "当前为本机/同域名直连转发模式，AI 用量由本地统一网关实时采集，无需同步远端代理",
            })
            return
        try:
            self.connection.settimeout(120.0)
        except OSError:
            pass
        force_reload = bool(isinstance(data, dict) and data.get("force_reload_keepalive", False))
        reloaded = _reload_stale_keepalives_after_restart(force_all=force_reload)
        online_sessions = _collect_online_non_keepalive_sessions()
        results = []
        upgraded = 0
        synced = 0
        skipped = 0
        failed = 0
        if len(online_sessions) == 1:
            aid, sess, _meta = online_sessions[0]
            results.append(_sync_or_upgrade_remote_compat_proxy(sess, account_id=aid, force=True, allow_upgrade=True))
        elif len(online_sessions) > 1:
            with ThreadPoolExecutor(max_workers=min(MAX_MACHINES, len(online_sessions)), thread_name_prefix="usage-sync") as pool:
                futs = [
                    pool.submit(_sync_or_upgrade_remote_compat_proxy, sess, account_id=aid, force=True, allow_upgrade=True)
                    for aid, sess, _meta in online_sessions
                ]
                for fut in futs:
                    try:
                        results.append(fut.result())
                    except Exception as exc:
                        results.append({"ok": False, "action": "error", "msg": f"并发同步异常：{redact_secrets(str(exc))[:120]}"})
        for r in results:
            if r.get("ok"):
                act = r.get("action")
                if act == "upgraded":
                    upgraded += 1
                elif act == "skipped_no_proxy":
                    skipped += 1
                else:
                    synced += 1
            else:
                failed += 1
        if not online_sessions:
            msg = (
                f"已重载 {len(reloaded)} 个旧版保活进程；当前暂无在线模型实例需要同步远端代理"
                if reloaded
                else "当前暂无在线模型实例，发起推理请求后将自动记录 AI 用量"
            )
            self.send_json({
                "ok": True,
                "reloaded_keepalives": reloaded,
                "upgraded": 0,
                "synced": 0,
                "skipped": 0,
                "failed": 0,
                "results": results,
                "msg": msg,
            })
            return
        parts = []
        if reloaded:
            parts.append(f"重载 {len(reloaded)} 个旧版保活")
        if upgraded:
            parts.append(f"无感热升 {upgraded} 台远端统计代理")
        if synced:
            parts.append(f"立即同步 {synced} 台用量快照")
        if skipped:
            parts.append(f"跳过 {skipped} 台非代理引擎")
        if failed:
            parts.append(f"{failed} 台未就绪")
        summary_msg = "；".join(parts) if parts else "远端同步完成"
        if upgraded > 0:
            summary_msg += "（推理引擎未中断，后续公网请求将实时入账）"
        self.send_json({
            "ok": failed == 0 or (upgraded + synced + skipped) > 0,
            "reloaded_keepalives": reloaded,
            "upgraded": upgraded,
            "synced": synced,
            "skipped": skipped,
            "failed": failed,
            "results": results,
            "msg": summary_msg,
        })

    def handle_api_model_upgrade(self, data):
        cfg = load_config()
        drive = _build_drive_catalog(force=False, nonblocking=True)
        selected_model = data.get("selectedModel") if isinstance(data.get("selectedModel"), dict) else cfg.get("selectedModel")
        gpu_pool = data.get("gpuPool") if isinstance(data.get("gpuPool"), list) else cfg.get("gpuPool")
        hf_token = _resolve_hf_token()
        try:
            res = model_catalog.upgrade_legacy_selected_model(
                selected_model,
                drive_files_by_name=drive["files_by_name"],
                hf_token=hf_token,
            )
        except ValueError as exc:
            self.send_json({"ok": False, "msg": str(exc)}, status=400)
            return
        if not res.get("ok"):
            self.send_json(res, status=400)
            return
        upgraded_model = res["model"]
        try:
            match = model_catalog.evaluate_strict_match(
                upgraded_model,
                gpu_pool,
                drive_files_by_name=drive["files_by_name"],
                strict=True,
            )
        except ValueError as exc:
            self.send_json({"ok": False, "msg": str(exc)}, status=400)
            return
        self.send_json({
            "ok": True,
            "upgraded": bool(res.get("upgraded")),
            "msg": res.get("msg") or "",
            "model": upgraded_model,
            "match": match,
        })

    def handle_api_remote_logs(self, query):
        parsed = urllib.parse.parse_qs(query)
        kind = (parsed.get("kind", ["deploy"])[0] or "deploy").lower()
        session_name = (parsed.get("session", [""])[0] or "").strip()
        aid, ok_id = account_pool.parse_account_id((parsed.get("account_id", [""])[0] or "").strip())
        if not ok_id:
            self.send_json({"ok": False, "msg": "无效的账号标识"}, status=400)
            return
        if not session_name:
            cloud = get_account_cloud_sessions(aid)
            managed_list = [it for it in (cloud.get("items") or []) if not it.get("orphaned")]
            if cloud["known"] and managed_list:
                session_name = managed_list[0]["name"]
        if not session_name:
            self.send_json({"ok": False, "msg": "当前无在线 Colab 实例，暂无远端日志"})
            return
        ok, content, err = fetch_remote_logs(session_name, kind, account_id=aid)
        self.send_json({
            "ok": ok,
            "session": session_name,
            "kind": kind,
            "content": content,
            "msg": err if not ok else "已拉取远端日志",
            "fetched_at": datetime.now().strftime("%H:%M:%S"),
        })

    def handle_api_status(self):
        pid, is_paused = get_running_process()
        active_slot_workers = list_active_slot_workers()
        has_indep_running = bool(active_slot_workers)
        effective_running = bool(pid) or has_indep_running
        cfg = load_config()
        status_line = read_status_line()
        status_head = status_line.split(None, 1)[0] if status_line else ""
        stopped_at_ts = parse_status_timestamp(status_line) if not pid else 0
        runtime_meta = read_runtime_meta(running=bool(pid), stopped_at_ts=stopped_at_ts)
        stopping = is_stopping()

        if stopping and not pid and status_head == "STOPPED":
            STOPPING_FILE.unlink(missing_ok=True)
            stopping = False

        probes = fetch_status_probes()
        cloud = probes["cloud"]
        cloud_known = cloud["known"]
        cloud_items = cloud["items"]
        winner = ""
        if WINNER_FILE.exists():
            winner = WINNER_FILE.read_text(encoding="utf-8", errors="ignore").strip()
            if winner not in model_catalog.GPU_BY_ID:
                winner = ""
        winner_session = model_catalog.GPU_BY_ID[winner]["session"] if winner else ""

        # 刚抢到卡写入 winner 后，若 15s 云端列表缓存仍为空，立刻穿透刷新避免 10~15s 失明期
        if pid and not stopping and winner_session and cloud_known and not cloud_items:
            refreshed_cloud = get_cloud_sessions(force=True)
            if refreshed_cloud.get("known"):
                cloud = refreshed_cloud
                cloud_known = True
                cloud_items = cloud["items"]

        if cloud_known:
            machine_items = [dict(item) for item in cloud_items]
            if not machine_items and pid and not stopping and winner_session:
                # 云端列表偶发秒级最终一致性延迟：调度仍在跑且 winner 已落盘，先按刚抢到会话透出，确保秒级提醒与防误杀生效
                machine_items = [{
                    "name": winner_session,
                    "hardware": model_catalog.GPU_BY_ID[winner]["api_gpu"],
                    "pending_sync": True,
                }]
            has_existing_machine = bool(machine_items)
        else:
            machine_items = (
                [{"name": winner_session, "hardware": model_catalog.GPU_BY_ID[winner]["api_gpu"]}]
                if winner_session
                else []
            )
            has_existing_machine = bool(machine_items)
        # 为主账号及所有额外已登录账号的云端实例打标 account_id / account_label 并聚合展示
        accounts_all = account_pool.list_accounts(PRIVATE_DIR)
        def_acct_label = (accounts_all[0].get("label") if accounts_all else "主账号") or "主账号"
        for item in machine_items:
            item.setdefault("account_id", account_pool.DEFAULT_ACCOUNT_ID)
            item.setdefault("account_label", def_acct_label)
        for extra_acct in accounts_all:
            eaid = extra_acct["id"]
            if eaid == account_pool.DEFAULT_ACCOUNT_ID:
                continue
            if not account_pool.has_account_token(PRIVATE_DIR, eaid):
                continue
            ec = get_account_cloud_sessions(eaid, force=False)
            for eitem in (ec.get("items") or []):
                copy_it = dict(eitem)
                copy_it["account_id"] = eaid
                copy_it["account_label"] = extra_acct.get("label") or eaid
                machine_items.append(copy_it)
            if ec.get("items"):
                has_existing_machine = True

        orphan_items = [item for item in machine_items if item.get("orphaned")]
        managed_items = [item for item in machine_items if not item.get("orphaned")]
        has_orphan_machine = bool(orphan_items)
        machine_names = [item["name"] for item in machine_items]
        managed_names = [item["name"] for item in managed_items]
        # 为每台云端实例补齐机型规格与独立保活状态，供前端「云端已有实例」面板逐台展示与操作
        for item in machine_items:
            slug_i = _infer_gpu_slug_from_item(item)
            gpu_meta = model_catalog.GPU_BY_ID.get(slug_i) or {}
            item["gpu_slug"] = slug_i
            item["gpu_short"] = gpu_meta.get("short") or str(item.get("hardware") or "GPU")
            item["vram_gb"] = int(gpu_meta.get("vram_gb") or 0)
            if not item.get("orphaned") and SESSION_NAME_RE.match(str(item.get("name") or "")):
                item["keepalive"] = parse_keepalive_info(
                    item["name"], pid, cfg, account_id=item.get("account_id") or account_pool.DEFAULT_ACCOUNT_ID
                )
            else:
                item["keepalive"] = {"status": "UNMANAGED", "process_running": False, "count": 0, "mode": "未纳管", "free_vram": ""}
        if has_existing_machine and cloud_known:
            machine_state = "online"
        elif cloud_known:
            machine_state = "none"
        else:
            machine_state = "unknown"

        session = (winner_session or (managed_names[0] if managed_names else "")) if has_existing_machine else ""

        phase_raw = status_line
        stale_state = (not pid and not stopping and status_head in ("PHASE", "RUNNING"))
        phase = "调度进程已退出，旧阶段状态已忽略" if stale_state else phase_raw

        active_sess = ""
        reused_ka = None
        if managed_items:
            running_ka_item = next(
                (
                    item for item in managed_items
                    if isinstance(item.get("keepalive"), dict) and item["keepalive"].get("process_running")
                ),
                None,
            )
            chosen_item = running_ka_item or next(
                (
                    item for item in managed_items
                    if isinstance(item.get("keepalive"), dict)
                    and (item["keepalive"].get("vm_boot_at") or item["keepalive"].get("started_at"))
                ),
                managed_items[0],
            )
            active_sess = str(chosen_item.get("name") or "")
            if isinstance(chosen_item.get("keepalive"), dict):
                reused_ka = chosen_item["keepalive"]
        keepalive_info = dict(reused_ka) if reused_ka is not None else parse_keepalive_info(active_sess, pid, cfg)

        acquire_status_map = {}
        for slug in GPU_SLUGS:
            st_line = read_status_file(PRIVATE_DIR / f"acquire-{slug}.status")
            if not effective_running and st_line.startswith("ATTEMPT"):
                st_line = ""
            acquire_status_map[slug] = st_line
        g4_status = acquire_status_map.get("g4", "")
        a100_status = acquire_status_map.get("a100", "")

        since_epoch = (
            runtime_meta.get("acquire_started_at") or runtime_meta.get("run_started_at")
            if isinstance(runtime_meta, dict)
            else 0
        ) or 0
        if not since_epoch and active_slot_workers:
            slot_starts = []
            for sid in active_slot_workers:
                sp = PRIVATE_DIR / f"slot-{sid}.status.json"
                if sp.is_file():
                    try:
                        sdata = json.loads(sp.read_text(encoding="utf-8", errors="ignore"))
                        if isinstance(sdata, dict):
                            st_ts = int(sdata.get("acquire_started_at") or sdata.get("run_started_at") or 0)
                            if st_ts > 0:
                                slot_starts.append(st_ts)
                    except Exception:
                        pass
            if slot_starts:
                since_epoch = min(slot_starts)
        retry_default = (
            runtime_meta["active_policy"]["retryWait"]
            if (pid and runtime_meta)
            else cfg.get("retryWait", 90)
        )
        acquire_metrics = parse_acquire_log_metrics(
            LOG_DIR / "acquire-gpu.log",
            slugs=GPU_SLUGS,
            since_epoch=since_epoch,
            default_interval=retry_default,
        )
        for slug in GPU_SLUGS:
            acquire_metrics[slug]["status_line"] = acquire_status_map.get(slug, "")

        external = get_external_runtime()
        usage = probes["usage"]
        public_health = probes["public_health"]
        vps_tunnel = probes["vps_tunnel"]
        drive_cache = get_drive_cache_status()
        auth_health = get_auth_health(cloud, usage)
        endpoint_info = resolve_endpoint_info(request_host=self._get_request_host(), request_proto=self._get_request_proto())
        # 仅当存在受控在线机器且确实正在部署或公网已就绪时才解析部署子阶段，严防回退排队(无机器)或孤儿态串显旧部署日志
        is_only_orphan = has_orphan_machine and not managed_items
        deploy_min_mtime = (
            runtime_meta.get("acquire_started_at") or runtime_meta.get("run_started_at") or 0
            if (pid and isinstance(runtime_meta, dict))
            else 0
        )
        if is_only_orphan or not managed_items:
            deploy_substage = ""
        elif pid or public_health.get("ok"):
            deploy_substage = detect_deploy_substage(
                session,
                min_mtime=deploy_min_mtime,
                allow_completed=bool(public_health.get("ok")),
            )
        else:
            deploy_substage = ""

        probe_info = ""
        for pb_name in ("probe-a100.status", "probe-deploy-g4.status"):
            pb_file = PRIVATE_DIR / pb_name
            if pb_file.exists():
                probe_info = pb_file.read_text(encoding="utf-8", errors="ignore").strip()
                break

        # 映射时间轴 7 大阶段索引 (0 ~ 6)
        # 注意：未登记孤儿实例在未接管且调度未运行时不得推进为 pos=2，彻底杜绝误弹“已抢到 · 正在部署”横幅
        has_managed_machine = bool(managed_items)
        pos = 0
        if stopping:
            pos = 6
        elif not pid:
            if status_head in ("STOPPED", "STOP_PENDING") or "已停止" in status_line:
                pos = 6
            elif has_managed_machine and public_health.get("ok"):
                pos = 5
            elif has_managed_machine:
                pos = 2
            else:
                pos = 0
        else:
            if ("服务正常" in phase_raw or "健康" in phase_raw) or (has_managed_machine and public_health.get("ok")):
                pos = 5
            elif ("回退重抢" in phase_raw or "抢卡" in phase_raw) and not has_managed_machine:
                pos = 1
            elif "守护" in phase_raw or "supervise" in phase_raw or "重启内核" in phase_raw:
                pos = 4
            elif "部署" in phase_raw or "恢复" in phase_raw or "Drive" in phase_raw:
                pos = 3
            elif "已抢到" in phase_raw or (has_managed_machine and session):
                pos = 2
            else:
                pos = 1

        acquiring = bool(
            pid
            and not is_paused
            and not has_existing_machine
            and (
                "抢卡" in phase_raw
                or "排队" in phase_raw
                or has_child_process(pid, "acquire-gpu.sh")
            )
        )
        if stopping:
            scheduler_status = "stopping"
        elif pid and is_paused:
            scheduler_status = "paused"
        elif pid:
            scheduler_status = "running"
        elif status_head == "STOP_PENDING":
            scheduler_status = "stop_pending"
        else:
            scheduler_status = "stopped"

        if has_existing_machine:
            display_names = []
            for item in machine_items:
                if item.get("orphaned"):
                    ep_tail = str(item.get("endpoint") or "")[-6:]
                    display_names.append(item.get("display_name") or f"未纳管 {item.get('gpu_short') or item.get('hardware') or 'GPU'}{f'({ep_tail})' if ep_tail else ''}")
                else:
                    display_names.append(item.get("display_name") or item["name"])
            session_text = "、".join(display_names) or session
        elif cloud_known:
            session_text = "无活跃实例"
        else:
            session_text = "会话状态未知"

        cluster_info = read_cluster_slots(
            pid, cfg, runtime_meta, machine_items, public_health, keepalive_info,
            phase_raw=phase_raw, pos=pos, deploy_substage=deploy_substage,
        )
        if has_indep_running and not pid and not stopping:
            scheduler_status = "running"
            if cluster_info.get("online_count", 0) > 0:
                pos = 5
            elif cluster_info.get("deploying_count", 0) > 0:
                pos = 3
            else:
                pos = 1
            acquiring = bool(cluster_info.get("acquiring_count", 0) > 0)
            indep_slots_list = cluster_info.get("slots") or []
            active_slot_sessions = [
                str(sl.get("session") or "").strip()
                for sl in indep_slots_list
                if sl.get("running")
                and sl.get("state") in ("online", "deploying")
                and str(sl.get("session") or "").strip() not in ("", "?")
            ]
            if active_slot_sessions and session_text in ("", "无活跃实例", "会话状态未知"):
                session_text = "、".join(dict.fromkeys(active_slot_sessions))
            if not deploy_substage:
                first_dep_sub = next(
                    (
                        str(sl.get("deploy_substage") or "").strip()
                        for sl in indep_slots_list
                        if sl.get("running") and sl.get("state") == "deploying" and sl.get("deploy_substage")
                    ),
                    "",
                )
                if first_dep_sub:
                    deploy_substage = first_dep_sub
            if not (isinstance(keepalive_info, dict) and keepalive_info.get("process_running")):
                slot_ka = next(
                    (
                        sl.get("keepalive")
                        for sl in indep_slots_list
                        if sl.get("running")
                        and isinstance(sl.get("keepalive"), dict)
                        and sl["keepalive"].get("process_running")
                    ),
                    None,
                )
                if isinstance(slot_ka, dict):
                    keepalive_info = dict(slot_ka)

        # 独立单槽运行模式（无旧单机 pid）在告警与状态消费前即隔离历史 runtime.meta，防止串用旧单机 used_seconds、旧策略与历史熔断状态
        active_indep = []
        if has_indep_running and not pid:
            now_ep = int(time.time())
            active_indep = [sl for sl in (cluster_info.get("slots") or []) if sl.get("running")]
            online_indep = [
                sl for sl in active_indep
                if sl.get("state") == "online" and not sl.get("paused") and int(sl.get("online_since") or 0) > 0
            ]
            indep_used_seconds = max(
                (max(0, now_ep - int(sl.get("online_since") or 0)) for sl in online_indep),
                default=0,
            )
            indep_online_since = min(
                (int(sl.get("online_since") or 0) for sl in online_indep),
                default=0,
            )
            indep_acq_started = min(
                (int(sl.get("acquire_started_at") or 0) for sl in active_indep if int(sl.get("acquire_started_at") or 0) > 0),
                default=0,
            )
            indep_round = max((int(sl.get("round") or 1) for sl in active_indep), default=1)
            plan_max_vals = []
            for sl in active_indep:
                sid_i = int(sl.get("slot_id") or 0)
                if sid_i <= 0:
                    continue
                p_file = PRIVATE_DIR / f"slot-{sid_i}.plan.json"
                if p_file.is_file():
                    try:
                        p_obj = json.loads(p_file.read_text(encoding="utf-8", errors="ignore"))
                        if isinstance(p_obj, dict) and "max_usage_seconds" in p_obj:
                            plan_max_vals.append(clamp_int(p_obj.get("max_usage_seconds"), 0, 86400 * 30, 0))
                    except Exception:
                        pass
            indep_max_usage = max(plan_max_vals) if plan_max_vals else _compute_stop_window_params(cfg)[1]
            runtime_meta = {
                "run_started_at": indep_acq_started or now_ep,
                "acquire_started_at": indep_acq_started,
                "run_stopped_at": 0,
                "elapsed_seconds": max(0, now_ep - indep_acq_started) if indep_acq_started > 0 else 0,
                "online_since": indep_online_since,
                "used_seconds": indep_used_seconds,
                "max_usage_seconds": indep_max_usage,
                "start_balance": None,
                "last_rate": None,
                "final_consumed_cu": None,
                "round": indep_round,
                "target_machines": int(cluster_info.get("target_machines") or 1),
                "active_plan": None,
                "active_policy": None,
            }

        alert_effective_pid = pid or (next(iter(active_slot_workers.values())) if has_indep_running else None)
        acquire_alert = build_acquire_alert(
            alert_effective_pid,
            status_line,
            g4_status,
            a100_status,
            acquire_metrics,
            cfg,
            runtime_meta=runtime_meta,
            has_existing_machine=has_existing_machine,
            status_by_slug=acquire_status_map,
        )

        # 使用非阻塞 Drive 缓存快照（绝不阻塞 2.5s 轮询，彻底消除 rclone 60s 全局锁卡顿）
        drive_scan_now = _get_drive_scan(force=False, nonblocking=True)
        cached_drive_files = list(drive_scan_now.get("files") or [])
        cached_drive_map = {f["name"]: f for f in cached_drive_files}
        model_match = model_catalog.evaluate_strict_match(
            cfg.get("selectedModel"),
            cfg.get("gpuPool"),
            drive_files_by_name=cached_drive_map,
        )
        active_plan = runtime_meta.get("active_plan") if (pid and isinstance(runtime_meta, dict)) else None
        effective_model = (
            (active_plan or {}).get("selectedModel")
            or model_match["model"]
        )
        effective_model_id = (effective_model or {}).get("model_id") or endpoint_info["model_id"]

        maybe_dispatch_notifications(
            cfg,
            has_existing_machine,
            session_text,
            bool(public_health.get("ok")),
            circuit_open=bool(acquire_alert.get("circuit_open")),
            circuit_msg=acquire_alert.get("msg", ""),
        )

        if isinstance(runtime_meta, dict):
            meta_updates = {}
            if pid and usage.get("known"):
                if (
                    runtime_meta.get("start_balance") is None
                    and usage.get("balance") is not None
                    and int(runtime_meta.get("used_seconds") or 0) <= 60
                ):
                    bal_val = float(usage["balance"])
                    runtime_meta["start_balance"] = bal_val
                    meta_updates["START_BALANCE"] = f"{bal_val:.4f}"
                if (usage.get("rate") or 0) > 0:
                    rate_val = float(usage["rate"])
                    if runtime_meta.get("last_rate") is None or abs(rate_val - float(runtime_meta["last_rate"])) >= 0.01:
                        runtime_meta["last_rate"] = rate_val
                        meta_updates["LAST_RATE"] = f"{rate_val:.4f}"
            if meta_updates:
                patch_runtime_meta(meta_updates)

        # 独立槽位本轮 CU 估算：仅按默认账号当前活跃槽位真实已占用/开机时长估算（防多账号并跑串算到主账号），绝不串显旧单机冻结值
        if has_indep_running and not pid:
            now_ep = int(time.time())
            indep_billable_sec = 0
            for sl in active_indep:
                sl_st = str(sl.get("state") or "")
                if sl_st not in ("online", "deploying"):
                    continue
                sl_aid = account_pool.normalize_account_id(sl.get("account_id"))
                if sl_aid != account_pool.DEFAULT_ACCOUNT_ID:
                    continue
                sl_ka = sl.get("keepalive") if isinstance(sl.get("keepalive"), dict) else {}
                sl_since = (
                    int(sl_ka.get("vm_boot_at") or 0)
                    or int(sl.get("acquired_at") or 0)
                    or int(sl.get("online_since") or 0)
                )
                if sl_since > 0:
                    indep_billable_sec += max(0, now_ep - sl_since)
            if indep_billable_sec > 0:
                round_usage = compute_round_usage({"used_seconds": indep_billable_sec}, usage, running=True)
                if round_usage.get("available"):
                    round_usage["basis"] = "independent_slots"
                    eff_rate = round_usage.get("rate") or 0
                    h_i, m_i = indep_billable_sec // 3600, (indep_billable_sec % 3600) // 60
                    round_usage["detail"] = f"按本轮活跃实例已占用时长（{h_i}小时{m_i:02d}分）× 消耗速率估算（{eff_rate:.2f} CU/hr）"
            else:
                round_usage = compute_round_usage(None, usage, running=True)
        else:
            round_usage = compute_round_usage(runtime_meta, usage, running=bool(pid))
            if (
                not pid
                and isinstance(runtime_meta, dict)
                and runtime_meta.get("final_consumed_cu") is None
                and (
                    int(runtime_meta.get("used_seconds") or 0) > 0
                    or status_head == "STOPPED"
                    or int(runtime_meta.get("run_stopped_at") or 0) > 0
                )
            ):
                frozen_val = None
                if round_usage.get("available") and round_usage.get("consumed_cu") is not None:
                    frozen_val = float(round_usage["consumed_cu"])
                elif int(runtime_meta.get("used_seconds") or 0) == 0:
                    frozen_val = 0.0
                if frozen_val is not None:
                    runtime_meta["final_consumed_cu"] = frozen_val
                    patch_runtime_meta({"FINAL_CONSUMED_CU": f"{frozen_val:.2f}"})
                    round_usage = compute_round_usage(runtime_meta, usage, running=False)

        # 独立保活接管（无正式调度、无单槽工作进程且非停止中）时优先按机器真实开机时长估算消耗，其次回退保活接管时长，绝不污染或串显历史停机冻结值
        if not effective_running and not stopping and has_managed_machine:
            ka_boot_at = int((keepalive_info or {}).get("vm_boot_at") or 0)
            ka_started_at = int((keepalive_info or {}).get("started_at") or 0)
            now_ep = int(time.time())
            eff_elapsed = (
                max(0, now_ep - ka_boot_at)
                if ka_boot_at > 0
                else (max(0, now_ep - ka_started_at) if ka_started_at > 0 else 0)
            )
            ka_ru = None
            if eff_elapsed > 0:
                cand = compute_round_usage({"used_seconds": eff_elapsed}, usage, running=True)
                if cand.get("available"):
                    eff_rate = cand.get("rate") or 0
                    if ka_boot_at > 0:
                        h_u, m_u = eff_elapsed // 3600, (eff_elapsed % 3600) // 60
                        cand["basis"] = "vm_uptime"
                        cand["detail"] = f"按当前机器真实开机时长（{h_u}小时{m_u:02d}分）× 消耗速率估算（{eff_rate:.2f} CU/hr）"
                    else:
                        cand["basis"] = "keepalive_session"
                        cand["detail"] = f"按接管保活时长 × 消耗速率估算（{eff_rate:.2f} CU/hr）"
                    ka_ru = cand
            if ka_ru is not None:
                round_usage = ka_ru
            elif round_usage.get("source") == "frozen":
                round_usage = compute_round_usage(None, usage, running=False)

        accounts_overview = get_accounts_overview(cfg, force=False, default_usage=usage, default_cloud=cloud)
        known_aids_for_prune = []
        if cloud.get("known"):
            known_aids_for_prune.append(account_pool.DEFAULT_ACCOUNT_ID)
        for _ao in accounts_overview:
            if _ao["id"] != account_pool.DEFAULT_ACCOUNT_ID and (_ao.get("cloud_known") or not _ao.get("token_present")):
                known_aids_for_prune.append(_ao["id"])
        deferred_orphans_now = prune_deferred_orphans(machine_items, known_account_ids=known_aids_for_prune)

        # 运行中的机器：独立槽位工作进程；若旧单机传统调度在跑，则将绑定主账号的槽位标为运行中、其余槽位标为 legacy_locked
        running_ids_pf = set(active_slot_workers.keys())
        if pid:
            cfg_ms_pf = cfg.get("machines") if isinstance(cfg.get("machines"), list) else []
            def_slot_id = 1
            for idx_pf, m_pf in enumerate(cfg_ms_pf, start=1):
                if isinstance(m_pf, dict) and account_pool.normalize_account_id(m_pf.get("accountId")) == account_pool.DEFAULT_ACCOUNT_ID:
                    def_slot_id = clamp_int(m_pf.get("slot_id"), 1, MAX_MACHINES, idx_pf)
                    break
            running_ids_pf.add(def_slot_id)
        preflight = evaluate_preflight_gate(
            cfg, auth_health, usage, drive_scan_now, vps_tunnel, model_match, endpoint_info,
            accounts_overview=accounts_overview,
            running_slot_ids=sorted(running_ids_pf),
            legacy_pid=pid,
        )

        any_slot_dirty = any(bool(sl.get("config_dirty")) for sl in (cluster_info.get("slots") or []))
        eff_config_dirty = is_policy_dirty(cfg, runtime_meta) if pid else any_slot_dirty

        self.send_json({
            "running": effective_running,
            "pid": pid or (next(iter(active_slot_workers.values())) if active_slot_workers else None),
            "legacy_pid": pid,
            "active_slot_ids": sorted(active_slot_workers.keys()),
            "is_paused": is_paused,
            "session": session_text,
            "phase": phase,
            "phase_raw": phase_raw,
            "deploy_substage": deploy_substage,
            "pos": pos,
            "scheduler_status": scheduler_status,
            "acquiring": acquiring,
            "stopping": stopping,
            "stale_state": stale_state,
            "has_existing_machine": has_existing_machine,
            "has_orphan_machine": has_orphan_machine,
            "orphan_items": orphan_items,
            "deferred_orphans": deferred_orphans_now,
            "cluster": cluster_info,
            "gateway": get_gateway_status(),
            "machines": {
                "state": machine_state,
                "known": cloud_known,
                "items": machine_items,
                "names": machine_names,
                "managed_names": managed_names,
                "checked_at": cloud["checked_at"],
                "error": cloud["error"],
            },
            "keepalive": keepalive_info,
            "auto_start": get_auto_start_status(cfg),
            "acquire": acquire_status_map,
            "acquire_metrics": acquire_metrics,
            "acquire_alert": acquire_alert,
            "assign_backend": resolve_assign_backend()[0],
            "probe": probe_info,
            "external": external,
            "usage": usage,
            "round_usage": round_usage,
            "token_usage": build_token_usage_status_snapshot(cluster_info=cluster_info, round_usage=round_usage),
            "cu_guard": get_cu_guard_status(cfg, round_usage, usage, accounts_overview=accounts_overview),
            "public_health": public_health,
            "vps_tunnel": vps_tunnel,
            "drive_cache": drive_cache,
            "drive_configured": _is_drive_configured(drive_scan_now),
            "drive_quota": drive_scan_now.get("quota") or {"known": False},
            "drive_refreshing": bool(drive_scan_now.get("refreshing")),
            "auth_health": auth_health,
            "preflight": preflight,
            "gpu_catalog": model_catalog.GPU_CATALOG,
            "model_match": model_match,
            "active_plan": active_plan,
            "endpoint": {
                "base_url": endpoint_info["base_url"],
                "display_host": endpoint_info["display_host"],
                "model_id": effective_model_id,
                "env_ready": endpoint_info["env_ready"],
                "access_mode": endpoint_info["access_mode"],
                "access_label": endpoint_info["access_label"],
                "access_hint": endpoint_info["access_hint"],
                "local_port": endpoint_info["local_port"],
            },
            "runtime_meta": runtime_meta,
            "config_dirty": eff_config_dirty,
            "config": cfg,
            "version": APP_VERSION,
            "dev_test_mode": is_dev_test_mode(),
            "modality_meta": model_catalog.MODALITY_META,
            "hf_token_configured": bool(_resolve_hf_token()),
            "accounts": accounts_overview,
            "max_accounts": account_pool.MAX_ACCOUNTS,
            "max_machines": MAX_MACHINES,
            "update": (
                {
                    "enabled": False,
                    "dev_test_mode": True,
                    "current_version": APP_VERSION,
                    "has_update": False,
                    "latest_version": "",
                    "msg": "本地测试模式已禁用在线更新",
                }
                if is_dev_test_mode()
                else get_update_manager().get_snapshot(
                    auto_update_enabled=_is_auto_update_enabled(cfg),
                    include_runtime=False,
                    check_interval_sec=_get_update_check_interval_sec(cfg),
                )
            ),
            "maintenance": _get_maintenance_snapshot(
                keepalive_info=keepalive_info,
                cloud_items=(cloud.get("items") if isinstance(cloud, dict) else None),
            ),
            "timestamp": datetime.now().strftime("%H:%M:%S"),
        })

    def _collect_log_specs(self):
        """动态发现容器与宿主机日志目录中的全部调度、抢卡、部署与保活日志，拒绝符号链接越界并按真实路径去重。"""
        specs = []
        seen_paths = set()
        max_glob_per_kind = 32

        def add_spec(src_name, lf, base_resolved, origin="local", session_tag=""):
            try:
                if lf.is_symlink() or not lf.is_file():
                    return
                resolved = lf.resolve()
                if not resolved.is_relative_to(base_resolved):
                    return
                key = str(resolved)
            except OSError:
                return
            if key in seen_paths:
                return
            seen_paths.add(key)
            specs.append((src_name, lf, origin, session_tag))

        def safe_recent_glob(base_dir, pattern):
            try:
                items = [p for p in base_dir.glob(pattern) if not p.is_symlink() and p.is_file()]
                items.sort(key=lambda p: (p.stat().st_mtime, p.name), reverse=True)
                return sorted(items[:max_glob_per_kind], key=lambda p: p.name)
            except OSError:
                return []

        def scan_dir(base_dir, origin):
            if not base_dir.is_dir():
                return
            try:
                base_resolved = base_dir.resolve()
            except OSError:
                return
            add_spec("window", base_dir / "daily-window.log", base_resolved, origin, "")
            add_spec("acquire", base_dir / "acquire-gpu.log", base_resolved, origin, "")
            for lf in safe_recent_glob(base_dir, "deploy-*.log"):
                tag = lf.stem[len("deploy-"):] if lf.stem.startswith("deploy-") else ""
                if tag == "unified":
                    tag = ""
                add_spec("deploy", lf, base_resolved, origin, tag)
            for lf in safe_recent_glob(base_dir, "keepalive-*.log"):
                sess = lf.stem[len("keepalive-"):] if lf.stem.startswith("keepalive-") else ""
                add_spec("keepalive", lf, base_resolved, origin, sess)

        scan_dir(LOG_DIR, "local")
        if HOST_RUNTIME_DIR.is_dir():
            scan_dir(HOST_RUNTIME_DIR / "logs", "host")
        return specs

    def handle_api_logs(self, query):
        parsed = urllib.parse.parse_qs(query)
        has_limit_param = "limit" in parsed and bool(parsed.get("limit") and parsed["limit"][0] != "")
        raw_limit_str = parsed["limit"][0] if has_limit_param else ""
        full_mode = (parsed.get("full", ["0"])[0] or "0") == "1" or raw_limit_str == "0"
        download = (parsed.get("download", ["0"])[0] or "0") == "1"
        if full_mode or download:
            limit = clamp_int(raw_limit_str, 50, 5000, 5000) if (has_limit_param and raw_limit_str != "0") else 5000
        else:
            limit = clamp_int(raw_limit_str, 10, 5000, 200) if has_limit_param else 200
        source_filter = (parsed.get("source", ["all"])[0] or "all").lower()
        level_filter = (parsed.get("level", ["all"])[0] or "all").lower()
        session_filter = (parsed.get("session", [""])[0] or "").strip()
        raw_mode = (parsed.get("raw", ["0"])[0] or "0") == "1"

        log_specs = self._collect_log_specs()
        per_file_bytes = 2 * 1024 * 1024 if (full_mode or download) else max(262144, min(2 * 1024 * 1024, limit * 512))
        per_file_lines = 5000 if (full_mode or download) else max(limit, 500)

        filtered_specs = []
        file_sigs = []
        for src_name, lf, origin, session_tag in log_specs:
            if source_filter != "all":
                if source_filter == "host":
                    if origin != "host":
                        continue
                elif src_name != source_filter:
                    continue
            if session_filter and session_tag != session_filter:
                continue
            sig = _file_sig(lf)
            if sig is None:
                continue
            filtered_specs.append((src_name, lf, origin, session_tag, sig))
            file_sigs.append((str(lf), sig[0], sig[1]))

        # 非下载查询：按全部匹配日志文件指纹 + 参数生成强 ETag 与字节缓存，日志未增长直接 304 秒返
        logs_etag = None
        logs_cache_key = None
        if not download:
            logs_cache_key = (tuple(file_sigs), source_filter, level_filter, session_filter, limit, full_mode, raw_mode)
            fp_src = json.dumps(logs_cache_key, separators=(",", ":")).encode("utf-8")
            logs_etag = f'"{hashlib.sha256(fp_src).hexdigest()[:16]}"'
            if self._etag_matches(logs_etag):
                self._send_encoded_bytes(b"", "application/json; charset=utf-8", status=200, cache_control="no-cache", etag=logs_etag)
                return
            with _FILE_CACHE_LOCK:
                cached_resp = _API_LOGS_CACHE.get(logs_cache_key)
            if cached_resp is not None:
                raw_bytes, gz_bytes = cached_resp
                self._send_encoded_bytes(
                    raw_bytes,
                    "application/json; charset=utf-8",
                    status=200,
                    cache_control="no-cache",
                    etag=logs_etag,
                    gzip_bytes=gz_bytes,
                )
                return

        raw_entries = []
        matched_files = []
        any_truncated = False
        ts_re = re.compile(r"^(\d{4}-\d{2}-\d{2})\s+(\d{2}:\d{2}:\d{2})\s*(.*)$")

        for file_idx, (src_name, lf, origin, session_tag, sig) in enumerate(filtered_specs):
            try:
                try:
                    mtime = datetime.fromtimestamp(sig[0] / 1e9)
                    mtime_full = mtime.strftime("%Y-%m-%d %H:%M:%S")
                    mtime_short = mtime.strftime("%H:%M:%S")
                except OSError:
                    mtime_full = "1970-01-01 00:00:00"
                    mtime_short = "00:00:00"
                tail_text, byte_trunc = read_tail_with_meta(lf, max_bytes=per_file_bytes)
                all_lines = tail_text.splitlines()
                if byte_trunc or len(all_lines) > per_file_lines:
                    any_truncated = True
                selected_lines = all_lines[-per_file_lines:]
                matched_files.append(f"host/{lf.name}" if origin == "host" else lf.name)

                # 先向前探测第一条带时间戳的日志，防止顶部无时间戳续行误用文件末尾 mtime 倒排到最后
                first_ts_full = mtime_full
                first_ts_short = mtime_short
                for probe_line in selected_lines:
                    pm = ts_re.match(probe_line.strip())
                    if pm:
                        first_ts_full = f"{pm.group(1)} {pm.group(2)}"
                        first_ts_short = pm.group(2)
                        break

                last_full = first_ts_full
                last_short = first_ts_short
                display_src = "host" if (origin == "host" and source_filter == "host") else src_name
                for seq, line in enumerate(selected_lines):
                    line = line.strip()
                    if not line:
                        continue
                    m = ts_re.match(line)
                    if m:
                        last_full = f"{m.group(1)} {m.group(2)}"
                        last_short = m.group(2)
                        rest = m.group(3)
                        tag = self.detect_tag(rest)
                    else:
                        rest = line
                        tag = self.detect_tag(rest)
                    rendered_text = rest if raw_mode else humanize_log_text(rest)
                    if not rendered_text:
                        continue
                    if level_filter == "error" and tag not in ("RETRY", "ERROR", "STOP", "WARN"):
                        continue
                    raw_entries.append((last_full, file_idx, seq, last_short, tag, display_src, rendered_text, line, session_tag, lf.name, origin))
            except Exception:
                pass

        # 按 (归一化时间戳, 文件序号, 文件内行号) 排序，避免跨文件同秒多行栈被拉链式撕裂
        raw_entries.sort(key=lambda x: (x[0], x[1], x[2]))
        total_matched = len(raw_entries)
        if total_matched > limit:
            any_truncated = True
        sliced = raw_entries[-limit:]

        if download:
            text_out = "\n".join(
                f"[{e[0]}] [{SOURCE_ZH.get(e[5], e[5])}{(':' + e[8]) if e[8] else ''}/{TAG_ZH.get(e[4], e[4])}] {redact_secrets(e[6])}"
                for e in sliced
            ) + "\n"
            body = text_out.encode("utf-8")
            self._send_encoded_bytes(
                body,
                "text/plain; charset=utf-8",
                status=200,
                cache_control="no-store",
                extra_headers=[
                    ("Content-Disposition", f'attachment; filename="colab-gpu-console-logs-{datetime.now().strftime("%Y%m%d-%H%M%S")}.log"'),
                ],
            )
            return

        items = []
        for full_ts, _, _, short_ts, tag, src_name, rendered_text, raw, session_tag, fname, origin in sliced:
            safe_text = redact_secrets(rendered_text)
            safe_raw = safe_text if raw == rendered_text else redact_secrets(raw)
            items.append({
                "time": short_ts,
                "full_time": full_ts,
                "tag": tag,
                "tag_zh": TAG_ZH.get(tag, tag),
                "source": src_name,
                "source_zh": SOURCE_ZH.get(src_name, src_name),
                "session": session_tag,
                "file": fname,
                "origin": origin,
                "text": safe_text,
                "raw": safe_raw,
            })
        payload_bytes = json.dumps({
            "ok": True,
            "total": len(items),
            "total_matched": total_matched,
            "truncated": any_truncated,
            "limit": limit,
            "files": matched_files,
            "logs": items,
        }, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        gz_bytes = gzip.compress(payload_bytes, compresslevel=5) if len(payload_bytes) >= GZIP_MIN_BYTES else None
        with _FILE_CACHE_LOCK:
            if len(_API_LOGS_CACHE) > 24:
                _API_LOGS_CACHE.clear()
            _API_LOGS_CACHE[logs_cache_key] = (payload_bytes, gz_bytes)
        self._send_encoded_bytes(
            payload_bytes,
            "application/json; charset=utf-8",
            status=200,
            cache_control="no-cache",
            etag=logs_etag,
            gzip_bytes=gz_bytes,
        )

    def detect_tag(self, text):
        t = text.upper()
        if "自检未通过" in t or "CIRCUIT_OPEN" in t or "熔断" in t:
            return "ERROR"
        if "自检通过" in t:
            return "HEALTHY"
        if "DEPLOY_FAILED" in t or "ERROR" in t or "失败" in t or "异常" in t or "TRACEBACK" in t:
            if "503" in t or "RETRY" in t or ("FAIL" in t and any(f"[{s.upper()}]" in t for s in GPU_SLUGS)):
                return "RETRY"
            return "ERROR"
        if "START" in t or "启动" in t:
            return "START"
        if "CONFIG" in t or "设置" in t or "策略" in t:
            return "CONFIG"
        if "抢卡" in t or "ACQUIRE" in t or "READY" in t or "WINNER" in t or "分配" in t or "抢到" in t:
            return "ACQUIRE"
        if "ALIVE" in t or "保活" in t or "心跳" in t or "KEEPALIVE" in t:
            return "KEEPALIVE"
        if "CACHE" in t or "DRIVE" in t or "解压" in t or "恢复" in t or "权重" in t:
            return "CACHE"
        if "HEALTHY" in t or "健康" in t or "200" in t or "就绪" in t:
            return "HEALTHY"
        if "PAUSE" in t or "挂起" in t or "暂停" in t:
            return "PAUSE"
        if "RESUME" in t or "恢复调度" in t:
            return "RESUME"
        if "STOP" in t or "收盘" in t or "停止" in t or "RELEASE" in t:
            return "STOP"
        if "FAIL" in t or "RETRY" in t or "重试" in t or "503" in t:
            return "RETRY"
        if "WARN" in t or "未知" in t or "未确认" in t:
            return "WARN"
        return "INFO"


class ReusableThreadingTCPServer(socketserver.TCPServer):
    """基于有界常驻线程池的 HTTP 服务器，消除每请求创建/销毁 OS 线程的开销。"""

    allow_reuse_address = True
    request_queue_size = 64

    def __init__(self, server_address, RequestHandlerClass, bind_and_activate=True, max_workers=32):
        self._executor = ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="http-worker")
        super().__init__(server_address, RequestHandlerClass, bind_and_activate=bind_and_activate)

    def _handle_request_worker(self, request, client_address):
        try:
            self.finish_request(request, client_address)
        except Exception:
            self.handle_error(request, client_address)
        finally:
            self.shutdown_request(request)

    def process_request(self, request, client_address):
        self._executor.submit(self._handle_request_worker, request, client_address)

    def server_close(self):
        try:
            super().server_close()
        finally:
            self._executor.shutdown(wait=False, cancel_futures=True)


def ensure_ssh_keypair():
    """确保当前用户存在 ~/.ssh/id_ed25519 密钥对，避免容器内 colab ssh 部署报错。"""
    ssh_dir = Path.home() / ".ssh"
    if any((ssh_dir / name).is_file() for name in ("id_ed25519.pub", "id_rsa.pub", "id_ecdsa.pub")):
        return
    try:
        ssh_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(ssh_dir, 0o700)
        key_path = ssh_dir / "id_ed25519"
        if not key_path.exists():
            subprocess.run(
                ["ssh-keygen", "-t", "ed25519", "-N", "", "-q", "-f", str(key_path)],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=10,
                check=False,
            )
    except OSError:
        pass


def _startup_history_housekeep():
    try:
        active_workers = list_active_slot_workers()
        active_map = {}
        for sid in active_workers:
            st_path = PRIVATE_DIR / f"slot-{sid}.status.json"
            rid = ""
            if st_path.is_file():
                try:
                    rid = str(json.loads(st_path.read_text(encoding="utf-8")).get("run_id") or "")
                except Exception:
                    rid = ""
            active_map[sid] = rid
        # 兼容热重启期间仍在运行的旧版多机编排器（cluster-slots.json），防止误封活槽位
        legacy_pid, _ = get_running_process()
        slots_file = PRIVATE_DIR / "cluster-slots.json"
        if legacy_pid and slots_file.is_file():
            try:
                raw_slots = json.loads(slots_file.read_text(encoding="utf-8")).get("slots") or []
                for item in raw_slots:
                    if isinstance(item, dict) and item.get("state") in ("acquiring", "deploying", "online", "paused"):
                        sid = int(item.get("slot_id") or 1)
                        active_map.setdefault(sid, str(item.get("run_id") or ""))
            except Exception:
                pass
        _maybe_housekeep_timing_history(active_map, load_config(), force=True)
    except Exception:
        pass


if __name__ == "__main__":
    ensure_ssh_keypair()
    _CONSOLE_AUTH_BOOTSTRAPPED = True
    if not console_auth.is_auth_disabled_by_env():
        auth_cfg = get_console_auth().ensure_initialized()
        if not auth_cfg.get("enabled", True) and HOST not in ("127.0.0.1", "localhost", "::1"):
            print("[安全告警] 当前监听非回环地址且 console_auth.json 已关闭登录门禁，请确保仅通过受控内网或带认证反向代理访问。", flush=True)
    elif HOST not in ("127.0.0.1", "localhost", "::1"):
        print("[安全告警] 当前监听非回环地址且已通过 COLAB_CONSOLE_AUTH_DISABLED=1 禁用控制台登录门禁，请确认仅用于受控测试环境。", flush=True)

    with ReusableThreadingTCPServer((HOST, PORT), ConsoleHandler) as httpd:
        _ACTIVE_HTTPD = httpd

        def _on_sigterm(_signum, _frame):
            # 在独立后台线程执行热重启解绑、网关关闭与主服务退出，避免信号回调自死锁
            def _shutdown_worker():
                stop_unified_gateway()
                _prepare_hot_restart_detach()
                httpd.shutdown()
            threading.Thread(target=_shutdown_worker, daemon=True).start()

        signal.signal(signal.SIGTERM, _on_sigterm)
        threading.Thread(target=ensure_unified_gateway, daemon=True).start()
        threading.Thread(target=_run_startup_keepalive_recovery, daemon=True).start()
        threading.Thread(target=_startup_history_housekeep, daemon=True).start()
        threading.Thread(target=fetch_status_probes, daemon=True).start()
        threading.Thread(target=model_catalog.scan_drive_files, args=(PRIVATE_DIR, True), daemon=True).start()
        threading.Thread(target=_auto_start_daemon, daemon=True).start()
        threading.Thread(target=_update_check_daemon, daemon=True).start()
        print(f"Colab GPU Console v{APP_VERSION} 已启动: http://{HOST}:{PORT}", flush=True)
        if (
            HOST not in ("127.0.0.1", "localhost", "::1")
            and not _is_console_login_active()
            and not (os.environ.get("COLAB_CONSOLE_AUTH_TOKEN") or CONSOLE_AUTH_TOKEN)
        ):
            print("[安全提示] 当前监听非回环地址且未启用控制台登录门禁或 COLAB_CONSOLE_AUTH_TOKEN，请确保仅通过宿主机 127.0.0.1 端口映射或带认证的反向代理访问。", flush=True)
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            print("\n控制台已退出")
        finally:
            _ACTIVE_HTTPD = None

    if _SERVER_REEXEC_REQUESTED.is_set():
        print("[updater] 端口已释放，正在执行原地无感热重启以加载新版本...", flush=True)
        os.execv(sys.executable, [sys.executable, "-B", str(Path(__file__).resolve()), *sys.argv[1:]])
