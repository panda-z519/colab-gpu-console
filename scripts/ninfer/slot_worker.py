#!/usr/bin/env python3
"""单槽位独立全生命周期工作进程（Instance-as-a-Unit）。

让每台机器（slot_id = 1..3）拥有完全独立的启停、暂停、抢卡、部署、保活与释放能力：
- 可先启动机器 #1，在机器 #1 排队/部署/在线期间随时再独立启动机器 #2、#3，互不中断；
- 也可同时启动 2 台或 3 台，各进程共享全局 rate_limiter.py 防 429 限流；
- 抢到后立即拉起本台专属双保险保活，并按专属 deploy-spec 部署到独立回环端口 18100 + slot_id，
  热插拔注册进统一 :18080/v1 模型路由网关；
- 收到 SIGTERM 时仅释放本台自己的云端会话与保活进程，绝不影响其他槽位。
"""

import argparse
import fcntl
import json
import os
import random
import re
import signal
import subprocess
import sys
import tempfile
import threading
import time
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
if str(ROOT / "app") not in sys.path:
    sys.path.insert(0, str(ROOT / "app"))
import timing_history  # noqa: E402

PRIVATE_DIR = Path(os.environ.get("COLAB_PRIVATE_DIR") or (ROOT / "private")).expanduser().resolve()
ACCOUNT_ID = (os.environ.get("COLAB_ACCOUNT_ID") or "default").strip().lower() or "default"
LOG_DIR = PRIVATE_DIR / "logs"
WINDOW_LOG = LOG_DIR / "daily-window.log"
ACQUIRE_LOG = LOG_DIR / "acquire-gpu.log"
RATE_STATE = PRIVATE_DIR / (".colab-api-rate.json" if ACCOUNT_ID == "default" else f".colab-api-rate-{ACCOUNT_ID}.json")
GATEWAY_INTERNAL_PORT_BASE = 18100

GPU_SPECS = {
    "g4": ("G4", False),
    "h100": ("H100", False),
    "a100": ("A100", True),
    "a100_std": ("A100", False),
    "l4": ("L4", False),
    "t4": ("T4", False),
}


def stamp():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _scoped_key(sess_name: str) -> str:
    sess = str(sess_name or "").strip()
    if not sess or ACCOUNT_ID == "default":
        return sess
    return f"{ACCOUNT_ID}--{sess}"


def _is_keepalive_pid_for_session(pid: int, sess_name: str) -> bool:
    """精确校验 PID 为目标会话的存活 keepalive.sh 进程，避免宽泛 bash 匹配或跨会话误匹配。"""
    if pid <= 1:
        return False
    sess = str(sess_name or "").strip()
    if not sess:
        return False
    cmd = ""
    proc_cmd = Path(f"/proc/{pid}/cmdline")
    if proc_cmd.is_file():
        try:
            cmd = proc_cmd.read_bytes().replace(b"\x00", b" ").decode("utf-8", errors="ignore")
        except OSError:
            cmd = ""
    if not cmd:
        try:
            p = subprocess.run(["ps", "-p", str(pid), "-o", "stat=,args="], capture_output=True, text=True, timeout=2)
            out = (p.stdout or "").strip()
            if not out:
                return False
            parts = out.split(None, 1)
            st_str = parts[0].upper() if parts else ""
            if "Z" in st_str or "X" in st_str:
                return False
            cmd = parts[1] if len(parts) > 1 else ""
        except Exception:
            return False
    pat = re.compile(rf"(?:^|[\s/])keepalive\.sh\s+{re.escape(sess)}(?:\s|$)")
    return bool(pat.search(cmd))


def _keepalive_lock_path(ka_key: str) -> Path:
    return PRIVATE_DIR / f".keepalive-{ka_key}.lock"


def _pid_cmdline_matches(pid: int, keywords) -> bool:
    if pid <= 1:
        return False
    cmd = ""
    proc_cmd = Path(f"/proc/{pid}/cmdline")
    if proc_cmd.is_file():
        try:
            cmd = proc_cmd.read_bytes().replace(b"\x00", b" ").decode("utf-8", errors="ignore")
        except OSError:
            cmd = ""
    if not cmd:
        try:
            p = subprocess.run(["ps", "-p", str(pid), "-o", "command="], capture_output=True, text=True, timeout=2)
            cmd = (p.stdout or "").strip()
        except Exception:
            return False
    low = cmd.lower()
    return any(k.lower() in low for k in keywords)


QUOTA_CAP_KEYWORDS = (
    "toomanyassignments",
    "too_many_assignments",
    "too many assignments",
    "too many sessions",
    "max concurrent",
    "maximum concurrent assignments",
    "exceeded maximum concurrent",
    "too_many_active_runtimes",
    "too many active runtimes",
)


def is_quota_cap_error(err_text: str) -> bool:
    low = str(err_text or "").lower()
    return any(k in low for k in QUOTA_CAP_KEYWORDS)


def is_no_runtimes_error(err_text: str) -> bool:
    """区分纯缺货（NO_RUNTIMES）与 429 限流/鉴权/网络异常。"""
    low = str(err_text or "").lower()
    if any(k in low for k in ("429", "rate_limit", "rate limit")):
        return False
    return any(
        k in low
        for k in (
            "no_runtimes",
            "generic::resource_exhausted: assignwithretry",
            "no runtimes available",
        )
    )


def classify_fatal_blocker(err_text: str):
    """识别不可通过盲目重试解决的账号/工作区/账单/风控阻断，返回 (code, title, action_hint) 或 None。"""
    raw = str(err_text or "")
    # 剥离正常过程提示行（如 Creating session ... project=my-workspace-0401），防止项目 ID 含数字/关键词误触阻断
    err_only = re.sub(r"\[colab-api\]\s+Creating session\b[^\n]*?(?=\[colab-api\]|$)", " ", raw, flags=re.I)
    low = err_only.lower().strip()
    if not low or is_no_runtimes_error(low):
        return None
    if any(k in low for k in ("429", "rate_limit", "rate limit", "network_error", "timeout", "503", "unavailable", "deadline_exceeded")):
        return None
    if any(k in low for k in ("captcha", "recaptcha", "are you still there", "verification required", "human verification", "terms of service", "tos_not_accepted", "abuse", "account_restricted", "challenge")):
        return (
            "VERIFICATION_REQUIRED",
            "触发 Google 安全验证或条款确认",
            "请用该账号在浏览器打开 colab.research.google.com 手动连接一次完成验证后，回到账号池点击「重新检测」解锁",
        )
    if any(k in low for k in ("no active gcp", "没有可用的 active gcp", "user_project_missing", "project_error", "无法列举 gcp 项目")):
        return (
            "NO_GCP_PROJECT",
            "账号缺少可用的 GCP 工作区项目",
            "请在 Google Cloud 创建至少一个项目，或在「账号与云盘」为该账号手动填写已有 GCP Project ID 并验证",
        )
    if any(k in low for k in ("service_disabled", "colaboratory.googleapis.com has not been used", "未能启用", "未能在账号 gcp 项目", "api has not been used")):
        return (
            "API_NOT_ENABLED",
            "GCP 项目尚未启用 Colab API",
            "请在 Google Cloud 控制台启用 colaboratory.googleapis.com 服务，或换填已启用该 API 的项目 ID 后重检",
        )
    if any(k in low for k in ("google workspace", "workspace admin", "workspace policy", "organization policy", "org policy", "admin has disabled", "domain policy")):
        return (
            "WORKSPACE_BLOCKED",
            "Google Workspace 组织策略禁用 Colab API",
            "当前企业/教育域账号被管理员限制，请联系管理员放行或改用个人 Google 账号",
        )
    if any(k in low for k in ("billing_disabled", "payment_required", "billing account", "pre-authorization", "payment profile", "billing not enabled")):
        return (
            "BILLING_PENDING",
            "账单/预授权保证金未就绪或待验证",
            "请检查该账号的 Google Pay / Colab 账单与预授权状态，确认生效后回到账号池点击「重新检测」",
        )
    if any(k in low for k in ("insufficient compute units", "compute units exhausted", "out of compute units", "0 compute units", "balance is 0", "not enough compute units")):
        return (
            "ZERO_BALANCE",
            "账号算力余额不足（0 CU）",
            "请为该账号充值计算单元或开通 Colab Pro/Pay-As-You-Go 后点击「重新检测」",
        )
    if any(k in low for k in ("auth_error", "unauthenticated", "invalid_grant", "token expired")) or re.search(r"\b(?:http\s*401|code=401)\b", low):
        return (
            "AUTH_EXPIRED",
            "Colab 登录授权已过期",
            "请在「账号与云盘」为该账号重新完成 Google 网页授权登录",
        )
    if ("permission_denied" in low or re.search(r"\b(?:http\s*403|code=403)\b", low)) and any(k in low for k in ("accelerator", "tier", "subscription", "plan", "eligible", "not allowed", "gpu")):
        return (
            "GPU_TIER_INELIGIBLE",
            "当前账号套餐无权申请所选高配显卡",
            "请检查该账号的 Colab 订阅与额度，或改选该账号支持的显卡型号后重试",
        )
    return None


def env_int(name, default, low=0, high=10**9):
    try:
        v = int(float(os.environ.get(name, default)))
    except (TypeError, ValueError):
        v = default
    return max(low, min(high, v))


def env_bool(name, default=True):
    raw = os.environ.get(name)
    if raw is None or raw == "":
        return default
    return str(raw).strip().lower() in ("1", "true", "yes", "on")


def session_name_for_slot(slug, slot_id):
    return f"{slug}-ninfer" if slot_id == 1 else f"{slug}-ninfer-{slot_id}"


def atomic_write_text(path: Path, text: str):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.parent / f".{path.name}.tmp.{os.getpid()}.{threading.get_ident()}"
    tmp.write_text(text, encoding="utf-8")
    tmp.replace(path)


class IndependentSlotWorker:
    def __init__(self, slot_id: int, plan_path: Path):
        self.slot_id = int(slot_id)
        self.plan_path = Path(plan_path)
        self.pid_file = PRIVATE_DIR / f"slot-{self.slot_id}.pid"
        self.lock_file = PRIVATE_DIR / f"slot-{self.slot_id}.lock"
        self.status_file = PRIVATE_DIR / f"slot-{self.slot_id}.status.json"
        self.pause_file = PRIVATE_DIR / f"slot-{self.slot_id}.paused"
        self.deploy_log = LOG_DIR / f"deploy-slot-{self.slot_id}.log"

        self.stop_event = threading.Event()
        self.active_proc = None
        self.keepalive_proc = None
        self._slot_lock_fh = None

        plan = json.loads(self.plan_path.read_text(encoding="utf-8"))
        self.label = str(plan.get("label") or f"机器 #{self.slot_id}").strip() or f"机器 #{self.slot_id}"
        self.account_id = str(plan.get("accountId") or ACCOUNT_ID or "default").strip().lower() or "default"
        self.account_label = str(plan.get("accountLabel") or ("主账号" if self.account_id == "default" else self.account_id)).strip()
        self.gpu_pool = [
            str(g).strip().lower()
            for g in (plan.get("gpuPool") or ["g4"])
            if str(g).strip().lower() in GPU_SPECS
        ] or ["g4"]
        self.selected_model = plan.get("selectedModel") if isinstance(plan.get("selectedModel"), dict) else None
        self.keepalive_only = bool(plan.get("keepaliveOnly", False))
        self.specs_by_gpu = plan.get("specs_by_gpu") if isinstance(plan.get("specs_by_gpu"), dict) else {}
        self.internal_port = int(plan.get("internalPort") or (GATEWAY_INTERNAL_PORT_BASE + self.slot_id))
        self.drive_models_dir = str(plan.get("driveModelsDir") or os.environ.get("DRIVE_MODELS_DIR") or "LLM_Models")

        self.end_epoch = int(plan.get("end_epoch") or env_int("META_END_EPOCH", 0, 0, 2**31 - 1))
        self.max_usage_seconds = int(plan.get("max_usage_seconds") or env_int("META_MAX_USAGE_SECONDS", 0, 0, 86400 * 30))
        self.retry_wait = int(plan.get("retryWait") or env_int("ACQUIRE_INTERVAL", 90, 5, 600))
        self.max_retry_wait = max(self.retry_wait, int(plan.get("maxRetryWait") or env_int("ACQUIRE_MAX_INTERVAL", 600, 30, 1800)))
        self.circuit_breaker = int(plan.get("circuitBreaker", env_int("ACQUIRE_CIRCUIT_BREAKER", 20, 0, 200)))
        self.keepalive_interval = int(plan.get("interval") or env_int("KEEPALIVE_INTERVAL", 120, 10, 1800))
        self.keepalive_mode = str(plan.get("keepaliveMode") or os.environ.get("KEEPALIVE_MODE", "dual")).strip().lower()
        if self.keepalive_mode not in ("dual", "readonly"):
            self.keepalive_mode = "dual"
        self.keepalive_torch_enabled = bool(plan.get("keepaliveTorchEnabled", env_bool("KEEPALIVE_TORCH_ENABLED", True)))
        self.keepalive_torch_interval = int(plan.get("keepaliveTorchInterval") or env_int("KEEPALIVE_TORCH_INTERVAL", 300, 60, 1800))
        self.reapply_on_recycle = bool(plan.get("reapply", env_bool("REAPPLY_ON_RECYCLE", True)))
        self.reapply_on_deploy_recycle = bool(plan.get("reapplyOnDeployRecycle", env_bool("REAPPLY_ON_DEPLOY_RECYCLE", True)))
        self.assign_backend = str(os.environ.get("COLAB_ASSIGN_BACKEND", "api")).strip().lower()
        self.rate_limit_max = env_int("COLAB_RATE_LIMIT_MAX_PER_MIN", 2, 1, 20)
        self.rate_limit_window = env_int("COLAB_RATE_LIMIT_WINDOW", 62, 10, 300)

        now = int(time.time())
        self.accumulated_usage_seconds = 0
        self._pause_started_at = 0
        self._last_history_sync_ts = 0
        self._last_history_status = ""
        self._history_closed_run_id = ""
        self.state = {
            "run_id": timing_history.generate_run_id(self.slot_id, ts=now),
            "slot_id": self.slot_id,
            "pid": os.getpid(),
            "label": self.label,
            "account_id": self.account_id,
            "account_label": self.account_label,
            "state": "acquiring",
            "paused": False,
            "session": "",
            "gpu": "",
            "gpu_pool": list(self.gpu_pool),
            "preferred_gpu": self.gpu_pool[0],
            "model_id": "" if self.keepalive_only else str((self.selected_model or {}).get("model_id") or (self.selected_model or {}).get("id") or ""),
            "model_name": "仅保活（不部署模型）" if self.keepalive_only else str((self.selected_model or {}).get("name") or ""),
            "modality": "" if self.keepalive_only else str((self.selected_model or {}).get("modality") or ""),
            "engine": "" if self.keepalive_only else str((self.selected_model or {}).get("engine") or ""),
            "max_context": 0 if self.keepalive_only else int((self.selected_model or {}).get("max_context") or 0),
            "aliases": [] if self.keepalive_only else [
                str(a).strip() for a in ((self.selected_model or {}).get("aliases") or []) if str(a).strip()
            ],
            "keepalive_only": self.keepalive_only,
            "internal_port": self.internal_port,
            "round": 1,
            "run_started_at": now,
            "acquire_started_at": now,
            "acquired_at": 0,
            "deploy_started_at": 0,
            "online_since": 0,
            "paused_seconds": 0,
            "deploy_retries": 0,
            "attempts_round": 0,
            "fail_streak": 0,
            "next_retry_at": 0,
            "last_error": "",
            "blocker_code": "",
            "blocker_title": "",
            "blocker_action": "",
            "blocker_gpu": "",
            "quota_cap": False,
            "deploy_log": str(self.deploy_log),
            "stage_timings": {},
            "updated_at": stamp(),
        }

    def log_window(self, msg):
        LOG_DIR.mkdir(parents=True, exist_ok=True)
        try:
            with open(WINDOW_LOG, "a", encoding="utf-8") as f:
                f.write(f"{stamp()} [{self.label}] {msg}\n")
        except OSError:
            pass

    def log_acquire(self, slug, msg):
        LOG_DIR.mkdir(parents=True, exist_ok=True)
        try:
            with open(ACQUIRE_LOG, "a", encoding="utf-8") as f:
                f.write(f"{stamp()} [{slug}] {msg} [槽位{self.slot_id}]\n")
        except OSError:
            pass

    def _current_paused_seconds(self, now_ts=None):
        now = int(time.time()) if now_ts is None else int(now_ts)
        base = max(0, int(self.state.get("paused_seconds") or 0))
        if self._pause_started_at > 0:
            return base + max(0, now - self._pause_started_at)
        return base

    def _sync_pause_clock(self, is_paused, now_ts=None):
        now = int(time.time()) if now_ts is None else int(now_ts)
        if is_paused:
            if self._pause_started_at <= 0:
                self._pause_started_at = now
        elif self._pause_started_at > 0:
            self.state["paused_seconds"] = max(0, int(self.state.get("paused_seconds") or 0)) + max(0, now - self._pause_started_at)
            self._pause_started_at = 0

    def _load_retention_cfg(self):
        cfg_file = PRIVATE_DIR / "console_config.json"
        if not cfg_file.is_file():
            return timing_history.normalize_retention_config({})
        try:
            data = json.loads(cfg_file.read_text(encoding="utf-8"))
            return timing_history.normalize_retention_config((data or {}).get("historyRetention"))
        except Exception:
            return timing_history.normalize_retention_config({})

    def _build_current_stage_timings(self, now_ts=None, ended_at=0):
        now = int(time.time()) if now_ts is None else int(now_ts)
        return timing_history.build_stage_timings(
            state=self.state.get("state") or "acquiring",
            acquire_started_at=int(self.state.get("acquire_started_at") or 0),
            acquired_at=int(self.state.get("acquired_at") or 0),
            deploy_started_at=int(self.state.get("deploy_started_at") or 0),
            online_since=int(self.state.get("online_since") or 0),
            ended_at=int(ended_at or 0),
            paused_seconds=self._current_paused_seconds(now),
            keepalive_only=bool(self.keepalive_only),
            attempts_round=int(self.state.get("attempts_round") or 0),
            deploy_retries=int(self.state.get("deploy_retries") or 0),
            deploy_log_path=self.deploy_log,
            now_ts=now,
        )

    def _sync_history(self, status_override=None, end_reason="", ended_at=0, force=False):
        run_id = str(self.state.get("run_id") or "").strip()
        if not run_id:
            return
        now = int(time.time())
        st_raw = str(status_override or self.state.get("state") or "running").strip().lower()
        if st_raw in ("acquiring", "paused", "deploying"):
            hist_status = "running"
        elif st_raw in timing_history.ALL_STATUSES:
            hist_status = st_raw
        else:
            hist_status = "running"

        is_terminal = hist_status in timing_history.TERMINAL_STATUSES
        if is_terminal and self._history_closed_run_id == run_id and not force:
            return
        if not force and hist_status == self._last_history_status and (now - self._last_history_sync_ts) < 30:
            return

        end_ts = int(ended_at or (now if is_terminal else 0))
        stages = self._build_current_stage_timings(now_ts=now, ended_at=end_ts)
        self.state["stage_timings"] = stages
        online_dur = max(0, int((stages.get("online") or {}).get("duration_s") or 0))
        if is_terminal and self.state.get("online_since", 0) > 0:
            online_dur = max(online_dur, max(0, end_ts - int(self.state["online_since"])))
        record = {
            "run_id": run_id,
            "slot_id": self.slot_id,
            "slot_label": self.label,
            "account_id": self.account_id,
            "account_label": self.account_label,
            "gpu_pool": list(self.gpu_pool),
            "acquired_gpu": str(self.state.get("gpu") or ""),
            "session_name": str(self.state.get("session") or ""),
            "model_id": str(self.state.get("model_id") or ""),
            "model_name": str(self.state.get("model_name") or ""),
            "engine": str(self.state.get("engine") or ""),
            "modality": str(self.state.get("modality") or ""),
            "keepalive_only": bool(self.keepalive_only),
            "cache_source": str(stages.get("cache_source") or "none"),
            "round_num": int(self.state.get("round") or 1),
            "attempts_count": int(self.state.get("attempts_round") or 0),
            "deploy_retries": int(self.state.get("deploy_retries") or 0),
            "paused_seconds": self._current_paused_seconds(now),
            "started_at": int(self.state.get("acquire_started_at") or self.state.get("run_started_at") or now),
            "acquired_at": int(self.state.get("acquired_at") or 0),
            "online_at": int(self.state.get("online_since") or 0),
            "ended_at": end_ts,
            "acquire_duration_s": int((stages.get("acquire") or {}).get("duration_s") or 0),
            "deploy_duration_s": int((stages.get("deploy") or {}).get("duration_s") or 0),
            "cold_start_duration_s": int(stages.get("cold_start_duration_s") or 0),
            "online_duration_s": online_dur,
            "stage_timings": stages,
            "status": hist_status,
            "end_reason": str(end_reason or self.state.get("last_error") or ""),
            "updated_at": now,
        }
        retention_cfg = self._load_retention_cfg() if is_terminal else None
        timing_history.upsert_run(
            record,
            db_path=timing_history.get_db_path(PRIVATE_DIR),
            retention_cfg=retention_cfg,
        )
        self._last_history_sync_ts = now
        self._last_history_status = hist_status
        if is_terminal:
            self._history_closed_run_id = run_id

    def write_status(self):
        now = int(time.time())
        is_paused = self.pause_file.is_file()
        self._sync_pause_clock(is_paused, now_ts=now)
        self.state["paused"] = is_paused
        self.state["stage_timings"] = self._build_current_stage_timings(now_ts=now)
        self.state["updated_at"] = stamp()
        try:
            atomic_write_text(self.status_file, json.dumps(self.state, ensure_ascii=False, indent=2))
        except OSError:
            pass
        self._sync_history(force=False)

    def current_usage_seconds(self):
        total = self.accumulated_usage_seconds
        if self.state["state"] == "online" and self.state["online_since"] > 0:
            total += max(0, int(time.time()) - int(self.state["online_since"]))
        return total

    def window_open(self):
        if self.stop_event.is_set():
            return False
        if self.end_epoch > 0 and int(time.time()) >= self.end_epoch:
            return False
        if self.max_usage_seconds > 0 and self.current_usage_seconds() >= self.max_usage_seconds:
            return False
        return True

    def _run_cancellable(self, cmd, env=None, timeout=120, log_file=None):
        fh = None
        tmp_fh = None
        proc = None
        if log_file is not None:
            LOG_DIR.mkdir(parents=True, exist_ok=True)
            fh = open(log_file, "a", encoding="utf-8")
            stdout_target = fh
        else:
            # 使用临时文件接管 stdout/stderr，避免子进程大量输出撑满 PIPE 缓冲区导致死锁
            tmp_fh = tempfile.TemporaryFile(mode="w+", encoding="utf-8", errors="replace")
            stdout_target = tmp_fh
        stderr_target = subprocess.STDOUT
        try:
            proc = subprocess.Popen(
                cmd,
                cwd=str(ROOT),
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=stdout_target,
                stderr=stderr_target,
                text=True,
                start_new_session=True,
            )
            self.active_proc = proc
            deadline = time.monotonic() + timeout
            out = ""
            while True:
                rc = proc.poll()
                if rc is not None:
                    if tmp_fh is not None:
                        tmp_fh.seek(0)
                        out = tmp_fh.read() or ""
                    return rc, out
                if self.stop_event.is_set() or time.monotonic() >= deadline:
                    try:
                        os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
                    except OSError:
                        try:
                            proc.terminate()
                        except OSError:
                            pass
                    try:
                        proc.wait(timeout=8)
                    except subprocess.TimeoutExpired:
                        try:
                            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
                        except OSError:
                            pass
                        try:
                            proc.wait(timeout=5)
                        except subprocess.TimeoutExpired:
                            pass
                    if tmp_fh is not None:
                        try:
                            tmp_fh.seek(0)
                            out = tmp_fh.read() or ""
                        except Exception:
                            out = ""
                    return (130 if self.stop_event.is_set() else 124), out
                time.sleep(0.35)
        finally:
            if self.active_proc is proc:
                self.active_proc = None
            if tmp_fh is not None:
                try:
                    tmp_fh.close()
                except Exception:
                    pass
            if fh is not None:
                fh.close()

    def probe_session(self, sess_name, mode="session"):
        rc, out = self._run_cancellable(
            ["python3", str(ROOT / "scripts" / "ninfer" / "colab_state.py"), mode, sess_name],
            timeout=30,
        )
        raw_lines = [ln.strip() for ln in (out or "").splitlines() if ln.strip()]
        valid_states = ("ONLINE", "OFFLINE", "UNKNOWN", "OCCUPIED")
        status_lines = [ln for ln in raw_lines if ln in valid_states]
        diag_lines = [ln for ln in raw_lines if ln not in valid_states]
        self._last_probe_reason = (diag_lines[-1][:140] if diag_lines else (f"rc={rc}" if rc != 0 else ""))
        return status_lines[-1] if (rc == 0 and status_lines) else "UNKNOWN"

    def start_keepalive(self, sess_name):
        if self.keepalive_proc is not None and self.keepalive_proc.poll() is None:
            return
        ka_key = _scoped_key(sess_name)
        pid_file = PRIVATE_DIR / f"keepalive-{ka_key}.pid"
        PRIVATE_DIR.mkdir(parents=True, exist_ok=True)
        lock_file = _keepalive_lock_path(ka_key)
        with open(lock_file, "a+", encoding="utf-8") as lfh:
            fcntl.flock(lfh.fileno(), fcntl.LOCK_EX)
            try:
                if self.keepalive_proc is not None and self.keepalive_proc.poll() is None:
                    return
                if pid_file.is_file():
                    try:
                        kp = int(pid_file.read_text(encoding="utf-8").strip())
                        if _is_keepalive_pid_for_session(kp, sess_name):
                            os.kill(kp, 0)
                            return
                    except Exception:
                        pass
                env = os.environ.copy()
                env["COLAB_PRIVATE_DIR"] = str(PRIVATE_DIR)
                env["COLAB_ACCOUNT_ID"] = ACCOUNT_ID
                env["KEEPALIVE_MODE"] = self.keepalive_mode
                env["KEEPALIVE_TORCH_ENABLED"] = "true" if self.keepalive_torch_enabled else "false"
                env["KEEPALIVE_TORCH_INTERVAL"] = str(self.keepalive_torch_interval)
                LOG_DIR.mkdir(parents=True, exist_ok=True)
                with open(WINDOW_LOG, "a", encoding="utf-8") as lf:
                    self.keepalive_proc = subprocess.Popen(
                        ["bash", str(ROOT / "scripts" / "ninfer" / "keepalive.sh"), sess_name, str(self.keepalive_interval)],
                        cwd=str(ROOT),
                        env=env,
                        stdin=subprocess.DEVNULL,
                        stdout=lf,
                        stderr=subprocess.STDOUT,
                        start_new_session=True,
                    )
            finally:
                fcntl.flock(lfh.fileno(), fcntl.LOCK_UN)

    def stop_keepalive(self, sess_name):
        ka_key = _scoped_key(sess_name) if sess_name else ""
        lock_fh = None
        if ka_key:
            try:
                PRIVATE_DIR.mkdir(parents=True, exist_ok=True)
                lock_fh = open(_keepalive_lock_path(ka_key), "a+", encoding="utf-8")
                fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX)
            except OSError:
                if lock_fh is not None:
                    try:
                        lock_fh.close()
                    except OSError:
                        pass
                lock_fh = None
        try:
            if self.keepalive_proc is not None:
                try:
                    os.killpg(os.getpgid(self.keepalive_proc.pid), signal.SIGTERM)
                except OSError:
                    try:
                        self.keepalive_proc.terminate()
                    except OSError:
                        pass
                try:
                    self.keepalive_proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    try:
                        os.killpg(os.getpgid(self.keepalive_proc.pid), signal.SIGKILL)
                    except OSError:
                        try:
                            self.keepalive_proc.kill()
                        except OSError:
                            pass
                    try:
                        self.keepalive_proc.wait(timeout=3)
                    except Exception:
                        pass
                except Exception:
                    pass
                self.keepalive_proc = None
            if not sess_name:
                return
            pid_file = PRIVATE_DIR / f"keepalive-{ka_key}.pid"
            if pid_file.is_file():
                try:
                    kp = int(pid_file.read_text(encoding="utf-8").strip())
                    if _is_keepalive_pid_for_session(kp, sess_name):
                        try:
                            my_pgid = os.getpgrp()
                            target_pgid = os.getpgid(kp)
                        except OSError:
                            my_pgid, target_pgid = -1, -1
                        try:
                            if target_pgid > 1 and target_pgid != my_pgid:
                                os.killpg(target_pgid, signal.SIGTERM)
                            else:
                                os.kill(kp, signal.SIGTERM)
                        except OSError:
                            pass
                        deadline = time.monotonic() + 5.0
                        while time.monotonic() < deadline and _is_keepalive_pid_for_session(kp, sess_name):
                            time.sleep(0.15)
                        if _is_keepalive_pid_for_session(kp, sess_name):
                            try:
                                if target_pgid > 1 and target_pgid != my_pgid:
                                    os.killpg(target_pgid, signal.SIGKILL)
                                else:
                                    os.kill(kp, signal.SIGKILL)
                            except OSError:
                                pass
                except Exception:
                    pass
                pid_file.unlink(missing_ok=True)
        finally:
            if lock_fh is not None:
                try:
                    fcntl.flock(lock_fh.fileno(), fcntl.LOCK_UN)
                except OSError:
                    pass
                try:
                    lock_fh.close()
                except OSError:
                    pass

    def stop_local_forward(self, sess_name):
        if not sess_name:
            return
        fwd_key = _scoped_key(sess_name)
        fwd_pid_file = PRIVATE_DIR / f"local-forward-{fwd_key}.pid"
        if fwd_pid_file.is_file():
            try:
                fp = int(fwd_pid_file.read_text(encoding="utf-8").strip())
                if _pid_cmdline_matches(fp, ("ssh", "colab")):
                    os.kill(fp, signal.SIGTERM)
            except Exception:
                pass
            fwd_pid_file.unlink(missing_ok=True)

    def calc_backoff(self, streak, *, is_no_runtimes=False, switching_gpu=False):
        """计算退避秒数：
        - 按完整扫完机型池的轮次计算指数翻倍，避免多机型串行轮询过快触发长退避；
        - 纯缺货（NO_RUNTIMES）且同轮切换不同机型时仅做 5s 短间隔（由全局 2/min rate_limiter 控频）；
        - 纯缺货扫完一整轮后维持短退避（<=50s+抖动），只有 429/鉴权/网络异常才指数翻倍到 max_retry_wait。
        """
        pool_len = max(1, len(self.gpu_pool))
        round_streak = max(1, (max(1, int(streak)) - 1) // pool_len + 1)
        if is_no_runtimes:
            if switching_gpu and pool_len > 1:
                return min(self.max_retry_wait, min(self.retry_wait, 5))
            base = min(self.retry_wait, 50)
            wait_sec = base + random.randint(0, 8)
            return min(self.max_retry_wait, wait_sec)
        wait_sec = self.retry_wait
        if round_streak >= 4:
            step = min(4, (round_streak - 1) // 3)
            wait_sec = self.retry_wait * (2 ** step)
        jitter_cap = min(15, wait_sec // 10)
        if jitter_cap > 0:
            wait_sec += random.randint(0, jitter_cap)
        return min(self.max_retry_wait, wait_sec)

    def wait_rate_slot(self):
        if self.assign_backend == "cli":
            return 0
        rl = ROOT / "scripts" / "ninfer" / "rate_limiter.py"
        if not rl.is_file():
            return 0
        try:
            p = subprocess.run(
                ["python3", str(rl), str(RATE_STATE), "--max", str(self.rate_limit_max), "--window", str(self.rate_limit_window)],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=10,
            )
            w = int((p.stdout or "0").strip() or "0")
            return max(0, w + (self.slot_id - 1)) if w > 0 else 0
        except Exception:
            return 0

    def reset_for_reacquire(self, inc_round=False, prev_status="recycled", prev_reason="会话下线，自动重置重抢"):
        now = int(time.time())
        self._sync_pause_clock(False, now_ts=now)
        # 归档封口上一轮运行记录，再开启新一轮 run_id
        self._sync_history(status_override=prev_status, end_reason=prev_reason, ended_at=now, force=True)
        if inc_round:
            self.state["round"] = int(self.state["round"]) + 1
        self._pause_started_at = 0
        self._last_history_sync_ts = 0
        self._last_history_status = ""
        self._history_closed_run_id = ""
        self.state.update({
            "run_id": timing_history.generate_run_id(self.slot_id, ts=now),
            "state": "acquiring",
            "session": "",
            "gpu": "",
            "max_context": 0 if self.keepalive_only else int((self.selected_model or {}).get("max_context") or 0),
            "aliases": [] if self.keepalive_only else [
                str(a).strip() for a in ((self.selected_model or {}).get("aliases") or []) if str(a).strip()
            ],
            "acquire_started_at": now,
            "acquired_at": 0,
            "deploy_started_at": 0,
            "online_since": 0,
            "paused_seconds": 0,
            "deploy_retries": 0,
            "attempts_round": 0,
            "fail_streak": 0,
            "next_retry_at": 0,
            "last_error": "",
            "blocker_code": "",
            "blocker_title": "",
            "blocker_action": "",
            "blocker_gpu": "",
            "quota_cap": False,
        })
        self.write_status()
        self._sync_history(status_override="running", force=True)

    def _owns_pid_file(self):
        if not self.pid_file.is_file():
            return True
        try:
            recorded = int(self.pid_file.read_text(encoding="utf-8").strip())
            return recorded == os.getpid()
        except Exception:
            return True

    def _acquire_slot_lock(self):
        PRIVATE_DIR.mkdir(parents=True, exist_ok=True)
        fh = open(self.lock_file, "a+", encoding="utf-8")
        try:
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            fh.close()
            return False
        self._slot_lock_fh = fh
        return True

    def _release_slot_lock(self):
        fh = self._slot_lock_fh
        self._slot_lock_fh = None
        if fh is not None:
            try:
                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
            except Exception:
                pass
            try:
                fh.close()
            except Exception:
                pass

    def cleanup_session(self, reason="收到单台停止信号"):
        now = int(time.time())
        self._sync_pause_clock(False, now_ts=now)
        sess = self.state.get("session") or ""
        prev_state = str(self.state.get("state") or "")
        # 先把当前轮次终态归档进 SQLite（保留 circuit_open/quota_cap/blocked 语义；未抢到即停止记为 cancelled）
        if prev_state in ("circuit_open", "quota_cap", "blocked", "deploy_failed", "recycled"):
            final_status = prev_state
        elif not self.state.get("acquired_at"):
            final_status = "cancelled"
        else:
            final_status = "stopped"
        if self._history_closed_run_id != self.state.get("run_id"):
            self._sync_history(
                status_override=final_status,
                end_reason=self.state.get("last_error") or reason,
                ended_at=now,
                force=True,
            )
        if self.state.get("online_since", 0) > 0:
            self.accumulated_usage_seconds += max(0, now - int(self.state["online_since"]))
            self.state["online_since"] = 0
        self.stop_keepalive(sess)
        self.stop_local_forward(sess)
        if sess:
            self.log_window(f"仅释放本台实例 {sess}（{reason}），不影响其他机器")
            try:
                subprocess.run(["colab", "stop", "-s", sess], stdin=subprocess.DEVNULL, capture_output=True, timeout=35)
            except Exception:
                pass
        # 若仍归属本进程才更新状态与清理标记文件，绝不误删新启动同槽位进程的 PID 与状态
        if self._owns_pid_file():
            preserve_circuit = self.state.get("state") in ("circuit_open", "quota_cap", "blocked")
            if not preserve_circuit:
                self.state["state"] = "stopped"
                self.state["last_error"] = ""
                self.state["blocker_code"] = ""
                self.state["blocker_title"] = ""
                self.state["blocker_action"] = ""
                self.state["blocker_gpu"] = ""
            self.state["session"] = ""
            self.state["pid"] = 0
            self.write_status()
            self.pid_file.unlink(missing_ok=True)
            self.pause_file.unlink(missing_ok=True)
        self._release_slot_lock()

    def run(self):
        def _on_sig(_signum, _frame):
            # 严禁在单线程信号回调中获取非可重入锁，直接读取引用防止自死锁
            self.stop_event.set()
            p = self.active_proc
            if p is not None:
                try:
                    os.killpg(os.getpgid(p.pid), signal.SIGTERM)
                except OSError:
                    try:
                        p.terminate()
                    except OSError:
                        pass

        signal.signal(signal.SIGTERM, _on_sig)
        signal.signal(signal.SIGINT, _on_sig)

        if not self._acquire_slot_lock():
            self.log_window(f"检测到槽位 #{self.slot_id} 已有同槽工作进程持锁运行，放弃重复启动 (PID {os.getpid()})")
            return

        PRIVATE_DIR.mkdir(parents=True, exist_ok=True)
        atomic_write_text(self.pid_file, str(os.getpid()))
        self.log_window(
            f"独立工作进程启动 (PID {os.getpid()})：机型池 {','.join(self.gpu_pool)}，"
            f"目标 {'仅保活' if self.keepalive_only else (self.state['model_name'] or '默认模型')}，内部端口 {self.internal_port}"
        )
        self.write_status()

        try:
            while self.window_open():
                # 阶段 1：独立抢卡
                acquired_slug = ""
                acquired_sess = ""
                cand_idx = 0
                unknown_streak = 0
                last_unknown_reason = ""
                self.log_acquire(
                    self.gpu_pool[0],
                    f"START 开始探测并排队抢卡（机型池 {','.join(self.gpu_pool)}，目标 {self.state['model_name']}）",
                )

                while self.window_open() and not acquired_sess:
                    if self.pause_file.is_file():
                        self.state["state"] = "paused"
                        self.write_status()
                        self.stop_event.wait(2)
                        continue
                    if self.state["state"] == "paused":
                        self.state["state"] = "acquiring"
                        self.write_status()

                    slug = self.gpu_pool[cand_idx % len(self.gpu_pool)]
                    cand_idx += 1
                    api_gpu, high_mem = GPU_SPECS[slug]
                    sess_name = session_name_for_slot(slug, self.slot_id)

                    # 硬限制 1 账号 1 台机器：用 exclusive=True 的 allocate 模式，账号下存在任何未认领 [?] 或其他活跃会话均禁止开新机
                    st = self.probe_session(sess_name, mode="allocate")
                    if st == "ONLINE":
                        acquired_slug, acquired_sess = slug, sess_name
                        self.state["session"] = sess_name
                        self.log_acquire(slug, f"READY session={sess_name}（已存在直接接管）")
                        break
                    if st != "OFFLINE":
                        reason = getattr(self, "_last_probe_reason", "") or "状态未明"
                        reason_low = reason.lower()
                        if st == "OCCUPIED" or "untracked assignment" in reason_low or "another session is active" in reason_low:
                            self.state["state"] = "quota_cap"
                            self.state["quota_cap"] = True
                            self.state["next_retry_at"] = 0
                            self.state["last_error"] = (
                                f"检测到该账号云端已有运行中/未认领实例（{reason}），已自动停止本台抢卡（绝不释放外部机器）；"
                                "如需本端管理请去「云端已有实例」接管或换号"
                            )
                            self.write_status()
                            self.log_acquire(slug, f"OCCUPIED 检测到账号云端已有在线实例，立即自动停止本台抢卡（{reason}）")
                            self.log_window(f"检测到账号云端已有在线/未认领实例（{reason}），已自动停止本台抢卡（未释放外部机器）")
                            return
                        unknown_streak += 1
                        self.state["last_error"] = f"云端会话状态未确认（{reason}），15s 后复探"
                        self.write_status()
                        if unknown_streak == 1 or reason != last_unknown_reason or unknown_streak % 4 == 0:
                            self.log_acquire(slug, f"PROBE state={st} reason={reason}（第 {unknown_streak} 次，15s 后复探）")
                            last_unknown_reason = reason
                        self.stop_event.wait(15)
                        continue
                    unknown_streak = 0
                    last_unknown_reason = ""

                    wait_rl = self.wait_rate_slot()
                    if wait_rl > 0:
                        self.state["next_retry_at"] = int(time.time()) + wait_rl
                        self.write_status()
                        self.stop_event.wait(wait_rl)
                        continue

                    if not self.window_open() or self.pause_file.is_file():
                        continue

                    self.state["attempts_round"] += 1
                    self.state["preferred_gpu"] = slug
                    self.state["next_retry_at"] = 0
                    self.write_status()

                    if self.assign_backend == "cli":
                        cmd = ["colab", "new", "-s", sess_name, "--gpu", api_gpu]
                        if high_mem:
                            cmd.append("--high-mem")
                    else:
                        cmd = ["python3", str(ROOT / "scripts" / "ninfer" / "colab_api_assign.py"), "-s", sess_name, "--gpu", api_gpu]
                        if high_mem:
                            cmd.append("--high-mem")

                    rc, out = self._run_cancellable(cmd, timeout=110)
                    if "Session READY" in out:
                        # 抢卡成功的瞬间立即登记 session，避免窗口恰在此刻到期跳过 cleanup_session 导致云端孤儿扣费
                        self.state["session"] = sess_name
                        if self.stop_event.is_set():
                            break
                        acquired_slug, acquired_sess = slug, sess_name
                        self.log_acquire(slug, f"READY session={sess_name}")
                        break
                    if self.stop_event.is_set():
                        break

                    raw_out = (out or "").strip()
                    if "Traceback (most recent call last):" in raw_out:
                        tb_lines = [ln.strip() for ln in raw_out.splitlines() if ln.strip()]
                        tail_err = tb_lines[-1] if tb_lines else raw_out
                        one_line = f"分配脚本异常：{tail_err}"[:400]
                    else:
                        one_line = re.sub(r"\s+", " ", raw_out)[:400] or f"分配失败 rc={rc}"
                    is_quota_cap = is_quota_cap_error(one_line)
                    if is_quota_cap:
                        self.state["state"] = "quota_cap"
                        self.state["quota_cap"] = True
                        self.state["blocker_code"] = "CLOUD_OCCUPIED"
                        self.state["blocker_title"] = "账号云端已有运行中实例"
                        self.state["blocker_action"] = "请接管/释放云端已有实例，或切换其他空闲账号"
                        self.state["next_retry_at"] = 0
                        self.state["last_error"] = (
                            "触发 Google 单账号并发上限（同账号云端已有活跃实例），已自动停止本台抢卡（绝不释放外部机器）；"
                            "请去「云端已有实例」接管或切换其他账号"
                        )
                        self.write_status()
                        self.log_acquire(slug, f"OCCUPIED 触发 Google 单账号并发上限，立即自动停止本台抢卡（{one_line}）")
                        self.log_window("触发 Google 单账号并发上限（账号云端已有实例），已自动停止本台抢卡")
                        return

                    fatal_blocker = classify_fatal_blocker(one_line)
                    if fatal_blocker is not None:
                        b_code, b_title, b_action = fatal_blocker
                        self.state["state"] = "blocked"
                        self.state["blocker_code"] = b_code
                        self.state["blocker_title"] = b_title
                        self.state["blocker_action"] = b_action
                        self.state["blocker_gpu"] = slug if b_code == "GPU_TIER_INELIGIBLE" else ""
                        self.state["next_retry_at"] = 0
                        self.state["last_error"] = f"{b_title}：{b_action}（原始回执：{one_line[:180]}）"
                        self.write_status()
                        self.log_acquire(slug, f"BLOCKED [{b_code}] {b_title}，立即优雅停抢避免空转（{one_line}）")
                        self.log_window(f"触发不可重试阻断 [{b_code}] {b_title}，已立即停抢：{b_action}")
                        return

                    self.state["fail_streak"] += 1
                    streak_now = self.state["fail_streak"]
                    pool_len = max(1, len(self.gpu_pool))
                    no_rt = is_no_runtimes_error(one_line)
                    switching_gpu = pool_len > 1 and (cand_idx % pool_len != 0)
                    wait_s = self.calc_backoff(streak_now, is_no_runtimes=no_rt, switching_gpu=switching_gpu)
                    self.state["last_error"] = one_line
                    self.state["next_retry_at"] = int(time.time()) + wait_s
                    self.write_status()
                    self.log_acquire(slug, f"FAIL (连败 {streak_now} 次，退避 {wait_s}s) {one_line}")

                    # 熔断阈值按完整轮次衡量（单机型等价于原次数，多机型避免刚试几遍就整台熔断）
                    cb_effective = self.circuit_breaker * pool_len if self.circuit_breaker > 0 else 0
                    if cb_effective > 0 and streak_now >= cb_effective:
                        self.state["state"] = "circuit_open"
                        self.write_status()
                        self.log_acquire(slug, f"CIRCUIT_OPEN 连续失败 {streak_now} 次")
                        self.log_window(f"连续失败 {streak_now} 次触发单台熔断（不影响其他机器）")
                        return
                    self.stop_event.wait(wait_s)

                if not acquired_sess or not self.window_open():
                    break

                # 阶段 2：抢到即保活 + 部署（或仅保活直接上线）
                now_acq = int(time.time())
                self._sync_pause_clock(False, now_ts=now_acq)
                self.state["session"] = acquired_sess
                self.state["gpu"] = acquired_slug
                self.state["acquired_at"] = now_acq
                self.state["fail_streak"] = 0
                self.state["next_retry_at"] = 0
                self.state["last_error"] = ""
                self.start_keepalive(acquired_sess)

                if self.keepalive_only:
                    self.state["state"] = "online"
                    self.state["deploy_started_at"] = now_acq
                    self.state["online_since"] = now_acq
                    self.write_status()
                    self._sync_history(status_override="online", force=True)
                    self.log_window(f"抢到 {acquired_sess}（仅保活模式），已直接进入防回收护航在线态")
                    deployed_ok = True
                    recycled_during_deploy = False
                else:
                    slot_spec = self.specs_by_gpu.get(acquired_slug)
                    if isinstance(slot_spec, dict) and slot_spec:
                        spec_ctx = int(slot_spec.get("max_context") or 0)
                        if str(slot_spec.get("engine") or "").strip() == "llama.cpp":
                            ea = slot_spec.get("engine_args") if isinstance(slot_spec.get("engine_args"), dict) else {}
                            if ea.get("ctx_size"):
                                spec_ctx = int(ea["ctx_size"])
                            elif spec_ctx > 0:
                                spec_ctx = min(spec_ctx, 65536)
                        if spec_ctx > 0:
                            self.state["max_context"] = spec_ctx
                        spec_aliases = slot_spec.get("aliases")
                        if isinstance(spec_aliases, list):
                            self.state["aliases"] = [str(a).strip() for a in spec_aliases if str(a).strip()]
                    self.state["state"] = "deploying"
                    self.state["deploy_started_at"] = now_acq
                    self.write_status()
                    self._sync_history(status_override="running", force=True)
                    self.log_window(f"抢到 {acquired_sess}（{acquired_slug.upper()}），开始部署到内部端口 {self.internal_port}")
                    deployed_ok = False
                    recycled_during_deploy = False
                    for attempt in range(1, 4):
                        if not self.window_open():
                            break
                        deploy_env = os.environ.copy()
                        deploy_env["DRIVE_MODELS_DIR"] = self.drive_models_dir
                        deploy_env["NINFER_SESSION"] = acquired_sess
                        deploy_env["NINFER_GPU_ID"] = acquired_slug
                        deploy_env["NINFER_SLOT_ID"] = str(self.slot_id)
                        deploy_env["NINFER_LOCAL_FORWARD_PORT"] = str(self.internal_port)
                        deploy_env["NINFER_DEPLOY_LOG"] = str(self.deploy_log)
                        slot_spec = self.specs_by_gpu.get(acquired_slug)
                        if isinstance(slot_spec, dict) and slot_spec:
                            spec_tmp = PRIVATE_DIR / f"deploy-spec-slot-{self.slot_id}-{int(time.time())}.json"
                            atomic_write_text(spec_tmp, json.dumps(slot_spec, ensure_ascii=False, indent=2))
                            deploy_env["NINFER_DEPLOY_SPEC"] = str(spec_tmp)
                        rc, _ = self._run_cancellable(
                            ["bash", str(ROOT / "scripts" / "ninfer" / "deploy-unified.sh")],
                            env=deploy_env,
                            timeout=3600,
                            log_file=WINDOW_LOG,
                        )
                        if self.stop_event.is_set():
                            break
                        if rc == 0:
                            deployed_ok = True
                            break
                        post_st = "OFFLINE" if rc == 42 else self.probe_session(acquired_sess, mode="session")
                        if post_st == "OFFLINE":
                            recycled_during_deploy = True
                            self.stop_keepalive(acquired_sess)
                            self.stop_local_forward(acquired_sess)
                            self.state["session"] = ""
                            self.log_window(f"部署途中 {acquired_sess} 被平台回收 (rc={rc})")
                            break
                        self.state["deploy_retries"] = attempt
                        self.write_status()
                        self._sync_history(status_override="running", force=True)
                        self.log_window(f"{acquired_sess} 第 {attempt}/3 次部署未确认 (rc={rc})，仍在同机复查重试")
                        if attempt < 3:
                            self.stop_event.wait(30)

                if not self.window_open():
                    break

                if recycled_during_deploy:
                    if self.reapply_on_deploy_recycle and self.window_open():
                        self.reset_for_reacquire(inc_round=True, prev_status="recycled", prev_reason="部署途中会话被平台回收，自动重抢")
                        continue
                    self.state["state"] = "recycled"
                    self.state["last_error"] = "部署途中会话被平台回收"
                    break

                if not deployed_ok:
                    self.stop_keepalive(acquired_sess)
                    self.stop_local_forward(acquired_sess)
                    try:
                        subprocess.run(["colab", "stop", "-s", acquired_sess], stdin=subprocess.DEVNULL, capture_output=True, timeout=35)
                    except Exception as stop_exc:
                        self.log_window(f"释放故障实例 {acquired_sess} 异常：{stop_exc}")
                    self.state["session"] = ""
                    if self.reapply_on_deploy_recycle and self.window_open():
                        self.reset_for_reacquire(inc_round=True, prev_status="deploy_failed", prev_reason="同机连续 3 次部署失败，已释放并重抢")
                        continue
                    self.state["state"] = "deploy_failed"
                    self.state["last_error"] = "同机连续 3 次部署失败，已释放故障实例"
                    break

                # 阶段 3：在线巡检（仅保活模式已在阶段 2 落盘 online，跳过误导性网关上线日志）
                if not self.keepalive_only:
                    self.state["state"] = "online"
                    if not self.state["online_since"]:
                        self.state["online_since"] = int(time.time())
                    self.write_status()
                    self._sync_history(status_override="online", force=True)
                    self.log_window(f"{acquired_sess} 已上线并自动注册至统一路由网关（内部端口 {self.internal_port}）")

                while self.window_open():
                    self.stop_event.wait(45)
                    if not self.window_open():
                        break
                    st = self.probe_session(acquired_sess, mode="session")
                    if st == "OFFLINE":
                        now_off = int(time.time())
                        # 先保留 online_since 完成历史封口，再累加并清零，避免 online_duration_s 归零丢失
                        self.stop_keepalive(acquired_sess)
                        self.stop_local_forward(acquired_sess)
                        self.log_window(f"{acquired_sess} 已下线")
                        if self.reapply_on_recycle and self.window_open():
                            if self.state["online_since"] > 0:
                                self.accumulated_usage_seconds += max(0, now_off - int(self.state["online_since"]))
                            self.reset_for_reacquire(inc_round=True, prev_status="recycled", prev_reason="在线运行中会话被平台回收，自动重抢")
                            break
                        self.state["state"] = "recycled"
                        self.state["last_error"] = "在线运行中会话已下线"
                        self._sync_history(status_override="recycled", end_reason="在线运行中会话已下线", ended_at=now_off, force=True)
                        if self.state["online_since"] > 0:
                            self.accumulated_usage_seconds += max(0, now_off - int(self.state["online_since"]))
                            self.state["online_since"] = 0
                        self.state["session"] = ""
                        return
                    self.start_keepalive(acquired_sess)
        finally:
            self.cleanup_session("单台工作进程退出")


def main():
    parser = argparse.ArgumentParser(description="Colab 独立单槽机器工作进程")
    parser.add_argument("--slot", type=int, required=True, help="槽位编号 1..3")
    parser.add_argument("--plan", type=str, required=True, help="该槽位冻结计划 JSON 路径")
    args = parser.parse_args()
    worker = IndependentSlotWorker(args.slot, Path(args.plan))
    worker.run()


if __name__ == "__main__":
    main()
