"""Token 用量与前缀缓存命中全链路持久化与解析模块（100% Python 3.12 标准库 + 仓内 timing_history）。

职责：
1. 在 ${COLAB_PRIVATE_DIR}/acquire-history.db（SQLite WAL 模式、0600 权限、busy_timeout=5000）维护
   usage_events、usage_rollups、usage_remote_sync 三张表及查询索引；
2. 提供多协议识别（Anthropic /v1/messages、OpenAI /v1/chat/completions、/v1/responses、llama.cpp timings）
   与流式零缓冲/安全裁剪增量扫描器 UsageStreamTap；
3. 单事务记录事件并同步 UPSERT usage_rollups，按条数/天数节流裁剪旧明细并保留按日趋势；
4. 支持远端 compat_proxy/keepalive 心跳按 boot_id 防重启回退的增量同步；
5. 提供聚合查询、事件分页、脱敏 JSON/CSV 导出与 dry_run/实际清理；任何 DB 异常静默降级绝不阻塞推理。
"""

from __future__ import annotations

import csv
import datetime
import gzip
import io
import json
import math
import os
import pathlib
import sqlite3
import sys
import threading
import time
import urllib.parse

try:
    from . import timing_history as _th
except ImportError:
    import timing_history as _th

DEFAULT_RETENTION_DAYS = 30
MIN_RETENTION_DAYS = 0
MAX_RETENTION_DAYS = 3650
DEFAULT_MAX_EVENTS = 5000
MIN_MAX_EVENTS = 100
MAX_MAX_EVENTS = 100000

MAX_SSE_LINE_BYTES = 1024 * 1024  # 1 MiB 单行安全上限
MAX_NON_SSE_BODY_BYTES = 2 * 1024 * 1024  # 2 MiB 非 SSE JSON 响应体解析上限
AUTO_PRUNE_MIN_INTERVAL_SEC = 600
AUTO_PRUNE_WRITE_THRESHOLD = 50
INCREMENTAL_VACUUM_DELETE_THRESHOLD = 200

VALID_PROTOCOLS = frozenset({"messages", "responses", "chat", "media", "other"})
VALID_AFFINITY_STATES = frozenset({"hit", "miss", "none"})
VALID_RANGES = frozenset({"round", "today", "7d", "30d", "all"})

_USAGE_SSE_MARKERS = (
    b'"usage"',
    b'"timings"',
    b'"message_start"',
    b'"message_delta"',
    b'"response.completed"',
    b'"response.incomplete"',
    b'"response.done"',
)
_TTFT_SSE_MARKERS = (
    b'"delta"',
    b'"content_block_delta"',
    b'"text_delta"',
    b'"thinking_delta"',
    b'"input_json_delta"',
    b'"response.output_text.delta"',
    b'"response.reasoning_summary_text.delta"',
    b'"response.function_call_arguments.delta"',
)
_USAGE_KNOWN_KEYS = frozenset({
    "input_tokens",
    "prompt_tokens",
    "output_tokens",
    "completion_tokens",
    "total_tokens",
    "cache_read_input_tokens",
    "cache_creation_input_tokens",
    "cached_tokens",
    "prompt_tokens_details",
    "input_tokens_details",
    "completion_tokens_details",
    "output_tokens_details",
    "reasoning_tokens",
})
_TIMINGS_KNOWN_KEYS = frozenset({
    "cache_n",
    "prompt_n",
    "predicted_n",
    "predicted_per_second",
    "predicted_ms",
})

_INIT_LOCK = threading.Lock()
_INITIALIZED_DBS: set[str] = set()
_PRUNE_THROTTLE_LOCK = threading.Lock()
_PRUNE_THROTTLE_STATE: dict[str, dict[str, int]] = {}

_USAGE_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS usage_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts INTEGER NOT NULL,
    day_str TEXT NOT NULL,
    run_id TEXT NOT NULL DEFAULT '',
    slot_id INTEGER NOT NULL DEFAULT 0,
    account_id TEXT NOT NULL DEFAULT 'default',
    session_name TEXT NOT NULL DEFAULT '',
    model_id TEXT NOT NULL DEFAULT '',
    engine TEXT NOT NULL DEFAULT '',
    protocol TEXT NOT NULL DEFAULT 'chat',
    source TEXT NOT NULL DEFAULT 'gateway',
    status_code INTEGER NOT NULL DEFAULT 200,
    input_tokens INTEGER NOT NULL DEFAULT 0,
    cache_read_tokens INTEGER NOT NULL DEFAULT 0,
    cache_creation_tokens INTEGER NOT NULL DEFAULT 0,
    output_tokens INTEGER NOT NULL DEFAULT 0,
    reasoning_tokens INTEGER NOT NULL DEFAULT 0,
    ttft_ms INTEGER NOT NULL DEFAULT 0,
    duration_ms INTEGER NOT NULL DEFAULT 0,
    decode_tps REAL NOT NULL DEFAULT 0.0,
    affinity_state TEXT NOT NULL DEFAULT 'none',
    flags_json TEXT NOT NULL DEFAULT '[]'
);
CREATE INDEX IF NOT EXISTS idx_usage_events_ts ON usage_events(ts DESC);
CREATE INDEX IF NOT EXISTS idx_usage_events_day ON usage_events(day_str);
CREATE INDEX IF NOT EXISTS idx_usage_events_run ON usage_events(run_id, ts DESC);
CREATE INDEX IF NOT EXISTS idx_usage_events_slot_ts ON usage_events(slot_id, ts DESC);
CREATE INDEX IF NOT EXISTS idx_usage_events_model_ts ON usage_events(model_id, ts DESC);
CREATE INDEX IF NOT EXISTS idx_usage_events_proto_ts ON usage_events(protocol, ts DESC);

CREATE TABLE IF NOT EXISTS usage_rollups (
    day_str TEXT NOT NULL,
    slot_id INTEGER NOT NULL DEFAULT 0,
    account_id TEXT NOT NULL DEFAULT 'default',
    model_id TEXT NOT NULL DEFAULT '',
    engine TEXT NOT NULL DEFAULT '',
    protocol TEXT NOT NULL DEFAULT 'chat',
    requests_count INTEGER NOT NULL DEFAULT 0,
    success_count INTEGER NOT NULL DEFAULT 0,
    error_count INTEGER NOT NULL DEFAULT 0,
    input_tokens INTEGER NOT NULL DEFAULT 0,
    cache_read_tokens INTEGER NOT NULL DEFAULT 0,
    cache_creation_tokens INTEGER NOT NULL DEFAULT 0,
    output_tokens INTEGER NOT NULL DEFAULT 0,
    reasoning_tokens INTEGER NOT NULL DEFAULT 0,
    cache_hit_requests INTEGER NOT NULL DEFAULT 0,
    ttft_hit_ms_sum INTEGER NOT NULL DEFAULT 0,
    ttft_hit_count INTEGER NOT NULL DEFAULT 0,
    ttft_miss_ms_sum INTEGER NOT NULL DEFAULT 0,
    ttft_miss_count INTEGER NOT NULL DEFAULT 0,
    tps_weighted_sum REAL NOT NULL DEFAULT 0.0,
    tps_weight_count INTEGER NOT NULL DEFAULT 0,
    max_decode_tps REAL NOT NULL DEFAULT 0.0,
    affinity_hit_count INTEGER NOT NULL DEFAULT 0,
    affinity_miss_count INTEGER NOT NULL DEFAULT 0,
    fallback_retry_count INTEGER NOT NULL DEFAULT 0,
    updated_at INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (day_str, slot_id, account_id, model_id, protocol)
);
CREATE INDEX IF NOT EXISTS idx_usage_rollups_day ON usage_rollups(day_str);
CREATE INDEX IF NOT EXISTS idx_usage_rollups_slot_day ON usage_rollups(slot_id, day_str);

CREATE TABLE IF NOT EXISTS usage_remote_sync (
    sync_key TEXT PRIMARY KEY,
    boot_id TEXT NOT NULL DEFAULT '',
    last_counters_json TEXT NOT NULL DEFAULT '{}',
    last_sync_at INTEGER NOT NULL DEFAULT 0,
    last_error TEXT NOT NULL DEFAULT ''
);
"""


def _nonneg_int(val, default: int = 0) -> int:
    if isinstance(val, bool) or val is None:
        return default
    try:
        n = int(val)
    except (TypeError, ValueError):
        try:
            n = int(float(val))
        except (TypeError, ValueError):
            return default
    return n if n > 0 else 0


def _nonneg_float(val, default: float = 0.0) -> float:
    if isinstance(val, bool) or val is None:
        return default
    try:
        f = float(val)
    except (TypeError, ValueError):
        return default
    if not math.isfinite(f) or f <= 0.0:
        return default
    return f


def _safe_ratio_pct(num: float, denom: float) -> float | None:
    if denom <= 0 or not math.isfinite(num) or not math.isfinite(denom):
        return None
    val = (num * 100.0) / denom
    if not math.isfinite(val):
        return None
    return round(max(0.0, min(100.0, val)), 1)


def _safe_avg_int(total: float, count: int) -> int | None:
    if count <= 0 or not math.isfinite(total):
        return None
    val = total / count
    if not math.isfinite(val):
        return None
    return max(0, int(round(val)))


def _safe_avg_float(total: float, count: int, digits: int = 1) -> float | None:
    if count <= 0 or not math.isfinite(total):
        return None
    val = total / count
    if not math.isfinite(val):
        return None
    return round(max(0.0, val), digits)


def _resolve_db_path(db_path: pathlib.Path | str | None = None) -> pathlib.Path:
    if db_path is not None and str(db_path).strip():
        return pathlib.Path(db_path).expanduser()
    return _th.get_db_path()


def _safe_chmod(path: pathlib.Path, mode: int) -> None:
    try:
        if path.exists():
            os.chmod(path, mode)
    except OSError:
        pass


def _ensure_private_permissions(db_path: pathlib.Path) -> None:
    try:
        db_path.parent.mkdir(parents=True, exist_ok=True)
        _safe_chmod(db_path.parent, 0o700)
    except OSError:
        pass
    for p in (db_path, pathlib.Path(f"{db_path}-wal"), pathlib.Path(f"{db_path}-shm")):
        _safe_chmod(p, 0o600)


def _connect(db_path: pathlib.Path) -> sqlite3.Connection:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    _safe_chmod(db_path.parent, 0o700)
    conn = sqlite3.connect(str(db_path), timeout=5.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.execute("PRAGMA busy_timeout=5000")
    conn.execute("PRAGMA auto_vacuum=INCREMENTAL")
    return conn


def _get_db_size_bytes(db_path: pathlib.Path) -> int:
    total = 0
    for p in (db_path, pathlib.Path(f"{db_path}-wal"), pathlib.Path(f"{db_path}-shm")):
        try:
            if p.is_file():
                total += p.stat().st_size
        except OSError:
            pass
    return total


def normalize_usage_retention_config(raw: dict | None = None) -> dict:
    data = raw if isinstance(raw, dict) else {}
    days_raw = data.get("retentionDays", data.get("retention_days", DEFAULT_RETENTION_DAYS))
    max_raw = data.get(
        "maxEvents",
        data.get("max_events", data.get("maxRecords", data.get("max_records", DEFAULT_MAX_EVENTS))),
    )
    auto_raw = data.get("autoPrune", data.get("auto_prune", True))
    return {
        "retentionDays": _th.clamp_int(days_raw, MIN_RETENTION_DAYS, MAX_RETENTION_DAYS, DEFAULT_RETENTION_DAYS),
        "maxEvents": _th.clamp_int(max_raw, MIN_MAX_EVENTS, MAX_MAX_EVENTS, DEFAULT_MAX_EVENTS),
        "autoPrune": bool(auto_raw) if auto_raw is not None else True,
    }


def _day_str_from_ts(ts: int) -> str:
    try:
        return time.strftime("%Y-%m-%d", time.localtime(ts))
    except (OSError, OverflowError, ValueError):
        return time.strftime("%Y-%m-%d", time.localtime())


def _is_valid_day_str(s: object) -> bool:
    if not isinstance(s, str) or len(s) != 10:
        return False
    try:
        datetime.date.fromisoformat(s)
        return True
    except ValueError:
        return False


def _sanitize_flags(flags: object) -> list[str]:
    if isinstance(flags, str):
        try:
            parsed = json.loads(flags)
            flags = parsed if isinstance(parsed, list) else [flags]
        except Exception:
            flags = [flags]
    if not isinstance(flags, (list, tuple, set)):
        return []
    out: list[str] = []
    seen: set[str] = set()
    for item in flags:
        clean = _th.redact_text(item, 48).strip()
        if clean and clean not in seen:
            seen.add(clean)
            out.append(clean)
    return out[:16]


def detect_protocol(path: str) -> str:
    """根据请求路径识别推理协议：messages | responses | chat | media | other。"""
    raw = str(path or "").strip()
    if not raw:
        return "other"
    p = (urllib.parse.urlsplit(raw).path or "").lower().rstrip("/")
    if p == "/v1/messages" or p.startswith("/v1/messages/"):
        return "messages"
    if p == "/v1/responses" or p.startswith("/v1/responses/"):
        return "responses"
    if p in ("/v1/chat/completions", "/v1/completions"):
        return "chat"
    if (
        p == "/v1/images"
        or p.startswith("/v1/images/")
        or p == "/v1/videos"
        or p.startswith("/v1/videos/")
        or p == "/v1/audio"
        or p.startswith("/v1/audio/")
    ):
        return "media"
    return "other"


def extract_usage_from_payload(obj: dict, protocol: str = "chat") -> dict | None:
    """从 Anthropic / OpenAI Chat / OpenAI Responses / llama.cpp timings 载荷提取归一化 Token 指标。"""
    if not isinstance(obj, dict):
        return None

    proto = str(protocol or "chat").strip().lower()
    ev_type = str(obj.get("type") or "").strip().lower()

    usage = obj.get("usage") if isinstance(obj.get("usage"), dict) else None
    if usage is None and ev_type == "message_start":
        msg = obj.get("message")
        if isinstance(msg, dict) and isinstance(msg.get("usage"), dict):
            usage = msg["usage"]
    if usage is None and isinstance(obj.get("response"), dict):
        resp_obj = obj["response"]
        if isinstance(resp_obj.get("usage"), dict):
            usage = resp_obj["usage"]
            if proto == "chat":
                proto = "responses"

    timings = obj.get("timings") if isinstance(obj.get("timings"), dict) else None

    has_usage_dict = bool(usage and any(k in _USAGE_KNOWN_KEYS for k in usage.keys()))
    has_timings_dict = bool(timings and any(k in _TIMINGS_KNOWN_KEYS for k in timings.keys()))
    if not has_usage_dict and not has_timings_dict:
        return None

    input_tokens = 0
    cache_read_tokens = 0
    cache_creation_tokens = 0
    output_tokens = 0
    reasoning_tokens = 0
    decode_tps = 0.0

    if has_usage_dict and usage is not None:
        prompt_details = usage.get("prompt_tokens_details")
        if not isinstance(prompt_details, dict):
            prompt_details = {}
        input_details = usage.get("input_tokens_details")
        if not isinstance(input_details, dict):
            input_details = {}
        completion_details = usage.get("completion_tokens_details")
        if not isinstance(completion_details, dict):
            completion_details = {}
        output_details = usage.get("output_tokens_details")
        if not isinstance(output_details, dict):
            output_details = {}

        has_anthropic_cache = (
            "cache_read_input_tokens" in usage
            or "cache_creation_input_tokens" in usage
        )
        is_anthropic_shape = has_anthropic_cache or (
            (proto == "messages" or ev_type in ("message_start", "message_delta", "message"))
            and "prompt_tokens" not in usage
            and "input_tokens_details" not in usage
        )

        if is_anthropic_shape:
            raw_in = _nonneg_int(usage.get("input_tokens"))
            cache_read_tokens = _nonneg_int(usage.get("cache_read_input_tokens"))
            cache_creation_tokens = _nonneg_int(usage.get("cache_creation_input_tokens"))
            input_tokens = raw_in + cache_read_tokens + cache_creation_tokens
        else:
            if "prompt_tokens" in usage:
                input_tokens = _nonneg_int(usage.get("prompt_tokens"))
            elif "input_tokens" in usage:
                input_tokens = _nonneg_int(usage.get("input_tokens"))
            cache_read_tokens = (
                _nonneg_int(prompt_details.get("cached_tokens"))
                or _nonneg_int(input_details.get("cached_tokens"))
                or _nonneg_int(usage.get("cached_tokens"))
            )
            cache_creation_tokens = (
                _nonneg_int(prompt_details.get("cache_creation_tokens"))
                or _nonneg_int(input_details.get("cache_creation_tokens"))
            )
            if input_tokens < cache_read_tokens + cache_creation_tokens:
                if input_tokens == 0:
                    input_tokens = cache_read_tokens + cache_creation_tokens
                elif input_tokens < cache_read_tokens:
                    input_tokens = cache_read_tokens

        if "completion_tokens" in usage:
            output_tokens = _nonneg_int(usage.get("completion_tokens"))
        elif "output_tokens" in usage:
            output_tokens = _nonneg_int(usage.get("output_tokens"))

        reasoning_tokens = (
            _nonneg_int(completion_details.get("reasoning_tokens"))
            or _nonneg_int(output_details.get("reasoning_tokens"))
            or _nonneg_int(usage.get("reasoning_tokens"))
        )

    if has_timings_dict and timings is not None:
        t_cache_n = _nonneg_int(timings.get("cache_n"))
        t_prompt_n = _nonneg_int(timings.get("prompt_n"))
        t_pred_n = _nonneg_int(timings.get("predicted_n"))
        t_pred_tps = _nonneg_float(timings.get("predicted_per_second"))
        if t_pred_tps <= 0.0 and t_pred_n > 0:
            t_pred_ms = _nonneg_float(timings.get("predicted_ms"))
            if t_pred_ms > 0.0:
                t_pred_tps = t_pred_n / (t_pred_ms / 1000.0)
        if t_pred_tps > 0.0:
            decode_tps = t_pred_tps

        if not has_usage_dict:
            cache_read_tokens = t_cache_n
            input_tokens = t_cache_n + t_prompt_n
            output_tokens = t_pred_n
        else:
            if cache_read_tokens == 0 and t_cache_n > 0:
                cache_read_tokens = t_cache_n
            if input_tokens == 0 and (t_cache_n + t_prompt_n) > 0:
                input_tokens = t_cache_n + t_prompt_n
            elif input_tokens < cache_read_tokens:
                input_tokens = cache_read_tokens
            if output_tokens == 0 and t_pred_n > 0:
                output_tokens = t_pred_n

    return {
        "input_tokens": input_tokens,
        "cache_read_tokens": cache_read_tokens,
        "cache_creation_tokens": cache_creation_tokens,
        "output_tokens": output_tokens,
        "reasoning_tokens": reasoning_tokens,
        "decode_tps": round(decode_tps, 2),
    }


def _is_injected_usage_only_obj(obj: object) -> bool:
    """判断是否为 OpenAI stream_options.include_usage 额外注入的空 choices 尾块。"""
    if not isinstance(obj, dict):
        return False
    if "error" in obj:
        return False
    usage = obj.get("usage")
    if not isinstance(usage, dict) or not usage:
        return False
    choices = obj.get("choices")
    if choices is None:
        return True
    if isinstance(choices, list) and len(choices) == 0:
        return True
    return False


def _has_first_token_content(obj: object) -> bool:
    """判断 SSE JSON 事件是否携带首个有效输出内容（排除仅含 role 的空起始块）。"""
    if not isinstance(obj, dict):
        return False

    ev_type = str(obj.get("type") or "").strip().lower()
    if ev_type == "content_block_delta":
        delta = obj.get("delta")
        if isinstance(delta, dict):
            for k in ("text", "thinking", "partial_json"):
                v = delta.get(k)
                if isinstance(v, str) and v != "":
                    return True
        return False

    if ev_type in (
        "response.output_text.delta",
        "response.reasoning_summary_text.delta",
        "response.function_call_arguments.delta",
    ):
        delta = obj.get("delta")
        return isinstance(delta, str) and delta != ""

    choices = obj.get("choices")
    if isinstance(choices, list) and choices:
        for ch in choices:
            if not isinstance(ch, dict):
                continue
            delta = ch.get("delta")
            if isinstance(delta, dict):
                for k in ("content", "reasoning_content", "reasoning"):
                    v = delta.get(k)
                    if isinstance(v, str) and v != "":
                        return True
                tc = delta.get("tool_calls")
                if isinstance(tc, list) and len(tc) > 0:
                    return True
            txt = ch.get("text")
            if isinstance(txt, str) and txt != "":
                return True
    return False


class UsageStreamTap:
    """零缓冲增量响应体旁路解析器，支持 SSE 行扫描、TTFT 记录、注入尾块剥离与防 OOM 保护。"""

    def __init__(
        self,
        protocol: str,
        is_sse: bool,
        strip_injected_usage: bool = False,
        start_monotonic: float | None = None,
    ):
        self.protocol = str(protocol or "chat").strip().lower() or "chat"
        self.is_sse = bool(is_sse)
        self.strip_injected_usage = bool(strip_injected_usage) and self.is_sse
        self._start_mono = time.monotonic() if start_monotonic is None else float(start_monotonic)
        self._first_token_mono: float | None = None
        self._finalized_mono: float | None = None

        self._input_tokens = 0
        self._cache_read_tokens = 0
        self._cache_creation_tokens = 0
        self._output_tokens = 0
        self._reasoning_tokens = 0
        self._decode_tps = 0.0
        self._has_usage = False

        # SSE 行扫描状态（非剥离模式用）
        self._scan_line_buf = bytearray()
        self._scan_line_overflow = False

        # SSE 事件级过滤状态（仅 strip_injected_usage=True 使用）
        self._pending_line = bytearray()
        self._pending_line_overflow = False
        self._event_buf = bytearray()
        self._event_passthrough = False
        self._event_strip = False

        # 非 SSE 响应体有界缓冲（<= 2 MiB）
        self._body_buf = bytearray()
        self._body_overflow = False
        self._body_parsed = False

    def _merge_usage(self, extracted: dict | None) -> None:
        if not extracted:
            return
        self._has_usage = True
        self._input_tokens = max(self._input_tokens, int(extracted.get("input_tokens") or 0))
        self._cache_read_tokens = max(self._cache_read_tokens, int(extracted.get("cache_read_tokens") or 0))
        self._cache_creation_tokens = max(
            self._cache_creation_tokens, int(extracted.get("cache_creation_tokens") or 0)
        )
        if self._input_tokens < self._cache_read_tokens + self._cache_creation_tokens:
            if self._input_tokens == 0:
                self._input_tokens = self._cache_read_tokens + self._cache_creation_tokens
            elif self._input_tokens < self._cache_read_tokens:
                self._input_tokens = self._cache_read_tokens
        self._output_tokens = max(self._output_tokens, int(extracted.get("output_tokens") or 0))
        self._reasoning_tokens = max(self._reasoning_tokens, int(extracted.get("reasoning_tokens") or 0))
        tps = _nonneg_float(extracted.get("decode_tps"))
        if tps > 0.0:
            self._decode_tps = tps

    def _inspect_sse_data_line(self, raw_line: bytes) -> tuple[bool, bool]:
        """解析单条完整 SSE 行；返回 (is_data_line, is_strip_target)。"""
        stripped = raw_line.strip()
        if not stripped or not stripped.startswith(b"data:"):
            return False, False
        payload_bytes = stripped[5:].strip()
        if not payload_bytes or payload_bytes == b"[DONE]":
            return True, False
        if len(payload_bytes) > MAX_SSE_LINE_BYTES or b'"b64_json"' in payload_bytes:
            return True, False

        need_usage = any(m in payload_bytes for m in _USAGE_SSE_MARKERS)
        need_ttft = (self._first_token_mono is None) and any(m in payload_bytes for m in _TTFT_SSE_MARKERS)
        if not need_usage and not need_ttft:
            return True, False

        try:
            obj = json.loads(payload_bytes.decode("utf-8"))
        except Exception:
            return True, False

        if need_ttft and _has_first_token_content(obj):
            self._first_token_mono = time.monotonic()

        is_strip_target = False
        if need_usage:
            extracted = extract_usage_from_payload(obj, protocol=self.protocol)
            if extracted:
                self._merge_usage(extracted)
            if self.strip_injected_usage and _is_injected_usage_only_obj(obj):
                is_strip_target = True

        return True, is_strip_target

    def _scan_sse_passthrough(self, chunk: bytes) -> None:
        start = 0
        clen = len(chunk)
        while start < clen:
            nl = chunk.find(b"\n", start)
            if nl < 0:
                rem = chunk[start:]
                if not self._scan_line_overflow:
                    if len(self._scan_line_buf) + len(rem) > MAX_SSE_LINE_BYTES:
                        self._scan_line_buf.clear()
                        self._scan_line_overflow = True
                    else:
                        self._scan_line_buf.extend(rem)
                break
            seg = chunk[start : nl + 1]
            start = nl + 1
            if self._scan_line_overflow:
                self._scan_line_overflow = False
                continue
            if self._scan_line_buf:
                if len(self._scan_line_buf) + len(seg) > MAX_SSE_LINE_BYTES:
                    self._scan_line_buf.clear()
                    continue
                self._scan_line_buf.extend(seg)
                line = bytes(self._scan_line_buf)
                self._scan_line_buf.clear()
            else:
                line = seg
            self._inspect_sse_data_line(line)

    def _feed_sse_strip_mode(self, chunk: bytes) -> bytes:
        out = bytearray()
        start = 0
        clen = len(chunk)
        while start < clen:
            nl = chunk.find(b"\n", start)
            if nl < 0:
                rem = chunk[start:]
                if self._event_passthrough:
                    out.extend(rem)
                    if not self._pending_line_overflow:
                        if len(self._pending_line) + len(rem) > MAX_SSE_LINE_BYTES:
                            self._pending_line.clear()
                            self._pending_line_overflow = True
                        else:
                            self._pending_line.extend(rem)
                else:
                    if len(self._pending_line) + len(rem) > MAX_SSE_LINE_BYTES:
                        # 超长残行立即转为透传释放内存，严禁 OOM
                        if self._event_buf:
                            out.extend(self._event_buf)
                            self._event_buf.clear()
                        if self._pending_line:
                            out.extend(self._pending_line)
                            self._pending_line.clear()
                        out.extend(rem)
                        self._event_passthrough = True
                        self._event_strip = False
                        self._pending_line_overflow = True
                    else:
                        self._pending_line.extend(rem)
                break

            seg = chunk[start : nl + 1]
            start = nl + 1

            if self._event_passthrough:
                # 已经确定透传的事件：边透传边做行扫描，遇空行结束该事件
                if self._pending_line_overflow:
                    self._pending_line_overflow = False
                    line_for_scan = b""
                elif self._pending_line:
                    if len(self._pending_line) + len(seg) > MAX_SSE_LINE_BYTES:
                        self._pending_line.clear()
                        line_for_scan = b""
                    else:
                        self._pending_line.extend(seg)
                        line_for_scan = bytes(self._pending_line)
                        self._pending_line.clear()
                else:
                    line_for_scan = seg

                out.extend(seg)
                if line_for_scan in (b"\n", b"\r\n"):
                    self._event_passthrough = False
                    self._event_strip = False
                elif line_for_scan:
                    self._inspect_sse_data_line(line_for_scan)
                continue

            # 尚未判定透传/剥离的事件，拼出完整行
            if self._pending_line:
                if len(self._pending_line) + len(seg) > MAX_SSE_LINE_BYTES:
                    if self._event_buf:
                        out.extend(self._event_buf)
                        self._event_buf.clear()
                    out.extend(self._pending_line)
                    self._pending_line.clear()
                    out.extend(seg)
                    self._event_passthrough = True
                    self._event_strip = False
                    continue
                self._pending_line.extend(seg)
                line = bytes(self._pending_line)
                self._pending_line.clear()
            else:
                line = seg

            # 空行代表当前 SSE event 边界
            if line in (b"\n", b"\r\n"):
                if self._event_strip:
                    self._event_buf.clear()
                    self._event_strip = False
                else:
                    if self._event_buf:
                        out.extend(self._event_buf)
                        self._event_buf.clear()
                    out.extend(line)
                continue

            is_data, is_strip = self._inspect_sse_data_line(line)
            if is_strip:
                self._event_strip = True
                if len(self._event_buf) + len(line) <= MAX_SSE_LINE_BYTES:
                    self._event_buf.extend(line)
                continue

            if is_data:
                # 确认不是剥离目标，立刻透传已暂存事件头与当前 data 行
                if self._event_buf:
                    out.extend(self._event_buf)
                    self._event_buf.clear()
                out.extend(line)
                self._event_passthrough = True
                self._event_strip = False
                continue

            # 非 data 行（如 event:/id:/retry: 注释行）：暂存等待 data 行判定
            if len(self._event_buf) + len(line) > MAX_SSE_LINE_BYTES:
                out.extend(self._event_buf)
                self._event_buf.clear()
                out.extend(line)
                self._event_passthrough = True
                self._event_strip = False
            else:
                self._event_buf.extend(line)

        return bytes(out)

    def feed_chunk(self, chunk: bytes) -> bytes:
        """喂入上游字节块；默认零缓冲原样返回，仅在 strip_injected_usage=True 时过滤注入的空 choices usage 尾块。"""
        if not chunk:
            return b""
        if self.is_sse:
            if self.strip_injected_usage:
                return self._feed_sse_strip_mode(chunk)
            self._scan_sse_passthrough(chunk)
            return chunk

        # 非 SSE 响应体：<= 2 MiB 才缓存用于末态 JSON 解析，超出立即释放避免 OOM
        if not self._body_overflow:
            if len(self._body_buf) + len(chunk) > MAX_NON_SSE_BODY_BYTES:
                self._body_buf.clear()
                self._body_overflow = True
            else:
                self._body_buf.extend(chunk)
        return chunk

    def flush(self) -> bytes:
        """流结束时冲刷 strip_injected_usage 模式下未闭合的尾部字节（若是剥离目标则丢弃）。"""
        if not self.is_sse:
            return b""
        if self.strip_injected_usage:
            if self._pending_line:
                tail_line = bytes(self._pending_line)
                self._pending_line.clear()
                if not self._event_passthrough:
                    _, is_strip = self._inspect_sse_data_line(tail_line)
                    if is_strip:
                        self._event_strip = True
                    else:
                        self._event_buf.extend(tail_line)
            if self._event_strip:
                self._event_buf.clear()
                self._event_strip = False
                return b""
            if self._event_buf:
                rem = bytes(self._event_buf)
                self._event_buf.clear()
                return rem
            return b""

        if self._scan_line_buf and not self._scan_line_overflow:
            tail = bytes(self._scan_line_buf)
            self._scan_line_buf.clear()
            self._inspect_sse_data_line(tail)
        return b""

    def _parse_non_sse_body(self) -> None:
        if self._body_parsed or self.is_sse or self._body_overflow or not self._body_buf:
            return
        self._body_parsed = True
        raw = bytes(self._body_buf)
        self._body_buf.clear()

        if len(raw) >= 2 and raw[:2] == b"\x1f\x8b":
            try:
                decompressed = gzip.decompress(raw)
                if len(decompressed) > MAX_NON_SSE_BODY_BYTES:
                    return
                raw = decompressed
            except Exception:
                return

        if b'"b64_json"' in raw and len(raw) > 256 * 1024:
            return
        stripped = raw.lstrip()
        if not stripped.startswith(b"{"):
            return
        if not any(m in stripped for m in (b'"usage"', b'"timings"')):
            return
        try:
            obj = json.loads(stripped.decode("utf-8"))
        except Exception:
            return
        extracted = extract_usage_from_payload(obj, protocol=self.protocol)
        if extracted:
            self._merge_usage(extracted)

    def finalize(self) -> dict:
        """结束采样并返回归一化 Token、TTFT、总耗时与解码速率。"""
        if self.is_sse:
            if self._scan_line_buf and not self._scan_line_overflow:
                tail = bytes(self._scan_line_buf)
                self._scan_line_buf.clear()
                self._inspect_sse_data_line(tail)
            if self._pending_line and not self._pending_line_overflow:
                tail = bytes(self._pending_line)
                self._pending_line.clear()
                self._inspect_sse_data_line(tail)
        else:
            self._parse_non_sse_body()

        end_mono = self._finalized_mono if self._finalized_mono is not None else time.monotonic()
        self._finalized_mono = end_mono
        elapsed_sec = max(0.0, end_mono - self._start_mono)
        duration_ms = max(0, int(round(elapsed_sec * 1000.0)))

        ttft_ms = 0
        if self._first_token_mono is not None:
            ttft_ms = max(0, int(round((self._first_token_mono - self._start_mono) * 1000.0)))

        decode_tps = self._decode_tps
        if decode_tps <= 0.0 and self._output_tokens > 0:
            if self.is_sse and self._first_token_mono is not None:
                gen_sec = end_mono - self._first_token_mono
                if gen_sec >= 0.005:
                    decode_tps = self._output_tokens / gen_sec
                elif elapsed_sec >= 0.005:
                    decode_tps = self._output_tokens / elapsed_sec
            elif elapsed_sec >= 0.005:
                decode_tps = self._output_tokens / elapsed_sec

        if not math.isfinite(decode_tps) or decode_tps < 0.0:
            decode_tps = 0.0

        return {
            "input_tokens": self._input_tokens,
            "cache_read_tokens": self._cache_read_tokens,
            "cache_creation_tokens": self._cache_creation_tokens,
            "output_tokens": self._output_tokens,
            "reasoning_tokens": self._reasoning_tokens,
            "ttft_ms": ttft_ms,
            "duration_ms": duration_ms,
            "decode_tps": round(decode_tps, 2),
            "has_usage": self._has_usage,
        }


def _ensure_usage_migrations(conn: sqlite3.Connection) -> None:
    """幂等升级历史 usage_rollups 表结构（如补齐 max_decode_tps 并从明细回填历史峰值）。"""
    cols = {str(r[1]) for r in conn.execute("PRAGMA table_info(usage_rollups)").fetchall()}
    if "max_decode_tps" not in cols:
        try:
            conn.execute("ALTER TABLE usage_rollups ADD COLUMN max_decode_tps REAL NOT NULL DEFAULT 0.0")
        except sqlite3.OperationalError as exc:
            if "duplicate column name" not in str(exc).lower():
                raise
        conn.execute(
            """
            UPDATE usage_rollups
            SET max_decode_tps = COALESCE((
                SELECT MAX(e.decode_tps)
                FROM usage_events e
                WHERE e.day_str = usage_rollups.day_str
                  AND e.slot_id = usage_rollups.slot_id
                  AND e.account_id = usage_rollups.account_id
                  AND e.model_id = usage_rollups.model_id
                  AND e.protocol = usage_rollups.protocol
                  AND e.decode_tps > 0
            ), 0.0)
            """
        )


def init_usage_db(db_path: pathlib.Path | str | None = None) -> pathlib.Path:
    """初始化 Token 用量三张表及索引（同步确保共库 acquire_runs 表就绪），并设置 0600 私有权限。"""
    path = _resolve_db_path(db_path)
    key = str(path.resolve())
    with _INIT_LOCK:
        conn = _connect(path)
        try:
            _th._ensure_db_schema_on_conn(conn, path)
            conn.executescript(_USAGE_SCHEMA_SQL)
            _ensure_usage_migrations(conn)
            conn.commit()
        finally:
            conn.close()
        _ensure_private_permissions(path)
        _INITIALIZED_DBS.add(key)
    return path


def _ensure_schema_on_conn(conn: sqlite3.Connection, path: pathlib.Path) -> None:
    key = str(path.resolve())
    with _INIT_LOCK:
        if key in _INITIALIZED_DBS and path.is_file():
            return
        _th._ensure_db_schema_on_conn(conn, path)
        conn.executescript(_USAGE_SCHEMA_SQL)
        _ensure_usage_migrations(conn)
        conn.commit()
        _INITIALIZED_DBS.add(key)


def _normalize_event_for_db(event: dict) -> dict:
    now = int(time.time())
    ts = _nonneg_int(event.get("ts"), now)
    if ts <= 0:
        ts = now
    raw_day = event.get("day_str")
    day_str = raw_day if _is_valid_day_str(raw_day) else _day_str_from_ts(ts)

    protocol = str(event.get("protocol") or "chat").strip().lower()
    if protocol not in VALID_PROTOCOLS:
        protocol = "other"

    affinity = str(event.get("affinity_state") or "none").strip().lower()
    if affinity not in VALID_AFFINITY_STATES:
        affinity = "none"

    status_code = _th.clamp_int(event.get("status_code", 200), 0, 599, 200)
    input_tokens = _nonneg_int(event.get("input_tokens"))
    cache_read_tokens = _nonneg_int(event.get("cache_read_tokens"))
    cache_creation_tokens = _nonneg_int(event.get("cache_creation_tokens"))
    if input_tokens < cache_read_tokens:
        input_tokens = cache_read_tokens
    output_tokens = _nonneg_int(event.get("output_tokens"))
    reasoning_tokens = _nonneg_int(event.get("reasoning_tokens"))
    ttft_ms = _nonneg_int(event.get("ttft_ms"))
    duration_ms = _nonneg_int(event.get("duration_ms"))
    decode_tps = round(_nonneg_float(event.get("decode_tps")), 2)
    flags = _sanitize_flags(event.get("flags", event.get("flags_json")))

    requests_inc = _nonneg_int(event.get("requests_count"), 1)
    if "requests_count" not in event:
        requests_inc = 1
    if "success_count" in event or "error_count" in event:
        success_inc = _nonneg_int(event.get("success_count"))
        error_inc = _nonneg_int(event.get("error_count"))
    else:
        is_ok = 200 <= status_code < 400
        success_inc = requests_inc if is_ok else 0
        error_inc = 0 if is_ok else requests_inc

    if "cache_hit_requests" in event:
        cache_hit_inc = _nonneg_int(event.get("cache_hit_requests"))
    else:
        cache_hit_inc = requests_inc if cache_read_tokens > 0 else 0

    if "fallback_retries" in event:
        fallback_inc = _nonneg_int(event.get("fallback_retries"))
    else:
        fallback_inc = 1 if "fallback_retry" in flags else 0

    ttft_hit_sum = 0
    ttft_hit_cnt = 0
    ttft_miss_sum = 0
    ttft_miss_cnt = 0
    if ttft_ms > 0:
        if cache_read_tokens > 0:
            ttft_hit_sum = ttft_ms
            ttft_hit_cnt = 1
        else:
            ttft_miss_sum = ttft_ms
            ttft_miss_cnt = 1

    tps_w_sum = 0.0
    tps_w_cnt = 0
    if decode_tps > 0.0:
        w = output_tokens if output_tokens > 0 else 1
        tps_w_sum = decode_tps * w
        tps_w_cnt = w

    aff_hit_inc = 1 if affinity == "hit" else 0
    aff_miss_inc = 1 if affinity == "miss" else 0

    return {
        "ts": ts,
        "day_str": day_str,
        "run_id": _th.redact_text(event.get("run_id") or "", 80),
        "slot_id": _th.clamp_int(event.get("slot_id", 0), 0, 99, 0),
        "account_id": _th.redact_text(event.get("account_id") or "default", 40) or "default",
        "session_name": _th.redact_text(event.get("session_name") or "", 80),
        "model_id": _th.redact_text(event.get("model_id") or "", 180),
        "engine": _th.redact_text(event.get("engine") or "", 40),
        "protocol": protocol,
        "source": _th.redact_text(event.get("source") or "gateway", 32) or "gateway",
        "status_code": status_code,
        "input_tokens": input_tokens,
        "cache_read_tokens": cache_read_tokens,
        "cache_creation_tokens": cache_creation_tokens,
        "output_tokens": output_tokens,
        "reasoning_tokens": reasoning_tokens,
        "ttft_ms": ttft_ms,
        "duration_ms": duration_ms,
        "decode_tps": decode_tps,
        "affinity_state": affinity,
        "flags_json": json.dumps(flags, ensure_ascii=False),
        "requests_inc": requests_inc,
        "success_inc": success_inc,
        "error_inc": error_inc,
        "cache_hit_inc": cache_hit_inc,
        "ttft_hit_sum": ttft_hit_sum,
        "ttft_hit_cnt": ttft_hit_cnt,
        "ttft_miss_sum": ttft_miss_sum,
        "ttft_miss_cnt": ttft_miss_cnt,
        "tps_w_sum": tps_w_sum,
        "tps_w_cnt": tps_w_cnt,
        "aff_hit_inc": aff_hit_inc,
        "aff_miss_inc": aff_miss_inc,
        "fallback_inc": fallback_inc,
        "updated_at": now,
    }


def _insert_event_and_rollup_in_tx(conn: sqlite3.Connection, norm: dict) -> None:
    conn.execute(
        """
        INSERT INTO usage_events (
            ts, day_str, run_id, slot_id, account_id, session_name,
            model_id, engine, protocol, source, status_code,
            input_tokens, cache_read_tokens, cache_creation_tokens,
            output_tokens, reasoning_tokens,
            ttft_ms, duration_ms, decode_tps, affinity_state, flags_json
        ) VALUES (
            ?, ?, ?, ?, ?, ?,
            ?, ?, ?, ?, ?,
            ?, ?, ?,
            ?, ?,
            ?, ?, ?, ?, ?
        )
        """,
        (
            norm["ts"],
            norm["day_str"],
            norm["run_id"],
            norm["slot_id"],
            norm["account_id"],
            norm["session_name"],
            norm["model_id"],
            norm["engine"],
            norm["protocol"],
            norm["source"],
            norm["status_code"],
            norm["input_tokens"],
            norm["cache_read_tokens"],
            norm["cache_creation_tokens"],
            norm["output_tokens"],
            norm["reasoning_tokens"],
            norm["ttft_ms"],
            norm["duration_ms"],
            norm["decode_tps"],
            norm["affinity_state"],
            norm["flags_json"],
        ),
    )

    conn.execute(
        """
        INSERT INTO usage_rollups (
            day_str, slot_id, account_id, model_id, engine, protocol,
            requests_count, success_count, error_count,
            input_tokens, cache_read_tokens, cache_creation_tokens,
            output_tokens, reasoning_tokens,
            cache_hit_requests,
            ttft_hit_ms_sum, ttft_hit_count,
            ttft_miss_ms_sum, ttft_miss_count,
            tps_weighted_sum, tps_weight_count, max_decode_tps,
            affinity_hit_count, affinity_miss_count,
            fallback_retry_count, updated_at
        ) VALUES (
            ?, ?, ?, ?, ?, ?,
            ?, ?, ?,
            ?, ?, ?,
            ?, ?,
            ?,
            ?, ?,
            ?, ?,
            ?, ?, ?,
            ?, ?,
            ?, ?
        )
        ON CONFLICT(day_str, slot_id, account_id, model_id, protocol) DO UPDATE SET
            engine = CASE WHEN excluded.engine != '' THEN excluded.engine ELSE usage_rollups.engine END,
            requests_count = usage_rollups.requests_count + excluded.requests_count,
            success_count = usage_rollups.success_count + excluded.success_count,
            error_count = usage_rollups.error_count + excluded.error_count,
            input_tokens = usage_rollups.input_tokens + excluded.input_tokens,
            cache_read_tokens = usage_rollups.cache_read_tokens + excluded.cache_read_tokens,
            cache_creation_tokens = usage_rollups.cache_creation_tokens + excluded.cache_creation_tokens,
            output_tokens = usage_rollups.output_tokens + excluded.output_tokens,
            reasoning_tokens = usage_rollups.reasoning_tokens + excluded.reasoning_tokens,
            cache_hit_requests = usage_rollups.cache_hit_requests + excluded.cache_hit_requests,
            ttft_hit_ms_sum = usage_rollups.ttft_hit_ms_sum + excluded.ttft_hit_ms_sum,
            ttft_hit_count = usage_rollups.ttft_hit_count + excluded.ttft_hit_count,
            ttft_miss_ms_sum = usage_rollups.ttft_miss_ms_sum + excluded.ttft_miss_ms_sum,
            ttft_miss_count = usage_rollups.ttft_miss_count + excluded.ttft_miss_count,
            tps_weighted_sum = usage_rollups.tps_weighted_sum + excluded.tps_weighted_sum,
            tps_weight_count = usage_rollups.tps_weight_count + excluded.tps_weight_count,
            max_decode_tps = MAX(usage_rollups.max_decode_tps, excluded.max_decode_tps),
            affinity_hit_count = usage_rollups.affinity_hit_count + excluded.affinity_hit_count,
            affinity_miss_count = usage_rollups.affinity_miss_count + excluded.affinity_miss_count,
            fallback_retry_count = usage_rollups.fallback_retry_count + excluded.fallback_retry_count,
            updated_at = MAX(usage_rollups.updated_at, excluded.updated_at)
        """,
        (
            norm["day_str"],
            norm["slot_id"],
            norm["account_id"],
            norm["model_id"],
            norm["engine"],
            norm["protocol"],
            norm["requests_inc"],
            norm["success_inc"],
            norm["error_inc"],
            norm["input_tokens"],
            norm["cache_read_tokens"],
            norm["cache_creation_tokens"],
            norm["output_tokens"],
            norm["reasoning_tokens"],
            norm["cache_hit_inc"],
            norm["ttft_hit_sum"],
            norm["ttft_hit_cnt"],
            norm["ttft_miss_sum"],
            norm["ttft_miss_cnt"],
            norm["tps_w_sum"],
            norm["tps_w_cnt"],
            norm.get("max_decode_tps", norm["decode_tps"]),
            norm["aff_hit_inc"],
            norm["aff_miss_inc"],
            norm["fallback_inc"],
            norm["updated_at"],
        ),
    )


def _maybe_throttled_auto_prune(db_path: pathlib.Path, norm_cfg: dict, now: int) -> None:
    key = str(db_path)
    should_run = False
    with _PRUNE_THROTTLE_LOCK:
        st = _PRUNE_THROTTLE_STATE.setdefault(key, {"last_ts": 0, "writes": 0})
        st["writes"] += 1
        if (now - st["last_ts"] >= AUTO_PRUNE_MIN_INTERVAL_SEC) or (st["writes"] >= AUTO_PRUNE_WRITE_THRESHOLD):
            st["last_ts"] = now
            st["writes"] = 0
            should_run = True
    if should_run:
        try:
            prune_usage_events(
                mode="expired",
                retention_cfg=norm_cfg,
                dry_run=False,
                keep_rollups=True,
                db_path=db_path,
            )
        except Exception as exc:
            sys.stderr.write(f"[token_usage] 节流自动裁剪跳过（{_th.redact_text(exc, 140)}）\n")


def record_usage_event(
    event: dict,
    db_path: pathlib.Path | str | None = None,
    retention_cfg: dict | None = None,
) -> bool:
    """单事务写入 usage_events + UPSERT usage_rollups；任何异常静默降级返回 False。"""
    if not isinstance(event, dict):
        return False
    path = _resolve_db_path(db_path)
    norm = _normalize_event_for_db(event)
    try:
        conn = _connect(path)
        try:
            _ensure_schema_on_conn(conn, path)
            with conn:
                _insert_event_and_rollup_in_tx(conn, norm)
        finally:
            conn.close()
        _ensure_private_permissions(path)
    except (sqlite3.Error, OSError) as exc:
        sys.stderr.write(f"[token_usage] 降级跳过用量写入（{_th.redact_text(exc, 160)}）\n")
        return False

    norm_ret = normalize_usage_retention_config(retention_cfg)
    if norm_ret["autoPrune"]:
        _maybe_throttled_auto_prune(path, norm_ret, norm["updated_at"])
    return True


def _extract_counter_fields(obj: dict) -> dict:
    return {
        "requests": _nonneg_int(obj.get("requests")),
        "errors": _nonneg_int(obj.get("errors")),
        "input_tokens": _nonneg_int(obj.get("input_tokens")),
        "cache_read_tokens": _nonneg_int(obj.get("cache_read_tokens")),
        "cache_creation_tokens": _nonneg_int(obj.get("cache_creation_tokens")),
        "output_tokens": _nonneg_int(obj.get("output_tokens")),
        "reasoning_tokens": _nonneg_int(obj.get("reasoning_tokens")),
        "cache_hit_requests": _nonneg_int(obj.get("cache_hit_requests")),
        "fallback_retries": _nonneg_int(obj.get("fallback_retries")),
        "ttft_hit_ms_sum": _nonneg_int(obj.get("ttft_hit_ms_sum")),
        "ttft_hit_count": _nonneg_int(obj.get("ttft_hit_count")),
        "ttft_miss_ms_sum": _nonneg_int(obj.get("ttft_miss_ms_sum")),
        "ttft_miss_count": _nonneg_int(obj.get("ttft_miss_count")),
        "tps_weighted_sum": round(_nonneg_float(obj.get("tps_weighted_sum")), 2),
        "tps_weight_count": _nonneg_int(obj.get("tps_weight_count")),
        "peak_decode_tps": round(_nonneg_float(obj.get("peak_decode_tps")), 2),
    }


_COUNTER_INT_KEYS = (
    "requests",
    "errors",
    "input_tokens",
    "cache_read_tokens",
    "cache_creation_tokens",
    "output_tokens",
    "reasoning_tokens",
    "cache_hit_requests",
    "fallback_retries",
)


def _diff_counters(cur: dict, prev: dict) -> dict:
    delta = {}
    for k in (
        "requests",
        "errors",
        "input_tokens",
        "cache_read_tokens",
        "cache_creation_tokens",
        "output_tokens",
        "reasoning_tokens",
        "cache_hit_requests",
        "fallback_retries",
        "ttft_hit_ms_sum",
        "ttft_hit_count",
        "ttft_miss_ms_sum",
        "ttft_miss_count",
        "tps_weight_count",
    ):
        cur_v = _nonneg_int(cur.get(k))
        prev_v = _nonneg_int(prev.get(k))
        delta[k] = max(0, cur_v - prev_v)
    cur_tps_sum = _nonneg_float(cur.get("tps_weighted_sum"))
    prev_tps_sum = _nonneg_float(prev.get("tps_weighted_sum"))
    delta["tps_weighted_sum"] = round(max(0.0, cur_tps_sum - prev_tps_sum), 2)
    cur_peak = _nonneg_float(cur.get("peak_decode_tps"))
    delta["peak_decode_tps"] = round(cur_peak, 2) if delta["tps_weight_count"] > 0 else 0.0
    return delta


def _has_positive_delta(delta: dict) -> bool:
    return any(int(delta.get(k) or 0) > 0 for k in _COUNTER_INT_KEYS)


def record_remote_sync_error(
    sync_key: str,
    error_msg: str,
    db_path: pathlib.Path | str | None = None,
) -> bool:
    """记录远端心跳同步错误，便于状态栏展示降级告警而不影响本地统计。"""
    key = _th.redact_text(sync_key, 120)
    if not key:
        return False
    path = _resolve_db_path(db_path)
    now = int(time.time())
    err_clean = _th.redact_text(error_msg, 240)
    try:
        conn = _connect(path)
        try:
            _ensure_schema_on_conn(conn, path)
            with conn:
                conn.execute(
                    """
                    INSERT INTO usage_remote_sync (sync_key, boot_id, last_counters_json, last_sync_at, last_error)
                    VALUES (?, '', '{}', ?, ?)
                    ON CONFLICT(sync_key) DO UPDATE SET
                        last_error = excluded.last_error
                    """,
                    (key, now, err_clean),
                )
        finally:
            conn.close()
        _ensure_private_permissions(path)
        return True
    except (sqlite3.Error, OSError):
        return False


def apply_remote_usage_snapshot(
    sync_key: str,
    boot_id: str,
    snapshot: dict,
    meta: dict | None = None,
    db_path: pathlib.Path | str | None = None,
) -> dict:
    """按 boot_id 防重启回退计算远端用量单调差值并单事务入账。"""
    key = _th.redact_text(sync_key, 120)
    bid = _th.redact_text(boot_id or (snapshot.get("boot_id") if isinstance(snapshot, dict) else ""), 80)
    if not key or not isinstance(snapshot, dict):
        return {"ok": False, "applied": False, "boot_reset": False, "error": "无效的同步参数", "delta": {}}

    path = _resolve_db_path(db_path)
    now = int(time.time())
    m = meta if isinstance(meta, dict) else {}

    cur_top = _extract_counter_fields(snapshot)
    raw_by_model = snapshot.get("by_model")
    cur_by_model: dict[str, dict] = {}
    if isinstance(raw_by_model, dict):
        for mk, mv in raw_by_model.items():
            if isinstance(mv, dict):
                clean_m = _th.redact_text(mk, 180)
                if clean_m:
                    cur_by_model[clean_m] = _extract_counter_fields(mv)

    raw_recent = snapshot.get("recent_events")
    snap_last_seq = _nonneg_int(snapshot.get("last_event_seq"))
    boot_reset = False
    total_delta = {k: 0 for k in _COUNTER_INT_KEYS}
    applied = False

    try:
        conn = _connect(path)
        try:
            _ensure_schema_on_conn(conn, path)
            with conn:
                row = conn.execute(
                    "SELECT boot_id, last_counters_json FROM usage_remote_sync WHERE sync_key = ?",
                    (key,),
                ).fetchone()

                prev_totals: dict = {}
                prev_by_model: dict = {}
                prev_last_seq = 0
                if row is None or str(row["boot_id"] or "") != bid:
                    boot_reset = True
                else:
                    try:
                        prev_obj = json.loads(row["last_counters_json"] or "{}")
                    except Exception:
                        prev_obj = {}
                    if isinstance(prev_obj, dict):
                        prev_last_seq = _nonneg_int(prev_obj.get("last_event_seq"))
                        if isinstance(prev_obj.get("totals"), dict):
                            prev_totals = prev_obj["totals"]
                            if isinstance(prev_obj.get("by_model"), dict):
                                prev_by_model = prev_obj["by_model"]
                        else:
                            prev_totals = prev_obj

                # 1) 先计算权威累计计数器差值，作为 recent_events 逐条入账的一致性上界（杜绝错配/陈旧明细超计）
                raw_model_deltas: dict[str, dict] = {}
                raw_top_delta: dict | None = None
                if cur_by_model:
                    for mid, mcounters in cur_by_model.items():
                        d = _diff_counters(mcounters, prev_by_model.get(mid) or {})
                        if _has_positive_delta(d):
                            raw_model_deltas[mid] = d
                else:
                    d_top = _diff_counters(cur_top, prev_totals)
                    if _has_positive_delta(d_top):
                        raw_top_delta = d_top

                parsed_new_events: list[tuple[int, dict]] = []
                max_seen_seq = prev_last_seq
                # 老版本（v6.10.0 及之前）未落盘 last_event_seq：当同 boot_id 升级且已有历史 requests 计数时，
                # 以 prev_totals["requests"] 作为旧游标下界，避免把升级前已入账的事件再次纳入候选而被一致性上界整批丢弃
                legacy_min_seq = (
                    _nonneg_int(prev_totals.get("requests"))
                    if (not boot_reset and prev_last_seq == 0 and _nonneg_int(prev_totals.get("requests")) > 0)
                    else 0
                )
                effective_min_seq = max(prev_last_seq, legacy_min_seq)
                if isinstance(raw_recent, list) and raw_recent:
                    seen_seqs: set[int] = set()
                    for item in raw_recent[:256]:
                        if not isinstance(item, dict):
                            continue
                        seq = _nonneg_int(item.get("s", item.get("seq")))
                        if seq <= effective_min_seq or seq in seen_seqs:
                            continue
                        seen_seqs.add(seq)
                        parsed_new_events.append((seq, item))
                    parsed_new_events.sort(key=lambda pair: pair[0])

                # 校验候选 recent_events 汇总不超过权威累计差值；
                # 严守反伪造边界：常规同版本路径（prev_last_seq > 0）或全新 boot_id 不一致时一律整批回退权威计数器；
                # 仅在旧版本平滑升级游标（legacy_min_seq > 0，旧库缺少 last_event_seq）时按模型独立倒序截取落在权威差值内的最大后缀
                if parsed_new_events:
                    def _ev_counter_map(ev_item: dict) -> tuple[str, dict[str, int]]:
                        e_mid = _th.redact_text(ev_item.get("m", ev_item.get("model_id")) or m.get("model_id") or "", 180)
                        e_st = _th.clamp_int(ev_item.get("st", ev_item.get("status_code", 200)), 0, 599, 200)
                        e_in = _nonneg_int(ev_item.get("in", ev_item.get("input_tokens")))
                        e_cr = _nonneg_int(ev_item.get("cr", ev_item.get("cache_read_tokens")))
                        e_cc = _nonneg_int(ev_item.get("cc", ev_item.get("cache_creation_tokens")))
                        if e_in < e_cr:
                            e_in = e_cr
                        e_out = _nonneg_int(ev_item.get("out", ev_item.get("output_tokens")))
                        e_rsn = _nonneg_int(ev_item.get("rsn", ev_item.get("reasoning_tokens")))
                        e_fb = 1 if _nonneg_int(ev_item.get("fb", ev_item.get("fallback_retries"))) > 0 else 0
                        return e_mid, {
                            "requests": 1,
                            "errors": 1 if (e_st < 200 or e_st >= 400) else 0,
                            "input_tokens": e_in,
                            "cache_read_tokens": e_cr,
                            "cache_creation_tokens": e_cc,
                            "output_tokens": e_out,
                            "reasoning_tokens": e_rsn,
                            "cache_hit_requests": 1 if e_cr > 0 else 0,
                            "fallback_retries": e_fb,
                        }

                    def _fits_authoritative_deltas(ev_list: list[tuple[int, dict]]) -> bool:
                        c_by_model: dict[str, dict[str, int]] = {}
                        c_tot = {k: 0 for k in _COUNTER_INT_KEYS}
                        for _, ev_item in ev_list:
                            e_mid, ec = _ev_counter_map(ev_item)
                            cm = c_by_model.setdefault(e_mid, {k: 0 for k in _COUNTER_INT_KEYS})
                            for k in _COUNTER_INT_KEYS:
                                cm[k] += ec[k]
                                c_tot[k] += ec[k]
                        if cur_by_model:
                            for cm_id, cm_v in c_by_model.items():
                                auth = raw_model_deltas.get(cm_id)
                                if auth is None or any(cm_v[k] > auth[k] for k in _COUNTER_INT_KEYS):
                                    return False
                            return True
                        return not (
                            raw_top_delta is None
                            or any(c_tot[k] > raw_top_delta[k] for k in _COUNTER_INT_KEYS)
                        )

                    if not _fits_authoritative_deltas(parsed_new_events):
                        if legacy_min_seq > 0:
                            trimmed: list[tuple[int, dict]] = []
                            used_by_model: dict[str, dict[str, int]] = {}
                            exhausted_models: set[str] = set()
                            used_tot = {k: 0 for k in _COUNTER_INT_KEYS}
                            for pair in reversed(parsed_new_events):
                                e_mid, ec = _ev_counter_map(pair[1])
                                if cur_by_model:
                                    if e_mid in exhausted_models:
                                        continue
                                    auth = raw_model_deltas.get(e_mid)
                                    cur_u = used_by_model.get(e_mid) or {k: 0 for k in _COUNTER_INT_KEYS}
                                    if auth is None or any(cur_u[k] + ec[k] > auth[k] for k in _COUNTER_INT_KEYS):
                                        exhausted_models.add(e_mid)
                                        continue
                                    used_by_model[e_mid] = {k: cur_u[k] + ec[k] for k in _COUNTER_INT_KEYS}
                                else:
                                    if raw_top_delta is None or any(used_tot[k] + ec[k] > raw_top_delta[k] for k in _COUNTER_INT_KEYS):
                                        break
                                    for k in _COUNTER_INT_KEYS:
                                        used_tot[k] += ec[k]
                                trimmed.append(pair)
                            trimmed.reverse()
                            parsed_new_events = trimmed
                        else:
                            parsed_new_events = []

                ingested_by_model: dict[str, dict] = {}
                ingested_total = {k: 0 for k in _COUNTER_INT_KEYS}
                ingested_timing_by_model: dict[str, dict] = {}
                ingested_timing_total = {
                    "ttft_hit_ms_sum": 0,
                    "ttft_hit_count": 0,
                    "ttft_miss_ms_sum": 0,
                    "ttft_miss_count": 0,
                    "tps_weighted_sum": 0.0,
                    "tps_weight_count": 0,
                }

                for seq, item in parsed_new_events:
                    if seq <= max_seen_seq:
                        continue
                    max_seen_seq = seq
                    ev_mid = _th.redact_text(item.get("m", item.get("model_id")) or m.get("model_id") or "", 180)
                    ev_proto = str(item.get("p", item.get("protocol")) or m.get("protocol") or "chat").strip().lower()
                    if ev_proto not in VALID_PROTOCOLS:
                        ev_proto = "chat"
                    ev_st = _th.clamp_int(item.get("st", item.get("status_code", 200)), 0, 599, 200)
                    ev_in = _nonneg_int(item.get("in", item.get("input_tokens")))
                    ev_cr = _nonneg_int(item.get("cr", item.get("cache_read_tokens")))
                    ev_cc = _nonneg_int(item.get("cc", item.get("cache_creation_tokens")))
                    if ev_in < ev_cr:
                        ev_in = ev_cr
                    ev_out = _nonneg_int(item.get("out", item.get("output_tokens")))
                    ev_rsn = _nonneg_int(item.get("rsn", item.get("reasoning_tokens")))
                    ev_ttft = _nonneg_int(item.get("ttft", item.get("ttft_ms")))
                    ev_dur = _nonneg_int(item.get("dur", item.get("duration_ms")))
                    ev_tps = round(_nonneg_float(item.get("tps", item.get("decode_tps"))), 2)
                    ev_fb = 1 if _nonneg_int(item.get("fb", item.get("fallback_retries"))) > 0 else 0
                    ev_ts = _nonneg_int(item.get("ts"), now)
                    if ev_ts <= 0 or ev_ts > now + 300:
                        ev_ts = now
                    flags = ["remote_sync"]
                    if ev_fb > 0:
                        flags.append("fallback_retry")
                    ev = _normalize_event_for_db({
                        "ts": ev_ts,
                        "run_id": m.get("run_id") or "",
                        "slot_id": m.get("slot_id", 0),
                        "account_id": m.get("account_id") or "default",
                        "session_name": m.get("session_name") or "",
                        "model_id": ev_mid,
                        "engine": m.get("engine") or "",
                        "protocol": ev_proto,
                        "source": "remote_sync",
                        "status_code": ev_st,
                        "input_tokens": ev_in,
                        "cache_read_tokens": ev_cr,
                        "cache_creation_tokens": ev_cc,
                        "output_tokens": ev_out,
                        "reasoning_tokens": ev_rsn,
                        "ttft_ms": ev_ttft,
                        "duration_ms": ev_dur,
                        "decode_tps": ev_tps,
                        "affinity_state": "none",
                        "flags": flags,
                    })
                    _insert_event_and_rollup_in_tx(conn, ev)
                    applied = True

                    is_err = 1 if (ev_st < 200 or ev_st >= 400) else 0
                    is_hit = 1 if ev_cr > 0 else 0
                    bucket_key = ev_mid
                    im = ingested_by_model.setdefault(bucket_key, {k: 0 for k in _COUNTER_INT_KEYS})
                    ev_counts = {
                        "requests": 1,
                        "errors": is_err,
                        "input_tokens": ev_in,
                        "cache_read_tokens": ev_cr,
                        "cache_creation_tokens": ev_cc,
                        "output_tokens": ev_out,
                        "reasoning_tokens": ev_rsn,
                        "cache_hit_requests": is_hit,
                        "fallback_retries": ev_fb,
                    }
                    for k, v in ev_counts.items():
                        im[k] += v
                        ingested_total[k] += v
                        total_delta[k] += v

                    tm = ingested_timing_by_model.setdefault(bucket_key, {
                        "ttft_hit_ms_sum": 0,
                        "ttft_hit_count": 0,
                        "ttft_miss_ms_sum": 0,
                        "ttft_miss_count": 0,
                        "tps_weighted_sum": 0.0,
                        "tps_weight_count": 0,
                    })
                    if ev_ttft > 0:
                        if ev_cr > 0:
                            tm["ttft_hit_ms_sum"] += ev_ttft
                            tm["ttft_hit_count"] += 1
                            ingested_timing_total["ttft_hit_ms_sum"] += ev_ttft
                            ingested_timing_total["ttft_hit_count"] += 1
                        else:
                            tm["ttft_miss_ms_sum"] += ev_ttft
                            tm["ttft_miss_count"] += 1
                            ingested_timing_total["ttft_miss_ms_sum"] += ev_ttft
                            ingested_timing_total["ttft_miss_count"] += 1
                    if ev_tps > 0.0:
                        w = ev_out if ev_out > 0 else 1
                        tm["tps_weighted_sum"] += ev_tps * w
                        tm["tps_weight_count"] += w
                        ingested_timing_total["tps_weighted_sum"] += ev_tps * w
                        ingested_timing_total["tps_weight_count"] += w

                # 2) 从权威差值中扣除已逐条入账的 recent_events，仅将超高突发溢出的残余部分写为 1 条 remote_delta（零重复记账、零丢量）
                def _clamp_legacy_residual_timings(delta_bucket: dict, prev_bucket: dict | None) -> None:
                    """旧版游标升级首跳若恰好发生 >64 笔溢出，旧库不含历史时序计数，需按残余请求/输出规模钳制防权重放大。"""
                    if legacy_min_seq <= 0:
                        return
                    pb = prev_bucket if isinstance(prev_bucket, dict) else {}
                    if (
                        _nonneg_int(pb.get("ttft_hit_count")) > 0
                        or _nonneg_int(pb.get("ttft_miss_count")) > 0
                        or _nonneg_int(pb.get("tps_weight_count")) > 0
                    ):
                        return
                    rem_reqs = _nonneg_int(delta_bucket.get("requests"))
                    rem_hit = min(rem_reqs, _nonneg_int(delta_bucket.get("cache_hit_requests")))
                    rem_miss = max(0, rem_reqs - rem_hit)
                    if delta_bucket["ttft_hit_count"] > rem_hit:
                        if rem_hit > 0:
                            avg_h = delta_bucket["ttft_hit_ms_sum"] / delta_bucket["ttft_hit_count"]
                            delta_bucket["ttft_hit_count"] = rem_hit
                            delta_bucket["ttft_hit_ms_sum"] = int(round(avg_h * rem_hit))
                        else:
                            delta_bucket["ttft_hit_count"] = 0
                            delta_bucket["ttft_hit_ms_sum"] = 0
                    if delta_bucket["ttft_miss_count"] > rem_miss:
                        if rem_miss > 0:
                            avg_m = delta_bucket["ttft_miss_ms_sum"] / delta_bucket["ttft_miss_count"]
                            delta_bucket["ttft_miss_count"] = rem_miss
                            delta_bucket["ttft_miss_ms_sum"] = int(round(avg_m * rem_miss))
                        else:
                            delta_bucket["ttft_miss_count"] = 0
                            delta_bucket["ttft_miss_ms_sum"] = 0
                    rem_tps_w = max(_nonneg_int(delta_bucket.get("output_tokens")), rem_reqs)
                    if delta_bucket["tps_weight_count"] > rem_tps_w:
                        if rem_tps_w > 0:
                            avg_t = delta_bucket["tps_weighted_sum"] / delta_bucket["tps_weight_count"]
                            delta_bucket["tps_weight_count"] = rem_tps_w
                            delta_bucket["tps_weighted_sum"] = round(avg_t * rem_tps_w, 2)
                        else:
                            delta_bucket["tps_weight_count"] = 0
                            delta_bucket["tps_weighted_sum"] = 0.0

                per_model_deltas: list[tuple[str, dict]] = []
                if cur_by_model:
                    for mid, d_orig in raw_model_deltas.items():
                        d = dict(d_orig)
                        ing = ingested_by_model.get(mid)
                        if ing:
                            for k in _COUNTER_INT_KEYS:
                                d[k] = max(0, d[k] - ing[k])
                        tm = ingested_timing_by_model.get(mid)
                        if tm:
                            d["ttft_hit_ms_sum"] = max(0, d["ttft_hit_ms_sum"] - tm["ttft_hit_ms_sum"])
                            d["ttft_hit_count"] = max(0, d["ttft_hit_count"] - tm["ttft_hit_count"])
                            d["ttft_miss_ms_sum"] = max(0, d["ttft_miss_ms_sum"] - tm["ttft_miss_ms_sum"])
                            d["ttft_miss_count"] = max(0, d["ttft_miss_count"] - tm["ttft_miss_count"])
                            d["tps_weight_count"] = max(0, d["tps_weight_count"] - tm["tps_weight_count"])
                            d["tps_weighted_sum"] = round(max(0.0, d["tps_weighted_sum"] - tm["tps_weighted_sum"]), 2)
                        if _has_positive_delta(d):
                            _clamp_legacy_residual_timings(d, prev_by_model.get(mid))
                            per_model_deltas.append((mid, d))
                elif raw_top_delta is not None:
                    d = dict(raw_top_delta)
                    for k in _COUNTER_INT_KEYS:
                        d[k] = max(0, d[k] - ingested_total[k])
                    d["ttft_hit_ms_sum"] = max(0, d["ttft_hit_ms_sum"] - ingested_timing_total["ttft_hit_ms_sum"])
                    d["ttft_hit_count"] = max(0, d["ttft_hit_count"] - ingested_timing_total["ttft_hit_count"])
                    d["ttft_miss_ms_sum"] = max(0, d["ttft_miss_ms_sum"] - ingested_timing_total["ttft_miss_ms_sum"])
                    d["ttft_miss_count"] = max(0, d["ttft_miss_count"] - ingested_timing_total["ttft_miss_count"])
                    d["tps_weight_count"] = max(0, d["tps_weight_count"] - ingested_timing_total["tps_weight_count"])
                    d["tps_weighted_sum"] = round(max(0.0, d["tps_weighted_sum"] - ingested_timing_total["tps_weighted_sum"]), 2)
                    if _has_positive_delta(d):
                        _clamp_legacy_residual_timings(d, prev_totals)
                        fallback_mid = _th.redact_text(m.get("model_id") or "", 180)
                        per_model_deltas.append((fallback_mid, d))

                for mid, d in per_model_deltas:
                    applied = True
                    for k in _COUNTER_INT_KEYS:
                        total_delta[k] += d[k]
                    reqs = d["requests"]
                    errs = min(reqs, d["errors"]) if reqs > 0 else d["errors"]
                    succ = max(0, reqs - errs)
                    flags = ["remote_sync"]
                    if d["fallback_retries"] > 0:
                        flags.append("fallback_retry")
                    res_ttft_cnt = d["ttft_hit_count"] + d["ttft_miss_count"]
                    res_ttft_avg = int(round((d["ttft_hit_ms_sum"] + d["ttft_miss_ms_sum"]) / res_ttft_cnt)) if res_ttft_cnt > 0 else 0
                    res_tps_avg = round(d["tps_weighted_sum"] / d["tps_weight_count"], 2) if d["tps_weight_count"] > 0 else 0.0
                    ev = _normalize_event_for_db({
                        "ts": now,
                        "run_id": m.get("run_id") or "",
                        "slot_id": m.get("slot_id", 0),
                        "account_id": m.get("account_id") or "default",
                        "session_name": m.get("session_name") or "",
                        "model_id": mid or m.get("model_id") or "",
                        "engine": m.get("engine") or "",
                        "protocol": m.get("protocol") or "chat",
                        "source": "remote_delta",
                        "status_code": 200 if succ > 0 or errs == 0 else 500,
                        "input_tokens": d["input_tokens"],
                        "cache_read_tokens": d["cache_read_tokens"],
                        "cache_creation_tokens": d["cache_creation_tokens"],
                        "output_tokens": d["output_tokens"],
                        "reasoning_tokens": d["reasoning_tokens"],
                        "ttft_ms": res_ttft_avg,
                        "duration_ms": 0,
                        "decode_tps": res_tps_avg,
                        "affinity_state": "none",
                        "flags": flags,
                        "requests_count": reqs if reqs > 0 else 1,
                        "success_count": succ,
                        "error_count": errs,
                        "cache_hit_requests": d["cache_hit_requests"],
                        "fallback_retries": d["fallback_retries"],
                    })
                    # 残余聚合行保留精确的残余 TTFT 命中/未命中分桶累加与残余峰值，避免被单条平均值抹平
                    if d["ttft_hit_count"] > 0 or d["ttft_miss_count"] > 0:
                        ev["ttft_hit_sum"] = d["ttft_hit_ms_sum"]
                        ev["ttft_hit_cnt"] = d["ttft_hit_count"]
                        ev["ttft_miss_sum"] = d["ttft_miss_ms_sum"]
                        ev["ttft_miss_cnt"] = d["ttft_miss_count"]
                    if d["tps_weight_count"] > 0:
                        ev["tps_w_sum"] = d["tps_weighted_sum"]
                        ev["tps_w_cnt"] = d["tps_weight_count"]
                    ev["max_decode_tps"] = max(ev["decode_tps"], d["peak_decode_tps"] if d["tps_weight_count"] > 0 else 0.0)
                    _insert_event_and_rollup_in_tx(conn, ev)

                stored_payload = {
                    "totals": cur_top,
                    "by_model": cur_by_model,
                    "last_event_seq": max(max_seen_seq, snap_last_seq),
                }

                conn.execute(
                    """
                    INSERT INTO usage_remote_sync (sync_key, boot_id, last_counters_json, last_sync_at, last_error)
                    VALUES (?, ?, ?, ?, '')
                    ON CONFLICT(sync_key) DO UPDATE SET
                        boot_id = excluded.boot_id,
                        last_counters_json = excluded.last_counters_json,
                        last_sync_at = excluded.last_sync_at,
                        last_error = ''
                    """,
                    (key, bid, json.dumps(stored_payload, ensure_ascii=False), now),
                )
        finally:
            conn.close()
        _ensure_private_permissions(path)
    except (sqlite3.Error, OSError) as exc:
        err_msg = _th.redact_text(exc, 180)
        sys.stderr.write(f"[token_usage] 远端用量同步降级跳过（{err_msg}）\n")
        return {
            "ok": False,
            "applied": False,
            "boot_reset": boot_reset,
            "sync_key": key,
            "boot_id": bid,
            "error": err_msg,
            "delta": {},
        }

    return {
        "ok": True,
        "applied": applied,
        "boot_reset": boot_reset,
        "sync_key": key,
        "boot_id": bid,
        "delta": total_delta,
        "last_sync_at": now,
    }


def _normalize_range_key(range_key: str | None) -> str:
    rk = str(range_key or "round").strip().lower()
    return rk if rk in VALID_RANGES else "round"


def _normalize_active_run_ids(active_run_ids) -> list[str] | None:
    if active_run_ids is None:
        return None
    if isinstance(active_run_ids, dict):
        raw_iter = active_run_ids.values()
    elif isinstance(active_run_ids, (list, tuple, set, frozenset)):
        raw_iter = active_run_ids
    elif isinstance(active_run_ids, str):
        raw_iter = [active_run_ids]
    else:
        return []
    out: list[str] = []
    seen: set[str] = set()
    for item in raw_iter:
        s = str(item or "").strip()
        if s and s not in seen:
            seen.add(s)
            out.append(s)
    return out


def _range_day_cutoff(range_key: str, now_ts: int) -> str | None:
    today = datetime.date.fromtimestamp(now_ts)
    if range_key == "today":
        return today.isoformat()
    if range_key == "7d":
        return (today - datetime.timedelta(days=6)).isoformat()
    if range_key == "30d":
        return (today - datetime.timedelta(days=29)).isoformat()
    return None


def _build_common_filters(
    slot_id=None,
    model_id=None,
    protocol=None,
) -> tuple[list[str], list]:
    clauses: list[str] = []
    params: list = []

    if slot_id is not None:
        s_raw = str(slot_id).strip().lower()
        if s_raw and s_raw != "all":
            sid = _th.clamp_int(s_raw, 1, 99, -1)
            if sid > 0:
                clauses.append("slot_id = ?")
                params.append(sid)

    if model_id is not None:
        m_raw = str(model_id).strip()
        if m_raw and m_raw.lower() != "all":
            clauses.append("model_id LIKE ?")
            params.append(f"%{m_raw[:120]}%")

    if protocol is not None:
        p_raw = str(protocol).strip().lower()
        if p_raw and p_raw != "all" and p_raw in VALID_PROTOCOLS:
            clauses.append("protocol = ?")
            params.append(p_raw)

    return clauses, params


def _compute_cu_metrics(total_tokens: int, round_cu) -> tuple[float | None, float | None, float | None]:
    cu_val = _nonneg_float(round_cu, 0.0)
    if cu_val <= 0.0:
        return None, None, None
    tokens_per_cu = round(total_tokens / cu_val, 1) if total_tokens >= 0 else None
    cu_per_million = round((cu_val * 1_000_000.0) / total_tokens, 2) if total_tokens > 0 else None
    if tokens_per_cu is not None and not math.isfinite(tokens_per_cu):
        tokens_per_cu = None
    if cu_per_million is not None and not math.isfinite(cu_per_million):
        cu_per_million = None
    return round(cu_val, 4), tokens_per_cu, cu_per_million


def _empty_totals(round_cu=None) -> dict:
    cu_val, _, _ = _compute_cu_metrics(0, round_cu)
    return {
        "requests": 0,
        "success_count": 0,
        "error_count": 0,
        "total_tokens": 0,
        "input_tokens": 0,
        "fresh_input_tokens": 0,
        "cache_read_tokens": 0,
        "cache_creation_tokens": 0,
        "output_tokens": 0,
        "reasoning_tokens": 0,
        "saved_input_tokens": 0,
        "saved_wait_ms": None,
        "cache_hit_requests": 0,
        "cache_hit_rate": None,
        "ttft_hit_ms": None,
        "ttft_miss_ms": None,
        "ttft_p50_ms": None,
        "ttft_p95_ms": None,
        "ttft_hit_p50_ms": None,
        "ttft_miss_p50_ms": None,
        "duration_p50_ms": None,
        "duration_p95_ms": None,
        "avg_decode_tps": None,
        "peak_decode_tps": None,
        "peak_cluster_tps": None,
        "peak_cluster_concurrency": 0,
        "peak_cluster_ts": None,
        "affinity_hit_count": 0,
        "affinity_miss_count": 0,
        "affinity_hit_rate": None,
        "fallback_retries": 0,
        "consumed_cu": cu_val,
        "tokens_per_cu": None,
        "cu_per_million_tokens": None,
    }


def _load_storage_and_remote_sync(conn: sqlite3.Connection | None, path: pathlib.Path) -> tuple[dict, dict]:
    storage = {
        "events_count": 0,
        "rollups_count": 0,
        "db_size_bytes": _get_db_size_bytes(path) if path.is_file() else 0,
        "db_filename": path.name,
    }
    remote_sync = {
        "degraded": False,
        "message": "",
        "last_sync_at": 0,
        "entries": [],
    }
    if conn is None:
        return storage, remote_sync

    try:
        storage["events_count"] = int(conn.execute("SELECT COUNT(*) FROM usage_events").fetchone()[0])
        storage["rollups_count"] = int(conn.execute("SELECT COUNT(*) FROM usage_rollups").fetchone()[0])
        rows = conn.execute(
            "SELECT sync_key, boot_id, last_sync_at, last_error FROM usage_remote_sync ORDER BY last_sync_at DESC"
        ).fetchall()
        entries = []
        last_sync_at = 0
        degraded_msgs: list[str] = []
        for r in rows:
            ts_sync = int(r["last_sync_at"] or 0)
            if ts_sync > last_sync_at:
                last_sync_at = ts_sync
            err_txt = _th.redact_text(r["last_error"] or "", 180)
            if err_txt:
                degraded_msgs.append(err_txt)
            entries.append({
                "sync_key": str(r["sync_key"]),
                "boot_id": str(r["boot_id"]),
                "last_sync_at": ts_sync,
                "last_error": err_txt,
            })
        remote_sync["last_sync_at"] = last_sync_at
        remote_sync["entries"] = entries
        if degraded_msgs:
            remote_sync["degraded"] = True
            remote_sync["message"] = degraded_msgs[0]
    except sqlite3.Error as exc:
        sys.stderr.write(f"[token_usage] 存储元信息读取降级（{_th.redact_text(exc, 160)}）\n")
    return storage, remote_sync


def _percentile_int(sorted_vals: list[int], pct: float) -> int | None:
    """在已升序整数列表上计算线性插值分位数（如 50 / 95）。"""
    n = len(sorted_vals)
    if n == 0:
        return None
    if n == 1:
        return int(sorted_vals[0])
    pos = (max(0.0, min(100.0, float(pct))) / 100.0) * (n - 1)
    lo = int(math.floor(pos))
    hi = int(math.ceil(pos))
    if lo == hi:
        return int(sorted_vals[lo])
    frac = pos - lo
    return int(round(sorted_vals[lo] + (sorted_vals[hi] - sorted_vals[lo]) * frac))


def _compute_latency_percentiles(
    conn: sqlite3.Connection,
    clauses: list[str],
    params: list,
) -> dict:
    """基于 usage_events 精准计算 TTFT 与总耗时的 P50 / P95 分位数。"""
    where_sql = (" WHERE " + " AND ".join(clauses)) if clauses else ""
    rows = conn.execute(
        f"SELECT ttft_ms, duration_ms, cache_read_tokens FROM usage_events{where_sql} ORDER BY ts DESC LIMIT 5000",
        params,
    ).fetchall()
    ttft_all: list[int] = []
    ttft_hit: list[int] = []
    ttft_miss: list[int] = []
    dur_all: list[int] = []
    for r in rows:
        t = int(r["ttft_ms"] or 0)
        d = int(r["duration_ms"] or 0)
        cr = int(r["cache_read_tokens"] or 0)
        if t > 0:
            ttft_all.append(t)
            if cr > 0:
                ttft_hit.append(t)
            else:
                ttft_miss.append(t)
        if d > 0:
            dur_all.append(d)
    ttft_all.sort()
    ttft_hit.sort()
    ttft_miss.sort()
    dur_all.sort()
    return {
        "ttft_p50_ms": _percentile_int(ttft_all, 50),
        "ttft_p95_ms": _percentile_int(ttft_all, 95),
        "ttft_hit_p50_ms": _percentile_int(ttft_hit, 50),
        "ttft_miss_p50_ms": _percentile_int(ttft_miss, 50),
        "duration_p50_ms": _percentile_int(dur_all, 50),
        "duration_p95_ms": _percentile_int(dur_all, 95),
    }


def _compute_cluster_peak_tps(
    conn: sqlite3.Connection,
    clauses: list[str],
    params: list,
) -> dict:
    """基于 usage_events 解码区间扫描线（Sweep-Line）计算单请求峰值与集群并发窗口峰值 tok/s。"""
    where_sql = (" WHERE " + " AND ".join(clauses)) if clauses else ""
    rows = conn.execute(
        f"SELECT ts, source, ttft_ms, duration_ms, output_tokens, decode_tps FROM usage_events{where_sql} ORDER BY ts DESC LIMIT 5000",
        params,
    ).fetchall()

    events_sweep: list[tuple[float, int, float, int]] = []
    max_single = 0.0
    for r in rows:
        ts_val = int(r["ts"] or 0)
        if ts_val <= 0:
            continue
        src = str(r["source"] or "")
        ttft_s = max(0.0, int(r["ttft_ms"] or 0) / 1000.0)
        dur_s = max(0.0, int(r["duration_ms"] or 0) / 1000.0)
        out_tok = int(r["output_tokens"] or 0)
        tps = _nonneg_float(r["decode_tps"], 0.0)

        gen_s = 0.0
        if dur_s > 0.0 and dur_s > ttft_s:
            gen_s = dur_s - ttft_s
        elif tps > 0.0 and out_tok > 0:
            gen_s = out_tok / tps
        elif dur_s > 0.0:
            gen_s = dur_s

        if tps <= 0.0 and out_tok > 0 and gen_s >= 0.05:
            tps = out_tok / gen_s

        if tps <= 0.0 or not math.isfinite(tps):
            continue

        if tps > max_single:
            max_single = tps

        # remote_delta 为突发溢出后的多请求汇总行（非单请求区间），仅参与单请求/均值兜底，绝不伪造并发重叠窗口
        if src == "remote_delta":
            continue

        eff_gen = max(0.05, min(3600.0, gen_s if gen_s > 0.0 else 0.05))
        end_s = float(ts_val)
        start_s = end_s - eff_gen
        # 半开区间 [start_s, end_s)：同刻先出（0）后入（1），避免背靠背纯串行请求被误判为并发叠加
        events_sweep.append((start_s, 1, tps, 1))
        events_sweep.append((end_s, 0, -tps, -1))

    if not events_sweep:
        if max_single > 0.0:
            return {
                "event_peak_decode_tps": round(max_single, 1),
                "peak_cluster_tps": round(max_single, 1),
                "peak_cluster_concurrency": 1,
                "peak_cluster_ts": None,
            }
        return {
            "event_peak_decode_tps": None,
            "peak_cluster_tps": None,
            "peak_cluster_concurrency": 0,
            "peak_cluster_ts": None,
        }

    events_sweep.sort(key=lambda x: (x[0], x[1]))
    cur_tps = 0.0
    cur_conc = 0
    best_tps = 0.0
    best_conc = 0
    best_ts: int | None = None
    for t, kind, delta_tps, delta_conc in events_sweep:
        cur_conc = max(0, cur_conc + delta_conc)
        cur_tps = 0.0 if cur_conc == 0 else max(0.0, cur_tps + delta_tps)
        if kind == 1 and (cur_tps > best_tps + 1e-6 or (abs(cur_tps - best_tps) <= 1e-6 and cur_conc > best_conc)):
            best_tps = cur_tps
            best_conc = cur_conc
            best_ts = int(round(t))

    if max_single > best_tps:
        best_tps = max_single
        best_conc = max(1, best_conc)

    return {
        "event_peak_decode_tps": round(max_single, 1) if max_single > 0.0 else None,
        "peak_cluster_tps": round(best_tps, 1) if best_tps > 0.0 else None,
        "peak_cluster_concurrency": int(best_conc),
        "peak_cluster_ts": best_ts,
    }


def _query_calendar_heatmap(
    conn: sqlite3.Connection,
    now_ts: int,
    slot_id=None,
    model_id=None,
    protocol=None,
    days: int = 182,
) -> list[dict]:
    """生成近 182 天（26 周 / 半年）GitHub 风格日历活跃热力图（不受 range 截断，受机器/模型/协议筛选约束）。"""
    n_days = max(7, min(366, int(days or 182)))
    today = datetime.date.fromtimestamp(now_ts)
    start_day = today - datetime.timedelta(days=n_days - 1)
    clauses, params = _build_common_filters(slot_id=slot_id, model_id=model_id, protocol=protocol)
    clauses.append("day_str >= ?")
    params.append(start_day.isoformat())
    where_sql = " WHERE " + " AND ".join(clauses)
    rows = conn.execute(
        f"""
        SELECT day_str,
               COALESCE(SUM(requests_count), 0) AS requests,
               COALESCE(SUM(input_tokens), 0) AS input_tokens,
               COALESCE(SUM(cache_read_tokens), 0) AS cache_read_tokens,
               COALESCE(SUM(output_tokens), 0) AS output_tokens
        FROM usage_rollups{where_sql}
        GROUP BY day_str
        ORDER BY day_str ASC
        """,
        params,
    ).fetchall()
    by_day: dict[str, dict] = {}
    nonzero_totals: list[int] = []
    for r in rows:
        in_tok = int(r["input_tokens"] or 0)
        cr_tok = int(r["cache_read_tokens"] or 0)
        out_tok = int(r["output_tokens"] or 0)
        tot = in_tok + out_tok
        dstr = str(r["day_str"] or "")
        if dstr:
            by_day[dstr] = {
                "requests": int(r["requests"] or 0),
                "total_tokens": tot,
                "cache_read_tokens": cr_tok,
                "cache_hit_rate": _safe_ratio_pct(cr_tok, in_tok),
            }
            if tot > 0:
                nonzero_totals.append(tot)
    max_tok = max(nonzero_totals) if nonzero_totals else 0

    def _level(tot: int) -> int:
        if tot <= 0 or max_tok <= 0:
            return 0
        ratio = tot / max_tok
        if ratio <= 0.25:
            return 1
        if ratio <= 0.50:
            return 2
        if ratio <= 0.78:
            return 3
        return 4

    cells: list[dict] = []
    for offset in range(n_days):
        d = start_day + datetime.timedelta(days=offset)
        dstr = d.isoformat()
        info = by_day.get(dstr)
        tot = int(info["total_tokens"]) if info else 0
        cells.append({
            "day_str": dstr,
            "weekday": d.weekday(),  # 0=Mon .. 6=Sun
            "requests": int(info["requests"]) if info else 0,
            "total_tokens": tot,
            "cache_read_tokens": int(info["cache_read_tokens"]) if info else 0,
            "cache_hit_rate": info["cache_hit_rate"] if info else None,
            "level": _level(tot),
        })
    return cells


def _finalize_bucket(raw: dict, round_cu=None) -> dict:
    in_tok = int(raw.get("input_tokens") or 0)
    cr_tok = int(raw.get("cache_read_tokens") or 0)
    cc_tok = int(raw.get("cache_creation_tokens") or 0)
    out_tok = int(raw.get("output_tokens") or 0)
    rea_tok = int(raw.get("reasoning_tokens") or 0)
    fresh_in = max(0, in_tok - cr_tok - cc_tok)
    total_tok = in_tok + out_tok
    aff_hit = int(raw.get("affinity_hit_count") or 0)
    aff_miss = int(raw.get("affinity_miss_count") or 0)
    hit_reqs = int(raw.get("cache_hit_requests") or 0)
    ttft_hit_ms = _safe_avg_int(float(raw.get("ttft_hit_ms_sum") or 0), int(raw.get("ttft_hit_count") or 0))
    ttft_miss_ms = _safe_avg_int(float(raw.get("ttft_miss_ms_sum") or 0), int(raw.get("ttft_miss_count") or 0))
    saved_wait_ms = None
    if ttft_hit_ms is not None and ttft_miss_ms is not None and ttft_miss_ms > ttft_hit_ms and hit_reqs > 0:
        saved_wait_ms = int(round((ttft_miss_ms - ttft_hit_ms) * hit_reqs))

    peak_tps_raw = _nonneg_float(raw.get("peak_decode_tps"), 0.0)
    res = {
        "requests": int(raw.get("requests") or 0),
        "success_count": int(raw.get("success_count") or 0),
        "error_count": int(raw.get("error_count") or 0),
        "total_tokens": total_tok,
        "input_tokens": in_tok,
        "fresh_input_tokens": fresh_in,
        "cache_read_tokens": cr_tok,
        "cache_creation_tokens": cc_tok,
        "output_tokens": out_tok,
        "reasoning_tokens": rea_tok,
        "saved_input_tokens": cr_tok,
        "saved_wait_ms": saved_wait_ms,
        "cache_hit_requests": hit_reqs,
        "cache_hit_rate": _safe_ratio_pct(cr_tok, in_tok),
        "ttft_hit_ms": ttft_hit_ms,
        "ttft_miss_ms": ttft_miss_ms,
        "avg_decode_tps": _safe_avg_float(float(raw.get("tps_weighted_sum") or 0.0), int(raw.get("tps_weight_count") or 0), 1),
        "peak_decode_tps": round(peak_tps_raw, 1) if peak_tps_raw > 0.0 else None,
        "affinity_hit_count": aff_hit,
        "affinity_miss_count": aff_miss,
        "affinity_hit_rate": _safe_ratio_pct(aff_hit, aff_hit + aff_miss),
        "fallback_retries": int(raw.get("fallback_retries") or 0),
    }
    if round_cu is not None or "consumed_cu" in raw:
        cu_val, tok_per_cu, cu_per_m = _compute_cu_metrics(total_tok, round_cu)
        res["consumed_cu"] = cu_val
        res["tokens_per_cu"] = tok_per_cu
        res["cu_per_million_tokens"] = cu_per_m
    return res


def query_usage_summary(
    range_key: str = "round",
    slot_id=None,
    model_id=None,
    protocol=None,
    active_run_ids=None,
    round_cu=None,
    granularity: str = "auto",
    db_path: pathlib.Path | str | None = None,
) -> dict:
    """按范围与筛选条件聚合 Token 与前缀缓存命中统计（含双粒度时序、P50/P95 分位数与日历热力图）。"""
    rk = _normalize_range_key(range_key)
    g_raw = str(granularity or "auto").strip().lower()
    if g_raw not in ("auto", "hour", "day"):
        g_raw = "auto"
    eff_gran = ("hour" if rk in ("round", "today") else "day") if g_raw == "auto" else g_raw
    path = _resolve_db_path(db_path)
    now = int(time.time())
    rids = _normalize_active_run_ids(active_run_ids)

    empty_resp = {
        "range": rk,
        "granularity": eff_gran,
        "totals": _empty_totals(round_cu=round_cu),
        "by_model": [],
        "by_slot": [],
        "by_protocol": [],
        "daily_trend": [],
        "series": [],
        "heatmap": [],
        "low_cache_models": [],
        "storage": {
            "events_count": 0,
            "rollups_count": 0,
            "db_size_bytes": 0,
            "db_filename": path.name,
        },
        "remote_sync": {
            "degraded": False,
            "message": "",
            "last_sync_at": 0,
            "entries": [],
        },
    }
    if not path.is_file():
        return empty_resp

    try:
        conn = _connect(path)
        try:
            _ensure_schema_on_conn(conn, path)
            storage, remote_sync = _load_storage_and_remote_sync(conn, path)
            heatmap = _query_calendar_heatmap(conn, now, slot_id=slot_id, model_id=model_id, protocol=protocol, days=182)

            if rk == "round" and rids is not None and len(rids) == 0:
                empty_resp["storage"] = storage
                empty_resp["remote_sync"] = remote_sync
                empty_resp["heatmap"] = heatmap
                return empty_resp

            clauses, params = _build_common_filters(slot_id=slot_id, model_id=model_id, protocol=protocol)
            ev_clauses = list(clauses)
            ev_params = list(params)

            ev_agg_cols = """
                COUNT(*) AS requests,
                SUM(CASE WHEN status_code >= 200 AND status_code < 400 THEN 1 ELSE 0 END) AS success_count,
                SUM(CASE WHEN status_code < 200 OR status_code >= 400 THEN 1 ELSE 0 END) AS error_count,
                COALESCE(SUM(input_tokens), 0) AS input_tokens,
                COALESCE(SUM(cache_read_tokens), 0) AS cache_read_tokens,
                COALESCE(SUM(cache_creation_tokens), 0) AS cache_creation_tokens,
                COALESCE(SUM(output_tokens), 0) AS output_tokens,
                COALESCE(SUM(reasoning_tokens), 0) AS reasoning_tokens,
                SUM(CASE WHEN cache_read_tokens > 0 THEN 1 ELSE 0 END) AS cache_hit_requests,
                COALESCE(SUM(CASE WHEN ttft_ms > 0 AND cache_read_tokens > 0 THEN ttft_ms ELSE 0 END), 0) AS ttft_hit_ms_sum,
                SUM(CASE WHEN ttft_ms > 0 AND cache_read_tokens > 0 THEN 1 ELSE 0 END) AS ttft_hit_count,
                COALESCE(SUM(CASE WHEN ttft_ms > 0 AND cache_read_tokens = 0 THEN ttft_ms ELSE 0 END), 0) AS ttft_miss_ms_sum,
                SUM(CASE WHEN ttft_ms > 0 AND cache_read_tokens = 0 THEN 1 ELSE 0 END) AS ttft_miss_count,
                COALESCE(SUM(CASE WHEN decode_tps > 0 THEN decode_tps * (CASE WHEN output_tokens > 0 THEN output_tokens ELSE 1 END) ELSE 0 END), 0.0) AS tps_weighted_sum,
                COALESCE(SUM(CASE WHEN decode_tps > 0 THEN (CASE WHEN output_tokens > 0 THEN output_tokens ELSE 1 END) ELSE 0 END), 0) AS tps_weight_count,
                COALESCE(MAX(CASE WHEN decode_tps > 0 THEN decode_tps ELSE 0.0 END), 0.0) AS peak_decode_tps,
                SUM(CASE WHEN affinity_state = 'hit' THEN 1 ELSE 0 END) AS affinity_hit_count,
                SUM(CASE WHEN affinity_state = 'miss' THEN 1 ELSE 0 END) AS affinity_miss_count,
                SUM(CASE WHEN flags_json LIKE '%"fallback_retry"%' THEN 1 ELSE 0 END) AS fallback_retries
            """

            if rk == "round":
                if rids:
                    placeholders = ",".join("?" for _ in rids)
                    clauses.append(f"run_id IN ({placeholders})")
                    params.extend(rids)
                    ev_clauses.append(f"run_id IN ({placeholders})")
                    ev_params.extend(rids)
                where_sql = (" WHERE " + " AND ".join(clauses)) if clauses else ""

                tot_row = conn.execute(f"SELECT {ev_agg_cols} FROM usage_events{where_sql}", params).fetchone()
                model_rows = conn.execute(
                    f"SELECT model_id, MAX(engine) AS engine, GROUP_CONCAT(DISTINCT protocol) AS protocols, MAX(protocol) AS protocol, {ev_agg_cols} "
                    f"FROM usage_events{where_sql} GROUP BY model_id ORDER BY (SUM(input_tokens)+SUM(output_tokens)) DESC, model_id ASC",
                    params,
                ).fetchall()
                slot_rows = conn.execute(
                    f"SELECT slot_id, {ev_agg_cols} "
                    f"FROM usage_events{where_sql} GROUP BY slot_id ORDER BY slot_id ASC",
                    params,
                ).fetchall()
                proto_rows = conn.execute(
                    f"SELECT protocol, {ev_agg_cols} "
                    f"FROM usage_events{where_sql} GROUP BY protocol ORDER BY (SUM(input_tokens)+SUM(output_tokens)) DESC",
                    params,
                ).fetchall()
                day_rows = conn.execute(
                    f"SELECT day_str, {ev_agg_cols} "
                    f"FROM usage_events{where_sql} GROUP BY day_str ORDER BY day_str ASC",
                    params,
                ).fetchall()
            else:
                day_cutoff = _range_day_cutoff(rk, now)
                if day_cutoff:
                    clauses.append("day_str >= ?")
                    params.append(day_cutoff)
                    ev_clauses.append("day_str >= ?")
                    ev_params.append(day_cutoff)
                where_sql = (" WHERE " + " AND ".join(clauses)) if clauses else ""

                agg_cols = """
                    COALESCE(SUM(requests_count), 0) AS requests,
                    COALESCE(SUM(success_count), 0) AS success_count,
                    COALESCE(SUM(error_count), 0) AS error_count,
                    COALESCE(SUM(input_tokens), 0) AS input_tokens,
                    COALESCE(SUM(cache_read_tokens), 0) AS cache_read_tokens,
                    COALESCE(SUM(cache_creation_tokens), 0) AS cache_creation_tokens,
                    COALESCE(SUM(output_tokens), 0) AS output_tokens,
                    COALESCE(SUM(reasoning_tokens), 0) AS reasoning_tokens,
                    COALESCE(SUM(cache_hit_requests), 0) AS cache_hit_requests,
                    COALESCE(SUM(ttft_hit_ms_sum), 0) AS ttft_hit_ms_sum,
                    COALESCE(SUM(ttft_hit_count), 0) AS ttft_hit_count,
                    COALESCE(SUM(ttft_miss_ms_sum), 0) AS ttft_miss_ms_sum,
                    COALESCE(SUM(ttft_miss_count), 0) AS ttft_miss_count,
                    COALESCE(SUM(tps_weighted_sum), 0.0) AS tps_weighted_sum,
                    COALESCE(SUM(tps_weight_count), 0) AS tps_weight_count,
                    COALESCE(MAX(max_decode_tps), 0.0) AS peak_decode_tps,
                    COALESCE(SUM(affinity_hit_count), 0) AS affinity_hit_count,
                    COALESCE(SUM(affinity_miss_count), 0) AS affinity_miss_count,
                    COALESCE(SUM(fallback_retry_count), 0) AS fallback_retries
                """
                tot_row = conn.execute(f"SELECT {agg_cols} FROM usage_rollups{where_sql}", params).fetchone()
                model_rows = conn.execute(
                    f"SELECT model_id, MAX(engine) AS engine, GROUP_CONCAT(DISTINCT protocol) AS protocols, MAX(protocol) AS protocol, {agg_cols} "
                    f"FROM usage_rollups{where_sql} GROUP BY model_id ORDER BY (SUM(input_tokens)+SUM(output_tokens)) DESC, model_id ASC",
                    params,
                ).fetchall()
                slot_rows = conn.execute(
                    f"SELECT slot_id, {agg_cols} "
                    f"FROM usage_rollups{where_sql} GROUP BY slot_id ORDER BY slot_id ASC",
                    params,
                ).fetchall()
                proto_rows = conn.execute(
                    f"SELECT protocol, {agg_cols} "
                    f"FROM usage_rollups{where_sql} GROUP BY protocol ORDER BY (SUM(input_tokens)+SUM(output_tokens)) DESC",
                    params,
                ).fetchall()
                day_rows = conn.execute(
                    f"SELECT day_str, {agg_cols} "
                    f"FROM usage_rollups{where_sql} GROUP BY day_str ORDER BY day_str ASC",
                    params,
                ).fetchall()

            tot_dict = dict(tot_row) if tot_row is not None else {}
            tot_dict["consumed_cu"] = None
            totals = _finalize_bucket(tot_dict, round_cu=round_cu)
            pcts = _compute_latency_percentiles(conn, ev_clauses, ev_params)
            totals.update(pcts)
            peak_info = _compute_cluster_peak_tps(conn, ev_clauses, ev_params)
            ev_single_peak = peak_info["event_peak_decode_tps"]
            if ev_single_peak is not None:
                if totals["peak_decode_tps"] is None or ev_single_peak > totals["peak_decode_tps"]:
                    totals["peak_decode_tps"] = ev_single_peak
            totals["peak_cluster_tps"] = peak_info["peak_cluster_tps"]
            totals["peak_cluster_concurrency"] = peak_info["peak_cluster_concurrency"]
            totals["peak_cluster_ts"] = peak_info["peak_cluster_ts"]
            if totals["peak_decode_tps"] is not None:
                if totals["peak_cluster_tps"] is None or totals["peak_cluster_tps"] < totals["peak_decode_tps"]:
                    totals["peak_cluster_tps"] = totals["peak_decode_tps"]
                    totals["peak_cluster_concurrency"] = max(1, int(totals["peak_cluster_concurrency"] or 0))

            by_model = []
            for mr in model_rows:
                item = _finalize_bucket(dict(mr))
                item["model_id"] = _th.redact_text(mr["model_id"] or "", 180)
                item["engine"] = _th.redact_text(mr["engine"] or "", 40)
                raw_protos = [p.strip() for p in str(mr["protocols"] or mr["protocol"] or "chat").split(",") if p.strip()]
                item["protocols"] = sorted(set(raw_protos)) if raw_protos else ["chat"]
                item["protocol"] = item["protocols"][0]
                by_model.append(item)

            by_slot = []
            for sr in slot_rows:
                item = _finalize_bucket(dict(sr))
                item["slot_id"] = int(sr["slot_id"] or 0)
                by_slot.append(item)

            by_protocol = []
            for pr in proto_rows:
                item = _finalize_bucket(dict(pr))
                item["protocol"] = str(pr["protocol"] or "chat")
                by_protocol.append(item)

            daily_trend = []
            for dr in day_rows:
                item = _finalize_bucket(dict(dr))
                item["day_str"] = str(dr["day_str"] or "")
                daily_trend.append(item)

            # 构建双粒度时序 series（hour 按本地小时桶聚合，day 复用 daily_trend）
            series: list[dict] = []
            actual_gran = eff_gran
            if eff_gran == "hour":
                ev_where = (" WHERE " + " AND ".join(ev_clauses)) if ev_clauses else ""
                hour_rows = conn.execute(
                    f"""
                    SELECT strftime('%Y-%m-%d %H:00', ts, 'unixepoch', 'localtime') AS bucket,
                           {ev_agg_cols}
                    FROM usage_events{ev_where}
                    GROUP BY bucket
                    ORDER BY bucket ASC
                    LIMIT 96
                    """,
                    ev_params,
                ).fetchall()
                if hour_rows:
                    distinct_days = {str(hr["bucket"] or "")[:10] for hr in hour_rows if hr["bucket"]}
                    for hr in hour_rows:
                        item = _finalize_bucket(dict(hr))
                        b = str(hr["bucket"] or "")
                        item["bucket"] = b
                        item["label"] = (b[11:16] if len(distinct_days) <= 1 else b[5:16]) if len(b) >= 16 else b
                        series.append(item)
                else:
                    actual_gran = "day"

            if not series and daily_trend:
                for d_item in daily_trend:
                    s_item = dict(d_item)
                    dstr = str(d_item.get("day_str") or "")
                    s_item["bucket"] = dstr
                    s_item["label"] = dstr[5:] if len(dstr) >= 10 else dstr
                    series.append(s_item)

            low_cache_models = [
                {
                    "model_id": m["model_id"],
                    "requests": m["requests"],
                    "cache_hit_rate": m["cache_hit_rate"],
                    "total_tokens": m["total_tokens"],
                }
                for m in by_model
                if m["requests"] >= 3 and m["cache_hit_rate"] is not None and m["cache_hit_rate"] < 30.0
            ]
            low_cache_models.sort(key=lambda x: (x["cache_hit_rate"], -x["total_tokens"]))

            return {
                "range": rk,
                "granularity": actual_gran,
                "totals": totals,
                "by_model": by_model,
                "by_slot": by_slot,
                "by_protocol": by_protocol,
                "daily_trend": daily_trend,
                "series": series,
                "heatmap": heatmap,
                "low_cache_models": low_cache_models,
                "storage": storage,
                "remote_sync": remote_sync,
            }
        finally:
            conn.close()
    except (sqlite3.Error, OSError) as exc:
        sys.stderr.write(f"[token_usage] 汇总查询降级返回空结果（{_th.redact_text(exc, 160)}）\n")
        empty_resp["remote_sync"]["degraded"] = True
        empty_resp["remote_sync"]["message"] = f"用量数据库暂不可用：{_th.redact_text(exc, 120)}"
        return empty_resp


_EVENT_SORT_CLAUSES = {
    "ts_desc": "ts DESC, id DESC",
    "ts_asc": "ts ASC, id ASC",
    "tokens_desc": "(input_tokens + output_tokens) DESC, id DESC",
    "tokens_asc": "(input_tokens + output_tokens) ASC, id ASC",
    "hit_desc": "(CASE WHEN input_tokens > 0 THEN CAST(cache_read_tokens AS REAL) / input_tokens ELSE -1.0 END) DESC, id DESC",
    "hit_asc": "(CASE WHEN input_tokens > 0 THEN CAST(cache_read_tokens AS REAL) / input_tokens ELSE 2.0 END) ASC, id ASC",
    "ttft_desc": "ttft_ms DESC, id DESC",
    "ttft_asc": "(CASE WHEN ttft_ms > 0 THEN ttft_ms ELSE 999999999 END) ASC, id ASC",
    "tps_desc": "decode_tps DESC, id DESC",
    "tps_asc": "(CASE WHEN decode_tps > 0 THEN decode_tps ELSE 999999999.0 END) ASC, id ASC",
}


def _event_row_to_dict(row: sqlite3.Row) -> dict:
    in_tok = int(row["input_tokens"] or 0)
    cr_tok = int(row["cache_read_tokens"] or 0)
    cc_tok = int(row["cache_creation_tokens"] or 0)
    out_tok = int(row["output_tokens"] or 0)
    rea_tok = int(row["reasoning_tokens"] or 0)
    ttft_ms = int(row["ttft_ms"] or 0)
    dur_ms = int(row["duration_ms"] or 0)
    decode_ms = max(0, dur_ms - ttft_ms) if (dur_ms > 0 and ttft_ms > 0) else (dur_ms if dur_ms > 0 else 0)
    return {
        "id": int(row["id"]),
        "ts": int(row["ts"] or 0),
        "day_str": str(row["day_str"] or ""),
        "run_id": _th.redact_text(row["run_id"] or "", 80),
        "slot_id": int(row["slot_id"] or 0),
        "account_id": _th.redact_text(row["account_id"] or "default", 40),
        "session_name": _th.redact_text(row["session_name"] or "", 80),
        "model_id": _th.redact_text(row["model_id"] or "", 180),
        "engine": _th.redact_text(row["engine"] or "", 40),
        "protocol": str(row["protocol"] or "chat"),
        "source": str(row["source"] or "gateway"),
        "status_code": int(row["status_code"] or 200),
        "input_tokens": in_tok,
        "fresh_input_tokens": max(0, in_tok - cr_tok - cc_tok),
        "cache_read_tokens": cr_tok,
        "cache_creation_tokens": cc_tok,
        "output_tokens": out_tok,
        "reasoning_tokens": rea_tok,
        "total_tokens": in_tok + out_tok,
        "cache_hit_rate": _safe_ratio_pct(cr_tok, in_tok),
        "ttft_ms": ttft_ms,
        "duration_ms": dur_ms,
        "decode_ms": decode_ms,
        "decode_tps": round(float(row["decode_tps"] or 0.0), 2),
        "affinity_state": str(row["affinity_state"] or "none"),
        "flags": _sanitize_flags(row["flags_json"]),
    }


def query_usage_events(
    range_key: str = "round",
    slot_id=None,
    model_id=None,
    protocol=None,
    active_run_ids=None,
    q: str | None = None,
    status_filter: str = "all",
    sort_by: str = "ts_desc",
    limit: int = 50,
    offset: int = 0,
    db_path: pathlib.Path | str | None = None,
) -> dict:
    """分页查询请求级用量明细流水（支持关键词搜索、状态/特征筛选与白名单列排序）。"""
    rk = _normalize_range_key(range_key)
    lim = _th.clamp_int(limit, 1, 200, 50)
    off = _th.clamp_int(offset, 0, 100000, 0)
    st_key = str(status_filter or "all").strip().lower()
    order_key = str(sort_by or "ts_desc").strip().lower()
    order_sql = _EVENT_SORT_CLAUSES.get(order_key, _EVENT_SORT_CLAUSES["ts_desc"])
    path = _resolve_db_path(db_path)
    now = int(time.time())
    rids = _normalize_active_run_ids(active_run_ids)

    empty = {"range": rk, "events": [], "total": 0, "limit": lim, "offset": off, "sort": order_key}
    if not path.is_file():
        return empty
    if rk == "round" and rids is not None and len(rids) == 0:
        return empty

    clauses, params = _build_common_filters(slot_id=slot_id, model_id=model_id, protocol=protocol)
    if rk == "round":
        if rids:
            placeholders = ",".join("?" for _ in rids)
            clauses.append(f"run_id IN ({placeholders})")
            params.extend(rids)
    else:
        day_cutoff = _range_day_cutoff(rk, now)
        if day_cutoff:
            clauses.append("day_str >= ?")
            params.append(day_cutoff)

    q_clean = str(q or "").strip()[:120]
    if q_clean:
        like_pat = f"%{q_clean}%"
        clauses.append("(model_id LIKE ? OR session_name LIKE ? OR run_id LIKE ? OR protocol LIKE ? OR source LIKE ?)")
        params.extend([like_pat, like_pat, like_pat, like_pat, like_pat])

    if st_key == "ok":
        clauses.append("(status_code >= 200 AND status_code < 400)")
    elif st_key == "error":
        clauses.append("(status_code < 200 OR status_code >= 400)")
    elif st_key == "cache_hit":
        clauses.append("cache_read_tokens > 0")
    elif st_key == "cache_miss":
        clauses.append("cache_read_tokens = 0")
    elif st_key == "fallback":
        clauses.append('flags_json LIKE \'%"fallback_retry"%\'')
    elif st_key == "abort":
        clauses.append('(status_code = 499 OR flags_json LIKE \'%"client_abort"%\')')
    elif st_key == "affinity_miss":
        clauses.append("affinity_state = 'miss'")

    where_sql = (" WHERE " + " AND ".join(clauses)) if clauses else ""
    try:
        conn = _connect(path)
        try:
            _ensure_schema_on_conn(conn, path)
            total = int(conn.execute(f"SELECT COUNT(*) FROM usage_events{where_sql}", params).fetchone()[0])
            rows = conn.execute(
                f"SELECT * FROM usage_events{where_sql} ORDER BY {order_sql} LIMIT ? OFFSET ?",
                [*params, lim, off],
            ).fetchall()
            return {
                "range": rk,
                "events": [_event_row_to_dict(r) for r in rows],
                "total": total,
                "limit": lim,
                "offset": off,
                "sort": order_key,
            }
        finally:
            conn.close()
    except (sqlite3.Error, OSError) as exc:
        sys.stderr.write(f"[token_usage] 明细查询降级返回空结果（{_th.redact_text(exc, 160)}）\n")
        return empty


def _csv_safe_cell(val: object) -> str:
    s = _th.redact_text(val, 240)
    if s and s[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + s
    return s


def export_usage_data(
    fmt: str = "json",
    range_key: str = "30d",
    slot_id=None,
    model_id=None,
    protocol=None,
    active_run_ids=None,
    db_path: pathlib.Path | str | None = None,
) -> tuple[str, bytes]:
    """导出全量脱敏的 JSON 或 CSV 用量报表，返回 (content_type, raw_bytes)。"""
    clean_fmt = str(fmt or "json").strip().lower()
    rk = _normalize_range_key(range_key)
    now = int(time.time())

    summary = query_usage_summary(
        range_key=rk,
        slot_id=slot_id,
        model_id=model_id,
        protocol=protocol,
        active_run_ids=active_run_ids,
        db_path=db_path,
    )
    events: list[dict] = []
    for page in range(25):
        res = query_usage_events(
            range_key=rk,
            slot_id=slot_id,
            model_id=model_id,
            protocol=protocol,
            active_run_ids=active_run_ids,
            limit=200,
            offset=page * 200,
            db_path=db_path,
        )
        batch = res["events"]
        events.extend(batch)
        if len(batch) < 200 or len(events) >= res["total"]:
            break

    if clean_fmt == "csv":
        buf = io.StringIO()
        writer = csv.writer(buf, lineterminator="\r\n")
        writer.writerow([
            "id",
            "ts",
            "day_str",
            "run_id",
            "slot_id",
            "account_id",
            "session_name",
            "model_id",
            "engine",
            "protocol",
            "source",
            "status_code",
            "input_tokens",
            "cache_read_tokens",
            "cache_creation_tokens",
            "output_tokens",
            "reasoning_tokens",
            "total_tokens",
            "cache_hit_rate",
            "ttft_ms",
            "duration_ms",
            "decode_tps",
            "affinity_state",
            "flags",
        ])
        for ev in events:
            writer.writerow([
                ev["id"],
                ev["ts"],
                ev["day_str"],
                _csv_safe_cell(ev["run_id"]),
                ev["slot_id"],
                _csv_safe_cell(ev["account_id"]),
                _csv_safe_cell(ev["session_name"]),
                _csv_safe_cell(ev["model_id"]),
                _csv_safe_cell(ev["engine"]),
                _csv_safe_cell(ev["protocol"]),
                _csv_safe_cell(ev["source"]),
                ev["status_code"],
                ev["input_tokens"],
                ev["cache_read_tokens"],
                ev["cache_creation_tokens"],
                ev["output_tokens"],
                ev["reasoning_tokens"],
                ev["total_tokens"],
                "" if ev["cache_hit_rate"] is None else ev["cache_hit_rate"],
                ev["ttft_ms"],
                ev["duration_ms"],
                ev["decode_tps"],
                _csv_safe_cell(ev["affinity_state"]),
                _csv_safe_cell(",".join(ev.get("flags") or [])),
            ])
        return "text/csv; charset=utf-8", buf.getvalue().encode("utf-8")

    payload = {
        "exported_at": time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(now)),
        "redacted": True,
        "range": rk,
        "summary": summary,
        "events_count": len(events),
        "events": events,
    }
    return "application/json; charset=utf-8", json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8")


def prune_usage_events(
    mode: str = "expired",
    retention_cfg: dict | None = None,
    dry_run: bool = True,
    keep_rollups: bool = True,
    db_path: pathlib.Path | str | None = None,
) -> dict:
    """按过期天数/条数上限或全量清理用量明细，默认保留 usage_rollups 按日趋势汇总。"""
    path = _resolve_db_path(db_path)
    now = int(time.time())
    norm_ret = normalize_usage_retention_config(retention_cfg)
    clean_mode = str(mode or "expired").strip().lower()
    if clean_mode not in ("expired", "all"):
        clean_mode = "expired"

    base_res = {
        "ok": True,
        "mode": clean_mode,
        "dry_run": bool(dry_run),
        "keep_rollups": bool(keep_rollups),
        "matched": 0,
        "deleted": 0,
        "by_ttl": 0,
        "by_cap": 0,
        "rollups_matched": 0,
        "rollups_deleted": 0,
        "estimated_freed_bytes": 0,
    }
    if not path.is_file():
        return base_res

    try:
        conn = _connect(path)
        try:
            _ensure_schema_on_conn(conn, path)
            target_ids: list[int] = []
            by_ttl = 0
            by_cap = 0
            rollups_matched = 0
            rollups_deleted = 0
            cutoff_day = None

            if clean_mode == "all":
                rows = conn.execute("SELECT id FROM usage_events").fetchall()
                target_ids = [int(r["id"]) for r in rows]
                if not keep_rollups:
                    rollups_matched = int(conn.execute("SELECT COUNT(*) FROM usage_rollups").fetchone()[0])
            else:
                ttl_ids: set[int] = set()
                if norm_ret["retentionDays"] > 0:
                    cutoff_ts = max(0, now - norm_ret["retentionDays"] * 86400)
                    cutoff_day = _day_str_from_ts(cutoff_ts)
                    rows = conn.execute("SELECT id FROM usage_events WHERE ts < ?", (cutoff_ts,)).fetchall()
                    ttl_ids = {int(r["id"]) for r in rows}
                    by_ttl = len(ttl_ids)
                    if not keep_rollups:
                        rollups_matched = int(
                            conn.execute("SELECT COUNT(*) FROM usage_rollups WHERE day_str < ?", (cutoff_day,)).fetchone()[0]
                        )

                all_rows = conn.execute("SELECT id FROM usage_events ORDER BY ts DESC, id DESC").fetchall()
                surviving = [int(r["id"]) for r in all_rows if int(r["id"]) not in ttl_ids]
                cap_ids = surviving[norm_ret["maxEvents"] :] if len(surviving) > norm_ret["maxEvents"] else []
                by_cap = len(cap_ids)
                target_ids = list(ttl_ids) + cap_ids

            matched = len(target_ids)
            deleted = 0
            if not dry_run:
                with conn:
                    for i in range(0, len(target_ids), 200):
                        chunk = target_ids[i : i + 200]
                        placeholders = ",".join("?" for _ in chunk)
                        cur = conn.execute(f"DELETE FROM usage_events WHERE id IN ({placeholders})", chunk)
                        deleted += int(cur.rowcount or 0)
                    if not keep_rollups:
                        if clean_mode == "all":
                            cur_r = conn.execute("DELETE FROM usage_rollups")
                            rollups_deleted = int(cur_r.rowcount or 0)
                        elif cutoff_day:
                            cur_r = conn.execute("DELETE FROM usage_rollups WHERE day_str < ?", (cutoff_day,))
                            rollups_deleted = int(cur_r.rowcount or 0)
                if deleted + rollups_deleted > INCREMENTAL_VACUUM_DELETE_THRESHOLD:
                    try:
                        conn.execute("PRAGMA incremental_vacuum(64)")
                    except sqlite3.Error:
                        pass
        finally:
            conn.close()

        if not dry_run and (deleted > 0 or rollups_deleted > 0):
            _ensure_private_permissions(path)

        base_res.update({
            "matched": matched,
            "deleted": deleted,
            "by_ttl": by_ttl,
            "by_cap": by_cap,
            "rollups_matched": rollups_matched,
            "rollups_deleted": rollups_deleted,
            "estimated_freed_bytes": (matched + rollups_matched) * 512,
        })
        return base_res
    except (sqlite3.Error, OSError) as exc:
        err_msg = _th.redact_text(exc, 160)
        sys.stderr.write(f"[token_usage] 清理用量记录降级跳过（{err_msg}）\n")
        base_res["ok"] = False
        base_res["error"] = err_msg
        return base_res
