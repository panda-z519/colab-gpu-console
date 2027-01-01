#!/usr/bin/env python3
"""统一模型路由网关（Unified Model Gateway）。

对外仅暴露 1 个 OpenAI 兼容入口端口（默认 :18080）：
- GET /health：探活已注册的内部回环槽位，任一槽位就绪即返回 200 及路由摘要；
- GET /v1/models：聚合所有在线槽位模型（去重合并，附带槽位、GPU、模态与引擎元数据）；
- POST /v1/*（如 /v1/chat/completions、/v1/images/generations、/v1/images/edits、/v1/videos）：
  解析 JSON 或 multipart/form-data 请求体中的 model 字段，精确/大小写无关匹配目标槽位，
  同名模型自动轮询负载均衡，并以零缓冲分块流式透传 SSE / JSON / 二进制响应；
- GET /v1/videos/{id}、GET /v1/videos/{id}/content、DELETE /v1/videos/{id}：
  基于有状态 TTL/LRU 映射表将视频进度查询、流式 MP4 下载与任务删除精确路由至原生成槽位。
"""

from collections import OrderedDict
from email.message import Message
import gzip
import hashlib
import http.client
import http.server
import hmac
import importlib.util
import json
import math
import os
from pathlib import Path
import re
import socket
import socketserver
import sys
import threading
import time
import urllib.parse
import uuid

try:
    from . import token_usage as _token_usage
except ImportError:
    try:
        import token_usage as _token_usage
    except ImportError:
        _token_usage = None


def _parse_positive_float_env(name, default):
    raw = str(os.environ.get(name, "") or "").strip()
    if not raw:
        return float(default)
    try:
        val = float(raw)
        if val > 0:
            return val
    except ValueError:
        pass
    return float(default)


MAX_REQUEST_BODY_BYTES = 32 * 1024 * 1024  # 32 MiB 文本请求体上限（适配长上下文对话）
MAX_MEDIA_REQUEST_BODY_BYTES = 64 * 1024 * 1024  # 64 MiB 图片/视频媒体请求体上限
MAX_VIDEO_CREATE_RESPONSE_BYTES = 4 * 1024 * 1024  # 4 MiB 视频创建 JSON 响应解析上限
MAX_CONCURRENT_REQUESTS = 64
CLIENT_READ_TIMEOUT_SEC = 30.0
UPSTREAM_STREAM_TIMEOUT_SEC = _parse_positive_float_env("COLAB_GATEWAY_STREAM_TIMEOUT_SEC", 600.0)
UPSTREAM_MEDIA_TIMEOUT_SEC = _parse_positive_float_env("COLAB_GATEWAY_MEDIA_TIMEOUT_SEC", 600.0)
MAX_VIDEO_TASK_ROUTES = 2000
VIDEO_TASK_TTL_SEC = 7200.0
MAX_SESSION_ROUTES = 2000
SESSION_ROUTE_TTL_SEC = 7200.0
HOP_BY_HOP_HEADERS = frozenset({
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailers",
    "transfer-encoding",
    "upgrade",
    "host",
})
READY_ROUTE_STATES = frozenset({"online", "ready", ""})
GATEWAY_TRACKED_HEADER = "X-Colab-Gateway-Tracked"
FALLBACK_RETRY_HEADER = "X-Colab-Fallback-Retry"

_VIDEO_TASK_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_RESERVED_VIDEO_PATH_SEGMENTS = frozenset({"generations", "sync"})
_MAX_MULTIPART_HEADER_BYTES = 16 * 1024
_MAX_MULTIPART_MODEL_VALUE_BYTES = 4096
_MODEL_CONTEXT_SUFFIX_RE = re.compile(r"\[[0-9]+[kKmM]\]$")
_CHUNK_HEX_RE = re.compile(r"^[0-9a-fA-F]{1,16}$")
_MAX_CHUNK_LINE_BYTES = 8192
_MAX_CHUNK_TRAILERS = 64
_MEDIA_ONLY_ENGINES = frozenset({"sd.cpp", "vllm-omni"})
_COMPAT_PROXY_MOD_LOCK = threading.Lock()
_COMPAT_PROXY_MOD = None
_COMPAT_PROXY_RETRY_AFTER = 0.0
_COMPAT_PROXY_RETRY_COOLDOWN_SEC = 30.0
_TEXT_MEDIA_TYPES = frozenset({
    "application/json",
    "application/xml",
    "application/javascript",
    "application/ecmascript",
    "application/typescript",
    "application/x-javascript",
    "application/x-yaml",
    "application/yaml",
    "application/toml",
    "application/sql",
    "application/graphql",
    "application/x-sh",
    "application/x-python-code",
    "application/rtf",
    "application/xhtml+xml",
})
_TEXT_FILE_EXTS = frozenset({
    ".txt", ".md", ".markdown", ".json", ".jsonl", ".csv", ".tsv", ".xml", ".yaml", ".yml",
    ".toml", ".ini", ".cfg", ".conf", ".log", ".sql", ".html", ".htm", ".css", ".js", ".ts",
    ".tsx", ".jsx", ".py", ".sh", ".go", ".rs", ".java", ".c", ".h", ".cpp", ".rb", ".php",
})


def _load_compat_proxy_module():
    """按需加载仓内 scripts/ninfer/compat_proxy.py 单一真相源清洗器（纯标准库，支持冷却重试并复用已加载模块）。"""
    global _COMPAT_PROXY_MOD, _COMPAT_PROXY_RETRY_AFTER
    if _COMPAT_PROXY_MOD is not None:
        return _COMPAT_PROXY_MOD
    now = time.monotonic()
    if now < _COMPAT_PROXY_RETRY_AFTER:
        return None
    with _COMPAT_PROXY_MOD_LOCK:
        if _COMPAT_PROXY_MOD is not None:
            return _COMPAT_PROXY_MOD
        now = time.monotonic()
        if now < _COMPAT_PROXY_RETRY_AFTER:
            return None
        proxy_path = Path(__file__).resolve().parent.parent / "scripts" / "ninfer" / "compat_proxy.py"
        real_proxy = os.path.realpath(str(proxy_path))
        for mod_key in ("compat_proxy", "_colab_compat_proxy_shared"):
            existing = sys.modules.get(mod_key)
            if existing is not None:
                ex_file = getattr(existing, "__file__", None)
                if ex_file and os.path.realpath(str(ex_file)) == real_proxy:
                    _COMPAT_PROXY_MOD = existing
                    return _COMPAT_PROXY_MOD
        if not proxy_path.is_file():
            _COMPAT_PROXY_RETRY_AFTER = now + _COMPAT_PROXY_RETRY_COOLDOWN_SEC
            sys.stderr.write(f"[gateway] warning: compat_proxy module not found at {proxy_path}\n")
            sys.stderr.flush()
            return None
        try:
            spec = importlib.util.spec_from_file_location("_colab_compat_proxy_shared", str(proxy_path))
            if spec is None or spec.loader is None:
                _COMPAT_PROXY_RETRY_AFTER = now + _COMPAT_PROXY_RETRY_COOLDOWN_SEC
                return None
            mod = importlib.util.module_from_spec(spec)
            sys.modules["_colab_compat_proxy_shared"] = mod
            spec.loader.exec_module(mod)
            _COMPAT_PROXY_MOD = mod
            _COMPAT_PROXY_RETRY_AFTER = 0.0
            return _COMPAT_PROXY_MOD
        except Exception as exc:
            sys.modules.pop("_colab_compat_proxy_shared", None)
            _COMPAT_PROXY_RETRY_AFTER = now + _COMPAT_PROXY_RETRY_COOLDOWN_SEC
            sys.stderr.write(f"[gateway] warning: failed to load compat_proxy sanitizer: {exc}\n")
            sys.stderr.flush()
            return None


def _rewrite_payload_model_for_route(payload, requested_model, route):
    """内存中按路由改写顶层 model（不原地修改入参，无需改写时返回原对象）。"""
    if not isinstance(payload, dict) or not isinstance(route, dict):
        return payload
    target_model = str(route.get("model_id") or "").strip()
    req_raw = str(requested_model or "").strip()
    if not target_model or not req_raw or req_raw == target_model:
        return payload
    req_stripped = strip_model_context_suffix(req_raw)
    aliases_low = {str(a).strip().lower() for a in (route.get("aliases") or []) if str(a).strip()}
    should_rewrite = (
        req_stripped.lower() == target_model.lower()
        or req_raw.lower() in aliases_low
        or req_stripped.lower() in aliases_low
    )
    if not should_rewrite:
        return payload
    if isinstance(payload.get("model"), str) and payload["model"] != target_model:
        updated = dict(payload)
        updated["model"] = target_model
        return updated
    return payload


def _sanitize_llm_payload(raw_path, payload, route=None):
    """内存中复用双协议白名单规约（不原地修改入参，纯净请求返回原对象零复制）。"""
    if not isinstance(payload, dict):
        return payload
    if is_media_v1_path(raw_path):
        return payload
    engine = str((route or {}).get("engine") or "").strip().lower()
    if engine in _MEDIA_ONLY_ENGINES:
        return payload
    cp = _load_compat_proxy_module()
    if cp is None:
        return payload
    is_anth = cp.is_anthropic_path(raw_path)
    is_oai = (not is_anth) and cp.is_openai_llm_path(raw_path)
    if not is_anth and not is_oai:
        return payload
    return cp.sanitize_messages_payload(payload) if is_anth else cp.sanitize_openai_payload(payload, path=raw_path)


def sanitize_llm_request_body(raw_path, content_type, body, route=None):
    """在本地统一网关侧复用双协议白名单规约（幂等、常规请求零改写原字节透传，不触碰媒体路由）。"""
    if not body or not isinstance(body, (bytes, bytearray)):
        return body
    if is_media_v1_path(raw_path):
        return body
    engine = str((route or {}).get("engine") or "").strip().lower()
    if engine in _MEDIA_ONLY_ENGINES:
        return body
    ct_low = str(content_type or "").lower()
    if "multipart/form-data" in ct_low:
        return body

    try:
        payload = json.loads(body.decode("utf-8"))
    except Exception:
        return body
    if not isinstance(payload, dict):
        return body

    sanitized = _sanitize_llm_payload(raw_path, payload, route=route)
    if sanitized is payload:
        return body
    return json.dumps(sanitized, ensure_ascii=False).encode("utf-8")


def strip_model_context_suffix(model_name):
    """剥离模型名尾部的上下文修饰符（如 qwen4-35b-a3b-uncensored[1m] -> qwen4-35b-a3b-uncensored）。"""
    s = str(model_name or "").strip()
    if not s:
        return ""
    return _MODEL_CONTEXT_SUFFIX_RE.sub("", s).strip()


def rewrite_json_model_for_route(content_type, body, requested_model, route):
    """当请求体为 JSON 且 model 含 [1m] 等后缀或命中槽位别名时，仅改写顶层 model 为目标槽位真实 model_id（不碰 messages）。"""
    if not body or not isinstance(route, dict):
        return body
    ct_low = str(content_type or "").lower()
    if "multipart/form-data" in ct_low:
        return body
    try:
        payload = json.loads(body.decode("utf-8"))
    except Exception:
        return body
    rewritten = _rewrite_payload_model_for_route(payload, requested_model, route)
    if rewritten is payload:
        return body
    return json.dumps(rewritten, ensure_ascii=False).encode("utf-8")


def maybe_inject_openai_stream_usage(path, content_type, body, inject_enabled=True):
    """针对 POST /v1/chat/completions 的流式请求，在未显式设置 stream_options.include_usage 时透明注入。"""
    if not inject_enabled or not body:
        return body, False
    p = (urllib.parse.urlsplit(str(path or "")).path or "").lower().rstrip("/")
    if p != "/v1/chat/completions":
        return body, False
    ct_low = str(content_type or "").lower()
    if "multipart/form-data" in ct_low:
        return body, False
    try:
        payload = json.loads(body.decode("utf-8"))
    except Exception:
        return body, False
    if not isinstance(payload, dict) or payload.get("stream") is not True:
        return body, False
    stream_opts = payload.get("stream_options")
    if isinstance(stream_opts, dict) and "include_usage" in stream_opts:
        return body, False
    new_opts = dict(stream_opts) if isinstance(stream_opts, dict) else {}
    new_opts["include_usage"] = True
    payload["stream_options"] = new_opts
    try:
        return json.dumps(payload, ensure_ascii=False).encode("utf-8"), True
    except Exception:
        return body, False


def _new_live_usage_bucket():
    return {
        "requests": 0,
        "success_count": 0,
        "error_count": 0,
        "input_tokens": 0,
        "cache_read_tokens": 0,
        "cache_creation_tokens": 0,
        "output_tokens": 0,
        "reasoning_tokens": 0,
        "cache_hit_requests": 0,
        "ttft_hit_ms_sum": 0,
        "ttft_hit_count": 0,
        "ttft_miss_ms_sum": 0,
        "ttft_miss_count": 0,
        "tps_weighted_sum": 0.0,
        "tps_weight_count": 0,
        "affinity_hit_count": 0,
        "affinity_miss_count": 0,
        "fallback_retries": 0,
    }


def _finalize_live_usage_bucket(bucket, in_flight=0):
    in_tok = int(bucket.get("input_tokens") or 0)
    cr_tok = int(bucket.get("cache_read_tokens") or 0)
    cc_tok = int(bucket.get("cache_creation_tokens") or 0)
    out_tok = int(bucket.get("output_tokens") or 0)
    rea_tok = int(bucket.get("reasoning_tokens") or 0)
    aff_hit = int(bucket.get("affinity_hit_count") or 0)
    aff_miss = int(bucket.get("affinity_miss_count") or 0)
    aff_total = aff_hit + aff_miss

    cache_hit_rate = round(min(cr_tok, in_tok) * 100.0 / in_tok, 1) if in_tok > 0 else None
    aff_hit_rate = round(aff_hit * 100.0 / aff_total, 1) if aff_total > 0 else None

    ttft_hit_cnt = int(bucket.get("ttft_hit_count") or 0)
    ttft_miss_cnt = int(bucket.get("ttft_miss_count") or 0)
    tps_w_cnt = int(bucket.get("tps_weight_count") or 0)
    tps_w_sum = float(bucket.get("tps_weighted_sum") or 0.0)
    avg_tps = None
    if tps_w_cnt > 0 and math.isfinite(tps_w_sum):
        val = tps_w_sum / tps_w_cnt
        if math.isfinite(val):
            avg_tps = round(max(0.0, val), 1)

    return {
        "requests": int(bucket.get("requests") or 0),
        "success_count": int(bucket.get("success_count") or 0),
        "error_count": int(bucket.get("error_count") or 0),
        "total_tokens": in_tok + out_tok,
        "input_tokens": in_tok,
        "cache_read_tokens": cr_tok,
        "cache_creation_tokens": cc_tok,
        "output_tokens": out_tok,
        "reasoning_tokens": rea_tok,
        "cache_hit_requests": int(bucket.get("cache_hit_requests") or 0),
        "cache_hit_rate": cache_hit_rate,
        "avg_decode_tps": avg_tps,
        "ttft_hit_ms": int(round(bucket["ttft_hit_ms_sum"] / ttft_hit_cnt)) if ttft_hit_cnt > 0 else None,
        "ttft_miss_ms": int(round(bucket["ttft_miss_ms_sum"] / ttft_miss_cnt)) if ttft_miss_cnt > 0 else None,
        "affinity_hit_count": aff_hit,
        "affinity_miss_count": aff_miss,
        "affinity_hit_rate": aff_hit_rate,
        "fallback_retries": int(bucket.get("fallback_retries") or 0),
        "in_flight": max(0, int(in_flight or 0)),
    }


def _get_header_ci(headers, name):
    """大小写无关地读取请求头，兼容 HTTPMessage 与普通 dict。"""
    if not headers:
        return ""
    val = headers.get(name) if hasattr(headers, "get") else None
    if val is not None:
        return str(val).strip()
    low = name.lower()
    items = headers.items() if hasattr(headers, "items") else ()
    for k, v in items:
        if str(k).lower() == low:
            return str(v or "").strip()
    return ""


def read_chunked_body(rfile, max_bytes):
    """按 HTTP/1.1 chunked 规范安全流式读取请求体，超限立即返回 413 而不耗尽内存。"""
    limit = max(0, int(max_bytes or 0))
    buf = bytearray()
    try:
        while True:
            line = rfile.readline(_MAX_CHUNK_LINE_BYTES + 1)
            if not line:
                return None, "chunked 请求体提前结束", 400
            if len(line) > _MAX_CHUNK_LINE_BYTES or not line.endswith(b"\n"):
                return None, "chunked 块头过长或格式错误", 400
            raw_line = line[:-2] if line.endswith(b"\r\n") else line[:-1]
            size_part = raw_line.split(b";", 1)[0].strip()
            try:
                size_text = size_part.decode("ascii")
            except UnicodeDecodeError:
                return None, "无效的 chunked 块大小", 400
            if not _CHUNK_HEX_RE.fullmatch(size_text):
                return None, "无效的 chunked 块大小", 400
            chunk_size = int(size_text, 16)

            if chunk_size == 0:
                # 读取并跳过可选 trailer headers，直至空行结束
                for _ in range(_MAX_CHUNK_TRAILERS + 1):
                    tline = rfile.readline(_MAX_CHUNK_LINE_BYTES + 1)
                    if not tline or tline in (b"\r\n", b"\n"):
                        return bytes(buf), "", 200
                    if len(tline) > _MAX_CHUNK_LINE_BYTES or not tline.endswith(b"\n"):
                        return None, "chunked 尾部头格式错误", 400
                return None, "chunked 尾部头过多", 400

            if len(buf) + chunk_size > limit:
                return None, f"请求体超出限制（最大 {limit // (1024 * 1024)} MiB）", 413

            remaining = chunk_size
            while remaining > 0:
                piece = rfile.read(min(remaining, 65536))
                if not piece:
                    return None, "chunked 请求体数据不完整", 400
                buf.extend(piece)
                remaining -= len(piece)

            # 消费 chunk 结尾的 CRLF（兼容裸 LF）
            term1 = rfile.read(1)
            if term1 == b"\r":
                term2 = rfile.read(1)
                if term2 != b"\n":
                    return None, "chunked 块结尾缺少 LF", 400
            elif term1 != b"\n":
                return None, "chunked 块结尾缺少换行符", 400
    except (socket.timeout, TimeoutError):
        return None, "读取 chunked 请求体超时", 408
    except OSError:
        return None, "读取 chunked 请求体失败", 400


def _extract_text_preview(content, max_chars=2048):
    """从消息内容（字符串或内容块数组）中提取稳定文本前缀，跳过图片二进制数据。"""
    if isinstance(content, str):
        return content[:max_chars]
    if isinstance(content, list):
        parts = []
        acc = 0
        for blk in content:
            if acc >= max_chars:
                break
            if isinstance(blk, str):
                seg = blk[: max_chars - acc]
                if seg:
                    parts.append(seg)
                    acc += len(seg)
            elif isinstance(blk, dict):
                btype = str(blk.get("type") or "").lower()
                if btype in ("image", "image_url", "input_image"):
                    continue
                txt = blk.get("text")
                if isinstance(txt, str) and txt:
                    seg = txt[: max_chars - acc]
                    parts.append(seg)
                    acc += len(seg)
                elif btype == "tool_result":
                    sub = _extract_text_preview(blk.get("content"), max_chars - acc)
                    if sub:
                        parts.append(sub)
                        acc += len(sub)
                elif btype == "document":
                    src = blk.get("source")
                    if isinstance(src, dict) and src.get("type") == "text" and isinstance(src.get("data"), str):
                        seg = src["data"][: max_chars - acc]
                        if seg:
                            parts.append(seg)
                            acc += len(seg)
                    elif isinstance(blk.get("title"), str) and blk["title"].strip():
                        seg = blk["title"].strip()[: max_chars - acc]
                        parts.append(seg)
                        acc += len(seg)
        return "\n".join(parts)
    return ""


def _is_base64_data_uri(val: str) -> bool:
    return len(val) > 256 and val[:5].lower() == "data:" and ";base64," in val[:128].lower()


def _is_text_media_type(mt: str) -> bool:
    clean = str(mt or "").split(";", 1)[0].strip().lower()
    if not clean:
        return False
    return clean.startswith("text/") or clean in _TEXT_MEDIA_TYPES or clean.endswith("+json") or clean.endswith("+xml")


def _estimate_file_obj_text_chars(file_obj: dict) -> int:
    fn = str(file_obj.get("filename") or "").strip().lower()
    ext = ("." + fn.rsplit(".", 1)[-1]) if "." in fn else ""
    fd = file_obj.get("file_data")
    if isinstance(fd, str) and fd:
        head = fd[:160].lstrip()
        mt = ""
        is_b64 = True
        offset = 0
        if head[:5].lower() == "data:":
            comma = head.find(",", 5)
            if comma >= 0:
                meta = head[5:comma]
                toks = [t.strip() for t in meta.split(";") if t.strip()]
                is_b64 = any(t.lower() == "base64" for t in toks)
                mt = toks[0].lower() if (toks and "/" in toks[0]) else "text/plain"
                offset = comma + 1
        if not mt and ext in _TEXT_FILE_EXTS:
            mt = "text/plain"
        if _is_text_media_type(mt):
            rem = max(0, len(fd) - offset)
            return (rem * 3) // 4 if is_b64 else rem
    return 256


def _estimate_json_text_chars(obj, depth=0):
    """保守估算 JSON 文本有效字符数：保留纯文本/文本类文档长度，跳过二进制与图片大段 base64。"""
    if depth > 16 or obj is None:
        return 0
    if isinstance(obj, str):
        if _is_base64_data_uri(obj):
            return 0
        return len(obj)
    if isinstance(obj, list):
        total = 0
        for item in obj:
            total += _estimate_json_text_chars(item, depth + 1)
        return total
    if isinstance(obj, dict):
        btype = str(obj.get("type") or "").lower()
        if btype in ("image", "image_url", "input_image"):
            # 图片块不按 base64 字符算成海量文本 token，仅计保守视觉占位开销
            return 1024
        if btype == "input_audio":
            return 256
        if btype in ("file", "input_file"):
            f_obj = obj.get("file") if isinstance(obj.get("file"), dict) else obj
            return _estimate_file_obj_text_chars(f_obj)
        if btype == "document":
            src = obj.get("source")
            extra = len(str(obj.get("title") or "")) + len(str(obj.get("context") or ""))
            if isinstance(src, dict):
                stype = str(src.get("type") or "").strip().lower()
                if stype == "text":
                    data = src.get("data")
                    return extra + (len(data) if isinstance(data, str) else 0)
                if stype == "content":
                    return extra + _estimate_json_text_chars(src.get("content"), depth + 1)
                if stype == "base64":
                    mt = str(src.get("media_type") or "").split(";", 1)[0].strip().lower()
                    data = src.get("data")
                    if _is_text_media_type(mt) and isinstance(data, str):
                        return extra + (len(data) * 3) // 4
                    if mt.startswith("image/"):
                        return extra + 1024
                    return extra + 256
            return extra + 256
        total = 0
        for k, v in obj.items():
            kl = str(k).lower()
            if kl in ("data", "file_data") and isinstance(v, str) and (len(v) > 1024 or _is_base64_data_uri(v)):
                continue
            if kl in ("url", "file_url", "image_url") and isinstance(v, str) and _is_base64_data_uri(v):
                continue
            total += _estimate_json_text_chars(v, depth + 1)
        return total
    return 0


def _clean_session_key(raw_key):
    s = re.sub(r"[\r\n\x00]+", "", str(raw_key or "")).strip()
    return s[:128]


def _extract_routing_hints_from_payload(payload, hdr_session=""):
    """从已解析 JSON payload 提取 (requested_model, session_key, estimated_tokens)，兼容 Anthropic/OpenAI Chat/Responses。"""
    if not isinstance(payload, dict):
        return "", hdr_session, 0

    requested_model = str(payload.get("model") or "").strip()

    session_key = hdr_session
    if not session_key:
        meta = payload.get("metadata")
        if isinstance(meta, dict):
            session_key = _clean_session_key(meta.get("user_id"))
    if not session_key:
        fp_parts = []
        sys_val = payload.get("system") or payload.get("instructions")
        if sys_val:
            sys_txt = _extract_text_preview(sys_val, 2048).strip()
            if sys_txt:
                fp_parts.append(f"system:{sys_txt}")
        msgs = payload.get("messages")
        if isinstance(msgs, list):
            for msg in msgs:
                if len(fp_parts) >= 2:
                    break
                if not isinstance(msg, dict):
                    continue
                role = str(msg.get("role") or "").strip().lower()
                if role not in ("system", "user"):
                    continue
                txt = _extract_text_preview(msg.get("content"), 2048).strip()
                if txt:
                    fp_parts.append(f"{role}:{txt}")
        elif "input" in payload:
            inp_val = payload.get("input")
            if isinstance(inp_val, str) and inp_val.strip():
                fp_parts.append(f"user:{inp_val.strip()[:2048]}")
            elif isinstance(inp_val, (list, dict)):
                inp_seq = [inp_val] if isinstance(inp_val, dict) else inp_val
                for item in inp_seq:
                    if len(fp_parts) >= 2:
                        break
                    if not isinstance(item, dict):
                        continue
                    itype = item.get("type")
                    if itype not in (None, "message"):
                        continue
                    role = str(item.get("role") or "user").strip().lower()
                    if role not in ("system", "developer", "user"):
                        continue
                    txt = _extract_text_preview(item.get("content"), 2048).strip()
                    if txt:
                        fp_parts.append(f"{role}:{txt}")
        if fp_parts:
            session_key = hashlib.sha256("\n---\n".join(fp_parts).encode("utf-8")).hexdigest()[:16]

    total_chars = 0
    for field in ("system", "instructions", "messages", "prompt", "input", "tools"):
        if field in payload:
            total_chars += _estimate_json_text_chars(payload.get(field))
    estimated_tokens = total_chars // 3 if total_chars > 0 else 0
    return requested_model, session_key, estimated_tokens


def extract_routing_hints(content_type, body, headers=None):
    """单次解析请求体与请求头，返回 (requested_model, session_key, estimated_tokens)。"""
    hdr_session = _clean_session_key(
        _get_header_ci(headers, "X-Session-Id") or _get_header_ci(headers, "X-Claude-Session-Id")
    )
    if not body:
        return "", hdr_session, 0
    ct_low = str(content_type or "").lower()
    if "multipart/form-data" in ct_low:
        return extract_model_from_multipart(content_type, body), hdr_session, 0

    try:
        payload = json.loads(body.decode("utf-8"))
    except Exception:
        return "", hdr_session, 0
    return _extract_routing_hints_from_payload(payload, hdr_session=hdr_session)


def _has_unsafe_path_chars(raw_path):
    if not isinstance(raw_path, str) or not raw_path:
        return True
    if any(ch in raw_path for ch in ("\r", "\n", "\x00", "\\")):
        return True
    parsed = urllib.parse.urlsplit(raw_path)
    p = parsed.path or ""
    if ".." in p.split("/"):
        return True
    unquoted = urllib.parse.unquote(p)
    unquoted2 = urllib.parse.unquote(unquoted)
    for candidate in (unquoted, unquoted2):
        if any(ch in candidate for ch in ("\r", "\n", "\x00", "\\")):
            return True
        if ".." in candidate.split("/"):
            return True
    return False


def _is_valid_video_task_id(task_id):
    if not isinstance(task_id, str):
        return False
    if not task_id or ".." in task_id:
        return False
    return bool(_VIDEO_TASK_ID_RE.match(task_id))


def is_media_v1_path(raw_path):
    """判断路径是否属于图片或视频媒体路由（/v1/images/* 或 /v1/videos*）。"""
    if _has_unsafe_path_chars(raw_path):
        return False
    p = urllib.parse.urlsplit(raw_path).path or ""
    return (
        p == "/v1/images"
        or p.startswith("/v1/images/")
        or p == "/v1/videos"
        or p.startswith("/v1/videos/")
    )


def extract_video_task_id(raw_path):
    """从 /v1/videos/{id} 或 /v1/videos/{id}/content 中提取合法视频任务 ID；非法或路径穿越返回 None。"""
    if _has_unsafe_path_chars(raw_path):
        return None
    p = urllib.parse.urlsplit(raw_path).path or ""
    # 拒绝在任务路径中混入百分号编码字符，彻底拦截 %2e%2e / %2f 等编码穿越
    if "%" in p:
        return None
    parts = p.split("/")
    if len(parts) == 4 and parts[0] == "" and parts[1] == "v1" and parts[2] == "videos":
        task_id = parts[3]
    elif len(parts) == 5 and parts[0] == "" and parts[1] == "v1" and parts[2] == "videos" and parts[4] == "content":
        task_id = parts[3]
    else:
        return None
    if task_id.lower() in _RESERVED_VIDEO_PATH_SEGMENTS:
        return None
    if not _is_valid_video_task_id(task_id):
        return None
    return task_id


def _is_video_content_path(raw_path):
    if _has_unsafe_path_chars(raw_path):
        return False
    p = urllib.parse.urlsplit(raw_path).path or ""
    parts = p.split("/")
    return len(parts) == 5 and parts[0] == "" and parts[1] == "v1" and parts[2] == "videos" and parts[4] == "content"


def _is_video_create_path(raw_path):
    if _has_unsafe_path_chars(raw_path):
        return False
    p = (urllib.parse.urlsplit(raw_path).path or "").rstrip("/")
    return p in ("/v1/videos", "/v1/videos/generations")


def _is_vllm_omni_video_multipart_path(raw_path):
    """vLLM-Omni 原生要求 multipart/form-data 的视频生成路径（/v1/videos 与 /v1/videos/sync）。"""
    if _has_unsafe_path_chars(raw_path):
        return False
    p = (urllib.parse.urlsplit(raw_path).path or "").rstrip("/")
    return p in ("/v1/videos", "/v1/videos/sync")


def encode_multipart_form_fields(fields):
    """纯标准库将键值序列编码为标准 multipart/form-data 请求体与 Content-Type。"""
    encoded_pairs = []
    for raw_k, raw_v in fields:
        if raw_v is None:
            continue
        k = str(raw_k or "").strip()
        if not k or any(ch in k for ch in ("\r", "\n", '"', "\\", "\x00")):
            continue
        if isinstance(raw_v, bool):
            val_str = "true" if raw_v else "false"
        elif isinstance(raw_v, (dict, list)):
            val_str = json.dumps(raw_v, ensure_ascii=False, separators=(",", ":"))
        else:
            val_str = str(raw_v)
        encoded_pairs.append((k, val_str.encode("utf-8")))
    if not encoded_pairs:
        return b"", ""

    boundary = f"----ColabGatewayForm{uuid.uuid4().hex}"
    b_bytes = boundary.encode("ascii")
    while any(b_bytes in val_b for _, val_b in encoded_pairs):
        boundary = f"----ColabGatewayForm{uuid.uuid4().hex}"
        b_bytes = boundary.encode("ascii")

    chunks = []
    for k, val_b in encoded_pairs:
        chunks.append(b"--" + b_bytes + b"\r\n")
        chunks.append(f'Content-Disposition: form-data; name="{k}"\r\n\r\n'.encode("utf-8"))
        chunks.append(val_b + b"\r\n")
    chunks.append(b"--" + b_bytes + b"--\r\n")
    return b"".join(chunks), f"multipart/form-data; boundary={boundary}"


def convert_video_json_to_multipart(content_type, body, route):
    """当客户端向 vLLM-Omni 的 /v1/videos* 发送 JSON 时，自动转为 multipart/form-data 防止上游报 400 body.prompt 缺失。"""
    if not body or not isinstance(route, dict):
        return body, None
    if str(route.get("engine") or "").strip().lower() != "vllm-omni":
        return body, None
    ct_low = str(content_type or "").lower()
    if "multipart/form-data" in ct_low or "application/json" not in ct_low:
        return body, None
    try:
        payload = json.loads(body.decode("utf-8"))
    except Exception:
        return body, None
    if not isinstance(payload, dict) or not payload:
        return body, None
    mp_body, mp_ct = encode_multipart_form_fields(payload.items())
    if not mp_body or not mp_ct:
        return body, None
    return mp_body, mp_ct


def _extract_multipart_boundary(content_type):
    if not content_type:
        return None
    msg = Message()
    msg["content-type"] = str(content_type)
    if msg.get_content_type().lower() != "multipart/form-data":
        return None
    boundary = msg.get_param("boundary")
    if isinstance(boundary, tuple):
        boundary = boundary[2]
    if not isinstance(boundary, str):
        return None
    boundary = boundary.strip()
    if not boundary or len(boundary) > 200 or "\r" in boundary or "\n" in boundary:
        return None
    try:
        return boundary.encode("latin-1")
    except UnicodeEncodeError:
        return None


def _find_next_boundary(body, delim, start):
    """在 body[start:] 中查找位于行首的下一个 --boundary 分隔符位置（返回换行符起始索引与分隔符后偏移）。"""
    dlen = len(delim)
    blen = len(body)
    search_pos = start
    while search_pos < blen:
        idx = body.find(delim, search_pos)
        if idx < 0:
            return -1, -1
        # 边界必须位于行首（紧跟 \r\n 或 \n）
        if idx >= 2 and body[idx - 2:idx] == b"\r\n":
            line_end = idx - 2
        elif idx >= 1 and body[idx - 1:idx] == b"\n":
            line_end = idx - 1
        else:
            search_pos = idx + 1
            continue
        after = idx + dlen
        # 边界后必须是 \r\n、\n、-- 或文件末尾
        if after == blen or body[after:after + 2] in (b"\r\n", b"--") or body[after:after + 1] == b"\n":
            return line_end, after
        search_pos = idx + 1
    return -1, -1


def extract_model_from_multipart(content_type, body):
    """使用纯标准库从 multipart/form-data 请求体中安全提取 name="model" 表单字段值。"""
    if not body or not isinstance(body, (bytes, bytearray)):
        return ""
    boundary = _extract_multipart_boundary(content_type)
    if not boundary:
        return ""
    delim = b"--" + boundary
    blen = len(body)

    # 定位首个 boundary（可能在偏移 0 或 preamble 之后的新行首）
    if body.startswith(delim):
        after = len(delim)
    else:
        _, after = _find_next_boundary(body, delim, 0)
        if after < 0:
            return ""

    while 0 <= after < blen:
        # 结束边界 --boundary--
        if body[after:after + 2] == b"--":
            return ""
        if body[after:after + 2] == b"\r\n":
            part_start = after + 2
        elif body[after:after + 1] == b"\n":
            part_start = after + 1
        else:
            return ""

        # 解析当前 part 的头部（限制头部扫描范围，同时比较 CRLF/LF 取最早分隔符避免 LF 请求跨 part 错位）
        hdr_search_limit = min(blen, part_start + _MAX_MULTIPART_HEADER_BYTES)
        crlf_idx = body.find(b"\r\n\r\n", part_start, hdr_search_limit)
        lf_idx = body.find(b"\n\n", part_start, hdr_search_limit)
        if crlf_idx >= 0 and (lf_idx < 0 or crlf_idx <= lf_idx):
            hdr_end, sep_len = crlf_idx, 4
        elif lf_idx >= 0:
            hdr_end, sep_len = lf_idx, 2
        else:
            return ""

        val_start = hdr_end + sep_len
        next_line_end, next_after = _find_next_boundary(body, delim, val_start)
        if next_line_end < 0:
            return ""

        header_raw = body[part_start:hdr_end].decode("latin-1", errors="replace")
        disp_val = ""
        for line in header_raw.splitlines():
            if ":" not in line:
                continue
            hk, hv = line.split(":", 1)
            if hk.strip().lower() == "content-disposition":
                disp_val = hv.strip()
                break

        if disp_val:
            disp_msg = Message()
            disp_msg["content-disposition"] = disp_val
            field_name = disp_msg.get_param("name", header="content-disposition")
            if isinstance(field_name, tuple):
                field_name = field_name[2]
            filename = disp_msg.get_param("filename", header="content-disposition")
            if str(field_name or "").strip() == "model" and filename is None:
                val_len = next_line_end - val_start
                if 0 < val_len <= _MAX_MULTIPART_MODEL_VALUE_BYTES:
                    return body[val_start:next_line_end].decode("utf-8", errors="replace").strip()
                return ""

        after = next_after

    return ""


def extract_requested_model(content_type, body):
    """兼容 JSON 与 multipart/form-data 提取请求体中的 model 字段。"""
    if not body:
        return ""
    ct_low = str(content_type or "").lower()
    if "multipart/form-data" in ct_low:
        return extract_model_from_multipart(content_type, body)
    try:
        payload = json.loads(body.decode("utf-8"))
        if isinstance(payload, dict):
            return str(payload.get("model") or "").strip()
    except Exception:
        pass
    return ""


class _GatewayTCPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 64


class UnifiedModelGateway:
    """线程安全的单端口多模型流式路由网关。"""

    def __init__(
        self,
        route_provider,
        bind_host="127.0.0.1",
        port=18080,
        api_token="",
        max_workers=MAX_CONCURRENT_REQUESTS,
        video_task_ttl_sec=VIDEO_TASK_TTL_SEC,
        max_video_task_routes=MAX_VIDEO_TASK_ROUTES,
        session_route_ttl_sec=SESSION_ROUTE_TTL_SEC,
        max_session_routes=MAX_SESSION_ROUTES,
        usage_recorder=None,
        usage_options_provider=None,
    ):
        self._route_provider = route_provider
        self.bind_host = str(bind_host or "127.0.0.1")
        self.port = int(port)
        self.api_token = str(api_token or "").strip()
        self._concurrency_sem = threading.BoundedSemaphore(max(4, int(max_workers or MAX_CONCURRENT_REQUESTS)))
        self._lock = threading.Lock()
        self._rr_counters = {}
        self._llama_contexts = {}
        self._video_task_routes = OrderedDict()
        self._video_task_ttl_sec = max(0.01, float(VIDEO_TASK_TTL_SEC if video_task_ttl_sec is None else video_task_ttl_sec))
        self._max_video_task_routes = max(1, int(MAX_VIDEO_TASK_ROUTES if max_video_task_routes is None else max_video_task_routes))
        self._session_routes = OrderedDict()
        self._session_route_ttl_sec = max(0.01, float(SESSION_ROUTE_TTL_SEC if session_route_ttl_sec is None else session_route_ttl_sec))
        self._max_session_routes = max(1, int(MAX_SESSION_ROUTES if max_session_routes is None else max_session_routes))
        self._usage_recorder = usage_recorder
        self._usage_options_provider = usage_options_provider
        self._usage_lock = threading.Lock()
        self._in_flight_by_slot = {}
        self._usage_totals = _new_live_usage_bucket()
        self._usage_by_slot = {}
        self._server = None
        self._thread = None
        self._last_error = ""

    def _get_usage_options(self):
        defaults = {"inject_stream_usage": True, "strip_injected_usage": True}
        if not callable(self._usage_options_provider):
            return defaults
        try:
            raw = self._usage_options_provider()
        except Exception:
            return defaults
        if not isinstance(raw, dict):
            return defaults
        inj = raw.get("inject_stream_usage", raw.get("injectStreamUsage", True))
        strip = raw.get("strip_injected_usage", raw.get("stripInjectedUsage", True))
        return {
            "inject_stream_usage": bool(inj),
            "strip_injected_usage": bool(strip),
        }

    def _enter_in_flight(self, slot_id):
        sid = int(slot_id or 0)
        with self._usage_lock:
            self._in_flight_by_slot[sid] = self._in_flight_by_slot.get(sid, 0) + 1

    def _leave_in_flight(self, slot_id):
        sid = int(slot_id or 0)
        with self._usage_lock:
            cur = self._in_flight_by_slot.get(sid, 0)
            if cur <= 1:
                self._in_flight_by_slot.pop(sid, None)
            else:
                self._in_flight_by_slot[sid] = cur - 1

    def _accumulate_bucket_locked(self, bucket, event):
        status = int(event.get("status_code") or 200)
        in_tok = max(0, int(event.get("input_tokens") or 0))
        cr_tok = max(0, int(event.get("cache_read_tokens") or 0))
        cc_tok = max(0, int(event.get("cache_creation_tokens") or 0))
        out_tok = max(0, int(event.get("output_tokens") or 0))
        rea_tok = max(0, int(event.get("reasoning_tokens") or 0))
        ttft_ms = max(0, int(event.get("ttft_ms") or 0))
        try:
            tps = float(event.get("decode_tps") or 0.0)
        except (TypeError, ValueError):
            tps = 0.0
        if not math.isfinite(tps) or tps < 0.0:
            tps = 0.0
        aff = str(event.get("affinity_state") or "none").strip().lower()
        flags = event.get("flags") or []

        bucket["requests"] += 1
        if 200 <= status < 400:
            bucket["success_count"] += 1
        else:
            bucket["error_count"] += 1
        bucket["input_tokens"] += in_tok
        bucket["cache_read_tokens"] += cr_tok
        bucket["cache_creation_tokens"] += cc_tok
        bucket["output_tokens"] += out_tok
        bucket["reasoning_tokens"] += rea_tok
        if cr_tok > 0:
            bucket["cache_hit_requests"] += 1
        if ttft_ms > 0:
            if cr_tok > 0:
                bucket["ttft_hit_ms_sum"] += ttft_ms
                bucket["ttft_hit_count"] += 1
            else:
                bucket["ttft_miss_ms_sum"] += ttft_ms
                bucket["ttft_miss_count"] += 1
        if tps > 0.0:
            w = out_tok if out_tok > 0 else 1
            bucket["tps_weighted_sum"] += tps * w
            bucket["tps_weight_count"] += w
        if aff == "hit":
            bucket["affinity_hit_count"] += 1
        elif aff == "miss":
            bucket["affinity_miss_count"] += 1
        if "fallback_retry" in flags:
            bucket["fallback_retries"] += 1

    def _record_live_usage(self, event):
        sid = int(event.get("slot_id") or 0)
        with self._usage_lock:
            self._accumulate_bucket_locked(self._usage_totals, event)
            slot_bucket = self._usage_by_slot.get(sid)
            if slot_bucket is None:
                slot_bucket = _new_live_usage_bucket()
                self._usage_by_slot[sid] = slot_bucket
            self._accumulate_bucket_locked(slot_bucket, event)

    def _emit_usage_event(self, event):
        self._record_live_usage(event)
        recorder = self._usage_recorder
        if callable(recorder):
            try:
                recorder(event)
            except Exception:
                pass

    def snapshot_usage_summary(self):
        """返回本进程内存实时累计的 Token 与并发汇总（零磁盘 I/O）。"""
        with self._usage_lock:
            in_flight_map = dict(self._in_flight_by_slot)
            totals_copy = dict(self._usage_totals)
            slots_copy = {sid: dict(b) for sid, b in self._usage_by_slot.items()}

        in_flight_total = sum(max(0, int(v)) for v in in_flight_map.values())
        all_sids = sorted(set(slots_copy.keys()) | set(in_flight_map.keys()))
        by_slot = {}
        for sid in all_sids:
            if sid <= 0 and sid not in slots_copy:
                continue
            b = slots_copy.get(sid) or _new_live_usage_bucket()
            item = _finalize_live_usage_bucket(b, in_flight=in_flight_map.get(sid, 0))
            item["slot_id"] = sid
            by_slot[str(sid)] = item

        return {
            "in_flight_total": in_flight_total,
            "totals": _finalize_live_usage_bucket(totals_copy, in_flight=in_flight_total),
            "by_slot": by_slot,
        }

    def _prune_expired_session_routes_locked(self, now):
        expired = [sk for sk, entry in self._session_routes.items() if entry.get("expires_at", 0.0) <= now]
        for sk in expired:
            self._session_routes.pop(sk, None)

    def _prune_expired_video_routes_locked(self, now):
        expired = [vid for vid, entry in self._video_task_routes.items() if entry.get("expires_at", 0.0) <= now]
        for vid in expired:
            self._video_task_routes.pop(vid, None)

    def register_video_task_route(self, video_id, route):
        """登记视频任务 ID 与目标槽位的有状态映射（带 TTL 与 LRU 容量上限）。"""
        vid = str(video_id or "").strip()
        if not _is_valid_video_task_id(vid) or not isinstance(route, dict):
            return False
        now = time.monotonic()
        entry = {
            "slot_id": int(route.get("slot_id") or 0),
            "host": str(route.get("host") or "127.0.0.1"),
            "port": int(route.get("port") or 0),
            "session": str(route.get("session") or ""),
            "model_id": str(route.get("model_id") or ""),
            "expires_at": now + self._video_task_ttl_sec,
        }
        with self._lock:
            self._prune_expired_video_routes_locked(now)
            self._video_task_routes[vid] = entry
            self._video_task_routes.move_to_end(vid)
            while len(self._video_task_routes) > self._max_video_task_routes:
                self._video_task_routes.popitem(last=False)
        return True

    def lookup_video_task_route(self, video_id):
        """按 video_id 查询未过期的槽位绑定并刷新 LRU 活跃度。"""
        vid = str(video_id or "").strip()
        if not _is_valid_video_task_id(vid):
            return None
        now = time.monotonic()
        with self._lock:
            entry = self._video_task_routes.get(vid)
            if entry is None:
                return None
            if entry.get("expires_at", 0.0) <= now:
                self._video_task_routes.pop(vid, None)
                return None
            self._video_task_routes.move_to_end(vid)
            return dict(entry)

    def remove_video_task_route(self, video_id):
        """删除视频任务映射条目（用于 DELETE 成功后同步清理）。"""
        vid = str(video_id or "").strip()
        with self._lock:
            return self._video_task_routes.pop(vid, None) is not None

    def resolve_video_task_route(self, video_id):
        """解析视频任务对应的在线槽位；返回 (route, '') | (None, 'not_found') | (None, 'slot_offline')。"""
        entry = self.lookup_video_task_route(video_id)
        if entry is None:
            return None, "not_found"
        ready_routes = self._ready_routes()
        for r in ready_routes:
            if (
                r.get("slot_id") == entry["slot_id"]
                and r.get("host") == entry["host"]
                and r.get("port") == entry["port"]
                and (not entry["session"] or r.get("session") == entry["session"])
            ):
                return r, ""
        return None, "slot_offline"

    def _check_auth(self, headers):
        """配置了 api_token 时兼容 Authorization: Bearer <token> 与 x-api-key: <token> 校验；未配置时放行。"""
        if not self.api_token:
            return True
        auth = _get_header_ci(headers, "Authorization")
        if auth.lower().startswith("bearer "):
            token = auth[7:].strip()
            if hmac.compare_digest(token, self.api_token):
                return True
        x_api_key = _get_header_ci(headers, "x-api-key")
        if x_api_key and hmac.compare_digest(x_api_key, self.api_token):
            return True
        return False

    def _build_upstream_auth(self, client_headers=None):
        if client_headers:
            auth = str(client_headers.get("Authorization") or "").strip()
            if auth:
                return auth
        if self.api_token:
            return f"Bearer {self.api_token}"
        return ""

    @property
    def is_running(self):
        with self._lock:
            return self._server is not None and self._thread is not None and self._thread.is_alive()

    @property
    def last_error(self):
        with self._lock:
            return self._last_error

    def get_routes(self):
        try:
            routes = self._route_provider() or []
        except Exception:
            return []
        clean = []
        for item in routes:
            if not isinstance(item, dict):
                continue
            port = int(item.get("internal_port") or item.get("port") or 0)
            if port <= 0 or port > 65535:
                continue
            model_id = str(item.get("model_id") or "").strip()
            model_name = str(item.get("model_name") or model_id).strip()
            modality = str(item.get("modality") or "text").strip() or "text"
            engine = str(item.get("engine") or "").strip()
            clean.append({
                "slot_id": int(item.get("slot_id") or 1),
                "label": str(item.get("label") or f"机器 #{item.get('slot_id') or 1}"),
                "run_id": str(item.get("run_id") or "").strip(),
                "account_id": str(item.get("account_id") or "default").strip() or "default",
                "session": str(item.get("session") or ""),
                "gpu": str(item.get("gpu") or ""),
                "model_id": model_id,
                "model_name": model_name,
                "modality": modality,
                "engine": engine,
                "max_context": int(item.get("max_context") or 0),
                "aliases": [
                    str(a).strip() for a in (item.get("aliases") or []) if str(a).strip()
                ],
                "host": str(item.get("host") or "127.0.0.1"),
                "port": port,
                "state": str(item.get("state") or "online"),
            })
        return clean

    def _ready_routes(self):
        return [r for r in self.get_routes() if r.get("state") in READY_ROUTE_STATES]

    def _probe_backend_health(self, host, port, timeout=1.5):
        conn = None
        try:
            conn = http.client.HTTPConnection(host, int(port), timeout=timeout)
            conn.request("GET", "/health")
            resp = conn.getresponse()
            resp.read()
            return 200 <= resp.status < 300
        except Exception:
            return False
        finally:
            if conn:
                try:
                    conn.close()
                except Exception:
                    pass

    def _fetch_backend_models(self, route, timeout=2.0, auth_header=""):
        conn = None
        try:
            conn = http.client.HTTPConnection(route["host"], route["port"], timeout=timeout)
            req_headers = {}
            if auth_header:
                req_headers["Authorization"] = auth_header
            conn.request("GET", "/v1/models", headers=req_headers)
            resp = conn.getresponse()
            raw = resp.read()
            if 200 <= resp.status < 300:
                payload = json.loads(raw.decode("utf-8", errors="replace"))
                if isinstance(payload, dict) and isinstance(payload.get("data"), list):
                    return payload["data"]
        except Exception:
            pass
        finally:
            if conn:
                try:
                    conn.close()
                except Exception:
                    pass
        # 仅当后端本身确属在线就绪且探活通过时才回退合成模型条目，避免未就绪槽位伪造 200 模型
        if route.get("model_id") and route.get("state") in READY_ROUTE_STATES:
            if self._probe_backend_health(route["host"], route["port"], timeout=1.0):
                return [{
                    "id": route["model_id"],
                    "object": "model",
                    "owned_by": f"colab-slot-{route['slot_id']}",
                }]
        return []

    @staticmethod
    def _llama_deployment_id(route):
        return tuple(route.get(k) for k in ("account_id", "run_id", "session", "host", "port", "model_id"))

    def _llama_context_snapshot(self, route):
        # 不可变缓存条目的对象标识即本次探测的版本，必须在发出 HTTP 请求之前读取。
        slot = route["slot_id"]
        with self._lock:
            return slot, self._llama_deployment_id(route), self._llama_contexts.get(slot)

    def _llama_route_context(self, route, items=None, *, snapshot=None):
        """同一槽位只缓存当前部署的实测上限。显式列模型时刷新，直接推理时按需探测。"""
        slot, identity, cached = snapshot or self._llama_context_snapshot(route)
        configured = int(route.get("max_context") or 0)
        live = cached[2] if cached and cached[0] == identity else 0
        if items is None and (not cached or cached[0] != identity or time.monotonic() >= cached[1]):
            items = self._fetch_backend_models(route, timeout=1.5, auth_header=self._build_upstream_auth())
        if items is not None:
            limits = []
            for item in items:
                if not isinstance(item, dict):
                    continue
                meta = item.get("meta")
                native_ctx = meta.get("n_ctx") if isinstance(meta, dict) else None
                for value in (item.get("context_length"), item.get("max_context"), item.get("max_model_len"), native_ctx):
                    if type(value) is int and value > 0:
                        limits.append(value)
            measured = min(limits, default=0)
            # 路由提供方可能读取槽位状态文件，不能在网关锁内调用。
            if route.get("port") and not any(
                r["slot_id"] == slot and r["engine"] == "llama.cpp" and self._llama_deployment_id(r) == identity
                for r in self._ready_routes()
            ):
                return min((v for v in (configured, measured or live) if v > 0), default=0)
            with self._lock:
                # 探测期间可能已有其他请求完成测量或切换了部署。失败不能覆盖实测值或续期 60 秒。
                current = self._llama_contexts.get(slot)
                same_deployment = current and current[0] == identity
                if same_deployment:
                    live = current[2]
                if measured:
                    live = measured
                    if current is cached or same_deployment:
                        self._llama_contexts[slot] = (identity, time.monotonic() + 60, live)
                elif current is cached and (not same_deployment or time.monotonic() >= current[1]):
                    self._llama_contexts[slot] = (identity, time.monotonic() + 2, live)
        return min((v for v in (configured, live) if v > 0), default=0)

    def select_route_with_meta(self, requested_model, session_key="", estimated_tokens=0):
        """按 model 字段匹配在线就绪槽位，返回 (chosen, available, affinity_state)。"""
        routes = self._ready_routes()
        if not routes:
            return None, [], "none"

        req = strip_model_context_suffix(requested_model)
        req_low = req.lower()

        def _keys_for(r):
            ks = set()
            for k in (r.get("model_id"), r.get("model_name"), *(r.get("aliases") or [])):
                s = str(k or "").strip().lower()
                if s:
                    ks.add(s)
                    # 同时兼容不带仓库前缀的短名（如 org/model -> model）
                    if "/" in s:
                        ks.add(s.rsplit("/", 1)[-1])
            return ks

        matched = []
        if req_low:
            # 1. 精确匹配 model_id / model_name / aliases
            for r in routes:
                if req_low in _keys_for(r):
                    matched.append(r)
            # 2. 次级模糊子串匹配（仅当请求名与候选键均 >= 3 字符，防止单字符误路由）
            if not matched and len(req_low) >= 3:
                for r in routes:
                    keys = _keys_for(r)
                    if any(req_low in k or k in req_low for k in keys if len(k) >= 3):
                        matched.append(r)
        elif len(routes) == 1:
            matched = list(routes)

        # 未指定模型且有多台时，允许轮询全部在线路由兜底
        if not req_low and not matched:
            matched = list(routes)

        if not matched:
            avail = []
            for r in routes:
                mid = r.get("model_id") or r.get("model_name")
                if mid and mid not in avail:
                    avail.append(mid)
            return None, avail, "none"

        # 容量过滤：若估算 token 为正，优先筛选可容纳的槽位；全部不足时挑容量最大组（绝不误返 404）
        try:
            est_tok = int(estimated_tokens or 0)
        except (TypeError, ValueError):
            est_tok = 0
        candidates = matched
        if est_tok > 0:
            for route in matched:
                if route["engine"] == "llama.cpp":
                    route["max_context"] = self._llama_route_context(route)
            required_ctx = int(est_tok * 1.05)
            fit = [
                r for r in matched
                if int(r.get("max_context") or 0) <= 0 or int(r.get("max_context") or 0) >= required_ctx
            ]
            if fit:
                candidates = fit
            else:
                max_ctx_val = max(int(r.get("max_context") or 0) for r in matched)
                candidates = [r for r in matched if int(r.get("max_context") or 0) == max_ctx_val]

        rr_key = req_low or "__default__"
        sk = _clean_session_key(session_key)
        aff_key = f"{rr_key}::{sk}" if sk else ""
        now = time.monotonic()
        affinity_state = "none"

        with self._lock:
            if aff_key:
                self._prune_expired_session_routes_locked(now)
                entry = self._session_routes.get(aff_key)
                if entry is not None:
                    for r in candidates:
                        if (
                            r.get("slot_id") == entry["slot_id"]
                            and r.get("host") == entry["host"]
                            and r.get("port") == entry["port"]
                            and (r.get("session") or "") == entry["session"]
                        ):
                            entry["expires_at"] = now + self._session_route_ttl_sec
                            self._session_routes.move_to_end(aff_key)
                            return r, [], "hit"
                    # 原绑定槽位已离线或不再满足容量要求，被迫漂移换槽
                    affinity_state = "miss"

            idx = self._rr_counters.get(rr_key, 0)
            chosen = candidates[idx % len(candidates)]
            self._rr_counters[rr_key] = (idx + 1) % 1000000

            if aff_key:
                self._session_routes[aff_key] = {
                    "slot_id": chosen.get("slot_id"),
                    "host": chosen.get("host"),
                    "port": chosen.get("port"),
                    "session": chosen.get("session") or "",
                    "expires_at": now + self._session_route_ttl_sec,
                }
                self._session_routes.move_to_end(aff_key)
                while len(self._session_routes) > self._max_session_routes:
                    self._session_routes.popitem(last=False)

        return chosen, [], affinity_state

    def select_route(self, requested_model, session_key="", estimated_tokens=0):
        """按 model 字段匹配在线就绪槽位，支持后缀剥离、容量过滤、会话亲和与轮询均衡。"""
        chosen, avail, _ = self.select_route_with_meta(
            requested_model,
            session_key=session_key,
            estimated_tokens=estimated_tokens,
        )
        return chosen, avail

    def snapshot_status(self, probe_health=False):
        routes = self.get_routes()
        enriched = []
        for r in routes:
            item = dict(r)
            if probe_health:
                item["healthy"] = self._probe_backend_health(r["host"], r["port"], timeout=1.0)
            enriched.append(item)
        return {
            "active": self.is_running,
            "bind_host": self.bind_host,
            "port": self.port,
            "error": self.last_error,
            "route_count": len(enriched),
            "routes": enriched,
        }

    def start(self):
        with self._lock:
            if self._server is not None and self._thread is not None and self._thread.is_alive():
                return True, ""
            gateway = self

            class _Handler(http.server.BaseHTTPRequestHandler):
                protocol_version = "HTTP/1.1"
                timeout = CLIENT_READ_TIMEOUT_SEC

                def setup(self):
                    super().setup()
                    try:
                        self.connection.settimeout(CLIENT_READ_TIMEOUT_SEC)
                    except OSError:
                        pass

                def log_message(self, fmt, *args):
                    return

                def _send_json(self, obj, status=200):
                    raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
                    self.send_response(status)
                    self.send_header("Content-Type", "application/json; charset=utf-8")
                    self.send_header("Content-Length", str(len(raw)))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(raw)

                def _send_auth_error(self):
                    self._send_json({
                        "error": {
                            "message": "缺少或无效的 API Token（Authorization: Bearer ... 或 x-api-key）",
                            "type": "authentication_error",
                        }
                    }, status=401)

                def _read_body(self, max_bytes=MAX_REQUEST_BODY_BYTES):
                    te = (self.headers.get("Transfer-Encoding") or "").lower()
                    if "chunked" in te:
                        body, err, err_status = read_chunked_body(self.rfile, max_bytes)
                        if err:
                            self.close_connection = True
                        return body, err, err_status
                    cl_raw = self.headers.get("Content-Length")
                    if not cl_raw:
                        return b"", "", 200
                    try:
                        cl = int(cl_raw)
                    except ValueError:
                        return None, "无效的 Content-Length", 400
                    if cl < 0:
                        return None, "无效的 Content-Length", 400
                    if cl > max_bytes:
                        self.close_connection = True
                        return None, f"请求体超出限制（最大 {max_bytes // (1024 * 1024)} MiB）", 413
                    try:
                        return (self.rfile.read(cl) if cl > 0 else b""), "", 200
                    except (socket.timeout, TimeoutError):
                        return None, "读取请求体超时", 400

                def _is_valid_v1_path(self, raw_path):
                    if _has_unsafe_path_chars(raw_path):
                        return False
                    parsed = urllib.parse.urlsplit(raw_path)
                    p = parsed.path or ""
                    if not p.startswith("/v1/") or len(p) <= 4:
                        return False
                    return True

                def _send_video_lookup_error(self, video_id, reason):
                    if reason == "slot_offline":
                        self._send_json({
                            "error": {
                                "message": f"创建视频任务「{video_id}」的推理槽位已离线，无法继续查询或下载该任务",
                                "type": "slot_offline",
                            }
                        }, status=503)
                    else:
                        self._send_json({
                            "error": {
                                "message": f"未找到视频任务「{video_id}」或该任务路由记录已过期",
                                "type": "video_not_found",
                            }
                        }, status=404)

                def _proxy_request(
                    self,
                    method,
                    route,
                    body=None,
                    timeout=UPSTREAM_STREAM_TIMEOUT_SEC,
                    capture_video_id=False,
                    delete_video_id=None,
                    content_type_override=None,
                    affinity_state="none",
                    injected_usage=False,
                    track_usage=True,
                    requested_model="",
                ):
                    fwd_headers = {}
                    for k, v in self.headers.items():
                        low = k.lower()
                        if low in HOP_BY_HOP_HEADERS or low == "content-length" or low == GATEWAY_TRACKED_HEADER.lower():
                            continue
                        if capture_video_id and low == "accept-encoding":
                            continue
                        if content_type_override and low == "content-type":
                            continue
                        fwd_headers[k] = v
                    if content_type_override:
                        fwd_headers["Content-Type"] = content_type_override
                    if capture_video_id:
                        fwd_headers["Accept-Encoding"] = "identity"
                    fwd_headers[GATEWAY_TRACKED_HEADER] = "1"
                    fwd_headers["Host"] = f"{route['host']}:{route['port']}"
                    if body is not None:
                        fwd_headers["Content-Length"] = str(len(body))
                    fwd_headers["Connection"] = "close"

                    slot_id = int(route.get("slot_id") or 0)
                    start_mono = time.monotonic()
                    protocol = _token_usage.detect_protocol(self.path) if _token_usage is not None else "chat"
                    usage_opts = gateway._get_usage_options() if track_usage else {"strip_injected_usage": False}
                    tap = None
                    final_status = 502
                    flags = []
                    if injected_usage:
                        flags.append("injected_usage")
                    if affinity_state == "miss":
                        flags.append("affinity_miss")
                    if track_usage:
                        gateway._enter_in_flight(slot_id)

                    conn = None
                    headers_sent = False
                    try:
                        try:
                            self.connection.settimeout(timeout)
                        except OSError:
                            pass
                        conn = http.client.HTTPConnection(route["host"], route["port"], timeout=timeout)
                        conn.request(method, self.path, body=body, headers=fwd_headers)
                        up_resp = conn.getresponse()
                        final_status = int(up_resp.status)

                        if delete_video_id and 200 <= up_resp.status < 300:
                            gateway.remove_video_task_route(delete_video_id)

                        up_headers = up_resp.getheaders()
                        up_ct = ""
                        up_ce = ""
                        up_cl = None
                        for hk, hv in up_headers:
                            low = hk.lower()
                            if low == "content-type":
                                up_ct = hv.lower()
                            elif low == "content-encoding":
                                up_ce = hv.lower()
                            elif low == "content-length":
                                try:
                                    up_cl = int(hv)
                                except ValueError:
                                    up_cl = None
                            elif low == FALLBACK_RETRY_HEADER.lower():
                                if str(hv or "").strip().lower() in ("1", "true", "yes"):
                                    if "fallback_retry" not in flags:
                                        flags.append("fallback_retry")

                        is_json_ct = ("application/json" in up_ct) or ("+json" in up_ct)
                        reader = getattr(up_resp, "read1", None) or up_resp.read

                        # 异步视频创建：安全读取 <= 4 MiB 的 JSON 响应提取任务 ID 并绑定原槽位（兼容上游 gzip 响应）
                        buffered_prefix = None
                        if (
                            capture_video_id
                            and 200 <= up_resp.status < 300
                            and is_json_ct
                            and (up_cl is None or 0 <= up_cl <= MAX_VIDEO_CREATE_RESPONSE_BYTES)
                        ):
                            buf = bytearray()
                            exceeded = False
                            while True:
                                chunk = reader(8192)
                                if not chunk:
                                    break
                                buf.extend(chunk)
                                if len(buf) > MAX_VIDEO_CREATE_RESPONSE_BYTES:
                                    exceeded = True
                                    break
                            if not exceeded:
                                raw_json = bytes(buf)
                                if track_usage and _token_usage is not None:
                                    tap = _token_usage.UsageStreamTap(
                                        protocol=protocol,
                                        is_sse=False,
                                        strip_injected_usage=False,
                                        start_monotonic=start_mono,
                                    )
                                    tap.feed_chunk(raw_json)
                                try:
                                    decode_bytes = raw_json
                                    if "gzip" in up_ce:
                                        decode_bytes = gzip.decompress(raw_json)
                                    parsed_obj = json.loads(decode_bytes.decode("utf-8"))
                                    if isinstance(parsed_obj, dict):
                                        vid = parsed_obj.get("id")
                                        if isinstance(vid, str) and _is_valid_video_task_id(vid.strip()):
                                            gateway.register_video_task_route(vid.strip(), route)
                                except Exception:
                                    pass
                                self.send_response(up_resp.status, up_resp.reason)
                                for hk, hv in up_headers:
                                    low = hk.lower()
                                    if low in HOP_BY_HOP_HEADERS or low == "content-length":
                                        continue
                                    self.send_header(hk, hv)
                                self.send_header("Content-Length", str(len(raw_json)))
                                self.send_header("X-Colab-Gateway-Slot", str(route["slot_id"]))
                                self.send_header("X-Colab-Gateway-Session", route["session"] or "")
                                self.send_header("Connection", "close")
                                self.end_headers()
                                headers_sent = True
                                if raw_json:
                                    self.wfile.write(raw_json)
                                    self.wfile.flush()
                                return
                            buffered_prefix = bytes(buf)

                        no_body_status = up_resp.status in (204, 304) or (100 <= up_resp.status < 200)
                        is_stream = "text/event-stream" in up_ct
                        strip_usage = bool(
                            track_usage
                            and _token_usage is not None
                            and injected_usage
                            and is_stream
                            and usage_opts.get("strip_injected_usage", True)
                        )
                        if track_usage and _token_usage is not None and not no_body_status:
                            tap = _token_usage.UsageStreamTap(
                                protocol=protocol,
                                is_sse=is_stream,
                                strip_injected_usage=strip_usage,
                                start_monotonic=start_mono,
                            )

                        self.send_response(up_resp.status, up_resp.reason)
                        has_content_len = False
                        for hk, hv in up_headers:
                            low = hk.lower()
                            if low in HOP_BY_HOP_HEADERS:
                                continue
                            if low == "content-length":
                                if strip_usage:
                                    continue
                                has_content_len = True
                            self.send_header(hk, hv)
                        use_chunked = (not has_content_len) and (not no_body_status)
                        if use_chunked:
                            self.send_header("Transfer-Encoding", "chunked")
                        if is_stream:
                            self.send_header("Cache-Control", "no-cache")
                        self.send_header("X-Colab-Gateway-Slot", str(route["slot_id"]))
                        self.send_header("X-Colab-Gateway-Session", route["session"] or "")
                        self.send_header("Connection", "close")
                        self.end_headers()
                        headers_sent = True

                        if no_body_status:
                            return

                        def _write_out(data):
                            if not data:
                                return
                            if use_chunked:
                                self.wfile.write(f"{len(data):x}\r\n".encode("ascii"))
                                self.wfile.write(data)
                                self.wfile.write(b"\r\n")
                            else:
                                self.wfile.write(data)
                            self.wfile.flush()

                        if buffered_prefix:
                            out_pref = tap.feed_chunk(buffered_prefix) if tap is not None else buffered_prefix
                            _write_out(out_pref)

                        is_media_binary = (
                            up_ct.startswith("video/")
                            or up_ct.startswith("image/")
                            or up_ct.startswith("application/octet-stream")
                        )
                        chunk_size = 1024 if is_stream else (65536 if is_media_binary else 8192)
                        while True:
                            chunk = reader(chunk_size)
                            if not chunk:
                                break
                            out_chunk = tap.feed_chunk(chunk) if tap is not None else chunk
                            _write_out(out_chunk)
                        if tap is not None:
                            tail = tap.flush()
                            if tail:
                                _write_out(tail)
                        if use_chunked:
                            self.wfile.write(b"0\r\n\r\n")
                            self.wfile.flush()
                    except (BrokenPipeError, ConnectionResetError) as exc:
                        self.close_connection = True
                        if headers_sent:
                            final_status = 499
                            if "aborted" not in flags:
                                flags.append("aborted")
                        else:
                            final_status = 502
                            if "upstream_error" not in flags:
                                flags.append("upstream_error")
                            try:
                                self._send_json({
                                    "error": {
                                        "message": f"转发到槽位 #{route['slot_id']}（{route['session'] or route['model_id']}）失败：{exc}",
                                        "type": "upstream_error",
                                    }
                                }, status=502)
                            except Exception:
                                pass
                    except Exception as exc:
                        self.close_connection = True
                        final_status = 502
                        if "upstream_error" not in flags:
                            flags.append("upstream_error")
                        if not headers_sent:
                            try:
                                self._send_json({
                                    "error": {
                                        "message": f"转发到槽位 #{route['slot_id']}（{route['session'] or route['model_id']}）失败：{exc}",
                                        "type": "upstream_error",
                                    }
                                }, status=502)
                            except Exception:
                                pass
                    finally:
                        if conn:
                            try:
                                conn.close()
                            except Exception:
                                pass
                        if track_usage:
                            gateway._leave_in_flight(slot_id)
                            try:
                                if tap is not None:
                                    metrics = tap.finalize()
                                else:
                                    dur_ms = max(0, int(round((time.monotonic() - start_mono) * 1000.0)))
                                    metrics = {
                                        "input_tokens": 0,
                                        "cache_read_tokens": 0,
                                        "cache_creation_tokens": 0,
                                        "output_tokens": 0,
                                        "reasoning_tokens": 0,
                                        "ttft_ms": 0,
                                        "duration_ms": dur_ms,
                                        "decode_tps": 0.0,
                                        "has_usage": False,
                                    }
                                event = {
                                    "ts": int(time.time()),
                                    "run_id": route.get("run_id") or "",
                                    "slot_id": slot_id,
                                    "account_id": route.get("account_id") or "default",
                                    "session_name": route.get("session") or "",
                                    "model_id": route.get("model_id") or requested_model or "",
                                    "engine": route.get("engine") or "",
                                    "protocol": protocol,
                                    "source": "gateway",
                                    "status_code": final_status,
                                    "input_tokens": metrics["input_tokens"],
                                    "cache_read_tokens": metrics["cache_read_tokens"],
                                    "cache_creation_tokens": metrics["cache_creation_tokens"],
                                    "output_tokens": metrics["output_tokens"],
                                    "reasoning_tokens": metrics["reasoning_tokens"],
                                    "ttft_ms": metrics["ttft_ms"],
                                    "duration_ms": metrics["duration_ms"],
                                    "decode_tps": metrics["decode_tps"],
                                    "affinity_state": affinity_state,
                                    "flags": flags,
                                }
                                gateway._emit_usage_event(event)
                            except Exception:
                                pass

                def do_OPTIONS(self):
                    self.send_response(204)
                    self.send_header("Access-Control-Allow-Origin", "*")
                    self.send_header("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")
                    self.send_header("Access-Control-Allow-Headers", "Authorization, Content-Type, x-api-key, X-Session-Id, X-Claude-Session-Id")
                    self.send_header("Content-Length", "0")
                    self.send_header("Connection", "close")
                    self.end_headers()

                def do_GET(self):
                    if not gateway._concurrency_sem.acquire(blocking=False):
                        self._send_json({"error": {"message": "网关并发请求已满，请稍后重试", "type": "overloaded"}}, status=503)
                        return
                    try:
                        parsed = urllib.parse.urlsplit(self.path)
                        raw_clean_path = parsed.path or "/"
                        path = raw_clean_path.rstrip("/") or "/"
                        if path == "/health":
                            routes = gateway._ready_routes()
                            healthy_routes = []
                            for r in routes:
                                ok = gateway._probe_backend_health(r["host"], r["port"], timeout=1.2)
                                if ok:
                                    healthy_routes.append({
                                        "slot_id": r["slot_id"],
                                        "session": r["session"],
                                        "gpu": r["gpu"],
                                        "model_id": r["model_id"],
                                        "model_name": r["model_name"],
                                        "modality": r["modality"],
                                        "engine": r["engine"],
                                    })
                            if healthy_routes:
                                body = {
                                    "ok": True,
                                    "mode": "unified_gateway",
                                    "online_count": len(healthy_routes),
                                }
                                if gateway._check_auth(self.headers):
                                    body["routes"] = healthy_routes
                                self._send_json(body, status=200)
                            else:
                                self._send_json({
                                    "ok": False,
                                    "mode": "unified_gateway",
                                    "online_count": 0,
                                    "msg": "暂无在线推理后端",
                                }, status=503)
                            return

                        if path == "/v1/models":
                            if not gateway._check_auth(self.headers):
                                self._send_auth_error()
                                return
                            routes = gateway._ready_routes()
                            auth_header = gateway._build_upstream_auth(self.headers)
                            seen = {}
                            ctxs_by_mid = {}
                            models = []
                            online_routes_with_ctx = []
                            for r in routes:
                                snapshot = gateway._llama_context_snapshot(r) if r["engine"] == "llama.cpp" else None
                                items = gateway._fetch_backend_models(r, timeout=1.5, auth_header=auth_header)
                                if not items:
                                    continue
                                route_ctx = int(r.get("max_context") or 0)
                                if r["engine"] == "llama.cpp":
                                    route_ctx = gateway._llama_route_context(r, items, snapshot=snapshot)
                                slot_best_ctx = route_ctx
                                for m in items:
                                    if not isinstance(m, dict):
                                        continue
                                    mid = str(m.get("id") or r.get("model_id") or "").strip()
                                    if not mid:
                                        continue
                                    item_ctx = route_ctx
                                    if r["engine"] != "llama.cpp" and item_ctx <= 0:
                                        for ck in ("context_length", "max_context", "max_model_len"):
                                            try:
                                                cv = int(m.get(ck) or 0)
                                            except (TypeError, ValueError):
                                                cv = 0
                                            if cv > 0:
                                                item_ctx = cv
                                                break
                                    if item_ctx > 0:
                                        ctxs_by_mid.setdefault(mid, []).append(item_ctx)
                                        if slot_best_ctx <= 0:
                                            slot_best_ctx = item_ctx
                                    if mid in seen:
                                        continue
                                    entry = dict(m)
                                    entry.setdefault("object", "model")
                                    entry["x_slot_id"] = r["slot_id"]
                                    entry["x_gpu"] = r["gpu"]
                                    entry["x_session"] = r["session"]
                                    entry["x_modality"] = r.get("modality") or "text"
                                    entry["x_engine"] = r.get("engine") or ""
                                    seen[mid] = entry
                                    models.append(entry)
                                online_routes_with_ctx.append((r, slot_best_ctx))

                            # 为在线槽位的独立别名（如 -512k / -256k）追加明确条目及对应槽位真实容量
                            for r, slot_ctx in online_routes_with_ctx:
                                for alias in (r.get("aliases") or []):
                                    a = str(alias or "").strip()
                                    if not a:
                                        continue
                                    if slot_ctx > 0:
                                        ctxs_by_mid.setdefault(a, []).append(slot_ctx)
                                    if a in seen:
                                        continue
                                    alias_entry = {
                                        "id": a,
                                        "object": "model",
                                        "owned_by": f"colab-slot-{r['slot_id']}",
                                        "x_slot_id": r["slot_id"],
                                        "x_gpu": r["gpu"],
                                        "x_session": r["session"],
                                        "x_modality": r.get("modality") or "text",
                                        "x_engine": r.get("engine") or "",
                                    }
                                    seen[a] = alias_entry
                                    models.append(alias_entry)

                            # 为聚合主条目和别名回填公共安全容量（min）及异构上下界
                            for mid, ctxs in ctxs_by_mid.items():
                                pos_ctxs = [c for c in ctxs if c > 0]
                                if pos_ctxs and mid in seen:
                                    min_c = min(pos_ctxs)
                                    max_c = max(pos_ctxs)
                                    seen[mid]["context_length"] = min_c
                                    seen[mid]["max_context"] = min_c
                                    if seen[mid]["x_engine"] == "llama.cpp" and "max_model_len" in seen[mid]:
                                        seen[mid]["max_model_len"] = min_c
                                    seen[mid]["x_min_context"] = min_c
                                    seen[mid]["x_max_context"] = max_c

                            self._send_json({"object": "list", "data": models}, status=200)
                            return

                        if raw_clean_path == "/v1/videos" or raw_clean_path.startswith("/v1/videos/"):
                            if not gateway._check_auth(self.headers):
                                self._send_auth_error()
                                return
                            video_id = extract_video_task_id(self.path)
                            if not video_id:
                                self._send_json({
                                    "error": {
                                        "message": f"非法的视频任务路径：{self.path}",
                                        "type": "invalid_request_error",
                                    }
                                }, status=404)
                                return
                            route, reason = gateway.resolve_video_task_route(video_id)
                            if not route:
                                self._send_video_lookup_error(video_id, reason)
                                return
                            self._proxy_request("GET", route, body=None, timeout=UPSTREAM_MEDIA_TIMEOUT_SEC, track_usage=False)
                            return

                        self._send_json({
                            "error": {
                                "message": f"统一模型网关仅提供 /health、/v1/models、/v1/videos/{{id}} 与 /v1/* 推理转发，未匹配路径：{path}",
                                "type": "invalid_request_error",
                            }
                        }, status=404)
                    finally:
                        gateway._concurrency_sem.release()

                def do_DELETE(self):
                    if not gateway._concurrency_sem.acquire(blocking=False):
                        self._send_json({"error": {"message": "网关并发请求已满，请稍后重试", "type": "overloaded"}}, status=503)
                        return
                    try:
                        if not gateway._check_auth(self.headers):
                            self._send_auth_error()
                            return

                        video_id = extract_video_task_id(self.path)
                        if not video_id or _is_video_content_path(self.path):
                            self._send_json({
                                "error": {
                                    "message": f"统一模型网关 DELETE 仅支持 /v1/videos/{{id}}，未匹配路径：{self.path}",
                                    "type": "invalid_request_error",
                                }
                            }, status=404)
                            return

                        route, reason = gateway.resolve_video_task_route(video_id)
                        if not route:
                            self._send_video_lookup_error(video_id, reason)
                            return

                        self._proxy_request(
                            "DELETE",
                            route,
                            body=None,
                            timeout=UPSTREAM_MEDIA_TIMEOUT_SEC,
                            delete_video_id=video_id,
                            track_usage=False,
                        )
                    finally:
                        gateway._concurrency_sem.release()

                def do_POST(self):
                    if not gateway._concurrency_sem.acquire(blocking=False):
                        self._send_json({"error": {"message": "网关并发请求已满，请稍后重试", "type": "overloaded"}}, status=503)
                        return
                    try:
                        if not self._is_valid_v1_path(self.path):
                            self._send_json({
                                "error": {
                                    "message": f"统一模型网关仅允许转发 /v1/* 路径，已拒绝：{self.path}",
                                    "type": "invalid_request_error",
                                }
                            }, status=404)
                            return

                        if not gateway._check_auth(self.headers):
                            self._send_auth_error()
                            return

                        is_media = is_media_v1_path(self.path)
                        max_body_bytes = MAX_MEDIA_REQUEST_BODY_BYTES if is_media else MAX_REQUEST_BODY_BYTES
                        upstream_timeout = UPSTREAM_MEDIA_TIMEOUT_SEC if is_media else UPSTREAM_STREAM_TIMEOUT_SEC

                        if is_media:
                            try:
                                self.connection.settimeout(max(120.0, upstream_timeout))
                            except OSError:
                                pass

                        body, err, err_status = self._read_body(max_bytes=max_body_bytes)
                        if err:
                            self._send_json({"error": {"message": err, "type": "invalid_request_error"}}, status=err_status)
                            return

                        content_type = self.headers.get("Content-Type")
                        ct_low = str(content_type or "").lower()
                        hdr_session = _clean_session_key(
                            _get_header_ci(self.headers, "X-Session-Id")
                            or _get_header_ci(self.headers, "X-Claude-Session-Id")
                        )
                        parsed_json_payload = None
                        if body and "multipart/form-data" not in ct_low:
                            try:
                                cand = json.loads(body.decode("utf-8"))
                                if isinstance(cand, dict):
                                    parsed_json_payload = cand
                            except Exception:
                                parsed_json_payload = None

                        if parsed_json_payload is not None:
                            requested_model, session_key, estimated_tokens = _extract_routing_hints_from_payload(
                                parsed_json_payload,
                                hdr_session=hdr_session,
                            )
                        else:
                            requested_model, session_key, estimated_tokens = extract_routing_hints(
                                content_type,
                                body,
                                self.headers,
                            )

                        route, available, affinity_state = gateway.select_route_with_meta(
                            requested_model,
                            session_key=session_key,
                            estimated_tokens=estimated_tokens,
                        )
                        if not route:
                            if available:
                                msg = f"未找到匹配模型「{requested_model}」的在线机器；当前可用模型：{', '.join(available)}"
                                status = 404
                            else:
                                msg = "当前没有在线的模型推理后端，请先在控制台启动对应机器"
                                status = 503
                            self._send_json({
                                "error": {
                                    "message": msg,
                                    "type": "model_not_found" if status == 404 else "service_unavailable",
                                    "available_models": available,
                                }
                            }, status=status)
                            return

                        if parsed_json_payload is not None:
                            updated_payload = _rewrite_payload_model_for_route(
                                parsed_json_payload,
                                requested_model,
                                route,
                            )
                            updated_payload = _sanitize_llm_payload(
                                self.path,
                                updated_payload,
                                route=route,
                            )
                            forward_body = (
                                body
                                if updated_payload is parsed_json_payload
                                else json.dumps(updated_payload, ensure_ascii=False).encode("utf-8")
                            )
                        else:
                            forward_body = body
                        content_type_override = None
                        if _is_vllm_omni_video_multipart_path(self.path):
                            forward_body, content_type_override = convert_video_json_to_multipart(
                                self.headers.get("Content-Type"),
                                forward_body,
                                route,
                            )
                        usage_opts = gateway._get_usage_options()
                        forward_body, injected_usage = maybe_inject_openai_stream_usage(
                            self.path,
                            content_type_override or self.headers.get("Content-Type"),
                            forward_body,
                            inject_enabled=usage_opts.get("inject_stream_usage", True),
                        )
                        self._proxy_request(
                            "POST",
                            route,
                            body=forward_body,
                            timeout=upstream_timeout,
                            capture_video_id=_is_video_create_path(self.path),
                            content_type_override=content_type_override,
                            affinity_state=affinity_state,
                            injected_usage=injected_usage,
                            track_usage=True,
                            requested_model=requested_model,
                        )
                    finally:
                        gateway._concurrency_sem.release()

            try:
                srv = _GatewayTCPServer((self.bind_host, self.port), _Handler)
            except OSError as exc:
                self._last_error = f"端口 {self.port} 绑定失败：{exc}"
                return False, self._last_error

            t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.5}, daemon=True, name=f"model-gateway-{self.port}")
            t.start()
            self._server = srv
            self._thread = t
            self._last_error = ""
            return True, ""

    def stop(self):
        with self._lock:
            srv = self._server
            t = self._thread
            self._server = None
            self._thread = None
        if srv is not None:
            try:
                srv.shutdown()
            except Exception:
                pass
            try:
                srv.server_close()
            except Exception:
                pass
        if t is not None and t.is_alive():
            t.join(timeout=2.0)
