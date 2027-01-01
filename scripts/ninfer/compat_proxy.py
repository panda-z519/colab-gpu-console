#!/usr/bin/env python3
"""Colab 侧 LLM 兼容代理（仅 Python 标准库）。

职责：
1. 监听 127.0.0.1:18080，转发至本机推理引擎（默认 127.0.0.1:18081）。
2. GET /health 实时穿透探测上游 /health，上游不可用时返回 503，绝不假报 200。
3. GET /v1/models 透传上游并从 deploy-spec.json 注入真实上下文与引擎元数据。
4. POST /v1/messages*、/v1/chat/completions*、/v1/responses* 执行双协议严格白名单规约：
   - Claude 协议：剥离 model 尾部 [1m]/[256k]、过滤所有非 custom 服务端工具并同步保护 tool_choice/cache_control、
     清理 tools[].defer_loading、解决 output_config.effort 与 thinking/enable_thinking 冲突、
     system/messages/tool_result 仅放行 NInfer 白名单块（命中白名单零复制保 prefix_reuse，
     其余 document/search_result/server_tool_use/*_tool_result/compaction/非 base64 image 及未来未知块自动降级为安全文本块）。
   - OpenAI 协议：剥离 model 后缀、过滤非 function 服务端工具并同步 tool_choice、
     Chat Completions 与 Responses 仅放行引擎白名单内容块（file/input_file/input_audio/refusal/服务端调用项及未来未知块自动降级）。
5. 将非标准上下文超限 / 视觉预算超限 400 错误归一化为 Anthropic / OpenAI 标准错误信封；
   对非超限 400 原样透传并输出零正文、零密钥的脱敏结构骨架诊断日志；
   对 /v1/messages 在启用兜底重试时执行最多 1 次安全降载重试（剥离早期图片或早期 thinking）。
6. 支持 Transfer-Encoding: chunked 流式安全解码（超上限立即 413）与 SSE 零缓冲分块透传。
7. 严格透传 Authorization / x-api-key，日志与报错全量脱敏，绝不回显凭据或 base64 图片原文。
"""

import argparse
import base64
import binascii
import collections
import copy
import http.client
import http.server
import json
import math
import os
import re
import secrets
import select
import socket
import socketserver
import sys
import threading
import time
import urllib.parse
from pathlib import Path

DEFAULT_LISTEN_HOST = "127.0.0.1"
DEFAULT_LISTEN_PORT = 18080
DEFAULT_UPSTREAM_HOST = "127.0.0.1"
DEFAULT_UPSTREAM_PORT = 18081
DEFAULT_SPEC_PATH = "/content/deploy-spec.json"
DEFAULT_USAGE_COUNTERS_PATH = "/content/logs/usage-counters.json"
DEFAULT_TIMEOUT_SEC = 600.0
DEFAULT_CLIENT_READ_TIMEOUT_SEC = 30.0
DEFAULT_KEEPALIVE_TIMEOUT_SEC = 60.0
DEFAULT_MAX_CONCURRENT_REQUESTS = 128
DEFAULT_REQUEST_QUEUE_SIZE = 128
DEFAULT_UPSTREAM_POOL_SIZE = 32
DEFAULT_UPSTREAM_IDLE_TTL_SEC = 55.0
DEFAULT_STREAM_READ_SIZE = 16384
DEFAULT_MAX_BODY_BYTES = 32 * 1024 * 1024
DEFAULT_MEDIA_MAX_BODY_BYTES = 64 * 1024 * 1024
MAX_UPSTREAM_JSON_BYTES = 4 * 1024 * 1024
MAX_CHUNK_LINE_BYTES = 8192
MAX_TRAILER_LINES = 64
USAGE_SNIFFER_MAX_LINE_BYTES = 1024 * 1024
USAGE_SNIFFER_MAX_BODY_BYTES = 2 * 1024 * 1024
USAGE_FLUSH_INTERVAL_SEC = 5.0
USAGE_FLUSH_BATCH_SIZE = 5
USAGE_MAX_TRACKED_MODELS = 64
USAGE_RECENT_EVENTS_MAX = 64
GATEWAY_TRACKED_HEADER = "x-colab-gateway-tracked"
FALLBACK_RETRY_HEADER = "X-Colab-Fallback-Retry"
_LOOPBACK_CLIENT_IPS = frozenset({"127.0.0.1", "::1", "::ffff:127.0.0.1"})
_USAGE_TRIGGER_MARKERS = (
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
_HEX_CHUNK_SIZE_RE = re.compile(rb"^[0-9a-fA-F]{1,16}$")

IMAGE_OMITTED_TEXT = "[早期历史截图已自动省略以适配引擎视觉预算]"
THINKING_OMITTED_TEXT = "[早期思考过程已省略]"

_MODEL_CTX_SUFFIX_RE = re.compile(r"\[[0-9]+[kKmM]\]$")
_MAX_CTX_ENGINE_RE = re.compile(r"prepared\s+prompt\s+exceeds\s+engine\s+max_context\s+(\d+)", re.I)
_MAX_CTX_GENERIC_RE = re.compile(
    r"(?:maximum\s+context\s+length\s*(?:is|of)?\s*(\d+))|(?:context_length_exceeded)|(?:maximum\s+context\s+length)",
    re.I,
)
_VISION_BUDGET_RE = re.compile(r"vision\s+raw\s+patches\s+exceed\s+processor\s+budget", re.I)

_BEARER_RE = re.compile(r"\b(Bearer)\s+[^\s\"',}]+", re.I)
_HF_TOKEN_RE = re.compile(r"hf_[A-Za-z0-9]{10,}")
_SECRET_RE = re.compile(
    r"([\"']?(?:x-api-key|api[_-]?key|token|authorization|secret|password)[\"']?(?:\s*[:=]\s*|\s+)[\"']?)[^\s\"',}]+",
    re.I,
)
_DATA_URI_B64_RE = re.compile(r"(data:[a-zA-Z0-9.+-]+/[a-zA-Z0-9.+-]+;base64,)[A-Za-z0-9+/=\s]{24,}", re.I)
_FOLD_MULTILINE_B64_RE = re.compile(r"(?<=[A-Za-z0-9+/]{40})\r?\n(?=[A-Za-z0-9+/=]{20})")
_LONG_B64_RE = re.compile(r"[A-Za-z0-9+/]{128,}={0,2}")
_BASE64_CHAR_RE = re.compile(r"^[A-Za-z0-9+/]*={0,2}$")
_TEXT_DOCUMENT_MEDIA_TYPES = frozenset({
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
_PASSTHROUGH_IMAGE_MEDIA_TYPES = frozenset({
    "image/jpeg",
    "image/png",
    "image/gif",
    "image/webp",
})
_TEXT_FILE_EXTENSIONS = frozenset({
    ".txt", ".md", ".markdown", ".json", ".jsonl", ".csv", ".tsv", ".xml", ".yaml", ".yml",
    ".toml", ".ini", ".cfg", ".conf", ".env", ".log", ".sql", ".html", ".htm", ".css",
    ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".py", ".sh", ".bash", ".zsh", ".go",
    ".rs", ".java", ".kt", ".c", ".h", ".cpp", ".hpp", ".rb", ".php", ".swift", ".r",
})
_IMAGE_EXT_TO_MEDIA_TYPE = {
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".png": "image/png",
    ".gif": "image/gif",
    ".webp": "image/webp",
}
_TRAILING_DATE_VERSION_RE = re.compile(r"[_-]\d{8}$")
_ANTHROPIC_ALLOWED_TOP_TEXT_LIKE_TYPES = frozenset({"text", "tool_use", "thinking", "redacted_thinking"})
_ANTHROPIC_ALLOWED_TOOL_CHOICE_TYPES = frozenset({"auto", "any", "tool", "none"})
_OPENAI_ALLOWED_STR_TOOL_CHOICES = frozenset({"auto", "none", "required"})
_OPENAI_RESPONSES_ALLOWED_TEXT_PART_TYPES = frozenset({"input_text", "output_text", "text"})
_OPENAI_RESPONSES_PASSTHROUGH_ITEM_TYPES = frozenset({"function_call", "reasoning"})

_HOP_BY_HOP_HEADERS = frozenset({
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailers",
    "transfer-encoding",
    "upgrade",
    "host",
    "content-length",
})


class PayloadTooLargeError(Exception):
    """请求体超过最大允许字节数（应立即返回 413）。"""


class BadRequestBodyError(Exception):
    """请求体或分块编码格式非法（应返回 400）。"""


class RequestReadTimeoutError(Exception):
    """读取客户端请求体超时（应返回 408）。"""


def redact_sensitive(text: str, max_chars: int = 240) -> str:
    """对日志与上游错误摘要中的令牌、密钥与 base64 图片原文（含多行折行 base64）进行脱敏并压缩长度。"""
    if not text:
        return ""
    s = str(text)
    s = _DATA_URI_B64_RE.sub(r"\1[REDACTED_BASE64]", s)
    # 折叠多行折行 base64（如 76 列 MIME base64），使用定长后行断言保 O(N) 线性复杂度防 ReDoS
    if "\n" in s:
        s = _FOLD_MULTILINE_B64_RE.sub("", s)
    s = _BEARER_RE.sub(r"\1 ***", s)
    s = _HF_TOKEN_RE.sub("hf_***", s)
    s = _SECRET_RE.sub(r"\1***", s)
    s = _LONG_B64_RE.sub("[REDACTED_BASE64]", s)
    s = re.sub(r"\s+", " ", s).strip()
    if max_chars > 0 and len(s) > max_chars:
        return s[:max_chars] + "..."
    return s


def get_timeout_sec(env=None) -> float:
    source = os.environ if env is None else env
    raw = str(source.get("COLAB_COMPAT_PROXY_TIMEOUT_SEC", "")).strip()
    if not raw:
        return DEFAULT_TIMEOUT_SEC
    try:
        val = float(raw)
        return val if val > 0 else DEFAULT_TIMEOUT_SEC
    except ValueError:
        return DEFAULT_TIMEOUT_SEC


def get_max_body_bytes(env=None, spec=None) -> int:
    source = os.environ if env is None else env
    raw = str(source.get("COLAB_COMPAT_PROXY_MAX_BODY_BYTES", "")).strip()
    if raw:
        try:
            val = int(raw)
            if val > 0:
                return val
        except ValueError:
            pass
    if isinstance(spec, dict) and str(spec.get("engine") or "").strip() == "sd.cpp":
        return DEFAULT_MEDIA_MAX_BODY_BYTES
    return DEFAULT_MAX_BODY_BYTES


def read_sd_api_key(spec_path: str = DEFAULT_SPEC_PATH) -> str:
    """读取本机回环 sd-server 的 API Key（仅用于内部 /health 探活，严禁写入日志或外泄）。"""
    root = Path(spec_path).parent if spec_path else Path("/content")
    key_file = root / ".sd-api-key"
    try:
        if key_file.is_file() and not key_file.is_symlink():
            for line in key_file.read_text(encoding="utf-8", errors="ignore").splitlines():
                tok = line.strip()
                if tok and "\r" not in tok and "\n" not in tok and "\x00" not in tok:
                    return tok
    except OSError:
        pass
    cfg_file = root / "sd-server.json"
    try:
        if cfg_file.is_file() and not cfg_file.is_symlink():
            cfg = json.loads(cfg_file.read_text(encoding="utf-8"))
            if isinstance(cfg, dict):
                tok = str(cfg.get("api_key") or "").strip()
                if tok and "\r" not in tok and "\n" not in tok and "\x00" not in tok:
                    return tok
    except (OSError, json.JSONDecodeError, ValueError, TypeError):
        pass
    return ""


def is_fallback_retry_enabled(env=None) -> bool:
    source = os.environ if env is None else env
    raw = str(source.get("COLAB_COMPAT_FALLBACK_RETRY", "1")).strip().lower()
    return raw not in ("0", "false", "off", "no")


def strip_model_context_suffix(model):
    """剥离模型名尾部的上下文修饰符，例如 [1m] / [256k]。"""
    if not isinstance(model, str):
        return model
    return _MODEL_CTX_SUFFIX_RE.sub("", model)


def read_chunked_body(rfile, max_bytes: int = DEFAULT_MAX_BODY_BYTES) -> bytes:
    """流式安全解码 HTTP/1.1 Transfer-Encoding: chunked 请求体，超 max_bytes 时立即抛出 PayloadTooLargeError。"""
    if max_bytes <= 0:
        raise ValueError("max_bytes must be positive")
    buf = bytearray()
    total = 0

    while True:
        size_line = rfile.readline(MAX_CHUNK_LINE_BYTES + 1)
        if not size_line:
            raise BadRequestBodyError("chunked body unexpected EOF while reading chunk size")
        if len(size_line) > MAX_CHUNK_LINE_BYTES and not size_line.endswith(b"\n"):
            raise BadRequestBodyError("chunk size line too long")
        line_str = size_line.split(b";", 1)[0].strip()
        if not line_str or not _HEX_CHUNK_SIZE_RE.fullmatch(line_str):
            raise BadRequestBodyError(f"invalid chunk size: {line_str!r}")
        chunk_size = int(line_str, 16)

        if chunk_size == 0:
            # 消费可选 trailer 直到空行，超出上限直接拒收
            ended = False
            for _ in range(MAX_TRAILER_LINES + 1):
                trailer = rfile.readline(MAX_CHUNK_LINE_BYTES + 1)
                if not trailer or trailer in (b"\r\n", b"\n"):
                    ended = True
                    break
                if len(trailer) > MAX_CHUNK_LINE_BYTES and not trailer.endswith(b"\n"):
                    raise BadRequestBodyError("chunk trailer line too long")
            if not ended:
                raise BadRequestBodyError("too many chunk trailer lines")
            return bytes(buf)

        if total + chunk_size > max_bytes:
            raise PayloadTooLargeError(f"chunked request body exceeds limit of {max_bytes} bytes")

        remaining = chunk_size
        while remaining > 0:
            piece = rfile.read(min(remaining, 65536))
            if not piece:
                raise BadRequestBodyError("chunked body unexpected EOF inside chunk data")
            buf.extend(piece)
            total += len(piece)
            remaining -= len(piece)
            if total > max_bytes:
                raise PayloadTooLargeError(f"chunked request body exceeds limit of {max_bytes} bytes")

        crlf = rfile.readline(MAX_CHUNK_LINE_BYTES + 1)
        if crlf not in (b"\r\n", b"\n"):
            raise BadRequestBodyError("missing CRLF after chunk payload")


def _is_anthropic_server_tool_definition(tool_obj) -> bool:
    """Anthropic 协议 tools[] 白名单：仅允许无 type 或精确 type == 'custom' 的客户端工具，其余全部视为服务端工具。"""
    if not isinstance(tool_obj, dict):
        return False
    t_type = tool_obj.get("type")
    if t_type is None:
        return False
    if not isinstance(t_type, str):
        return True
    return t_type != "custom"


def _infer_anthropic_server_tool_names(tool_obj) -> set:
    names = set()
    t_name = tool_obj.get("name")
    if isinstance(t_name, str) and t_name.strip():
        names.add(t_name.strip().lower())
    t_type = str(tool_obj.get("type") or "").strip().lower()
    if t_type:
        names.add(t_type)
        base = _TRAILING_DATE_VERSION_RE.sub("", t_type)
        if base:
            names.add(base)
        if t_type.startswith("tool_search_tool_regex"):
            names.add("tool_search_tool_regex")
        elif t_type.startswith("tool_search_tool_bm25"):
            names.add("tool_search_tool_bm25")
    return names


def _copy_cache_control(val):
    return copy.deepcopy(val) if isinstance(val, (dict, list)) else val


def _sanitize_meta_text(val, max_chars: int = 200, strip_quotes: bool = False) -> str:
    """统一元数据净化：仅接受 str，清除控制符与换行、可选替换双引号，并强制经过脱敏与长度截断。"""
    if not isinstance(val, str):
        return ""
    cleaned = re.sub(r"[\x00-\x1f\x7f]+", " ", val).strip()
    if not cleaned:
        return ""
    if strip_quotes:
        cleaned = cleaned.replace('"', "'")
    return redact_sensitive(cleaned, max_chars=max_chars)


def _canonicalize_anthropic_image_block(block, allow_image: bool = True):
    """校验并按需规范化 Anthropic image 块：标准 base64+小写 MIME 零复制放行；多行/无 padding 或大写/带参 MIME 规范回写；其余降级文本。

    返回 (status, replacement)，其中 status 为 "keep" 或 "replace"。
    """
    if not allow_image:
        return "replace", _convert_non_base64_image_block(block, role_disallowed=True)
    if not isinstance(block, dict) or block.get("type") != "image":
        return "replace", _convert_non_base64_image_block(block, role_disallowed=False)
    src = block.get("source")
    if not isinstance(src, dict) or src.get("type") != "base64":
        return "replace", _convert_non_base64_image_block(block, role_disallowed=False)
    raw_mt = src.get("media_type")
    norm_mt = None
    mt_changed = False
    if raw_mt is not None:
        if not isinstance(raw_mt, str):
            return "replace", _convert_non_base64_image_block(block, role_disallowed=False)
        norm_mt = raw_mt.split(";", 1)[0].strip().lower()
        if not norm_mt or norm_mt not in _PASSTHROUGH_IMAGE_MEDIA_TYPES:
            return "replace", _convert_non_base64_image_block(block, role_disallowed=False)
        mt_changed = (raw_mt != norm_mt)
    raw_data = src.get("data")
    if not isinstance(raw_data, str):
        return "replace", _convert_non_base64_image_block(block, role_disallowed=False)
    norm_b64 = _normalize_valid_base64(raw_data)
    if norm_b64 is None:
        return "replace", _convert_non_base64_image_block(block, role_disallowed=False)
    if not mt_changed and raw_data == norm_b64:
        return "keep", block
    new_src = dict(src)
    new_src["data"] = norm_b64
    if raw_mt is not None:
        new_src["media_type"] = norm_mt
    new_blk = dict(block)
    new_blk["source"] = new_src
    return "replace", new_blk


def _convert_non_base64_image_block(block: dict, role_disallowed: bool = False) -> dict:
    src = block.get("source") if isinstance(block, dict) else None
    meta = []
    if isinstance(src, dict):
        stype = _sanitize_meta_text(src.get("type"), max_chars=40).lower()
        if stype:
            meta.append(f"source_type={stype}")
        safe_url = _sanitize_meta_text(src.get("url"), max_chars=240)
        if safe_url:
            meta.append(f"url={safe_url}")
        fid = _sanitize_meta_text(src.get("file_id"), max_chars=128)
        if fid:
            meta.append(f"file_id={fid}")
        mt = _sanitize_meta_text(src.get("media_type"), max_chars=80)
        if mt:
            meta.append(f"media_type={mt}")
    detail = ", ".join(meta) if meta else "invalid image source"
    reason = (
        "Current message role or context does not support image blocks."
        if role_disallowed
        else "Current inference backend only supports valid inline base64 images."
    )
    converted = {
        "type": "text",
        "text": f"[Image omitted: {detail}. {reason}]",
    }
    if isinstance(block, dict) and block.get("cache_control") is not None:
        converted["cache_control"] = _copy_cache_control(block["cache_control"])
    return converted


def _convert_tool_reference_block(block: dict) -> dict:
    tool_name = _sanitize_meta_text(block.get("tool_name"), max_chars=128) or _sanitize_meta_text(block.get("name"), max_chars=128)
    converted = {
        "type": "text",
        "text": f"Tool available: {tool_name}" if tool_name else "Tool available",
    }
    if block.get("cache_control") is not None:
        converted["cache_control"] = _copy_cache_control(block["cache_control"])
    return converted


def _convert_server_tool_use_block(block: dict) -> dict:
    name = _sanitize_meta_text(block.get("name"), max_chars=128)
    name_low = name.lower()
    inp = block.get("input")
    if name_low.startswith("tool_search_tool"):
        query = _sanitize_meta_text(inp.get("query"), max_chars=240) if isinstance(inp, dict) else ""
        text = f"Tool search query: {query}" if query else "Tool search executed"
    else:
        summary_parts = []
        if isinstance(inp, dict):
            for key in ("query", "url", "command", "path", "file_path", "code"):
                safe_val = _sanitize_meta_text(inp.get(key), max_chars=160)
                if safe_val:
                    summary_parts.append(f"{key}={safe_val}")
        label = name or _sanitize_meta_text(block.get("type"), max_chars=64) or "server_tool_use"
        text = f"Server tool call ({label}): {'; '.join(summary_parts)}" if summary_parts else f"Server tool call executed: {label}"
    converted = {"type": "text", "text": text}
    if block.get("cache_control") is not None:
        converted["cache_control"] = _copy_cache_control(block["cache_control"])
    return converted


def _convert_tool_search_tool_result_block(block: dict) -> dict:
    content = block.get("content")
    text = "Tool search completed"
    refs = None
    if isinstance(content, dict):
        if isinstance(content.get("tool_references"), list):
            refs = content["tool_references"]
        elif content.get("type") == "tool_search_tool_result_error":
            err_code = _sanitize_meta_text(content.get("error_code"), max_chars=128)
            text = f"Tool search error: {err_code}" if err_code else "Tool search error"
    elif isinstance(content, list):
        refs = content
    if isinstance(refs, list):
        names = []
        for ref in refs[:50]:
            if isinstance(ref, dict):
                tname = _sanitize_meta_text(ref.get("tool_name"), max_chars=128) or _sanitize_meta_text(ref.get("name"), max_chars=128)
                if tname:
                    names.append(tname)
        if names:
            text = f"Tools available: {', '.join(names)}"
    converted = {"type": "text", "text": text}
    if block.get("cache_control") is not None:
        converted["cache_control"] = _copy_cache_control(block["cache_control"])
    return converted


def _convert_generic_server_tool_result_block(block: dict) -> dict:
    """将 web_search_tool_result / web_fetch_tool_result / code_execution_tool_result / mcp_tool_result 等转为安全 text 块。"""
    btype = _sanitize_meta_text(block.get("type"), max_chars=64) or "server_tool_result"
    content = block.get("content")
    snippets = []

    def _collect_item(obj):
        if isinstance(obj, str):
            safe_s = _sanitize_meta_text(obj, max_chars=240)
            if safe_s:
                snippets.append(safe_s)
        elif isinstance(obj, dict):
            err_code = _sanitize_meta_text(obj.get("error_code"), max_chars=128)
            if err_code:
                snippets.append(f"error={err_code}")
            title = _sanitize_meta_text(obj.get("title"), max_chars=200)
            safe_url = _sanitize_meta_text(obj.get("url"), max_chars=200)
            if title or safe_url:
                snippets.append(f"{title} ({safe_url})".strip() if safe_url else title)
            for k in ("text", "stdout", "stderr", "content"):
                safe_v = _sanitize_meta_text(obj.get(k), max_chars=300)
                if safe_v:
                    snippets.append(safe_v)

    if isinstance(content, list):
        for item in content[:10]:
            _collect_item(item)
    elif content is not None:
        _collect_item(content)

    body = "\n".join(s for s in snippets if s)
    text = f"[{btype}]\n{body}" if body else f"[{btype} completed]"
    converted = {"type": "text", "text": text}
    if block.get("cache_control") is not None:
        converted["cache_control"] = _copy_cache_control(block["cache_control"])
    return converted


def _convert_compaction_block(block: dict) -> dict:
    raw = block.get("content")
    if isinstance(raw, str) and raw.strip():
        text = raw
    else:
        text = "[Conversation summary compacted]"
    converted = {"type": "text", "text": text}
    if block.get("cache_control") is not None:
        converted["cache_control"] = _copy_cache_control(block["cache_control"])
    return converted


def _is_text_document_media_type(media_type: str) -> bool:
    mt = str(media_type or "").split(";", 1)[0].strip().lower()
    if not mt:
        return False
    return (
        mt.startswith("text/")
        or mt in _TEXT_DOCUMENT_MEDIA_TYPES
        or mt.endswith("+json")
        or mt.endswith("+xml")
    )


def _compact_base64(b64_str: str) -> str:
    if not isinstance(b64_str, str):
        return ""
    return re.sub(r"\s+", "", b64_str)


_MAX_DECODED_TEXT_DOC_BYTES = 4 * 1024 * 1024


def _estimate_base64_bytes(b64_str: str, start: int = 0) -> int:
    """零复制估算 base64 解码字节数（支持 start 偏移），避免大附件触发整串拷贝。"""
    if not isinstance(b64_str, str) or start >= len(b64_str):
        return 0
    ws_count = (
        b64_str.count(" ", start)
        + b64_str.count("\n", start)
        + b64_str.count("\r", start)
        + b64_str.count("\t", start)
    )
    effective_len = (len(b64_str) - start) - ws_count
    if effective_len <= 0:
        return 0
    tail_start = max(start, len(b64_str) - 16)
    tail = b64_str[tail_start:].rstrip()
    pad = 2 if tail.endswith("==") else (1 if tail.endswith("=") else 0)
    return max(0, (effective_len * 3) // 4 - pad)


def _format_byte_size(nbytes: int) -> str:
    if nbytes < 1024:
        return f"{nbytes} B"
    if nbytes < 1024 * 1024:
        return f"{nbytes / 1024.0:.1f} KB"
    return f"{nbytes / (1024.0 * 1024.0):.1f} MB"


def _normalize_valid_base64(b64_str: str):
    """校验非空 base64 并返回补齐 '=' 后的标准串；非法或解码为空字节时返回 None。"""
    compact = _compact_base64(b64_str)
    if not compact or len(compact) % 4 == 1 or not _BASE64_CHAR_RE.fullmatch(compact):
        return None
    padded = compact + ("=" * ((-len(compact)) % 4))
    try:
        raw = base64.b64decode(padded.encode("ascii"), validate=True)
    except (binascii.Error, ValueError, UnicodeEncodeError):
        return None
    if not raw:
        return None
    return padded


def _decode_base64_text(b64_str: str, start: int = 0):
    """安全解码文本类 base64 文档；超上限、非法字符、含 NUL 或非合法 UTF-8 二进制时返回 None。"""
    approx = _estimate_base64_bytes(b64_str, start=start)
    if approx > _MAX_DECODED_TEXT_DOC_BYTES:
        return None
    slice_str = b64_str[start:] if start else b64_str
    compact = _compact_base64(slice_str)
    if not compact:
        return ""
    if len(compact) % 4 == 1 or not _BASE64_CHAR_RE.fullmatch(compact):
        return None
    padded = compact + ("=" * ((-len(compact)) % 4))
    try:
        raw = base64.b64decode(padded.encode("ascii"), validate=True)
    except (binascii.Error, ValueError, UnicodeEncodeError):
        return None
    if b"\x00" in raw or len(raw) > _MAX_DECODED_TEXT_DOC_BYTES:
        return None
    try:
        return raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        return None


def _attach_cache_control_to_last(blocks: list, cache_control) -> list:
    if cache_control is not None and blocks and isinstance(blocks[-1], dict):
        blocks[-1]["cache_control"] = _copy_cache_control(cache_control)
    return blocks


def _format_document_header(title: str, context: str) -> str:
    parts = []
    if title:
        parts.append(f"[Document: {title}]")
    if context:
        parts.append(f"[Context: {context}]")
    return "\n".join(parts)


def _convert_search_result_block(block: dict) -> dict:
    title = _sanitize_meta_text(block.get("title"), max_chars=200)
    source_str = _sanitize_meta_text(block.get("source"), max_chars=240)
    header = ""
    if title and source_str:
        header = f"[Search Result: {title} ({source_str})]"
    elif title:
        header = f"[Search Result: {title}]"
    elif source_str:
        header = f"[Search Result: {source_str}]"

    snippets = []
    raw_content = block.get("content")
    if isinstance(raw_content, str):
        if raw_content:
            snippets.append(raw_content)
    elif isinstance(raw_content, list):
        for item in raw_content:
            if isinstance(item, str) and item:
                snippets.append(item)
            elif isinstance(item, dict) and isinstance(item.get("text"), str) and item["text"]:
                snippets.append(item["text"])

    body = "\n".join(snippets).strip()
    if header and body:
        text = f"{header}\n{body}"
    elif body:
        text = body
    elif header:
        text = header
    else:
        text = "[Empty search result]"

    converted = {"type": "text", "text": text}
    if block.get("cache_control") is not None:
        converted["cache_control"] = _copy_cache_control(block["cache_control"])
    return converted


def _convert_unsupported_block(block: dict, context_label: str = "content", text_type: str = "text") -> dict:
    """将白名单外的未知内容块安全降级为 text（绝不泄露大段 base64 或敏感凭据）。"""
    raw_type = block.get("type")
    if isinstance(raw_type, str):
        btype = _sanitize_meta_text(raw_type, max_chars=64) or "unknown"
    elif raw_type is not None:
        btype = type(raw_type).__name__
    else:
        btype = "unknown"
    raw_text = block.get("text")
    if isinstance(raw_text, str) and raw_text.strip():
        text = raw_text
    else:
        meta_parts = []
        for key in ("title", "name", "tool_name", "media_type", "url", "file_id", "filename", "error_code"):
            safe_val = _sanitize_meta_text(block.get(key), max_chars=200)
            if safe_val:
                meta_parts.append(f"{key}={safe_val}")
        suffix = f" ({', '.join(meta_parts)})" if meta_parts else ""
        text = f"[Unsupported {context_label} block '{btype}' omitted{suffix}]"
    converted = {"type": text_type, "text": text}
    if text_type == "text" and block.get("cache_control") is not None:
        converted["cache_control"] = _copy_cache_control(block["cache_control"])
    return converted


def _convert_document_block(block: dict, allow_image: bool = True, _depth: int = 0) -> list:
    """将 Anthropic document 块按 source 类型无损/安全降级为 NInfer 白名单内 text/image(base64) 块列表。"""
    title = _sanitize_meta_text(block.get("title"), max_chars=200, strip_quotes=True)
    context = _sanitize_meta_text(block.get("context"), max_chars=500)
    cache_control = block.get("cache_control")
    header = _format_document_header(title, context)
    source = block.get("source")

    def _text_result(text: str) -> list:
        return _attach_cache_control_to_last([{"type": "text", "text": text}], cache_control)

    if isinstance(source, dict):
        stype = _sanitize_meta_text(source.get("type"), max_chars=64).lower()

        if stype == "text":
            data = source.get("data")
            body = data if isinstance(data, str) else ""
            if header and body:
                return _text_result(f"{header}\n{body}")
            if body:
                return _text_result(body)
            if header:
                return _text_result(header)
            return _text_result("[Empty text document]")

        if stype == "content":
            src_content = source.get("content")
            if isinstance(src_content, str):
                if header and src_content:
                    return _text_result(f"{header}\n{src_content}")
                return _text_result(src_content or header or "[Empty document]")
            if isinstance(src_content, list):
                out_blocks = []
                pending_inner_cc = None
                for item in src_content:
                    if isinstance(item, str):
                        if item.strip():
                            out_blocks.append({"type": "text", "text": item})
                    elif isinstance(item, dict):
                        itype = item.get("type")
                        if itype == "text":
                            txt_val = item.get("text")
                            txt_str = txt_val if isinstance(txt_val, str) else ""
                            if not txt_str.strip():
                                if item.get("cache_control") is not None:
                                    pending_inner_cc = item["cache_control"]
                                continue
                            tb = {"type": "text", "text": txt_str}
                            if cache_control is None and item.get("cache_control") is not None:
                                tb["cache_control"] = _copy_cache_control(item["cache_control"])
                            out_blocks.append(tb)
                        elif itype == "image":
                            st_img, rep_img = _canonicalize_anthropic_image_block(item, allow_image=allow_image)
                            blk_img = copy.deepcopy(item) if st_img == "keep" else rep_img
                            if cache_control is not None and isinstance(blk_img, dict):
                                blk_img.pop("cache_control", None)
                            out_blocks.append(blk_img)
                        elif itype == "document" and _depth < 4:
                            sub_blks = _convert_document_block(item, allow_image=allow_image, _depth=_depth + 1)
                            if cache_control is not None:
                                for sb in sub_blks:
                                    if isinstance(sb, dict):
                                        sb.pop("cache_control", None)
                            out_blocks.extend(sub_blks)
                        elif itype == "search_result":
                            sb = _convert_search_result_block(item)
                            if cache_control is not None:
                                sb.pop("cache_control", None)
                            out_blocks.append(sb)
                        elif itype == "tool_reference":
                            sb = _convert_tool_reference_block(item)
                            if cache_control is not None:
                                sb.pop("cache_control", None)
                            out_blocks.append(sb)
                        else:
                            sb = _convert_unsupported_block(item, context_label="document")
                            if cache_control is not None:
                                sb.pop("cache_control", None)
                            out_blocks.append(sb)
                if header:
                    if out_blocks and out_blocks[0].get("type") == "text":
                        existing = out_blocks[0].get("text") or ""
                        out_blocks[0]["text"] = f"{header}\n{existing}" if existing else header
                    else:
                        out_blocks.insert(0, {"type": "text", "text": header})
                if not out_blocks:
                    out_blocks = [{"type": "text", "text": "[Empty document]"}]
                effective_cc = cache_control if cache_control is not None else pending_inner_cc
                return _attach_cache_control_to_last(out_blocks, effective_cc)

        if stype == "base64":
            raw_mt = _sanitize_meta_text(source.get("media_type"), max_chars=120)
            mt = raw_mt.split(";", 1)[0].strip().lower()
            raw_b64 = source.get("data")

            if _is_text_document_media_type(mt) and isinstance(raw_b64, str):
                decoded_text = _decode_base64_text(raw_b64)
                if decoded_text is not None:
                    if header and decoded_text:
                        return _text_result(f"{header}\n{decoded_text}")
                    return _text_result(decoded_text or header or "[Empty text document]")

            if allow_image and mt in _PASSTHROUGH_IMAGE_MEDIA_TYPES and isinstance(raw_b64, str):
                normalized_b64 = _normalize_valid_base64(raw_b64)
                if normalized_b64 is not None:
                    img_blk = {
                        "type": "image",
                        "source": {
                            "type": "base64",
                            "media_type": mt,
                            "data": normalized_b64,
                        },
                    }
                    blocks = [{"type": "text", "text": header}, img_blk] if header else [img_blk]
                    return _attach_cache_control_to_last(blocks, cache_control)

            meta = []
            if title:
                meta.append(f'title="{title}"')
            meta.append(f"media_type={mt or 'application/octet-stream'}")
            approx_bytes = _estimate_base64_bytes(raw_b64) if isinstance(raw_b64, str) else 0
            if approx_bytes > 0:
                meta.append(f"size={_format_byte_size(approx_bytes)}")
            notice = (
                f"[Document omitted: {', '.join(meta)}. "
                "Current inference backend does not support native document content blocks; "
                "extract text or render pages to images locally if you need to inspect its contents.]"
            )
            if context:
                notice = f"{notice}\n[Context: {context}]"
            return _text_result(notice)

        if stype == "url":
            safe_url = _sanitize_meta_text(source.get("url"), max_chars=240)
            mt = _sanitize_meta_text(source.get("media_type"), max_chars=120)
            meta = []
            if title:
                meta.append(f'title="{title}"')
            if safe_url:
                meta.append(f"url={safe_url}")
            if mt:
                meta.append(f"media_type={mt}")
            notice = (
                f"[Document reference omitted: {', '.join(meta) if meta else 'url'}. "
                "Current inference backend does not support native document URL blocks.]"
            )
            if context:
                notice = f"{notice}\n[Context: {context}]"
            return _text_result(notice)

        if stype == "file":
            file_id = _sanitize_meta_text(source.get("file_id"), max_chars=128)
            meta = []
            if title:
                meta.append(f'title="{title}"')
            if file_id:
                meta.append(f"file_id={file_id}")
            notice = (
                f"[Document reference omitted: {', '.join(meta) if meta else 'file'}. "
                "Current inference backend does not support native file document blocks.]"
            )
            if context:
                notice = f"{notice}\n[Context: {context}]"
            return _text_result(notice)

        fallback_meta = []
        if title:
            fallback_meta.append(f'title="{title}"')
        if stype:
            fallback_meta.append(f"source_type={stype}")
        notice = (
            f"[Document omitted: {', '.join(fallback_meta) if fallback_meta else 'unknown source'}. "
            "Current inference backend does not support native document content blocks.]"
        )
        if context:
            notice = f"{notice}\n[Context: {context}]"
        return _text_result(notice)

    raw_text = block.get("text")
    if isinstance(raw_text, str) and raw_text:
        return _text_result(f"{header}\n{raw_text}" if header else raw_text)
    meta = f'title="{title}"' if title else "missing source"
    notice = f"[Document omitted: {meta}. Current inference backend does not support native document content blocks.]"
    if context:
        notice = f"{notice}\n[Context: {context}]"
    return _text_result(notice)


def _convert_anthropic_non_whitelist_block(block: dict, allow_image: bool = True, context_label: str = "content") -> list:
    """将 Anthropic 白名单外的单个块转换为 1 个或多个白名单块（text / base64 image）。"""
    btype = block.get("type")
    if not isinstance(btype, str):
        return [_convert_unsupported_block(block, context_label=context_label)]
    if btype == "tool_reference":
        return [_convert_tool_reference_block(block)]
    if btype in ("server_tool_use", "mcp_tool_use"):
        return [_convert_server_tool_use_block(block)]
    if btype == "tool_search_tool_result":
        return [_convert_tool_search_tool_result_block(block)]
    if btype.endswith("_tool_result") and btype != "tool_result":
        return [_convert_generic_server_tool_result_block(block)]
    if btype == "document":
        return _convert_document_block(block, allow_image=allow_image)
    if btype == "search_result":
        return [_convert_search_result_block(block)]
    if btype == "compaction":
        return [_convert_compaction_block(block)]
    if btype == "image":
        return [_convert_non_base64_image_block(block, role_disallowed=not allow_image)]
    return [_convert_unsupported_block(block, context_label=context_label)]


def _convert_non_dict_content_item(item, text_type: str = "text"):
    """将内容数组中的非 dict 项（裸字符串/标量/None）规约为白名单文本块；None 返回 None 表示剔除。"""
    if item is None:
        return None
    if isinstance(item, str):
        return {"type": text_type, "text": item}
    return {"type": text_type, "text": redact_sensitive(str(item), max_chars=400)}


def _sanitize_anthropic_system(system):
    """Anthropic system 白名单：str 零复制放行；dict/非 list 标量与 list 内非 text 项按需规约；全 None 列表返回 None 表示剔除。"""
    if system is None or isinstance(system, str):
        return system, False
    if isinstance(system, dict):
        seq = [system]
        was_non_list = True
    elif isinstance(system, list):
        seq = system
        was_non_list = False
    else:
        return redact_sensitive(str(system), max_chars=2000), True

    out_sys = [] if was_non_list else None
    for idx, block in enumerate(seq):
        if isinstance(block, dict) and block.get("type") == "text":
            if out_sys is not None:
                out_sys.append(block)
        else:
            if out_sys is None:
                out_sys = list(seq[:idx])
            if isinstance(block, dict):
                out_sys.extend(_convert_anthropic_non_whitelist_block(block, allow_image=False, context_label="system"))
            else:
                conv = _convert_non_dict_content_item(block, text_type="text")
                if conv is not None:
                    out_sys.append(conv)
    if out_sys is None:
        return system, False
    if seq and not out_sys:
        return None, True
    return out_sys, True


def _sanitize_anthropic_tool_result_sublist(sub_list: list, allow_image: bool = True):
    new_sub = None
    for s_idx, sub in enumerate(sub_list):
        if isinstance(sub, dict):
            stype = sub.get("type")
            if stype == "text":
                if new_sub is not None:
                    new_sub.append(sub)
                continue
            if stype == "image":
                st_img, rep_img = _canonicalize_anthropic_image_block(sub, allow_image=allow_image)
                if st_img == "keep":
                    if new_sub is not None:
                        new_sub.append(sub)
                    continue
                if new_sub is None:
                    new_sub = list(sub_list[:s_idx])
                new_sub.append(rep_img)
                continue
            if new_sub is None:
                new_sub = list(sub_list[:s_idx])
            new_sub.extend(
                _convert_anthropic_non_whitelist_block(
                    sub, allow_image=allow_image, context_label="tool_result content"
                )
            )
        else:
            if new_sub is None:
                new_sub = list(sub_list[:s_idx])
            conv = _convert_non_dict_content_item(sub, text_type="text")
            if conv is not None:
                new_sub.append(conv)
    if new_sub is None:
        return sub_list, False
    if sub_list and not new_sub:
        new_sub = [{"type": "text", "text": "[Empty tool result]"}]
    return new_sub, True


def _sanitize_anthropic_content_blocks(content: list, allow_image: bool = True):
    new_content = None
    for b_idx, block in enumerate(content):
        if not isinstance(block, dict):
            if new_content is None:
                new_content = list(content[:b_idx])
            conv = _convert_non_dict_content_item(block, text_type="text")
            if conv is not None:
                new_content.append(conv)
            continue
        btype = block.get("type")
        replacements = None

        if isinstance(btype, str) and btype in _ANTHROPIC_ALLOWED_TOP_TEXT_LIKE_TYPES:
            pass
        elif btype == "image":
            st_img, rep_img = _canonicalize_anthropic_image_block(block, allow_image=allow_image)
            if st_img != "keep":
                replacements = [rep_img]
        elif btype == "tool_result":
            sub_val = block.get("content")
            if isinstance(sub_val, list):
                new_sub, sub_changed = _sanitize_anthropic_tool_result_sublist(sub_val, allow_image=allow_image)
                if sub_changed:
                    rep = dict(block)
                    rep["content"] = new_sub
                    replacements = [rep]
            elif isinstance(sub_val, dict):
                new_sub, _ = _sanitize_anthropic_tool_result_sublist([sub_val], allow_image=allow_image)
                rep = dict(block)
                rep["content"] = new_sub
                replacements = [rep]
            elif sub_val is not None and not isinstance(sub_val, str):
                rep = dict(block)
                rep["content"] = redact_sensitive(str(sub_val), max_chars=400)
                replacements = [rep]
        else:
            replacements = _convert_anthropic_non_whitelist_block(
                block, allow_image=allow_image, context_label="message content"
            )

        if replacements is not None:
            if new_content is None:
                new_content = list(content[:b_idx])
            new_content.extend(replacements)
        elif new_content is not None:
            new_content.append(block)

    if new_content is None:
        return content, False
    if content and not new_content:
        new_content = [{"type": "text", "text": "[Empty message]"}]
    return new_content, True


def _sanitize_incompatible_blocks_in_messages(messages):
    """Anthropic messages[] 严格白名单规约：命中白名单返回原对象零改动（100% 保护 prefix_reuse）。"""
    if not isinstance(messages, list):
        return messages, False

    out_messages = None
    for m_idx, msg in enumerate(messages):
        if not isinstance(msg, dict):
            if out_messages is None:
                out_messages = list(messages[:m_idx])
            continue
        content = msg.get("content")
        role = str(msg.get("role") or "user").strip().lower()
        allow_image = (role == "user")

        if isinstance(content, str) or content is None:
            if out_messages is not None:
                out_messages.append(msg)
            continue
        if isinstance(content, dict):
            new_content, _ = _sanitize_anthropic_content_blocks([content], allow_image=allow_image)
            if out_messages is None:
                out_messages = list(messages[:m_idx])
            new_msg = dict(msg)
            new_msg["content"] = new_content
            out_messages.append(new_msg)
            continue
        if not isinstance(content, list):
            if out_messages is None:
                out_messages = list(messages[:m_idx])
            new_msg = dict(msg)
            new_msg["content"] = redact_sensitive(str(content), max_chars=400)
            out_messages.append(new_msg)
            continue

        new_content, changed = _sanitize_anthropic_content_blocks(content, allow_image=allow_image)
        if changed:
            if out_messages is None:
                out_messages = list(messages[:m_idx])
            new_msg = dict(msg)
            new_msg["content"] = new_content
            out_messages.append(new_msg)
        elif out_messages is not None:
            out_messages.append(msg)

    if out_messages is None:
        return messages, False
    return out_messages, True


def sanitize_messages_payload(payload: dict) -> dict:
    """对 POST /v1/messages* 执行严格白名单规约。

    硬约束：常规白名单请求绝不修改 messages/system/tools 并直接返回原 payload 引用，100% 保护 prefix_reuse；
    仅当出现 NInfer 不支持的块/服务端工具/参数冲突时才按需浅复制降级。
    """
    if not isinstance(payload, dict):
        return payload

    cleaned = None

    def _ensure_cleaned() -> dict:
        nonlocal cleaned
        if cleaned is None:
            cleaned = dict(payload)
        return cleaned

    orig_model = payload.get("model")
    if isinstance(orig_model, str):
        new_model = strip_model_context_suffix(orig_model)
        if new_model != orig_model:
            _ensure_cleaned()["model"] = new_model

    tools = payload.get("tools")
    has_tools_field = isinstance(tools, list)
    kept_tools = []
    removed_tool_names = set()
    if has_tools_field:
        new_tools = []
        tools_changed = False
        dropped_cache_control = None
        for item in tools:
            if not isinstance(item, dict):
                tools_changed = True
                continue
            if _is_anthropic_server_tool_definition(item):
                removed_tool_names.update(_infer_anthropic_server_tool_names(item))
                if item.get("cache_control") is not None:
                    dropped_cache_control = item["cache_control"]
                tools_changed = True
                continue
            raw_tname = item.get("name")
            if not (isinstance(raw_tname, str) and raw_tname.strip()):
                if item.get("cache_control") is not None:
                    dropped_cache_control = item["cache_control"]
                tools_changed = True
                continue
            if "defer_loading" in item:
                new_item = {k: v for k, v in item.items() if k != "defer_loading"}
                new_tools.append(new_item)
                tools_changed = True
            else:
                new_tools.append(item)

        if (
            dropped_cache_control is not None
            and new_tools
            and isinstance(new_tools[-1], dict)
            and new_tools[-1].get("cache_control") is None
        ):
            last_tool = dict(new_tools[-1])
            last_tool["cache_control"] = _copy_cache_control(dropped_cache_control)
            new_tools[-1] = last_tool

        kept_tools = new_tools
        if tools_changed:
            _ensure_cleaned()["tools"] = new_tools

    orig_tc = payload.get("tool_choice")
    if orig_tc is not None:
        kept_canonical_by_low = {}
        for t in kept_tools:
            if isinstance(t, dict) and isinstance(t.get("name"), str) and t["name"].strip():
                kept_canonical_by_low.setdefault(t["name"].strip().lower(), t["name"])
        if not isinstance(orig_tc, dict):
            _ensure_cleaned().pop("tool_choice", None)
        else:
            tc_type = orig_tc.get("type")
            is_valid_tc_type = isinstance(tc_type, str) and tc_type in _ANTHROPIC_ALLOWED_TOOL_CHOICE_TYPES
            if has_tools_field and not kept_tools:
                if tc_type != "none":
                    _ensure_cleaned().pop("tool_choice", None)
            elif not is_valid_tc_type:
                tc_fixed = {k: v for k, v in orig_tc.items() if k not in ("type", "name")}
                tc_fixed["type"] = "auto"
                _ensure_cleaned()["tool_choice"] = tc_fixed
            elif tc_type == "tool":
                raw_name = orig_tc.get("name")
                tc_name_low = raw_name.strip().lower() if isinstance(raw_name, str) else ""
                canonical = kept_canonical_by_low.get(tc_name_low) if tc_name_low else None
                if has_tools_field:
                    if canonical is not None:
                        if raw_name != canonical:
                            tc_fixed = dict(orig_tc)
                            tc_fixed["name"] = canonical
                            _ensure_cleaned()["tool_choice"] = tc_fixed
                    else:
                        tc_fixed = dict(orig_tc)
                        tc_fixed["type"] = "auto"
                        tc_fixed.pop("name", None)
                        _ensure_cleaned()["tool_choice"] = tc_fixed
                else:
                    if not tc_name_low or tc_name_low in removed_tool_names:
                        tc_fixed = dict(orig_tc)
                        tc_fixed["type"] = "auto"
                        tc_fixed.pop("name", None)
                        _ensure_cleaned()["tool_choice"] = tc_fixed

    sanitized_sys, sys_changed = _sanitize_anthropic_system(payload.get("system"))
    if sys_changed:
        if sanitized_sys is None:
            _ensure_cleaned().pop("system", None)
        else:
            _ensure_cleaned()["system"] = sanitized_sys

    sanitized_msgs, msgs_changed = _sanitize_incompatible_blocks_in_messages(payload.get("messages"))
    if msgs_changed:
        _ensure_cleaned()["messages"] = sanitized_msgs

    has_thinking = (
        ("thinking" in payload and payload["thinking"] is not None)
        or ("enable_thinking" in payload and payload["enable_thinking"] is not None)
    )
    output_cfg = payload.get("output_config")
    if has_thinking and isinstance(output_cfg, dict) and "effort" in output_cfg:
        new_cfg = {k: v for k, v in output_cfg.items() if k != "effort"}
        if new_cfg:
            _ensure_cleaned()["output_config"] = new_cfg
        else:
            _ensure_cleaned().pop("output_config", None)

    return payload if cleaned is None else cleaned


def _infer_media_type_from_filename(filename: str) -> str:
    fn = str(filename or "").strip().lower()
    if not fn or "." not in fn:
        return ""
    ext = "." + fn.rsplit(".", 1)[-1]
    if ext in _IMAGE_EXT_TO_MEDIA_TYPE:
        return _IMAGE_EXT_TO_MEDIA_TYPE[ext]
    if ext == ".pdf":
        return "application/pdf"
    if ext == ".json":
        return "application/json"
    if ext in _TEXT_FILE_EXTENSIONS:
        return "text/plain"
    return ""


def _parse_data_uri_prefix(raw_fd: str):
    """仅扫描前 256 字符零拷贝解析 data:[<mime>][;base64], 头，返回 (media_type, is_base64, payload_offset, content_start)。"""
    n = len(raw_fd)
    head = raw_fd[:256]
    content_start = 0
    while content_start < len(head) and head[content_start].isspace():
        content_start += 1
    if content_start >= n:
        return "", False, n, n
    if head[content_start : content_start + 5].lower() != "data:":
        return "", True, content_start, content_start
    comma_idx = head.find(",", content_start + 5)
    if comma_idx < 0:
        return "", True, content_start, content_start
    header_meta = head[content_start + 5 : comma_idx]
    tokens = [t.strip() for t in header_meta.split(";") if t.strip()]
    is_b64 = any(t.lower() == "base64" for t in tokens)
    mt = ""
    if tokens and "/" in tokens[0]:
        mt = _sanitize_meta_text(tokens[0], max_chars=120, strip_quotes=True).split(";", 1)[0].strip().lower()
    elif not tokens or "=" in tokens[0] or tokens[0].lower() == "base64":
        mt = "text/plain"
    return mt, is_b64, comma_idx + 1, content_start


def _convert_openai_file_part(file_obj: dict, text_type: str = "text", image_mode: str = "chat", allow_image: bool = True) -> dict:
    """将 OpenAI file / input_file 块安全规约为白名单 text 或图片块（零复制估算大附件体积、兼容非 base64 data URI）。"""
    raw_fn = file_obj.get("filename")
    if isinstance(raw_fn, str):
        raw_fn = raw_fn.replace("\\", "/").rsplit("/", 1)[-1]
    filename = _sanitize_meta_text(raw_fn, max_chars=200, strip_quotes=True)
    file_id = _sanitize_meta_text(file_obj.get("file_id"), max_chars=128)
    safe_file_url = _sanitize_meta_text(file_obj.get("file_url"), max_chars=240)
    file_data = file_obj.get("file_data")

    if isinstance(file_data, str) and file_data:
        mt, is_b64, payload_offset, content_start = _parse_data_uri_prefix(file_data)
        if content_start < len(file_data):
            if not mt:
                mt = _infer_media_type_from_filename(filename)

            if _is_text_document_media_type(mt):
                decoded = None
                if is_b64:
                    decoded = _decode_base64_text(file_data, start=payload_offset)
                else:
                    if len(file_data) - payload_offset <= _MAX_DECODED_TEXT_DOC_BYTES:
                        raw_bytes = urllib.parse.unquote_to_bytes(file_data[payload_offset:].rstrip())
                        if b"\x00" not in raw_bytes and len(raw_bytes) <= _MAX_DECODED_TEXT_DOC_BYTES:
                            try:
                                decoded = raw_bytes.decode("utf-8-sig")
                            except UnicodeDecodeError:
                                decoded = None
                if decoded is not None:
                    prefix = f"[File: {filename}]\n" if filename else ""
                    return {"type": text_type, "text": (prefix + decoded) if decoded else (prefix.strip() or "[Empty text file]")}

            if allow_image and is_b64 and mt in _PASSTHROUGH_IMAGE_MEDIA_TYPES:
                normalized = _normalize_valid_base64(file_data[payload_offset:] if payload_offset else file_data)
                if normalized is not None:
                    data_uri = f"data:{mt};base64,{normalized}"
                    if image_mode == "responses":
                        return {"type": "input_image", "image_url": data_uri}
                    return {"type": "image_url", "image_url": {"url": data_uri}}

            meta = []
            if filename:
                meta.append(f'filename="{filename}"')
            meta.append(f"media_type={mt or 'application/octet-stream'}")
            approx_bytes = (
                _estimate_base64_bytes(file_data, start=payload_offset)
                if is_b64
                else max(0, len(file_data) - payload_offset)
            )
            if approx_bytes > 0:
                meta.append(f"size={_format_byte_size(approx_bytes)}")
            return {
                "type": text_type,
                "text": (
                    f"[File omitted: {', '.join(meta)}. "
                    "Current inference backend does not support native file content blocks; "
                    "extract text or render pages to images locally if you need to inspect its contents.]"
                ),
            }

    meta = []
    if filename:
        meta.append(f'filename="{filename}"')
    if file_id:
        meta.append(f"file_id={file_id}")
    if safe_file_url:
        meta.append(f"file_url={safe_file_url}")
    return {
        "type": text_type,
        "text": (
            f"[File reference omitted: {', '.join(meta) if meta else 'file'}. "
            "Current inference backend does not support native file content blocks.]"
        ),
    }


def _convert_openai_audio_part(part: dict, text_type: str = "text") -> dict:
    audio_obj = part.get("input_audio") if isinstance(part.get("input_audio"), dict) else part
    fmt = _sanitize_meta_text(audio_obj.get("format"), max_chars=40)
    data = audio_obj.get("data")
    meta = []
    if fmt:
        meta.append(f"format={fmt}")
    approx_bytes = _estimate_base64_bytes(data) if isinstance(data, str) else 0
    if approx_bytes > 0:
        meta.append(f"size={_format_byte_size(approx_bytes)}")
    return {
        "type": text_type,
        "text": f"[Audio omitted: {', '.join(meta) if meta else 'input_audio'}. Current inference backend does not support native audio input blocks.]",
    }


def _extract_openai_tool_canonical_name(tool_obj: dict) -> str:
    """提取 OpenAI function 工具或 tool_choice 中的原始规范名称（保大小写）。"""
    if isinstance(tool_obj.get("name"), str) and tool_obj["name"].strip():
        return tool_obj["name"]
    fn = tool_obj.get("function")
    if isinstance(fn, dict) and isinstance(fn.get("name"), str) and fn["name"].strip():
        return fn["name"]
    return ""


def _sanitize_openai_tools_and_choice(payload: dict, is_responses: bool = False):
    """OpenAI tools[] 与 tool_choice 独立严格白名单：仅保留带合法名称的 function 客户端工具并规范化 tool_choice。"""
    tools = payload.get("tools")
    new_tools = None
    tools_changed = False
    removed_names = set()
    kept_tools = []

    if isinstance(tools, list):
        new_tools = []
        for item in tools:
            if not isinstance(item, dict):
                tools_changed = True
                continue
            t_type = item.get("type")
            raw_canon = _extract_openai_tool_canonical_name(item)
            if t_type == "function" and raw_canon:
                new_tools.append(item)
                kept_tools.append(item)
                continue
            if t_type is None and isinstance(item.get("function"), dict) and raw_canon:
                norm_item = dict(item)
                norm_item["type"] = "function"
                new_tools.append(norm_item)
                kept_tools.append(norm_item)
                tools_changed = True
                continue
            tools_changed = True
            if isinstance(t_type, str) and t_type.strip():
                t_low = t_type.strip().lower()
                removed_names.add(t_low)
                base = _TRAILING_DATE_VERSION_RE.sub("", t_low)
                if base:
                    removed_names.add(base)
            if raw_canon:
                removed_names.add(raw_canon.strip().lower())

    tc = payload.get("tool_choice")
    tc_changed = False
    new_tc = tc
    if tc is not None:
        has_tools_field = isinstance(tools, list)
        kept_canonical_by_low = {}
        for t in kept_tools:
            cn = _extract_openai_tool_canonical_name(t)
            if cn:
                kept_canonical_by_low.setdefault(cn.strip().lower(), cn)
        fallback_tc = "auto" if (kept_tools or not has_tools_field) else None

        if isinstance(tc, dict):
            tc_raw_type = tc.get("type")
            tc_type_low = tc_raw_type.strip().lower() if isinstance(tc_raw_type, str) else ""
            if tc_type_low == "none":
                new_tc = "none"
                tc_changed = True
            elif has_tools_field and not kept_tools:
                new_tc = None
                tc_changed = True
            elif tc_type_low != "function":
                new_tc = fallback_tc
                tc_changed = True
            else:
                raw_target = _extract_openai_tool_canonical_name(tc)
                target_low = raw_target.strip().lower() if raw_target else ""
                canonical = kept_canonical_by_low.get(target_low) if target_low else None
                if has_tools_field:
                    valid_target = canonical
                else:
                    valid_target = raw_target if (target_low and target_low not in removed_names) else None

                if not valid_target:
                    new_tc = fallback_tc
                    tc_changed = True
                else:
                    if is_responses:
                        expected_tc = {"type": "function", "name": valid_target}
                        if tc_raw_type != "function" or tc.get("name") != valid_target or "function" in tc:
                            new_tc = expected_tc
                            tc_changed = True
                    else:
                        fn_obj = tc.get("function")
                        if (
                            tc_raw_type != "function"
                            or not isinstance(fn_obj, dict)
                            or fn_obj.get("name") != valid_target
                            or "name" in tc
                        ):
                            new_tc = {"type": "function", "function": {"name": valid_target}}
                            tc_changed = True
        elif isinstance(tc, str):
            tc_low = tc.strip().lower()
            if has_tools_field and not kept_tools:
                if tc == "none":
                    pass
                elif tc_low == "none":
                    new_tc = "none"
                    tc_changed = True
                else:
                    new_tc = None
                    tc_changed = True
            elif tc in _OPENAI_ALLOWED_STR_TOOL_CHOICES:
                pass
            elif tc_low in _OPENAI_ALLOWED_STR_TOOL_CHOICES:
                new_tc = tc_low
                tc_changed = True
            else:
                new_tc = fallback_tc
                tc_changed = True
        else:
            new_tc = fallback_tc
            tc_changed = True

    return (new_tools if tools_changed else None), new_tc, tools_changed, tc_changed


def _is_allowed_openai_chat_image_part(part: dict) -> bool:
    img = part.get("image_url")
    if isinstance(img, str):
        return bool(img.strip())
    if isinstance(img, dict):
        u = img.get("url")
        return isinstance(u, str) and bool(u.strip())
    return False


def _extract_refusal_text(part: dict) -> str:
    for key in ("refusal", "text"):
        val = part.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return "[Refusal]"


def _sanitize_openai_chat_content_parts(content: list, allow_image: bool = True):
    new_content = None
    for p_idx, part in enumerate(content):
        if not isinstance(part, dict):
            if new_content is None:
                new_content = list(content[:p_idx])
            conv = _convert_non_dict_content_item(part, text_type="text")
            if conv is not None:
                new_content.append(conv)
            continue
        ptype = part.get("type")
        replacement = None
        if ptype == "text":
            pass
        elif ptype == "image_url":
            if not (allow_image and _is_allowed_openai_chat_image_part(part)):
                reason = (
                    "Current message role does not support image_url blocks."
                    if not allow_image
                    else "Invalid or empty image_url block omitted."
                )
                replacement = {"type": "text", "text": f"[Image omitted: {reason}]"}
        elif ptype == "file":
            f_obj = part.get("file") if isinstance(part.get("file"), dict) else part
            replacement = _convert_openai_file_part(
                f_obj, text_type="text", image_mode="chat", allow_image=allow_image
            )
        elif ptype == "input_audio":
            replacement = _convert_openai_audio_part(part, text_type="text")
        elif ptype == "refusal":
            replacement = {"type": "text", "text": _extract_refusal_text(part)}
        else:
            replacement = _convert_unsupported_block(part, context_label="chat content", text_type="text")

        if replacement is not None:
            if new_content is None:
                new_content = list(content[:p_idx])
            new_content.append(replacement)
        elif new_content is not None:
            new_content.append(part)

    if new_content is None:
        return content, False
    if content and not new_content:
        new_content = [{"type": "text", "text": "[Empty message]"}]
    return new_content, True


def _sanitize_openai_chat_messages(messages):
    """OpenAI /v1/chat/completions messages[] 白名单：user 放行 text 与合法 image_url，其他角色仅放行 text。"""
    if not isinstance(messages, list):
        return messages, False

    out_messages = None
    for m_idx, msg in enumerate(messages):
        if not isinstance(msg, dict):
            if out_messages is None:
                out_messages = list(messages[:m_idx])
            continue
        content = msg.get("content")
        role = str(msg.get("role") or "user").strip().lower()
        allow_image = (role == "user")

        if content is None or isinstance(content, str):
            if out_messages is not None:
                out_messages.append(msg)
            continue
        if isinstance(content, dict):
            new_content, _ = _sanitize_openai_chat_content_parts([content], allow_image=allow_image)
            if out_messages is None:
                out_messages = list(messages[:m_idx])
            new_msg = dict(msg)
            new_msg["content"] = new_content
            out_messages.append(new_msg)
            continue
        if not isinstance(content, list):
            if out_messages is None:
                out_messages = list(messages[:m_idx])
            new_msg = dict(msg)
            new_msg["content"] = redact_sensitive(str(content), max_chars=400)
            out_messages.append(new_msg)
            continue

        new_content, changed = _sanitize_openai_chat_content_parts(content, allow_image=allow_image)
        if changed:
            if out_messages is None:
                out_messages = list(messages[:m_idx])
            new_msg = dict(msg)
            new_msg["content"] = new_content
            out_messages.append(new_msg)
        elif out_messages is not None:
            out_messages.append(msg)

    if out_messages is None:
        return messages, False
    return out_messages, True


def _sanitize_openai_responses_parts(parts: list, role: str = "user"):
    text_type = "output_text" if role == "assistant" else "input_text"
    allow_image = role == "user"
    new_parts = None
    for idx, part in enumerate(parts):
        if not isinstance(part, dict):
            if new_parts is None:
                new_parts = list(parts[:idx])
            conv = _convert_non_dict_content_item(part, text_type=text_type)
            if conv is not None:
                new_parts.append(conv)
            continue
        ptype = part.get("type")
        replacement = None
        if isinstance(ptype, str) and ptype in _OPENAI_RESPONSES_ALLOWED_TEXT_PART_TYPES:
            pass
        elif ptype == "input_image":
            img_url = part.get("image_url")
            has_valid_url = isinstance(img_url, str) and bool(img_url.strip())
            if not (allow_image and has_valid_url):
                fid = _sanitize_meta_text(part.get("file_id"), max_chars=128)
                if not allow_image:
                    detail = f"role={_sanitize_meta_text(role, max_chars=32) or 'unknown'}"
                    reason = "Current message role does not support input_image blocks."
                else:
                    detail = f"file_id={fid}" if fid else "missing image_url"
                    reason = "Current inference backend requires inline image_url."
                replacement = {
                    "type": text_type,
                    "text": f"[Image omitted: {detail}. {reason}]",
                }
        elif ptype in ("input_file", "file"):
            f_obj = part.get("file") if isinstance(part.get("file"), dict) else part
            replacement = _convert_openai_file_part(
                f_obj, text_type=text_type, image_mode="responses", allow_image=allow_image
            )
        elif ptype == "input_audio":
            replacement = _convert_openai_audio_part(part, text_type=text_type)
        elif ptype == "refusal":
            replacement = {"type": text_type, "text": _extract_refusal_text(part)}
        else:
            replacement = _convert_unsupported_block(part, context_label="responses content", text_type=text_type)

        if replacement is not None:
            if new_parts is None:
                new_parts = list(parts[:idx])
            new_parts.append(replacement)
        elif new_parts is not None:
            new_parts.append(part)

    if new_parts is None:
        return parts, False
    if parts and not new_parts:
        new_parts = [{"type": text_type, "text": "[Empty content]"}]
    return new_parts, True


def _extract_responses_item_text(item: dict) -> str:
    for key in ("text", "content"):
        safe_v = _sanitize_meta_text(item.get(key), max_chars=400)
        if safe_v:
            return safe_v
    summ = item.get("summary")
    if isinstance(summ, str):
        safe_s = _sanitize_meta_text(summ, max_chars=400)
        if safe_s:
            return safe_s
    if isinstance(summ, list):
        segs = []
        for s in summ[:8]:
            if isinstance(s, str):
                ss = _sanitize_meta_text(s, max_chars=200)
                if ss:
                    segs.append(ss)
            elif isinstance(s, dict):
                st = _sanitize_meta_text(s.get("text"), max_chars=200)
                if st:
                    segs.append(st)
        if segs:
            return redact_sensitive("\n".join(segs), max_chars=400)
    return ""


def _sanitize_openai_responses_input(inp):
    """OpenAI /v1/responses input 白名单：str 零复制放行；dict/标量与 list 内非白名单项均严格规约。"""
    if inp is None or isinstance(inp, str):
        return inp, False
    if isinstance(inp, dict):
        seq = [inp]
        was_non_list = True
    elif isinstance(inp, list):
        seq = inp
        was_non_list = False
    else:
        return redact_sensitive(str(inp), max_chars=2000), True

    out_items = [] if was_non_list else None
    for idx, item in enumerate(seq):
        if not isinstance(item, dict):
            if out_items is None:
                out_items = list(seq[:idx])
            conv = _convert_non_dict_content_item(item, text_type="input_text")
            if conv is not None:
                out_items.append({"type": "message", "role": "user", "content": [conv]})
            continue
        itype = item.get("type")
        replacement = None
        if itype is None or itype == "message":
            content = item.get("content")
            role = str(item.get("role") or "user").strip().lower()
            if isinstance(content, list):
                new_parts, changed = _sanitize_openai_responses_parts(content, role=role)
                if changed:
                    replacement = dict(item)
                    replacement["content"] = new_parts
            elif isinstance(content, dict):
                new_parts, _ = _sanitize_openai_responses_parts([content], role=role)
                replacement = dict(item)
                replacement["content"] = new_parts
            elif content is not None and not isinstance(content, str):
                replacement = dict(item)
                replacement["content"] = redact_sensitive(str(content), max_chars=400)
        elif isinstance(itype, str) and itype in _OPENAI_RESPONSES_PASSTHROUGH_ITEM_TYPES:
            pass
        elif itype == "function_call_output":
            output = item.get("output")
            if isinstance(output, list):
                new_parts, changed = _sanitize_openai_responses_parts(output, role="user")
                if changed:
                    replacement = dict(item)
                    replacement["output"] = new_parts
            elif isinstance(output, dict):
                new_parts, _ = _sanitize_openai_responses_parts([output], role="user")
                replacement = dict(item)
                replacement["output"] = new_parts
            elif output is not None and not isinstance(output, str):
                replacement = dict(item)
                replacement["output"] = redact_sensitive(str(output), max_chars=400)
        else:
            summary = _extract_responses_item_text(item)
            if not summary:
                meta = []
                for key in ("name", "status", "id", "call_id", "server_label"):
                    safe_v = _sanitize_meta_text(item.get(key), max_chars=120)
                    if safe_v:
                        meta.append(f"{key}={safe_v}")
                label = _sanitize_meta_text(itype, max_chars=64) if isinstance(itype, str) else (type(itype).__name__ if itype is not None else "unknown")
                label = label or "unknown"
                suffix = f" ({', '.join(meta)})" if meta else ""
                summary = f"[Unsupported responses input item '{label}' omitted{suffix}]"
            replacement = {
                "type": "message",
                "role": "assistant",
                "content": [{"type": "output_text", "text": summary}],
            }

        if replacement is not None:
            if out_items is None:
                out_items = list(seq[:idx])
            out_items.append(replacement)
        elif out_items is not None:
            out_items.append(item)

    if out_items is None:
        return inp, False
    if seq and not out_items:
        out_items = [{"type": "message", "role": "user", "content": [{"type": "input_text", "text": "[Empty input]"}]}]
    return out_items, True


def sanitize_openai_payload(payload: dict, path: str = "") -> dict:
    """对 /v1/chat/completions 与 /v1/responses 执行严格白名单规约（常规请求零复制返回原 payload）。"""
    if not isinstance(payload, dict):
        return payload

    cleaned = None

    def _ensure_cleaned() -> dict:
        nonlocal cleaned
        if cleaned is None:
            cleaned = dict(payload)
        return cleaned

    orig_model = payload.get("model")
    if isinstance(orig_model, str):
        new_model = strip_model_context_suffix(orig_model)
        if new_model != orig_model:
            _ensure_cleaned()["model"] = new_model

    clean_path = urllib.parse.urlsplit(path or "").path
    is_responses_path = clean_path == "/v1/responses" or clean_path.startswith("/v1/responses/")
    is_chat_path = clean_path == "/v1/chat/completions" or clean_path.startswith("/v1/chat/completions/")
    is_responses_mode = is_responses_path or (not is_chat_path and "input" in payload and "messages" not in payload)

    new_tools, new_tc, tools_changed, tc_changed = _sanitize_openai_tools_and_choice(payload, is_responses=is_responses_mode)
    if tools_changed:
        _ensure_cleaned()["tools"] = new_tools
    if tc_changed:
        if new_tc is None:
            _ensure_cleaned().pop("tool_choice", None)
        else:
            _ensure_cleaned()["tool_choice"] = new_tc

    if is_responses_path:
        new_inp, inp_changed = _sanitize_openai_responses_input(payload.get("input"))
        if inp_changed:
            _ensure_cleaned()["input"] = new_inp
    elif is_chat_path:
        new_msgs, msgs_changed = _sanitize_openai_chat_messages(payload.get("messages"))
        if msgs_changed:
            _ensure_cleaned()["messages"] = new_msgs
    else:
        if "messages" in payload:
            new_msgs, msgs_changed = _sanitize_openai_chat_messages(payload.get("messages"))
            if msgs_changed:
                _ensure_cleaned()["messages"] = new_msgs
        if "input" in payload:
            new_inp, inp_changed = _sanitize_openai_responses_input(payload.get("input"))
            if inp_changed:
                _ensure_cleaned()["input"] = new_inp

    return payload if cleaned is None else cleaned


def _safe_skeleton_token(val, max_len: int = 40) -> str:
    raw = str(val) if val is not None else "?"
    cleaned = re.sub(r"[\x00-\x1f\x7f]+", " ", raw).strip()
    cleaned = redact_sensitive(cleaned, max_chars=max_len)
    return cleaned or "?"


def _summarize_payload_skeleton(payload) -> str:
    """生成零正文、零密钥、零 base64、无换行注入的请求结构骨架，用于非超限 400 快速排障。"""
    if not isinstance(payload, dict):
        return "payload=non-dict"
    top_keys = [_safe_skeleton_token(k, 40) for k in sorted(str(k) for k in payload.keys())[:24]]
    parts = [f"keys=[{','.join(top_keys)}]"]

    tools = payload.get("tools")
    if isinstance(tools, list) and tools:
        ttypes = []
        non_dict_cnt = 0
        for t in tools[:16]:
            if isinstance(t, dict):
                tt = _safe_skeleton_token(t.get("type") if t.get("type") is not None else "custom", 40)
                if tt not in ttypes:
                    ttypes.append(tt)
            else:
                non_dict_cnt += 1
        extra = f",non_dict={non_dict_cnt}" if non_dict_cnt else ""
        parts.append(f"tools=[{','.join(ttypes)}](n={len(tools)}{extra})")
    elif tools is not None and not isinstance(tools, list):
        parts.append(f"tools={type(tools).__name__}")

    tc = payload.get("tool_choice")
    if tc is not None:
        if isinstance(tc, str):
            parts.append(f"tool_choice={_safe_skeleton_token(tc, 32)}")
        elif isinstance(tc, dict):
            tc_t = _safe_skeleton_token(tc.get("type"), 32)
            parts.append(f"tool_choice=dict(type={tc_t})")
        else:
            parts.append(f"tool_choice={type(tc).__name__}")

    sys_val = payload.get("system")
    if isinstance(sys_val, list) and sys_val:
        stypes = [_safe_skeleton_token(b.get("type") if isinstance(b, dict) else type(b).__name__, 32) for b in sys_val[:8]]
        parts.append(f"system=[{','.join(stypes)}]")
    elif sys_val is not None and not isinstance(sys_val, str):
        parts.append(f"system={type(sys_val).__name__}")

    msgs = payload.get("messages")
    if isinstance(msgs, list) and msgs:
        m_desc = []
        for m in msgs[-12:]:
            if not isinstance(m, dict):
                m_desc.append(type(m).__name__)
                continue
            role = _safe_skeleton_token(m.get("role") or "?", 24)
            c = m.get("content")
            if isinstance(c, str):
                m_desc.append(f"{role}:str")
            elif isinstance(c, list):
                btypes = []
                for b in c[:8]:
                    if not isinstance(b, dict):
                        btypes.append(type(b).__name__)
                        continue
                    bt = _safe_skeleton_token(b.get("type") or "?", 32)
                    if b.get("type") == "tool_result" and isinstance(b.get("content"), list):
                        subs = [
                            _safe_skeleton_token(s.get("type") if isinstance(s, dict) else type(s).__name__, 24)
                            for s in b["content"][:6]
                        ]
                        bt = f"tool_result({','.join(subs)})"
                    btypes.append(bt)
                m_desc.append(f"{role}:[{','.join(btypes)}]")
            else:
                m_desc.append(f"{role}:{type(c).__name__}")
        parts.append(f"msgs({len(msgs)})=[{';'.join(m_desc)}]")

    inp = payload.get("input")
    if isinstance(inp, list) and inp:
        i_desc = []
        for it in inp[-12:]:
            if not isinstance(it, dict):
                i_desc.append(type(it).__name__)
                continue
            it_type = _safe_skeleton_token(it.get("type") if it.get("type") is not None else "message", 32)
            c = it.get("content")
            out_v = it.get("output")
            if isinstance(c, list):
                ptypes = [_safe_skeleton_token(p.get("type") if isinstance(p, dict) else type(p).__name__, 24) for p in c[:6]]
                i_desc.append(f"{it_type}({','.join(ptypes)})")
            elif it.get("type") == "function_call_output" and isinstance(out_v, list):
                ptypes = [_safe_skeleton_token(p.get("type") if isinstance(p, dict) else type(p).__name__, 24) for p in out_v[:6]]
                i_desc.append(f"function_call_output({','.join(ptypes)})")
            else:
                i_desc.append(it_type)
        parts.append(f"input({len(inp)})=[{';'.join(i_desc)}]")

    return redact_sensitive(" ".join(parts), max_chars=800)


def classify_upstream_error(status: int, body_text: str):
    """识别上游 400 中的上下文超限或视觉预算超限错误；普通 400 或非 400 返回 None。"""
    if status != 400 or not body_text:
        return None
    text = str(body_text)
    if _VISION_BUDGET_RE.search(text):
        return {
            "kind": "vision_budget_exceeded",
            "max_context": None,
            "raw_excerpt": redact_sensitive(text, 220),
        }

    m_engine = _MAX_CTX_ENGINE_RE.search(text)
    if m_engine:
        return {
            "kind": "context_length_exceeded",
            "max_context": int(m_engine.group(1)),
            "raw_excerpt": redact_sensitive(text, 220),
        }

    m_generic = _MAX_CTX_GENERIC_RE.search(text)
    if m_generic:
        ctx_num = int(m_generic.group(1)) if m_generic.group(1) else None
        return {
            "kind": "context_length_exceeded",
            "max_context": ctx_num,
            "raw_excerpt": redact_sensitive(text, 220),
        }

    return None


def is_anthropic_path(path: str) -> bool:
    clean = urllib.parse.urlsplit(path or "").path
    return clean == "/v1/messages" or clean.startswith("/v1/messages/")


def is_openai_llm_path(path: str) -> bool:
    clean = urllib.parse.urlsplit(path or "").path
    return (
        clean == "/v1/chat/completions"
        or clean.startswith("/v1/chat/completions/")
        or clean == "/v1/responses"
        or clean.startswith("/v1/responses/")
    )


def normalize_error_payload(path: str, error_info: dict, spec_max_context=None) -> dict:
    """按目标端点协议构造标准 Anthropic 或 OpenAI 400 错误信封。"""
    kind = (error_info or {}).get("kind") or "context_length_exceeded"
    raw_ctx = (error_info or {}).get("max_context")
    if raw_ctx is None and isinstance(spec_max_context, int) and spec_max_context > 0:
        raw_ctx = spec_max_context
    excerpt = redact_sensitive((error_info or {}).get("raw_excerpt") or "", 200)
    anthropic = is_anthropic_path(path)

    if kind == "vision_budget_exceeded":
        if anthropic:
            msg = (
                "prompt is too long: vision raw patches exceed processor budget; "
                f"please reduce image count or resolution (upstream: {excerpt})"
            )
            return {
                "type": "error",
                "error": {
                    "type": "invalid_request_error",
                    "message": msg,
                },
            }
        msg = (
            "Input images exceed vision processor budget; "
            f"please reduce image count or resolution. (upstream: {excerpt})"
        )
        return {
            "error": {
                "type": "invalid_request_error",
                "code": "invalid_request_error",
                "message": msg,
            }
        }

    # context_length_exceeded
    if anthropic:
        if raw_ctx:
            msg = (
                f"prompt is too long: input exceeds maximum context length of {raw_ctx} tokens "
                f"(upstream: {excerpt})"
            )
        else:
            msg = f"prompt is too long: input exceeds maximum context length (upstream: {excerpt})"
        return {
            "type": "error",
            "error": {
                "type": "invalid_request_error",
                "message": msg,
            },
        }

    if raw_ctx:
        msg = f"This model's maximum context length is {raw_ctx} tokens. (upstream: {excerpt})"
    else:
        msg = f"This model's maximum context length was exceeded. (upstream: {excerpt})"
    return {
        "error": {
            "type": "invalid_request_error",
            "code": "context_length_exceeded",
            "message": msg,
        }
    }


def _message_has_image(msg) -> bool:
    if not isinstance(msg, dict):
        return False
    content = msg.get("content")
    if not isinstance(content, list):
        return False
    for block in content:
        if not isinstance(block, dict):
            continue
        btype = block.get("type")
        if btype == "image":
            return True
        if btype == "tool_result" and isinstance(block.get("content"), list):
            for sub in block["content"]:
                if isinstance(sub, dict) and sub.get("type") == "image":
                    return True
    return False


def _replace_images_in_message(msg: dict) -> bool:
    content = msg.get("content")
    if not isinstance(content, list):
        return False
    replaced = False
    new_content = []
    for block in content:
        if isinstance(block, dict) and block.get("type") == "image":
            rep = {"type": "text", "text": IMAGE_OMITTED_TEXT}
            if block.get("cache_control") is not None:
                rep["cache_control"] = _copy_cache_control(block["cache_control"])
            new_content.append(rep)
            replaced = True
        elif isinstance(block, dict) and block.get("type") == "tool_result" and isinstance(block.get("content"), list):
            sub_changed = False
            new_sub = []
            for sub in block["content"]:
                if isinstance(sub, dict) and sub.get("type") == "image":
                    rep_sub = {"type": "text", "text": IMAGE_OMITTED_TEXT}
                    if sub.get("cache_control") is not None:
                        rep_sub["cache_control"] = _copy_cache_control(sub["cache_control"])
                    new_sub.append(rep_sub)
                    sub_changed = True
                else:
                    new_sub.append(sub)
            if sub_changed:
                new_block = dict(block)
                new_block["content"] = new_sub
                new_content.append(new_block)
                replaced = True
            else:
                new_content.append(block)
        else:
            new_content.append(block)
    if replaced:
        msg["content"] = new_content
    return replaced


def strip_old_images_for_fallback(payload: dict):
    """视觉超限兜底降载：优先仅替换早于最后一条含图消息的历史图片块；若全部图片均在最后一条含图消息则替换全部图片块。

    返回 (new_payload, changed)。
    """
    if not isinstance(payload, dict) or not isinstance(payload.get("messages"), list):
        return payload, False

    messages = payload["messages"]
    img_indices = [idx for idx, msg in enumerate(messages) if _message_has_image(msg)]
    if not img_indices:
        return payload, False

    cloned = copy.deepcopy(payload)
    cloned_msgs = cloned["messages"]
    last_img_idx = img_indices[-1]
    target_indices = [idx for idx in img_indices if idx < last_img_idx]
    if not target_indices:
        target_indices = [last_img_idx]

    changed = False
    for idx in target_indices:
        if _replace_images_in_message(cloned_msgs[idx]):
            changed = True
    return (cloned, True) if changed else (payload, False)


def strip_old_thinking_for_fallback(payload: dict):
    """上下文超限兜底降载：移除除最后 1 条 assistant 消息外的所有早期 thinking / redacted_thinking 块。

    返回 (new_payload, changed)。
    """
    if not isinstance(payload, dict) or not isinstance(payload.get("messages"), list):
        return payload, False

    messages = payload["messages"]
    asst_indices = [
        idx for idx, msg in enumerate(messages)
        if isinstance(msg, dict) and msg.get("role") == "assistant"
    ]
    if len(asst_indices) <= 1:
        return payload, False

    last_asst_idx = asst_indices[-1]
    cloned = copy.deepcopy(payload)
    cloned_msgs = cloned["messages"]
    changed = False

    for idx in asst_indices:
        if idx >= last_asst_idx:
            continue
        msg = cloned_msgs[idx]
        content = msg.get("content")
        if not isinstance(content, list):
            continue
        kept = []
        dropped_cc = None
        for block in content:
            if isinstance(block, dict) and block.get("type") in ("thinking", "redacted_thinking"):
                if block.get("cache_control") is not None:
                    dropped_cc = block["cache_control"]
                continue
            kept.append(block)
        if len(kept) < len(content):
            changed = True
            if kept:
                msg["content"] = kept
            else:
                rep = {"type": "text", "text": THINKING_OMITTED_TEXT}
                if dropped_cc is not None:
                    rep["cache_control"] = _copy_cache_control(dropped_cc)
                msg["content"] = [rep]

    return (cloned, True) if changed else (payload, False)


def load_deploy_spec(spec_path: str) -> dict:
    if not spec_path:
        return {}
    path = Path(spec_path)
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def get_effective_max_context(spec: dict):
    if not isinstance(spec, dict):
        return None
    engine = str(spec.get("engine") or "").strip()
    engine_args = spec.get("engine_args") if isinstance(spec.get("engine_args"), dict) else {}
    try:
        if engine == "llama.cpp":
            # 远端独立脚本，与 model_catalog.request_context_limit 保持一致。
            total = int(engine_args.get("ctx_size") or min(int(spec.get("max_context") or 32768), 65536))
            return max(1, total // max(1, int(engine_args.get("parallel") or 4)))
        val = int(spec.get("max_context"))
        return val if val > 0 else None
    except (TypeError, ValueError, OverflowError):
        return None


def enrich_models_payload(payload: dict, spec: dict) -> dict:
    """向 GET /v1/models 的 data[] 条目注入真实上下文与引擎元数据。"""
    if not isinstance(payload, dict) or not isinstance(payload.get("data"), list):
        return payload
    if not isinstance(spec, dict) or not spec:
        return payload

    engine = str(spec.get("engine") or "").strip()
    modality = str(spec.get("modality") or "").strip()
    spec_model_id = str(spec.get("model_id") or "").strip()
    engine_args = spec.get("engine_args") if isinstance(spec.get("engine_args"), dict) else {}
    max_ctx = get_effective_max_context(spec)
    vision_budget = str(
        engine_args.get("vision_memory_budget") or spec.get("vision_memory_budget") or ""
    ).strip()
    raw_aliases = spec.get("aliases")
    aliases = [str(a).strip() for a in raw_aliases if isinstance(a, str) and str(a).strip()] if isinstance(raw_aliases, list) else []

    out = dict(payload)
    new_data = []
    for entry in payload["data"]:
        if isinstance(entry, dict):
            item = dict(entry)
            if engine == "sd.cpp" and spec_model_id:
                orig_id = str(item.get("id") or "").strip()
                if not orig_id or orig_id == "sd-cpp-local":
                    item["id"] = spec_model_id
                    if orig_id and orig_id != spec_model_id:
                        item["x_upstream_model_id"] = orig_id
            if max_ctx is not None and engine != "sd.cpp":
                limit = max_ctx
                if engine == "llama.cpp":
                    meta = item.get("meta")
                    # llama-server 原生单槽上限是 meta.n_ctx，训练长度不代表可用容量。
                    native_ctx = meta.get("n_ctx") if isinstance(meta, dict) else None
                    for live in (item.get("context_length"), item.get("max_context"), item.get("max_model_len"), native_ctx):
                        if type(live) is int and live > 0:
                            limit = min(limit, live)
                item["context_length"] = limit
                item["max_context"] = limit
                item["max_model_len"] = limit
            if engine:
                item["x_engine"] = engine
            if modality:
                item["x_modality"] = modality
            if vision_budget:
                item["x_vision_budget"] = vision_budget
            if aliases:
                item["x_aliases"] = list(aliases)
            new_data.append(item)
        else:
            new_data.append(entry)
    out["data"] = new_data
    return out


def _map_model_alias(payload: dict, spec: dict) -> dict:
    """若请求模型命中 deploy-spec.json 声明的 aliases（大小写无关），透明映射为上游引擎实际注册的 model_id。"""
    if not isinstance(payload, dict) or not isinstance(spec, dict):
        return payload
    req_model = payload.get("model")
    target_model = str(spec.get("model_id") or "").strip()
    raw_aliases = spec.get("aliases")
    if not isinstance(req_model, str) or not target_model or not isinstance(raw_aliases, list):
        return payload
    req_low = req_model.strip().lower()
    aliases_low = {str(a).strip().lower() for a in raw_aliases if isinstance(a, str) and a.strip()}
    if req_low in aliases_low and req_model != target_model:
        mapped = dict(payload)
        mapped["model"] = target_model
        return mapped
    return payload


def _build_bad_gateway_payload(path: str, detail: str) -> dict:
    safe_detail = redact_sensitive(detail, 180) or "upstream unavailable"
    if is_anthropic_path(path):
        return {
            "type": "error",
            "error": {
                "type": "api_error",
                "message": f"upstream bad gateway: {safe_detail}",
            },
        }
    return {
        "error": {
            "type": "api_error",
            "code": "bad_gateway",
            "message": f"upstream bad gateway: {safe_detail}",
        }
    }


def _build_client_error_payload(path: str, code: str, message: str) -> dict:
    safe_msg = redact_sensitive(message, 200)
    if is_anthropic_path(path):
        return {
            "type": "error",
            "error": {
                "type": "invalid_request_error",
                "message": safe_msg,
            },
        }
    return {
        "error": {
            "type": "invalid_request_error",
            "code": code,
            "message": safe_msg,
        }
    }


def _read_bounded(resp: http.client.HTTPResponse, limit: int) -> bytes:
    chunks = []
    total = 0
    while total < limit:
        data = resp.read(min(65536, limit - total))
        if not data:
            break
        chunks.append(data)
        total += len(data)
    return b"".join(chunks)


def _looks_like_json_bytes(raw: bytes, content_type: str) -> bool:
    if "json" in (content_type or "").lower():
        try:
            json.loads(raw.decode("utf-8"))
            return True
        except Exception:
            return False
    stripped = raw.lstrip()
    if stripped.startswith((b"{", b"[")):
        try:
            json.loads(stripped.decode("utf-8"))
            return True
        except Exception:
            return False
    return False


def _safe_nonneg_int(val) -> int:
    if isinstance(val, bool) or val is None:
        return 0
    try:
        n = int(val)
        return n if n > 0 else 0
    except (TypeError, ValueError):
        return 0


def _safe_nonneg_float(val, cap: float = 50000.0) -> float:
    if isinstance(val, bool) or val is None:
        return 0.0
    try:
        f = float(val)
    except (TypeError, ValueError):
        return 0.0
    if not math.isfinite(f) or f <= 0.0:
        return 0.0
    return min(f, cap)


def _sanitize_usage_model_id(model_id) -> str:
    raw = str(model_id or "").strip()
    if not raw:
        return "unknown"
    cleaned = redact_sensitive(raw, max_chars=160)
    return cleaned or "unknown"


def _empty_usage_bucket() -> dict:
    return {
        "requests": 0,
        "errors": 0,
        "input_tokens": 0,
        "cache_read_tokens": 0,
        "cache_creation_tokens": 0,
        "output_tokens": 0,
        "reasoning_tokens": 0,
        "cache_hit_requests": 0,
        "fallback_retries": 0,
        "ttft_hit_ms_sum": 0,
        "ttft_hit_count": 0,
        "ttft_miss_ms_sum": 0,
        "ttft_miss_count": 0,
        "tps_weighted_sum": 0.0,
        "tps_weight_count": 0,
        "peak_decode_tps": 0.0,
    }


class RemoteUsageTracker:
    """远端用量累计器：线程安全、带随机 boot_id 与单请求紧凑环形队列，0600 原子节流落盘，异常静默降级绝不阻塞转发。"""

    def __init__(
        self,
        counters_path: str = DEFAULT_USAGE_COUNTERS_PATH,
        flush_interval_sec: float = USAGE_FLUSH_INTERVAL_SEC,
        flush_batch_size: int = USAGE_FLUSH_BATCH_SIZE,
    ):
        self.boot_id = secrets.token_hex(8)
        self.counters_path = str(counters_path) if counters_path is not None else ""
        self.flush_interval_sec = max(0.1, float(flush_interval_sec or USAGE_FLUSH_INTERVAL_SEC))
        self.flush_batch_size = max(1, int(flush_batch_size or USAGE_FLUSH_BATCH_SIZE))
        self._lock = threading.Lock()
        self._totals = _empty_usage_bucket()
        self._by_model = {}
        self._next_event_seq = 0
        self._recent_events = collections.deque(maxlen=USAGE_RECENT_EVENTS_MAX)
        self._updated_at = int(time.time())
        self._dirty_count = 0
        self._last_flush_monotonic = time.monotonic()

    def _snapshot_locked(self, include_recent: bool = True) -> dict:
        snap = {
            "boot_id": self.boot_id,
            "requests": self._totals["requests"],
            "errors": self._totals["errors"],
            "input_tokens": self._totals["input_tokens"],
            "cache_read_tokens": self._totals["cache_read_tokens"],
            "cache_creation_tokens": self._totals["cache_creation_tokens"],
            "output_tokens": self._totals["output_tokens"],
            "reasoning_tokens": self._totals["reasoning_tokens"],
            "cache_hit_requests": self._totals["cache_hit_requests"],
            "fallback_retries": self._totals["fallback_retries"],
            "ttft_hit_ms_sum": self._totals["ttft_hit_ms_sum"],
            "ttft_hit_count": self._totals["ttft_hit_count"],
            "ttft_miss_ms_sum": self._totals["ttft_miss_ms_sum"],
            "ttft_miss_count": self._totals["ttft_miss_count"],
            "tps_weighted_sum": round(self._totals["tps_weighted_sum"], 2),
            "tps_weight_count": self._totals["tps_weight_count"],
            "peak_decode_tps": round(self._totals["peak_decode_tps"], 2),
            "last_event_seq": self._next_event_seq,
            "updated_at": self._updated_at,
            "by_model": {k: dict(v) for k, v in self._by_model.items()},
        }
        if include_recent:
            snap["recent_events"] = list(self._recent_events)
        return snap

    def _flush_locked(self, now_mono: float) -> bool:
        path_str = str(self.counters_path or "").strip()
        if not path_str:
            self._dirty_count = 0
            self._last_flush_monotonic = now_mono
            return False
        target = Path(path_str)
        tmp_path = None
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            payload = json.dumps(self._snapshot_locked(include_recent=False), ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            tmp_path = target.parent / f".{target.name}.tmp.{os.getpid()}.{threading.get_ident()}"
            fd = os.open(str(tmp_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            try:
                os.write(fd, payload)
                os.fsync(fd)
            finally:
                os.close(fd)
            os.chmod(str(tmp_path), 0o600)
            os.replace(str(tmp_path), str(target))
            self._dirty_count = 0
            self._last_flush_monotonic = now_mono
            return True
        except OSError:
            if tmp_path is not None:
                try:
                    tmp_path.unlink(missing_ok=True)
                except OSError:
                    pass
            self._last_flush_monotonic = now_mono
            return False

    def record(
        self,
        model_id: str = "",
        status_code: int = 200,
        usage=None,
        fallback_retry: bool = False,
        *,
        protocol: str = "chat",
        ttft_ms: int = 0,
        duration_ms: int = 0,
        decode_tps: float = 0.0,
    ):
        mkey = _sanitize_usage_model_id(model_id)
        proto = str(protocol or "chat").strip().lower()
        if proto not in ("messages", "responses", "chat", "media", "other"):
            proto = "chat"
        st_code = int(status_code) if isinstance(status_code, int) and not isinstance(status_code, bool) else 200
        is_error = (st_code >= 400) or (st_code <= 0)
        inp = _safe_nonneg_int(usage.get("input_tokens")) if isinstance(usage, dict) else 0
        cr = _safe_nonneg_int(usage.get("cache_read_tokens")) if isinstance(usage, dict) else 0
        cc = _safe_nonneg_int(usage.get("cache_creation_tokens")) if isinstance(usage, dict) else 0
        if inp < cr:
            inp = cr
        out = _safe_nonneg_int(usage.get("output_tokens")) if isinstance(usage, dict) else 0
        rsn = _safe_nonneg_int(usage.get("reasoning_tokens")) if isinstance(usage, dict) else 0
        ttft_i = _safe_nonneg_int(ttft_ms)
        dur_i = _safe_nonneg_int(duration_ms)
        tps_f = round(_safe_nonneg_float(decode_tps), 2)
        cache_hit = 1 if cr > 0 else 0
        retry_inc = 1 if fallback_retry else 0
        err_inc = 1 if is_error else 0

        def _acc_bucket(b: dict):
            b["requests"] += 1
            b["errors"] += err_inc
            b["input_tokens"] += inp
            b["cache_read_tokens"] += cr
            b["cache_creation_tokens"] += cc
            b["output_tokens"] += out
            b["reasoning_tokens"] += rsn
            b["cache_hit_requests"] += cache_hit
            b["fallback_retries"] += retry_inc
            if ttft_i > 0:
                if cr > 0:
                    b["ttft_hit_ms_sum"] += ttft_i
                    b["ttft_hit_count"] += 1
                else:
                    b["ttft_miss_ms_sum"] += ttft_i
                    b["ttft_miss_count"] += 1
            if tps_f > 0.0:
                w = out if out > 0 else 1
                b["tps_weighted_sum"] = round(b["tps_weighted_sum"] + (tps_f * w), 2)
                b["tps_weight_count"] += w
                if tps_f > b["peak_decode_tps"]:
                    b["peak_decode_tps"] = tps_f

        now_ts = int(time.time())
        with self._lock:
            _acc_bucket(self._totals)

            if mkey not in self._by_model:
                if len(self._by_model) >= USAGE_MAX_TRACKED_MODELS:
                    mkey = "_other"
                if mkey not in self._by_model:
                    self._by_model[mkey] = _empty_usage_bucket()
            _acc_bucket(self._by_model[mkey])

            self._next_event_seq += 1
            self._recent_events.append({
                "s": self._next_event_seq,
                "ts": now_ts,
                "m": mkey,
                "p": proto,
                "st": st_code,
                "in": inp,
                "cr": cr,
                "cc": cc,
                "out": out,
                "rsn": rsn,
                "ttft": ttft_i,
                "dur": dur_i,
                "tps": tps_f,
                "fb": retry_inc,
            })

            self._updated_at = now_ts
            self._dirty_count += 1
            now_mono = time.monotonic()
            if (
                self._dirty_count >= self.flush_batch_size
                or (now_mono - self._last_flush_monotonic) >= self.flush_interval_sec
            ):
                self._flush_locked(now_mono)

    def snapshot(self) -> dict:
        with self._lock:
            return self._snapshot_locked()

    def flush(self, force: bool = False) -> bool:
        with self._lock:
            if self._dirty_count <= 0:
                return False
            if force or self._dirty_count >= self.flush_batch_size or (
                (time.monotonic() - self._last_flush_monotonic) >= self.flush_interval_sec
            ):
                return self._flush_locked(time.monotonic())
            return False


class _UsageStreamSniffer:
    """轻量旁路用量嗅探器：单行 1 MiB 上限、关键字预检，绝不阻塞透传、绝不留存 prompt/content 原文。"""

    def __init__(self, protocol: str = "chat", is_sse: bool = False, start_mono=None):
        self.protocol = protocol
        self.is_sse = bool(is_sse)
        self._start_mono = float(start_mono) if start_mono is not None else time.monotonic()
        self._first_token_mono = None
        self._line_buf = bytearray()
        self._line_overflow = False
        self._body_buf = bytearray()
        self._body_overflow = False

        self._seen_anthropic = False
        self._anth_raw_input = 0
        self._anth_cache_read = 0
        self._anth_cache_create = 0
        self._anth_output = 0
        self._anth_reasoning = 0

        self._input_tokens = 0
        self._cache_read_tokens = 0
        self._cache_creation_tokens = 0
        self._output_tokens = 0
        self._reasoning_tokens = 0
        self._has_usage = False

        self._has_timings = False
        self._timings_prompt_n = 0
        self._timings_cache_n = 0
        self._timings_predicted_n = 0
        self._timings_predicted_per_sec = 0.0
        self._detected_model = ""

    def feed_chunk(self, chunk: bytes):
        if not chunk:
            return
        if self.is_sse:
            start = 0
            total_len = len(chunk)
            while start < total_len:
                nl = chunk.find(b"\n", start)
                if nl == -1:
                    part = chunk[start:]
                    if not self._line_overflow:
                        if len(self._line_buf) + len(part) > USAGE_SNIFFER_MAX_LINE_BYTES:
                            self._line_buf.clear()
                            self._line_overflow = True
                        else:
                            self._line_buf.extend(part)
                    break
                part = chunk[start:nl]
                start = nl + 1
                if self._line_overflow:
                    self._line_overflow = False
                    continue
                if self._line_buf:
                    if len(self._line_buf) + len(part) > USAGE_SNIFFER_MAX_LINE_BYTES:
                        self._line_buf.clear()
                        continue
                    self._line_buf.extend(part)
                    line = bytes(self._line_buf)
                    self._line_buf.clear()
                else:
                    if len(part) > USAGE_SNIFFER_MAX_LINE_BYTES:
                        continue
                    line = part
                self._inspect_sse_line(line)
            return

        if self._body_overflow:
            return
        if len(self._body_buf) + len(chunk) > USAGE_SNIFFER_MAX_BODY_BYTES:
            self._body_buf.clear()
            self._body_overflow = True
            return
        self._body_buf.extend(chunk)

    def _inspect_sse_line(self, line: bytes):
        if line.endswith(b"\r"):
            line = line[:-1]
        stripped = line.lstrip()
        if not stripped.startswith(b"data:"):
            return
        payload_bytes = stripped[5:].strip()
        if not payload_bytes or payload_bytes == b"[DONE]":
            return
        if self._first_token_mono is None and any(marker in payload_bytes for marker in _TTFT_SSE_MARKERS):
            self._first_token_mono = time.monotonic()
        if not any(marker in payload_bytes for marker in _USAGE_TRIGGER_MARKERS):
            return
        try:
            obj = json.loads(payload_bytes.decode("utf-8"))
        except Exception:
            return
        if isinstance(obj, dict):
            self._consume_json_obj(obj)

    def _apply_anthropic_usage(self, u: dict):
        if "input_tokens" in u:
            self._anth_raw_input = max(self._anth_raw_input, _safe_nonneg_int(u.get("input_tokens")))
        if "cache_read_input_tokens" in u:
            self._anth_cache_read = max(self._anth_cache_read, _safe_nonneg_int(u.get("cache_read_input_tokens")))
        if "cache_creation_input_tokens" in u:
            self._anth_cache_create = max(self._anth_cache_create, _safe_nonneg_int(u.get("cache_creation_input_tokens")))
        if "output_tokens" in u:
            self._anth_output = max(self._anth_output, _safe_nonneg_int(u.get("output_tokens")))
        out_details = u.get("output_tokens_details") if isinstance(u.get("output_tokens_details"), dict) else {}
        rsn = _safe_nonneg_int(u.get("thinking_tokens")) or _safe_nonneg_int(u.get("reasoning_tokens")) or _safe_nonneg_int(out_details.get("reasoning_tokens"))
        if rsn > 0:
            self._anth_reasoning = max(self._anth_reasoning, rsn)
        self._seen_anthropic = True
        self._has_usage = True

    def _apply_openai_usage(self, u: dict):
        prompt_details = u.get("prompt_tokens_details") if isinstance(u.get("prompt_tokens_details"), dict) else {}
        input_details = u.get("input_tokens_details") if isinstance(u.get("input_tokens_details"), dict) else {}
        comp_details = u.get("completion_tokens_details") if isinstance(u.get("completion_tokens_details"), dict) else {}
        out_details = u.get("output_tokens_details") if isinstance(u.get("output_tokens_details"), dict) else {}

        inp = _safe_nonneg_int(u.get("prompt_tokens"))
        if inp == 0:
            inp = _safe_nonneg_int(u.get("input_tokens"))

        cr = (
            _safe_nonneg_int(prompt_details.get("cached_tokens"))
            or _safe_nonneg_int(input_details.get("cached_tokens"))
            or _safe_nonneg_int(u.get("cached_tokens"))
            or _safe_nonneg_int(u.get("cache_read_tokens"))
        )
        cc = (
            _safe_nonneg_int(prompt_details.get("cache_creation_tokens"))
            or _safe_nonneg_int(input_details.get("cache_creation_tokens"))
            or _safe_nonneg_int(u.get("cache_creation_tokens"))
        )
        out = _safe_nonneg_int(u.get("completion_tokens"))
        if out == 0:
            out = _safe_nonneg_int(u.get("output_tokens"))
        rsn = (
            _safe_nonneg_int(comp_details.get("reasoning_tokens"))
            or _safe_nonneg_int(out_details.get("reasoning_tokens"))
            or _safe_nonneg_int(u.get("reasoning_tokens"))
        )

        if inp < cr:
            inp = cr
        if inp > 0:
            self._input_tokens = max(self._input_tokens, inp)
        if cr > 0:
            self._cache_read_tokens = max(self._cache_read_tokens, cr)
        if cc > 0:
            self._cache_creation_tokens = max(self._cache_creation_tokens, cc)
        if out > 0:
            self._output_tokens = max(self._output_tokens, out)
        if rsn > 0:
            self._reasoning_tokens = max(self._reasoning_tokens, rsn)
        self._has_usage = True

    def _consume_json_obj(self, obj: dict):
        if not self._detected_model:
            m = obj.get("model")
            if isinstance(m, str) and m.strip():
                self._detected_model = m.strip()
            elif isinstance(obj.get("message"), dict) and isinstance(obj["message"].get("model"), str):
                self._detected_model = obj["message"]["model"].strip()
            elif isinstance(obj.get("response"), dict) and isinstance(obj["response"].get("model"), str):
                self._detected_model = obj["response"]["model"].strip()

        timings = obj.get("timings")
        if isinstance(timings, dict):
            self._timings_prompt_n = max(self._timings_prompt_n, _safe_nonneg_int(timings.get("prompt_n")))
            self._timings_cache_n = max(self._timings_cache_n, _safe_nonneg_int(timings.get("cache_n")))
            self._timings_predicted_n = max(self._timings_predicted_n, _safe_nonneg_int(timings.get("predicted_n")))
            pps = _safe_nonneg_float(timings.get("predicted_per_second"))
            if pps > 0.0:
                self._timings_predicted_per_sec = pps
            self._has_timings = True

        ev_type = str(obj.get("type") or "")
        if ev_type == "message_start" and isinstance(obj.get("message"), dict):
            u = obj["message"].get("usage")
            if isinstance(u, dict):
                self._apply_anthropic_usage(u)
            return
        if ev_type == "message_delta":
            u = obj.get("usage")
            if isinstance(u, dict):
                self._apply_anthropic_usage(u)
            return
        if ev_type in ("response.completed", "response.done", "response.incomplete") and isinstance(obj.get("response"), dict):
            u = obj["response"].get("usage")
            if isinstance(u, dict):
                self._apply_openai_usage(u)
            return

        u = obj.get("usage")
        if isinstance(u, dict):
            if (
                self.protocol == "messages"
                or "cache_read_input_tokens" in u
                or "cache_creation_input_tokens" in u
            ):
                self._apply_anthropic_usage(u)
            else:
                self._apply_openai_usage(u)

    def finalize(self):
        if self.is_sse:
            if self._line_buf and not self._line_overflow:
                self._inspect_sse_line(bytes(self._line_buf))
            self._line_buf.clear()
        else:
            if self._body_buf and not self._body_overflow:
                raw = bytes(self._body_buf)
                self._body_buf.clear()
                if any(marker in raw for marker in _USAGE_TRIGGER_MARKERS):
                    try:
                        obj = json.loads(raw.decode("utf-8"))
                    except Exception:
                        obj = None
                    if isinstance(obj, dict):
                        self._consume_json_obj(obj)
            else:
                self._body_buf.clear()

        if self._seen_anthropic:
            inp = self._anth_raw_input + self._anth_cache_read + self._anth_cache_create
            cr = self._anth_cache_read
            cc = self._anth_cache_create
            out = self._anth_output
            rsn = self._anth_reasoning
        else:
            inp = self._input_tokens
            cr = self._cache_read_tokens
            cc = self._cache_creation_tokens
            out = self._output_tokens
            rsn = self._reasoning_tokens

        if self._has_timings:
            if cr == 0 and self._timings_cache_n > 0:
                cr = self._timings_cache_n
            if inp == 0 and (self._timings_prompt_n > 0 or self._timings_cache_n > 0):
                inp = self._timings_prompt_n + self._timings_cache_n
            if inp < cr:
                inp = cr
            if out == 0 and self._timings_predicted_n > 0:
                out = self._timings_predicted_n
            self._has_usage = True

        end_mono = time.monotonic()
        elapsed_sec = max(0.0, end_mono - self._start_mono)
        duration_ms = max(0, int(round(elapsed_sec * 1000.0)))
        ttft_ms = 0
        if self._first_token_mono is not None:
            ttft_ms = max(0, int(round((self._first_token_mono - self._start_mono) * 1000.0)))

        decode_tps = self._timings_predicted_per_sec
        if decode_tps <= 0.0 and out > 0:
            if self.is_sse and self._first_token_mono is not None:
                gen_sec = end_mono - self._first_token_mono
                if gen_sec >= 0.005:
                    decode_tps = out / gen_sec
                elif elapsed_sec >= 0.005:
                    decode_tps = out / elapsed_sec
            elif elapsed_sec >= 0.005:
                decode_tps = out / elapsed_sec
        decode_tps = round(_safe_nonneg_float(decode_tps), 2)

        timings_out = {
            "ttft_ms": ttft_ms,
            "duration_ms": duration_ms,
            "decode_tps": decode_tps,
        }
        if not self._has_usage:
            return None, self._detected_model, timings_out
        return {
            "input_tokens": inp,
            "cache_read_tokens": cr,
            "cache_creation_tokens": cc,
            "output_tokens": out,
            "reasoning_tokens": rsn,
        }, self._detected_model, timings_out


def _resolve_max_concurrent_requests(env=None) -> int:
    source = os.environ if env is None else env
    raw = str(source.get("COLAB_COMPAT_PROXY_MAX_CONCURRENCY", "")).strip()
    if raw:
        try:
            val = int(raw)
            return max(4, min(512, val))
        except ValueError:
            pass
    return DEFAULT_MAX_CONCURRENT_REQUESTS


def _enable_tcp_nodelay(sock) -> None:
    if sock is None:
        return
    try:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    except OSError:
        pass


def _is_upstream_socket_idle_healthy(sock) -> bool:
    """检查空闲 HTTP/1.1 上游连接是否仍健康：空闲时若 socket 可读，说明对端已发 FIN/RST 或残留脏字节。"""
    if sock is None:
        return False
    try:
        fileno = sock.fileno()
        if fileno < 0:
            return False
        readable, _, _ = select.select([sock], [], [], 0)
        return not readable
    except (OSError, ValueError):
        return False


def _is_upstream_response_reusable(conn, resp) -> bool:
    """严格判定上游 HTTP/1.1 连接是否已完整排空且处于可安全回池状态（兼容 Python 3.9–3.13）。"""
    if conn is None or resp is None or conn.sock is None:
        return False
    if getattr(resp, "will_close", True):
        return False
    remaining = getattr(resp, "length", None)
    if remaining not in (None, 0):
        return False
    if not resp.isclosed():
        # Python 3.9/3.10 下 HTTPResponse.read1() 在 length 归零后不自动 _close_conn()，
        # 仅当定长剩余明确为 0 时补调 1 字节读取以安全收口；若读出意外字节则严禁复用。
        if not getattr(resp, "chunked", False) and remaining == 0:
            try:
                trailing = resp.read(1)
                if trailing:
                    return False
            except Exception:
                return False
        if not resp.isclosed():
            return False
    if getattr(resp, "length", None) not in (None, 0):
        return False
    return _is_upstream_socket_idle_healthy(conn.sock)


class _UpstreamConnectionPool:
    """线程安全的本地上游 HTTP/1.1 长连接池（LIFO 优先复用热连接，带空闲 TTL、健康探针与关闭屏障）。"""

    def __init__(
        self,
        host: str,
        port: int,
        max_size: int = DEFAULT_UPSTREAM_POOL_SIZE,
        idle_ttl_sec: float = DEFAULT_UPSTREAM_IDLE_TTL_SEC,
    ):
        self.host = host
        self.port = int(port)
        self.max_size = max(1, int(max_size))
        self.idle_ttl_sec = max(1.0, float(idle_ttl_sec))
        self._lock = threading.Lock()
        self._idle = collections.deque()
        self._closed = False

    def _prune_expired_locked(self, now: float) -> list:
        expired = []
        while self._idle:
            oldest_conn, oldest_ts = self._idle[0]
            if (now - oldest_ts) > self.idle_ttl_sec or oldest_conn.sock is None:
                self._idle.popleft()
                expired.append(oldest_conn)
            else:
                break
        return expired

    def acquire(self, timeout: float):
        now = time.monotonic()
        stale = []
        chosen = None
        while True:
            cand = None
            with self._lock:
                stale.extend(self._prune_expired_locked(now))
                if not self._closed and self._idle:
                    cand, last_used = self._idle.pop()
                    if (now - last_used) > self.idle_ttl_sec or cand.sock is None:
                        stale.append(cand)
                        cand = None
                        continue
            if cand is None:
                break
            if not _is_upstream_socket_idle_healthy(cand.sock):
                stale.append(cand)
                continue
            try:
                cand.timeout = timeout
                cand.sock.settimeout(timeout)
                _enable_tcp_nodelay(cand.sock)
                chosen = cand
                break
            except OSError:
                stale.append(cand)
                continue
        for sc in stale:
            try:
                sc.close()
            except Exception:
                pass
        if chosen is not None:
            return chosen, True
        fresh = http.client.HTTPConnection(self.host, self.port, timeout=timeout)
        return fresh, False

    def release(self, conn, reusable: bool, resp=None) -> None:
        if conn is None:
            return
        can_reuse = bool(reusable and conn.sock is not None)
        if can_reuse and resp is not None:
            can_reuse = _is_upstream_response_reusable(conn, resp)
        elif can_reuse:
            can_reuse = _is_upstream_socket_idle_healthy(conn.sock)
        if not can_reuse:
            try:
                conn.close()
            except Exception:
                pass
            return
        now = time.monotonic()
        to_close = []
        with self._lock:
            to_close.extend(self._prune_expired_locked(now))
            if self._closed:
                to_close.append(conn)
            else:
                if len(self._idle) >= self.max_size:
                    evicted, _ = self._idle.popleft()
                    to_close.append(evicted)
                self._idle.append((conn, now))
        for dc in to_close:
            try:
                dc.close()
            except Exception:
                pass

    def close_all(self) -> None:
        with self._lock:
            self._closed = True
            items = list(self._idle)
            self._idle.clear()
        for conn, _ in items:
            try:
                conn.close()
            except Exception:
                pass


class CompatProxyServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = DEFAULT_REQUEST_QUEUE_SIZE

    def __init__(
        self,
        server_address,
        upstream_host: str = DEFAULT_UPSTREAM_HOST,
        upstream_port: int = DEFAULT_UPSTREAM_PORT,
        spec_path: str = DEFAULT_SPEC_PATH,
        timeout_sec=None,
        max_body_bytes=None,
        fallback_retry=None,
        client_read_timeout_sec=None,
        max_concurrent_requests=None,
        usage_counters_path=None,
    ):
        self.upstream_host = upstream_host
        self.upstream_port = int(upstream_port)
        self.spec_path = spec_path
        self.timeout_sec = timeout_sec
        self.max_body_bytes = max_body_bytes
        self.fallback_retry = fallback_retry
        self.client_read_timeout_sec = (
            float(client_read_timeout_sec)
            if client_read_timeout_sec is not None and float(client_read_timeout_sec) > 0
            else DEFAULT_CLIENT_READ_TIMEOUT_SEC
        )
        eff_max_conc = (
            max(1, int(max_concurrent_requests))
            if max_concurrent_requests is not None
            else _resolve_max_concurrent_requests()
        )
        self.max_concurrent_requests = eff_max_conc
        self.concurrency_sem = threading.BoundedSemaphore(eff_max_conc)
        self.upstream_pool = _UpstreamConnectionPool(self.upstream_host, self.upstream_port)
        resolved_counters_path = (
            usage_counters_path
            if usage_counters_path is not None
            else (os.environ.get("COLAB_COMPAT_USAGE_COUNTERS_PATH") or DEFAULT_USAGE_COUNTERS_PATH)
        )
        self.usage_tracker = RemoteUsageTracker(counters_path=resolved_counters_path)
        self.boot_id = self.usage_tracker.boot_id
        super().__init__(server_address, CompatProxyHandler)

    @property
    def usage_counters_path(self) -> str:
        return self.usage_tracker.counters_path

    @usage_counters_path.setter
    def usage_counters_path(self, value: str):
        self.usage_tracker.counters_path = str(value) if value is not None else ""

    def server_close(self):
        try:
            if hasattr(self, "upstream_pool") and self.upstream_pool is not None:
                self.upstream_pool.close_all()
        except Exception:
            pass
        try:
            if hasattr(self, "usage_tracker") and self.usage_tracker is not None:
                self.usage_tracker.flush(force=True)
        except Exception:
            pass
        super().server_close()

    def effective_timeout(self) -> float:
        return float(self.timeout_sec) if self.timeout_sec is not None else get_timeout_sec()

    def effective_max_body_bytes(self) -> int:
        if self.max_body_bytes is not None:
            return int(self.max_body_bytes)
        spec = load_deploy_spec(self.spec_path)
        return get_max_body_bytes(spec=spec)

    def effective_fallback_retry(self) -> bool:
        return bool(self.fallback_retry) if self.fallback_retry is not None else is_fallback_retry_enabled()


class CompatProxyHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = DEFAULT_CLIENT_READ_TIMEOUT_SEC

    def setup(self):
        super().setup()
        _enable_tcp_nodelay(self.connection)
        try:
            read_timeout = getattr(self.server, "client_read_timeout_sec", DEFAULT_CLIENT_READ_TIMEOUT_SEC)
            self.connection.settimeout(read_timeout)
        except OSError:
            pass

    def handle_one_request(self):
        # 每次读取新请求前清空 raw_requestline，配合 log_error 静默回收 Keep-Alive 空闲连接超时噪音
        self.raw_requestline = b""
        super().handle_one_request()

    def log_error(self, format, *args):
        if not getattr(self, "raw_requestline", b"") and "Request timed out" in str(format):
            return
        super().log_error(format, *args)

    def _request_may_have_body(self) -> bool:
        """只要请求声明了 Transfer-Encoding 或非零/异常 Content-Length，即视为存在待消费请求体。"""
        hdrs = getattr(self, "headers", None)
        if hdrs is None:
            return False
        te_list = hdrs.get_all("Transfer-Encoding") or []
        if any(str(v or "").strip() for v in te_list):
            return True
        cl_list = hdrs.get_all("Content-Length") or []
        for raw in cl_list:
            for part in str(raw or "").split(","):
                s = part.strip()
                if not s:
                    continue
                if not re.fullmatch(r"[0-9]+", s) or int(s) != 0:
                    return True
        return False

    def _client_wants_keepalive(self) -> bool:
        if getattr(self, "request_version", "HTTP/1.0") < "HTTP/1.1":
            return False
        raw_conns = self.headers.get_all("Connection") or []
        tokens = set()
        for raw_conn in raw_conns:
            for tok in str(raw_conn or "").lower().split(","):
                t = tok.strip()
                if t:
                    tokens.add(t)
        return "close" not in tokens

    def _apply_client_connection_headers(self, allow_keepalive: bool) -> None:
        # 安全不变量：若当前请求携带未完整消费的请求体，无论路由为何一律强制 Connection: close 防 HTTP Desync / Smuggling
        if allow_keepalive and (not getattr(self, "_request_body_consumed", False)) and self._request_may_have_body():
            allow_keepalive = False
        if allow_keepalive and self._client_wants_keepalive():
            self.send_header("Connection", "keep-alive")
            self.send_header("Keep-Alive", f"timeout={int(DEFAULT_KEEPALIVE_TIMEOUT_SEC)}, max=1000")
            self.close_connection = False
        else:
            self.send_header("Connection", "close")
            self.close_connection = True

    def log_message(self, format, *args):
        # 仅输出脱敏后的精简访问日志，严禁回显密钥或敏感体
        try:
            msg = format % args
        except Exception:
            msg = str(format)
        sys.stderr.write(f"[compat_proxy] {self.address_string()} {redact_sensitive(msg, 200)}\n")
        sys.stderr.flush()

    def _send_json(self, status: int, obj: dict, extra_headers=None, force_close: bool = False):
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        if extra_headers:
            for k, v in extra_headers:
                self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self._apply_client_connection_headers(not force_close)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)
            self.wfile.flush()

    def _send_raw(self, status: int, content_type: str, body: bytes, extra_headers=None, force_close: bool = False):
        self.send_response(status)
        if content_type:
            self.send_header("Content-Type", content_type)
        if extra_headers:
            for k, v in extra_headers:
                self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self._apply_client_connection_headers(not force_close)
        self.end_headers()
        if self.command != "HEAD" and body:
            self.wfile.write(body)
            self.wfile.flush()

    def _collect_upstream_headers(self, force_identity: bool = False) -> dict:
        out = {}
        for k, v in self.headers.items():
            kl = k.lower()
            if kl in _HOP_BY_HOP_HEADERS or kl == GATEWAY_TRACKED_HEADER:
                continue
            if force_identity and kl == "accept-encoding":
                continue
            out[k] = v
        if force_identity:
            out["Accept-Encoding"] = "identity"
        out["Host"] = f"{self.server.upstream_host}:{self.server.upstream_port}"
        return out

    def _read_request_body(self) -> bytes:
        max_bytes = self.server.effective_max_body_bytes()
        te_list = [str(v or "").strip() for v in (self.headers.get_all("Transfer-Encoding") or []) if str(v or "").strip()]
        cl_list = [str(v or "").strip() for v in (self.headers.get_all("Content-Length") or []) if str(v or "").strip()]

        # RFC 9112 §6.3：同时出现 Transfer-Encoding 与 Content-Length 属于走私高危帧头，立即拒收并断连
        if te_list and cl_list:
            raise BadRequestBodyError("conflicting Transfer-Encoding and Content-Length headers")

        if te_list:
            te_tokens = []
            for raw_te in te_list:
                for tok in raw_te.split(","):
                    t = tok.strip().lower()
                    if t:
                        te_tokens.append(t)
            if te_tokens != ["chunked"]:
                raise BadRequestBodyError(f"unsupported Transfer-Encoding: {','.join(te_tokens) or 'empty'}")
            try:
                data = read_chunked_body(self.rfile, max_bytes=max_bytes)
                self._request_body_consumed = True
                return data
            except (socket.timeout, TimeoutError) as exc:
                raise RequestReadTimeoutError("timed out reading chunked request body") from exc

        if not cl_list:
            self._request_body_consumed = True
            return b""

        parsed_lengths = []
        for raw_cl in cl_list:
            for part in raw_cl.split(","):
                s = part.strip()
                if not s or not re.fullmatch(r"[0-9]+", s):
                    raise BadRequestBodyError("invalid Content-Length header")
                parsed_lengths.append(int(s))
        if not parsed_lengths or len(set(parsed_lengths)) > 1:
            raise BadRequestBodyError("conflicting Content-Length headers")
        content_length = parsed_lengths[0]
        if content_length > max_bytes:
            raise PayloadTooLargeError(f"request body {content_length} exceeds limit of {max_bytes} bytes")
        if content_length == 0:
            self._request_body_consumed = True
            return b""

        buf = bytearray()
        remaining = content_length
        try:
            while remaining > 0:
                chunk = self.rfile.read(min(remaining, 65536))
                if not chunk:
                    raise BadRequestBodyError("unexpected EOF before reading full Content-Length body")
                buf.extend(chunk)
                remaining -= len(chunk)
        except (socket.timeout, TimeoutError) as exc:
            raise RequestReadTimeoutError("timed out reading request body") from exc
        self._request_body_consumed = True
        return bytes(buf)

    def _open_upstream(self, method: str, path: str, headers: dict, body: bytes, timeout: float):
        pool = getattr(self.server, "upstream_pool", None)
        req_headers = dict(headers)
        req_headers["Connection"] = "keep-alive"
        if body or method in ("POST", "PUT", "PATCH"):
            req_headers["Content-Length"] = str(len(body))
        is_idempotent = method.upper() in ("GET", "HEAD", "OPTIONS")

        for attempt in (0, 1):
            if attempt == 0 and pool is not None:
                conn, reused = pool.acquire(timeout)
            else:
                conn = http.client.HTTPConnection(
                    self.server.upstream_host,
                    self.server.upstream_port,
                    timeout=timeout,
                )
                reused = False
            send_done_ts = None
            try:
                if conn.sock is None:
                    conn.connect()
                _enable_tcp_nodelay(conn.sock)
                conn.request(method, path, body=body if body else None, headers=req_headers)
                send_done_ts = time.monotonic()
                resp = conn.getresponse()
                return conn, resp
            except (socket.timeout, TimeoutError):
                # 推理/读取超时绝不静默重发（避免非幂等 POST 双倍阻塞或重复推理）
                try:
                    conn.close()
                except Exception:
                    pass
                raise
            except (
                http.client.RemoteDisconnected,
                http.client.BadStatusLine,
                BrokenPipeError,
                ConnectionResetError,
                ConnectionAbortedError,
            ):
                try:
                    conn.close()
                except Exception:
                    pass
                if reused and attempt == 0:
                    # 幂等方法或写阶段即失败的陈旧连接可安全重试 1 次；
                    # 非幂等方法若在发完后极短窗口（<0.5s）内立即断连（对端空闲关闭竞态）才重试，避免推理中途 OOM 触发二次重发
                    if is_idempotent or send_done_ts is None or (time.monotonic() - send_done_ts) < 0.5:
                        continue
                raise
            except Exception:
                try:
                    conn.close()
                except Exception:
                    pass
                raise

    def _release_upstream(self, conn, reusable: bool, resp=None) -> None:
        pool = getattr(self.server, "upstream_pool", None)
        if pool is not None:
            pool.release(conn, reusable, resp=resp)
        elif conn is not None:
            try:
                conn.close()
            except Exception:
                pass

    def _stream_upstream_response(
        self,
        conn: http.client.HTTPConnection,
        resp: http.client.HTTPResponse,
        *,
        fallback_retry_used: bool = False,
        track_usage: bool = False,
        usage_protocol: str = "chat",
        usage_model: str = "",
        req_start_mono=None,
    ):
        """零缓冲流式透传上游响应（兼容 SSE、分块与定长响应，支持 HTTP/1.1 Keep-Alive 与上游连接池复用）。"""
        sniffer = None
        aborted = False
        upstream_drained = False
        try:
            content_type = resp.getheader("Content-Type") or ""
            is_sse = "text/event-stream" in content_type.lower()
            no_body_status = resp.status in (204, 304) or (100 <= resp.status < 200)
            has_valid_cl = (not resp.chunked) and (resp.length is not None)
            use_chunked_out = (
                (not no_body_status)
                and self.request_version >= "HTTP/1.1"
                and self.command != "HEAD"
                and (is_sse or resp.chunked or not has_valid_cl)
            )
            strictly_framed = bool(use_chunked_out or has_valid_cl or no_body_status or self.command == "HEAD")

            self.send_response(resp.status)
            retry_header_low = FALLBACK_RETRY_HEADER.lower()
            for k, v in resp.getheaders():
                kl = k.lower()
                if kl in _HOP_BY_HOP_HEADERS:
                    continue
                if fallback_retry_used and kl == retry_header_low:
                    continue
                self.send_header(k, v)
            if fallback_retry_used:
                self.send_header(FALLBACK_RETRY_HEADER, "1")

            if use_chunked_out:
                self.send_header("Transfer-Encoding", "chunked")
            elif self.command == "HEAD":
                # Python http.client 对 HEAD 响应固定将 resp.length 置 0；仅在非分块且上游返回唯一合法非负 Content-Length 时原样透传表示长度
                if (not resp.chunked) and (not no_body_status):
                    raw_cls = [str(v or "").strip() for v in (resp.headers.get_all("Content-Length") or []) if str(v or "").strip()]
                    parsed_head_cls = []
                    valid_head_cl = bool(raw_cls)
                    for item in raw_cls:
                        for part in item.split(","):
                            s = part.strip()
                            if not s or not re.fullmatch(r"[0-9]+", s):
                                valid_head_cl = False
                                break
                            parsed_head_cls.append(int(s))
                        if not valid_head_cl:
                            break
                    if valid_head_cl and len(set(parsed_head_cls)) == 1:
                        self.send_header("Content-Length", str(parsed_head_cls[0]))
            elif has_valid_cl and not no_body_status:
                self.send_header("Content-Length", str(resp.length))
            self._apply_client_connection_headers(strictly_framed)
            self.end_headers()

            if self.command == "HEAD" or no_body_status:
                try:
                    resp.read()
                    upstream_drained = bool(resp.isclosed() and getattr(resp, "length", None) in (None, 0))
                except Exception:
                    upstream_drained = False
                return

            if track_usage:
                sniffer = _UsageStreamSniffer(
                    protocol=usage_protocol,
                    is_sse=is_sse,
                    start_mono=req_start_mono,
                )

            expected_cl = resp.length if (has_valid_cl and not no_body_status) else None
            use_read1 = bool((is_sse or resp.chunked or not has_valid_cl) and hasattr(resp, "read1"))
            read_size = DEFAULT_STREAM_READ_SIZE if (is_sse or resp.chunked) else 65536
            bytes_sent = 0
            while True:
                chunk = resp.read1(read_size) if use_read1 else resp.read(read_size)
                if not chunk:
                    # 校验定长响应是否提前 EOF 截断：若缺失字节必须强制断连防下游 Keep-Alive 死锁，且严禁将死连接回池
                    rem = getattr(resp, "length", None)
                    if (expected_cl is not None and bytes_sent != expected_cl) or (rem not in (None, 0)):
                        aborted = True
                        self.close_connection = True
                        upstream_drained = False
                    else:
                        upstream_drained = True
                    break
                bytes_sent += len(chunk)
                if use_chunked_out:
                    self.wfile.write(f"{len(chunk):x}\r\n".encode("ascii"))
                    self.wfile.write(chunk)
                    self.wfile.write(b"\r\n")
                else:
                    self.wfile.write(chunk)
                self.wfile.flush()
                if sniffer is not None:
                    try:
                        sniffer.feed_chunk(chunk)
                    except Exception:
                        pass

            if use_chunked_out and not aborted:
                self.wfile.write(b"0\r\n\r\n")
                self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, http.client.IncompleteRead, OSError):
            # 流式传输中途客户端断开或上游 EOF 断流时安全退出，不打印堆栈泄漏上下文
            aborted = True
            self.close_connection = True
        finally:
            reusable = bool(upstream_drained and not aborted and _is_upstream_response_reusable(conn, resp))
            self._release_upstream(conn, reusable, resp=resp)
            if track_usage and hasattr(self.server, "usage_tracker") and self.server.usage_tracker is not None:
                try:
                    if sniffer is not None:
                        usage_dict, detected_model, timing_dict = sniffer.finalize()
                    else:
                        dur_fallback = max(0, int(round((time.monotonic() - req_start_mono) * 1000.0))) if req_start_mono is not None else 0
                        usage_dict, detected_model, timing_dict = None, "", {"ttft_ms": 0, "duration_ms": dur_fallback, "decode_tps": 0.0}
                    final_model = usage_model or detected_model
                    final_status = 499 if aborted else int(resp.status)
                    self.server.usage_tracker.record(
                        model_id=final_model,
                        status_code=final_status,
                        usage=usage_dict,
                        fallback_retry=fallback_retry_used,
                        protocol=usage_protocol,
                        ttft_ms=timing_dict.get("ttft_ms", 0),
                        duration_ms=timing_dict.get("duration_ms", 0),
                        decode_tps=timing_dict.get("decode_tps", 0.0),
                    )
                except Exception:
                    pass

    def _handle_usage_stats(self):
        client_ip = (self.client_address[0] if self.client_address else "") or ""
        if client_ip not in _LOOPBACK_CLIENT_IPS:
            self._send_json(403, {"error": "forbidden: loopback only"})
            return
        # 拒绝经 FRP/反代穿透进来的公网请求（含代理转发头或非回环 Host 头）
        for fwd_hdr in ("X-Forwarded-For", "X-Real-IP", "Forwarded", "CF-Connecting-IP"):
            if (self.headers.get(fwd_hdr) or "").strip():
                self._send_json(403, {"error": "forbidden: direct loopback only"})
                return
        host_hdr = (self.headers.get("Host") or "").strip().lower()
        if host_hdr:
            host_only = host_hdr[1:].split("]", 1)[0] if host_hdr.startswith("[") else host_hdr.split(":", 1)[0]
            if host_only not in ("127.0.0.1", "localhost", "::1"):
                self._send_json(403, {"error": "forbidden: loopback host required"})
                return
        if self.command not in ("GET", "HEAD"):
            self._send_json(405, {"error": "method not allowed"})
            return
        tracker = getattr(self.server, "usage_tracker", None)
        snapshot = tracker.snapshot() if tracker is not None else {
            "boot_id": "",
            "requests": 0,
            "errors": 0,
            "input_tokens": 0,
            "cache_read_tokens": 0,
            "cache_creation_tokens": 0,
            "output_tokens": 0,
            "reasoning_tokens": 0,
            "cache_hit_requests": 0,
            "fallback_retries": 0,
            "updated_at": int(time.time()),
            "by_model": {},
        }
        self._send_json(200, snapshot)

    def _handle_health(self):
        spec = load_deploy_spec(self.server.spec_path)
        engine = str(spec.get("engine") or "").strip()
        headers = self._collect_upstream_headers(force_identity=True)
        probe_path = self.path
        if engine == "sd.cpp":
            # sd-server 未实现 /health 且对所有 API 路径强制验 API Key，
            # 内部使用本机 0600 密钥实时探测 /v1/models，仅返回健康态，绝不泄露凭据或绕过业务鉴权。
            probe_path = "/v1/models"
            has_auth = any(
                k.lower() in ("authorization", "x-api-key") and str(v or "").strip()
                for k, v in headers.items()
            )
            if not has_auth:
                sd_key = read_sd_api_key(self.server.spec_path)
                if sd_key:
                    headers["Authorization"] = f"Bearer {sd_key}"
        conn = None
        resp = None
        reusable = False
        try:
            conn, resp = self._open_upstream("GET", probe_path, headers, b"", timeout=3.0)
            body = _read_bounded(resp, 65536)
            reusable = bool(len(body) < 65536 and _is_upstream_response_reusable(conn, resp))
            status = resp.status
            ctype = resp.getheader("Content-Type") or "application/json; charset=utf-8"
            if 200 <= status < 300:
                if engine == "sd.cpp":
                    try:
                        parsed = json.loads(body.decode("utf-8"))
                    except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
                        parsed = None
                    models_list = parsed.get("data") if isinstance(parsed, dict) else None
                    if isinstance(models_list, list) and len(models_list) > 0:
                        self._send_json(200, {"status": "ok", "engine": "sd.cpp"})
                        return
                    self._send_json(
                        503,
                        {
                            "status": "unhealthy",
                            "error": "sd-server has no loaded model",
                            "upstream_status": status,
                        },
                    )
                    return
                self._send_raw(status, ctype, body)
                return
            self._send_json(
                503,
                {
                    "status": "unhealthy",
                    "error": "upstream health check failed",
                    "upstream_status": status,
                },
            )
        except Exception as exc:
            self._send_json(
                503,
                {
                    "status": "unhealthy",
                    "error": f"upstream unavailable: {redact_sensitive(str(exc), 120)}",
                },
            )
        finally:
            self._release_upstream(conn, reusable, resp=resp)

    def _handle_models(self):
        headers = self._collect_upstream_headers(force_identity=True)
        conn = None
        resp = None
        reusable = False
        try:
            conn, resp = self._open_upstream(
                "GET", self.path, headers, b"", timeout=min(30.0, self.server.effective_timeout())
            )
            status = resp.status
            ctype = resp.getheader("Content-Type") or "application/json; charset=utf-8"
            body = _read_bounded(resp, MAX_UPSTREAM_JSON_BYTES)
            reusable = bool(len(body) < MAX_UPSTREAM_JSON_BYTES and _is_upstream_response_reusable(conn, resp))
            if 200 <= status < 300:
                try:
                    parsed = json.loads(body.decode("utf-8"))
                except Exception:
                    self._send_raw(status, ctype, body)
                    return
                spec = load_deploy_spec(self.server.spec_path)
                enriched = enrich_models_payload(parsed, spec)
                self._send_json(status, enriched)
                return
            if status == 502 and not _looks_like_json_bytes(body, ctype):
                self._send_json(502, _build_bad_gateway_payload(self.path, "upstream returned non-JSON 502"))
                return
            self._send_raw(status, ctype, body)
        except Exception as exc:
            self._send_json(502, _build_bad_gateway_payload(self.path, str(exc)))
        finally:
            self._release_upstream(conn, reusable, resp=resp)

    def _handle_llm_post(self):
        gateway_tracked = (self.headers.get("X-Colab-Gateway-Tracked") or "").strip() == "1"
        try:
            raw_body = self._read_request_body()
        except PayloadTooLargeError as exc:
            self._send_json(413, _build_client_error_payload(self.path, "payload_too_large", str(exc)), force_close=True)
            return
        except RequestReadTimeoutError as exc:
            self._send_json(408, _build_client_error_payload(self.path, "request_timeout", str(exc)), force_close=True)
            return
        except BadRequestBodyError as exc:
            self._send_json(400, _build_client_error_payload(self.path, "invalid_request_error", str(exc)), force_close=True)
            return

        try:
            self.connection.settimeout(self.server.effective_timeout())
        except OSError:
            pass

        anthropic = is_anthropic_path(self.path)
        spec = load_deploy_spec(self.server.spec_path)
        spec_max_ctx = get_effective_max_context(spec)

        parsed_payload = None
        sanitized_payload = None
        send_body = raw_body

        if raw_body:
            try:
                candidate = json.loads(raw_body.decode("utf-8"))
            except Exception:
                candidate = None
            if isinstance(candidate, dict):
                parsed_payload = candidate
                if anthropic:
                    sanitized_payload = sanitize_messages_payload(candidate)
                else:
                    sanitized_payload = sanitize_openai_payload(candidate, path=self.path)
                sanitized_payload = _map_model_alias(sanitized_payload, spec)
                if sanitized_payload is not candidate:
                    send_body = json.dumps(sanitized_payload, ensure_ascii=False).encode("utf-8")

        headers = self._collect_upstream_headers(force_identity=True)
        if parsed_payload is not None and not any(k.lower() == "content-type" for k in headers):
            headers["Content-Type"] = "application/json"

        timeout = self.server.effective_timeout()
        clean_req_path = urllib.parse.urlsplit(self.path or "").path.rstrip("/")
        if anthropic:
            usage_protocol = "messages"
        elif clean_req_path == "/v1/responses" or clean_req_path.startswith("/v1/responses/"):
            usage_protocol = "responses"
        else:
            usage_protocol = "chat"
        should_track_remote = (not gateway_tracked) and (clean_req_path != "/v1/messages/count_tokens")
        req_model = str(
            (sanitized_payload.get("model") if isinstance(sanitized_payload, dict) else "")
            or (parsed_payload.get("model") if isinstance(parsed_payload, dict) else "")
            or spec.get("model_id")
            or ""
        ).strip()

        req_start_mono = time.monotonic()

        def _record_nonstream_error(err_status: int, retry_used: bool):
            if should_track_remote and hasattr(self.server, "usage_tracker") and self.server.usage_tracker is not None:
                try:
                    dur_ms = max(0, int(round((time.monotonic() - req_start_mono) * 1000.0)))
                    self.server.usage_tracker.record(
                        model_id=req_model,
                        status_code=err_status,
                        usage=None,
                        fallback_retry=retry_used,
                        protocol=usage_protocol,
                        ttft_ms=0,
                        duration_ms=dur_ms,
                        decode_tps=0.0,
                    )
                except Exception:
                    pass

        # 仅对真正生成端点 /v1/messages 开启失败降载重试；/v1/messages/count_tokens 属于只读计数，绝不裁剪消息避免返回虚假偏小 token 数
        allow_retry = (
            clean_req_path == "/v1/messages"
            and self.server.effective_fallback_retry()
            and isinstance(sanitized_payload, dict)
        )
        fallback_retry_used = False

        current_payload = sanitized_payload
        for attempt in (0, 1):
            conn = None
            try:
                conn, resp = self._open_upstream("POST", self.path, headers, send_body, timeout=timeout)
            except Exception as exc:
                _record_nonstream_error(502, fallback_retry_used)
                extra_h = [(FALLBACK_RETRY_HEADER, "1")] if fallback_retry_used else None
                self._send_json(502, _build_bad_gateway_payload(self.path, str(exc)), extra_headers=extra_h)
                return

            status = resp.status
            ctype = resp.getheader("Content-Type") or ""

            if status == 400:
                try:
                    err_body = _read_bounded(resp, MAX_UPSTREAM_JSON_BYTES)
                except Exception as exc:
                    try:
                        conn.close()
                    except Exception:
                        pass
                    _record_nonstream_error(502, fallback_retry_used)
                    extra_h = [(FALLBACK_RETRY_HEADER, "1")] if fallback_retry_used else None
                    self._send_json(502, _build_bad_gateway_payload(self.path, str(exc)), extra_headers=extra_h)
                    return
                finally:
                    try:
                        conn.close()
                    except Exception:
                        pass

                err_text = err_body.decode("utf-8", errors="replace")
                err_info = classify_upstream_error(400, err_text)
                if err_info is None:
                    # 普通非超限 400 原样透传，仅打脱敏后的结构骨架日志（零正文/零密钥/零 base64）
                    skeleton = _summarize_payload_skeleton(current_payload)
                    safe_path = redact_sensitive(urllib.parse.urlsplit(self.path or "").path, max_chars=120)
                    sys.stderr.write(
                        f"[compat_proxy] upstream 400 passthrough on {safe_path}: "
                        f"{skeleton} upstream={redact_sensitive(err_text, 200)}\n"
                    )
                    sys.stderr.flush()
                    _record_nonstream_error(400, fallback_retry_used)
                    extra_h = [(FALLBACK_RETRY_HEADER, "1")] if fallback_retry_used else None
                    self._send_raw(400, ctype or "application/json; charset=utf-8", err_body, extra_headers=extra_h)
                    return

                if attempt == 0 and allow_retry:
                    if err_info["kind"] == "vision_budget_exceeded":
                        retry_payload, changed = strip_old_images_for_fallback(sanitized_payload)
                    else:
                        retry_payload, changed = strip_old_thinking_for_fallback(sanitized_payload)
                    if changed:
                        fallback_retry_used = True
                        safe_path = redact_sensitive(urllib.parse.urlsplit(self.path or "").path, max_chars=120)
                        sys.stderr.write(
                            f"[compat_proxy] fallback retry (kind={err_info['kind']}) on {safe_path}\n"
                        )
                        sys.stderr.flush()
                        current_payload = retry_payload
                        send_body = json.dumps(retry_payload, ensure_ascii=False).encode("utf-8")
                        continue

                _record_nonstream_error(400, fallback_retry_used)
                extra_h = [(FALLBACK_RETRY_HEADER, "1")] if fallback_retry_used else None
                normalized = normalize_error_payload(self.path, err_info, spec_max_context=spec_max_ctx)
                self._send_json(400, normalized, extra_headers=extra_h)
                return

            if status == 502:
                try:
                    bad_body = _read_bounded(resp, 65536)
                except Exception:
                    bad_body = b""
                finally:
                    try:
                        conn.close()
                    except Exception:
                        pass
                _record_nonstream_error(502, fallback_retry_used)
                extra_h = [(FALLBACK_RETRY_HEADER, "1")] if fallback_retry_used else None
                if _looks_like_json_bytes(bad_body, ctype):
                    self._send_raw(502, ctype or "application/json; charset=utf-8", bad_body, extra_headers=extra_h)
                else:
                    self._send_json(502, _build_bad_gateway_payload(self.path, "upstream returned non-JSON 502"), extra_headers=extra_h)
                return

            # 2xx 及其他状态码：零缓冲流式透传（conn 交由 _stream_upstream_response 关闭）
            self._stream_upstream_response(
                conn,
                resp,
                fallback_retry_used=fallback_retry_used,
                track_usage=should_track_remote,
                usage_protocol=usage_protocol,
                usage_model=req_model,
                req_start_mono=req_start_mono,
            )
            return

    def _handle_passthrough(self):
        try:
            body = self._read_request_body()
        except PayloadTooLargeError as exc:
            self._send_json(413, _build_client_error_payload(self.path, "payload_too_large", str(exc)), force_close=True)
            return
        except RequestReadTimeoutError as exc:
            self._send_json(408, _build_client_error_payload(self.path, "request_timeout", str(exc)), force_close=True)
            return
        except BadRequestBodyError as exc:
            self._send_json(400, _build_client_error_payload(self.path, "invalid_request_error", str(exc)), force_close=True)
            return

        try:
            self.connection.settimeout(self.server.effective_timeout())
        except OSError:
            pass

        headers = self._collect_upstream_headers(force_identity=False)
        conn = None
        try:
            conn, resp = self._open_upstream(
                self.command, self.path, headers, body, timeout=self.server.effective_timeout()
            )
        except Exception as exc:
            self._send_json(502, _build_bad_gateway_payload(self.path, str(exc)))
            return

        if resp.status == 502:
            ctype = resp.getheader("Content-Type") or ""
            try:
                bad_body = _read_bounded(resp, 65536)
            except Exception:
                bad_body = b""
            finally:
                try:
                    conn.close()
                except Exception:
                    pass
            if _looks_like_json_bytes(bad_body, ctype):
                self._send_raw(502, ctype or "application/json; charset=utf-8", bad_body)
            else:
                self._send_json(502, _build_bad_gateway_payload(self.path, "upstream returned non-JSON 502"))
            return

        self._stream_upstream_response(conn, resp)

    def _dispatch(self):
        self._request_body_consumed = False
        try:
            read_timeout = getattr(self.server, "client_read_timeout_sec", DEFAULT_CLIENT_READ_TIMEOUT_SEC)
            self.connection.settimeout(read_timeout)
        except OSError:
            pass
        sem = getattr(self.server, "concurrency_sem", None)
        if sem is not None and not sem.acquire(blocking=False):
            self._send_json(
                503,
                _build_client_error_payload(self.path, "overloaded", "compat proxy concurrency limit reached"),
                force_close=True,
            )
            return
        try:
            clean_path = urllib.parse.urlsplit(self.path or "").path
            if clean_path == "/_compat/usage-stats":
                self._handle_usage_stats()
                return
            if self.command in ("GET", "HEAD") and clean_path == "/health":
                self._handle_health()
                return
            if self.command == "GET" and clean_path == "/v1/models":
                self._handle_models()
                return
            if self.command == "POST" and (is_anthropic_path(clean_path) or is_openai_llm_path(clean_path)):
                self._handle_llm_post()
                return
            self._handle_passthrough()
        finally:
            if sem is not None:
                sem.release()
            if not getattr(self, "close_connection", True):
                try:
                    self.connection.settimeout(DEFAULT_KEEPALIVE_TIMEOUT_SEC)
                except OSError:
                    pass

    def do_GET(self):
        self._dispatch()

    def do_HEAD(self):
        self._dispatch()

    def do_POST(self):
        self._dispatch()

    def do_PUT(self):
        self._dispatch()

    def do_DELETE(self):
        self._dispatch()

    def do_PATCH(self):
        self._dispatch()

    def do_OPTIONS(self):
        self._dispatch()


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Colab LLM 上下文兼容代理")
    parser.add_argument("--listen-host", default=DEFAULT_LISTEN_HOST)
    parser.add_argument("--listen-port", type=int, default=DEFAULT_LISTEN_PORT)
    parser.add_argument("--upstream-host", default=DEFAULT_UPSTREAM_HOST)
    parser.add_argument("--upstream-port", type=int, default=DEFAULT_UPSTREAM_PORT)
    parser.add_argument("--spec", default=DEFAULT_SPEC_PATH)
    parser.add_argument("--usage-counters-path", default=None)
    return parser


def main(argv=None):
    args = build_arg_parser().parse_args(argv)
    server = CompatProxyServer(
        (args.listen_host, args.listen_port),
        upstream_host=args.upstream_host,
        upstream_port=args.upstream_port,
        spec_path=args.spec,
        usage_counters_path=args.usage_counters_path,
    )
    sys.stderr.write(
        f"[compat_proxy] listening on {args.listen_host}:{args.listen_port} -> "
        f"{args.upstream_host}:{args.upstream_port} (spec={args.spec}, "
        f"timeout={server.effective_timeout()}s, max_body={server.effective_max_body_bytes()}, "
        f"fallback_retry={server.effective_fallback_retry()})\n"
    )
    sys.stderr.flush()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
