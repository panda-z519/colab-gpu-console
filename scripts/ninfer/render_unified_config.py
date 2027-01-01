#!/usr/bin/env python3
"""根据 deploy-spec.json 与 ninfer.env 渲染统一部署配置。

支持引擎：
- ninfer（NInfer TOML）
- ninfer-all（NInfer-all INI）
- llama.cpp（llama-server JSON）
- sd.cpp（sd-server JSON，支持 .gguf / .safetensors 多角色资产）
- vllm-omni（vllm-omni JSON，支持官方 Diffusers 图片/视频模型）
以及可选 frpc.toml。

所有配置值均严格禁止换行与控制字符注入，TOML 字符串经 JSON 安全转义，
全部输出文件设 0600 权限，且绝不将 HF_TOKEN 写入任何配置文件。
"""

import hashlib
import json
import os
import re
import sys
from pathlib import Path

SAFE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,254}\.(gguf|ninfer)$", re.I)
SAFE_MEDIA_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,254}\.(gguf|safetensors)$", re.I)
SAFE_SLUG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
HF_REPO_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,95}/[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
SAFE_PATTERN_RE = re.compile(r"^[A-Za-z0-9._*/?+\[\]-]{1,160}$")
SAFE_TOKEN_IDENT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$")
SAFE_SESSION_RE = re.compile(r"^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,63}$")
SAFE_BUDGET_RE = re.compile(r"^[1-9][0-9]{0,3}(?:MiB|GiB|MB|GB)$")
SAFE_DURATION_SEC_RE = re.compile(r"^[1-9][0-9]{0,3}s$")
SAFE_HOST_CACHE_RE = re.compile(r"^(?:auto|default|0B|[1-9][0-9]{0,3}(?:MiB|GiB|MB|GB))$")
SAFE_FRP_GROUP_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
LLM_ENGINES = frozenset({"ninfer", "ninfer-all", "llama.cpp"})
COMPAT_PROXY_ENGINES = frozenset({"ninfer", "ninfer-all", "llama.cpp", "sd.cpp"})
VALID_LLM_KV_DTYPES = frozenset({"fp8", "bf16", "int8", "nvfp4", "k8v4"})
VALID_SWA_KV_DTYPES = frozenset({"fp8", "bf16"})
VALID_PROPOSAL_HEADS = frozenset({"full", "optimized"})
VALID_NINFER_ALL_KV_DTYPES = frozenset({"bf16", "int8"})
NINFER_ALLOWED_ENGINE_ARGS = frozenset({
    "max_concurrency",
    "max_pending_requests",
    "pending_timeout",
    "kv_dtype",
    "swa_kv_dtype",
    "prefill_chunk",
    "memory_headroom",
    "host_cache_capacity",
    "proposal_head",
    "draft_tokens",
    "vision",
    "vision_memory_budget",
})
NINFER_ALL_ALLOWED_ENGINE_ARGS = frozenset({
    "max_concurrency",
    "kv_dtype",
    "vision",
})
LLAMA_INT_RANGES = {
    "ctx_size": (2048, 262144),
    "parallel": (1, 32),
    "cache_reuse": (0, 65536),
    "batch_size": (128, 16384),
    "ubatch_size": (64, 8192),
}
LLAMA_CACHE_TYPES = ("f16", "bf16", "q8_0", "q4_0")
LLAMA_ENUMS = {
    "cache_type_k": LLAMA_CACHE_TYPES,
    "cache_type_v": LLAMA_CACHE_TYPES,
    "flash_attn": ("auto", "on", "off"),
}
LLAMA_ALLOWED_ENGINE_ARGS = frozenset(LLAMA_INT_RANGES) | frozenset(LLAMA_ENUMS)
VALID_MODALITIES = frozenset({"text", "vision", "image", "video", "unknown"})
SD_ASSET_ROLES = frozenset({
    "model",
    "diffusion_model",
    "clip",
    "clip_l",
    "clip_g",
    "t5",
    "t5xxl",
    "llm",
    "llm_vision",
    "embeddings_connectors",
    "vae",
})
SD_ALLOWED_ENGINE_ARGS = frozenset({
    "quantization",
    "precision_variant",
    "cpu_offload",
    "offload_to_cpu",
    "vae_tiling",
    "clip_on_cpu",
    "vae_on_cpu",
    "diffusion_fa",
    "cfg_scale",
    "steps",
    "threads",
    "sampling_method",
})
VLLM_OMNI_ALLOWED_ENGINE_ARGS = frozenset({
    "quantization",
    "precision_variant",
    "cpu_offload",
    "vae_tiling",
    "dtype",
    "gpu_memory_utilization",
    "max_num_seqs",
    "enforce_eager",
    "allow_patterns",
})
VALID_VLLM_DTYPES = frozenset({"auto", "float16", "bfloat16", "float32", "fp8"})


def no_newlines(val: str, field: str) -> str:
    s = str(val)
    if "\r" in s or "\n" in s or "\x00" in s:
        sys.exit(f"配置字段 {field} 包含非法控制字符")
    return s


def no_control_chars(val: str, field: str) -> str:
    s = no_newlines(val, field)
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in s):
        sys.exit(f"配置字段 {field} 包含非法控制字符")
    return s


def toml_str(val: str, field: str) -> str:
    return json.dumps(no_newlines(val, field), ensure_ascii=False)


def require(name: str, env=None) -> str:
    source = os.environ if env is None else env
    val = source.get(name)
    if not val:
        sys.exit(f"缺少环境变量 {name}")
    return no_newlines(val, name)


def write_secret_file(path: Path, content: str):
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
    finally:
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass


def _validate_bool(val, field: str) -> bool:
    if not isinstance(val, bool):
        sys.exit(f"配置字段 {field} 必须为布尔值")
    return val


def _validate_int(val, field: str, lo: int, hi: int) -> int:
    if isinstance(val, bool) or not isinstance(val, int) or not (lo <= val <= hi):
        sys.exit(f"配置字段 {field} 超出合法整数范围 [{lo}, {hi}]")
    return val


def _validate_float(val, field: str, lo: float, hi: float) -> float:
    if isinstance(val, bool) or not isinstance(val, (int, float)) or not (lo <= float(val) <= hi):
        sys.exit(f"配置字段 {field} 超出合法数值范围 [{lo}, {hi}]")
    return float(val)


def _validate_allow_patterns(raw_patterns, field: str = "allow_patterns") -> list:
    if raw_patterns is None:
        return []
    if not isinstance(raw_patterns, list):
        sys.exit(f"配置字段 {field} 必须为字符串列表")
    cleaned = []
    for idx, item in enumerate(raw_patterns):
        if not isinstance(item, str):
            sys.exit(f"配置字段 {field}[{idx}] 必须为字符串")
        pat = no_control_chars(item, f"{field}[{idx}]").strip()
        if (
            not pat
            or pat.startswith("-")
            or pat.startswith("/")
            or "\\" in pat
            or ".." in pat
            or not SAFE_PATTERN_RE.fullmatch(pat)
        ):
            sys.exit(f"非法白名单模式 {field}[{idx}]：{item!r}")
        cleaned.append(pat)
    return cleaned


def _validate_modality(raw_val, default: str) -> str:
    if raw_val is None or str(raw_val).strip() == "":
        return default
    mod = no_control_chars(str(raw_val).strip(), "modality")
    if mod not in VALID_MODALITIES:
        sys.exit(f"非法模态标识：{mod!r}")
    return mod


def _validate_sd_engine_args(raw_args) -> dict:
    if raw_args is None:
        return {}
    if not isinstance(raw_args, dict):
        sys.exit("sd.cpp 的 engine_args 必须为对象")
    cleaned = {}
    for key, val in raw_args.items():
        k = no_control_chars(str(key), "engine_args.key")
        if k not in SD_ALLOWED_ENGINE_ARGS:
            sys.exit(f"未知的 sd.cpp engine_args 参数：{k!r}")
        if val is None:
            continue
        if k in ("cpu_offload", "offload_to_cpu", "vae_tiling", "clip_on_cpu", "vae_on_cpu", "diffusion_fa"):
            cleaned[k] = _validate_bool(val, f"engine_args.{k}")
        elif k == "steps":
            cleaned[k] = _validate_int(val, f"engine_args.{k}", 1, 200)
        elif k == "threads":
            cleaned[k] = _validate_int(val, f"engine_args.{k}", 1, 256)
        elif k == "cfg_scale":
            cleaned[k] = _validate_float(val, f"engine_args.{k}", 0.0, 30.0)
        else:
            sval = no_control_chars(str(val), f"engine_args.{k}").strip()
            if not sval or not SAFE_TOKEN_IDENT_RE.fullmatch(sval):
                sys.exit(f"非法的 sd.cpp engine_args.{k} 值：{val!r}")
            cleaned[k] = sval
    return cleaned


def _validate_vllm_omni_engine_args(raw_args) -> dict:
    if raw_args is None:
        return {}
    if not isinstance(raw_args, dict):
        sys.exit("vllm-omni 的 engine_args 必须为对象")
    cleaned = {}
    for key, val in raw_args.items():
        k = no_control_chars(str(key), "engine_args.key")
        if k not in VLLM_OMNI_ALLOWED_ENGINE_ARGS:
            sys.exit(f"未知的 vllm-omni engine_args 参数：{k!r}")
        if val is None:
            continue
        if k in ("cpu_offload", "vae_tiling", "enforce_eager"):
            cleaned[k] = _validate_bool(val, f"engine_args.{k}")
        elif k == "gpu_memory_utilization":
            cleaned[k] = _validate_float(val, f"engine_args.{k}", 0.1, 0.99)
        elif k == "max_num_seqs":
            cleaned[k] = _validate_int(val, f"engine_args.{k}", 1, 256)
        elif k == "dtype":
            sval = no_control_chars(str(val), "engine_args.dtype").strip().lower()
            if sval not in VALID_VLLM_DTYPES:
                sys.exit(f"非法的 vllm-omni dtype：{val!r}")
            cleaned[k] = sval
        elif k == "allow_patterns":
            cleaned[k] = _validate_allow_patterns(val, "engine_args.allow_patterns")
        else:
            sval = no_control_chars(str(val), f"engine_args.{k}").strip()
            if not sval or not SAFE_TOKEN_IDENT_RE.fullmatch(sval):
                sys.exit(f"非法的 vllm-omni engine_args.{k} 值：{val!r}")
            cleaned[k] = sval
    return cleaned


def _validate_ninfer_engine_args(raw_args) -> dict:
    if raw_args is None:
        return {}
    if not isinstance(raw_args, dict):
        sys.exit("ninfer 的 engine_args 必须为对象")
    cleaned = {}
    for key, val in raw_args.items():
        k = no_control_chars(str(key), "engine_args.key")
        if k not in NINFER_ALLOWED_ENGINE_ARGS:
            sys.exit(f"未知的 ninfer engine_args 参数：{k!r}")
        if val is None:
            continue
        if k == "max_concurrency":
            cleaned[k] = _validate_int(val, "engine_args.max_concurrency", 1, 32)
        elif k == "max_pending_requests":
            cleaned[k] = _validate_int(val, "engine_args.max_pending_requests", 1, 256)
        elif k == "pending_timeout":
            if not isinstance(val, str):
                sys.exit(f"非法的 ninfer engine_args.pending_timeout：{val!r}")
            sval = no_control_chars(val, "engine_args.pending_timeout").strip()
            if not SAFE_DURATION_SEC_RE.fullmatch(sval):
                sys.exit(f"非法的 ninfer engine_args.pending_timeout：{val!r}")
            cleaned[k] = sval
        elif k == "kv_dtype":
            if not isinstance(val, str):
                sys.exit(f"非法的 ninfer engine_args.kv_dtype：{val!r}")
            sval = no_control_chars(val, "engine_args.kv_dtype").strip().lower()
            if sval not in VALID_LLM_KV_DTYPES:
                sys.exit(f"非法的 ninfer engine_args.kv_dtype：{val!r}")
            cleaned[k] = sval
        elif k == "swa_kv_dtype":
            if not isinstance(val, str):
                sys.exit(f"非法的 ninfer engine_args.swa_kv_dtype：{val!r}")
            sval = no_control_chars(val, "engine_args.swa_kv_dtype").strip().lower()
            if sval not in VALID_SWA_KV_DTYPES:
                sys.exit(f"非法的 ninfer engine_args.swa_kv_dtype：{val!r}")
            cleaned[k] = sval
        elif k == "prefill_chunk":
            chunk_val = _validate_int(val, "engine_args.prefill_chunk", 256, 16384)
            if chunk_val % 128 != 0:
                sys.exit(f"非法的 ninfer engine_args.prefill_chunk（须为 128 的正整数倍）：{val!r}")
            cleaned[k] = chunk_val
        elif k == "memory_headroom":
            if not isinstance(val, str):
                sys.exit(f"非法的 ninfer engine_args.memory_headroom：{val!r}")
            sval = no_control_chars(val, "engine_args.memory_headroom").strip()
            if not SAFE_BUDGET_RE.fullmatch(sval):
                sys.exit(f"非法的 ninfer engine_args.memory_headroom：{val!r}")
            cleaned[k] = sval
        elif k == "host_cache_capacity":
            if not isinstance(val, str):
                sys.exit(f"非法的 ninfer engine_args.host_cache_capacity：{val!r}")
            sval = no_control_chars(val, "engine_args.host_cache_capacity").strip()
            if not SAFE_HOST_CACHE_RE.fullmatch(sval):
                sys.exit(f"非法的 ninfer engine_args.host_cache_capacity：{val!r}")
            cleaned[k] = sval
        elif k == "proposal_head":
            if not isinstance(val, str):
                sys.exit(f"非法的 ninfer engine_args.proposal_head：{val!r}")
            sval = no_control_chars(val, "engine_args.proposal_head").strip().lower()
            if sval not in VALID_PROPOSAL_HEADS:
                sys.exit(f"非法的 ninfer engine_args.proposal_head：{val!r}")
            cleaned[k] = sval
        elif k == "draft_tokens":
            cleaned[k] = _validate_int(val, "engine_args.draft_tokens", 1, 15)
        elif k == "vision":
            cleaned[k] = _validate_bool(val, "engine_args.vision")
        elif k == "vision_memory_budget":
            if not isinstance(val, str):
                sys.exit(f"非法的 ninfer engine_args.vision_memory_budget：{val!r}")
            sval = no_control_chars(val, "engine_args.vision_memory_budget").strip()
            if not SAFE_BUDGET_RE.fullmatch(sval):
                sys.exit(f"非法的 ninfer engine_args.vision_memory_budget：{val!r}")
            cleaned[k] = sval
    return cleaned


def _validate_ninfer_all_engine_args(raw_args) -> dict:
    if raw_args is None:
        return {}
    if not isinstance(raw_args, dict):
        sys.exit("ninfer-all 的 engine_args 必须为对象")
    cleaned = {}
    for key, val in raw_args.items():
        k = no_control_chars(str(key), "engine_args.key")
        if k not in NINFER_ALL_ALLOWED_ENGINE_ARGS:
            sys.exit(f"未知的 ninfer-all engine_args 参数：{k!r}")
        if val is None:
            continue
        if k == "max_concurrency":
            cleaned[k] = _validate_int(val, "engine_args.max_concurrency", 1, 32)
        elif k == "kv_dtype":
            if not isinstance(val, str):
                sys.exit(f"非法的 ninfer-all engine_args.kv_dtype：{val!r}")
            sval = no_control_chars(val, "engine_args.kv_dtype").strip().lower()
            if sval not in VALID_NINFER_ALL_KV_DTYPES:
                sys.exit(f"非法的 ninfer-all engine_args.kv_dtype（仅允许 bf16/int8）：{val!r}")
            cleaned[k] = sval
        elif k == "vision":
            cleaned[k] = _validate_bool(val, "engine_args.vision")
    return cleaned


def _validate_llama_engine_args(raw_args) -> dict:
    if raw_args is None:
        return {}
    if not isinstance(raw_args, dict):
        sys.exit("llama.cpp 的 engine_args 必须为对象")
    cleaned = {}
    for key, val in raw_args.items():
        k = no_control_chars(str(key), "engine_args.key")
        if k not in LLAMA_ALLOWED_ENGINE_ARGS:
            sys.exit(f"未知的 llama.cpp engine_args 参数：{k!r}")
        if val is None:
            continue
        if k in LLAMA_INT_RANGES:
            cleaned[k] = _validate_int(val, f"engine_args.{k}", *LLAMA_INT_RANGES[k])
        else:
            sval = no_control_chars(val, f"engine_args.{k}").strip(" ").lower() if isinstance(val, str) else ""
            if sval not in LLAMA_ENUMS[k]:
                sys.exit(f"非法的 llama.cpp engine_args.{k}：{val!r}")
            cleaned[k] = sval
    quantized = any(cleaned.get(k) in ("q8_0", "q4_0") for k in ("cache_type_k", "cache_type_v"))
    if quantized and cleaned.get("flash_attn") == "off":
        sys.exit("llama.cpp 量化 KV 缓存不支持 flash_attn=off")
    if cleaned.get("ubatch_size", 0) > cleaned.get("batch_size", 2048):
        sys.exit("llama.cpp 的 ubatch_size 不能超过 batch_size")
    if quantized:
        cleaned.setdefault("flash_attn", "on")
    return cleaned


def _resolve_env_concurrency(source_env, default: int = 16) -> int:
    raw = source_env.get("CONCURRENCY")
    if raw is None or str(raw).strip() == "":
        return default
    sval = no_control_chars(str(raw), "CONCURRENCY").strip()
    try:
        num = int(sval)
    except ValueError:
        sys.exit(f"非法的环境变量 CONCURRENCY：{raw!r}")
    return _validate_int(num, "CONCURRENCY", 1, 32)


def _resolve_frp_pool_count(source_env, default: int = 16) -> int:
    raw = source_env.get("FRP_POOL_COUNT")
    if raw is None or str(raw).strip() == "":
        return default
    try:
        num = int(no_control_chars(str(raw), "FRP_POOL_COUNT").strip())
    except ValueError:
        return default
    return max(1, min(64, num))


def _resolve_frp_tcp_mux(source_env) -> bool:
    """默认保持 tcpMux=true 与标准 frps.toml 默认配置协议一致；仅当 frps 端显式关闭 tcpMux 时设 FRP_TCP_MUX=false。"""
    raw = source_env.get("FRP_TCP_MUX")
    if raw is None or str(raw) == "":
        return True
    sval = no_control_chars(str(raw), "FRP_TCP_MUX").strip().lower()
    if sval in ("0", "false", "no", "off"):
        return False
    return True


def _resolve_llm_port(spec: dict, engine: str) -> int:
    if spec.get("compat_proxy") is True and engine in COMPAT_PROXY_ENGINES:
        raw_port = spec.get("upstream_port")
        port_val = 18081 if raw_port is None else raw_port
        return _validate_int(port_val, "upstream_port", 1024, 65535)
    return 18080


def _render_sd_cpp(spec: dict, out_dir: Path, api_token: str, model_id: str) -> Path:
    assets = spec.get("assets") or []
    if not isinstance(assets, list) or not assets:
        sys.exit("sd.cpp deploy-spec.json 缺少 assets")

    modality = _validate_modality(spec.get("modality"), "image")
    engine_args = _validate_sd_engine_args(spec.get("engine_args"))

    model_path = ""
    diffusion_model_path = ""
    clip_l_path = ""
    clip_g_path = ""
    t5_path = ""
    llm_path = ""
    llm_vision_path = ""
    embeddings_connectors_path = ""
    vae_path = ""

    for idx, asset in enumerate(assets):
        if not isinstance(asset, dict):
            sys.exit(f"assets[{idx}] 必须为对象")
        role = no_control_chars(str(asset.get("role") or "model").strip().lower(), f"assets[{idx}].role")
        if role not in SD_ASSET_ROLES:
            sys.exit(f"sd.cpp 不支持的资产角色：{role!r}")
        raw_name = asset.get("name")
        if not isinstance(raw_name, str):
            sys.exit(f"sd.cpp 非法模型文件名：{raw_name!r}")
        name = no_control_chars(raw_name, f"assets[{idx}].name")
        if "/" in name or "\\" in name or ".." in name or not SAFE_MEDIA_NAME_RE.fullmatch(name):
            sys.exit(f"非法 sd.cpp 资产文件名：{name!r}")
        full_path = f"/content/models/{name}"
        if role == "model":
            model_path = full_path
        elif role == "diffusion_model":
            diffusion_model_path = full_path
        elif role in ("clip", "clip_l"):
            clip_l_path = full_path
        elif role == "clip_g":
            clip_g_path = full_path
        elif role in ("t5", "t5xxl"):
            t5_path = full_path
        elif role == "llm":
            llm_path = full_path
        elif role == "llm_vision":
            llm_vision_path = full_path
        elif role == "embeddings_connectors":
            embeddings_connectors_path = full_path
        elif role == "vae":
            vae_path = full_path

    if not model_path and not diffusion_model_path:
        sys.exit("sd.cpp 至少需要 model 或 diffusion_model 角色资产")
    if diffusion_model_path and not model_path:
        has_enc = bool(clip_l_path or clip_g_path or t5_path or llm_path)
        if not has_enc or not vae_path:
            missing_parts = []
            if not has_enc:
                missing_parts.append("文本编码器（llm/clip/t5）")
            if not vae_path:
                missing_parts.append("VAE")
            sys.exit(f"sd.cpp 多组件 diffusion_model 缺少必需组件：{'、'.join(missing_parts)}（已拦截防止假上线）")

    sd_cfg = {
        "model_path": model_path,
        "diffusion_model_path": diffusion_model_path,
        "clip_path": clip_l_path,
        "clip_l_path": clip_l_path,
        "clip_g_path": clip_g_path,
        "t5_path": t5_path,
        "llm_path": llm_path,
        "llm_vision_path": llm_vision_path,
        "embeddings_connectors_path": embeddings_connectors_path,
        "vae_path": vae_path,
        "model_id": no_control_chars(model_id, "model_id"),
        "modality": modality,
        "host": "127.0.0.1",
        "port": _resolve_llm_port(spec, "sd.cpp"),
        "api_key": api_token,
        "engine_args": engine_args,
    }
    out_path = out_dir / "sd-server.json"
    write_secret_file(out_path, json.dumps(sd_cfg, ensure_ascii=False, indent=2))
    return out_path


def _render_vllm_omni(spec: dict, out_dir: Path, api_token: str, model_id: str) -> Path:
    modality = _validate_modality(spec.get("modality"), "image")
    engine_args = _validate_vllm_omni_engine_args(spec.get("engine_args"))

    assets = spec.get("assets") or []
    if not isinstance(assets, list):
        sys.exit("vllm-omni 的 assets 必须为列表")

    spec_repo_raw = spec.get("repo")
    spec_repo = ""
    if spec_repo_raw is not None and str(spec_repo_raw).strip() != "":
        spec_repo = no_control_chars(str(spec_repo_raw).strip(), "repo")
        if not HF_REPO_RE.fullmatch(spec_repo):
            sys.exit(f"非法 Hugging Face 仓库名：{spec_repo!r}")

    model_dir = ""
    repo = spec_repo
    allow_patterns = list(engine_args.get("allow_patterns") or [])

    for idx, asset in enumerate(assets):
        if not isinstance(asset, dict):
            sys.exit(f"assets[{idx}] 必须为对象")
        role = no_control_chars(str(asset.get("role") or "diffusers_repo").strip().lower(), f"assets[{idx}].role")
        raw_name = asset.get("name")
        if raw_name is not None and str(raw_name) != "":
            name = no_control_chars(str(raw_name), f"assets[{idx}].name")
            if "/" in name or "\\" in name or ".." in name:
                sys.exit(f"非法 vllm-omni 资产名：{name!r}")
            if role == "diffusers_repo":
                if not SAFE_SLUG_RE.fullmatch(name):
                    sys.exit(f"非法 diffusers_repo 目录名：{name!r}")
                model_dir = f"/content/models/{name}"
            else:
                if not SAFE_MEDIA_NAME_RE.fullmatch(name):
                    sys.exit(f"非法 vllm-omni 资产文件名：{name!r}")
                if not model_dir:
                    model_dir = f"/content/models/{name}"
        asset_repo_raw = asset.get("repo")
        if asset_repo_raw is not None and str(asset_repo_raw).strip() != "":
            asset_repo = no_control_chars(str(asset_repo_raw).strip(), f"assets[{idx}].repo")
            if not HF_REPO_RE.fullmatch(asset_repo):
                sys.exit(f"非法资产 Hugging Face 仓库名：{asset_repo!r}")
            if not repo or role == "diffusers_repo":
                repo = asset_repo
        if asset.get("allow_patterns") is not None:
            allow_patterns = _validate_allow_patterns(asset.get("allow_patterns"), f"assets[{idx}].allow_patterns")

    if not model_dir and not repo:
        sys.exit("vllm-omni 缺少有效的 diffusers_repo 资产或 repo 标识")

    precision_variant = str(engine_args.get("precision_variant") or "")
    cpu_offload = bool(engine_args.get("cpu_offload", False))
    vae_tiling = bool(engine_args.get("vae_tiling", False))

    omni_cfg = {
        "model_dir": model_dir,
        "repo": repo,
        "model_id": no_control_chars(model_id, "model_id"),
        "modality": modality,
        "host": "127.0.0.1",
        "port": 18080,
        "api_key": api_token,
        "precision_variant": precision_variant,
        "cpu_offload": cpu_offload,
        "vae_tiling": vae_tiling,
        "allow_patterns": allow_patterns,
        "engine_args": {k: v for k, v in engine_args.items() if k != "allow_patterns"},
    }
    out_path = out_dir / "vllm-omni.json"
    write_secret_file(out_path, json.dumps(omni_cfg, ensure_ascii=False, indent=2))
    return out_path


def render_config(spec: dict, out_dir: Path, env=None):
    source_env = os.environ if env is None else env
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    api_token = require("API_TOKEN", env=source_env)
    frp_token = no_newlines(source_env.get("FRP_TOKEN", "").strip(), "FRP_TOKEN")
    vps_host = no_newlines(source_env.get("VPS_HOST", "").strip(), "VPS_HOST")
    use_vps_frp = bool(vps_host and frp_token)

    engine = no_newlines(spec.get("engine") or "ninfer", "engine")
    model_id = no_newlines(spec.get("model_id") or source_env.get("MODEL_ID", "qwen4-35b-a3b-uncensored"), "model_id")

    if use_vps_frp:
        session_raw = (source_env.get("NINFER_SESSION") or "").strip()
        acct_raw = str(source_env.get("COLAB_ACCOUNT_ID") or "default").strip().lower()
        if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,31}", acct_raw):
            acct_raw = "default"
        if session_raw and SAFE_SESSION_RE.fullmatch(session_raw):
            proxy_name = f"ninfer-{session_raw}" if acct_raw == "default" else f"ninfer-{acct_raw}--{session_raw}"
        else:
            proxy_name = "ninfer" if acct_raw == "default" else f"ninfer-{acct_raw}"
        raw_lb_group = source_env.get("FRP_LB_GROUP")
        if raw_lb_group is None or str(raw_lb_group).strip() == "":
            lb_group = "ninfer-pool"
        else:
            lb_group = no_control_chars(str(raw_lb_group), "FRP_LB_GROUP").strip()
            if not SAFE_FRP_GROUP_RE.fullmatch(lb_group):
                sys.exit(f"非法的环境变量 FRP_LB_GROUP：{raw_lb_group!r}")
        lb_key = hashlib.sha256(f"{frp_token}:{lb_group}".encode("utf-8")).hexdigest()[:24]
        try:
            frp_server_port = int(source_env.get("FRP_SERVER_PORT", "7000") or 7000)
            if not (1 <= frp_server_port <= 65535):
                frp_server_port = 7000
        except ValueError:
            frp_server_port = 7000
        try:
            frp_remote_port = int(source_env.get("FRP_REMOTE_PORT", "28080") or 28080)
            if not (1 <= frp_remote_port <= 65535):
                frp_remote_port = 28080
        except ValueError:
            frp_remote_port = 28080
        frp_tcp_mux = _resolve_frp_tcp_mux(source_env)
        frp_pool_count = _resolve_frp_pool_count(source_env, default=16)
        transport_lines = [
            "transport.tls.enable = true",
            f"transport.tcpMux = {'true' if frp_tcp_mux else 'false'}",
            f"transport.poolCount = {frp_pool_count}",
        ]
        frpc = (
            f"serverAddr = {toml_str(vps_host, 'VPS_HOST')}\n"
            f"serverPort = {frp_server_port}\n"
            'auth.method = "token"\n'
            f"auth.token = {toml_str(frp_token, 'FRP_TOKEN')}\n"
            + "\n".join(transport_lines)
            + "\n\n"
            "[[proxies]]\n"
            f"name = {toml_str(proxy_name, 'proxy_name')}\n"
            'type = "tcp"\n'
            'localIP = "127.0.0.1"\n'
            "localPort = 18080\n"
            f"remotePort = {frp_remote_port}\n"
            f"loadBalancer.group = {toml_str(lb_group, 'lb_group')}\n"
            f"loadBalancer.groupKey = {toml_str(lb_key, 'lb_key')}\n"
            'healthCheck.type = "http"\n'
            'healthCheck.path = "/health"\n'
            "healthCheck.timeoutSeconds = 3\n"
            "healthCheck.maxFailed = 3\n"
            "healthCheck.intervalSeconds = 10\n"
        )
        write_secret_file(out_dir / "frpc.toml", frpc)
    else:
        print("未配置 VPS_HOST/FRP_TOKEN，跳过 frpc.toml 渲染（使用本机 SSH 端口转发模式）")

    if engine == "sd.cpp":
        _render_sd_cpp(spec, out_dir, api_token, model_id)
        print(f"已为引擎 {engine} 渲染统一配置到 {out_dir}")
        return

    if engine == "vllm-omni":
        _render_vllm_omni(spec, out_dir, api_token, model_id)
        print(f"已为引擎 {engine} 渲染统一配置到 {out_dir}")
        return

    max_context = max(2048, min(524288, int(spec.get("max_context") or 32768)))
    assets = spec.get("assets") or []
    if not assets:
        sys.exit("deploy-spec.json 缺少 assets")

    model_asset = next((a for a in assets if a.get("role") != "ngram"), assets[0])
    ngram_asset = next((a for a in assets if a.get("role") == "ngram"), None)

    model_name = str(model_asset.get("name") or "")
    if not SAFE_NAME_RE.fullmatch(model_name):
        sys.exit(f"非法模型文件名：{model_name!r}")
    model_path = f"/content/models/{model_name}"

    ngram_path = ""
    if ngram_asset:
        ngram_name = str(ngram_asset.get("name") or "")
        if not SAFE_NAME_RE.fullmatch(ngram_name):
            sys.exit(f"非法 ngram 文件名：{ngram_name!r}")
        ngram_path = f"/content/models/{ngram_name}"

    engine_port = _resolve_llm_port(spec, engine)

    if engine == "ninfer":
        ea = _validate_ninfer_engine_args(spec.get("engine_args"))
        if "vision_memory_budget" in ea:
            vision_budget = ea["vision_memory_budget"]
        else:
            vision_budget = no_newlines(
                source_env.get("VISION_MEMORY_BUDGET", "1GiB").strip() or "1GiB",
                "VISION_MEMORY_BUDGET",
            )
            if not SAFE_BUDGET_RE.fullmatch(vision_budget):
                vision_budget = "1GiB"
        max_concurrency = (
            ea["max_concurrency"] if "max_concurrency" in ea else _resolve_env_concurrency(source_env, 16)
        )
        max_pending = ea.get("max_pending_requests", 64)
        pending_timeout = ea.get("pending_timeout", "90s")
        kv_dtype = ea.get("kv_dtype", "fp8")
        swa_kv_dtype = ea.get("swa_kv_dtype", "fp8")
        prefill_chunk = ea.get("prefill_chunk", 2048)
        memory_headroom = ea.get("memory_headroom", "512MiB")
        host_cache_cap = ea.get("host_cache_capacity", "auto")
        proposal_head = ea.get("proposal_head", "full")
        draft_tokens = ea.get("draft_tokens", 7)
        vision_enabled = ea.get("vision", True)
        context_cache_block = "[context_cache]\nprefix_reuse = true\n"
        if host_cache_cap != "auto":
            context_cache_block += f"host_capacity = {toml_str(host_cache_cap, 'host_cache_capacity')}\n"
        toml = (
            "[model]\n"
            f"path = {toml_str(model_path, 'model_path')}\n"
            f"vision = {'true' if vision_enabled else 'false'}\n\n"
            "[engine]\n"
            "device = 0\n"
            f"max_context = {max_context}\n"
            f"max_concurrency = {max_concurrency}\n"
            f"max_pending_requests = {max_pending}\n"
            f"pending_timeout = {toml_str(pending_timeout, 'pending_timeout')}\n"
            f"kv_dtype = {toml_str(kv_dtype, 'kv_dtype')}\n"
            f"swa_kv_dtype = {toml_str(swa_kv_dtype, 'swa_kv_dtype')}\n"
            'linear_state_dtype = "fp32"\n'
            'ple_placement = "auto"\n'
            'context_capacity = "auto"\n'
            f"memory_headroom = {toml_str(memory_headroom, 'memory_headroom')}\n"
            f"prefill_chunk = {prefill_chunk}\n"
            "cuda_graph = true\n\n"
            f"{context_cache_block}\n"
            "[speculative]\n"
            'backend = "dflash2"\n'
            f"draft_tokens = {draft_tokens}\n"
            f"proposal_head = {toml_str(proposal_head, 'proposal_head')}\n\n"
            "[vision]\n"
            f"memory_budget = {toml_str(vision_budget, 'VISION_MEMORY_BUDGET')}\n\n"
            "[generation]\n"
            "max_tokens = 32768\n\n"
            "[server]\n"
            'host = "127.0.0.1"\n'
            f"port = {engine_port}\n"
            f"api_key = {toml_str(api_token, 'API_TOKEN')}\n"
            f"model_id = {toml_str(model_id, 'model_id')}\n"
        )
        write_secret_file(out_dir / "ninfer.local.toml", toml)
    elif engine == "ninfer-all":
        ea = _validate_ninfer_all_engine_args(spec.get("engine_args"))
        max_concurrency = (
            ea["max_concurrency"] if "max_concurrency" in ea else _resolve_env_concurrency(source_env, 8)
        )
        if "kv_dtype" in ea:
            kv_dtype = ea["kv_dtype"]
        else:
            raw_kv = no_control_chars(str(source_env.get("KV_DTYPE", "bf16")), "KV_DTYPE").strip().lower()
            kv_dtype = raw_kv or "bf16"
            if kv_dtype not in VALID_NINFER_ALL_KV_DTYPES:
                sys.exit(f"非法的环境变量 KV_DTYPE（ninfer-all 仅允许 bf16/int8）：{source_env.get('KV_DTYPE')!r}")
        vision_enabled = ea.get("vision", True)
        lines = [f"model = {model_path}"]
        if ngram_path:
            lines.append(f"ngram-table = {ngram_path}")
        lines += [
            f"model-id = {model_id}",
            "host = 127.0.0.1",
            f"port = {engine_port}",
            f"api-key = {api_token}",
            f"max-context = {max_context}",
            "kv-capacity = auto",
            f"max-concurrency = {max_concurrency}",
            f"kv-dtype = {kv_dtype}",
            f"vision = {'true' if vision_enabled else 'false'}",
            "spec = dflash2",
            "draft-tokens = 6",
            "draft-min-p = 0.6",
            "",
        ]
        write_secret_file(out_dir / "ninfer-a100.ini", "\n".join(lines))
    elif engine == "llama.cpp":
        ea = _validate_llama_engine_args(spec.get("engine_args"))
        llama_cfg = {
            "model_path": model_path,
            "model_id": model_id,
            "host": "127.0.0.1",
            "port": engine_port,
            "api_key": api_token,
            "ctx_size": min(max_context, 65536),
            "ngl": 999,
            "parallel": 4,
            "flash_attn": "auto",
            "cache_reuse": 256,
            **ea,
        }
        write_secret_file(out_dir / "llama-server.json", json.dumps(llama_cfg, ensure_ascii=False, indent=2))
    else:
        sys.exit(f"不支持的推理引擎：{engine}")

    print(f"已为引擎 {engine} 渲染统一配置到 {out_dir}")


def main():
    if len(sys.argv) < 3:
        sys.exit("用法: render_unified_config.py <deploy-spec.json> <out_dir>")
    spec_path = Path(sys.argv[1])
    out_dir = Path(sys.argv[2])
    spec = json.loads(spec_path.read_text(encoding="utf-8"))
    render_config(spec, out_dir)


if __name__ == "__main__":
    main()
