#!/usr/bin/env python3
"""Colab 控制台模型目录、Google Drive 实时索引、Hugging Face 模态分类搜索与严格显存匹配引擎。

仅依赖 Python 标准库，无第三方包依赖。
设计约束（按已确认方案）：
1. 支持文本/视觉 LLM（.ninfer / .gguf）与图片/视频双引擎（sd.cpp / vllm-omni）；
2. 默认公开免登录模式，支持可选 HF_TOKEN 解锁门控模型，严禁回显或日志泄漏明文令牌；
3. 严格只跑用户选定的首选模型，绝不降级换小模型；选定模型后自动匹配兼容 GPU 机型，
   显存不足或引擎不兼容的机型明确标注原因并禁止勾选/启动；
4. 非内置模型的字节大小由后端 Drive 索引或 HF 文件树权威元数据核验，严防伪造小体积绕过显存门槛。
"""

import hashlib
import json
import math
import os
import re
import shutil
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime
from pathlib import Path

try:
    from . import engine_capabilities as _eng_cap
except ImportError:
    import engine_capabilities as _eng_cap

GIB = 1024 ** 3
HF_API_BASE = "https://huggingface.co"
HF_REPO_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,95}/[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
SAFE_BASENAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,254}\.(gguf|ninfer|safetensors|diffusers)$", re.I)
SAFE_PATH_SEGMENT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,254}$")
SAFE_ALLOW_PATTERN_RE = re.compile(r"^(?:[A-Za-z0-9][A-Za-z0-9._+/*?-]{0,159}|\*\.[A-Za-z0-9._-]{1,32})$")
SHARDED_GGUF_RE = re.compile(r"-\d{5}-of-\d{5}\.gguf$", re.I)
SHARDED_SAFETENSORS_RE = re.compile(r"-\d{5}-of-\d{5}\.safetensors$", re.I)
HF_TOKEN_REDACT_RE = re.compile(r"hf_[A-Za-z0-9]{6,}")

MODALITY_META = {
    "text": {"id": "text", "label": "文本对话", "short": "文本", "icon": "💬"},
    "vision": {"id": "vision", "label": "图文理解", "short": "视觉", "icon": "👁️"},
    "image": {"id": "image", "label": "图片生成", "short": "图片", "icon": "🎨"},
    "video": {"id": "video", "label": "视频生成", "short": "视频", "icon": "🎬"},
    "unknown": {"id": "unknown", "label": "通用/待识别", "short": "通用", "icon": "📦"},
}
VALID_MODALITIES = ("all", "text", "vision", "image", "video", "unknown")
VALID_ENGINES = ("ninfer", "ninfer-all", "llama.cpp", "sd.cpp", "vllm-omni")
VALID_ASSET_ROLES = (
    "model",
    "ngram",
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
    "diffusers_repo",
)
MEDIA_ENGINES = ("sd.cpp", "vllm-omni")

_MODALITY_PIPELINE_TAGS = {
    "video": "text-to-video",
    "image": "text-to-image",
    "vision": "image-text-to-text",
    "text": "text-generation",
}

_PIPELINE_TAG_TO_MODALITY = {
    "text-to-video": "video",
    "image-to-video": "video",
    "video-to-video": "video",
    "text-to-image": "image",
    "image-to-image": "image",
    "unconditional-image-generation": "image",
    "inpainting": "image",
    "image-text-to-text": "vision",
    "video-text-to-text": "vision",
    "visual-question-answering": "vision",
    "document-question-answering": "vision",
    "image-to-text": "vision",
    "any-to-any": "vision",
    "text-generation": "text",
    "conversational": "text",
    "feature-extraction": "text",
    "text2text-generation": "text",
    "fill-mask": "text",
    "question-answering": "text",
    "summarization": "text",
    "translation": "text",
}

_VIDEO_TAGS = {
    "text-to-video", "image-to-video", "video-to-video", "video-generation",
    "wan", "wan2", "wan2.1", "wan2.2", "ltx", "ltx-video", "ltx2", "ltx-2",
    "hunyuanvideo", "hunyuan-video", "cogvideox", "cogvideo", "mochi", "mochi-1",
    "skyreels", "pyramid-flow", "allegro", "svd", "stable-video-diffusion", "stepvideo",
}
_IMAGE_TAGS = {
    "text-to-image", "image-to-image", "image-generation",
    "flux", "flux.1", "flux.2", "flux2", "sdxl", "stable-diffusion",
    "stable-diffusion-xl", "stable-diffusion-3", "sd3", "sd3.5",
    "qwen-image", "z-image", "hidream", "glm-image", "kolors", "pixart",
    "auraflow", "aura-flow", "sana", "lumina", "playground", "hunyuan-dit",
    "hunyuandit", "hunyuan-image", "kandinsky", "chroma", "omnigen",
}
_VISION_TAGS = {
    "image-text-to-text", "video-text-to-text", "visual-question-answering",
    "document-question-answering", "image-to-text", "vision", "vlm", "multimodal",
    "qwen2-vl", "qwen2.5-vl", "qwen3-vl", "llava", "internvl", "minicpm-v",
    "pixtral", "idefics", "paligemma", "molmo", "cogvlm", "florence",
}
_TEXT_TAGS = {
    "text-generation", "conversational", "llm", "causal-lm", "text-generation-inference",
}

_VIDEO_NAME_RE = re.compile(
    r"(?:^|[^a-z0-9])("
    r"wan[._-]?2(?:[._-][0-9]+)?|wan[0-9]|ltx[._-]?video|ltx[._-]?2|"
    r"hunyuan[._-]?video|cogvideox?|mochi[._-]?1|skyreels|animatediff|"
    r"svd|stable[._-]?video|t2v|i2v|v2v|video[._-]?gen|stepvideo|pyramid[._-]?flow"
    r")(?:$|[^a-z0-9])",
    re.I,
)
_IMAGE_NAME_RE = re.compile(
    r"(?:^|[^a-z0-9])("
    r"flux(?:[._-]?[12])?|qwen[._-]?image|z[._-]?image|sd[._-]?xl|sd[._-]?3(?:\.?5)?|"
    r"sd[._-]?1\.?5|sd[._-]?2\.?1|stable[._-]?diffusion|hidream|glm[._-]?image|"
    r"minimax[._-]?h3[._-]?image|p[._-]?h3[._-]?image|ernie[._-]?image|longcat[._-]?image|ovis[._-]?image|"
    r"kolors|pixart|auraflow|sana|lumina|hunyuan[._-]?dit|hunyuan[._-]?image|"
    r"chroma|pony[._-]?diffusion|illustrious|juggernaut|dreamshaper|realvis|"
    r"realistic[._-]?vision|cyberrealistic|majicmix|animagine|counterfeit|"
    r"deliberate|epicrealism|playground[._-]?v[0-9]|kandinsky|omnigen|t2i|i2i"
    r")(?:$|[^a-z0-9])",
    re.I,
)
_VISION_NAME_RE = re.compile(
    r"(?:^|[^a-z0-9])("
    r"vl|vlm|vision|mmproj|llava|internvl|minicpm[._-]?v|pixtral|idefics|"
    r"paligemma|molmo|qvq|glm[._-]?4v|cogvlm|yi[._-]?vl|deepseek[._-]?vl|florence"
    r")(?:$|[^a-z0-9])",
    re.I,
)
_TEXT_LLM_NAME_RE = re.compile(
    r"(?:^|[^a-z0-9])("
    r"qwen[0-9.]*|llama[0-9.]*|deepseek|mistral|mixtral|gemma[0-9.]*|phi[._-]?[0-9.]*|"
    r"baichuan|chatglm|glm[._-]?[345]|internlm|command[._-]?r|smollm|olmo|nemotron|"
    r"falcon|starcoder|codellama|codestral|devstral|qwq|instruct|chat|gguf|ninfer|"
    r"gpt[._-]?oss|kimi|minimax"
    r")(?:$|[^a-z0-9])",
    re.I,
)
_LORA_TOKEN_RE = re.compile(
    r"(?:^|[^a-z0-9])(lora|lycoris|locon|loha|dora|peft)(?:$|[^a-z0-9])",
    re.I,
)
_DIFFUSION_SUBCOMPONENT_RE = re.compile(
    r"(?:^|[^a-z0-9])("
    r"vae|ae|clip|clip[._-]?l|clip[._-]?g|t5|t5xxl|umt5|text[._-]?encoder|"
    r"controlnet|ip[._-]?adapter|adapter[._-]?model|mmproj|upscaler|esrgan|lora|lycoris"
    r")(?:$|[^a-z0-9])",
    re.I,
)
_DIT_MULTI_COMPONENT_RE = re.compile(
    r"(?:^|[^a-z0-9])("
    r"flux(?:[._-]?[12])?|sd[._-]?3(?:\.?5)?|qwen[._-]?image|z[._-]?image|"
    r"minimax[._-]?h3(?:[._-]?image)?|p[._-]?h3[._-]?image|ernie[._-]?image|longcat[._-]?image|ovis[._-]?image|"
    r"hidream|glm[._-]?image|chroma|hunyuan[._-]?dit|hunyuan[._-]?image|"
    r"lumina|auraflow|sana|wan[._-]?2?|ltx[._-]?video|ltx[._-]?2|cogvideox?|dit|transformer"
    r")(?:$|[^a-z0-9])",
    re.I,
)
_SPLIT_COMPONENT_DIR_SEGMENTS = frozenset({
    "diffusion_models",
    "diffusion_model",
    "unet",
    "transformer",
    "transformers",
    "text_encoders",
    "text_encoder",
    "clip",
    "vae",
    "loras",
    "lora",
    "controlnet",
})
_PROMPT_ENHANCER_RE = re.compile(
    r"(?:^|[^a-z0-9])(pe|prompt[._-]?enhancer|enhancer)(?:$|[^a-z0-9])",
    re.I,
)
_SD_STANDALONE_CKPT_RE = re.compile(
    r"(?:^|[^a-z0-9])("
    r"sdxl|sd[._-]?xl|sd[._-]?1\.?5|sd[._-]?2\.?1|v1[._-]?5|stable[._-]?diffusion[._-]?(?:xl|v1|1\.5|2\.1)|"
    r"juggernaut|dreamshaper|realvis|realistic[._-]?vision|cyberrealistic|majicmix|"
    r"animagine|counterfeit|deliberate|epicrealism|pony[._-]?diffusion|illustrious|checkpoint"
    r")(?:$|[^a-z0-9])",
    re.I,
)
_DIFFUSERS_MODEL_EXTS = (".safetensors", ".bin", ".pt", ".pth")
_DIFFUSERS_CONFIG_EXTS = (".json", ".txt", ".model", ".tiktoken", ".vocab", ".merges", ".py")

# 6 种官方 Colab API v1beta 实测可用 GPU 机型目录
# 注意：A100 High-RAM 80GB 保留 id="a100"（会话名 a100-ninfer），100% 兼容历史配置与状态文件
GPU_CATALOG = [
    {
        "id": "g4",
        "label": "G4 (RTX PRO 6000)",
        "short": "G4 96G",
        "vram_gb": 96,
        "api_gpu": "G4",
        "high_mem": False,
        "session": "g4-ninfer",
        "engines": ["ninfer", "ninfer-all", "llama.cpp", "vllm-omni", "sd.cpp"],
        "note": "96GB Blackwell · 大模型/视频生成首选",
    },
    {
        "id": "h100",
        "label": "H100 (80GB)",
        "short": "H100 80G",
        "vram_gb": 80,
        "api_gpu": "H100",
        "high_mem": False,
        "session": "h100-ninfer",
        "engines": ["ninfer-all", "llama.cpp", "vllm-omni", "sd.cpp"],
        "note": "80GB Hopper · 高吞吐推理与生图/视频",
    },
    {
        "id": "a100",
        "label": "A100 High-RAM (80GB)",
        "short": "A100 80G",
        "vram_gb": 80,
        "api_gpu": "A100",
        "high_mem": True,
        "session": "a100-ninfer",
        "engines": ["ninfer-all", "llama.cpp", "vllm-omni", "sd.cpp"],
        "note": "80GB High-RAM · 稳定兜底与视频模型",
    },
    {
        "id": "a100_std",
        "label": "A100 Standard (40GB)",
        "short": "A100 40G",
        "vram_gb": 40,
        "api_gpu": "A100",
        "high_mem": False,
        "session": "a100_std-ninfer",
        "engines": ["ninfer-all", "llama.cpp", "vllm-omni", "sd.cpp"],
        "note": "40GB 标准内存 · 中大型模型与生图",
    },
    {
        "id": "l4",
        "label": "L4 (24GB)",
        "short": "L4 24G",
        "vram_gb": 24,
        "api_gpu": "L4",
        "high_mem": False,
        "session": "l4-ninfer",
        "engines": ["llama.cpp", "sd.cpp", "vllm-omni"],
        "note": "24GB Ada · 14B~32B GGUF / 生图 / 轻量视频",
    },
    {
        "id": "t4",
        "label": "T4 (16GB)",
        "short": "T4 16G",
        "vram_gb": 16,
        "api_gpu": "T4",
        "high_mem": False,
        "session": "t4-ninfer",
        "engines": ["llama.cpp", "sd.cpp", "vllm-omni"],
        "note": "16GB Turing · 7B~14B GGUF / 低显存生图",
    },
]

GPU_BY_ID = {item["id"]: item for item in GPU_CATALOG}
VALID_GPU_IDS = tuple(item["id"] for item in GPU_CATALOG)

# 已知内置模型组合（保留原 Qwen4 G4 与 A100 精确 SHA256 与多文件元数据）
BUILTIN_MODELS = [
    {
        "id": "qwen4-35b-a3b-allowa4",
        "name": "Qwen4-35B-A3B Uncensored (allowA4 · NInfer)",
        "model_id": "qwen4-35b-a3b-uncensored",
        "format": "ninfer",
        "engine": "ninfer",
        "repo": "tuolaku/qwen4_35b_a3b_uncensored_allowA4.ninfer",
        "file": "qwen4_35b_a3b_uncensored_allowA4.ninfer",
        "size_bytes": 34205650948,
        "min_vram_gb": 44,
        "max_context": 524288,
        "aliases": ["qwen4-35b-a3b-uncensored-512k"],
        "assets": [
            {
                "role": "model",
                "name": "qwen4_35b_a3b_uncensored_allowA4.ninfer",
                "remote_path": "qwen4_35b_a3b_uncensored_allowA4.ninfer",
                "size": 34205650948,
                "sha256": "c5b3cd1dabd7f2e57b185aa5a918f9b3c6e1f3b35b175df7161ccc26915e6b5c",
                "repo": "tuolaku/qwen4_35b_a3b_uncensored_allowA4.ninfer",
            }
        ],
        "builtin": True,
        "note": "原 G4 专用满血 NInfer 版本（FP8 KV + 视觉，约 31.9 GiB）",
    },
    {
        "id": "qwen4-35b-a3b-iq3-xxs-v3",
        "name": "Qwen4-35B-A3B IQ3_XXS + N-gram (NInfer-all)",
        "model_id": "qwen4-35b-a3b-uncensored",
        "format": "ninfer",
        "engine": "ninfer-all",
        "repo": "WaveCut/Qwen4-35B-A3B-GSQ-RCO-IQ3_XXS-Uncensored-NInfer-v3",
        "file": "Qwen4-35B-A3B-GSQ-RCO-IQ3_XXS-Uncensored-ninfer-v3.ninfer",
        "size_bytes": 17282912512 + 40960921600,
        "min_vram_gb": 68,
        "max_context": 262144,
        "aliases": ["qwen4-35b-a3b-uncensored-256k"],
        "assets": [
            {
                "role": "model",
                "name": "Qwen4-35B-A3B-GSQ-RCO-IQ3_XXS-Uncensored-ninfer-v3.ninfer",
                "remote_path": "Qwen4-35B-A3B-GSQ-RCO-IQ3_XXS-Uncensored-ninfer-v3.ninfer",
                "size": 17282912512,
                "sha256": "bbcb5eb33261278e528545b193057efe8d8e542eda5c921015bea70895c9176a",
                "repo": "WaveCut/Qwen4-35B-A3B-GSQ-RCO-IQ3_XXS-Uncensored-NInfer-v3",
            },
            {
                "role": "ngram",
                "name": "Qwen4-35B-A3B-ngram-table-BF16-ninfer-v3.ninfer",
                "remote_path": "Qwen4-35B-A3B-ngram-table-BF16-ninfer-v3.ninfer",
                "size": 40960921600,
                "sha256": "2dae82829102881527d4f8401146638d121c784cdbd622dd7661d9a6ae3d5c7b",
                "repo": "WaveCut/Qwen4-35B-A3B-ngram-table-NInfer-v3",
            },
        ],
        "builtin": True,
        "note": "NInfer-all 双文件版（主权重 + BF16 N-gram 表，共 54.2 GiB，A100 80G 推荐；G4 96G 强烈优先选上方满血 allowA4 · 512K）",
    },
]

BUILTIN_BY_ID = {m["id"]: m for m in BUILTIN_MODELS}
BUILTIN_ASSET_NAMES = {
    asset["name"]
    for m in BUILTIN_MODELS
    for asset in m["assets"]
}

DRIVE_INDEX_TTL = 300.0
DRIVE_INDEX_STALE_TTL = 45.0
DRIVE_STORAGE_BUFFER_BYTES = 512 * 1024 * 1024  # 回传安全余量 512 MiB
DRIVE_INDEX_LOCK = threading.Lock()
DRIVE_SCAN_RUN_LOCK = threading.Lock()
_DRIVE_REFRESH_STATE = {
    "refreshing": False,
    "conf_path": "",
    "event": None,
    "generation": 0,
}
DRIVE_INDEX_CACHE = {
    "checked_monotonic": 0.0,
    "checked_at": "",
    "available": False,
    "stale": False,
    "files": [],
    "quota": {"known": False},
    "error": "",
    "rclone_bin": "",
    "conf_path": "",
    "generation": 0,
}


def _clone_model_dict(model):
    """轻量复制模型字典与资产列表，替代高频 json.loads(json.dumps(...)) 开销。"""
    cloned = dict(model)
    assets = model.get("assets")
    if isinstance(assets, list):
        copied_assets = []
        for a in assets:
            if isinstance(a, dict):
                ca = dict(a)
                if isinstance(ca.get("allow_patterns"), list):
                    ca["allow_patterns"] = list(ca["allow_patterns"])
                copied_assets.append(ca)
            else:
                copied_assets.append(a)
        cloned["assets"] = copied_assets
    compat = model.get("compatible_gpus")
    if isinstance(compat, list):
        cloned["compatible_gpus"] = list(compat)
    engine_args = model.get("engine_args")
    if isinstance(engine_args, dict):
        cloned["engine_args"] = dict(engine_args)
    aliases = model.get("aliases")
    if isinstance(aliases, list):
        cloned["aliases"] = list(aliases)
    return cloned


def _snapshot_drive_cache(refreshing=False):
    snap = {}
    for k, v in DRIVE_INDEX_CACHE.items():
        if k in ("checked_monotonic", "generation"):
            continue
        if isinstance(v, list):
            snap[k] = [dict(x) if isinstance(x, dict) else x for x in v]
        elif isinstance(v, dict):
            snap[k] = dict(v)
        else:
            snap[k] = v
    snap["refreshing"] = bool(refreshing)
    return snap


def _read_drive_disk_snapshot(conf_path, snap_path, drive_dir="LLM_Models"):
    """从磁盘快照快速加载上次成功索引，仅在存在 rclone.conf 且目录名一致时启用。"""
    if not conf_path.is_file() or not snap_path.is_file():
        return None
    try:
        snap = json.loads(snap_path.read_text(encoding="utf-8"))
        if not isinstance(snap, dict):
            return None
        snap_dir = snap.get("drive_dir")
        # 兼容老快照（无 drive_dir 字段仅允许匹配默认 LLM_Models）；新快照严格按目录隔离防串显
        if snap_dir is None:
            if drive_dir != "LLM_Models":
                return None
        elif str(snap_dir) != str(drive_dir):
            return None
        snap_files = snap.get("files")
        if isinstance(snap_files, list) and snap_files:
            quota = snap.get("quota") if isinstance(snap.get("quota"), dict) else {"known": False}
            return {
                "checked_at": str(snap.get("checked_at") or ""),
                "files": snap_files,
                "quota": quota,
                "drive_dir": str(drive_dir),
            }
    except Exception:
        pass
    return None


def format_storage_size(size_bytes):
    """格式化存储空间，自动按 GiB / TiB 展示。"""
    try:
        n = max(0, int(size_bytes or 0))
    except (TypeError, ValueError):
        return "0 GiB"
    gib = n / (1024 ** 3)
    if gib >= 1024:
        return f"{gib / 1024:.2f} TiB"
    if gib >= 100:
        return f"{gib:.1f} GiB"
    return f"{gib:.2f} GiB"


def probe_drive_quota(rclone_bin, conf_path):
    """通过 rclone about gdrive: --json 探测云盘总容量与剩余可用空间。"""
    empty = {"known": False, "total": 0, "used": 0, "free": 0, "trashed": 0, "total_text": "", "used_text": "", "free_text": "", "free_gb": 0.0, "used_pct": 0.0}
    if not rclone_bin or not Path(conf_path).is_file():
        return empty
    try:
        proc = subprocess.run(
            [rclone_bin, "about", "gdrive:", "--config", str(conf_path), "--json"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=15,
        )
        if proc.returncode != 0:
            return empty
        data = json.loads(proc.stdout or "{}")
        if not isinstance(data, dict):
            return empty
        total = int(data.get("total") or 0)
        used = int(data.get("used") or 0)
        trashed = int(data.get("trashed") or 0)
        free = int(data.get("free") if data.get("free") is not None else max(0, total - used))
        if total <= 0 and free <= 0:
            return empty
        used_pct = round((used / total) * 100, 1) if total > 0 else 0.0
        return {
            "known": True,
            "total": total,
            "used": used,
            "free": free,
            "trashed": trashed,
            "total_text": format_storage_size(total),
            "used_text": format_storage_size(used),
            "free_text": format_storage_size(free),
            "free_gb": format_size_gb(free),
            "used_pct": used_pct,
        }
    except Exception:
        return empty


def evaluate_drive_storage_fit(model_obj, drive_files_by_name, quota, auto_cache_drive=True):
    """校验云盘剩余空间是否足以存下当前模型尚未缓存的缺件。"""
    drive_map = drive_files_by_name or {}
    assets = (model_obj or {}).get("assets") or []
    missing_bytes = 0
    for a in assets:
        if not isinstance(a, dict):
            continue
        st, _ = check_asset_drive_status(a, drive_map)
        if st != "hit":
            missing_bytes += max(0, int(a.get("size") or 0))
    if not assets and str((model_obj or {}).get("drive_status") or "") != "hit":
        missing_bytes = max(0, int((model_obj or {}).get("size_bytes") or 0))

    if not auto_cache_drive or missing_bytes <= 0:
        return {
            "checked": True,
            "needed": False,
            "sufficient": True,
            "missing_bytes": missing_bytes,
            "missing_text": format_storage_size(missing_bytes),
            "free_bytes": int((quota or {}).get("free") or 0),
            "free_text": str((quota or {}).get("free_text") or ""),
            "reason": "",
        }
    if not (quota or {}).get("known"):
        return {
            "checked": False,
            "needed": True,
            "sufficient": True,
            "missing_bytes": missing_bytes,
            "missing_text": format_storage_size(missing_bytes),
            "free_bytes": 0,
            "free_text": "",
            "reason": "云盘剩余容量暂未获取（回传前将在远端复检）",
        }

    free_bytes = int(quota.get("free") or 0)
    required_bytes = missing_bytes + DRIVE_STORAGE_BUFFER_BYTES
    sufficient = free_bytes >= required_bytes
    reason = ""
    if not sufficient:
        reason = (
            f"云盘剩余 {format_storage_size(free_bytes)}，不足以存下待回传模型 "
            f"{format_storage_size(missing_bytes)}（含 0.5 GiB 安全余量）；"
            "请清理云盘空间，或关闭「顺手存一份到云盘」开关后即可正常开抢"
        )
    return {
        "checked": True,
        "needed": True,
        "sufficient": sufficient,
        "missing_bytes": missing_bytes,
        "missing_text": format_storage_size(missing_bytes),
        "free_bytes": free_bytes,
        "free_text": format_storage_size(free_bytes),
        "reason": reason,
    }

# HF 文件元数据短期权威缓存：(repo, remote_path) -> {size, sha256, ts}
HF_META_TTL = 600.0
HF_META_LOCK = threading.Lock()
HF_META_CACHE = {}


def format_size_gb(size_bytes):
    if not size_bytes or size_bytes <= 0:
        return 0.0
    return round(float(size_bytes) / GIB, 2)


def redact_hf_token(text, hf_token=""):
    """对文本中的 Hugging Face 令牌执行脱敏，绝不回显明文。"""
    out = str(text or "")
    tok = str(hf_token or "").strip()
    if len(tok) >= 6:
        out = out.replace(tok, "***")
        encoded = urllib.parse.quote(tok, safe="")
        if encoded and encoded != tok:
            out = out.replace(encoded, "***")
    return HF_TOKEN_REDACT_RE.sub("***", out)


def get_modality_meta(modality):
    key = str(modality or "").strip().lower()
    return dict(MODALITY_META.get(key) or MODALITY_META["unknown"])


def _extract_sibling_paths(repo_meta=None, siblings=None):
    paths = []
    seen = set()
    sources = []
    if siblings is not None:
        sources.append(siblings)
    if isinstance(repo_meta, dict) and isinstance(repo_meta.get("siblings"), list):
        sources.append(repo_meta.get("siblings"))
    for seq in sources:
        if not isinstance(seq, (list, tuple)):
            continue
        for item in seq:
            if isinstance(item, str):
                p = item.strip()
            elif isinstance(item, dict):
                p = str(item.get("rfilename") or item.get("path") or item.get("name") or "").strip()
            else:
                p = ""
            if p and p not in seen:
                seen.add(p)
                paths.append(p)
    return paths


def classify_filename_modality(filename):
    """基于文件名启发式判定模态（用于 Google Drive 列表项与无元数据的本地路径）。"""
    raw = str(filename or "").strip()
    if not raw:
        return "unknown"
    name = Path(raw).name
    low = name.lower()
    if _VIDEO_NAME_RE.search(low):
        return "video"
    if _IMAGE_NAME_RE.search(low):
        return "image"
    if _VISION_NAME_RE.search(low) or "mmproj" in low or "-vl-" in low or low.endswith("-vl"):
        return "vision"
    if low.endswith((".gguf", ".ninfer")):
        return "text"
    if _TEXT_LLM_NAME_RE.search(low):
        return "text"
    return "unknown"


def classify_hf_modality(repo_meta, siblings=None):
    """Hugging Face 三层联合模态分类器。

    第 1 层：权威 pipeline_tag；
    第 2 层：tags + library_name 兜底；
    第 3 层：仓库名与文件树启发式。
    返回标准枚举值：text / vision / image / video / unknown。
    """
    meta = repo_meta if isinstance(repo_meta, dict) else {}

    # 第 1 层：权威 pipeline_tag
    ptag = str(meta.get("pipeline_tag") or "").strip().lower()
    if ptag in _PIPELINE_TAG_TO_MODALITY:
        return _PIPELINE_TAG_TO_MODALITY[ptag]

    # 收集第 2 层标签与库名
    raw_tags = meta.get("tags") if isinstance(meta.get("tags"), (list, tuple)) else []
    tags = {str(t or "").strip().lower() for t in raw_tags if str(t or "").strip()}
    lib = str(meta.get("library_name") or "").strip().lower()
    repo_id = str(meta.get("id") or meta.get("modelId") or meta.get("repo") or "").strip()
    repo_low = repo_id.lower()
    sibling_paths = _extract_sibling_paths(meta, siblings)
    sibling_lows = [p.lower() for p in sibling_paths]
    has_model_index = any(Path(p).name == "model_index.json" for p in sibling_lows)

    # 第 2 层：tags + library_name
    if tags & _VIDEO_TAGS:
        return "video"
    if tags & _IMAGE_TAGS:
        return "image"
    if tags & _VISION_TAGS:
        return "vision"
    if tags & _TEXT_TAGS:
        return "text"

    # 第 3 层：仓库名与文件树启发式（视频 > 图片 > 视觉 > diffusers默认生图 > 文本LLM）
    if _VIDEO_NAME_RE.search(repo_low) or any(_VIDEO_NAME_RE.search(p) for p in sibling_lows):
        return "video"
    if _IMAGE_NAME_RE.search(repo_low) or any(_IMAGE_NAME_RE.search(p) for p in sibling_lows):
        return "image"
    if (
        "-vl-" in repo_low
        or repo_low.endswith("-vl")
        or _VISION_NAME_RE.search(repo_low)
        or any(("mmproj" in p or "-vl-" in p or _VISION_NAME_RE.search(p)) for p in sibling_lows)
    ):
        return "vision"

    # diffusers 库或含 model_index.json 且非视频，按生图归类
    if lib == "diffusers" or "diffusers" in tags or has_model_index:
        return "image"

    # 常见 LLM（含 GGUF/NInfer 或知名对话模型家族名）
    if any(p.endswith((".gguf", ".ninfer")) for p in sibling_lows) or _TEXT_LLM_NAME_RE.search(repo_low):
        return "text"

    return "unknown"


def is_lora_repo(repo_meta=None, sibling_paths=None):
    """识别纯 LoRA 补丁仓（无 model_index.json 且无完整主干权重）。"""
    meta = repo_meta if isinstance(repo_meta, dict) else {}
    paths = list(sibling_paths) if sibling_paths is not None else _extract_sibling_paths(meta)
    lows = [p.lower() for p in paths]
    if any(Path(p).name == "model_index.json" for p in lows):
        return False

    repo_id = str(meta.get("id") or meta.get("modelId") or meta.get("repo") or "").strip().lower()
    raw_tags = meta.get("tags") if isinstance(meta.get("tags"), (list, tuple)) else []
    tags = {str(t or "").strip().lower() for t in raw_tags if str(t or "").strip()}
    lib = str(meta.get("library_name") or "").strip().lower()

    has_lora_tag = bool(tags & {"lora", "lycoris", "dora", "peft"}) or lib == "peft"
    has_lora_name = bool(_LORA_TOKEN_RE.search(repo_id))
    weight_paths = [p for p in lows if p.endswith((".safetensors", ".bin", ".pt", ".ckpt", ".gguf", ".ninfer"))]
    has_adapter_files = any(
        Path(p).name in ("adapter_config.json", "adapter_model.safetensors", "adapter_model.bin")
        for p in lows
    )
    all_weights_look_lora = bool(weight_paths) and all(
        (_LORA_TOKEN_RE.search(Path(p).name) or Path(p).name in ("adapter_model.safetensors", "adapter_model.bin"))
        for p in weight_paths
    )
    has_full_llm_weight = any(
        p.endswith((".gguf", ".ninfer")) and not _LORA_TOKEN_RE.search(Path(p).name)
        for p in lows
    )

    if has_full_llm_weight and not has_lora_name and not has_lora_tag:
        return False
    if has_lora_tag or has_lora_name or has_adapter_files or all_weights_look_lora:
        return True
    return False


def _is_diffusion_subcomponent(filename):
    low = Path(str(filename or "")).name.lower()
    return bool(_DIFFUSION_SUBCOMPONENT_RE.search(low))


def _path_parent_segments(remote_path):
    raw = str(remote_path or "").replace("\\", "/").strip("/")
    if "/" not in raw:
        return ()
    return tuple(seg.lower() for seg in raw.split("/")[:-1] if seg)


def _is_in_split_component_dir(remote_path):
    parents = _path_parent_segments(remote_path)
    return any(seg in _SPLIT_COMPONENT_DIR_SEGMENTS or seg in _AUX_NON_MAIN_DIR_SEGMENTS for seg in parents)


def _repo_has_split_component_layout(sibling_paths):
    """判断仓库文件树是否属于 ComfyUI/拆分多组件目录结构（如 diffusion_models/ + text_encoders/ + vae/）。"""
    dirs = set()
    for p in (sibling_paths or ()):
        dirs.update(_path_parent_segments(p))
    if dirs & {"diffusion_models", "diffusion_model", "unet", "transformer", "transformers"}:
        return True
    if ("vae" in dirs) and bool(dirs & {"text_encoders", "text_encoder", "clip"}):
        return True
    return False


_AUX_NON_MAIN_DIR_SEGMENTS = frozenset({
    "loras",
    "lora",
    "controlnet",
    "upscale_models",
    "upscalers",
    "clip_vision",
    "style_models",
    "model_patches",
    "embeddings",
    "ipadapter",
    "ip_adapter",
    "audio_encoders",
})


def _classify_comfy_component_role(remote_path, has_explicit_dit_dir=False):
    """按权威目录优先、平铺文件名兜底的规则，识别 ComfyUI 多组件仓库中的单文件资产角色。"""
    rpath = str(remote_path or "").replace("\\", "/").strip("/")
    fname = Path(rpath).name
    low_f = fname.lower()
    stem = Path(fname).stem.lower()
    parents = set(_path_parent_segments(rpath))

    # 1. 排除明确的非主干辅助目录与常见辅助/LoRA/视觉投影权重
    if _LORA_TOKEN_RE.search(low_f) or (parents & _AUX_NON_MAIN_DIR_SEGMENTS):
        return ""
    if any(k in low_f for k in ("mmproj", "upscaler", "esrgan", "controlnet", "ip_adapter", "ip-adapter")):
        return ""

    # 2. 权威子目录优先判定（防止 diffusion_models/qwen_image_*.safetensors 被文件名 qwen 误判成 llm）
    if parents & {"diffusion_models", "diffusion_model", "unet", "transformer", "transformers"}:
        return "diffusion_model"
    if "vae" in parents:
        if any(bad in low_f for bad in ("audio", "video_vae", "taesd")):
            return ""
        return "vae"
    if parents & {"text_encoders", "text_encoder", "clip"}:
        if _PROMPT_ENHANCER_RE.search(stem):
            return ""
        if re.search(r"(?:^|[^a-z0-9])clip[._-]?g(?:$|[^a-z0-9])", stem):
            return "clip_g"
        if re.search(r"(?:^|[^a-z0-9])clip(?:[._-]?l)?(?:$|[^a-z0-9])", stem):
            return "clip_l"
        if re.search(r"(?:^|[^a-z0-9])(t5xxl|t5[._-]?xxl|umt5|t5)(?:$|[^a-z0-9])", stem):
            return "t5xxl"
        return "llm"

    # 3. 无权威子目录（平铺根目录）的文件名启发式判定
    if re.search(r"(?:^|[^a-z0-9])(vae|ae)(?:$|[^a-z0-9])", stem):
        if any(bad in low_f for bad in ("audio", "video_vae", "taesd")):
            return ""
        return "vae"
    if re.search(r"(?:^|[^a-z0-9])clip[._-]?g(?:$|[^a-z0-9])", stem):
        return "clip_g"
    if re.search(r"(?:^|[^a-z0-9])clip(?:[._-]?l)?(?:$|[^a-z0-9])", stem):
        return "clip_l"
    if re.search(r"(?:^|[^a-z0-9])(t5xxl|t5[._-]?xxl|umt5|t5)(?:$|[^a-z0-9])", stem):
        return "t5xxl"
    # 避免把 qwen_image / glm_image 等生图主干名误判为 llm 文本编码器
    if (
        not re.search(r"(?:^|[^a-z0-9])(image|img|dit|unet|flux|sdxl|sd3)(?:$|[^a-z0-9])", stem)
        and re.search(
            r"(?:^|[^a-z0-9])(text[._-]?encoder|qwen[0-9.]*[._-]?vl|qwen[0-9]+|llama[0-9]*|gemma[0-9]*|mistral)(?:$|[^a-z0-9])",
            stem,
        )
    ):
        if _PROMPT_ENHANCER_RE.search(stem):
            return ""
        return "llm"

    # 若仓库已有显式 diffusion_models/ 等主干目录，其他未识别目录文件不再兜底当主干
    if has_explicit_dit_dir and parents:
        return ""
    return "diffusion_model"


def _repo_theme_tokens(repo_id):
    tail = str(repo_id or "").rsplit("/", 1)[-1].lower()
    raw_tokens = [t for t in re.split(r"[^a-z0-9]+", tail) if len(t) >= 2]
    stop = {"comfy", "org", "image", "img", "model", "models", "gguf", "fp8", "bf16", "fp16", "pruned"}
    return [t for t in raw_tokens if t not in stop]


def _score_companion_candidate(repo_id, node_info, drive_map):
    """给同角色的伴生组件候选打分（主题匹配 > sd.cpp 稳健量化 > Drive 命中 > 轻量优先）。"""
    fname = node_info["name"]
    low = fname.lower()
    tokens = _repo_theme_tokens(repo_id)
    theme_hits = sum(1 for tok in tokens if tok in low)
    # 量化格式兼容优先级（sd.cpp 原生支持 gguf / int8_convrot / fp8 / bf16 / fp16，避开 gptq / awq / nvfp4）
    if low.endswith(".gguf"):
        fmt_score = 40
    elif any(k in low for k in ("int8_convrot", "fp8", "fp16", "bf16", "fp32", "int8")):
        fmt_score = 30
    elif any(k in low for k in ("gptq", "awq", "nvfp4")):
        fmt_score = 5
    else:
        fmt_score = 20
    # 常见标准多模态编码器关键词加分（如 qwen3vl_32b / t5xxl / clip_l）
    vl_bonus = 15 if any(k in low for k in ("vl", "t5xxl", "umt5", "clip_l", "clip_g")) else 0
    drive_bonus = 8 if fname in (drive_map or {}) else 0
    size_gb = float(node_info.get("size") or 0) / GIB
    # 同等主题与格式下，略偏好体积适中的文件（避免 100GB fp32 压过 fp16）
    return (theme_hits * 100 + fmt_score + vl_bonus + drive_bonus, -size_gb)


def _select_comfy_companions(repo_id, encoder_nodes, vae_nodes, drive_map):
    """从仓库内文本编码器与 VAE 候选中选出与 sd.cpp 最匹配的一套伴生组件。"""
    if not encoder_nodes or not vae_nodes:
        return []
    selected = []
    by_role = {}
    for item in encoder_nodes:
        by_role.setdefault(item["role"], []).append(item)

    if "llm" in by_role and not (by_role.keys() & {"clip_l", "clip_g", "t5xxl"}):
        best_llm = max(by_role["llm"], key=lambda x: _score_companion_candidate(repo_id, x, drive_map))
        selected.append(best_llm)
    else:
        for role in ("clip_l", "clip_g", "t5xxl", "llm"):
            cands = by_role.get(role)
            if not cands:
                continue
            best = max(cands, key=lambda x: _score_companion_candidate(repo_id, x, drive_map))
            selected.append(best)

    best_vae = max(vae_nodes, key=lambda x: _score_companion_candidate(repo_id, x, drive_map))
    selected.append(best_vae)
    return selected


def _collect_comfy_multicomponent_roles(sibling_paths):
    """提取生图仓库中可组装的 ComfyUI 多组件角色集合。"""
    has_explicit_dit_dir = any(
        bool(set(_path_parent_segments(p)) & {"diffusion_models", "diffusion_model", "unet", "transformer", "transformers"})
        for p in (sibling_paths or ())
    )
    roles = set()
    for p in (sibling_paths or ()):
        fname = Path(str(p or "")).name
        fmt = detect_model_format(fname)
        if fmt not in ("safetensors", "gguf"):
            continue
        if is_sharded_gguf(fname) or is_sharded_safetensors(fname):
            continue
        role = _classify_comfy_component_role(p, has_explicit_dit_dir=has_explicit_dit_dir)
        if role:
            roles.add(role)
    return roles


def _repo_has_comfy_multicomponent_sd(sibling_paths):
    """判断生图仓库是否同时具备可组装的 DiT 主干 + 文本编码器 + VAE（不要求 model_index.json）。"""
    roles = _collect_comfy_multicomponent_roles(sibling_paths)
    return (
        "diffusion_model" in roles
        and bool(roles & {"clip_l", "clip_g", "t5xxl", "llm"})
        and "vae" in roles
    )


def _is_standalone_sd_checkpoint(repo_id, filename, modality, remote_path="", sibling_paths=None):
    """判断单文件 .safetensors / .gguf 是否属于可由 sd.cpp 独立运行的完整生图模型（非残缺 DiT 主干）。"""
    if modality != "image":
        return False
    rpath = str(remote_path or filename or "")
    fname = Path(str(filename or rpath)).name
    low_f = fname.lower()
    low_r = str(repo_id or "").lower()
    if _LORA_TOKEN_RE.search(low_f) or _is_diffusion_subcomponent(low_f):
        return False
    if is_sharded_gguf(fname) or is_sharded_safetensors(fname):
        return False
    # 位于 ComfyUI 拆分组件子目录（如 diffusion_models/、unet/、transformer/）或仓内存在拆分目录结构的，绝非单文件完整 Checkpoint
    if _is_in_split_component_dir(rpath) or _repo_has_split_component_layout(sibling_paths):
        return False
    # 现代多组件 DiT 架构（FLUX/SD3/Qwen-Image/Z-Image/MiniMax-H3-Image/HiDream 等）单独一个主干文件缺编码器/VAE
    if _DIT_MULTI_COMPONENT_RE.search(low_f) or _DIT_MULTI_COMPONENT_RE.search(low_r):
        return False
    # 传统 SDXL / SD1.5 / SD2.1 及社区融合 Checkpoint 可由 sd.cpp 单文件独立运行
    if _SD_STANDALONE_CKPT_RE.search(low_f) or _SD_STANDALONE_CKPT_RE.search(low_r):
        return True
    # 明确为 image 模态且不在多组件 DiT 列表/拆分目录内的单文件 .safetensors 完整权重
    if low_f.endswith(".safetensors"):
        return True
    return False


def detect_model_format(filename):
    low = (filename or "").lower()
    if low.endswith(".gguf"):
        return "gguf"
    if low.endswith(".ninfer"):
        return "ninfer"
    if low.endswith(".safetensors"):
        return "safetensors"
    if low.endswith(".diffusers"):
        return "diffusers"
    return ""


def is_sharded_gguf(filename):
    return bool(SHARDED_GGUF_RE.search(filename or ""))


def is_sharded_safetensors(filename):
    return bool(SHARDED_SAFETENSORS_RE.search(filename or ""))


def validate_safe_basename(filename):
    """严格校验模型文件名：禁止路径、隐藏名、前导连字符及非白名单扩展名。"""
    name = str(filename or "").strip()
    if not name or "/" in name or "\\" in name or ".." in name or "\r" in name or "\n" in name or "\x00" in name:
        return ""
    if not SAFE_BASENAME_RE.fullmatch(name):
        return ""
    return name


def validate_safe_remote_path(remote_path, allow_diffusers_index=False):
    """逐段校验 HF 仓库内相对路径：防路径遍历、绝对路径及前导 `-` 参数注入。"""
    raw = str(remote_path or "").strip().lstrip("/")
    if not raw or "\\" in raw or "\r" in raw or "\n" in raw or "\x00" in raw:
        return ""
    parts = raw.split("/")
    if len(parts) > 8:
        return ""
    for seg in parts[:-1]:
        if not seg or seg in (".", "..") or not SAFE_PATH_SEGMENT_RE.fullmatch(seg):
            return ""
    last = parts[-1]
    if allow_diffusers_index and last == "model_index.json":
        return "/".join(parts)
    if not validate_safe_basename(last):
        return ""
    return "/".join(parts)


def _validate_safe_tree_path(remote_path):
    """校验 Diffusers 仓库文件树内任意相对路径安全性（防路径遍历、控制字符与前导连字符）。"""
    raw = str(remote_path or "").strip().lstrip("/")
    if not raw or "\\" in raw or "\r" in raw or "\n" in raw or "\x00" in raw:
        return ""
    parts = raw.split("/")
    if len(parts) > 8:
        return ""
    for seg in parts:
        if not seg or seg in (".", "..") or not SAFE_PATH_SEGMENT_RE.fullmatch(seg):
            return ""
    return "/".join(parts)


def _sanitize_allow_patterns(patterns, strict=False):
    if patterns is None:
        return []
    if not isinstance(patterns, list):
        if strict:
            raise ValueError("allow_patterns 必须为字符串列表")
        return []
    out = []
    seen = set()
    for p in patterns[:128]:
        s = str(p or "").strip()
        if not s:
            continue
        if (
            s.startswith("/")
            or s.startswith("-")
            or "\\" in s
            or ".." in s
            or "\r" in s
            or "\n" in s
            or "\x00" in s
            or not SAFE_ALLOW_PATTERN_RE.fullmatch(s)
        ):
            if strict:
                raise ValueError(f"非法的 allow_patterns 条目：{p!r}")
            continue
        if s not in seen:
            seen.add(s)
            out.append(s)
    return out


_VISION_MEMORY_BUDGET_RE = re.compile(r"^[1-9][0-9]{0,3}(?:MiB|GiB|MB|GB)$")
_PENDING_TIMEOUT_RE = re.compile(r"^[1-9][0-9]{0,3}s$")
_HOST_CACHE_CAPACITY_RE = re.compile(r"^(?:auto|default|0B|[1-9][0-9]{0,3}(?:MiB|GiB|MB|GB))$")
_SAFE_ALIAS_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_LLM_KV_DTYPES = frozenset({"fp8", "bf16", "int8", "nvfp4", "k8v4"})
_NINFER_ALL_KV_DTYPES = frozenset({"bf16", "int8"})
_SWA_KV_DTYPES = frozenset({"fp8", "bf16"})
_PROPOSAL_HEADS = frozenset({"full", "optimized"})


def _parse_strict_int_range(val, low, high):
    """严格解析指定范围内的整数（排除 bool、浮点与含控制字符的注入串）。"""
    if isinstance(val, bool):
        return None
    if isinstance(val, int):
        num = val
    elif isinstance(val, str):
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in val):
            return None
        s = val.strip()
        if not s or not re.fullmatch(r"[0-9]+", s):
            return None
        num = int(s)
    else:
        return None
    if low <= num <= high:
        return num
    return None


def _sanitize_aliases(raw_aliases, strict=False):
    """清洗模型路由别名列表（最多 8 个安全 slug）。"""
    if raw_aliases is None:
        return []
    if not isinstance(raw_aliases, list):
        if strict:
            raise ValueError("aliases 必须为字符串列表")
        return []
    out = []
    seen = set()
    for item in raw_aliases[:16]:
        if not isinstance(item, str) or any(ch in item for ch in ("\r", "\n", "\x00")):
            if strict:
                raise ValueError(f"非法的模型别名：{item!r}")
            continue
        s = item.strip()
        if not s:
            continue
        if not _SAFE_ALIAS_RE.fullmatch(s):
            if strict:
                raise ValueError(f"非法的模型别名：{item!r}")
            continue
        key = s.lower()
        if key not in seen:
            seen.add(key)
            out.append(s)
            if len(out) >= 8:
                break
    return out


def _sanitize_engine_args(raw_args, strict=False, engine="", *, migrate_legacy_llama_strings=False):
    """清洗媒体与 LLM 引擎启动参数（白名单字段，严禁控制字符与未知注入键；按 engine 精确隔离跨引擎字段）。"""
    if raw_args is None:
        return {}
    if not isinstance(raw_args, dict):
        if strict:
            raise ValueError("engine_args 必须为对象")
        return {}
    clean = {}
    eng = str(engine or "").strip().lower()
    allowed_by_engine = {
        "ninfer": frozenset({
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
        }),
        "ninfer-all": frozenset({"max_concurrency", "kv_dtype", "vision"}),
        "llama.cpp": frozenset({
            "ctx_size", "parallel", "cache_type_k", "cache_type_v", "flash_attn",
            "cache_reuse", "batch_size", "ubatch_size",
        }),
        "sd.cpp": frozenset({
            "quantization",
            "precision_variant",
            "cpu_offload",
            "offload_to_cpu",
            "vae_tiling",
            "clip_on_cpu",
            "vae_on_cpu",
            "diffusion_fa",
        }),
        "vllm-omni": frozenset({"quantization", "precision_variant", "cpu_offload", "vae_tiling"}),
    }
    engine_allowed = allowed_by_engine.get(eng)
    allowed_media_str_keys = ("quantization", "precision_variant")
    allowed_media_bool_keys = ("cpu_offload", "offload_to_cpu", "vae_tiling", "clip_on_cpu", "vae_on_cpu", "diffusion_fa")
    llm_int_ranges = {
        "max_concurrency": (1, 32),
        "max_pending_requests": (1, 256),
        "prefill_chunk": (256, 16384),
        "draft_tokens": (1, 15),
        "ctx_size": (2048, 262144),
        "parallel": (1, 32),
        "cache_reuse": (0, 65536),
        "batch_size": (128, 16384),
        "ubatch_size": (64, 8192),
    }
    for k, v in raw_args.items():
        if engine_allowed is not None and k not in engine_allowed:
            if strict:
                raise ValueError(f"引擎 {eng} 不支持的 engine_args 字段：{k!r}")
            continue
        if k in allowed_media_str_keys:
            sv = str(v or "").strip()
            if not sv:
                continue
            if not re.fullmatch(r"[A-Za-z0-9._-]{1,32}", sv):
                if strict:
                    raise ValueError(f"非法的 engine_args.{k}：{v!r}")
                continue
            clean[k] = sv
        elif k in allowed_media_bool_keys:
            clean[k] = bool(v)
        elif k in llm_int_ranges:
            if v is None or (v == "" and eng != "llama.cpp"):
                continue
            low, high = llm_int_ranges[k]
            # 旧版仅 ctx_size / parallel 支持十进制字符串，迁移时保留，严格写入仍要求 JSON 整数。
            if (migrate_legacy_llama_strings and not strict and eng == "llama.cpp"
                    and k in ("ctx_size", "parallel") and isinstance(v, str)):
                digits = v.strip(" ")
                if digits.isascii() and digits.isdecimal():
                    digits = digits.lstrip("0") or "0"
                    if len(digits) <= len(str(high)):
                        v = int(digits)
            parsed = _parse_strict_int_range(v, low, high) if eng != "llama.cpp" or isinstance(v, int) else None
            if parsed is None:
                if strict:
                    raise ValueError(f"非法的 engine_args.{k}（需为 {low}..{high} 整数）：{v!r}")
                continue
            if k == "prefill_chunk" and parsed % 128 != 0:
                if strict:
                    raise ValueError(f"非法的 engine_args.prefill_chunk（须为 128 的整数倍）：{v!r}")
                continue
            clean[k] = parsed
        elif k in ("cache_type_k", "cache_type_v", "flash_attn"):
            if v is None:
                continue
            allowed = ("auto", "on", "off") if k == "flash_attn" else ("f16", "bf16", "q8_0", "q4_0")
            sv = v.strip(" ").lower() if isinstance(v, str) else ""
            if sv not in allowed:
                if strict:
                    raise ValueError(f"非法的 engine_args.{k}：{v!r}")
                continue
            clean[k] = sv
        elif k == "kv_dtype":
            if v is None or v == "":
                continue
            if not isinstance(v, str) or any(ord(ch) < 32 or ord(ch) == 127 for ch in v):
                if strict:
                    raise ValueError(f"非法的 engine_args.kv_dtype：{v!r}")
                continue
            sv = v.strip().lower()
            if not sv:
                continue
            allowed_kv = _NINFER_ALL_KV_DTYPES if eng == "ninfer-all" else _LLM_KV_DTYPES
            if sv not in allowed_kv:
                if strict:
                    if eng == "ninfer-all":
                        raise ValueError(f"引擎 ninfer-all 不支持 engine_args.kv_dtype={v!r}（仅允许 bf16/int8，避免 Ampere 架构数值异常）")
                    raise ValueError(f"非法的 engine_args.kv_dtype（仅允许 fp8/bf16/int8/nvfp4/k8v4）：{v!r}")
                continue
            clean[k] = sv
        elif k == "swa_kv_dtype":
            if v is None or v == "":
                continue
            if not isinstance(v, str) or any(ord(ch) < 32 or ord(ch) == 127 for ch in v):
                if strict:
                    raise ValueError(f"非法的 engine_args.swa_kv_dtype：{v!r}")
                continue
            sv = v.strip().lower()
            if not sv:
                continue
            if sv not in _SWA_KV_DTYPES:
                if strict:
                    raise ValueError(f"非法的 engine_args.swa_kv_dtype（仅允许 fp8/bf16）：{v!r}")
                continue
            clean[k] = sv
        elif k == "pending_timeout":
            if v is None or v == "":
                continue
            if not isinstance(v, str) or any(ord(ch) < 32 or ord(ch) == 127 for ch in v):
                if strict:
                    raise ValueError(f"非法的 engine_args.pending_timeout：{v!r}")
                continue
            sv = v.strip()
            if not sv:
                continue
            if not _PENDING_TIMEOUT_RE.fullmatch(sv):
                if strict:
                    raise ValueError(f"非法的 engine_args.pending_timeout：{v!r}")
                continue
            clean[k] = sv
        elif k == "proposal_head":
            if v is None or v == "":
                continue
            if not isinstance(v, str) or any(ord(ch) < 32 or ord(ch) == 127 for ch in v):
                if strict:
                    raise ValueError(f"非法的 engine_args.proposal_head：{v!r}")
                continue
            sv = v.strip().lower()
            if not sv:
                continue
            if sv not in _PROPOSAL_HEADS:
                if strict:
                    raise ValueError(f"非法的 engine_args.proposal_head（仅允许 full/optimized）：{v!r}")
                continue
            clean[k] = sv
        elif k == "host_cache_capacity":
            if v is None or v == "":
                continue
            if not isinstance(v, str) or any(ord(ch) < 32 or ord(ch) == 127 for ch in v):
                if strict:
                    raise ValueError(f"非法的 engine_args.host_cache_capacity：{v!r}")
                continue
            sv = v.strip()
            if not sv:
                continue
            if not _HOST_CACHE_CAPACITY_RE.fullmatch(sv):
                if strict:
                    raise ValueError(f"非法的 engine_args.host_cache_capacity：{v!r}")
                continue
            clean[k] = sv
        elif k == "vision":
            if v is None:
                continue
            if not isinstance(v, bool):
                if strict:
                    raise ValueError(f"非法的 engine_args.vision（需为布尔值）：{v!r}")
                continue
            clean[k] = v
        elif k in ("vision_memory_budget", "memory_headroom"):
            if v is None or v == "":
                continue
            if not isinstance(v, str) or any(ord(ch) < 32 or ord(ch) == 127 for ch in v):
                if strict:
                    raise ValueError(f"非法的 engine_args.{k}：{v!r}")
                continue
            sv = v.strip()
            if not sv:
                continue
            if not _VISION_MEMORY_BUDGET_RE.fullmatch(sv):
                if strict:
                    raise ValueError(f"非法的 engine_args.{k}：{v!r}")
                continue
            clean[k] = sv
        elif strict:
            raise ValueError(f"不支持的 engine_args 字段：{k!r}")
    if eng == "llama.cpp":
        quantized = any(clean.get(k) in ("q8_0", "q4_0") for k in ("cache_type_k", "cache_type_v"))
        if quantized and clean.get("flash_attn") == "off":
            if strict:
                raise ValueError("llama.cpp 量化 KV 缓存不支持 flash_attn=off")
            del clean["flash_attn"]
        if clean.get("ubatch_size", 0) > clean.get("batch_size", 2048):
            if strict:
                raise ValueError("llama.cpp 的 ubatch_size 不能超过 batch_size")
            del clean["ubatch_size"]
    return clean


def _safe_int(value, default=0):
    if value is None or value == "":
        return default
    try:
        return int(value)
    except (TypeError, ValueError):
        raise ValueError(f"无效的整数参数：{value!r}")


def infer_engine(fmt, filename="", explicit_engine="", modality=""):
    exp = str(explicit_engine or "").strip()
    mod = str(modality or "").strip().lower()
    if fmt == "diffusers":
        return "vllm-omni"
    if fmt == "safetensors":
        return "sd.cpp"
    if exp in VALID_ENGINES:
        if fmt == "gguf":
            if exp in ("llama.cpp", "sd.cpp"):
                return exp
            return "sd.cpp" if mod == "image" else "llama.cpp"
        if fmt == "ninfer":
            if exp in ("ninfer", "ninfer-all"):
                return exp
            return "ninfer-all"
        return exp
    if fmt == "gguf":
        if mod == "image":
            return "sd.cpp"
        return "llama.cpp"
    if fmt == "ninfer":
        low = (filename or "").lower()
        if "allowa4" in low or "rtx5090" in low:
            return "ninfer"
        return "ninfer-all"
    return ""


def estimate_min_vram_gb(size_bytes, fmt="gguf", explicit_min=None, modality="text", engine="", assets=None):
    if explicit_min is not None and int(explicit_min) > 0:
        return int(explicit_min)
    gb = max(0.5, float(size_bytes or 0) / GIB)
    mod = str(modality or "text").strip().lower()
    eng = str(engine or "").strip().lower()

    # 1. sd.cpp 低显存生图引擎（含单文件 safetensors / GGUF 与多组件 offload 组装）
    if eng == "sd.cpp" or fmt == "safetensors":
        if isinstance(assets, list) and len(assets) >= 2:
            roles = {str(a.get("role") or "") for a in assets if isinstance(a, dict)}
            if "diffusion_model" in roles:
                # 多组件 sd.cpp 默认配合 --offload-to-cpu（及大编码器 --clip-on-cpu）按阶段驻留 GPU，
                # 峰值显存由单阶段上卡的 DiT/VAE 最大组件决定
                gpu_stage_bytes = [
                    int(a.get("size") or 0)
                    for a in assets
                    if isinstance(a, dict) and str(a.get("role") or "") in ("diffusion_model", "model", "vae")
                ]
                enc_bytes = sum(
                    int(a.get("size") or 0)
                    for a in assets
                    if isinstance(a, dict) and str(a.get("role") or "") in ("llm", "llm_vision", "t5", "t5xxl", "clip", "clip_l", "clip_g")
                )
                peak_gb = max(0.5, float(max(gpu_stage_bytes) if gpu_stage_bytes else size_bytes) / GIB)
                reserve = 2.5 if peak_gb <= 8.0 else 3.5
                min_gb = max(8, int(math.ceil(peak_gb * 1.20 + reserve)))
                # 超大文本编码器（>12 GiB）在低系统内存 T4（约 12.7 GB RAM）上开启 --clip-on-cpu 易触发宿主 RAM OOM，
                # 至少需要 L4 24G（高 RAM 实例）及以上规格
                if (float(enc_bytes) / GIB) > 12.0:
                    min_gb = max(min_gb, 18)
                return min_gb
        reserve = 2.0 if gb <= 8.0 else 3.5
        return max(6, int(math.ceil(gb * 1.15 + reserve)))

    # 2. vllm-omni 引擎（官方 Diffusers 生图/生视频）
    if eng == "vllm-omni" or fmt == "diffusers" or mod in ("image", "video"):
        if mod == "video":
            if gb <= 10.0:
                return max(12, int(math.ceil(gb * 1.25 + 3.5)))
            if gb <= 26.0:
                return max(24, int(math.ceil(gb * 1.28 + 6.0)))
            return max(44, int(math.ceil(gb * 1.32 + 8.0)))
        # image via vllm-omni
        reserve = 4.0 if gb <= 16.0 else 6.0
        return max(12, int(math.ceil(gb * 1.22 + reserve)))

    # 3. 原有 LLM / 视觉 LLM 公式（100% 保持现网精确数值不变）
    kv_reserve = 2.0 if gb <= 12.0 else 4.0
    overhead = 1.18 if fmt == "gguf" else 1.20
    return max(4, int(math.ceil(gb * overhead + kv_reserve)))


_KNOWN_MODEL_EXTS = (".gguf", ".ninfer", ".safetensors", ".diffusers", ".bin", ".pt", ".pth", ".ckpt")


def _strip_known_model_ext(text):
    raw = str(text or "").strip()
    low = raw.lower()
    for ext in _KNOWN_MODEL_EXTS:
        if low.endswith(ext):
            return raw[:-len(ext)]
    return raw


def slugify_model_id(name_or_repo, filename=""):
    raw = str(filename or name_or_repo or "custom-model").strip()
    # 仅截取路径末段并剥离已知模型文件扩展名，绝不对含小数点版本号的仓库名（如 FLUX.1-dev、Wan2.2）误用 Path.stem
    tail = raw.replace("\\", "/").rsplit("/", 1)[-1]
    base = _strip_known_model_ext(tail)
    cleaned = re.sub(r"[^a-zA-Z0-9._-]+", "-", base).strip("-._").lower()
    cleaned = re.sub(r"-{2,}", "-", cleaned)
    return (cleaned or "custom-model")[:64]


def slugify_repo_variant(repo, variant_key=""):
    """为 Diffusers 仓库及可选精度变体生成唯一、可读且不截断版本号的 slug。"""
    repo_str = str(repo or "").strip()
    vkey = str(variant_key or "").strip().lower()
    tail = repo_str.replace("\\", "/").rsplit("/", 1)[-1] if repo_str else "custom-model"
    base = _strip_known_model_ext(tail)
    if vkey and vkey != "default":
        raw_slug = f"{base}-{vkey}"
    else:
        raw_slug = base
    # 将小数点替换为连字符（如 FLUX.1-dev -> flux-1-dev, Wan2.2-TI2V-5B -> wan2-2-ti2v-5b），避免版本截断撞名
    cleaned = re.sub(r"[^a-zA-Z0-9-]+", "-", raw_slug).strip("-").lower()
    cleaned = re.sub(r"-{2,}", "-", cleaned) or "custom-model"
    if len(cleaned) > 54:
        digest = hashlib.sha256(f"{repo_str}::{vkey}".encode("utf-8")).hexdigest()[:6]
        cleaned = f"{cleaned[:47].rstrip('-')}-{digest}"
    return cleaned


def get_compatible_gpus(engine, min_vram_gb):
    """按引擎与显存硬门槛返回兼容的 GPU ID 列表（按 GPU_CATALOG 顺序）。"""
    out = []
    for gpu in GPU_CATALOG:
        if engine in gpu["engines"] and gpu["vram_gb"] >= min_vram_gb:
            out.append(gpu["id"])
    return out


def clear_hf_meta_cache():
    """在 HF_TOKEN 变更或清空时立即失效元数据短期缓存，防止门控仓权限被旧缓存绕过。"""
    with HF_META_LOCK:
        HF_META_CACHE.clear()
    _eng_cap.clear_header_probe_cache()


def _get_cached_hf_asset_meta(repo, remote_path):
    now = time.monotonic()
    with HF_META_LOCK:
        entry = HF_META_CACHE.get((repo, remote_path))
        if entry and (now - entry["ts"]) < HF_META_TTL:
            return dict(entry)
    return None


def _put_cached_hf_asset_meta(repo, remote_path, size, sha256, requires_hf_token=False):
    if not repo or not remote_path or not size or size <= 0:
        return
    with HF_META_LOCK:
        if len(HF_META_CACHE) > 2000:
            HF_META_CACHE.clear()
        HF_META_CACHE[(repo, remote_path)] = {
            "size": int(size),
            "sha256": str(sha256 or ""),
            "requires_hf_token": bool(requires_hf_token),
            "ts": time.monotonic(),
        }


def _parse_custom_model_structure(raw, strict):
    """解析本地字段和引擎，不查询 HF / Drive，也不要求已知资产体积。"""
    raw_file = str(raw.get("file") or "").strip()
    raw_repo = str(raw.get("repo") or "").strip()
    if raw_repo and not HF_REPO_RE.match(raw_repo):
        if strict:
            raise ValueError(f"非法的 Hugging Face 仓库名：{raw_repo}")
        raw_repo = ""

    assets_in = raw.get("assets")
    clean_assets = []
    if isinstance(assets_in, list) and assets_in:
        for a in assets_in[:8]:
            if not isinstance(a, dict):
                if strict:
                    raise ValueError("模型 assets 条目格式无效")
                continue
            raw_role = str(a.get("role") or "model").strip()
            if raw_role not in VALID_ASSET_ROLES:
                if strict:
                    raise ValueError(f"不支持的模型资产角色：{raw_role!r}")
                raw_role = "model"
            aname = validate_safe_basename(a.get("name"))
            if not aname:
                if strict:
                    raise ValueError(f"非法模型文件名（仅支持安全命名的 .gguf/.ninfer/.safetensors/.diffusers）：{a.get('name')!r}")
                continue
            if is_sharded_gguf(aname):
                if strict:
                    raise ValueError(f"暂不支持多文件分片 GGUF（{aname}），请选择单文件量化权重")
                continue
            if raw_role != "diffusers_repo" and is_sharded_safetensors(aname):
                if strict:
                    raise ValueError(f"暂不支持多文件分片 safetensors（{aname}），请选择官方 Diffusers 仓库或单文件权重")
                continue
            arepo = str(a.get("repo") or raw_repo).strip()
            if arepo and not HF_REPO_RE.match(arepo):
                if strict:
                    raise ValueError(f"非法的资产仓库名：{arepo}")
                arepo = ""
            raw_rpath = str(a.get("remote_path") or ("model_index.json" if raw_role == "diffusers_repo" else aname)).strip()
            remote_path = validate_safe_remote_path(raw_rpath, allow_diffusers_index=(raw_role == "diffusers_repo"))
            if not remote_path:
                if strict:
                    raise ValueError(f"非法的模型远端路径：{raw_rpath!r}")
                remote_path = "model_index.json" if raw_role == "diffusers_repo" else aname
            asize = max(0, _safe_int(a.get("size"), 0))
            asha = str(a.get("sha256") or "").strip().lower()
            if asha and not re.fullmatch(r"[0-9a-f]{64}", asha):
                if strict:
                    raise ValueError("模型 sha256 格式无效")
                asha = ""
            item_asset = {
                "role": raw_role,
                "name": aname,
                "remote_path": remote_path,
                "size": asize,
                "sha256": asha,
                "repo": arepo,
            }
            if raw_role == "diffusers_repo" or a.get("allow_patterns") is not None:
                patterns = _sanitize_allow_patterns(a.get("allow_patterns"), strict=strict)
                if patterns:
                    item_asset["allow_patterns"] = patterns
            clean_assets.append(item_asset)

    if not clean_assets and raw_file:
        is_diffusers_file = raw_file.lower().endswith(".diffusers")
        remote_path = validate_safe_remote_path(raw_file, allow_diffusers_index=is_diffusers_file)
        fname = validate_safe_basename(Path(remote_path).name if remote_path else raw_file)
        if not fname or not remote_path:
            if strict:
                raise ValueError(f"非法模型文件路径：{raw_file!r}")
        elif is_sharded_gguf(fname):
            if strict:
                raise ValueError(f"暂不支持多文件分片 GGUF（{fname}），请选择单文件量化权重")
        elif is_sharded_safetensors(fname):
            if strict:
                raise ValueError(f"暂不支持多文件分片 safetensors（{fname}），请选择单文件权重")
        else:
            asha = str(raw.get("sha256") or "").strip().lower()
            if asha and not re.fullmatch(r"[0-9a-f]{64}", asha):
                asha = ""
            clean_assets.append({
                "role": "diffusers_repo" if is_diffusers_file else "model",
                "name": fname,
                "remote_path": "model_index.json" if is_diffusers_file else remote_path,
                "size": max(0, _safe_int(raw.get("size_bytes"), 0)),
                "sha256": asha,
                "repo": raw_repo,
            })

    if not clean_assets:
        if strict:
            raise ValueError("缺少有效的 .gguf / .ninfer / .safetensors / .diffusers 模型资产文件")
        return None

    primary_asset = clean_assets[0]
    fmt = detect_model_format(primary_asset["name"])
    if primary_asset.get("role") == "diffusers_repo":
        fmt = "diffusers"
    if fmt not in ("ninfer", "gguf", "safetensors", "diffusers"):
        if strict:
            raise ValueError(f"不支持的模型格式：{primary_asset['name']}（支持 .ninfer/.gguf/.safetensors/.diffusers）")
        fmt = "gguf"

    raw_modality = str(raw.get("modality") or "").strip().lower()
    if raw_modality in MODALITY_META:
        modality = raw_modality
    else:
        modality = classify_hf_modality(
            {"id": raw_repo or primary_asset["name"]},
            siblings=[a["name"] for a in clean_assets],
        )
        if modality == "unknown":
            modality = classify_filename_modality(primary_asset["name"])
            if modality == "unknown" and fmt in ("diffusers", "safetensors"):
                modality = "image"

    engine = infer_engine(fmt, primary_asset["name"], str(raw.get("engine") or ""), modality=modality)
    return raw_repo, clean_assets, fmt, modality, engine


def validate_raw_model_structure(raw):
    """请求入站时先验证原始字段，资产可用性、精确大小和显存匹配留给逐台校验。"""
    if not isinstance(raw, dict) or not raw:
        raise ValueError("请先在左侧选择目标模型（selectedModel）")
    mid = str(raw.get("id") or "").strip()
    if mid in BUILTIN_BY_ID and not raw.get("custom"):
        engine = BUILTIN_BY_ID[mid].get("engine", "")
    else:
        _, _, _, _, engine = _parse_custom_model_structure(raw, strict=True)
    _sanitize_engine_args(raw.get("engine_args"), strict=True, engine=engine)
    _sanitize_aliases(raw.get("aliases"), strict=True)
    ctx = raw.get("max_context")
    if ctx is not None and ctx != "" and _parse_strict_int_range(ctx, 2048, 524288) is None:
        raise ValueError(f"非法的 max_context（需为 2048..524288 整数）：{ctx!r}")


def normalize_selected_model(
    raw, drive_files_by_name=None, strict=False, verify_remote_hf=False, hf_token="", *, migrate_legacy_llama_strings=False
):
    """规范化已选模型结构。

    strict=True 时对空模型、非法文件名、分片权重、空资产、缺失有效体积直接抛出 ValueError，
    防止通过伪造客户端字段绕过显存门槛或触发路径/参数注入；
    strict=False 且未选模型时返回 None（保持干净初始态，不再强制预选内置模型）。
    """
    drive_map = drive_files_by_name or {}
    if not isinstance(raw, dict) or not raw:
        if strict:
            raise ValueError("请先在左侧选择目标模型（selectedModel）")
        return None

    mid = str(raw.get("id") or "").strip()
    if mid in BUILTIN_BY_ID and not raw.get("custom"):
        base = _clone_model_dict(BUILTIN_BY_ID[mid])
        if raw.get("model_id"):
            base["model_id"] = slugify_model_id(str(raw.get("model_id")))
        if raw.get("max_context") is not None and raw.get("max_context") != "":
            raw_ctx_val = raw.get("max_context")
            parsed_ctx = _parse_strict_int_range(raw_ctx_val, 2048, 524288)
            if parsed_ctx is None:
                if strict:
                    raise ValueError(f"非法的 max_context（需为 2048..524288 整数）：{raw_ctx_val!r}")
            else:
                base["max_context"] = parsed_ctx
        clean_ea = _sanitize_engine_args(
            raw.get("engine_args"), strict=strict, engine=base.get("engine", ""),
            migrate_legacy_llama_strings=migrate_legacy_llama_strings,
        )
        if clean_ea:
            base["engine_args"] = clean_ea
        return enrich_model_with_drive(base, drive_map)

    parsed = _parse_custom_model_structure(raw, strict)
    if parsed is None:
        return None
    raw_repo, clean_assets, fmt, modality, engine = parsed
    primary_asset = clean_assets[0]

    # 权威体积校正：优先使用 HF 短期缓存（或按需查 HF）与 Drive 真实大小，防止客户端伪造 size 绕过显存校验
    authoritative_auth_required = False
    for asset in clean_assets:
        arepo = asset.get("repo") or ""
        cache_key = asset["name"] if asset.get("role") == "diffusers_repo" else (asset.get("remote_path") or asset["name"])
        if arepo:
            cached_hf = _get_cached_hf_asset_meta(arepo, cache_key)
            # 若缓存记录为门控/私有资产且当前处于严格远端校验但无有效令牌，必须失效缓存重新联网鉴权
            if cached_hf and cached_hf.get("requires_hf_token") and verify_remote_hf and not str(hf_token or "").strip():
                cached_hf = None
            if not cached_hf and verify_remote_hf:
                listed = list_hf_model_files(arepo, drive_files_by_name=drive_map, hf_token=hf_token)
                if not listed.get("ok"):
                    if listed.get("gated"):
                        raise ValueError(listed.get("msg") or "受限/门控模型：需配置可选 HF_TOKEN 并同意协议后解锁")
                    http_st = int(listed.get("http_status") or 0)
                    if strict and http_st in (400, 404):
                        raise ValueError(listed.get("msg") or f"Hugging Face 仓库不存在或不可访问（HTTP {http_st}）：{arepo}")
                else:
                    if listed.get("gated"):
                        authoritative_auth_required = True
                    cached_hf = _get_cached_hf_asset_meta(arepo, cache_key)
                    if not cached_hf and strict:
                        raise ValueError(f"仓库 {arepo} 中未找到有效文件 {cache_key}")
            if cached_hf:
                asset["size"] = cached_hf["size"]
                if cached_hf.get("sha256"):
                    asset["sha256"] = cached_hf["sha256"]
                if cached_hf.get("requires_hf_token"):
                    authoritative_auth_required = True
        else:
            d_entry = drive_map.get(asset["name"])
            if d_entry and int(d_entry.get("size") or 0) > 0:
                asset["size"] = int(d_entry["size"])

        if strict and int(asset.get("size") or 0) <= 0:
            raise ValueError(f"模型资产 {asset['name']} 缺少精确字节大小，无法执行严格显存匹配")

    total_size = sum(int(a["size"] or 0) for a in clean_assets)
    if strict and total_size <= 0:
        raise ValueError("模型体积必须大于 0 字节")

    min_vram = estimate_min_vram_gb(total_size, fmt, modality=modality, engine=engine, assets=clean_assets)
    default_ctx = 32768 if fmt == "gguf" else 262144
    raw_ctx_val = raw.get("max_context")
    if raw_ctx_val is None or raw_ctx_val == "":
        max_context = default_ctx
    else:
        parsed_ctx = _parse_strict_int_range(raw_ctx_val, 2048, 524288)
        if parsed_ctx is None:
            if strict:
                raise ValueError(f"非法的 max_context（需为 2048..524288 整数）：{raw_ctx_val!r}")
            max_context = default_ctx
        else:
            max_context = parsed_ctx
    clean_engine_args = _sanitize_engine_args(
        raw.get("engine_args"), strict=strict, engine=engine,
        migrate_legacy_llama_strings=migrate_legacy_llama_strings,
    )
    hf_auth_required = bool(raw.get("hf_auth_required") or raw.get("gated") or authoritative_auth_required)
    mod_meta = get_modality_meta(modality)

    model_obj = {
        "id": mid or slugify_model_id(raw_repo or primary_asset["name"], primary_asset["name"]),
        "name": re.sub(r"[\r\n]+", " ", str(raw.get("name") or primary_asset["name"]))[:140],
        "model_id": slugify_model_id(str(raw.get("model_id") or primary_asset["name"])),
        "source": "hf" if raw_repo else "drive",
        "format": fmt,
        "engine": engine,
        "modality": mod_meta["id"],
        "modality_icon": mod_meta["icon"],
        "modality_label": mod_meta["label"],
        "modality_short": mod_meta["short"],
        "repo": raw_repo,
        "file": primary_asset["name"],
        "size_bytes": total_size,
        "min_vram_gb": min_vram,
        "max_context": max_context,
        "assets": clean_assets,
        "builtin": False,
        "hf_auth_required": hf_auth_required,
        "note": re.sub(r"[\r\n]+", " ", str(raw.get("note") or ""))[:200],
    }
    if clean_engine_args:
        model_obj["engine_args"] = clean_engine_args
    clean_aliases = _sanitize_aliases(raw.get("aliases"), strict=strict)
    if clean_aliases:
        model_obj["aliases"] = clean_aliases
    return enrich_model_with_drive(model_obj, drive_map)


def check_asset_drive_status(asset, drive_files_by_name):
    """按文件名 + 精确字节大小判定单个资产在 Google Drive 的复用状态。"""
    name = asset.get("name") or ""
    d_entry = drive_files_by_name.get(name)
    if not d_entry:
        return "miss", None
    d_size = int(d_entry.get("size") or 0)
    expected = int(asset.get("size") or 0)
    if expected > 0 and d_size > 0 and d_size != expected:
        return "size_mismatch", d_entry
    return "hit", d_entry


def enrich_model_with_drive(model, drive_files_by_name):
    """补充体积 GB、模态元数据、兼容机型、每个资产及整体的 Drive 命中状态。"""
    m = _clone_model_dict(model)
    drive_map = drive_files_by_name or {}
    statuses = []
    total_size = 0
    for asset in m.get("assets") or []:
        st, d_entry = check_asset_drive_status(asset, drive_map)
        if not asset.get("size") and d_entry:
            asset["size"] = int(d_entry.get("size") or 0)
        total_size += int(asset.get("size") or 0)
        asset["drive_status"] = st
        asset["drive_size"] = int(d_entry.get("size") or 0) if d_entry else 0
        statuses.append(st)

    if total_size > 0:
        m["size_bytes"] = total_size
    m["size_gb"] = format_size_gb(m.get("size_bytes", 0))

    raw_mod = str(m.get("modality") or "").strip().lower()
    if raw_mod not in MODALITY_META:
        raw_mod = classify_filename_modality(m.get("file") or m.get("name") or "")
    mod_meta = get_modality_meta(raw_mod)
    m["modality"] = mod_meta["id"]
    m["modality_icon"] = mod_meta["icon"]
    m["modality_label"] = mod_meta["label"]
    m["modality_short"] = mod_meta["short"]

    m["min_vram_gb"] = estimate_min_vram_gb(
        m.get("size_bytes", 0),
        m.get("format", "gguf"),
        m.get("min_vram_gb") if m.get("builtin") else None,
        modality=m["modality"],
        engine=m.get("engine", ""),
        assets=m.get("assets"),
    )
    m["compatible_gpus"] = get_compatible_gpus(m["engine"], m["min_vram_gb"])

    if statuses and all(s == "hit" for s in statuses):
        m["drive_status"] = "hit"
        m["drive_label"] = "Drive 已缓存 · 优先复用"
    elif any(s == "size_mismatch" for s in statuses):
        m["drive_status"] = "size_mismatch"
        m["drive_label"] = "Drive 同名文件大小不一致 · 将重下修复"
    elif any(s == "hit" for s in statuses):
        m["drive_status"] = "partial"
        m["drive_label"] = "Drive 部分缓存 · 缺件从 HF 补齐"
    else:
        m["drive_status"] = "miss"
        m["drive_label"] = "Drive 未缓存 · 首次从 HF 下载"
    return m


def _drive_snapshot_file(private_dir):
    return Path(private_dir) / "drive-index-cache.json"


def sanitize_drive_models_dir(raw_dir):
    raw = str(raw_dir or "").strip()
    if (
        not raw
        or raw in (".", "..")
        or any(ch in raw for ch in ("/", "\\", ":", "\r", "\n"))
        or ".." in raw
        or any(ord(ch) < 32 or ord(ch) == 127 for ch in raw)
        or len(raw) > 80
    ):
        return ""
    return raw


def _drive_models_dir(private_dir=None):
    if private_dir is not None:
        cfg_path = Path(private_dir) / "console_config.json"
        if cfg_path.is_file():
            try:
                cfg_data = json.loads(cfg_path.read_text(encoding="utf-8"))
                if isinstance(cfg_data, dict):
                    custom = sanitize_drive_models_dir(cfg_data.get("driveModelsDir"))
                    if custom:
                        return custom
            except Exception:
                pass
    env_dir = sanitize_drive_models_dir(os.environ.get("DRIVE_MODELS_DIR"))
    return env_dir or "LLM_Models"


def _execute_drive_scan_sync(private_dir, force=False, expected_gen=None):
    """实际执行 Google Drive 扫描（lsjson -> about 严格串行防 rclone.conf 并发覆写、偶发重试与磁盘快照降级）。"""
    drive_dir = _drive_models_dir(private_dir)
    conf_path = Path(private_dir) / "credentials" / "rclone.conf"
    snap_path = _drive_snapshot_file(private_dir)
    conf_str = f"{conf_path}::{drive_dir}"
    with DRIVE_SCAN_RUN_LOCK:
        now = time.monotonic()
        with DRIVE_INDEX_LOCK:
            if expected_gen is not None and _DRIVE_REFRESH_STATE.get("generation", 0) != expected_gen:
                return _snapshot_drive_cache(refreshing=_DRIVE_REFRESH_STATE["refreshing"])
            cache_ttl = DRIVE_INDEX_STALE_TTL if (DRIVE_INDEX_CACHE.get("stale") or not DRIVE_INDEX_CACHE.get("available")) else DRIVE_INDEX_TTL
            if (
                not force
                and DRIVE_INDEX_CACHE["checked_monotonic"] > 0
                and DRIVE_INDEX_CACHE["conf_path"] == conf_str
                and (now - DRIVE_INDEX_CACHE["checked_monotonic"]) < cache_ttl
            ):
                return _snapshot_drive_cache(refreshing=False)

        rclone_bin = shutil.which("rclone") or ""
        checked_at = datetime.now().strftime("%H:%M:%S")
        result = {
            "checked_at": checked_at,
            "available": False,
            "stale": False,
            "files": [],
            "quota": {"known": False},
            "error": "",
            "rclone_bin": rclone_bin,
            "conf_path": conf_str,
        }

        if not rclone_bin:
            result["error"] = "当前环境未安装 rclone，无法扫描 Google Drive 目录"
        elif not conf_path.is_file():
            result["error"] = "未找到 private/credentials/rclone.conf"
        else:
            conf_text = ""
            try:
                conf_text = conf_path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                pass
            if "[gdrive]" not in conf_text:
                result["error"] = "rclone.conf 中未配置 [gdrive] 远端"
            else:
                # 严格串行执行 lsjson -> about，杜绝 OAuth access_token 1 小时刷新时双 rclone 进程并发覆写 rclone.conf 冲突；
                # 并对非鉴权失效类偶发网络抖动/限流自动重试 1 次（2s 退避），消除假告警
                _AUTH_FATAL_PATTERNS = (
                    "invalid_grant",
                    "token has been expired",
                    "token expired",
                    "didn't find section",
                    "access_denied",
                    "unauthorized_client",
                )
                try:
                    lsjson_cmd = [
                        rclone_bin,
                        "--config", str(conf_path),
                        "lsjson",
                        "--no-mimetype",
                        "--no-modtime",
                        "--files-only",
                        f"gdrive:{drive_dir}",
                    ]
                    proc = None
                    for attempt in range(2):
                        proc = subprocess.run(
                            lsjson_cmd,
                            stdin=subprocess.DEVNULL,
                            text=True,
                            capture_output=True,
                            timeout=45,
                        )
                        if proc.returncode == 0:
                            break
                        err_blob = f"{proc.stderr or ''}\n{proc.stdout or ''}".lower()
                        if attempt == 0 and not any(pat in err_blob for pat in _AUTH_FATAL_PATTERNS):
                            time.sleep(2.0)
                            continue
                        break
                    if proc is None or proc.returncode != 0:
                        err_lines = ((proc.stderr or proc.stdout) if proc is not None else "").strip().splitlines()
                        tail = err_lines[-1][:140] if err_lines else f"退出码 {proc.returncode if proc else -1}"
                        result["error"] = f"rclone 扫描失败：{tail}"
                    else:
                        raw_list = json.loads(proc.stdout or "[]")
                        files = []
                        for item in raw_list:
                            if not isinstance(item, dict) or item.get("IsDir"):
                                continue
                            name = str(item.get("Name") or "").strip()
                            if not name or name.startswith("."):
                                continue
                            size = int(item.get("Size") or 0)
                            low = name.lower()
                            f_mod = classify_filename_modality(name)
                            f_mod_meta = get_modality_meta(f_mod)
                            kind = "weight" if low.endswith((".ninfer", ".gguf", ".safetensors")) else (
                                "runtime" if low.endswith((".tar.zst", ".tar.gz", ".tgz")) else "other"
                            )
                            files.append({
                                "name": name,
                                "size": size,
                                "size_gb": format_size_gb(size),
                                "mod_time": str(item.get("ModTime") or ""),
                                "kind": kind,
                                "format": detect_model_format(name),
                                "modality": f_mod_meta["id"],
                                "modality_icon": f_mod_meta["icon"],
                                "modality_label": f_mod_meta["label"],
                                "modality_short": f_mod_meta["short"],
                            })
                        files.sort(key=lambda x: (0 if x["kind"] == "weight" else 1, -x["size"], x["name"]))
                        quota = probe_drive_quota(rclone_bin, conf_path)
                        result["available"] = True
                        result["files"] = files
                        result["quota"] = quota
                        result["_fresh_snapshot_payload"] = {
                            "checked_at": checked_at,
                            "drive_dir": drive_dir,
                            "files": files,
                            "quota": quota,
                        }
                except subprocess.TimeoutExpired:
                    result["error"] = f"扫描 gdrive:{drive_dir} 超时（>45s）"
                except Exception as exc:
                    result["error"] = f"扫描 Drive 异常（{type(exc).__name__}）"

        # 若本次实时扫描因 Google 公共限流偶发失败，但磁盘存在同目录最近成功快照，则优雅复用并显式标记 stale
        if not result["available"]:
            snap = _read_drive_disk_snapshot(conf_path, snap_path, drive_dir)
            if snap:
                result["available"] = True
                result["stale"] = True
                result["files"] = snap["files"]
                result["quota"] = snap["quota"]
                result["checked_at"] = f"{snap['checked_at']} (快照)".strip()

        fresh_snap = result.pop("_fresh_snapshot_payload", None)
        with DRIVE_INDEX_LOCK:
            cur_gen = _DRIVE_REFRESH_STATE.get("generation", 0)
            if expected_gen is not None and cur_gen != expected_gen:
                return _snapshot_drive_cache(refreshing=_DRIVE_REFRESH_STATE["refreshing"])
            if DRIVE_INDEX_CACHE.get("conf_path") and DRIVE_INDEX_CACHE.get("conf_path") != conf_str and expected_gen is not None:
                return _snapshot_drive_cache(refreshing=_DRIVE_REFRESH_STATE["refreshing"])
            # 代际校验通过且 rclone.conf 仍在磁盘上时才落盘快照，防止并发 setup_drive_clear 后复活 drive-index-cache.json
            if fresh_snap is not None and conf_path.is_file():
                tmp_snap = snap_path.parent / f".{snap_path.name}.{os.getpid()}.{threading.get_ident()}.tmp"
                try:
                    snap_path.parent.mkdir(parents=True, exist_ok=True)
                    tmp_snap.write_text(json.dumps(fresh_snap, ensure_ascii=False), encoding="utf-8")
                    tmp_snap.replace(snap_path)
                except OSError:
                    try:
                        tmp_snap.unlink(missing_ok=True)
                    except OSError:
                        pass
            DRIVE_INDEX_CACHE.update(result)
            DRIVE_INDEX_CACHE["checked_monotonic"] = time.monotonic()
            DRIVE_INDEX_CACHE["generation"] = cur_gen
            return _snapshot_drive_cache(refreshing=False)


def _drive_refresh_worker(private_dir, force, ev, gen):
    try:
        _execute_drive_scan_sync(private_dir, force=force, expected_gen=gen)
    finally:
        with DRIVE_INDEX_LOCK:
            if _DRIVE_REFRESH_STATE.get("event") is ev:
                _DRIVE_REFRESH_STATE["refreshing"] = False
                _DRIVE_REFRESH_STATE["event"] = None
        ev.set()


def scan_drive_files(private_dir, force=False, nonblocking=False):
    """扫描 Google Drive 模型目录（300s 内存缓存 + 磁盘快照兜底 + Singleflight 单飞）。

    - nonblocking=True 且 force=False 时：绝不等待 rclone 或 DRIVE_SCAN_RUN_LOCK，
      始终毫秒级返回当前内存/磁盘快照，并在缓存缺失或过期时派单飞后台线程刷新；
    - nonblocking=False 时：命中有效缓存直接返回；否则单飞合并并发扫描请求并同步等待完成。
    """
    drive_dir = _drive_models_dir(private_dir)
    conf_path = Path(private_dir) / "credentials" / "rclone.conf"
    snap_path = _drive_snapshot_file(private_dir)
    conf_str = f"{conf_path}::{drive_dir}"
    now = time.monotonic()

    if nonblocking and not force:
        with DRIVE_INDEX_LOCK:
            has_cache = DRIVE_INDEX_CACHE["checked_monotonic"] > 0 and DRIVE_INDEX_CACHE["conf_path"] == conf_str
            cache_ttl = DRIVE_INDEX_STALE_TTL if (DRIVE_INDEX_CACHE.get("stale") or not DRIVE_INDEX_CACHE.get("available")) else DRIVE_INDEX_TTL
            is_fresh = has_cache and ((now - DRIVE_INDEX_CACHE["checked_monotonic"]) < cache_ttl)
            if is_fresh:
                return _snapshot_drive_cache(refreshing=_DRIVE_REFRESH_STATE["refreshing"])

            in_flight_same_conf = bool(
                _DRIVE_REFRESH_STATE["refreshing"]
                and _DRIVE_REFRESH_STATE.get("conf_path") == conf_str
            )
            if not has_cache:
                # 首次冷启动或切换 conf_path/drive_dir：仅当无同配置在途扫描时递增代际号，
                # 防止 /api/status 后台轮询把正在执行的 setup_drive_save(force=True) 同步扫描顶废
                if DRIVE_INDEX_CACHE["conf_path"] != conf_str and not in_flight_same_conf:
                    _DRIVE_REFRESH_STATE["generation"] = _DRIVE_REFRESH_STATE.get("generation", 0) + 1
                snap = _read_drive_disk_snapshot(conf_path, snap_path, drive_dir)
                if snap:
                    DRIVE_INDEX_CACHE.update({
                        "checked_monotonic": 0.0,
                        "checked_at": f"{snap['checked_at']} (快照)".strip(),
                        "available": True,
                        "stale": False,
                        "files": snap["files"],
                        "quota": snap["quota"],
                        "error": "",
                        "conf_path": conf_str,
                        "generation": _DRIVE_REFRESH_STATE.get("generation", 0),
                    })
                elif DRIVE_INDEX_CACHE["conf_path"] != conf_str and not in_flight_same_conf:
                    DRIVE_INDEX_CACHE.update({
                        "checked_monotonic": 0.0,
                        "checked_at": "",
                        "available": False,
                        "stale": False,
                        "files": [],
                        "quota": {"known": False},
                        "error": "",
                        "conf_path": conf_str,
                        "generation": _DRIVE_REFRESH_STATE.get("generation", 0),
                    })

            need_spawn = (not _DRIVE_REFRESH_STATE["refreshing"]) or (_DRIVE_REFRESH_STATE.get("conf_path") != conf_str)
            if need_spawn:
                gen = _DRIVE_REFRESH_STATE.get("generation", 0) + 1
                ev = threading.Event()
                _DRIVE_REFRESH_STATE["refreshing"] = True
                _DRIVE_REFRESH_STATE["conf_path"] = conf_str
                _DRIVE_REFRESH_STATE["event"] = ev
                _DRIVE_REFRESH_STATE["generation"] = gen
                try:
                    threading.Thread(
                        target=_drive_refresh_worker,
                        args=(private_dir, True, ev, gen),
                        daemon=True,
                        name="drive-scan-async",
                    ).start()
                except Exception:
                    if _DRIVE_REFRESH_STATE.get("event") is ev:
                        _DRIVE_REFRESH_STATE["refreshing"] = False
                        _DRIVE_REFRESH_STATE["event"] = None
                    ev.set()
                    return _snapshot_drive_cache(refreshing=False)
            return _snapshot_drive_cache(refreshing=True)

    # 同步路径：先无重锁检查内存缓存（避免缓存命中还要在 DRIVE_SCAN_RUN_LOCK 排队）
    wait_event = None
    own_event = None
    own_gen = None
    with DRIVE_INDEX_LOCK:
        has_cache = DRIVE_INDEX_CACHE["checked_monotonic"] > 0 and DRIVE_INDEX_CACHE["conf_path"] == conf_str
        cache_ttl = DRIVE_INDEX_STALE_TTL if (DRIVE_INDEX_CACHE.get("stale") or not DRIVE_INDEX_CACHE.get("available")) else DRIVE_INDEX_TTL
        if not force and has_cache and (now - DRIVE_INDEX_CACHE["checked_monotonic"]) < cache_ttl:
            return _snapshot_drive_cache(refreshing=_DRIVE_REFRESH_STATE["refreshing"])
        # Singleflight：若已有同配置的扫描正在执行，复用本次扫描结果，避免多个 rclone 并发撞限流
        if _DRIVE_REFRESH_STATE["refreshing"] and _DRIVE_REFRESH_STATE["conf_path"] == conf_str and _DRIVE_REFRESH_STATE["event"] is not None:
            wait_event = _DRIVE_REFRESH_STATE["event"]
        else:
            own_gen = _DRIVE_REFRESH_STATE.get("generation", 0) + 1
            own_event = threading.Event()
            _DRIVE_REFRESH_STATE["refreshing"] = True
            _DRIVE_REFRESH_STATE["conf_path"] = conf_str
            _DRIVE_REFRESH_STATE["event"] = own_event
            _DRIVE_REFRESH_STATE["generation"] = own_gen

    if wait_event is not None:
        wait_event.wait(timeout=65.0)
        with DRIVE_INDEX_LOCK:
            return _snapshot_drive_cache(refreshing=_DRIVE_REFRESH_STATE["refreshing"])

    try:
        return _execute_drive_scan_sync(private_dir, force=force, expected_gen=own_gen)
    finally:
        with DRIVE_INDEX_LOCK:
            if _DRIVE_REFRESH_STATE.get("event") is own_event:
                _DRIVE_REFRESH_STATE["refreshing"] = False
                _DRIVE_REFRESH_STATE["event"] = None
        if own_event is not None:
            own_event.set()


def build_drive_models_catalog(private_dir, force=False, nonblocking=False):
    """返回 Drive 实时文件索引 + 仅基于云盘真实存在文件生成的模型列表（云盘未连或空目录绝不硬塞内置模型）。"""
    drive_dir = _drive_models_dir(private_dir)
    if nonblocking:
        try:
            scan = scan_drive_files(private_dir, force=force, nonblocking=True)
        except TypeError:
            scan = scan_drive_files(private_dir, force=force)
    else:
        scan = scan_drive_files(private_dir, force=force)
    raw_files = []
    for f in (scan.get("files") or []):
        f_copy = dict(f)
        f_mod = str(f_copy.get("modality") or "").strip().lower()
        if f_mod not in MODALITY_META:
            f_mod = classify_filename_modality(f_copy.get("name") or "")
        f_mod_meta = get_modality_meta(f_mod)
        f_copy["modality"] = f_mod_meta["id"]
        f_copy["modality_icon"] = f_mod_meta["icon"]
        f_copy["modality_label"] = f_mod_meta["label"]
        f_copy["modality_short"] = f_mod_meta["short"]
        raw_files.append(f_copy)
    files_by_name = {f["name"]: f for f in raw_files}

    models = []
    # 仅当用户云盘确实存有对应权重文件时，才按内置双文件元数据组装展示；未配云盘或无文件时保持绝对干净
    if scan.get("available") and files_by_name:
        for bm in BUILTIN_MODELS:
            if any(asset["name"] in files_by_name for asset in bm["assets"]):
                models.append(enrich_model_with_drive(bm, files_by_name))

    for f in raw_files:
        if f["kind"] != "weight" or f["name"] in BUILTIN_ASSET_NAMES:
            continue
        if "mmproj" in f["name"].lower() or is_sharded_gguf(f["name"]) or is_sharded_safetensors(f["name"]):
            continue
        if not validate_safe_basename(f["name"]) or int(f["size"] or 0) <= 0:
            continue
        fmt = f["format"] or detect_model_format(f["name"])
        f_mod = f["modality"]
        if fmt == "safetensors" and not _is_standalone_sd_checkpoint("", f["name"], f_mod):
            continue
        if fmt == "gguf" and f_mod == "image" and not _is_standalone_sd_checkpoint("", f["name"], f_mod):
            # 散装 DiT GGUF 单文件不能独立跑，保持忽略或避免误跑
            continue
        engine = infer_engine(fmt, f["name"], modality=f_mod)
        custom_model = {
            "id": "drive-" + slugify_model_id(f["name"]),
            "name": f["name"],
            "model_id": slugify_model_id(f["name"]),
            "format": fmt,
            "engine": engine,
            "modality": f_mod,
            "repo": "",
            "file": f["name"],
            "size_bytes": f["size"],
            "max_context": 32768 if fmt == "gguf" else 262144,
            "assets": [
                {
                    "role": "model",
                    "name": f["name"],
                    "remote_path": f["name"],
                    "size": f["size"],
                    "sha256": "",
                    "repo": "",
                }
            ],
            "builtin": False,
            "note": f"来自 Google Drive（gdrive:{drive_dir}，{f['size_gb']} GiB）",
        }
        models.append(enrich_model_with_drive(custom_model, files_by_name))

    runtimes = [f for f in raw_files if f["kind"] == "runtime"]
    return {
        "available": bool(scan.get("available")),
        "stale": bool(scan.get("stale")),
        "refreshing": bool(scan.get("refreshing")),
        "drive_dir": drive_dir,
        "checked_at": scan.get("checked_at", ""),
        "error": scan.get("error", ""),
        "quota": scan.get("quota") or {"known": False},
        "files": raw_files,
        "files_by_name": files_by_name,
        "runtimes": runtimes,
        "models": models,
    }


def _hf_get_json(url, timeout=12, hf_token=""):
    token = str(hf_token or "").strip()
    if "\r" in token or "\n" in token or "\x00" in token:
        raise ValueError("HF_TOKEN 格式无效")
    headers = {
        "User-Agent": "colab-console/6.2 (model-catalog)",
        "Accept": "application/json",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8", errors="ignore"))
    except urllib.error.HTTPError:
        raise
    except Exception as exc:
        safe_msg = redact_hf_token(str(exc), token)
        raise RuntimeError(safe_msg or type(exc).__name__) from None


def _call_hf_get_json(url, timeout=12, hf_token=""):
    """兼容既有仅接受 (url, timeout=12) 的单测 mock 桩，仅当提供 hf_token 时传递关键字参数。"""
    token = str(hf_token or "").strip()
    if token:
        return _hf_get_json(url, timeout=timeout, hf_token=token)
    return _hf_get_json(url, timeout=timeout)


def _detect_variant_tag(rel_path):
    """从 Diffusers 文件路径识别精度/蒸馏变体标识（空字符串表示默认/未标明变体）。"""
    low = str(rel_path or "").lower()
    parts = low.split("/")
    fname = parts[-1]
    stem = fname
    for ext in _DIFFUSERS_MODEL_EXTS:
        if stem.endswith(ext):
            stem = stem[: -len(ext)]
            break
    # 检查目录名与文件名后缀中的精度/蒸馏特征
    dir_tokens = set()
    for seg in parts[:-1]:
        for tok in re.split(r"[^a-z0-9]+", seg):
            if tok:
                dir_tokens.add(tok)
    name_tokens = set(tok for tok in re.split(r"[^a-z0-9]+", stem) if tok)
    tokens = dir_tokens | name_tokens

    is_distilled = bool(tokens & {"distilled", "distill", "turbo", "lightning", "schnell"})
    if tokens & {"fp4", "nvfp4", "mxfp4"}:
        return "fp4-distilled" if is_distilled else "fp4"
    if tokens & {"fp8", "e4m3", "e4m3fn", "e5m2"}:
        return "fp8-distilled" if is_distilled else "fp8"
    if "int4" in tokens or "nf4" in tokens:
        return "int4-distilled" if is_distilled else "int4"
    if "int8" in tokens:
        return "int8-distilled" if is_distilled else "int8"
    if is_distilled:
        return "distilled"
    if "fp16" in tokens or "f16" in tokens:
        return "fp16"
    if "bf16" in tokens or "bfloat16" in tokens:
        return "bf16"
    if "fp32" in tokens or "f32" in tokens:
        return "fp32"
    return ""


def _variant_display_label(variant_key):
    labels = {
        "default": "默认精度 (Diffusers)",
        "bf16": "BF16 精度",
        "fp16": "FP16 精度",
        "fp32": "FP32 精度",
        "fp8": "FP8 量化",
        "fp8-distilled": "FP8 蒸馏版",
        "fp4": "FP4 量化",
        "fp4-distilled": "FP4 蒸馏版",
        "int8": "INT8 量化",
        "int8-distilled": "INT8 蒸馏版",
        "int4": "INT4 量化",
        "int4-distilled": "INT4 蒸馏版",
        "distilled": "蒸馏加速版",
    }
    return labels.get(variant_key, variant_key.upper())


def _is_shared_component_dir(rel_path):
    """判断路径是否属于多变体 Diffusers 仓中的公用子组件目录（如 text_encoder/vae/tokenizer/scheduler）。"""
    parts = str(rel_path or "").lower().split("/")
    if len(parts) < 2:
        return False
    top = parts[0]
    return top in (
        "tokenizer", "tokenizer_2", "tokenizer_3",
        "scheduler", "feature_extractor", "image_processor", "processor",
        "safety_checker", "text_encoder", "text_encoder_2", "text_encoder_3",
        "vae", "audio_vae", "vocoder", "connectors",
    )


def _build_diffusers_allow_patterns(selected_paths):
    """为选中的 Diffusers 变体生成紧凑且安全的 allow_patterns 白名单。"""
    patterns = ["model_index.json", "*.json"]
    seen = set(patterns)
    for p in sorted(selected_paths):
        if p in seen:
            continue
        if p.endswith(".json") and "/" not in p:
            continue
        if SAFE_ALLOW_PATTERN_RE.fullmatch(p):
            seen.add(p)
            patterns.append(p)
    return patterns[:128]


def _build_diffusers_variant_entries(repo, meta, tree, modality, drive_map):
    """将含 model_index.json 的 Diffusers 图片/视频仓库按精度变体聚合为独立可部署条目。"""
    valid_files = []
    for node in tree:
        if not isinstance(node, dict) or node.get("type") != "file":
            continue
        rpath = _validate_safe_tree_path(node.get("path"))
        if not rpath:
            continue
        lfs = node.get("lfs") if isinstance(node.get("lfs"), dict) else {}
        size = int(lfs.get("size") or node.get("size") or 0)
        if size <= 0:
            continue
        low = rpath.lower()
        is_weight = low.endswith(_DIFFUSERS_MODEL_EXTS)
        is_config = low.endswith(_DIFFUSERS_CONFIG_EXTS) or Path(low).name == "model_index.json"
        if not (is_weight or is_config):
            continue
        valid_files.append({"path": rpath, "size": size, "is_weight": is_weight})

    weight_files = [f for f in valid_files if f["is_weight"]]
    config_files = [f for f in valid_files if not f["is_weight"]]
    if not weight_files:
        return []

    # 按顶层组件目录归组，仅以主干目录（非公用子组件）决定变体集合；
    # 若仓库已存在标准子目录主干（如 transformer/unet），忽略根目录单文件副本（__root__），避免 FLUX.1-dev/SDXL 计重翻倍
    comp_files = {}
    for wf in weight_files:
        parts = wf["path"].split("/", 1)
        comp = parts[0].lower() if len(parts) > 1 else "__root__"
        comp_files.setdefault(comp, []).append(wf)

    shared_comps = {c for c in comp_files if c != "__root__" and _is_shared_component_dir(f"{c}/x")}
    subdir_backbones = [c for c in comp_files if c != "__root__" and c not in shared_comps]
    if subdir_backbones:
        comp_files.pop("__root__", None)
        backbone_comps = subdir_backbones
    else:
        backbone_comps = [c for c in comp_files if c not in shared_comps]
        if not backbone_comps:
            backbone_comps = list(comp_files.keys())

    # 统计每个组件目录内按变体标签拆分的文件集合
    comp_by_tag = {}
    for comp, flist in comp_files.items():
        tagged = {}
        untagged = []
        for wf in flist:
            vtag = _detect_variant_tag(wf["path"])
            if vtag:
                tagged.setdefault(vtag, []).append(wf)
            else:
                untagged.append(wf)
        comp_by_tag[comp] = (tagged, untagged)

    backbone_explicit_tags = set()
    backbone_has_untagged = False
    for comp in backbone_comps:
        tagged, untagged = comp_by_tag[comp]
        backbone_explicit_tags.update(tagged.keys())
        if untagged:
            backbone_has_untagged = True

    is_multi_variant = (len(backbone_explicit_tags) >= 2) or (
        len(backbone_explicit_tags) >= 1 and backbone_has_untagged
    )
    variant_groups = {}
    if is_multi_variant:
        untagged_key = "bf16" if "bf16" not in backbone_explicit_tags else "default"
        all_vkeys = set(backbone_explicit_tags)
        if backbone_has_untagged:
            all_vkeys.add(untagged_key)

        for vkey in all_vkeys:
            chosen = []
            has_backbone = False
            for comp in comp_files:
                tagged, untagged = comp_by_tag[comp]
                is_backbone = comp in backbone_comps
                if vkey == untagged_key and untagged:
                    picked = untagged
                elif vkey in tagged:
                    picked = tagged[vkey]
                elif untagged:
                    picked = untagged
                elif not is_backbone:
                    # 公用组件无精确匹配且无无后缀文件时，仅择一套基座精度（优先 bf16/fp16）避免双倍计重
                    picked = None
                    for pref in ("bf16", "fp16", "fp8", "fp32"):
                        if pref in tagged:
                            picked = tagged[pref]
                            break
                    if picked is None and tagged:
                        picked = next(iter(tagged.values()))
                else:
                    picked = None
                if picked:
                    chosen.extend(picked)
                    if is_backbone:
                        has_backbone = True
            if has_backbone and chosen:
                variant_groups[vkey] = chosen
        base_files = config_files
    else:
        # 单一标准 Diffusers 仓：若某些公用目录同时含无后缀与显式 fp16/bf16（如官方 SDXL），按单套去重
        only_key = next(iter(backbone_explicit_tags)) if len(backbone_explicit_tags) == 1 else "default"
        chosen = []
        for comp in comp_files:
            tagged, untagged = comp_by_tag[comp]
            if only_key != "default" and only_key in tagged:
                chosen.extend(tagged[only_key])
            elif untagged:
                chosen.extend(untagged)
            elif tagged:
                picked = None
                for pref in ("bf16", "fp16", "fp8", "fp32"):
                    if pref in tagged:
                        picked = tagged[pref]
                        break
                chosen.extend(picked if picked is not None else next(iter(tagged.values())))
        variant_groups = {only_key: chosen or weight_files}
        base_files = config_files

    mod_meta = get_modality_meta(modality)
    is_auth_required = bool(meta.get("gated") or meta.get("private"))
    variant_order = {
        "fp4-distilled": 0, "fp4": 1, "int4-distilled": 2, "int4": 3,
        "fp8-distilled": 4, "fp8": 5, "int8-distilled": 6, "int8": 7,
        "distilled": 8, "fp16": 9, "bf16": 10, "default": 11, "fp32": 12,
    }

    entries = []
    for vkey in sorted(variant_groups.keys(), key=lambda k: (variant_order.get(k, 99), k)):
        v_weights = variant_groups[vkey]
        # 避免同路径重复累加
        seen_paths = {}
        for f in base_files + v_weights:
            seen_paths[f["path"]] = f["size"]
        variant_bytes = sum(seen_paths.values())
        if variant_bytes <= 0:
            continue

        slug = slugify_repo_variant(repo, vkey)
        asset_name = f"{slug}.diffusers"
        if not validate_safe_basename(asset_name):
            asset_name = f"{slugify_repo_variant(repo)}.diffusers"
        allow_patterns = _build_diffusers_allow_patterns(list(seen_paths.keys()))

        # 以 (repo, asset_name) 写入权威缓存（含门控标记），防客户端伪造变体大小或清令牌后绕过门控
        _put_cached_hf_asset_meta(repo, asset_name, variant_bytes, "", requires_hf_token=is_auth_required)

        engine = "vllm-omni"
        min_vram = estimate_min_vram_gb(variant_bytes, "diffusers", modality=modality, engine=engine)
        compat = get_compatible_gpus(engine, min_vram)
        asset = {
            "role": "diffusers_repo",
            "name": asset_name,
            "remote_path": "model_index.json",
            "size": variant_bytes,
            "sha256": "",
            "repo": repo,
            "allow_patterns": allow_patterns,
        }
        d_status, d_entry = check_asset_drive_status(asset, drive_map)
        drive_label = {
            "hit": "Drive 已缓存 · 优先复用",
            "size_mismatch": "Drive 同名文件大小不一致 · 将重下修复",
            "miss": "Drive 未缓存 · 首次从 HF 下载",
        }[d_status]

        # 列表阶段仅记录模型固有精度/量化参数；vae_tiling 与 cpu_offload 统一交由 build_deploy_spec 按目标 GPU 显存自适应下发
        engine_args = {
            "precision_variant": vkey,
        }
        if "fp8" in vkey:
            engine_args["quantization"] = "fp8"
        elif "fp4" in vkey:
            engine_args["quantization"] = "fp4"
        elif "int8" in vkey:
            engine_args["quantization"] = "int8"
        elif "int4" in vkey:
            engine_args["quantization"] = "int4"

        if not compat:
            usable = False
            unusable_reason = f"需 ≥{min_vram}G 显存，超出最大显卡 96G"
            avail = _eng_cap.build_availability_meta("EXCEEDS_MAX_VRAM", unusable_reason)
        else:
            usable = True
            unusable_reason = ""
            avail = _eng_cap.build_availability_meta("READY")

        pipeline_cls = _eng_cap.extract_diffusers_pipeline_class(meta)
        vlabel = _variant_display_label(vkey)
        entry_obj = {
            "id": f"hf-{slugify_repo_variant(repo)}-{vkey}",
            "name": f"{repo.split('/')[-1]} · {vlabel}",
            "model_id": slug,
            "source": "hf",
            "repo": repo,
            "file": asset_name,
            "remote_path": "model_index.json",
            "format": "diffusers",
            "engine": engine,
            "modality": mod_meta["id"],
            "modality_icon": mod_meta["icon"],
            "modality_label": mod_meta["label"],
            "modality_short": mod_meta["short"],
            "variant": vkey,
            "variant_label": vlabel,
            "variant_file_count": len(seen_paths),
            "size_bytes": variant_bytes,
            "size_gb": format_size_gb(variant_bytes),
            "min_vram_gb": min_vram,
            "compatible_gpus": compat,
            "usable": usable,
            "unusable_reason": unusable_reason,
            "availability": avail["availability"],
            "reason_code": avail["reason_code"],
            "reason_category": avail["reason_category"],
            "action_hint": avail["action_hint"],
            "pipeline_class": pipeline_cls,
            "drive_status": d_status,
            "drive_label": drive_label,
            "drive_size": int(d_entry.get("size") or 0) if d_entry else 0,
            "sharded": False,
            "hf_auth_required": is_auth_required,
            "engine_args": engine_args,
            "assets": [asset],
            "max_context": 32768,
        }
        entries.append(entry_obj)
    return entries


def _evaluate_hf_search_repo(repo, fmt, drive_map, hf_token=""):
    """评估单条 HF 搜索仓库记录的模态、陷阱类型、可用性与推荐引擎。"""
    repo_id = str(repo.get("id") or repo.get("modelId") or "").strip()
    if not repo_id or not HF_REPO_RE.match(repo_id):
        return None
    is_gated = bool(repo.get("gated"))
    is_private = bool(repo.get("private"))
    has_token = bool(str(hf_token or "").strip())
    siblings = repo.get("siblings") or []
    sibling_paths = _extract_sibling_paths(repo, siblings)
    modality = classify_hf_modality(repo, siblings=sibling_paths)
    mod_meta = get_modality_meta(modality)
    has_model_index = any(Path(p).name == "model_index.json" for p in sibling_paths)
    lora_trap = is_lora_repo(repo, sibling_paths)

    gguf_files = []
    single_gguf_files = []
    ninfer_files = []
    safetensors_files = []
    standalone_safetensors = []
    standalone_image_gguf = []

    for rname in sibling_paths:
        f_fmt = detect_model_format(rname)
        if not f_fmt:
            continue
        base_name = Path(rname).name
        if "mmproj" in base_name.lower():
            continue
        if f_fmt == "gguf":
            gguf_files.append(rname)
            if not is_sharded_gguf(base_name):
                single_gguf_files.append(rname)
                if modality == "image" and _is_standalone_sd_checkpoint(
                    repo_id, base_name, modality, remote_path=rname, sibling_paths=sibling_paths
                ):
                    standalone_image_gguf.append(rname)
        elif f_fmt == "ninfer":
            ninfer_files.append(rname)
        elif f_fmt == "safetensors":
            safetensors_files.append(rname)
            if modality == "image" and _is_standalone_sd_checkpoint(
                repo_id, base_name, modality, remote_path=rname, sibling_paths=sibling_paths
            ):
                standalone_safetensors.append(rname)

    has_diffusers = has_model_index and modality in ("image", "video")
    pipeline_class = _eng_cap.extract_diffusers_pipeline_class(repo) if has_diffusers else ""
    pipeline_unsupported = False
    if has_diffusers and pipeline_class:
        pipe_ok, _ = _eng_cap.is_vllm_omni_pipeline_supported(pipeline_class)
        if not pipe_ok:
            pipeline_unsupported = True
    comfy_roles = (
        _collect_comfy_multicomponent_roles(sibling_paths)
        if (not has_diffusers) and modality == "image"
        else set()
    )
    has_comfy_multicomponent = (
        "diffusion_model" in comfy_roles
        and bool(comfy_roles & {"clip_l", "clip_g", "t5xxl", "llm"})
        and "vae" in comfy_roles
    )
    comfy_recipe_missing_reason = ""
    if has_comfy_multicomponent:
        matched_search_recipe = _eng_cap.match_sd_recipe(repo_id)
        if matched_search_recipe:
            missing_search_slots = _eng_cap.check_sd_recipe_slots(matched_search_recipe, comfy_roles)
            if missing_search_slots:
                has_comfy_multicomponent = False
                comfy_recipe_missing_reason = (
                    f"缺少 {matched_search_recipe['name']} Recipe 必选组件：{', '.join(missing_search_slots)}"
                )
    has_explicit_dit_dir = any(
        bool(set(_path_parent_segments(p)) & {"diffusion_models", "diffusion_model", "unet", "transformer", "transformers"})
        for p in sibling_paths
    )

    # 收集此仓库所有相关候选格式与文件计数（受 fmt 过滤约束）
    detected_formats = set()
    usable_formats = set()
    matched_file_names = []
    usable_file_count = 0

    if has_diffusers and fmt in ("all", "diffusers"):
        detected_formats.add("diffusers")
        usable_formats.add("diffusers")
        usable_file_count += 1
        matched_file_names.append("model_index.json")

    if ninfer_files and fmt in ("all", "ninfer"):
        detected_formats.add("ninfer")
        usable_formats.add("ninfer")
        usable_file_count += len(ninfer_files)
        matched_file_names.extend(ninfer_files)

    if gguf_files and fmt in ("all", "gguf"):
        detected_formats.add("gguf")
        matched_file_names.extend(gguf_files)
        if modality in ("image", "video"):
            # 生图 GGUF 需完整单文件或仓内具备完整可组装伴生组件；视频无 model_index.json 的 GGUF 暂不可一键跑
            if modality == "image" and (standalone_image_gguf or (single_gguf_files and has_comfy_multicomponent)):
                usable_formats.add("gguf")
                usable_file_count += len(standalone_image_gguf) if standalone_image_gguf else len(single_gguf_files)
        elif single_gguf_files:
            usable_formats.add("gguf")
            usable_file_count += len(single_gguf_files)

    if safetensors_files and not has_diffusers and fmt in ("all", "safetensors"):
        if standalone_safetensors:
            detected_formats.add("safetensors")
            usable_formats.add("safetensors")
            usable_file_count += len(standalone_safetensors)
            matched_file_names.extend(standalone_safetensors)
        elif has_comfy_multicomponent:
            dit_st = [
                p for p in safetensors_files
                if not is_sharded_safetensors(Path(p).name)
                and _classify_comfy_component_role(p, has_explicit_dit_dir=has_explicit_dit_dir) == "diffusion_model"
            ]
            if dit_st:
                detected_formats.add("safetensors")
                usable_formats.add("safetensors")
                usable_file_count += len(dit_st)
                matched_file_names.extend(dit_st)
        elif modality == "image":
            # 识别出残缺拆分 DiT safetensors（缺配套文本编码器或 VAE），供下方标记 incomplete_diffusion 置灰提示
            detected_formats.add("safetensors")

    # 推荐引擎
    rec_engine = ""
    if "diffusers" in usable_formats or has_diffusers:
        rec_engine = "vllm-omni"
    elif "ninfer" in usable_formats:
        rec_engine = infer_engine("ninfer", ninfer_files[0]) if ninfer_files else "ninfer-all"
    elif "safetensors" in usable_formats:
        rec_engine = "sd.cpp"
    elif "gguf" in usable_formats:
        rec_engine = "sd.cpp" if modality == "image" else "llama.cpp"

    drive_hits = sum(1 for rname in matched_file_names if Path(rname).name in drive_map)

    trap_type = ""
    requires_hf_token = bool(is_gated or is_private)
    reason_code = "READY"
    custom_hint = ""

    if (is_gated or is_private) and not has_token:
        blocked = True
        usable = False
        trap_type = "gated"
        reason_code = "GATED_NO_TOKEN"
        reason = "受限/门控模型：可在账号与云盘配置可选 HF_TOKEN 并同意协议后解锁"
    elif lora_trap:
        blocked = True
        usable = False
        trap_type = "lora"
        reason_code = "LORA_OR_ADAPTER"
        reason = "检测到为 LoRA 补丁权重，无法单独部署"
    elif has_diffusers and fmt in ("all", "diffusers") and pipeline_unsupported:
        blocked = True
        usable = False
        trap_type = "unsupported_pipeline"
        reason_code = "UNSUPPORTED_PIPELINE"
        reason = f"Diffusers Pipeline「{pipeline_class}」暂不在当前 vLLM-Omni 支持清单中"
        custom_hint = "请搜索 vLLM-Omni 支持的 Diffusers 仓库，或改选 sd.cpp 支持的 Comfy-Org 生图仓库"
    elif has_diffusers and fmt in ("all", "diffusers"):
        blocked = False
        usable = True
        reason_code = "READY"
        reason = ""
    elif modality in ("image", "video") and (gguf_files or safetensors_files) and not has_diffusers and not (usable_formats & {"gguf", "safetensors"}):
        blocked = True
        usable = False
        trap_type = "incomplete_diffusion"
        reason_code = "MISSING_COMPANION_IN_REPO"
        if modality == "video":
            reason = "缺少配套文本编码器/VAE 组件（视频模型需官方 Diffusers 仓库以 vLLM-Omni 运行）"
        elif comfy_recipe_missing_reason:
            reason = comfy_recipe_missing_reason
        else:
            reason = "属于多组件拆分 DiT 主干且缺少配套文本编码器/VAE，暂无法单独使用 sd.cpp 一键部署"
    elif not detected_formats:
        blocked = True
        usable = False
        if fmt == "diffusers":
            reason_code = "NO_DEPLOYABLE_WEIGHTS"
            reason = "未包含 model_index.json，非官方 Diffusers 仓库"
        elif fmt == "safetensors":
            reason_code = "NO_DEPLOYABLE_WEIGHTS"
            reason = "无独立可部署的生图单文件 .safetensors 权重"
        elif safetensors_files and modality in ("text", "vision"):
            reason_code = "RAW_TRANSFORMERS_WEIGHTS"
            reason = "仅含原始未量化 Transformers .safetensors 权重，暂不支持直接部署"
            custom_hint = "请加关键词 GGUF 或 NInfer 搜索同模型的量化仓库"
        else:
            reason_code = "NO_DEPLOYABLE_WEIGHTS"
            reason = "无 .gguf/.ninfer 权重（暂不支持原始 safetensors）"
    elif usable_file_count <= 0:
        blocked = True
        usable = False
        trap_type = "sharded"
        reason_code = "SHARDED_WEIGHTS"
        reason = "仅含多分片权重，暂不支持单机直接加载"
    else:
        blocked = False
        usable = True
        reason_code = "READY"
        reason = ""

    avail = _eng_cap.build_availability_meta(reason_code, reason, custom_hint)

    return {
        "repo": repo_id,
        "downloads": int(repo.get("downloads") or 0),
        "likes": int(repo.get("likes") or 0),
        "gated": is_gated,
        "private": is_private,
        "requires_hf_token": requires_hf_token,
        "hf_auth_required": requires_hf_token,
        "modality": mod_meta["id"],
        "modality_icon": mod_meta["icon"],
        "modality_label": mod_meta["label"],
        "modality_short": mod_meta["short"],
        "engine": rec_engine,
        "pipeline_class": pipeline_class,
        "trap_type": trap_type,
        "usable": usable,
        "blocked": blocked,
        "blocked_reason": reason,
        "unusable_reason": reason,
        "availability": avail["availability"],
        "reason_code": avail["reason_code"],
        "reason_category": avail["reason_category"],
        "action_hint": avail["action_hint"],
        "formats": sorted(detected_formats),
        "file_count": len(matched_file_names),
        "usable_file_count": usable_file_count,
        "drive_hits": drive_hits,
    }


def search_hf_models(query, fmt="all", limit=15, drive_files_by_name=None, modality="all", hf_token=""):
    """搜索 Hugging Face 仓库，支持三层模态分类筛选、陷阱仓过滤与可选 HF_TOKEN 门控解锁。"""
    q = (query or "").strip()
    fmt = (fmt or "all").lower()
    if fmt not in ("all", "ninfer", "gguf", "diffusers", "safetensors"):
        fmt = "all"
    modality_filter = (modality or "all").strip().lower()
    if modality_filter not in VALID_MODALITIES:
        modality_filter = "all"
    limit = max(1, min(30, int(limit or 15)))
    drive_map = drive_files_by_name or {}
    token = str(hf_token or "").strip()

    if not q and modality_filter == "all":
        return {"ok": True, "query": "", "modality": modality_filter, "items": [], "msg": "请输入模型关键词（如 Qwen、FLUX、Wan、GGUF）或直接选择模态筛选"}

    fetch_limit = min(50, max(limit * 2, 24))
    query_params = {
        "limit": str(fetch_limit),
        "sort": "downloads",
        "direction": "-1",
        "full": "true",
    }
    if q:
        query_params["search"] = q
    elif modality_filter in _MODALITY_PIPELINE_TAGS:
        query_params["pipeline_tag"] = _MODALITY_PIPELINE_TAGS[modality_filter]

    url = f"{HF_API_BASE}/api/models?{urllib.parse.urlencode(query_params)}"
    try:
        raw_items = _call_hf_get_json(url, timeout=14, hf_token=token)
    except urllib.error.HTTPError as exc:
        if exc.code == 401 and token:
            return {"ok": False, "query": q, "modality": modality_filter, "http_status": 401, "items": [], "msg": "HF_TOKEN 无效或已过期（HTTP 401），请检查令牌配置"}
        if exc.code == 403 and token:
            return {"ok": False, "query": q, "modality": modality_filter, "http_status": 403, "items": [], "msg": "Hugging Face 拒绝访问（HTTP 403），请确认令牌权限"}
        return {"ok": False, "query": q, "modality": modality_filter, "http_status": exc.code, "items": [], "msg": f"Hugging Face 搜索接口返回 HTTP {exc.code}"}
    except Exception as exc:
        err_msg = redact_hf_token(str(exc), token)
        return {"ok": False, "query": q, "modality": modality_filter, "items": [], "msg": f"连接 Hugging Face 失败（{type(exc).__name__}：{err_msg[:80]}）"}

    if not isinstance(raw_items, list):
        return {"ok": False, "query": q, "modality": modality_filter, "items": [], "msg": "Hugging Face 返回格式异常"}

    def _collect(repos_list):
        usable_list = []
        unusable_list = []
        seen_ids = set()
        for repo in repos_list:
            if not isinstance(repo, dict):
                continue
            item = _evaluate_hf_search_repo(repo, fmt, drive_map, hf_token=token)
            if not item or item["repo"] in seen_ids:
                continue
            seen_ids.add(item["repo"])
            if modality_filter != "all" and item["modality"] != modality_filter:
                continue
            if item["usable"]:
                usable_list.append(item)
            else:
                unusable_list.append(item)
        return usable_list, unusable_list

    usable_results, unusable_results = _collect(raw_items)

    # 若带关键词 + 模态过滤首轮零命中，且该模态有对应 HF pipeline_tag，再做一次定向 pipeline_tag 兜底补查
    if q and modality_filter in _MODALITY_PIPELINE_TAGS and not usable_results and not unusable_results:
        fallback_params = dict(query_params)
        fallback_params["pipeline_tag"] = _MODALITY_PIPELINE_TAGS[modality_filter]
        fallback_url = f"{HF_API_BASE}/api/models?{urllib.parse.urlencode(fallback_params)}"
        try:
            extra_items = _call_hf_get_json(fallback_url, timeout=14, hf_token=token)
            if isinstance(extra_items, list):
                usable_results, unusable_results = _collect(extra_items)
        except Exception:
            pass

    usable_results.sort(key=lambda x: (0 if x["drive_hits"] > 0 else 1, -x["downloads"]))
    unusable_results.sort(key=lambda x: (0 if (q and x["repo"].lower() == q.lower()) else 1, -x["downloads"]))
    # 可用仓库优先排在前面，并保留适量不可用仓库（置灰标明不可用原因）方便用户明确辨识
    max_unusable = min(5, max(0, limit - len(usable_results))) if usable_results else min(limit, len(unusable_results))
    if usable_results and len(usable_results) >= limit and unusable_results:
        results = usable_results[: max(1, limit - 2)] + unusable_results[:2]
    else:
        results = usable_results[:limit] + unusable_results[:max_unusable]

    usable_cnt = sum(1 for r in results if r["usable"])
    unusable_cnt = len(results) - usable_cnt
    mod_hint = f"（{MODALITY_META[modality_filter]['label']}）" if modality_filter != "all" else ""
    if usable_cnt and unusable_cnt:
        msg = f"找到 {usable_cnt} 个可用仓库{mod_hint}，{unusable_cnt} 个不可用仓库已置灰禁选"
    elif usable_cnt:
        msg = f"找到 {usable_cnt} 个可用仓库{mod_hint}"
    elif unusable_cnt:
        msg = f"找到 {unusable_cnt} 个仓库{mod_hint}但均不可用（已置灰标明原因）"
    else:
        msg = f"未找到匹配的 Hugging Face 模型仓库{mod_hint}"
    return {"ok": True, "query": q, "modality": modality_filter, "items": results, "msg": msg}


def _build_comfy_multicomponent_sd_entries(repo, meta, tree, modality, drive_map):
    """将 ComfyUI 拆分多组件生图仓库（diffusion_models/ + text_encoders/ + vae/）自动组装为可一键部署的 sd.cpp 条目。"""
    if modality != "image":
        return []
    is_gated = bool(meta.get("gated"))
    is_private = bool(meta.get("private"))
    is_auth_required = bool(is_gated or is_private)
    mod_meta = get_modality_meta(modality)

    dit_nodes = []
    encoder_nodes = []
    vae_nodes = []
    has_explicit_dit_dir = any(
        bool(set(_path_parent_segments(node.get("path"))) & {"diffusion_models", "diffusion_model", "unet", "transformer", "transformers"})
        for node in tree
        if isinstance(node, dict) and node.get("type") == "file"
    )

    for node in tree:
        if not isinstance(node, dict) or node.get("type") != "file":
            continue
        rpath = validate_safe_remote_path(node.get("path"))
        if not rpath:
            continue
        fname = Path(rpath).name
        fmt = detect_model_format(fname)
        if fmt not in ("safetensors", "gguf"):
            continue
        if is_sharded_gguf(fname) or is_sharded_safetensors(fname):
            continue
        lfs = node.get("lfs") if isinstance(node.get("lfs"), dict) else {}
        size = int(lfs.get("size") or node.get("size") or 0)
        if size <= 0:
            continue
        sha256 = str(lfs.get("oid") or "").strip().lower()
        if not re.fullmatch(r"[0-9a-f]{64}", sha256):
            sha256 = ""
        role = _classify_comfy_component_role(rpath, has_explicit_dit_dir=has_explicit_dit_dir)
        if not role:
            continue
        info = {
            "role": role,
            "name": fname,
            "remote_path": rpath,
            "size": size,
            "sha256": sha256,
            "repo": repo,
            "format": fmt,
        }
        if role == "diffusion_model":
            dit_nodes.append(info)
        elif role in ("clip_l", "clip_g", "t5xxl", "llm"):
            encoder_nodes.append(info)
        elif role == "vae":
            vae_nodes.append(info)

    companions = _select_comfy_companions(repo, encoder_nodes, vae_nodes, drive_map)
    if not dit_nodes or not companions:
        return []

    # 缓存全部被组装组件（主干 + 文本编码器 + VAE）的权威 HF 元数据，确保后续 strict 校验无损通过
    for item in companions:
        _put_cached_hf_asset_meta(repo, item["remote_path"], item["size"], item["sha256"], requires_hf_token=is_auth_required)

    comp_assets = [
        {
            "role": c["role"],
            "name": c["name"],
            "remote_path": c["remote_path"],
            "size": c["size"],
            "sha256": c["sha256"],
            "repo": repo,
        }
        for c in companions
    ]
    comp_desc = " + ".join(f"{c['role']}({c['name']})" for c in companions)

    entries = []
    for dit in dit_nodes:
        _put_cached_hf_asset_meta(repo, dit["remote_path"], dit["size"], dit["sha256"], requires_hf_token=is_auth_required)
        dit_asset = {
            "role": "diffusion_model",
            "name": dit["name"],
            "remote_path": dit["remote_path"],
            "size": dit["size"],
            "sha256": dit["sha256"],
            "repo": repo,
        }
        bundle_assets = [dit_asset] + [dict(a) for a in comp_assets]
        total_size = sum(int(a["size"] or 0) for a in bundle_assets)
        fmt = dit["format"]
        engine = "sd.cpp"
        min_vram = estimate_min_vram_gb(total_size, fmt, modality=modality, engine=engine, assets=bundle_assets)
        compat = get_compatible_gpus(engine, min_vram)

        statuses = []
        drive_total = 0
        for a in bundle_assets:
            st, dent = check_asset_drive_status(a, drive_map)
            statuses.append(st)
            if dent:
                drive_total += int(dent.get("size") or 0)
        if all(st == "hit" for st in statuses):
            d_status = "hit"
            drive_label = "Drive 全套组件已缓存 · 优先复用"
        elif any(st == "size_mismatch" for st in statuses):
            d_status = "size_mismatch"
            drive_label = "Drive 部分组件大小不一致 · 将重下修复"
        elif any(st == "hit" for st in statuses):
            d_status = "partial"
            drive_label = "Drive 部分缓存 · 缺件从 HF 补齐"
        else:
            d_status = "miss"
            drive_label = "Drive 未缓存 · 首次从 HF 下载全套组件"

        matched_recipe = _eng_cap.match_sd_recipe(repo, dit["name"])
        present_roles = {str(a.get("role") or "") for a in bundle_assets}
        missing_recipe_slots = _eng_cap.check_sd_recipe_slots(matched_recipe, present_roles) if matched_recipe else []
        comp_summary = "DiT + " + " + ".join(c["role"] for c in companions)

        if missing_recipe_slots:
            usable = False
            unusable_reason = f"缺少 {matched_recipe['name']} Recipe 必选组件：{', '.join(missing_recipe_slots)}"
            avail = _eng_cap.build_availability_meta("MISSING_COMPANION_IN_REPO", unusable_reason)
        elif not compat:
            usable = False
            unusable_reason = f"需 ≥{min_vram}G 显存，超出最大显卡 96G"
            avail = _eng_cap.build_availability_meta("EXCEEDS_MAX_VRAM", unusable_reason)
        else:
            usable = True
            unusable_reason = ""
            avail = _eng_cap.build_availability_meta("READY")

        entries.append({
            "id": f"hf-{slugify_model_id(repo)}-{slugify_model_id(dit['name'])}",
            "name": f"{repo.split('/')[-1]} / {dit['name']}（全套组件）",
            "model_id": slugify_model_id(dit["name"]),
            "source": "hf",
            "repo": repo,
            "file": dit["name"],
            "remote_path": dit["remote_path"],
            "format": fmt,
            "engine": engine,
            "modality": mod_meta["id"],
            "modality_icon": mod_meta["icon"],
            "modality_label": mod_meta["label"],
            "modality_short": mod_meta["short"],
            "size_bytes": total_size,
            "size_gb": format_size_gb(total_size),
            "min_vram_gb": min_vram,
            "compatible_gpus": compat,
            "usable": usable,
            "unusable_reason": unusable_reason,
            "availability": avail["availability"],
            "reason_code": avail["reason_code"],
            "reason_category": avail["reason_category"],
            "action_hint": avail["action_hint"],
            "recipe_id": matched_recipe["id"] if matched_recipe else "",
            "component_summary": comp_summary,
            "drive_status": d_status,
            "drive_label": drive_label,
            "drive_size": drive_total,
            "sharded": False,
            "hf_auth_required": is_auth_required,
            "engine_args": {
                "offload_to_cpu": True,
                "vae_tiling": True,
                "diffusion_fa": True,
            },
            "assets": bundle_assets,
            "max_context": 32768,
            "note": f"自动组装 sd.cpp 多组件：DiT + {comp_desc}",
        })
    return entries


def list_hf_model_files(repo_id, drive_files_by_name=None, hf_token=""):
    """展开指定 HF 仓库的可部署权重（支持 LLM GGUF/NInfer、Diffusers 多精度变体聚合与 sd.cpp 单文件）。"""
    repo = (repo_id or "").strip()
    if not HF_REPO_RE.match(repo):
        return {"ok": False, "repo": repo, "files": [], "msg": "仓库名格式无效（应为 owner/repo）"}

    drive_map = drive_files_by_name or {}
    token = str(hf_token or "").strip()

    def _http_err_resp(code, default_prefix):
        if code == 401:
            if token:
                return {
                    "ok": False,
                    "repo": repo,
                    "gated": True,
                    "requires_hf_token": True,
                    "http_status": 401,
                    "auth_error": "invalid_token",
                    "files": [],
                    "msg": "HF_TOKEN 无效或已过期（HTTP 401），请检查并更新 Hugging Face 令牌",
                }
            return {
                "ok": False,
                "repo": repo,
                "gated": True,
                "requires_hf_token": True,
                "http_status": 401,
                "files": [],
                "msg": "受限/门控或私有仓库（HTTP 401）：可在账号与云盘配置可选 HF_TOKEN 后解锁",
            }
        if code == 403:
            if token:
                return {
                    "ok": False,
                    "repo": repo,
                    "gated": True,
                    "requires_hf_token": True,
                    "http_status": 403,
                    "auth_error": "license_required",
                    "files": [],
                    "msg": "当前 HF_TOKEN 尚未获得该模型访问权限（HTTP 403），请先在 Hugging Face 网页同意模型许可协议后重试",
                }
            return {
                "ok": False,
                "repo": repo,
                "gated": True,
                "requires_hf_token": True,
                "http_status": 403,
                "files": [],
                "msg": "受限/门控模型（HTTP 403）：可在账号与云盘配置可选 HF_TOKEN 并同意协议后解锁",
            }
        if code == 404:
            return {"ok": False, "repo": repo, "http_status": 404, "files": [], "msg": f"未找到 Hugging Face 仓库：{repo}"}
        return {"ok": False, "repo": repo, "http_status": code, "files": [], "msg": f"{default_prefix}（HTTP {code}）"}

    try:
        meta = _call_hf_get_json(f"{HF_API_BASE}/api/models/{repo}", timeout=12, hf_token=token)
    except urllib.error.HTTPError as exc:
        return _http_err_resp(exc.code, "读取仓库信息失败")
    except Exception as exc:
        safe_err = redact_hf_token(str(exc), token)
        return {"ok": False, "repo": repo, "files": [], "msg": f"连接 Hugging Face 失败（{type(exc).__name__}：{safe_err[:80]}）"}

    is_gated = bool(meta.get("gated"))
    is_private = bool(meta.get("private"))
    if (is_gated or is_private) and not token:
        return {
            "ok": False,
            "repo": repo,
            "gated": True,
            "requires_hf_token": True,
            "files": [],
            "msg": "该仓库为受限/门控模型：可在账号与云盘配置可选 HF_TOKEN 并同意协议后解锁",
        }

    try:
        tree = _call_hf_get_json(f"{HF_API_BASE}/api/models/{repo}/tree/main?recursive=true", timeout=15, hf_token=token)
    except urllib.error.HTTPError as exc:
        return _http_err_resp(exc.code, "读取仓库文件列表失败")
    except Exception as exc:
        safe_err = redact_hf_token(str(exc), token)
        return {"ok": False, "repo": repo, "files": [], "msg": f"读取仓库文件列表失败（{type(exc).__name__}：{safe_err[:80]}）"}

    if not isinstance(tree, list):
        return {"ok": False, "repo": repo, "files": [], "msg": "仓库文件树返回格式异常"}

    tree_paths = [
        str(node.get("path") or "").strip()
        for node in tree
        if isinstance(node, dict) and node.get("type") == "file" and node.get("path")
    ]
    modality = classify_hf_modality(meta, siblings=tree_paths)
    mod_meta = get_modality_meta(modality)
    has_model_index = any(Path(p).name == "model_index.json" for p in tree_paths)

    # 1. 拦截纯 LoRA 补丁仓
    if is_lora_repo(meta, tree_paths):
        return {
            "ok": True,
            "repo": repo,
            "gated": is_gated,
            "requires_hf_token": bool(is_gated or is_private),
            "modality": mod_meta["id"],
            "modality_icon": mod_meta["icon"],
            "modality_label": mod_meta["label"],
            "modality_short": mod_meta["short"],
            "trap_type": "lora",
            "files": [],
            "msg": "检测到为 LoRA 补丁权重，无法单独部署",
        }

    entries = []
    # 2. 官方 Diffusers 图片/视频仓：先校验 Pipeline _class_name 是否受当前 vLLM-Omni 支持，再按精度变体聚合
    if has_model_index and modality in ("image", "video"):
        diff_pipe_cls = _eng_cap.extract_diffusers_pipeline_class(meta)
        pipe_supported = True
        if diff_pipe_cls:
            pipe_supported, _ = _eng_cap.is_vllm_omni_pipeline_supported(diff_pipe_cls)
        if not pipe_supported:
            avail_unsup = _eng_cap.build_availability_meta(
                "UNSUPPORTED_PIPELINE",
                f"Diffusers Pipeline「{diff_pipe_cls}」暂不在当前 vLLM-Omni 支持清单中",
            )
            return {
                "ok": True,
                "repo": repo,
                "gated": is_gated,
                "requires_hf_token": bool(is_gated or is_private),
                "modality": mod_meta["id"],
                "modality_icon": mod_meta["icon"],
                "modality_label": mod_meta["label"],
                "modality_short": mod_meta["short"],
                "pipeline_class": diff_pipe_cls,
                "trap_type": "unsupported_pipeline",
                "availability": avail_unsup["availability"],
                "reason_code": avail_unsup["reason_code"],
                "reason_category": avail_unsup["reason_category"],
                "action_hint": avail_unsup["action_hint"],
                "files": [],
                "msg": f"Diffusers Pipeline「{diff_pipe_cls}」暂不在当前 vLLM-Omni 支持清单中",
            }
        entries.extend(_build_diffusers_variant_entries(repo, meta, tree, modality, drive_map))

    # 2.5 ComfyUI 拆分多组件生图仓（diffusion_models/ + text_encoders/ + vae/）：自动组装为完整 sd.cpp 多资产条目
    comfy_bundled_paths = set()
    if (not has_model_index) and modality == "image" and _repo_has_comfy_multicomponent_sd(tree_paths):
        comfy_entries = _build_comfy_multicomponent_sd_entries(repo, meta, tree, modality, drive_map)
        if comfy_entries:
            entries.extend(comfy_entries)
            for ce in comfy_entries:
                for ca in ce.get("assets") or []:
                    if ca.get("remote_path"):
                        comfy_bundled_paths.add(ca["remote_path"])

    # 3. 保留原有 .gguf / .ninfer 展开逻辑，同时支持无 model_index.json 的单文件生图 .safetensors / sd.cpp .gguf
    has_explicit_dit_dir = any(
        bool(set(_path_parent_segments(p)) & {"diffusion_models", "diffusion_model", "unet", "transformer", "transformers"})
        for p in tree_paths
    )
    for node in tree:
        if not isinstance(node, dict) or node.get("type") != "file":
            continue
        rpath = validate_safe_remote_path(node.get("path"))
        if not rpath or rpath in comfy_bundled_paths:
            continue
        fname = Path(rpath).name
        fmt = detect_model_format(fname)
        if not fmt or "mmproj" in fname.lower():
            continue
        # 跳过非主干辅助目录权重（如 upscale_models/、clip_vision/、loras/ 等）
        if set(_path_parent_segments(rpath)) & _AUX_NON_MAIN_DIR_SEGMENTS:
            continue
        # 多组件拆分仓已成功组装后，同仓内未被选中的伴生 GGUF 编码器/VAE 不再重复展平为残缺主干
        if comfy_bundled_paths and fmt == "gguf" and modality == "image":
            if _classify_comfy_component_role(rpath, has_explicit_dit_dir=has_explicit_dit_dir) != "diffusion_model":
                continue
        # Diffusers 仓已由变体聚合处理；多组件拆分仓中已被跳过或属于伴生子组件的文件不再误列为单文件
        if fmt == "safetensors":
            if has_model_index or modality != "image":
                continue
            if comfy_bundled_paths or _is_diffusion_subcomponent(fname):
                continue
            if not _is_standalone_sd_checkpoint(repo, fname, modality, remote_path=rpath, sibling_paths=tree_paths):
                # 属于残缺拆分 DiT 主干（仓内无完整伴生组件）：显式置灰提示而非静默放行；辅助/伴生目录跳过
                if _is_in_split_component_dir(rpath) and _classify_comfy_component_role(rpath, has_explicit_dit_dir=has_explicit_dit_dir) != "diffusion_model":
                    continue
        if fmt == "diffusers":
            continue

        lfs = node.get("lfs") if isinstance(node.get("lfs"), dict) else {}
        size = int(lfs.get("size") or node.get("size") or 0)
        if size <= 0:
            continue
        sha256 = str(lfs.get("oid") or "").strip().lower()
        if not re.fullmatch(r"[0-9a-f]{64}", sha256):
            sha256 = ""

        _put_cached_hf_asset_meta(repo, rpath, size, sha256, requires_hf_token=bool(is_gated or is_private))

        is_sharded = is_sharded_gguf(fname) or is_sharded_safetensors(fname)
        incomplete_diffusion_reason = ""
        header_lora_reason = ""
        header_verified = False
        if fmt in ("gguf", "safetensors") and modality in ("image", "video") and not has_model_index:
            if modality == "video":
                incomplete_diffusion_reason = "缺少配套文本编码器/VAE 组件（视频模型需官方 Diffusers 仓库以 vLLM-Omni 运行）"
            elif not _is_standalone_sd_checkpoint(repo, fname, modality, remote_path=rpath, sibling_paths=tree_paths):
                # 未进入 comfy_bundled_paths 且非单文件完整 Checkpoint：统一标为缺伴生组件禁选
                incomplete_diffusion_reason = "属于多组件拆分 DiT 主干且缺少配套文本编码器/VAE，暂无法单独使用 sd.cpp 一键部署"
            elif fmt == "safetensors" and not (_SD_STANDALONE_CKPT_RE.search(fname.lower()) or _SD_STANDALONE_CKPT_RE.search(repo.lower())):
                # 对未命中传统 SDXL/SD1.5 名称的陌生单文件 .safetensors，执行毫秒级 64KB Range 头探测
                probe = _eng_cap.probe_safetensors_header(repo, rpath, hf_token=token)
                if probe.get("ok"):
                    pkind = probe.get("kind")
                    if pkind in ("vae", "text_encoder"):
                        continue
                    if pkind == "lora":
                        header_lora_reason = "文件头检测到为 LoRA 补丁权重，无法单独部署"
                    elif pkind == "dit_backbone":
                        incomplete_diffusion_reason = "文件头检测到为裸 DiT 主干（缺内置 VAE/文本编码器），暂无法单文件部署"
                    elif pkind == "standalone_checkpoint":
                        header_verified = True

        engine = infer_engine(fmt, fname, modality=modality)
        min_vram = estimate_min_vram_gb(size, fmt, modality=modality, engine=engine)
        compat = get_compatible_gpus(engine, min_vram)
        asset = {
            "role": "model",
            "name": fname,
            "remote_path": rpath,
            "size": size,
            "sha256": sha256,
            "repo": repo,
        }
        d_status, d_entry = check_asset_drive_status(asset, drive_map)
        drive_label = {
            "hit": "Drive 已缓存 · 优先复用",
            "size_mismatch": "Drive 同名文件大小不一致 · 将重下修复",
            "miss": "Drive 未缓存 · 首次从 HF 下载",
        }[d_status]

        if is_sharded:
            usable = False
            unusable_reason = "多分片权重，暂不支持单机直接加载"
            avail = _eng_cap.build_availability_meta("SHARDED_WEIGHTS", unusable_reason)
        elif header_lora_reason:
            usable = False
            unusable_reason = header_lora_reason
            avail = _eng_cap.build_availability_meta("LORA_OR_ADAPTER", unusable_reason)
        elif incomplete_diffusion_reason:
            usable = False
            unusable_reason = incomplete_diffusion_reason
            avail = _eng_cap.build_availability_meta("MISSING_COMPANION_IN_REPO", unusable_reason)
        elif not compat:
            usable = False
            unusable_reason = f"需 ≥{min_vram}G 显存，超出最大显卡 96G"
            avail = _eng_cap.build_availability_meta("EXCEEDS_MAX_VRAM", unusable_reason)
        else:
            usable = True
            unusable_reason = ""
            avail = _eng_cap.build_availability_meta("READY")

        entries.append({
            "id": f"hf-{slugify_model_id(repo)}-{slugify_model_id(fname)}",
            "name": f"{repo.split('/')[-1]} / {fname}",
            "model_id": slugify_model_id(fname),
            "source": "hf",
            "repo": repo,
            "file": fname,
            "remote_path": rpath,
            "format": fmt,
            "engine": engine,
            "modality": mod_meta["id"],
            "modality_icon": mod_meta["icon"],
            "modality_label": mod_meta["label"],
            "modality_short": mod_meta["short"],
            "size_bytes": size,
            "size_gb": format_size_gb(size),
            "min_vram_gb": min_vram,
            "compatible_gpus": compat,
            "usable": usable,
            "unusable_reason": unusable_reason,
            "availability": avail["availability"],
            "reason_code": avail["reason_code"],
            "reason_category": avail["reason_category"],
            "action_hint": avail["action_hint"],
            "header_verified": header_verified,
            "drive_status": d_status,
            "drive_label": drive_label,
            "drive_size": int(d_entry.get("size") or 0) if d_entry else 0,
            "sharded": is_sharded,
            "hf_auth_required": bool(is_gated or is_private),
            "assets": [asset],
            "max_context": 32768 if fmt in ("gguf", "safetensors") else 262144,
        })

    entries.sort(key=lambda x: (0 if x["usable"] else 1, 0 if x["drive_status"] == "hit" else 1, x["size_bytes"]))
    usable_f = sum(1 for x in entries if x["usable"])
    unusable_f = len(entries) - usable_f
    if entries:
        msg = f"共 {usable_f} 个可用权重" + (f"（另有 {unusable_f} 个不可用已置灰）" if unusable_f else "")
    elif modality in ("image", "video"):
        msg = "该仓库缺少可独立部署的 Diffusers 变体或单文件生图权重"
    else:
        msg = "该仓库未包含 .ninfer 或 .gguf 文件（暂不支持原始 safetensors）"
    return {
        "ok": True,
        "repo": repo,
        "gated": is_gated,
        "requires_hf_token": bool(is_gated or is_private),
        "modality": mod_meta["id"],
        "modality_icon": mod_meta["icon"],
        "modality_label": mod_meta["label"],
        "modality_short": mod_meta["short"],
        "files": entries,
        "msg": msg,
    }


def evaluate_strict_match(selected_model, gpu_pool, drive_files_by_name=None, strict=False, verify_remote_hf=False, hf_token=""):
    """严格不降级匹配引擎：校验当前首选模型与已勾选机型池的逐项兼容性。"""
    model = normalize_selected_model(
        selected_model,
        drive_files_by_name,
        strict=strict,
        verify_remote_hf=verify_remote_hf,
        hf_token=hf_token,
    )
    pool = [g for g in (gpu_pool or []) if g in GPU_BY_ID]
    seen = set()
    ordered_pool = []
    for g in pool:
        if g not in seen:
            seen.add(g)
            ordered_pool.append(g)

    if model is None:
        matrix = [
            {
                "id": gpu["id"],
                "label": gpu["label"],
                "short": gpu["short"],
                "vram_gb": gpu["vram_gb"],
                "api_gpu": gpu["api_gpu"],
                "high_mem": gpu["high_mem"],
                "session": gpu["session"],
                "note": gpu["note"],
                "compatible": True,
                "selected": gpu["id"] in seen,
                "headroom_gb": gpu["vram_gb"],
                "engine": "",
                "reason": "请先在左侧选择模型，系统将自动校验显存与引擎兼容性",
            }
            for gpu in GPU_CATALOG
        ]
        return {
            "valid": False,
            "unselected": True,
            "errors": ["请先在左侧选择想运行的模型（连接 Google Drive 云盘或搜索 Hugging Face）"],
            "model": None,
            "gpu_pool": ordered_pool,
            "recommended_gpus": [],
            "gpu_matrix": matrix,
            "rate_limit_note": "",
        }

    engine = model["engine"]
    min_vram = int(model["min_vram_gb"])
    matrix = []
    compatible_ids = []
    incompatible_selected = []

    for gpu in GPU_CATALOG:
        gid = gpu["id"]
        vram = gpu["vram_gb"]
        is_selected = gid in seen
        engine_ok = engine in gpu["engines"]
        vram_ok = vram >= min_vram
        compat = engine_ok and vram_ok
        headroom = vram - min_vram

        if not engine_ok:
            if engine == "ninfer":
                reason = "引擎不兼容：该权重为 G4 专用 NInfer，仅支持 G4"
            else:
                reason = f"引擎不兼容：{gpu['short']} 不支持引擎 {engine}（.{model['format']}）"
        elif not vram_ok:
            reason = f"显存不足：模型需 ≥ {min_vram} GB，{gpu['short']} 仅 {vram} GB（严格模式不降级）"
        else:
            reason = f"兼容 · 预计显存余量约 {headroom} GB · {engine}"

        if compat:
            compatible_ids.append(gid)
        if is_selected and not compat:
            incompatible_selected.append(f"{gpu['label']}（{reason}）")

        matrix.append({
            "id": gid,
            "label": gpu["label"],
            "short": gpu["short"],
            "vram_gb": vram,
            "api_gpu": gpu["api_gpu"],
            "high_mem": gpu["high_mem"],
            "session": gpu["session"],
            "note": gpu["note"],
            "compatible": compat,
            "selected": is_selected,
            "headroom_gb": headroom if compat else 0,
            "engine": engine if compat else "",
            "reason": reason,
        })

    errors = []
    legacy_needs_upgrade = False
    match_reason_code = "READY"
    completeness = validate_sd_cpp_model_completeness(model)
    if not completeness["complete"]:
        errors.append(completeness["error"])
        legacy_needs_upgrade = bool(completeness.get("legacy_needs_upgrade"))
        match_reason_code = completeness.get("reason_code") or "MISSING_COMPANION_IN_REPO"
    if int(model.get("size_bytes") or 0) <= 0:
        errors.append("模型缺少精确字节大小，无法进行严格显存校验")
    if any(is_sharded_gguf(a.get("name")) for a in (model.get("assets") or [])):
        errors.append("暂不支持多文件分片 GGUF，请选择单文件量化权重")
        if match_reason_code == "READY":
            match_reason_code = "SHARDED_WEIGHTS"
    if not compatible_ids:
        errors.append(f"当前模型需要 {min_vram} GB 显存（引擎 {engine}），超出所有可用 Colab GPU 规格")
        if match_reason_code == "READY":
            match_reason_code = "EXCEEDS_MAX_VRAM"
    if not ordered_pool:
        errors.append("请至少勾选 1 种兼容的目标 GPU 机型")
    if incompatible_selected:
        errors.append("已勾选不兼容机型（严格不降级）：" + "；".join(incompatible_selected))
        if match_reason_code == "READY":
            match_reason_code = "VRAM_NEED_HIGHER_GPU"

    avail = _eng_cap.build_availability_meta(match_reason_code, errors[0] if errors else "")

    rate_limit_note = ""
    if len(ordered_pool) >= 3:
        rate_limit_note = (
            f"已选 {len(ordered_pool)} 种机型：将按优先级每批最多 2 路错峰轮转，"
            "严格贴合 Colab API 每分钟 2 次创建配额避免 429 限流。"
        )

    return {
        "valid": len(errors) == 0,
        "errors": errors,
        "legacy_needs_upgrade": legacy_needs_upgrade,
        "availability": avail["availability"],
        "reason_code": avail["reason_code"],
        "reason_category": avail["reason_category"],
        "action_hint": avail["action_hint"],
        "model": model,
        "gpu_pool": ordered_pool,
        "recommended_gpus": compatible_ids,
        "gpu_matrix": matrix,
        "rate_limit_note": rate_limit_note,
    }


def validate_sd_cpp_model_completeness(model):
    """统一校验 sd.cpp 模型的组件完整性，防止存量旧单文件拆分 DiT 配置绕过搜索页直接部署导致运行期 500。"""
    if not isinstance(model, dict) or model.get("engine") != "sd.cpp":
        return {"complete": True, "legacy_needs_upgrade": False, "reason_code": "READY", "error": ""}
    assets = [a for a in (model.get("assets") or []) if isinstance(a, dict)]
    if not assets:
        return {
            "complete": False,
            "legacy_needs_upgrade": False,
            "reason_code": "NO_DEPLOYABLE_WEIGHTS",
            "error": "sd.cpp 模型缺少有效资产文件",
        }
    roles = {str(a.get("role") or "model").strip().lower() for a in assets}
    enc_roles = {"clip", "clip_l", "clip_g", "t5", "t5xxl", "llm"}
    repo = str(model.get("repo") or "").strip()
    primary = assets[0]
    pname = str(primary.get("name") or model.get("file") or "")
    prpath = str(primary.get("remote_path") or pname)
    modality = str(model.get("modality") or "image")

    if "diffusion_model" in roles:
        missing = []
        if not (roles & enc_roles):
            missing.append("文本编码器（llm/clip/t5）")
        if "vae" not in roles:
            missing.append("VAE")
        recipe = _eng_cap.match_sd_recipe(repo, pname)
        if recipe:
            for mslot in _eng_cap.check_sd_recipe_slots(recipe, roles):
                if mslot not in missing:
                    missing.append(mslot)
        if missing:
            return {
                "complete": False,
                "legacy_needs_upgrade": bool(repo),
                "reason_code": "LEGACY_CONFIG_NEEDS_UPGRADE" if repo else "MISSING_COMPANION_IN_REPO",
                "error": f"sd.cpp 多组件模型缺少必需组件（{', '.join(missing)}），无法正常出图；请重新选择带「全套组件」的条目",
            }
        return {"complete": True, "legacy_needs_upgrade": False, "reason_code": "READY", "error": ""}

    # 单文件 model 角色：若缺乏任一伴生组件（缺编码器或缺 VAE）且属于拆分 DiT 主干，强拦截
    if not (roles & enc_roles) or "vae" not in roles:
        if not _is_standalone_sd_checkpoint(repo, pname, modality, remote_path=prpath):
            return {
                "complete": False,
                "legacy_needs_upgrade": bool(repo),
                "reason_code": "LEGACY_CONFIG_NEEDS_UPGRADE" if repo else "MISSING_COMPANION_IN_REPO",
                "error": (
                    f"检测到「{pname}」属于多组件拆分 DiT 主干，但当前配置缺少配套文本编码器或 VAE（直接部署会出图报 500）；"
                    + ("请点击「一键自动升级为全套组件」或在 HF 搜索中重新选择带「全套组件」的条目" if repo else "请选用完整单文件 Checkpoint 或带全套组件的仓库")
                ),
            }
    return {"complete": True, "legacy_needs_upgrade": False, "reason_code": "READY", "error": ""}


def upgrade_legacy_selected_model(raw_model, drive_files_by_name=None, hf_token=""):
    """将历史遗留的单文件拆分 DiT 配置（含 repo）自动升级为最新组装的完整多组件条目。"""
    norm = normalize_selected_model(raw_model, drive_files_by_name=drive_files_by_name, strict=False)
    if not norm:
        return {"ok": False, "msg": "当前未选择可升级的模型"}
    comp = validate_sd_cpp_model_completeness(norm)
    if comp["complete"]:
        return {"ok": True, "upgraded": False, "model": norm, "msg": "当前模型组件已齐全，无需升级"}
    repo = str(norm.get("repo") or "").strip()
    if not repo or not HF_REPO_RE.match(repo):
        return {"ok": False, "msg": "当前模型缺少有效的 Hugging Face 仓库来源，请在搜索中重新选择带「全套组件」的模型"}
    listed = list_hf_model_files(repo, drive_files_by_name=drive_files_by_name, hf_token=hf_token)
    if not listed.get("ok"):
        return {"ok": False, "msg": listed.get("msg") or f"拉取仓库 {repo} 失败"}
    target_file = str(norm.get("file") or "").strip()
    candidates = [f for f in (listed.get("files") or []) if f.get("usable")]
    matched = next((f for f in candidates if str(f.get("file") or "") == target_file), None)
    if matched is None and len(candidates) == 1:
        matched = candidates[0]
    if not matched:
        return {
            "ok": False,
            "msg": f"仓库 {repo} 中未找到与「{target_file}」匹配的可一键部署全套组件，请手动更换模型仓库",
        }
    upgraded = dict(matched)
    if norm.get("model_id"):
        upgraded["model_id"] = norm["model_id"]
    if norm.get("aliases"):
        upgraded["aliases"] = list(norm["aliases"])
    final_model = normalize_selected_model(upgraded, drive_files_by_name=drive_files_by_name, strict=True)
    return {
        "ok": True,
        "upgraded": True,
        "model": final_model,
        "msg": f"已自动升级为完整多组件配置：{final_model['name']}（共 {len(final_model.get('assets') or [])} 个组件）",
    }


def recommend_models_for_gpus(gpu_pool, available_models):
    """给定当前机型池，筛选能够严格满足全部已选机型的可用模型（Drive 已缓存优先）。"""
    pool = [g for g in (gpu_pool or []) if g in GPU_BY_ID]
    if not pool:
        return list(available_models or [])
    matched = []
    for m in (available_models or []):
        compat = set(m.get("compatible_gpus") or [])
        if all(g in compat for g in pool):
            matched.append(m)
    matched.sort(key=lambda x: (0 if x.get("drive_status") == "hit" else 1, -int(x.get("size_bytes") or 0)))
    return matched


def request_context_limit(model):
    """模型或部署规格中的单请求上限。llama.cpp 的 -c 是所有并发槽共享的总量。"""
    if not isinstance(model, dict):
        return 0
    if model.get("engine") != "llama.cpp":
        return int(model.get("max_context") or 0)
    args = model.get("engine_args") or {}
    total = int(args.get("ctx_size") or min(int(model.get("max_context") or 32768), 65536))
    return max(1, total // max(1, int(args.get("parallel") or 4)))


def build_deploy_spec(gpu_id, cfg, drive_files_by_name=None):
    """为即将部署的指定 GPU 实例生成标准化 deploy-spec.json 内容。

    - 原有 LLM 引擎（ninfer / ninfer-all / llama.cpp）保持 schema_version=1 向后兼容；
    - 媒体引擎（sd.cpp / vllm-omni）输出 schema_version=2，携带 modality / engine_args / hf_auth_required，
      且严禁包含任何明文 HF_TOKEN。
    """
    gpu = GPU_BY_ID.get(gpu_id)
    if not gpu:
        raise ValueError(f"未知机型：{gpu_id}")
    model = normalize_selected_model((cfg or {}).get("selectedModel"), drive_files_by_name, strict=True)
    match = evaluate_strict_match(model, [gpu_id], drive_files_by_name, strict=True)
    if not match["valid"]:
        raise ValueError("；".join(match["errors"]))
    drive_dir = sanitize_drive_models_dir((cfg or {}).get("driveModelsDir")) or _drive_models_dir()

    spec = {
        "schema_version": 1,
        "gpu_id": gpu_id,
        "gpu_label": gpu["label"],
        "vram_gb": gpu["vram_gb"],
        "session": gpu["session"],
        "engine": model["engine"],
        "format": model["format"],
        "model_id": model["model_id"],
        "model_name": model["name"],
        "repo": model.get("repo") or "",
        "max_context": int(model.get("max_context") or 32768),
        "auto_cache_drive": bool((cfg or {}).get("autoCacheDrive", True)),
        "drive_models_dir": drive_dir,
        "assets": model["assets"],
        "generated_at": datetime.now().isoformat(timespec="seconds"),
    }

    if model.get("hf_auth_required"):
        spec["hf_auth_required"] = True

    if model.get("aliases"):
        spec["aliases"] = list(model["aliases"])

    if model["engine"] in MEDIA_ENGINES:
        engine_args = dict(model.get("engine_args") or {})
        if model["engine"] == "vllm-omni":
            # 低显存机型自动启用 offload 与 VAE tiling 降低峰值显存
            if gpu["vram_gb"] <= 24:
                engine_args.setdefault("cpu_offload", True)
                engine_args.setdefault("vae_tiling", True)
            elif model.get("modality") == "video":
                engine_args.setdefault("vae_tiling", True)
        elif model["engine"] == "sd.cpp":
            sd_assets = model.get("assets") or []
            has_split_dit = any(str(a.get("role") or "") == "diffusion_model" for a in sd_assets if isinstance(a, dict))
            total_gb = float(model.get("size_bytes") or 0) / GIB
            encoder_gb = sum(
                float(a.get("size") or 0) / GIB
                for a in sd_assets
                if isinstance(a, dict) and str(a.get("role") or "") in ("llm", "llm_vision", "t5", "t5xxl", "clip", "clip_l", "clip_g")
            )
            if has_split_dit or total_gb * 1.15 + 3.5 > gpu["vram_gb"]:
                engine_args.setdefault("offload_to_cpu", True)
                engine_args.setdefault("vae_tiling", True)
                engine_args.setdefault("diffusion_fa", True)
            if encoder_gb > gpu["vram_gb"] * 0.72:
                engine_args.setdefault("clip_on_cpu", True)
        spec["schema_version"] = 2
        spec["modality"] = model.get("modality") or "image"
        spec["engine_args"] = engine_args
        spec["hf_auth_required"] = bool(model.get("hf_auth_required"))
    elif model.get("engine_args"):
        spec["engine_args"] = dict(model["engine_args"])

    return spec
