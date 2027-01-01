#!/usr/bin/env python3
"""在 Colab 内核中守护推理服务（ninfer-serve / llama-server / sd-server / vLLM-Omni）与 frpc。

由自愈脚本通过 `colab exec` 或远程部署脚本启动。进程退出会被自动拉起。
每 8 秒打印一次状态，避免 colab exec 因 30 秒无输出而超时。
"""

import json
import os
import re
import subprocess
import time
from pathlib import Path

FRPC = ["frpc", "-c", "/content/frpc.toml"]
LOGDIR = "/content/logs"
LLM_ENGINES = frozenset({"ninfer", "ninfer-all", "llama.cpp"})
COMPAT_PROXY_ENGINES = frozenset({"ninfer", "ninfer-all", "llama.cpp", "sd.cpp"})
_BEARER_RE = re.compile(r"\b(Bearer)\s+[^\s\"',}]+", re.I)
_HF_TOKEN_RE = re.compile(r"hf_[A-Za-z0-9]{10,}")
_SECRET_RE = re.compile(
    r"([\"']?(?:api[_-]?key|token|authorization|secret|password)[\"']?(?:\s*[:=]\s*|\s+)[\"']?)[^\s\"',}]+",
    re.I,
)


def redact_secrets(text):
    """对日志文本中的 Bearer 令牌、HF 令牌、JSON/KV/CLI 敏感凭据统一脱敏。"""
    if not text:
        return ""
    s = _BEARER_RE.sub(r"\1 ***", text)
    s = _HF_TOKEN_RE.sub("hf_***", s)
    return _SECRET_RE.sub(r"\1***", s)


def write_restart_count(count, logdir=LOGDIR, filename="serve.restarts"):
    try:
        Path(logdir).mkdir(parents=True, exist_ok=True)
        Path(os.path.join(logdir, filename)).write_text(f"{int(count)}\n", encoding="utf-8")
    except OSError:
        pass


def read_log_tail_summary(name, max_lines=3, max_chars=240, logdir=LOGDIR):
    """读取远端服务日志最后若干非空行并脱敏压缩为单行摘要，方便部署轮询即时看到死因。"""
    path = Path(logdir) / f"{name}.log"
    if not path.is_file():
        return ""
    try:
        with path.open("rb") as f:
            f.seek(0, os.SEEK_END)
            size = f.tell()
            f.seek(max(0, size - 8192))
            raw = f.read().decode("utf-8", errors="replace")
    except OSError:
        return ""
    lines = [ln.strip() for ln in raw.splitlines() if ln.strip()]
    if not lines:
        return ""
    summary = redact_secrets(" | ".join(lines[-max_lines:]))
    summary = re.sub(r"\s+", " ", summary).strip()
    return summary[-max_chars:] if len(summary) > max_chars else summary


def _llama_performance_args(cfg):
    """兼容未设置 KV 与批处理参数的旧配置；仅将白名单值作为独立 argv 传入。"""
    args = []
    for key, flag, default, low, high in (
        ("ctx_size", "-c", 32768, 2048, 262144),
        ("parallel", "--parallel", 4, 1, 32),
        ("cache_reuse", "--cache-reuse", None, 0, 65536),
        ("batch_size", "-b", None, 128, 16384),
        ("ubatch_size", "-ub", None, 64, 8192),
    ):
        value = cfg.get(key, default)
        if value is None and default is None:
            continue
        if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
            raise ValueError(f"非法的 llama-server 参数 {key}")
        args.extend([flag, str(value)])
    if (cfg.get("ubatch_size") or 0) > (cfg.get("batch_size") or 2048):
        raise ValueError("llama-server 的 ubatch_size 不能超过 batch_size")

    quantized = False
    for key, flag in (("cache_type_k", "-ctk"), ("cache_type_v", "-ctv")):
        value = cfg.get(key)
        if value is None:
            continue
        if value not in ("f16", "bf16", "q8_0", "q4_0"):
            raise ValueError(f"非法的 llama-server 参数 {key}")
        quantized |= value in ("q8_0", "q4_0")
        args.extend([flag, value])
    flash = cfg.get("flash_attn", "on" if quantized else "auto")
    if flash not in ("auto", "on", "off") or (quantized and flash == "off"):
        raise ValueError("非法的 llama-server 参数 flash_attn")
    return [*args, "--flash-attn", flash]


def resolve_serve_command(content_dir="/content"):
    root = Path(content_dir)
    spec_path = root / "deploy-spec.json"
    engine = ""
    if spec_path.is_file():
        try:
            engine = (json.loads(spec_path.read_text(encoding="utf-8")).get("engine") or "").strip()
        except Exception:
            engine = ""

    sd_cfg_path = root / "sd-server.json"
    if engine == "sd.cpp" or (not engine and sd_cfg_path.is_file()):
        cfg = json.loads(sd_cfg_path.read_text(encoding="utf-8"))
        env = os.environ.copy()
        env.pop("HF_TOKEN", None)
        sd_dir = str(root / "sd.cpp")
        prev_ld = env.get("LD_LIBRARY_PATH", "")
        env["LD_LIBRARY_PATH"] = f"{sd_dir}:{prev_ld}" if prev_ld else sd_dir
        cmd = [str(root / "sd.cpp" / "sd-server")]
        if cfg.get("diffusion_model_path"):
            cmd += ["--diffusion-model", str(cfg["diffusion_model_path"])]
        elif cfg.get("model_path"):
            cmd += ["-m", str(cfg["model_path"])]
        if cfg.get("clip_l_path") or cfg.get("clip_path"):
            cmd += ["--clip_l", str(cfg.get("clip_l_path") or cfg.get("clip_path"))]
        if cfg.get("clip_g_path"):
            cmd += ["--clip_g", str(cfg["clip_g_path"])]
        if cfg.get("t5_path"):
            cmd += ["--t5xxl", str(cfg["t5_path"])]
        if cfg.get("llm_path"):
            cmd += ["--llm", str(cfg["llm_path"])]
        if cfg.get("llm_vision_path"):
            cmd += ["--llm_vision", str(cfg["llm_vision_path"])]
        if cfg.get("embeddings_connectors_path"):
            cmd += ["--embeddings-connectors", str(cfg["embeddings_connectors_path"])]
        if cfg.get("vae_path"):
            cmd += ["--vae", str(cfg["vae_path"])]
        cmd += [
            "--listen-ip", str(cfg.get("host") or "127.0.0.1"),
            "--listen-port", str(cfg.get("port") or 18080),
        ]
        if cfg.get("api_key"):
            secret_key = str(cfg["api_key"])
            env["SD_API_KEY"] = secret_key
            # 通过 0600 独占临时文件原子替换写入 --api-key-file，防 symlink 跟随且异常时必清理临时文件
            key_file = root / ".sd-api-key"
            tmp_key = root / f".sd-api-key.tmp.{os.getpid()}"
            tmp_key.unlink(missing_ok=True)
            fd = os.open(str(tmp_key), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            try:
                try:
                    os.write(fd, (secret_key + "\n").encode("utf-8"))
                    os.fsync(fd)
                finally:
                    os.close(fd)
                os.chmod(tmp_key, 0o600)
                os.replace(tmp_key, key_file)
                os.chmod(key_file, 0o600)
            except Exception:
                tmp_key.unlink(missing_ok=True)
                raise
            cmd += ["--api-key-file", str(key_file)]
        ea = cfg.get("engine_args") if isinstance(cfg.get("engine_args"), dict) else {}
        if ea.get("vae_tiling"):
            cmd.append("--vae-tiling")
        if ea.get("cpu_offload") or ea.get("offload_to_cpu"):
            cmd.append("--offload-to-cpu")
        if ea.get("clip_on_cpu"):
            cmd.append("--clip-on-cpu")
        if ea.get("vae_on_cpu"):
            cmd.append("--vae-on-cpu")
        if ea.get("diffusion_fa"):
            cmd += ["--attn-type", "off,diffusion=flash"]
        if ea.get("threads") is not None:
            cmd += ["-t", str(ea["threads"])]
        return cmd, env

    omni_cfg_path = root / "vllm-omni.json"
    if engine == "vllm-omni" or (not engine and omni_cfg_path.is_file()):
        cfg = json.loads(omni_cfg_path.read_text(encoding="utf-8"))
        env = os.environ.copy()
        env.pop("HF_TOKEN", None)
        venv_bin = str(root / "vllm-omni-venv" / "bin")
        prev_path = env.get("PATH", "")
        env["PATH"] = f"{venv_bin}:{prev_path}" if prev_path else venv_bin
        model_dir = str(cfg.get("model_dir") or "").strip()
        repo = str(cfg.get("repo") or "").strip()
        if model_dir and (os.path.isdir(model_dir) or not repo):
            model_target = model_dir
        else:
            model_target = repo or model_dir
        cmd = [
            str(root / "vllm-omni-venv" / "bin" / "vllm"),
            "serve",
            model_target,
            "--omni",
            "--host", str(cfg.get("host") or "127.0.0.1"),
            "--port", str(cfg.get("port") or 18080),
            "--served-model-name", str(cfg.get("model_id") or "custom-omni"),
        ]
        if cfg.get("api_key"):
            # vLLM / vLLM-Omni 原生读取 VLLM_API_KEY 环境变量，不通过 --api-key 明文暴露在进程命令行
            env["VLLM_API_KEY"] = str(cfg["api_key"])
        ea = cfg.get("engine_args") if isinstance(cfg.get("engine_args"), dict) else {}
        if cfg.get("cpu_offload") or ea.get("cpu_offload"):
            cmd.append("--enable-cpu-offload")
        if cfg.get("vae_tiling") or ea.get("vae_tiling"):
            cmd.append("--vae-use-tiling")
        if ea.get("quantization"):
            cmd += ["--quantization", str(ea["quantization"])]
        if ea.get("dtype"):
            cmd += ["--dtype", str(ea["dtype"])]
        if ea.get("gpu_memory_utilization") is not None:
            cmd += ["--gpu-memory-utilization", str(ea["gpu_memory_utilization"])]
        if ea.get("max_num_seqs") is not None:
            cmd += ["--max-num-seqs", str(ea["max_num_seqs"])]
        if ea.get("enforce_eager"):
            cmd.append("--enforce-eager")
        return cmd, env

    llama_cfg_path = root / "llama-server.json"
    if engine == "llama.cpp" or (not engine and llama_cfg_path.is_file()):
        cfg = json.loads(llama_cfg_path.read_text(encoding="utf-8"))
        env = os.environ.copy()
        prev_ld = env.get("LD_LIBRARY_PATH", "")
        if "cache_reuse" in cfg and cfg["cache_reuse"] == 0:
            env.pop("LLAMA_ARG_CACHE_REUSE", None)
        llama_dir = str(root / "llama.cpp")
        env["LD_LIBRARY_PATH"] = f"{llama_dir}:{prev_ld}" if prev_ld else llama_dir
        if cfg.get("api_key"):
            env["LLAMA_API_KEY"] = str(cfg["api_key"])
        cmd = [
            str(root / "llama.cpp" / "llama-server"),
            "--model", str(cfg["model_path"]),
            "--alias", str(cfg.get("model_id") or "custom-gguf"),
            "--host", str(cfg.get("host") or "127.0.0.1"),
            "--port", str(cfg.get("port") or 18080),
            "-ngl", str(cfg.get("ngl") or 999),
            *_llama_performance_args(cfg),
            "--metrics",
        ]
        return cmd, env

    if engine == "ninfer-all" or (not engine and (root / "ninfer-a100.ini").is_file()):
        return [
            str(root / "ninfer-all" / "build" / "apps" / "ninfer-serve"),
            "--config",
            str(root / "ninfer-a100.ini"),
        ], os.environ.copy()

    toml_path = root / "ninfer.local.toml"
    cmd = [
        str(root / "ninfer" / "build" / "rtx5090-release" / "apps" / "ninfer-serve"),
        "--config",
        str(toml_path),
    ]
    if not _toml_has_explicit_host_capacity(toml_path):
        dyn_host_cap = resolve_dynamic_host_cache_capacity()
        if dyn_host_cap:
            cmd += ["--host-cache-capacity", dyn_host_cap]
    return cmd, os.environ.copy()


def _toml_has_explicit_host_capacity(toml_path: Path) -> bool:
    """仅当 [context_cache] 节内显式定义了 host_capacity 键时返回 True（排除注释与其他 section 同名键）。"""
    if not toml_path.is_file():
        return False
    try:
        raw = toml_path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return False
    try:
        import tomllib  # Python 3.11+ 标准库
        parsed = tomllib.loads(raw)
        cc = parsed.get("context_cache")
        return isinstance(cc, dict) and ("host_capacity" in cc)
    except Exception:
        pass
    in_context_cache = False
    for ln in raw.splitlines():
        code = ln.split("#", 1)[0].strip()
        if not code:
            continue
        if code.startswith("[") and code.endswith("]"):
            sec = code[1:-1].strip().strip('"').strip("'")
            in_context_cache = (sec == "context_cache")
            continue
        if in_context_cache and re.match(r"^host_capacity\s*=", code):
            return True
    return False


def resolve_dynamic_host_cache_capacity(meminfo_path="/proc/meminfo"):
    """按宿主机可用内存动态计算安全的前缀缓存固定内存上限（避免小内存 VM OOM，同时在 G4 176GiB 上自动解锁 48~64GiB）。"""
    try:
        txt = Path(meminfo_path).read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return ""
    avail_kb = 0
    for ln in txt.splitlines():
        if ln.startswith("MemAvailable:"):
            parts = ln.split()
            if len(parts) >= 3 and parts[1].isdigit() and parts[2].lower() == "kb":
                avail_kb = int(parts[1])
                break
    avail_gib = avail_kb // (1024 * 1024)
    if avail_gib < 24:
        return ""
    target_gib = max(4, min(64, int(avail_gib * 0.35)))
    return f"{target_gib}GiB"


def resolve_compat_proxy_command(content_dir="/content"):
    """当推理引擎（LLM 或 sd.cpp）在 deploy-spec.json 中启用 compat_proxy 且脚本存在时，返回兼容代理启动命令与环境。"""
    root = Path(content_dir)
    spec_path = root / "deploy-spec.json"
    proxy_script = root / "compat_proxy.py"
    if not spec_path.is_file() or not proxy_script.is_file():
        return None
    try:
        spec = json.loads(spec_path.read_text(encoding="utf-8"))
    except Exception:
        return None
    if not isinstance(spec, dict):
        return None
    engine = str(spec.get("engine") or "").strip()
    if engine not in COMPAT_PROXY_ENGINES or spec.get("compat_proxy") is not True:
        return None

    raw_up = spec.get("upstream_port")
    if isinstance(raw_up, int) and not isinstance(raw_up, bool) and 1024 <= raw_up <= 65535:
        upstream_port = raw_up
    else:
        upstream_port = 18081

    env = os.environ.copy()
    env.pop("HF_TOKEN", None)
    cmd = [
        "python3",
        str(proxy_script),
        "--listen-host",
        "127.0.0.1",
        "--listen-port",
        "18080",
        "--upstream-host",
        "127.0.0.1",
        "--upstream-port",
        str(upstream_port),
        "--spec",
        str(spec_path),
    ]
    return cmd, env


def start(name, cmd, env=None):
    os.makedirs(LOGDIR, exist_ok=True)
    with open(os.path.join(LOGDIR, f"{name}.log"), "a", buffering=1) as log:
        proc = subprocess.Popen(cmd, stdout=log, stderr=log, env=env, start_new_session=True)
    print(f"{name} pid {proc.pid}", flush=True)
    return proc


def main():
    subprocess.run(["pkill", "-f", "ninfer-serve"], check=False)
    subprocess.run(["pkill", "-f", "llama-server"], check=False)
    subprocess.run(["pkill", "-f", "sd-server"], check=False)
    subprocess.run(["pkill", "-f", "vllm-omni-venv/bin/vllm"], check=False)
    subprocess.run(["pkill", "-f", "[p]ython3 /content/compat_proxy\\.py"], check=False)
    subprocess.run(["pkill", "-f", "frpc -c"], check=False)
    time.sleep(2)

    use_frpc = os.path.isfile("/content/frpc.toml")
    serve_restarts = 0
    proxy_restarts = 0
    write_restart_count(serve_restarts)
    write_restart_count(proxy_restarts, filename="compat_proxy.restarts")
    serve_cmd, serve_env = resolve_serve_command()
    serve = start("serve", serve_cmd, env=serve_env)
    proxy_spec = resolve_compat_proxy_command()
    use_proxy = proxy_spec is not None
    compat_proxy = start("compat_proxy", proxy_spec[0], env=proxy_spec[1]) if use_proxy else None
    frpc = start("frpc", FRPC) if use_frpc else None

    deploy_id = (os.environ.get("NINFER_DEPLOY_ID") or "").strip()
    if deploy_id:
        try:
            Path(LOGDIR).mkdir(parents=True, exist_ok=True)
            Path(os.path.join(LOGDIR, "deploy-unified.state")).write_text(
                f"SUPERVISING:{deploy_id}\n",
                encoding="utf-8",
            )
        except OSError:
            pass

    while True:
        time.sleep(8)
        serve_rc = serve.poll()
        serve_alive = serve_rc is None
        proxy_rc = (compat_proxy.poll()) if use_proxy and compat_proxy is not None else None
        proxy_alive = (proxy_rc is None) if use_proxy and compat_proxy is not None else True
        frpc_rc = (frpc.poll()) if use_frpc and frpc is not None else None
        frpc_alive = (frpc_rc is None) if use_frpc and frpc is not None else True
        if not serve_alive:
            serve_restarts += 1
            write_restart_count(serve_restarts)
        if use_proxy and not proxy_alive:
            proxy_restarts += 1
            write_restart_count(proxy_restarts, filename="compat_proxy.restarts")
        status_parts = [
            time.strftime("%H:%M:%S"),
            "serve",
            serve_alive,
        ]
        if use_proxy:
            status_parts += ["compat_proxy", proxy_alive, f"proxy_restarts={proxy_restarts}"]
        status_parts += [
            "frpc",
            frpc_alive if use_frpc else "local-forward",
            f"restarts={serve_restarts}",
        ]
        print(*status_parts, flush=True)
        if not serve_alive:
            tail = read_log_tail_summary("serve")
            print(
                f"serve exited rc={serve_rc} restarts={serve_restarts}" + (f" tail={tail}" if tail else ""),
                flush=True,
            )
            serve_cmd, serve_env = resolve_serve_command()
            serve = start("serve", serve_cmd, env=serve_env)
        if use_proxy and not proxy_alive:
            tail = read_log_tail_summary("compat_proxy")
            print(
                f"compat_proxy exited rc={proxy_rc}" + (f" tail={tail}" if tail else ""),
                flush=True,
            )
            proxy_spec = resolve_compat_proxy_command()
            if proxy_spec is not None:
                compat_proxy = start("compat_proxy", proxy_spec[0], env=proxy_spec[1])
            else:
                use_proxy = False
                compat_proxy = None
        if use_frpc and not frpc_alive:
            tail = read_log_tail_summary("frpc")
            print(
                f"frpc exited rc={frpc_rc}" + (f" tail={tail}" if tail else ""),
                flush=True,
            )
            frpc = start("frpc", FRPC)


if __name__ == "__main__":
    main()
