#!/bin/bash
# 在 Colab 容器内部执行的统一部署脚本（支持 NInfer / NInfer-all / llama.cpp / sd.cpp / vLLM-Omni）
# 推理服务健康上线后，如开启 auto_cache_drive 则低优先级后台原子回传新模型与新运行时到 Google Drive。
set -euo pipefail
umask 077

export PATH="/usr/local/bin:/usr/bin:/bin:${PATH:-}"

CONTENT_ROOT="${COLAB_CONTENT_ROOT:-/content}"
DRIVE_API_DIR="${COLAB_DRIVE_API_DIR:-/root/.config/colab-drive}"
HF_TOKEN_DIR="${COLAB_HF_TOKEN_DIR:-/root/.config/colab-hf}"
DRIVE_API_FILE="/root/.config/colab-drive/api.json"
[ -n "${COLAB_DRIVE_API_DIR:-}" ] && DRIVE_API_FILE="${DRIVE_API_DIR}/api.json"
HF_TOKEN_FILE="${HF_TOKEN_DIR}/token"
SPEC_FILE="${CONTENT_ROOT}/deploy-spec.json"
RESTORE_PY="${CONTENT_ROOT}/restore_cache.py"
SUPERVISE_PY="${CONTENT_ROOT}/supervise.py"

LOG="${CONTENT_ROOT}/logs/deploy-unified.log"
STAGE_LOG="${CONTENT_ROOT}/logs/deploy-stages.log"
STATE_FILE="${CONTENT_ROOT}/logs/deploy-unified.state"
DEPLOY_ID="${NINFER_DEPLOY_ID:-deploy-manual}"
HANDOFF_SUPERVISE=0
FAILED_WRITTEN=0
CURRENT_STAGE_KEY=""
LLAMA_SERVER_FRESH_INSTALL=0
LLAMA_DRIVE_CACHE_INVALID=0
SD_SERVER_FRESH_INSTALL=0
VLLM_OMNI_FRESH_INSTALL=0
NINFER_ALL_FRESH_BUILD=0
ACTIVE_LLAMA_STAGE=""
ACTIVE_LLAMA_TARGET=""
ACTIVE_LLAMA_BACKUP=""
ACTIVE_DRV_HDR=""
ACTIVE_DRV_DEST=""
ACTIVE_GET_PIP_TMP=""
mkdir -p "${CONTENT_ROOT}/logs" "${CONTENT_ROOT}/models"
: > "$STAGE_LOG"
exec >>"$LOG" 2>&1

stamp() { date '+%F %T'; }
log() { printf '%s %s\n' "$(stamp)" "$*"; }
stage_mark() {
  local key="$1" st="$2"
  shift 2 || true
  local extra="$*"
  if [ "$st" = "start" ]; then
    CURRENT_STAGE_KEY="$key"
  elif [ "$CURRENT_STAGE_KEY" = "$key" ]; then
    CURRENT_STAGE_KEY=""
  fi
  local line
  line="$(stamp) STAGE_MARK key=${key} state=${st} ts=$(date +%s)${extra:+ $extra}"
  printf '%s\n' "$line"
  printf '%s\n' "$line" >> "$STAGE_LOG" 2>/dev/null || true
}
write_state() { printf '%s\n' "$1" > "$STATE_FILE"; }
fail() {
  FAILED_WRITTEN=1
  if [ -n "$CURRENT_STAGE_KEY" ]; then
    stage_mark "$CURRENT_STAGE_KEY" fail "detail=$*"
  fi
  write_state "FAILED:${DEPLOY_ID}:$*"
  log "DEPLOY_FAILED(${DEPLOY_ID}): $*"
  exit 1
}
cleanup_llama_stage() {
  # 两次重命名之间可能收到 TERM / INT。只恢复空缺的目标，绝不覆盖已就位的新目录。
  if [ -n "$ACTIVE_LLAMA_BACKUP" ] && [ -n "$ACTIVE_LLAMA_TARGET" ] && \
     [ ! -e "$ACTIVE_LLAMA_TARGET" ] && [ ! -L "$ACTIVE_LLAMA_TARGET" ] && \
     { [ -e "$ACTIVE_LLAMA_BACKUP" ] || [ -L "$ACTIVE_LLAMA_BACKUP" ]; }; then
    mv -T "$ACTIVE_LLAMA_BACKUP" "$ACTIVE_LLAMA_TARGET" || log "旧 llama.cpp 恢复失败，已保留在 $ACTIVE_LLAMA_BACKUP"
  fi
  if [ -n "$ACTIVE_LLAMA_STAGE" ]; then
    rm -rf "$ACTIVE_LLAMA_STAGE"
    ACTIVE_LLAMA_STAGE=""
  fi
}
on_exit() {
  local rc=$?
  cleanup_llama_stage || true
  rm -f "${CONTENT_ROOT}/.drive-api.json" "${CONTENT_ROOT}/.hf-token" "${CONTENT_ROOT}/.rclone.conf" \
    "$DRIVE_API_FILE" "$HF_TOKEN_FILE" /root/.config/rclone/rclone.conf \
    "${ACTIVE_DRV_HDR:-}" "${ACTIVE_DRV_DEST:-}" "${ACTIVE_GET_PIP_TMP:-}" 2>/dev/null || true
  if [ "$HANDOFF_SUPERVISE" -eq 0 ] && [ "$FAILED_WRITTEN" -eq 0 ]; then
    write_state "FAILED:${DEPLOY_ID}:unexpected-exit(rc=${rc})"
    log "DEPLOY_FAILED(${DEPLOY_ID}): unexpected-exit(rc=${rc})"
  fi
}
trap 'exit 143' TERM
trap 'exit 130' INT
trap on_exit EXIT

write_state "RUNNING:${DEPLOY_ID}"
[ -f "$SPEC_FILE" ] || fail "缺少 ${SPEC_FILE}"

# 彻底清理任何旧版 rclone 凭据残留（严禁在 Colab 容器内安装或运行 rclone，否则会触发平台 18~60s 秒杀回收）
rm -f "${CONTENT_ROOT}/.rclone.conf" /root/.config/rclone/rclone.conf 2>/dev/null || true

# 若部署脚本直传了短效 Google Drive API v3 清单 /content/.drive-api.json，立即原子移入 700/600 受限目录
if [ -f "${CONTENT_ROOT}/.drive-api.json" ]; then
  mkdir -p "$DRIVE_API_DIR" && chmod 700 "$DRIVE_API_DIR"
  if [ "$CONTENT_ROOT" = "/content" ]; then
    mv -f /content/.drive-api.json "$DRIVE_API_FILE"
  else
    mv -f "${CONTENT_ROOT}/.drive-api.json" "$DRIVE_API_FILE"
  fi
  chmod 600 "$DRIVE_API_FILE"
  log "已安全安装短效云盘直连凭据到 ${DRIVE_API_FILE}（权限 600，零 rclone 原生 HTTPS 秒启）"
fi

# 若部署脚本直传了临时 HF_TOKEN /content/.hf-token，立即原子移入 700/600 受限目录，权重拉取完即刻销毁
if [ -f "${CONTENT_ROOT}/.hf-token" ]; then
  mkdir -p "$HF_TOKEN_DIR" && chmod 700 "$HF_TOKEN_DIR"
  mv -f "${CONTENT_ROOT}/.hf-token" "$HF_TOKEN_FILE"
  chmod 600 "$HF_TOKEN_FILE"
  log "已安全安装临时 HF 访问凭据到 ${HF_TOKEN_FILE}（权限 600，权重拉取后立即销毁）"
fi

ENGINE="$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1])).get("engine","ninfer"))' "$SPEC_FILE")"
GPU_ID="$(python3 -c 'import json, sys; print(str(json.load(open(sys.argv[1])).get("gpu_id") or "").strip().lower())' "$SPEC_FILE")"
AUTO_CACHE="$(python3 -c 'import json, sys; print("true" if json.load(open(sys.argv[1])).get("auto_cache_drive", True) else "false")' "$SPEC_FILE")"
DRIVE_MODELS_DIR="$(python3 -c 'import json, sys; d = str(json.load(open(sys.argv[1])).get("drive_models_dir") or "").strip(); print(d if (d and "/" not in d and "\\" not in d and ".." not in d) else "LLM_Models")' "$SPEC_FILE")"
export DRIVE_MODELS_DIR
NINFER_ALL_ARCH=""
NINFER_ALL_CUDA_ARCH=""
case "$GPU_ID" in
  a100|a100_std) NINFER_ALL_ARCH="sm80"; NINFER_ALL_CUDA_ARCH="80" ;;
  h100) NINFER_ALL_ARCH="sm90"; NINFER_ALL_CUDA_ARCH="90" ;;
  g4) NINFER_ALL_ARCH="sm120"; NINFER_ALL_CUDA_ARCH="120" ;;
  l4) NINFER_ALL_ARCH="sm89"; NINFER_ALL_CUDA_ARCH="89" ;;
  t4) NINFER_ALL_ARCH="sm75"; NINFER_ALL_CUDA_ARCH="75" ;;
esac
LLAMA_CUDA_ARCH="$NINFER_ALL_CUDA_ARCH"
LLAMA_GPU_ARCH="$NINFER_ALL_ARCH"
if [ "$ENGINE" = "llama.cpp" ] && [ -z "$LLAMA_CUDA_ARCH" ]; then
  cap="$(nvidia-smi --query-gpu=compute_cap --format=csv,noheader 2>/dev/null | sed -n '1{ s/\.//; p; }')" || cap=""
  if [[ "$cap" =~ ^[0-9]{2,3}$ ]]; then
    LLAMA_CUDA_ARCH="$cap"
    LLAMA_GPU_ARCH="sm${LLAMA_CUDA_ARCH}"
  fi
fi
# 仅在已知 CUDA 工具链主版本与 GPU 架构时写入缓存。旧键只读，不能跨版本覆盖。
LLAMA_CUDA_MAJOR=""
LLAMA_CUDA_TAG=""
REMOTE_LLAMA_ARC=""
if [ "$ENGINE" = "llama.cpp" ]; then
  LLAMA_CUDA_MAJOR="$(nvcc --version 2>/dev/null | sed -nE 's/.*release ([0-9]{1,2})\..*/\1/p')" || LLAMA_CUDA_MAJOR=""
  if [[ "$LLAMA_CUDA_MAJOR" =~ ^[1-9][0-9]?$ ]]; then
    LLAMA_CUDA_TAG="cu${LLAMA_CUDA_MAJOR}"
    if [ -n "$LLAMA_GPU_ARCH" ]; then
      REMOTE_LLAMA_ARC="llama-server-ubuntu-x64-${LLAMA_CUDA_TAG}-${LLAMA_GPU_ARCH}.tar.gz"
    fi
  else
    LLAMA_CUDA_MAJOR=""
  fi
fi
log "开始远端统一部署流程（批次：${DEPLOY_ID}，机型：${GPU_ID:-unknown}，引擎：${ENGINE}，自动回传 Drive：${AUTO_CACHE}，云盘目录：${DRIVE_MODELS_DIR}）"

# 0. 磁盘水位前置 Fail-Fast 检查（S10）：拉取权重前核验可用空间 >= 缺失资产总大小 + 安全余量（默认 8 GiB）
check_disk_headroom() {
  local avail_bytes=""
  if [ -n "${DEPLOY_DISK_FREE_BYTES_OVERRIDE:-}" ]; then
    avail_bytes="${DEPLOY_DISK_FREE_BYTES_OVERRIDE}"
  else
    avail_bytes="$(df -PB1 "$CONTENT_ROOT" 2>/dev/null | awk 'NR==2 {print $4}' || true)"
  fi
  local check_cmd=(python3 "$RESTORE_PY" --check-disk "$SPEC_FILE" --target-dir "${CONTENT_ROOT}/models")
  if [[ "$avail_bytes" =~ ^[0-9]+$ ]]; then
    check_cmd+=(--free-bytes "$avail_bytes")
  fi
  if ! "${check_cmd[@]}"; then
    fail "insufficient-disk"
  fi
}

stage_mark env_deps start "detail=磁盘水位校验与远端基础依赖安装"
check_disk_headroom

# 1. 基础依赖（curl / git / unzip / zstd；严禁在 Colab 容器内安装 rclone）
# NInfer 预编译包动态链接 liburing.so.2（及可选 libhwloc），命中云盘预编译缓存时跳过源码编译也必须补齐运行时库
if [ "$ENGINE" = "ninfer" ] || [ "$ENGINE" = "ninfer-all" ]; then
  (command -v zstd >/dev/null && command -v curl >/dev/null && command -v unzip >/dev/null && ldconfig -p 2>/dev/null | grep -q 'liburing\.so\.2') || {
    log "安装 zstd、unzip、liburing2 与必要系统运行库"
    apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \
      curl git unzip zstd liburing2 >/dev/null 2>&1 || fail "安装基础系统依赖"
  }
else
  (command -v zstd >/dev/null && command -v curl >/dev/null && command -v unzip >/dev/null) || {
    log "安装 curl、unzip 与 zstd 基础工具"
    apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \
      curl git unzip zstd >/dev/null 2>&1 || fail "安装基础系统依赖"
  }
fi

if [ -f "${CONTENT_ROOT}/frpc.toml" ]; then
  command -v frpc >/dev/null || {
    FRP_VER="${FRP_VERSION:-0.72.1}"
    FRP_SHA="${FRP_SHA256:-2cd1ea94ad059d457d52a74a5346fa7807ed196187405e834f5547df20ee4394}"
    log "安装并校验官方 frpc v${FRP_VER}"
    rm -rf /tmp/frpc.tgz "/tmp/frp_${FRP_VER}_linux_amd64"
    curl -fsSL --retry 3 -o /tmp/frpc.tgz "https://github.com/fatedier/frp/releases/download/v${FRP_VER}/frp_${FRP_VER}_linux_amd64.tar.gz" || fail "下载 frpc v${FRP_VER}"
    if [ -n "$FRP_SHA" ]; then
      echo "${FRP_SHA}  /tmp/frpc.tgz" | sha256sum -c - >/dev/null 2>&1 || fail "frpc v${FRP_VER} SHA256 校验失败"
    fi
    tar -xzf /tmp/frpc.tgz -C /tmp &&
      install -m 0755 "/tmp/frp_${FRP_VER}_linux_amd64/frpc" /usr/local/bin/frpc &&
      rm -rf /tmp/frpc.tgz "/tmp/frp_${FRP_VER}_linux_amd64" || fail "安装 frpc"
  }
else
  log "未检测到 ${CONTENT_ROOT}/frpc.toml，跳过 frpc 安装（本机 SSH 端口转发模式）"
fi
stage_mark env_deps done "detail=磁盘水位与系统依赖就绪"

# 辅助：从 Drive 挂载或 Drive API v3 拉取命名归档文件到目标路径
fetch_drive_named_archive() {
  local archive_name="$1"
  local dest_file="$2"
  local mounted_src="${CONTENT_ROOT}/drive/MyDrive/${DRIVE_MODELS_DIR}/${archive_name}"
  if [ -f "$mounted_src" ]; then
    cp -f "$mounted_src" "$dest_file" 2>/dev/null && return 0
  fi
  if [ -f "$DRIVE_API_FILE" ]; then
    local fid=""
    fid="$(python3 - "$DRIVE_API_FILE" "$archive_name" <<'PY' 2>/dev/null || true
import json, sys
d = json.load(open(sys.argv[1]))
it = (d.get("files") or {}).get(sys.argv[2])
if isinstance(it, dict) and it.get("id"):
    print(it["id"])
PY
)"
    if [ -n "$fid" ]; then
      local hdr_tmp
      hdr_tmp="$(mktemp /tmp/.drv-hdr.XXXXXX)"
      ACTIVE_DRV_HDR="$hdr_tmp"
      ACTIVE_DRV_DEST="$dest_file"
      chmod 600 "$hdr_tmp"
      python3 - "$DRIVE_API_FILE" "$hdr_tmp" <<'PY' 2>/dev/null || true
import json, sys
d = json.load(open(sys.argv[1]))
open(sys.argv[2], "w").write("Authorization: Bearer " + str(d.get("access_token", "")) + "\n")
PY
      if curl -fsSL --connect-timeout 20 -H "@${hdr_tmp}" -o "$dest_file" \
        "https://www.googleapis.com/drive/v3/files/${fid}?alt=media&acknowledgeAbuse=true" 2>/dev/null; then
        rm -f "$hdr_tmp"
        ACTIVE_DRV_HDR=""
        ACTIVE_DRV_DEST=""
        return 0
      fi
      rm -f "$hdr_tmp" "$dest_file"
      ACTIVE_DRV_HDR=""
      ACTIVE_DRV_DEST=""
    fi
  fi
  return 1
}

verify_llama_server_cuda() {
  local dir="$1" dev_out
  local bin="${dir}/llama-server"
  local -x LD_LIBRARY_PATH="${dir}:${LD_LIBRARY_PATH:-}"
  [ -x "$bin" ] && "$bin" --version >/dev/null 2>&1 || return 1
  dev_out="$("$bin" --list-devices 2>&1)" || return 1
  grep -Eq '^[[:space:]]*CUDA[0-9]+:' <<<"$dev_out"
}

# 同文件系统内重命名。新目录就位前保留旧目录，未标记的用户目录永远只备份。
replace_llama_dir() {
  local verified_dir="$1" target="${CONTENT_ROOT}/llama.cpp"
  local backup="" managed=0
  rm -f "$verified_dir/.colab-console-managed" || return 1
  : > "$verified_dir/.colab-console-managed" || return 1
  if [ -e "$target" ] || [ -L "$target" ]; then
    backup="${target}.bak.$(date +%Y%m%d%H%M%S)-$$"
    [ ! -e "$backup" ] && [ ! -L "$backup" ] || return 1
    if [ ! -L "$target" ] && [ -f "$target/.colab-console-managed" ] && [ ! -L "$target/.colab-console-managed" ]; then
      managed=1
    fi
    ACTIVE_LLAMA_TARGET="$target"
    ACTIVE_LLAMA_BACKUP="$backup"
    mv -T "$target" "$backup" || return 1
  fi
  mv -T "$verified_dir" "$target" || return 1
  ACTIVE_LLAMA_BACKUP=""
  ACTIVE_LLAMA_TARGET=""
  if [ "$managed" -eq 1 ]; then
    rm -rf "$backup" || log "旧 llama.cpp 缓存未能清理：$backup"
  elif [ -n "$backup" ]; then
    log "已备份原有 llama.cpp 目录到 $backup"
  fi
}

# 每次解包使用空目录，防止失败缓存的动态库污染后续 CPU 包的自检。
install_llama_archive() {
  local archive="$1" extract="${ACTIVE_LLAMA_STAGE}/extract" bin dir
  rm -rf "$extract" && mkdir "$extract" || return 1
  tar -xzf "$archive" -C "$extract" || return 1
  bin="$(find "$extract" -type f -name llama-server -print -quit)" || return 1
  [ -n "$bin" ] && chmod +x "$bin" || return 1
  dir="${bin%/*}"
  verify_llama_server_cuda "$dir" || return 1
  replace_llama_dir "$dir" || fail "替换 llama-server 运行时失败"
}

install_llama_server() {
  if verify_llama_server_cuda "${CONTENT_ROOT}/llama.cpp"; then
    log "检测到本地已有可用的 llama-server CUDA 版本"
    return 0
  fi
  ACTIVE_LLAMA_STAGE="$(mktemp -d "${CONTENT_ROOT}/.llama-install.XXXXXX")"
  local archive="${ACTIVE_LLAMA_STAGE}/llama.tar.gz" name
  local archives=()
  [ -n "$REMOTE_LLAMA_ARC" ] && archives+=("$REMOTE_LLAMA_ARC")
  [ -n "$LLAMA_GPU_ARCH" ] && archives+=("llama-server-ubuntu-x64-cuda-${LLAMA_GPU_ARCH}.tar.gz")
  archives+=("llama-server-ubuntu-x64-cuda.tar.gz")
  for name in "${archives[@]}"; do
    # 未命中或传输失败不证明远端对象损坏，不能据此覆盖其他机器的回传。
    if ! fetch_drive_named_archive "$name" "$archive"; then
      continue
    fi
    if install_llama_archive "$archive"; then
      log "已从 Drive 缓存恢复 $name"
      return 0
    fi
    if [ "$name" = "$REMOTE_LLAMA_ARC" ]; then
      LLAMA_DRIVE_CACHE_INVALID=1
    fi
  done

  # 只回传本机工具链构建并验证过的运行时，避免跨 CUDA 主版本复用。
  log "未命中可用的 Drive 缓存，源码编译 llama-server (GGML_CUDA=ON)"
  apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \
    build-essential cmake ninja-build libcurl4-openssl-dev >/dev/null 2>&1 || fail "安装 llama.cpp 编译依赖"
  local src="${ACTIVE_LLAMA_STAGE}/src" build="${ACTIVE_LLAMA_STAGE}/build"
  git clone --depth 1 https://github.com/ggml-org/llama.cpp.git "$src" || fail "克隆 llama.cpp 仓库"
  local cmake_arch_args=()
  [ -n "$LLAMA_CUDA_ARCH" ] && cmake_arch_args+=("-DCMAKE_CUDA_ARCHITECTURES=${LLAMA_CUDA_ARCH}")
  cmake -S "$src" -B "$build" -G Ninja "${cmake_arch_args[@]}" \
    -DGGML_CUDA=ON -DLLAMA_BUILD_TESTS=OFF -DLLAMA_BUILD_EXAMPLES=OFF -DLLAMA_BUILD_SERVER=ON || fail "llama.cpp CMake 配置"
  cmake --build "$build" --target llama-server -j"$(nproc)" || fail "编译 llama-server"
  verify_llama_server_cuda "$build/bin" || fail "llama-server CUDA 自检失败"
  replace_llama_dir "$build/bin" || fail "替换 llama-server 运行时失败"
  LLAMA_SERVER_FRESH_INSTALL=1
}

install_sd_server() {
  if [ -x "${CONTENT_ROOT}/sd.cpp/sd-server" ]; then
    log "检测到本地已有 sd-server"
    return 0
  fi
  mkdir -p "${CONTENT_ROOT}/sd.cpp"
  log "准备恢复或下载 sd-server 预编译 CUDA12 版本"
  if fetch_drive_named_archive "sd-server-ubuntu-x64-cuda12.tar.gz" /tmp/sd-cuda12.tar.gz; then
    if tar -xzf /tmp/sd-cuda12.tar.gz -C "${CONTENT_ROOT}/sd.cpp" 2>/dev/null; then
      chmod +x "${CONTENT_ROOT}/sd.cpp/sd-server" 2>/dev/null || true
    fi
    rm -f /tmp/sd-cuda12.tar.gz
    if [ -x "${CONTENT_ROOT}/sd.cpp/sd-server" ] && \
       LD_LIBRARY_PATH="${CONTENT_ROOT}/sd.cpp:${LD_LIBRARY_PATH:-}" "${CONTENT_ROOT}/sd.cpp/sd-server" --help >/dev/null 2>&1; then
      log "已从 Drive 缓存恢复 sd-server"
      return 0
    fi
  fi

  local dl_url=""
  dl_url="$(python3 - <<'PY'
import json, urllib.request
try:
    req = urllib.request.Request(
        "https://api.github.com/repos/leejet/stable-diffusion.cpp/releases/latest",
        headers={"User-Agent": "colab-console/6.2"},
    )
    with urllib.request.urlopen(req, timeout=20) as r:
        data = json.loads(r.read().decode("utf-8", errors="ignore"))
    assets = data.get("assets") or []
    prefix = "https://github.com/leejet/stable-diffusion.cpp/releases/download/"
    search_orders = (
        ["ubuntu", "x64", "cuda12"],
        ["ubuntu", "x86_64", "cuda12"],
        ["linux", "x64", "cuda12"],
        ["linux", "x86_64", "cuda12"],
        ["ubuntu", "x64", "cuda"],
        ["linux", "x64", "cuda"],
        ["linux", "cuda"],
    )
    for kw_list in search_orders:
        for a in assets:
            name = (a.get("name") or "").lower()
            url = a.get("browser_download_url") or ""
            if url.startswith(prefix) and name.endswith((".zip", ".tar.gz")) and all(k in name for k in kw_list):
                print(url)
                raise SystemExit(0)
except Exception:
    pass
PY
)"
  if [[ "$dl_url" == https://github.com/leejet/stable-diffusion.cpp/releases/download/* ]]; then
    log "下载 sd-server 预编译包：$dl_url"
    rm -rf /tmp/sd-extract /tmp/sd-bin.zip /tmp/sd-bin.tgz
    mkdir -p /tmp/sd-extract
    if [[ "$dl_url" == *.zip ]]; then
      curl -fL --retry 3 -o /tmp/sd-bin.zip "$dl_url" && unzip -qo /tmp/sd-bin.zip -d /tmp/sd-extract || true
    else
      curl -fL --retry 3 -o /tmp/sd-bin.tgz "$dl_url" && tar -xzf /tmp/sd-bin.tgz -C /tmp/sd-extract || true
    fi
    local found_bin=""
    found_bin="$(find /tmp/sd-extract -type f -name 'sd-server' 2>/dev/null | head -n 1 || true)"
    if [ -n "$found_bin" ]; then
      local found_dir
      found_dir="$(dirname "$found_bin")"
      cp -a "$found_dir"/. "${CONTENT_ROOT}/sd.cpp/"
      chmod +x "${CONTENT_ROOT}/sd.cpp/sd-server"
      rm -rf /tmp/sd-extract /tmp/sd-bin.zip /tmp/sd-bin.tgz
      if LD_LIBRARY_PATH="${CONTENT_ROOT}/sd.cpp:${LD_LIBRARY_PATH:-}" "${CONTENT_ROOT}/sd.cpp/sd-server" --help >/dev/null 2>&1; then
        SD_SERVER_FRESH_INSTALL=1
        log "预编译 sd-server CUDA12 就绪"
        return 0
      fi
    fi
    rm -rf /tmp/sd-extract /tmp/sd-bin.zip /tmp/sd-bin.tgz
  fi

  fail "缺少可用的 sd-server 预编译 CUDA12 程序"
}

install_vllm_omni() {
  local venv_dir="${CONTENT_ROOT}/vllm-omni-venv"
  if [ -x "${venv_dir}/bin/vllm" ] && [ -x "${venv_dir}/bin/python" ] && \
     "${venv_dir}/bin/python" -c "import vllm, vllm_omni" >/dev/null 2>&1; then
    log "检测到本地已有可用的 vLLM-Omni 独立虚拟环境"
    return 0
  fi
  if [ -d "$venv_dir" ]; then
    log "检测到本地残留的损坏或未完成 vLLM-Omni 虚拟环境，先清理后重建"
    rm -rf "$venv_dir"
  fi
  log "准备恢复或安装 vLLM-Omni 独立虚拟环境（绝不污染系统 Python）"
  if fetch_drive_named_archive "vllm-omni-runtime-cu12.tar.zst" /tmp/vllm-omni-runtime-cu12.tar.zst; then
    rm -rf "${venv_dir}.staging"
    mkdir -p "${venv_dir}.staging"
    if zstd -dc /tmp/vllm-omni-runtime-cu12.tar.zst | tar -xf - -C "${venv_dir}.staging" 2>/dev/null && \
       [ -x "${venv_dir}.staging/vllm-omni-venv/bin/vllm" ]; then
      rm -rf "$venv_dir"
      mv "${venv_dir}.staging/vllm-omni-venv" "$venv_dir"
      rm -rf /tmp/vllm-omni-runtime-cu12.tar.zst "${venv_dir}.staging"
      if "${venv_dir}/bin/python" -c "import vllm, vllm_omni" >/dev/null 2>&1; then
        log "已从 Drive 缓存秒启恢复 vLLM-Omni 虚拟环境"
        return 0
      fi
      log "Drive 恢复的 vLLM-Omni 虚拟环境自检未通过（Python 版本或依赖不匹配），回退重建"
      rm -rf "$venv_dir"
    else
      rm -rf /tmp/vllm-omni-runtime-cu12.tar.zst "${venv_dir}.staging"
    fi
  fi

  local vllm_ver="${VLLM_VERSION:-0.34.0}"
  local omni_ver="${VLLM_OMNI_VERSION:-0.34.0}"
  local torch_backend="${VLLM_TORCH_BACKEND:-auto}"
  local py_bin="${COLAB_PYTHON_BIN:-python3}"
  local apt_bin="${COLAB_APT_GET_BIN:-apt-get}"
  local get_pip_url="${COLAB_GET_PIP_URL:-https://bootstrap.pypa.io/get-pip.py}"
  local uv_bin=""
  if [ "${COLAB_UV_BIN:-}" = "none" ]; then
    uv_bin=""
  elif [ -n "${COLAB_UV_BIN:-}" ] && [ -x "${COLAB_UV_BIN}" ]; then
    uv_bin="${COLAB_UV_BIN}"
  else
    uv_bin="$(command -v uv 2>/dev/null || true)"
    if [ -z "$uv_bin" ]; then
      local cand
      for cand in /root/.local/bin/uv /root/.cargo/bin/uv /usr/local/bin/uv; do
        if [ -x "$cand" ]; then
          uv_bin="$cand"
          break
        fi
      done
    fi
  fi

  log "未命中 Drive 运行时缓存，创建独立 venv 并安装锁定版本 vllm==${vllm_ver}、vllm-omni==${omni_ver}"
  rm -rf "$venv_dir"

  local venv_ready=0
  if [ -n "$uv_bin" ]; then
    log "优先使用 uv 创建独立虚拟环境（${uv_bin}）"
    if "$uv_bin" venv --seed "$venv_dir" || "$uv_bin" venv "$venv_dir"; then
      [ -x "${venv_dir}/bin/python" ] && venv_ready=1
    else
      log "uv 创建独立虚拟环境失败，回退至 python3 -m venv"
      rm -rf "$venv_dir"
    fi
  fi

  if [ "$venv_ready" -eq 0 ]; then
    if "$py_bin" -m venv "$venv_dir" && [ -x "${venv_dir}/bin/python" ] && [ -x "${venv_dir}/bin/pip" ]; then
      venv_ready=1
    else
      log "原生 python3 -m venv 创建失败（常见于容器缺失 python3-venv/ensurepip），尝试自动补装后重试"
      rm -rf "$venv_dir"
      local py_mm=""
      py_mm="$("$py_bin" -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")' 2>/dev/null || true)"
      if command -v "$apt_bin" >/dev/null 2>&1 || [ -x "$apt_bin" ]; then
        local venv_pkgs=(python3-venv)
        if [[ "$py_mm" =~ ^[0-9]+\.[0-9]+$ ]]; then
          venv_pkgs=("python${py_mm}-venv" python3-venv)
        fi
        if "$apt_bin" update -qq && DEBIAN_FRONTEND=noninteractive "$apt_bin" install -y -qq "${venv_pkgs[@]}" >/dev/null 2>&1; then
          rm -rf "$venv_dir"
          if "$py_bin" -m venv "$venv_dir" && [ -x "${venv_dir}/bin/python" ] && [ -x "${venv_dir}/bin/pip" ]; then
            venv_ready=1
          fi
        fi
      fi
    fi
  fi

  if [ "$venv_ready" -eq 0 ] && command -v virtualenv >/dev/null 2>&1; then
    log "回退使用 virtualenv 创建独立虚拟环境"
    rm -rf "$venv_dir"
    if virtualenv "$venv_dir" && [ -x "${venv_dir}/bin/python" ] && [ -x "${venv_dir}/bin/pip" ]; then
      venv_ready=1
    fi
  fi

  if [ "$venv_ready" -eq 0 ]; then
    log "回退使用 python3 -m venv --without-pip + get-pip.py 引导独立虚拟环境"
    rm -rf "$venv_dir"
    if "$py_bin" -m venv --without-pip "$venv_dir" && [ -x "${venv_dir}/bin/python" ]; then
      local get_pip_tmp=""
      get_pip_tmp="$(mktemp /tmp/get-pip.XXXXXX.py)"
      ACTIVE_GET_PIP_TMP="$get_pip_tmp"
      if curl -fsSL --retry 3 --connect-timeout 20 -o "$get_pip_tmp" "$get_pip_url" && \
         "${venv_dir}/bin/python" "$get_pip_tmp" --no-cache-dir; then
        rm -f "$get_pip_tmp"
        ACTIVE_GET_PIP_TMP=""
        [ -x "${venv_dir}/bin/pip" ] && venv_ready=1
      else
        rm -f "$get_pip_tmp"
        ACTIVE_GET_PIP_TMP=""
      fi
    fi
  fi

  if [ "$venv_ready" -ne 1 ]; then
    rm -rf "$venv_dir"
    fail "创建 vllm-omni 独立虚拟环境失败"
  fi

  if [ -z "$uv_bin" ] && [ -x "${venv_dir}/bin/pip" ]; then
    "${venv_dir}/bin/pip" install --no-cache-dir --upgrade pip >/dev/null 2>&1 || true
    if "${venv_dir}/bin/pip" install --no-cache-dir -q uv >/dev/null 2>&1 && [ -x "${venv_dir}/bin/uv" ]; then
      uv_bin="${venv_dir}/bin/uv"
    fi
  fi

  if [ -n "$uv_bin" ]; then
    local uv_args=(pip install --python "${venv_dir}/bin/python" --no-cache)
    if [ -n "$torch_backend" ] && "$uv_bin" pip install --help 2>&1 | grep -q -- '--torch-backend'; then
      uv_args+=("--torch-backend=${torch_backend}")
    fi
    if ! "$uv_bin" "${uv_args[@]}" "vllm==${vllm_ver}" "vllm-omni==${omni_ver}"; then
      rm -rf "$venv_dir"
      fail "安装锁定版本 vllm/vllm-omni 失败"
    fi
  else
    if ! "${venv_dir}/bin/pip" install --no-cache-dir "vllm==${vllm_ver}" "vllm-omni==${omni_ver}"; then
      rm -rf "$venv_dir"
      fail "安装锁定版本 vllm/vllm-omni 失败"
    fi
  fi

  if [ ! -x "${venv_dir}/bin/vllm" ]; then
    rm -rf "$venv_dir"
    fail "缺少 ${venv_dir}/bin/vllm 可执行文件"
  fi
  if ! "${venv_dir}/bin/python" -c "import vllm, vllm_omni" >/dev/null 2>&1; then
    rm -rf "$venv_dir"
    fail "vllm/vllm-omni 虚拟环境导入自检失败"
  fi
  VLLM_OMNI_FRESH_INSTALL=1
  log "vLLM-Omni 独立虚拟环境安装就绪（vllm==${vllm_ver}、vllm-omni==${omni_ver}）"
}

# 2. 按引擎恢复运行时与模型权重
stage_mark model_fetch start "detail=恢复云盘缓存或拉取模型权重"
log "开始恢复运行时与模型权重（Drive 优先，未命中自动走 Hugging Face 下载）"
rc=0
COLAB_HF_TOKEN_FILE="$HF_TOKEN_FILE" python3 "$RESTORE_PY" --spec "$SPEC_FILE" --root "$CONTENT_ROOT" --drive-api "$DRIVE_API_FILE" || rc=$?

# 权重拉取完毕后立即销毁临时 HF_TOKEN（严禁残留到推理运行阶段）
if [ -f "$HF_TOKEN_FILE" ] || [ -f "${CONTENT_ROOT}/.hf-token" ]; then
  rm -f "$HF_TOKEN_FILE" "${CONTENT_ROOT}/.hf-token" 2>/dev/null || true
  log "权重拉取阶段结束，已立即销毁临时 HF 访问凭据"
fi

FETCH_SOURCE="$(python3 - "${CONTENT_ROOT}/cache-fetch-report.json" <<'PY' 2>/dev/null || echo "none"
import json, pathlib, sys
p = pathlib.Path(sys.argv[1])
if not p.is_file():
    print("none")
    raise SystemExit(0)
try:
    d = json.loads(p.read_text(encoding="utf-8"))
    items = d.get("items") or d.get("assets") or []
    srcs = set()
    if isinstance(items, list):
        for it in items:
            if isinstance(it, dict):
                s = str(it.get("source") or it.get("stage") or "").strip().lower()
                if s:
                    srcs.add(s)
    if any(s in ("drive_api", "drive_mount", "drive") for s in srcs) and "hf" in srcs:
        print("mixed")
    elif "drive_api" in srcs:
        print("drive_api")
    elif "drive_mount" in srcs:
        print("drive_mount")
    elif "hf" in srcs:
        print("hf")
    elif "local" in srcs:
        print("local")
    else:
        print("none")
except Exception:
    print("none")
PY
)"
if [ "$rc" -eq 0 ] || { [ "$rc" -eq 10 ] && { [ "$ENGINE" = "ninfer" ] || [ "$ENGINE" = "ninfer-all" ]; }; }; then
  stage_mark model_fetch done "source=${FETCH_SOURCE} detail=模型权重恢复阶段完成"
else
  stage_mark model_fetch fail "source=${FETCH_SOURCE} detail=模型权重恢复失败(rc=${rc})"
  fail "${ENGINE} 模型权重恢复失败 rc=${rc}"
fi

stage_mark engine_setup start "detail=准备推理引擎 ${ENGINE}"

if [ "$ENGINE" = "llama.cpp" ]; then
  [ "$rc" -eq 0 ] || fail "GGUF 权重恢复失败 rc=$rc"
  install_llama_server
  cleanup_llama_stage
elif [ "$ENGINE" = "sd.cpp" ]; then
  [ "$rc" -eq 0 ] || fail "sd.cpp 模型权重恢复失败 rc=$rc"
  install_sd_server
elif [ "$ENGINE" = "vllm-omni" ]; then
  [ "$rc" -eq 0 ] || fail "vLLM-Omni 模型权重恢复失败 rc=$rc"
  install_vllm_omni
elif [ "$ENGINE" = "ninfer" ]; then
  if [ "$rc" -eq 10 ]; then
    log "未找到预编译 NInfer 二进制，回退源码编译"
    apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \
      build-essential cmake ninja-build pkg-config libjpeg-dev libavformat-dev \
      libavcodec-dev libavutil-dev libswscale-dev libhwloc-dev liburing-dev \
      libcurl4-openssl-dev ffmpeg >/dev/null 2>&1 || fail "安装 NInfer 编译依赖"
    [ -d "${CONTENT_ROOT}/ninfer/.git" ] || git clone --depth 1 https://github.com/Neroued/ninfer.git "${CONTENT_ROOT}/ninfer" || fail "克隆 ninfer"
    cd "${CONTENT_ROOT}/ninfer"
    cmake --preset rtx5090-release || fail "CMake 配置"
    cmake --build build/rtx5090-release -j"$(nproc)" || fail "编译 ninfer"
  elif [ "$rc" -ne 0 ]; then
    fail "NInfer 缓存恢复失败 rc=$rc"
  fi
  [ -x "${CONTENT_ROOT}/ninfer/build/rtx5090-release/apps/ninfer-serve" ] || fail "缺少 ninfer-serve"
elif [ "$ENGINE" = "ninfer-all" ]; then
  if [ "$rc" -eq 10 ]; then
    log "未找到匹配架构（${NINFER_ALL_ARCH:-native}）的预编译 NInfer-all 二进制，回退本机源码编译"
    apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \
      build-essential cmake ninja-build pkg-config libjpeg-dev libavformat-dev \
      libavcodec-dev libavutil-dev libswscale-dev libhwloc-dev liburing-dev \
      libcurl4-openssl-dev ffmpeg >/dev/null 2>&1 || fail "安装 NInfer-all 编译依赖"
    [ -d "${CONTENT_ROOT}/ninfer-all/.git" ] || git clone --depth 1 https://github.com/Neroued/ninfer-all.git "${CONTENT_ROOT}/ninfer-all" || fail "克隆 ninfer-all"
    cd "${CONTENT_ROOT}/ninfer-all"
    rm -rf build
    CMAKE_ARCH_ARGS=()
    [ -n "$NINFER_ALL_CUDA_ARCH" ] && CMAKE_ARCH_ARGS+=("-DCMAKE_CUDA_ARCHITECTURES=${NINFER_ALL_CUDA_ARCH}")
    cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release "${CMAKE_ARCH_ARGS[@]}" || fail "CMake 配置"
    cmake --build build -j"$(nproc)" || fail "编译 ninfer-all"
    [ -n "$NINFER_ALL_ARCH" ] && printf '%s\n' "$NINFER_ALL_ARCH" > "${CONTENT_ROOT}/ninfer-all/build/.gpu-arch"
    NINFER_ALL_FRESH_BUILD=1
  elif [ "$rc" -ne 0 ]; then
    fail "NInfer-all 缓存恢复失败 rc=$rc"
  fi
  [ -x "${CONTENT_ROOT}/ninfer-all/build/apps/ninfer-serve" ] || fail "缺少 ninfer-all ninfer-serve"
else
  fail "未知引擎：$ENGINE"
fi
stage_mark engine_setup done "detail=推理引擎 ${ENGINE} 准备就绪"

chmod 600 "${CONTENT_ROOT}/frpc.toml" "${CONTENT_ROOT}/ninfer.local.toml" "${CONTENT_ROOT}/ninfer-a100.ini" \
  "${CONTENT_ROOT}/llama-server.json" "${CONTENT_ROOT}/sd-server.json" "${CONTENT_ROOT}/vllm-omni.json" "$DRIVE_API_FILE" 2>/dev/null || true

# 3. 如启用自动回传 Drive，先拷贝本次快照并在 /health 200 后低优先级后台原子回传（绝不阻塞上线），随后立即销毁主凭据
if [ "$AUTO_CACHE" = "true" ]; then
  SNAP_SPEC="$(mktemp /tmp/upload-spec.XXXXXX.json)"
  SNAP_REPORT="$(mktemp /tmp/upload-report.XXXXXX.json)"
  SNAP_API="$(mktemp /tmp/upload-drive-api.XXXXXX.json)"
  chmod 600 "$SNAP_SPEC" "$SNAP_REPORT" "$SNAP_API" 2>/dev/null || true
  cp -f "$SPEC_FILE" "$SNAP_SPEC" 2>/dev/null || true
  [ -f "${CONTENT_ROOT}/cache-fetch-report.json" ] && cp -f "${CONTENT_ROOT}/cache-fetch-report.json" "$SNAP_REPORT" 2>/dev/null || true
  if [ -f "$DRIVE_API_FILE" ]; then
    cp -f "$DRIVE_API_FILE" "$SNAP_API" 2>/dev/null && chmod 600 "$SNAP_API" 2>/dev/null || true
  fi
  rm -f "$DRIVE_API_FILE" 2>/dev/null || true
  (
    BACKFILL_ARC=""
    cleanup_backfill() {
      rm -f "$SNAP_SPEC" "$SNAP_REPORT" "$SNAP_API" "${BACKFILL_ARC:-}" 2>/dev/null || true
    }
    trap 'exit 143' TERM
    trap 'exit 130' INT
    trap cleanup_backfill EXIT
    for _ in $(seq 1 60); do
      if health_code="$(curl -sf -m 5 -o /dev/null -w '%{http_code}' http://127.0.0.1:18080/health 2>/dev/null)" && [ "$health_code" = 200 ]; then
        log "服务健康 200，启动低优先级后台回传 Drive 任务（原生 Drive API v3，零 rclone）"
        nice -n 15 python3 "$RESTORE_PY" --root "$CONTENT_ROOT" --upload-missing "$SNAP_SPEC" --report "$SNAP_REPORT" --drive-api "$SNAP_API" >>"$LOG" 2>&1 || true
        if [ "$VLLM_OMNI_FRESH_INSTALL" -eq 1 ] && [ -x "${CONTENT_ROOT}/vllm-omni-venv/bin/vllm" ]; then
          BACKFILL_ARC="$(mktemp /tmp/vllm-omni-backfill.XXXXXX)"
          log "后台低优先级打包并回传 vllm-omni-runtime-cu12.tar.zst 至 Drive"
          if nice -n 15 tar -cf - -C "$CONTENT_ROOT" vllm-omni-venv | nice -n 15 zstd -f -T0 -3 -q -o "$BACKFILL_ARC"; then
            nice -n 15 python3 "$RESTORE_PY" --root "$CONTENT_ROOT" --upload-archive "$BACKFILL_ARC" --remote-name "vllm-omni-runtime-cu12.tar.zst" --drive-api "$SNAP_API" >>"$LOG" 2>&1 || true
          fi
          rm -f "$BACKFILL_ARC"
          BACKFILL_ARC=""
        fi
        if [ "$LLAMA_SERVER_FRESH_INSTALL" -eq 1 ] && [ -n "$REMOTE_LLAMA_ARC" ] && [ -x "${CONTENT_ROOT}/llama.cpp/llama-server" ]; then
          replace_args=()
          [ "$LLAMA_DRIVE_CACHE_INVALID" -eq 1 ] && replace_args+=(--replace-existing)
          BACKFILL_ARC="$(mktemp /tmp/llama-server-backfill.XXXXXX)"
          log "后台低优先级打包并回传 ${REMOTE_LLAMA_ARC} 至 Drive"
          if nice -n 15 tar -czf "$BACKFILL_ARC" -C "${CONTENT_ROOT}/llama.cpp" .; then
            nice -n 15 python3 "$RESTORE_PY" --root "$CONTENT_ROOT" --upload-archive "$BACKFILL_ARC" --remote-name "$REMOTE_LLAMA_ARC" --drive-api "$SNAP_API" "${replace_args[@]}" >>"$LOG" 2>&1 || true
          fi
          rm -f "$BACKFILL_ARC"
          BACKFILL_ARC=""
        fi
        if [ "$SD_SERVER_FRESH_INSTALL" -eq 1 ] && [ -x "${CONTENT_ROOT}/sd.cpp/sd-server" ]; then
          BACKFILL_ARC="$(mktemp /tmp/sd-server-backfill.XXXXXX)"
          log "后台低优先级打包并回传 sd-server-ubuntu-x64-cuda12.tar.gz 至 Drive"
          if nice -n 15 tar -czf "$BACKFILL_ARC" -C "${CONTENT_ROOT}/sd.cpp" .; then
            nice -n 15 python3 "$RESTORE_PY" --root "$CONTENT_ROOT" --upload-archive "$BACKFILL_ARC" --remote-name "sd-server-ubuntu-x64-cuda12.tar.gz" --drive-api "$SNAP_API" >>"$LOG" 2>&1 || true
          fi
          rm -f "$BACKFILL_ARC"
          BACKFILL_ARC=""
        fi
        if [ "$NINFER_ALL_FRESH_BUILD" -eq 1 ] && [ -n "$NINFER_ALL_ARCH" ] && [ "$NINFER_ALL_ARCH" != "sm80" ] && [ -x "${CONTENT_ROOT}/ninfer-all/build/apps/ninfer-serve" ]; then
          BACKFILL_ARC="$(mktemp /tmp/ninfer-all-backfill.XXXXXX)"
          REMOTE_ARC_NAME="ninfer-all-build-ubuntu2404-cuda13.0-${NINFER_ALL_ARCH}.tar.zst"
          log "后台低优先级打包并回传 ${REMOTE_ARC_NAME} 至 Drive"
          if nice -n 15 tar -cf - -C "${CONTENT_ROOT}/ninfer-all" build | nice -n 15 zstd -f -T0 -3 -q -o "$BACKFILL_ARC"; then
            nice -n 15 python3 "$RESTORE_PY" --root "$CONTENT_ROOT" --upload-archive "$BACKFILL_ARC" --remote-name "$REMOTE_ARC_NAME" --drive-api "$SNAP_API" >>"$LOG" 2>&1 || true
          fi
          rm -f "$BACKFILL_ARC"
          BACKFILL_ARC=""
        fi
        break
      fi
      sleep 10
    done
  ) &
else
  rm -f "$DRIVE_API_FILE" 2>/dev/null || true
fi

# 4. 启动后台守护（等待残留旧进程彻底退出，再交由 supervise.py 拉起新服务并写入本批次 SUPERVISING 状态）
pkill -f '[p]ython3 /content/supervise\.py' 2>/dev/null || true
pkill -f '[p]ython3 /content/compat_proxy\.py' 2>/dev/null || true
pkill -x ninfer-serve 2>/dev/null || true
pkill -x llama-server 2>/dev/null || true
pkill -x sd-server 2>/dev/null || true
pkill -f '/content/vllm-omni-venv/bin/[v]llm' 2>/dev/null || true
pkill -x vllm 2>/dev/null || true
pkill -x frpc 2>/dev/null || true
for _i in 1 2 3 4 5 6 7 8 9 10; do
  if ! pgrep -x ninfer-serve >/dev/null 2>&1 && ! pgrep -x llama-server >/dev/null 2>&1 && ! pgrep -x sd-server >/dev/null 2>&1 && ! pgrep -f '/content/vllm-omni-venv/bin/[v]llm' >/dev/null 2>&1 && ! pgrep -x vllm >/dev/null 2>&1 && ! pgrep -f '[p]ython3 /content/compat_proxy\.py' >/dev/null 2>&1 && ! pgrep -x frpc >/dev/null 2>&1; then
    break
  fi
  [ "$_i" -eq 8 ] && { pkill -9 -x ninfer-serve 2>/dev/null || true; pkill -9 -x llama-server 2>/dev/null || true; pkill -9 -x sd-server 2>/dev/null || true; pkill -9 -f '/content/vllm-omni-venv/bin/[v]llm' 2>/dev/null || true; pkill -9 -x vllm 2>/dev/null || true; pkill -9 -f '[p]ython3 /content/compat_proxy\.py' 2>/dev/null || true; pkill -9 -x frpc 2>/dev/null || true; }
  sleep 1
done
stage_mark service_ready start "detail=启动守护进程并等待模型加载显存探活"
log "启动 supervise.py 守护服务（批次：${DEPLOY_ID}，引擎：${ENGINE}）"
HANDOFF_SUPERVISE=1
export NINFER_DEPLOY_ID="$DEPLOY_ID"
exec python3 "$SUPERVISE_PY"
