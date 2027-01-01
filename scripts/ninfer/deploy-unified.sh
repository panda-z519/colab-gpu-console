#!/bin/bash
# 统一动态部署脚本（支持 NInfer / NInfer-all / llama-server / sd-server / vLLM-Omni）
# 根据冻结的 active-deploy-plan.json（或 deploy-spec.json）按实际抢到机型动态下发配置。
set -euo pipefail
umask 077

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PRIVATE_DIR="${COLAB_PRIVATE_DIR:-$ROOT/private}"
SESSION="${NINFER_SESSION:-g4-ninfer}"
if ! [[ "$SESSION" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$ ]]; then
  echo "无效的会话名称：$SESSION" >&2
  exit 1
fi
ACCT_ID="${COLAB_ACCOUNT_ID:-default}"
[[ "$ACCT_ID" =~ ^[a-z0-9][a-z0-9_-]{0,31}$ ]] || ACCT_ID="default"
DEFAULT_GPU_ID="$(printf '%s' "$SESSION" | sed -E 's/-ninfer(-[0-9]+)?$//')"
GPU_ID="${NINFER_GPU_ID:-$DEFAULT_GPU_ID}"
SLOT_ID="${NINFER_SLOT_ID:-1}"
[[ "$SLOT_ID" =~ ^[1-9][0-9]*$ ]] || SLOT_ID=1
ENV_FILE="$PRIVATE_DIR/credentials/ninfer.env"
LOG="${NINFER_DEPLOY_LOG:-$PRIVATE_DIR/logs/deploy-unified.log}"

export PATH="${PATH:+${PATH}:}$HOME/.local/bin:/usr/local/bin:/opt/homebrew/bin:/usr/bin:/bin"
mkdir -p "$PRIVATE_DIR/logs"

stamp() { date '+%F %T'; }
note() { printf '%s %s\n' "$(stamp)" "$*" | tee -a "$LOG"; }
stage_mark() {
  local key="$1" st="$2"
  shift 2 || true
  local extra="$*"
  printf '%s STAGE_MARK key=%s state=%s ts=%s%s\n' "$(stamp)" "$key" "$st" "$(date +%s)" "${extra:+ $extra}" >>"$LOG"
}

# 解析非默认账号沙箱独立 SSH 私钥（优先 COLAB_SSH_IDENTITY；兼容热更新前旧 worker 的非默认账号 $HOME 回退）
resolve_colab_ssh_identity() {
  local cand="${COLAB_SSH_IDENTITY:-}"
  if [ -z "$cand" ] && [ -n "${COLAB_ACCOUNT_ID:-}" ] && [ "${COLAB_ACCOUNT_ID}" != "default" ] && [ -n "${HOME:-}" ]; then
    cand="${HOME}/.ssh/id_ed25519"
  fi
  if [ -n "$cand" ] && [ -f "$cand" ] && [ -f "${cand}.pub" ]; then
    printf '%s' "$cand"
  fi
}

# 将参数安全转义为 OpenSSH ProxyCommand 可用的 POSIX 单引号字符串（同时将 % 转义为 %% 防 token 展开）
quote_ssh_proxy_arg() {
  local raw="$1" out="" ch="" i
  for ((i = 0; i < ${#raw}; i++)); do
    ch="${raw:i:1}"
    case "$ch" in
      "'") out="${out}'\\''" ;;
      "%") out="${out}%%" ;;
      *)   out="${out}${ch}" ;;
    esac
  done
  printf "'%s'" "$out"
}

# 默认使用普通 colab ssh，避免 --force 粗暴杀掉页面「远端日志」或本机转发隧道；
# 仅在确实命中旧 SSH 僵尸连接（HTTP 429 / Too Many / stale）时降级 --force 清理 1 次重试
ssh_exec() {
  local err_tmp rc=0 ssh_id=""
  local id_args=()
  ssh_id="$(resolve_colab_ssh_identity)"
  if [ -n "$ssh_id" ]; then
    id_args=(--identity "$ssh_id")
  fi
  err_tmp="$(mktemp)"
  if colab ssh ${id_args[@]+"${id_args[@]}"} -s "$SESSION" -- "$@" 2>"$err_tmp"; then
    rm -f "$err_tmp"
    return 0
  else
    rc=$?
  fi
  if grep -qiE '429|too many|stale ssh' "$err_tmp" 2>/dev/null; then
    note "SSH 命中旧连接冲突（429），降级使用 --force 清理一次后重试"
    rm -f "$err_tmp"
    colab ssh --force ${id_args[@]+"${id_args[@]}"} -s "$SESSION" -- "$@"
    return $?
  fi
  rm -f "$err_tmp"
  return "$rc"
}

# 部署失败、进程异常退出或 serve 连续崩溃时，自动抓回远端核心日志尾巴写入本地部署日志（全量脱敏防漏密钥）
dump_remote_diag() {
  local reason="${1:-部署失败}"
  note "开始拉取远端诊断日志（原因：${reason}）"
  local diag_out=""
  diag_out="$(ssh_exec bash -lc '
    echo "----- REMOTE /content/logs/serve.log (tail 30) -----"
    if [ -s /content/logs/serve.log ]; then
      tail -n 30 /content/logs/serve.log 2>/dev/null
    else
      echo "(serve.log 为空或不存在)"
    fi
    if [ -s /content/logs/compat_proxy.log ]; then
      echo "----- REMOTE /content/logs/compat_proxy.log (tail 15) -----"
      tail -n 15 /content/logs/compat_proxy.log 2>/dev/null
    fi
    echo "----- REMOTE /content/logs/frpc.log (tail 10) -----"
    if [ -s /content/logs/frpc.log ]; then
      tail -n 10 /content/logs/frpc.log 2>/dev/null
    else
      echo "(frpc.log 为空或不存在)"
    fi
    echo "----- REMOTE /content/logs/deploy-unified.log (tail 15) -----"
    if [ -s /content/logs/deploy-unified.log ]; then
      tail -n 15 /content/logs/deploy-unified.log 2>/dev/null
    else
      echo "(deploy-unified.log 为空或不存在)"
    fi
  ' 2>/dev/null || true)"
  if [ -n "$diag_out" ]; then
    python3 -c '
import re, sys
log_path, ts = sys.argv[1], sys.argv[2]
bearer_re = re.compile(r"\b(Bearer)\s+[^\s\"\x27,}]+", re.I)
hf_re = re.compile(r"hf_[A-Za-z0-9]{10,}")
secret_re = re.compile(
    r"([\"\x27]?(?:api[_-]?key|token|authorization|secret|password)[\"\x27]?(?:\s*[:=]\s*|\s+)[\"\x27]?)[^\s\"\x27,}]+",
    re.I,
)
with open(log_path, "a", encoding="utf-8") as fh:
    for line in sys.stdin.read().splitlines():
        safe = bearer_re.sub(r"\1 ***", line)
        safe = hf_re.sub("hf_***", safe)
        safe = secret_re.sub(r"\1***", safe)
        fh.write(f"{ts} [REMOTE-DIAG] {safe}\n")
' "$LOG" "$(stamp)" <<<"$diag_out" 2>/dev/null || true
  else
    note "未能通过 SSH 拉取到远端诊断日志（可能连接已断开）"
  fi
}

TMPD=""
REMOTE_HF_TOKEN_UPLOADED=0
REMOTE_DEPLOY_STARTED=0
cleanup() {
  if [ "$REMOTE_HF_TOKEN_UPLOADED" -eq 1 ] && [ "$REMOTE_DEPLOY_STARTED" -eq 0 ]; then
    ssh_exec 'rm -f /content/.hf-token /root/.config/colab-hf/token 2>/dev/null || true' >/dev/null 2>&1 || true
  fi
  if [ -n "${TMPD:-}" ] && [ -d "$TMPD" ]; then
    rm -rf "$TMPD"
  fi
  if [ -n "${NINFER_DEPLOY_SPEC:-}" ] && [ -f "${NINFER_DEPLOY_SPEC:-}" ]; then
    case "$(basename "$NINFER_DEPLOY_SPEC")" in
      deploy-spec-*.json) rm -f "$NINFER_DEPLOY_SPEC" ;;
    esac
  fi
}
trap 'exit 143' TERM
trap 'exit 130' INT
trap cleanup EXIT

if [ -f "$ENV_FILE" ]; then
  _SAVED_HOME="${HOME:-}"
  _SAVED_XDG_CONFIG="${XDG_CONFIG_HOME:-}"
  _SAVED_XDG_DATA="${XDG_DATA_HOME:-}"
  _SAVED_ACCT_ID="$ACCT_ID"
  _SAVED_PROJ_CACHE="${COLAB_API_PROJECT_CACHE:-}"
  _SAVED_DRIVE_MODELS_DIR="${DRIVE_MODELS_DIR:-}"
  set -a
  # shellcheck disable=SC1090
  . "$ENV_FILE"
  set +a
  [ -n "$_SAVED_HOME" ] && export HOME="$_SAVED_HOME"
  [ -n "$_SAVED_XDG_CONFIG" ] && export XDG_CONFIG_HOME="$_SAVED_XDG_CONFIG"
  [ -n "$_SAVED_XDG_DATA" ] && export XDG_DATA_HOME="$_SAVED_XDG_DATA"
  export COLAB_ACCOUNT_ID="$_SAVED_ACCT_ID"
  [ -n "$_SAVED_PROJ_CACHE" ] && export COLAB_API_PROJECT_CACHE="$_SAVED_PROJ_CACHE"
  [ -n "$_SAVED_DRIVE_MODELS_DIR" ] && export DRIVE_MODELS_DIR="$_SAVED_DRIVE_MODELS_DIR"
  if [ "$ACCT_ID" != "default" ]; then
    unset COLAB_API_PROJECT
  fi
fi

ACCESS_MODE="local_forward"
if [ -n "${VPS_HOST:-}" ] && [ -n "${FRP_TOKEN:-}" ] && [ -n "${LLM_SUBDOMAIN:-}" ]; then
  ACCESS_MODE="vps_frp"
fi
BASE_LOCAL_PORT="${LOCAL_FORWARD_PORT:-${COLAB_LOCAL_LLM_PORT:-18080}}"
if [ -n "${NINFER_LOCAL_FORWARD_PORT:-}" ] && [[ "${NINFER_LOCAL_FORWARD_PORT}" =~ ^[0-9]+$ ]]; then
  LOCAL_FORWARD_PORT="${NINFER_LOCAL_FORWARD_PORT}"
else
  LOCAL_FORWARD_PORT=$(( BASE_LOCAL_PORT + SLOT_ID - 1 ))
fi
LOCAL_FORWARD_BIND="${LOCAL_FORWARD_BIND:-127.0.0.1}"
if [ "$ACCT_ID" = "default" ]; then
  FWD_KEY="$SESSION"
else
  FWD_KEY="${ACCT_ID}--${SESSION}"
fi
LOCAL_FWD_PID="$PRIVATE_DIR/local-forward-${FWD_KEY}.pid"

if [ -z "${API_TOKEN:-}" ]; then
  LOCAL_TOK_FILE="$PRIVATE_DIR/credentials/local-api.token"
  mkdir -p "$(dirname "$LOCAL_TOK_FILE")"
  if [ ! -s "$LOCAL_TOK_FILE" ]; then
    python3 -c 'import secrets; print(secrets.token_urlsafe(32))' > "$LOCAL_TOK_FILE"
    chmod 600 "$LOCAL_TOK_FILE"
  fi
  API_TOKEN="$(cat "$LOCAL_TOK_FILE")"
  export API_TOKEN
fi

if ! colab sessions 2>/dev/null | grep -Fq "[$SESSION]"; then
  note "会话 $SESSION 不在线，先抢卡"
  exit 1
fi

TMPD="$(mktemp -d)"

# 1. 生成本次 deploy-spec.json（优先使用独立临时 NINFER_DEPLOY_SPEC，其次冻结的 active-deploy-plan.json）
SPEC_JSON="$TMPD/deploy-spec.json"
python3 - "$ROOT" "$GPU_ID" "$SPEC_JSON" "${NINFER_DEPLOY_SPEC:-}" "$PRIVATE_DIR" >>"$LOG" 2>&1 <<'PY'
import json
import os
import sys
from pathlib import Path

root = Path(sys.argv[1])
gpu_id = sys.argv[2]
out_path = Path(sys.argv[3])
explicit_env = sys.argv[4].strip() if len(sys.argv) > 4 else ""
private_dir = Path(sys.argv[5]) if (len(sys.argv) > 5 and sys.argv[5].strip()) else (root / "private")
sys.path.insert(0, str(root / "app"))
import model_catalog

COMPAT_PROXY_ENGINES = {"ninfer", "ninfer-all", "llama.cpp", "sd.cpp"}


def apply_compat_proxy(spec_obj: dict) -> dict:
    engine = str(spec_obj.get("engine") or "").strip()
    disable_proxy = str(os.environ.get("COLAB_DISABLE_COMPAT_PROXY", "")).strip() == "1"
    if engine in COMPAT_PROXY_ENGINES:
        if disable_proxy:
            spec_obj.pop("compat_proxy", None)
            spec_obj.pop("upstream_port", None)
        else:
            spec_obj["compat_proxy"] = True
            if spec_obj.get("upstream_port") is None:
                spec_obj["upstream_port"] = 18081
    return spec_obj


explicit_spec = Path(explicit_env) if explicit_env else (private_dir / "deploy-spec.json")
active_plan = private_dir / "active-deploy-plan.json"
config_file = private_dir / "console_config.json"

if explicit_spec.is_file():
    data = json.loads(explicit_spec.read_text(encoding="utf-8"))
    if data.get("gpu_id") == gpu_id:
        data = apply_compat_proxy(data)
        out_path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
        explicit_spec.unlink(missing_ok=True)
        print(f"使用指定 deploy-spec.json（{data.get('model_name')} / {data.get('engine')}）")
        sys.exit(0)

if active_plan.is_file():
    plan_cfg = json.loads(active_plan.read_text(encoding="utf-8"))
elif config_file.is_file():
    plan_cfg = json.loads(config_file.read_text(encoding="utf-8"))
else:
    plan_cfg = {}

spec = apply_compat_proxy(model_catalog.build_deploy_spec(gpu_id, plan_cfg))
out_path.write_text(json.dumps(spec, ensure_ascii=False, indent=2), encoding="utf-8")
print(f"已生成 deploy-spec.json：gpu={gpu_id} engine={spec['engine']} model={spec['model_name']}")
PY

stage_mark upload_config start "detail=渲染部署清单并上传脚本与短效凭据"
note "渲染并上传配置（会话 ${SESSION} · 机型 ${GPU_ID}）"
NINFER_SESSION="$SESSION" python3 "$ROOT/scripts/ninfer/render_unified_config.py" "$SPEC_JSON" "$TMPD" >>"$LOG" 2>&1 || {
  stage_mark upload_config fail "detail=统一配置渲染失败"
  note "统一配置渲染失败"; exit 1; }

colab upload -s "$SESSION" "$SPEC_JSON" /content/deploy-spec.json >>"$LOG" 2>&1
if [ -f "$TMPD/frpc.toml" ]; then
  colab upload -s "$SESSION" "$TMPD/frpc.toml" /content/frpc.toml >>"$LOG" 2>&1
else
  ssh_exec 'rm -f /content/frpc.toml' >>"$LOG" 2>&1 || true
fi
for cfg_name in ninfer.local.toml ninfer-a100.ini llama-server.json sd-server.json vllm-omni.json; do
  if [ -f "$TMPD/$cfg_name" ]; then
    colab upload -s "$SESSION" "$TMPD/$cfg_name" "/content/$cfg_name" >>"$LOG" 2>&1
  fi
done
HF_AUTH_REQUIRED="$(python3 - "$SPEC_JSON" <<'PY' 2>/dev/null || true
import json, sys
try:
    d = json.load(open(sys.argv[1], encoding="utf-8"))
    print("true" if d.get("hf_auth_required") else "false")
except Exception:
    print("false")
PY
)"
SPEC_ENGINE="$(python3 - "$SPEC_JSON" <<'PY' 2>/dev/null || true
import json, sys
try:
    d = json.load(open(sys.argv[1], encoding="utf-8"))
    print(str(d.get("engine") or "").strip())
except Exception:
    print("")
PY
)"
colab upload -s "$SESSION" "$ROOT/scripts/ninfer/supervise.py" /content/supervise.py >>"$LOG" 2>&1
colab upload -s "$SESSION" "$ROOT/scripts/ninfer/compat_proxy.py" /content/compat_proxy.py >>"$LOG" 2>&1
colab upload -s "$SESSION" "$ROOT/scripts/ninfer/restore_cache.py" /content/restore_cache.py >>"$LOG" 2>&1
colab upload -s "$SESSION" "$ROOT/scripts/ninfer/deploy-unified-remote.sh" /content/deploy-unified-remote.sh >>"$LOG" 2>&1

# 本地预解析短效 Google Drive API v3 清单与 access_token（零 rclone 入 Colab，防平台 18~60s 秒杀回收）
RCLONE_LOCAL="$PRIVATE_DIR/credentials/rclone.conf"
SPEC_DRIVE_DIR="$(python3 - "$SPEC_JSON" <<'PY' 2>/dev/null || true
import json, sys
try:
    d = json.load(open(sys.argv[1]))
    print(str(d.get("drive_models_dir") or "").strip())
except Exception:
    pass
PY
)"
EFFECTIVE_DRIVE_DIR="${DRIVE_MODELS_DIR:-${SPEC_DRIVE_DIR:-LLM_Models}}"
if [ -f "$RCLONE_LOCAL" ] && grep -Eq '^[[:space:]]*\[gdrive\][[:space:]]*$' "$RCLONE_LOCAL" 2>/dev/null; then
  DRIVE_API_TMP="$TMPD/drive-api.json"
  if DRIVE_MODELS_DIR="$EFFECTIVE_DRIVE_DIR" python3 "$ROOT/scripts/ninfer/prepare_drive_token.py" "$DRIVE_API_TMP" "$RCLONE_LOCAL" >>"$LOG" 2>&1 \
     && [ -s "$DRIVE_API_TMP" ] \
     && colab upload -s "$SESSION" "$DRIVE_API_TMP" /content/.drive-api.json >>"$LOG" 2>&1; then
    note "已直传短效云盘直连凭据到 /content/.drive-api.json（原生 HTTPS 直连 Drive API v3，零 rclone 秒启）"
  else
    note "警告：云盘直连凭据准备或上传失败，将尝试原生 Drive 或 Hugging Face 公开源"
  fi
fi

bash "$ROOT/scripts/ninfer/mount-drive.sh" "$SESSION" || note "Drive 挂载未确认，将使用云盘直连 API 或 Hugging Face 公开源"

DEPLOY_ID="deploy-$(date +%s)-$$"
if ssh_exec bash -lc "pgrep -f '[p]ython3 /content/supervise\.py' >/dev/null 2>&1" >/dev/null 2>&1; then
  note "清理远端驻留在 Jupyter 内核中的旧守护（批次 ${DEPLOY_ID}）"
  colab restart-kernel -s "$SESSION" >>"$LOG" 2>&1 || true
fi

# 仅在全部脚本上传和内核重启完成后、紧邻启动远端部署前透传临时 HF_TOKEN，最大限度缩小远端残留窗口
if [ "$HF_AUTH_REQUIRED" = "true" ] && [ -n "${HF_TOKEN:-}" ]; then
  HF_TOKEN_TMP="$TMPD/hf-token"
  printf '%s\n' "$HF_TOKEN" > "$HF_TOKEN_TMP"
  chmod 600 "$HF_TOKEN_TMP"
  if colab upload -s "$SESSION" "$HF_TOKEN_TMP" /content/.hf-token >>"$LOG" 2>&1; then
    REMOTE_HF_TOKEN_UPLOADED=1
    ssh_exec 'chmod 600 /content/.hf-token 2>/dev/null || true' >>"$LOG" 2>&1 || true
    note "已安全透传临时 HF 访问凭据到 /content/.hf-token（权限 600，权重拉取完成后立即销毁）"
  else
    note "警告：临时 HF 访问凭据上传失败，受限模型可能无法下载"
  fi
  rm -f "$HF_TOKEN_TMP"
else
  ssh_exec 'rm -f /content/.hf-token /root/.config/colab-hf/token' >>"$LOG" 2>&1 || true
fi

stage_mark upload_config done "detail=配置脚本与短效凭据上传完成"
note "启动远程部署（后台，批次 ${DEPLOY_ID}）"
ssh_exec bash -lc "
  rm -f /content/.rclone.conf /root/.config/rclone/rclone.conf /content/logs/deploy-stages.log 2>/dev/null || true
  chmod 600 /content/frpc.toml /content/ninfer.local.toml /content/ninfer-a100.ini /content/llama-server.json /content/sd-server.json /content/vllm-omni.json /content/.drive-api.json /content/.hf-token 2>/dev/null || true
  chmod +x /content/deploy-unified-remote.sh
  mkdir -p /content/logs
  # 使用字符类正则防止 pkill -f 误杀自身 bash -lc；等待旧服务彻底退出后再启动新批次
  pkill -f '^[b]ash /content/deploy-unified-remote\.sh' 2>/dev/null || true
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
    [ \"\$_i\" -eq 8 ] && { pkill -9 -x ninfer-serve 2>/dev/null || true; pkill -9 -x llama-server 2>/dev/null || true; pkill -9 -x sd-server 2>/dev/null || true; pkill -9 -f '/content/vllm-omni-venv/bin/[v]llm' 2>/dev/null || true; pkill -9 -x vllm 2>/dev/null || true; pkill -9 -f '[p]ython3 /content/compat_proxy\.py' 2>/dev/null || true; pkill -9 -x frpc 2>/dev/null || true; }
    sleep 1
  done
  printf 'STARTING:%s\n' '${DEPLOY_ID}' > /content/logs/deploy-unified.state
  NINFER_DEPLOY_ID='${DEPLOY_ID}' setsid nohup bash /content/deploy-unified-remote.sh >/content/logs/deploy-unified.log 2>&1 </dev/null &
  echo 'started ${DEPLOY_ID}'
" >>"$LOG" 2>&1
REMOTE_DEPLOY_STARTED=1

note "等待部署完成（Drive 缓存恢复视体积约 2~10 分钟，30GB+ 模型约 7~10 分钟；首次 HF 下载视网络而定）"
DEPLOY_POLL_INTERVAL="${DEPLOY_POLL_INTERVAL:-30}"
[[ "$DEPLOY_POLL_INTERVAL" =~ ^[0-9]+$ ]] || DEPLOY_POLL_INTERVAL=30
DEPLOY_CRASH_STREAK_LIMIT="${DEPLOY_CRASH_STREAK_LIMIT:-6}"
[[ "$DEPLOY_CRASH_STREAK_LIMIT" =~ ^[1-9][0-9]*$ ]] || DEPLOY_CRASH_STREAK_LIMIT=6
DEPLOY_HEALTH_HTTP_ERROR_STREAK_LIMIT="${DEPLOY_HEALTH_HTTP_ERROR_STREAK_LIMIT:-6}"
[[ "$DEPLOY_HEALTH_HTTP_ERROR_STREAK_LIMIT" =~ ^[1-9][0-9]*$ ]] || DEPLOY_HEALTH_HTTP_ERROR_STREAK_LIMIT=6
DEPLOY_SD_SMOKE_CHECK="${DEPLOY_SD_SMOKE_CHECK:-1}"
DEPLOY_SD_SMOKE_TIMEOUT_SEC="${DEPLOY_SD_SMOKE_TIMEOUT_SEC:-240}"
[[ "$DEPLOY_SD_SMOKE_TIMEOUT_SEC" =~ ^[1-9][0-9]*$ ]] || DEPLOY_SD_SMOKE_TIMEOUT_SEC=240
deadline=$(( $(date +%s) + ${DEPLOY_TIMEOUT_SECONDS:-3600} ))
offline_streak=0
serve_crash_streak=0
health_http_err_streak=0
prev_total_restarts=-1
sd_smoke_passed=0
while [ "$(date +%s)" -lt "$deadline" ]; do
  [ "$DEPLOY_POLL_INTERVAL" -gt 0 ] && sleep "$DEPLOY_POLL_INTERVAL"
  # 单回合普通 SSH 一次性拿回 state / alive / health / health_code / tail，绝不使用 --force 踢断其他会话
  probe_out=""
  probe_rc=0
  probe_out="$(ssh_exec bash -lc "
    st=\"\$(head -n 1 /content/logs/deploy-unified.state 2>/dev/null || true)\"
    alive=0
    if pgrep -f '^[b]ash /content/deploy-unified-remote\\.sh' >/dev/null 2>&1 || [ \"\$st\" = 'SUPERVISING:${DEPLOY_ID}' ]; then
      alive=1
    fi
    hlth=0
    hcode='000'
    if [ \"\$st\" = 'SUPERVISING:${DEPLOY_ID}' ]; then
      hcode=\"\$(curl -s -o /dev/null -w '%{http_code}' -m 5 http://127.0.0.1:18080/health 2>/dev/null || true)\"
      [ -n \"\$hcode\" ] || hcode='000'
      case \"\$hcode\" in
        2[0-9][0-9]) hlth=1 ;;
      esac
    fi
    restarts=\"\$(cat /content/logs/serve.restarts 2>/dev/null | tr -dc '0-9' || true)\"
    [ -n \"\$restarts\" ] || restarts=0
    proxy_restarts=\"\$(cat /content/logs/compat_proxy.restarts 2>/dev/null | tr -dc '0-9' || true)\"
    [ -n \"\$proxy_restarts\" ] || proxy_restarts=0
    printf '__STATE__=%s\n__ALIVE__=%s\n__HEALTH__=%s\n__HEALTH_CODE__=%s\n__SERVE_RESTARTS__=%s\n__PROXY_RESTARTS__=%s\n__STAGES_START__\n' \"\$st\" \"\$alive\" \"\$hlth\" \"\$hcode\" \"\$restarts\" \"\$proxy_restarts\"
    cat /content/logs/deploy-stages.log 2>/dev/null || true
    printf '__TAIL_START__\n'
    tail -n 5 /content/logs/deploy-unified.log 2>/dev/null || true
  " 2>/dev/null)" || probe_rc=$?

  state_line=""
  remote_alive="1"
  remote_health="0"
  remote_health_code="000"
  remote_restarts="0"
  remote_proxy_restarts="0"
  tail_out=""
  if [ "$probe_rc" -eq 0 ] && [ -n "$probe_out" ]; then
    state_line="$(printf '%s\n' "$probe_out" | sed -n 's/^__STATE__=//p' | head -n 1)"
    remote_alive="$(printf '%s\n' "$probe_out" | sed -n 's/^__ALIVE__=//p' | head -n 1)"
    remote_health="$(printf '%s\n' "$probe_out" | sed -n 's/^__HEALTH__=//p' | head -n 1)"
    remote_health_code="$(printf '%s\n' "$probe_out" | sed -n 's/^__HEALTH_CODE__=//p' | head -n 1)"
    [[ "$remote_health_code" =~ ^[0-9]{3}$ ]] || remote_health_code="000"
    remote_restarts="$(printf '%s\n' "$probe_out" | sed -n 's/^__SERVE_RESTARTS__=//p' | head -n 1)"
    [[ "$remote_restarts" =~ ^[0-9]+$ ]] || remote_restarts=0
    remote_proxy_restarts="$(printf '%s\n' "$probe_out" | sed -n 's/^__PROXY_RESTARTS__=//p' | head -n 1)"
    [[ "$remote_proxy_restarts" =~ ^[0-9]+$ ]] || remote_proxy_restarts=0
    remote_stages_out="$(printf '%s\n' "$probe_out" | sed -n '/^__STAGES_START__$/,/^__TAIL_START__$/p' | sed '1d;$d')"
    if [ -n "$remote_stages_out" ]; then
      while IFS= read -r st_ln; do
        [ -n "$st_ln" ] || continue
        grep -Fqx "$st_ln" "$LOG" 2>/dev/null || printf '%s\n' "$st_ln" >>"$LOG"
      done <<< "$remote_stages_out"
    fi
    tail_out="$(printf '%s\n' "$probe_out" | sed -n '/^__TAIL_START__$/,$p' | tail -n +2)"
    offline_streak=0
  else
    # SSH 异常时立刻只读核验云端会话是否已被回收；连续 2 次确认 OFFLINE 立刻以 42 退出回退重抢
    sess_state="$(python3 "$ROOT/scripts/ninfer/colab_state.py" session "$SESSION" 2>>"$LOG" || echo UNKNOWN)"
    if [ "$sess_state" = "OFFLINE" ]; then
      offline_streak=$((offline_streak + 1))
      note "部署轮询检测会话 $SESSION 离线（连续第 ${offline_streak}/2 次确认）"
      if [ "$offline_streak" -ge 2 ]; then
        note "检测到部署途中会话 $SESSION 已被平台回收（OFFLINE），中止等待并交由调度器自动回退"
        exit 42
      fi
      continue
    fi
    offline_streak=0
  fi

  health_tag=""
  if [ "$state_line" = "SUPERVISING:${DEPLOY_ID}" ] && [ "$remote_health" != "1" ] && [ "$remote_health_code" != "000" ]; then
    health_tag=" health=${remote_health_code}"
  fi
  printf '%s [%s%s] %s\n' "$(stamp)" "${state_line:-PENDING}" "$health_tag" "$(python3 -c 'import re, sys; s = sys.stdin.read().replace("\n"," "); s = re.sub(r"hf_[A-Za-z0-9]{10,}", "hf_***", s); s = re.sub(r"\b(Bearer)\s+[^\s\"\x27,}]+", r"\1 ***", s, flags=re.I); s = re.sub(r"([\"\x27]?(?:api[_-]?key|token|authorization|secret|password)[\"\x27]?(?:\s*[:=]\s*|\s+)[\"\x27]?)[^\s\"\x27,}]+", r"\1***", s, flags=re.I); print(s[:220], end="")' <<<"$tail_out" 2>/dev/null || true)" >>"$LOG"

  case "$state_line" in
    "FAILED:${DEPLOY_ID}:"*)
      note "远程部署失败（${state_line#FAILED:${DEPLOY_ID}:}），见远端日志"
      dump_remote_diag "${state_line#FAILED:${DEPLOY_ID}:}"
      exit 1
      ;;
    "SUPERVISING:${DEPLOY_ID}")
      if [ "$remote_health" = "1" ]; then
        serve_crash_streak=0
        health_http_err_streak=0
        prev_total_restarts=-1
        if [ "$SPEC_ENGINE" = "sd.cpp" ] && [ "$DEPLOY_SD_SMOKE_CHECK" != "0" ] && [ "$sd_smoke_passed" -eq 0 ]; then
          note "执行 sd.cpp 上线前轻量真推理冒烟预热（128x128 · 1 步，验组件齐备并预热权重进内存）"
          smoke_py="$(cat <<'PY'
import json
import re
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

timeout = max(15, int(sys.argv[1]))
key = ""
kf = Path("/content/.sd-api-key")
if kf.is_file() and not kf.is_symlink():
    key = (kf.read_text(encoding="utf-8", errors="ignore").splitlines() or [""])[0].strip()
if not key:
    cf = Path("/content/sd-server.json")
    if cf.is_file() and not cf.is_symlink():
        try:
            key = str(json.loads(cf.read_text(encoding="utf-8")).get("api_key") or "").strip()
        except (OSError, ValueError, TypeError):
            key = ""

def redact(s):
    text = str(s or "").replace("\r", " ").replace("\n", " ")
    text = re.sub(r"hf_[A-Za-z0-9]{10,}", "hf_***", text)
    text = re.sub(r"\b(Bearer)\s+[^\s\"',}]+", r"\1 ***", text, flags=re.I)
    text = re.sub(
        r"([\"']?(?:api[_-]?key|token|authorization|secret|password)[\"']?(?:\s*[:=]\s*|\s+)[\"']?)[^\s\"',}]+",
        r"\1***",
        text,
        flags=re.I,
    )
    return text[:220]

headers = {"Content-Type": "application/json"}
if key:
    headers["Authorization"] = f"Bearer {key}"
payload = json.dumps({"prompt": "ok", "size": "128x128", "steps": 1, "n": 1}).encode("utf-8")
url = "http://127.0.0.1:18080/v1/images/generations"

last_line = "SMOKE_FAIL code=000 detail=unknown"
for attempt in range(3):
    req = urllib.request.Request(url, data=payload, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            body = r.read(65536)
            if 200 <= r.status < 300:
                print(f"SMOKE_OK code={r.status} bytes={len(body)}")
                raise SystemExit(0)
            body_text = body.decode("utf-8", errors="ignore")
            last_line = f"SMOKE_FAIL code={r.status} detail={redact(body_text)}"
            if r.status in (502, 503, 504) and attempt < 2:
                time.sleep(5)
                continue
            print(last_line)
            raise SystemExit(1)
    except urllib.error.HTTPError as e:
        raw = ""
        try:
            raw = e.read(1024).decode("utf-8", errors="ignore")
        except OSError:
            pass
        last_line = f"SMOKE_FAIL code={e.code} detail={redact(raw)}"
        if e.code in (502, 503, 504) and attempt < 2:
            time.sleep(5)
            continue
        print(last_line)
        raise SystemExit(1)
    except Exception as e:
        last_line = f"SMOKE_FAIL code=000 detail={redact(e)}"
        if attempt < 2:
            time.sleep(5)
            continue
        print(last_line)
        raise SystemExit(1)
print(last_line)
raise SystemExit(1)
PY
)"
          smoke_b64="$(printf '%s' "$smoke_py" | base64 | tr -d '\r\n')"
          smoke_out=""
          smoke_rc=0
          for _smoke_try in 1 2; do
            smoke_rc=0
            smoke_out="$(ssh_exec bash -lc "printf '%s' '${smoke_b64}' | base64 -d | python3 - '${DEPLOY_SD_SMOKE_TIMEOUT_SEC}'" 2>/dev/null)" || smoke_rc=$?
            if [ "$smoke_rc" -eq 0 ] && printf '%s' "$smoke_out" | grep -q '^SMOKE_OK'; then
              break
            fi
            if printf '%s' "$smoke_out" | grep -q '^SMOKE_FAIL'; then
              break
            fi
            if [ "$_smoke_try" -eq 1 ]; then
              sleep 3
            fi
          done
          if [ "$smoke_rc" -eq 0 ] && printf '%s' "$smoke_out" | grep -q '^SMOKE_OK'; then
            sd_smoke_passed=1
            note "sd.cpp 轻量真推理冒烟预热通过（${smoke_out}）"
          else
            note "sd.cpp 上线前轻量真推理冒烟失败（${smoke_out:-rc=${smoke_rc}}），已拦截假上线并拉取远端诊断"
            dump_remote_diag "sd.cpp 真推理冒烟失败：${smoke_out:-rc=${smoke_rc}}"
            exit 1
          fi
        fi
        if [ "$ACCESS_MODE" = "vps_frp" ]; then
          note "新批次后端已就绪（${DEPLOY_ID}），验证本节点 frpc 与公网健康"
          frpc_ok=0
          if ssh_exec bash -lc 'pgrep -x frpc >/dev/null 2>&1 && ! tail -n 5 /content/logs/frpc.log 2>/dev/null | grep -qiE "start error|login to server failed|port already used"' >/dev/null 2>&1; then
            frpc_ok=1
          fi
          if [ "$frpc_ok" -eq 1 ] && curl -sf -m 20 "https://${LLM_SUBDOMAIN}/health" >/dev/null 2>&1; then
            stage_mark service_ready done "detail=公网健康检查 200 通过"
            note "统一部署完成，公网健康检查通过（会话 $SESSION · ${DEPLOY_ID}）"
            exit 0
          fi
        else
          note "新批次后端已就绪（${DEPLOY_ID}），启动本机 SSH 端口转发 127.0.0.1:${LOCAL_FORWARD_PORT}"
          if [ -f "$LOCAL_FWD_PID" ]; then
            old_fwd="$(cat "$LOCAL_FWD_PID" 2>/dev/null || true)"
            [ -n "$old_fwd" ] && kill "$old_fwd" 2>/dev/null || true
            rm -f "$LOCAL_FWD_PID"
          fi
          fwd_ssh_id="$(resolve_colab_ssh_identity)"
          fwd_ssh_args=()
          fwd_proxy_cmd="colab ssh --proxy-mode -s ${SESSION}"
          if [ -n "$fwd_ssh_id" ]; then
            fwd_ssh_args=(-i "$fwd_ssh_id" -o IdentitiesOnly=yes)
            fwd_proxy_cmd="colab ssh --proxy-mode --identity $(quote_ssh_proxy_arg "$fwd_ssh_id") -s ${SESSION}"
          fi
          nohup ssh -N \
            ${fwd_ssh_args[@]+"${fwd_ssh_args[@]}"} \
            -o StrictHostKeyChecking=no \
            -o UserKnownHostsFile=/dev/null \
            -o ExitOnForwardFailure=yes \
            -o ServerAliveInterval=30 \
            -o ServerAliveCountMax=3 \
            -o "ProxyCommand=${fwd_proxy_cmd}" \
            -L "${LOCAL_FORWARD_BIND}:${LOCAL_FORWARD_PORT}:127.0.0.1:18080" \
            root@colab >>"$LOG" 2>&1 </dev/null &
          fwd_pid="$!"
          echo "$fwd_pid" > "$LOCAL_FWD_PID"
          for _wait_i in $(seq 1 15); do
            if ! kill -0 "$fwd_pid" 2>/dev/null; then
              break
            fi
            if curl -sf -m 3 "http://127.0.0.1:${LOCAL_FORWARD_PORT}/health" >/dev/null 2>&1; then
              stage_mark service_ready done "detail=本机转发健康检查 200 通过"
              note "统一部署完成，本机直连转发健康检查通过（http://127.0.0.1:${LOCAL_FORWARD_PORT}/v1 · ${DEPLOY_ID}）"
              exit 0
            fi
            sleep 1
          done
        fi
      else
        total_remote_restarts=$((remote_restarts + remote_proxy_restarts))
        if [ "$total_remote_restarts" -ge "$DEPLOY_CRASH_STREAK_LIMIT" ]; then
          if [ "$remote_proxy_restarts" -gt 0 ]; then
            note "检测到推理服务或兼容代理累计崩溃重启 ${total_remote_restarts} 次（serve=${remote_restarts}, proxy=${remote_proxy_restarts}，阈值 ${DEPLOY_CRASH_STREAK_LIMIT}）且仍未就绪，提前中止本轮等待并拉取远端报错日志"
            dump_remote_diag "服务或代理累计崩溃重启 ${total_remote_restarts} 次（serve=${remote_restarts}, proxy=${remote_proxy_restarts}）"
          else
            note "检测到推理服务累计崩溃重启 ${remote_restarts} 次（阈值 ${DEPLOY_CRASH_STREAK_LIMIT}）且仍未就绪，提前中止本轮等待并拉取远端报错日志"
            dump_remote_diag "serve 累计崩溃重启 ${remote_restarts} 次"
          fi
          stage_mark service_ready fail "detail=推理服务或代理累计崩溃重启 ${total_remote_restarts} 次"
          exit 1
        elif printf '%s' "$tail_out" | grep -qE 'serve False|serve exited rc=|compat_proxy False|compat_proxy exited rc='; then
          serve_crash_streak=$((serve_crash_streak + 1))
          if [ "$serve_crash_streak" -ge "$DEPLOY_CRASH_STREAK_LIMIT" ]; then
            note "检测到推理服务或兼容代理持续崩溃重启（连续 ${serve_crash_streak} 次轮询异常），提前中止本轮等待并拉取远端报错日志"
            dump_remote_diag "服务或代理连续崩溃（${serve_crash_streak} 次）"
            stage_mark service_ready fail "detail=服务持续崩溃重启（连续 ${serve_crash_streak} 次）"
            exit 1
          fi
        else
          serve_crash_streak=0
        fi
        # 服务稳定存活（本轮未新增重启），但 /health 持续返回 401/404（典型引擎端点/鉴权不兼容），提前止损避免空等 1 小时烧 CU
        if { [ "$prev_total_restarts" -lt 0 ] || [ "$total_remote_restarts" -eq "$prev_total_restarts" ]; } \
           && { [ "$remote_health_code" = "401" ] || [ "$remote_health_code" = "404" ]; }; then
          health_http_err_streak=$((health_http_err_streak + 1))
          if [ "$health_http_err_streak" -ge "$DEPLOY_HEALTH_HTTP_ERROR_STREAK_LIMIT" ]; then
            note "检测到服务进程存活但本地 /health 连续 ${health_http_err_streak} 次返回 HTTP ${remote_health_code}（疑似引擎健康检查或鉴权协议不兼容），提前中止本轮等待并拉取远端诊断"
            dump_remote_diag "本地 /health 持续返回 HTTP ${remote_health_code}（连续 ${health_http_err_streak} 次）"
            stage_mark service_ready fail "detail=本地 /health 连续返回 HTTP ${remote_health_code}"
            exit 1
          fi
        else
          health_http_err_streak=0
        fi
        prev_total_restarts="$total_remote_restarts"
      fi
      ;;
    "STARTING:${DEPLOY_ID}"|"RUNNING:${DEPLOY_ID}")
      if [ "$remote_alive" != "1" ]; then
        note "远程部署进程已意外退出（批次 ${DEPLOY_ID}），请查看 /content/logs/deploy-unified.log"
        dump_remote_diag "远程部署进程意外退出"
        exit 1
      fi
      ;;
    STARTING:deploy-*|RUNNING:deploy-*|SUPERVISING:deploy-*|FAILED:deploy-*)
      note "检测到已被新批次接管（当前状态 ${state_line}），结束旧批次 ${DEPLOY_ID} 轮询"
      exit 0
      ;;
  esac
done

stage_mark service_ready fail "detail=等待服务健康探活超时"
note "等待服务超时，检查 $LOG 与 /content/logs/deploy-unified.log"
dump_remote_diag "等待服务超时"
exit 1
