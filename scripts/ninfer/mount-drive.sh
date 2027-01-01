#!/bin/bash
# Run only for an existing session. Keep interactive prompts out of deployment logs.
set -uo pipefail
session="${1:?missing Colab session}"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)" || exit 1
case "$(python3 "$here/colab_state.py" session "$session")" in
  ONLINE) ;;
  OFFLINE)
    echo "未找到活动会话 ${session}。请先用 colab sessions 查看在线会话，确认名称后再挂载。" >&2
    exit 2 ;;
  *)
    echo "会话 $session 状态未知，已跳过挂载。请核对 colab sessions 和 colab usage。" >&2
    exit 3 ;;
esac
drive_ready() {
  local ssh_id="${COLAB_SSH_IDENTITY:-}"
  if [ -z "$ssh_id" ] && [ -n "${COLAB_ACCOUNT_ID:-}" ] && [ "${COLAB_ACCOUNT_ID}" != "default" ] && [ -n "${HOME:-}" ]; then
    ssh_id="${HOME}/.ssh/id_ed25519"
  fi
  local id_args=()
  if [ -n "$ssh_id" ] && [ -f "$ssh_id" ] && [ -f "${ssh_id}.pub" ]; then
    id_args=(--identity "$ssh_id")
  fi
  colab ssh ${id_args[@]+"${id_args[@]}"} -s "$session" -- 'mountpoint -q /content/drive && test -d /content/drive/MyDrive' >/dev/null 2>&1
}
if drive_ready; then exit 0; fi

RCLONE_CONF="$here/../../private/credentials/rclone.conf"
has_valid_rclone() {
  [ -f "$RCLONE_CONF" ] && grep -Eq '^[[:space:]]*\[gdrive\][[:space:]]*$' "$RCLONE_CONF" 2>/dev/null
}

# 无头非交互环境（如 Docker 容器后台）若本地已有有效 [gdrive] 凭据，
# 直接跳过必然超时 90s 的交互式 colab drivemount，交由 deploy-unified.sh 使用短效 Drive API v3 原生 HTTPS 直连
# （严禁向 Colab 上传 rclone.conf 或在远端运行 rclone，否则会触发平台秒杀回收）
if [ ! -t 0 ] || [ ! -t 1 ]; then
  if has_valid_rclone; then
    exit 0
  fi
fi

# 优先尝试静默挂载或交互挂载
if [ -t 0 ] && [ -t 1 ]; then
  colab drivemount -s "$session" || true
else
  python3 - "$session" <<'PY' || true
import subprocess, sys
try:
    subprocess.run(['colab', 'drivemount', '-s', sys.argv[1]], check=True, timeout=90,
                   stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
except (OSError, subprocess.SubprocessError):
    sys.exit(1)
PY
fi

drive_ready
