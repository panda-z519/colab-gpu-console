#!/usr/bin/env bash
# 本地宿主机隔离测试启动脚本（严格隔离端口与数据目录，禁用热更新，严禁触碰正式环境）
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PROD_PRIVATE_DIR="$ROOT/private"

# 1) 读取隔离端口与目录配置：
#    优先使用 COLAB_DEV_*；若未设置但外部传入了 COLAB_CONSOLE_PORT / COLAB_LOCAL_LLM_PORT / COLAB_PRIVATE_DIR，
#    则接管并交给下方护栏校验，避免误传正式配置被悄悄放行或覆盖。
CONSOLE_HOST="${COLAB_DEV_CONSOLE_HOST:-127.0.0.1}"
CONSOLE_PORT="${COLAB_DEV_CONSOLE_PORT:-${COLAB_CONSOLE_PORT:-18889}}"
LLM_PORT="${COLAB_DEV_LLM_PORT:-${COLAB_LOCAL_LLM_PORT:-18081}}"
FORWARD_BIND="${COLAB_DEV_FORWARD_BIND:-127.0.0.1}"
PRIVATE_DIR_RAW="${COLAB_DEV_PRIVATE_DIR:-${COLAB_PRIVATE_DIR:-$ROOT/private-dev}}"

# 2) 解析命令行参数
ACTION="start"
DAEMON=0
CHECK_ONLY=0

usage() {
  cat <<'EOF'
用法：bash scripts/dev-local.sh [命令] [选项]

命令：
  start          启动本地隔离测试控制台（默认前台运行）
  status         查看测试控制台 PID 与健康状态
  stop           仅停止 PID 文件记录的测试控制台进程
  clean          先停止测试控制台，再清理隔离测试数据目录（严禁清理正式 private/）

选项：
  --daemon       与 start 搭配，后台启动并写入 PID/日志到隔离目录
  --check        仅执行护栏与端口占用预检，不拉起服务
  --stop         等价于 stop
  --clean        等价于 clean
  -h, --help     显示本帮助信息

环境变量（可选）：
  COLAB_DEV_CONSOLE_PORT   测试控制台端口（默认 18889，禁止 18888/18080）
  COLAB_DEV_LLM_PORT       测试网关端口（默认 18081，禁止 18080/18888）
  COLAB_DEV_PRIVATE_DIR    测试私有目录（默认 ./private-dev，禁止指向正式 private/）
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    start|status|stop|clean)
      ACTION="$1"
      shift
      ;;
    --daemon)
      DAEMON=1
      shift
      ;;
    --check|check)
      CHECK_ONLY=1
      shift
      ;;
    --stop)
      ACTION="stop"
      shift
      ;;
    --clean)
      ACTION="clean"
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "[dev-local] 错误：不支持的参数：$1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

die() {
  echo "[dev-local] 错误：$*" >&2
  exit 1
}

if ! command -v python3 >/dev/null 2>&1; then
  die "未找到 python3，无法执行本地隔离预检与启动"
fi

# 3) 校验端口号合法性与正式端口防误触护栏（S19）
validate_port() {
  local name="$1"
  local value="$2"
  if [[ ! "$value" =~ ^[0-9]+$ ]]; then
    die "${name} 必须是合法整数端口，当前值：${value}"
  fi
  if (( value < 1 || value > 65535 )); then
    die "${name} 超出合法端口范围 (1-65535)，当前值：${value}"
  fi
}

validate_ports_guard() {
  validate_port "控制台端口 (COLAB_CONSOLE_PORT)" "$CONSOLE_PORT"
  validate_port "统一网关端口 (COLAB_LOCAL_LLM_PORT)" "$LLM_PORT"

  if (( CONSOLE_PORT == 18888 || CONSOLE_PORT == 18080 )); then
    die "禁止在本地测试模式使用正式端口 ${CONSOLE_PORT}（控制台默认应为 18889）"
  fi
  if (( LLM_PORT == 18080 || LLM_PORT == 18888 )); then
    die "禁止在本地测试模式使用正式端口 ${LLM_PORT}（网关默认应为 18081）"
  fi
  if (( CONSOLE_PORT == LLM_PORT )); then
    die "控制台端口 (${CONSOLE_PORT}) 与统一网关端口 (${LLM_PORT}) 不能相同"
  fi
}

# 4) 解析并校验隔离数据目录真实路径（禁止指向正式 private/、仓根目录、系统根目录或用户主目录）
resolve_and_validate_private_dir() {
  local resolved
  resolved="$(python3 -B - "$ROOT" "$PROD_PRIVATE_DIR" "$PRIVATE_DIR_RAW" <<'PY'
import os
import sys

root = os.path.realpath(sys.argv[1])
prod_private = os.path.realpath(sys.argv[2])
raw = sys.argv[3].strip()

if not raw:
    print("ERR:COLAB_PRIVATE_DIR 不能为空", file=sys.stderr)
    sys.exit(1)

candidate = raw if os.path.isabs(raw) else os.path.join(root, raw)
real_candidate = os.path.realpath(candidate)
home = os.path.realpath(os.path.expanduser("~"))

if (
    real_candidate == prod_private
    or real_candidate.startswith(prod_private + os.sep)
    or prod_private.startswith(real_candidate + os.sep)
):
    print(
        f"ERR:禁止将测试数据目录指向或覆盖正式目录 {prod_private}（当前解析结果：{real_candidate}）",
        file=sys.stderr,
    )
    sys.exit(1)

protected_system_dirs = {
    os.sep,
    os.path.realpath("/tmp"),
    os.path.realpath("/var"),
    os.path.realpath("/etc"),
    os.path.realpath("/Users") if os.path.exists("/Users") else "/Users",
    os.path.realpath("/private") if os.path.exists("/private") else "/private",
}
if (
    real_candidate in (root, home)
    or real_candidate in protected_system_dirs
    or root.startswith(real_candidate + os.sep)
    or home.startswith(real_candidate + os.sep)
):
    print(
        f"ERR:测试数据目录不安全（禁止指向仓库根目录、仓库祖先目录、系统目录或用户主目录：{real_candidate}）",
        file=sys.stderr,
    )
    sys.exit(1)

protected_repo_subdirs = {
    os.path.realpath(os.path.join(root, sub))
    for sub in (".git", ".github", "app", "web", "scripts", "tests", "openspec", "docs")
}
if any(
    real_candidate == sub or real_candidate.startswith(sub + os.sep)
    for sub in protected_repo_subdirs
):
    print(
        f"ERR:测试数据目录不安全（禁止指向仓库代码或元数据子目录：{real_candidate}）",
        file=sys.stderr,
    )
    sys.exit(1)

print(real_candidate)
PY
  )" || exit 1

  PRIVATE_DIR="$resolved"
}

# 5) 探测端口占用情况（使用 Python socket，不静默杀掉任何已有进程）
check_port_available() {
  local label="$1"
  local host="$2"
  local port="$3"

  python3 -B - "$label" "$host" "$port" <<'PY'
import socket
import sys

label = sys.argv[1]
host = sys.argv[2]
port = int(sys.argv[3])

bind_host = host if host and host != "localhost" else "127.0.0.1"
bind_targets = [bind_host]
if "0.0.0.0" not in bind_targets:
    bind_targets.append("0.0.0.0")

# 1) 优先做无副作用的严格 bind 检测（不设 SO_REUSEADDR，按地址族兼容 IPv4 与 IPv6）
is_ipv6_host = ":" in host
if is_ipv6_host:
    if not socket.has_ipv6:
        print(
            f"[dev-local] 错误：指定了 IPv6 地址 {host}，但当前环境不支持 IPv6",
            file=sys.stderr,
        )
        sys.exit(1)
    s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    try:
        s.bind((host, port))
    except OSError as exc:
        print(
            f"[dev-local] 错误：{label}端口 [{host}]:{port} 已被占用或无法绑定（{exc}），已中止启动（不会终止现有进程）",
            file=sys.stderr,
        )
        sys.exit(1)
    finally:
        s.close()
else:
    for h in bind_targets:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            s.bind((h, port))
        except OSError as exc:
            print(
                f"[dev-local] 错误：{label}端口 {h}:{port} 已被占用或无法绑定（{exc}），已中止启动（不会终止现有进程）",
                file=sys.stderr,
            )
            sys.exit(1)
        finally:
            s.close()

# 2) 兜底检测 IPv4 与 IPv6 (::1) 回环监听，避免 localhost 解析到 ::1 时静默冲突
probe_v4 = ["127.0.0.1"]
if not is_ipv6_host and host not in ("", "0.0.0.0", "127.0.0.1", "localhost"):
    probe_v4.append(host)

for h in probe_v4:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(0.5)
    try:
        if s.connect_ex((h, port)) == 0:
            print(
                f"[dev-local] 错误：{label}端口 {h}:{port} 已被占用，已中止启动（不会终止现有进程）",
                file=sys.stderr,
            )
            sys.exit(1)
    finally:
        s.close()

if socket.has_ipv6 and host in ("", "0.0.0.0", "127.0.0.1", "localhost", "::1", "::"):
    s6 = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    s6.settimeout(0.5)
    try:
        if s6.connect_ex(("::1", port)) == 0:
            print(
                f"[dev-local] 错误：{label}端口 [::1]:{port} 已被占用，已中止启动（不会终止现有进程）",
                file=sys.stderr,
            )
            sys.exit(1)
    except OSError:
        pass
    finally:
        s6.close()
PY
}

# 始终先执行端口和目录安全护栏
validate_ports_guard
resolve_and_validate_private_dir

PID_FILE="$PRIVATE_DIR/dev-console.pid"
MARKER_FILE="$PRIVATE_DIR/.colab-dev-local-marker"
LOG_DIR="$PRIVATE_DIR/logs"
LOG_FILE="$LOG_DIR/dev-console.log"
CRED_DIR="$PRIVATE_DIR/credentials"

is_pid_running() {
  local pid="$1"
  [[ "$pid" =~ ^[0-9]+$ ]] && kill -0 "$pid" 2>/dev/null
}

read_pid_file() {
  if [[ -f "$PID_FILE" ]]; then
    tr -d '[:space:]' <"$PID_FILE" || true
  fi
}

format_http_host() {
  local h="$1"
  if [[ "$h" == *:* && "$h" != \[*\] ]]; then
    printf '[%s]' "$h"
  else
    printf '%s' "$h"
  fi
}

is_valid_marker() {
  [[ -f "$MARKER_FILE" && ! -L "$MARKER_FILE" ]] || return 1
  local expected_root
  expected_root="$(python3 -B -c 'import os, sys; print(os.path.realpath(sys.argv[1]))' "$ROOT")"
  local l1="" l2=""
  {
    IFS= read -r l1 || true
    IFS= read -r l2 || true
  } <"$MARKER_FILE"
  [[ "$l1" == "colab-dev-local-v1" && ( "$l2" == "root=${ROOT}" || "$l2" == "root=${expected_root}" ) ]]
}

do_status() {
  local pid
  pid="$(read_pid_file)"
  if [[ -n "$pid" ]] && is_own_dev_server_pid "$pid"; then
    echo "[dev-local] 进程状态：运行中 (PID=${pid})"
  elif [[ -n "$pid" ]]; then
    echo "[dev-local] 进程状态：PID 文件残留或非本测试实例 (PID=${pid})"
  else
    echo "[dev-local] 进程状态：未检测到后台测试 PID ($PID_FILE)"
  fi

  local health_url="http://$(format_http_host "$CONSOLE_HOST"):${CONSOLE_PORT}/healthz"
  if python3 -B - "$health_url" <<'PY'
import sys
import urllib.request

url = sys.argv[1]
try:
    with urllib.request.urlopen(url, timeout=1.5) as resp:
        body = resp.read(256).decode("utf-8", errors="replace").strip()
        if 200 <= resp.status < 300:
            print(f"[dev-local] 健康检查：正常 ({resp.status}) {url} {body}")
            sys.exit(0)
        print(f"[dev-local] 健康检查：异常 ({resp.status}) {url}")
        sys.exit(1)
except Exception as exc:
    print(f"[dev-local] 健康检查：不可达 ({url} -> {exc})")
    sys.exit(1)
PY
  then
    return 0
  else
    return 1
  fi
}

is_own_dev_server_pid() {
  local pid="$1"
  [[ "$pid" =~ ^[0-9]+$ ]] && (( pid > 1 )) || return 1
  python3 -B - "$pid" "$ROOT/app/server.py" "$PRIVATE_DIR" <<'PY'
import os
import subprocess
import sys

pid = int(sys.argv[1])
expected_script = sys.argv[2]
expected_priv = sys.argv[3]

try:
    cmdline = subprocess.check_output(
        ["ps", "-p", str(pid), "-o", "command="],
        stderr=subprocess.DEVNULL,
        text=True,
    ).strip()
except Exception:
    sys.exit(1)

if expected_script not in cmdline:
    sys.exit(1)

# 必须确认目标进程确为本隔离测试实例（而非同仓库正式控制台或其他测试目录实例）
proc_env_path = f"/proc/{pid}/environ"
if os.path.isfile(proc_env_path):
    try:
        items = set(open(proc_env_path, "rb").read().decode("utf-8", errors="ignore").split("\x00"))
        ok = ("COLAB_DEV_TEST_MODE=1" in items) and (f"COLAB_PRIVATE_DIR={expected_priv}" in items)
        sys.exit(0 if ok else 1)
    except OSError:
        sys.exit(1)

try:
    env_out = subprocess.check_output(
        ["ps", "eww", "-p", str(pid), "-o", "command="],
        stderr=subprocess.DEVNULL,
        text=True,
    )
except Exception:
    sys.exit(1)

tokens = set(env_out.split())
ok = ("COLAB_DEV_TEST_MODE=1" in tokens) and (f"COLAB_PRIVATE_DIR={expected_priv}" in tokens)
sys.exit(0 if ok else 1)
PY
}

do_stop() {
  if [[ ! -f "$PID_FILE" ]]; then
    echo "[dev-local] 未发现测试 PID 文件 ($PID_FILE)，无需停止"
    return 0
  fi

  local pid
  pid="$(read_pid_file)"
  if [[ -z "$pid" ]] || ! [[ "$pid" =~ ^[0-9]+$ ]] || (( pid <= 1 )); then
    rm -f "$PID_FILE"
    echo "[dev-local] PID 文件内容无效或越界，已安全清理（未发信号）"
    return 0
  fi

  if ! is_pid_running "$pid"; then
    rm -f "$PID_FILE"
    echo "[dev-local] 测试进程 PID=${pid} 已不在运行，已清理残留 PID 文件"
    return 0
  fi

  if ! is_own_dev_server_pid "$pid"; then
    rm -f "$PID_FILE"
    echo "[dev-local] 警告：PID=${pid} 对应进程不是本仓库测试控制台（疑似 PID 复用），已仅清理 PID 文件而不发终止信号" >&2
    return 0
  fi

  echo "[dev-local] 正在停止测试控制台进程 PID=${pid} ..."
  kill -TERM "$pid" 2>/dev/null || true

  local i
  for i in $(seq 1 30); do
    if ! is_pid_running "$pid"; then
      rm -f "$PID_FILE"
      echo "[dev-local] 测试控制台已停止 (PID=${pid})"
      return 0
    fi
    sleep 0.2
  done

  echo "[dev-local] 进程 PID=${pid} 超时未退出，发送 SIGKILL ..."
  kill -KILL "$pid" 2>/dev/null || true
  rm -f "$PID_FILE"
  echo "[dev-local] 已强制结束测试控制台 (PID=${pid})"
}

do_clean() {
  do_stop
  # 删除前再次执行硬校验 + 专属哨兵文件校验，杜绝误删正式 private/ 或用户任意目录
  resolve_and_validate_private_dir
  local real_prod
  real_prod="$(python3 -B -c 'import os, sys; print(os.path.realpath(sys.argv[1]))' "$PROD_PRIVATE_DIR")"
  if [[ "$PRIVATE_DIR" == "$real_prod" || "$PRIVATE_DIR" == "$real_prod/"* || "$PRIVATE_DIR" == "$ROOT" || "$PRIVATE_DIR" == "/" ]]; then
    die "安全中止：拒绝清理受保护目录 ${PRIVATE_DIR}"
  fi

  if [[ -d "$PRIVATE_DIR" ]]; then
    if ! is_valid_marker; then
      die "安全中止：目录 ${PRIVATE_DIR} 缺少有效本地测试哨兵文件 (.colab-dev-local-marker) 或仓库归属不匹配，拒绝执行 rm -rf"
    fi
    rm -rf "$PRIVATE_DIR"
    echo "[dev-local] 已清理本地测试数据目录：${PRIVATE_DIR}"
  else
    echo "[dev-local] 本地测试数据目录不存在，无需清理：${PRIVATE_DIR}"
  fi
}

if (( CHECK_ONLY == 1 )); then
  check_port_available "测试控制台" "$CONSOLE_HOST" "$CONSOLE_PORT"
  check_port_available "测试统一网关" "$FORWARD_BIND" "$LLM_PORT"
  echo "[dev-local] 预检通过：控制台=http://${CONSOLE_HOST}:${CONSOLE_PORT} 网关=http://${FORWARD_BIND}:${LLM_PORT} 数据目录=${PRIVATE_DIR} COLAB_DEV_TEST_MODE=1 COLAB_UPDATE_CHECK_DISABLED=1 COLAB_AUTO_UPDATE=0"
  exit 0
fi

case "$ACTION" in
  status)
    do_status
    exit $?
    ;;
  stop)
    do_stop
    exit 0
    ;;
  clean)
    do_clean
    exit 0
    ;;
  start)
    ;;
esac

# 启动前先确认目标测试端口未被占用
check_port_available "测试控制台" "$CONSOLE_HOST" "$CONSOLE_PORT"
check_port_available "测试统一网关" "$FORWARD_BIND" "$LLM_PORT"

# 拒绝向已存在且非空但无合法哨兵的自定义目录写入哨兵（防误配目录后被 clean 删除）
default_dev_dir="$(python3 -B -c 'import os, sys; print(os.path.realpath(sys.argv[1]))' "$ROOT/private-dev")"
if [[ -d "$PRIVATE_DIR" && "$PRIVATE_DIR" != "$default_dev_dir" ]] && [[ -n "$(ls -A "$PRIVATE_DIR" 2>/dev/null)" ]] && ! is_valid_marker; then
  die "安全中止：自定义目录 ${PRIVATE_DIR} 已存在且非空，但缺少有效本地测试哨兵文件；请指定空目录或独立测试目录"
fi

mkdir -p "$LOG_DIR" "$CRED_DIR"
if [[ ! -L "$MARKER_FILE" ]]; then
  printf 'colab-dev-local-v1\nroot=%s\n' "$ROOT" >"$MARKER_FILE"
fi

# 强制注入本地测试隔离环境变量（不可被绕过）
export COLAB_CONSOLE_HOST="$CONSOLE_HOST"
export COLAB_CONSOLE_PORT="$CONSOLE_PORT"
export COLAB_LOCAL_LLM_PORT="$LLM_PORT"
export LOCAL_FORWARD_BIND="$FORWARD_BIND"
export COLAB_PRIVATE_DIR="$PRIVATE_DIR"
export COLAB_DEV_TEST_MODE="1"
export COLAB_CONSOLE_AUTH_DISABLED="${COLAB_CONSOLE_AUTH_DISABLED:-1}"
export COLAB_UPDATE_CHECK_DISABLED="1"
export COLAB_AUTO_UPDATE="0"
export PYTHONDONTWRITEBYTECODE="1"
export PYTHONUNBUFFERED="1"

if (( DAEMON == 1 )); then
  if [[ -f "$PID_FILE" ]]; then
    existing_pid="$(read_pid_file)"
    if [[ -n "$existing_pid" ]] && is_own_dev_server_pid "$existing_pid"; then
      die "测试控制台已在运行中 (PID=${existing_pid})，请先执行 stop"
    fi
    rm -f "$PID_FILE"
  fi

  nohup python3 -B "$ROOT/app/server.py" >>"$LOG_FILE" 2>&1 </dev/null &
  child_pid=$!
  echo "$child_pid" >"$PID_FILE"

  # 稍作等待，确认进程没有瞬间崩溃退出
  sleep 0.6
  if ! is_pid_running "$child_pid"; then
    rm -f "$PID_FILE"
    echo "[dev-local] 错误：测试控制台后台启动失败，最近日志如下：" >&2
    tail -n 30 "$LOG_FILE" >&2 || true
    exit 1
  fi

  echo "[dev-local] 本地隔离测试控制台已后台启动 (PID=${child_pid})"
  echo "[dev-local]   控制台地址：http://$(format_http_host "$COLAB_CONSOLE_HOST"):${COLAB_CONSOLE_PORT}/"
  echo "[dev-local]   统一网关：  http://$(format_http_host "$LOCAL_FORWARD_BIND"):${COLAB_LOCAL_LLM_PORT}"
  echo "[dev-local]   隔离目录：  ${COLAB_PRIVATE_DIR}"
  echo "[dev-local]   日志文件：  ${LOG_FILE}"
  echo "[dev-local]   安全标志：  COLAB_DEV_TEST_MODE=1 / 禁热更新"
  exit 0
fi

echo "[dev-local] 启动本地隔离测试控制台（前台模式，Ctrl+C 退出）"
echo "[dev-local]   控制台地址：http://$(format_http_host "$COLAB_CONSOLE_HOST"):${COLAB_CONSOLE_PORT}/"
echo "[dev-local]   统一网关：  http://$(format_http_host "$LOCAL_FORWARD_BIND"):${COLAB_LOCAL_LLM_PORT}"
echo "[dev-local]   隔离目录：  ${COLAB_PRIVATE_DIR}"
echo "[dev-local]   安全标志：  COLAB_DEV_TEST_MODE=1 / 禁热更新"
exec python3 -B "$ROOT/app/server.py"
