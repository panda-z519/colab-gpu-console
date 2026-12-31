#!/usr/bin/env bash
# 宿主机 Docker 镜像无损固化发布脚本：
# 1. 在拉代码、构建与重建容器全程写入 private/.deploying.json（及可选宿主机维护态镜像文件），
#    让前端控制台与 Nginx 反代清晰显示「正在更新」而非误报「后端离线」；
# 2. 容器重建前安全解绑 slot_worker.py（规避 SIGTERM 触发 colab stop 释放线上 GPU）；
# 3. 新容器启动后等待 /healthz 就绪与独立保活自动恢复，并保证无论成功/失败都自动清理维护标记。
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PRIVATE_DIR="${COLAB_PRIVATE_DIR:-$ROOT/private}"
MAINTENANCE_MIRROR="${COLAB_MAINTENANCE_MIRROR_FILE:-}"
CONTAINER_NAME="${COLAB_CONTAINER_NAME:-colab-gpu-console}"
HEALTH_URL="${COLAB_HEALTH_URL:-http://127.0.0.1:18888/healthz}"
TTL_SEC="${COLAB_DEPLOY_TTL_SEC:-180}"
DO_PULL=1
BUILD_ONLY=0
HANDOFF_ONLY=0
ACTIVE_SLOTS_ARG=""
BUILD_HEARTBEAT_PID=""
TARGET_VERSION=""

while [ $# -gt 0 ]; do
  case "$1" in
    --no-pull) DO_PULL=0 ;;
    --build-only) BUILD_ONLY=1 ;;
    --handoff-only) HANDOFF_ONLY=1 ;;
    --active-slots)
      [ $# -ge 2 ] || { echo "缺少参数值: $1" >&2; exit 2; }
      shift
      ACTIVE_SLOTS_ARG="$1"
      ;;
    --target-version)
      [ $# -ge 2 ] || { echo "缺少参数值: $1" >&2; exit 2; }
      shift
      TARGET_VERSION="$1"
      ;;
    --container)
      [ $# -ge 2 ] || { echo "缺少参数值: $1" >&2; exit 2; }
      shift
      CONTAINER_NAME="$1"
      ;;
    --health-url)
      [ $# -ge 2 ] || { echo "缺少参数值: $1" >&2; exit 2; }
      shift
      HEALTH_URL="$1"
      ;;
    --mirror-file)
      [ $# -ge 2 ] || { echo "缺少参数值: $1" >&2; exit 2; }
      shift
      MAINTENANCE_MIRROR="$1"
      ;;
    --ttl)
      [ $# -ge 2 ] || { echo "缺少参数值: $1" >&2; exit 2; }
      shift
      TTL_SEC="$1"
      ;;
    -h|--help)
      echo "用法: $0 [--no-pull] [--build-only] [--handoff-only] [--active-slots CSV|NONE] [--target-version VER] [--container NAME] [--health-url URL] [--mirror-file PATH] [--ttl SEC]"
      exit 0
      ;;
    *)
      echo "未知参数: $1" >&2
      exit 2
      ;;
  esac
  shift
done

if ! [[ "$TTL_SEC" =~ ^[0-9]+$ ]] || [ "$TTL_SEC" -lt 15 ] || [ "$TTL_SEC" -gt 900 ]; then
  echo "无效的 --ttl 参数（需为 15..900 整数）: $TTL_SEC" >&2
  exit 2
fi

read_app_version() {
  python3 -B - "$ROOT/app/server.py" <<'PY' 2>/dev/null || true
import re, sys
src = open(sys.argv[1], encoding="utf-8").read()
m = re.search(r'^APP_VERSION\s*=\s*["\']([^"\']+)["\']', src, re.M)
print(m.group(1) if m else "")
PY
}

FROM_VERSION="$(read_app_version)"
STARTED_AT="$(date +%s)"

write_state() {
  local stage="$1"
  local msg="$2"
  local tver="${3:-$TARGET_VERSION}"
  python3 -B - "$PRIVATE_DIR" "$MAINTENANCE_MIRROR" "$stage" "$FROM_VERSION" "$tver" "$msg" "$TTL_SEC" "$STARTED_AT" <<'PY'
import json, os, pathlib, sys, time
priv_dir = pathlib.Path(sys.argv[1])
mirror_raw = sys.argv[2].strip()
payload = {
    "active": True,
    "stage": sys.argv[3],
    "source": "docker_deploy",
    "from_version": sys.argv[4],
    "target_version": sys.argv[5],
    "message": sys.argv[6],
    "started_at": int(sys.argv[8]),
    "updated_at": int(time.time()),
    "ttl_sec": max(15, min(int(sys.argv[7]), 900)),
}

def resolve_private_owner(pdir: pathlib.Path):
    raw_owner = (os.environ.get("COLAB_PRIVATE_OWNER") or "").strip()
    if raw_owner and ":" in raw_owner:
        u_s, g_s = raw_owner.split(":", 1)
        if u_s.isdigit() and g_s.isdigit():
            return int(u_s), int(g_s)
    if os.geteuid() != 0:
        return None
    try:
        st = pdir.stat()
    except OSError:
        return None
    if st.st_uid != 0:
        return st.st_uid, st.st_gid
    for probe in (
        pdir / "console-config.json",
        *sorted(pdir.glob("slot-*.status.json")),
        *sorted(pdir.glob("keepalive-*.pid")),
        *sorted(pdir.glob("keepalive-*.meta.json")),
        pdir / "accounts" / "accounts.json",
    ):
        try:
            fst = probe.stat()
            if fst.st_uid != 0:
                return fst.st_uid, fst.st_gid
        except OSError:
            continue
    if st.st_gid != 0:
        return st.st_gid, st.st_gid
    return None

def atomic_write(p: pathlib.Path, mode: int, preserve_owner: bool = False):
    existed = p.parent.exists()
    p.parent.mkdir(parents=True, exist_ok=True)
    if mode == 0o600:
        try:
            pst = p.parent.stat()
            # 仅当目录为新建或属主与当前进程一致且不锁死非 root 属组时才收紧为 0700，避免锁死容器内 colab(UID 1000)
            if (not existed and os.geteuid() != 0) or (pst.st_uid == os.geteuid() and (pst.st_uid != 0 or pst.st_gid == 0)):
                os.chmod(str(p.parent), 0o700)
        except OSError:
            pass
    owner = resolve_private_owner(p.parent) if (preserve_owner and mode == 0o600) else None
    tmp = p.parent / f".{p.name}.tmp.{os.getpid()}"
    try:
        fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(payload, ensure_ascii=False, indent=2) + "\n")
            fh.flush()
            os.fsync(fh.fileno())
        if owner is not None and os.geteuid() == 0:
            try:
                os.chown(str(tmp), owner[0], owner[1])
            except OSError:
                pass
        os.chmod(str(tmp), mode)
        tmp.replace(p)
    except Exception:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise
try:
    atomic_write(priv_dir / ".deploying.json", 0o600, preserve_owner=True)
except OSError:
    pass
if mirror_raw:
    try:
        atomic_write(pathlib.Path(mirror_raw), 0o644, preserve_owner=False)
    except OSError:
        pass
PY
}

start_build_heartbeat() {
  local msg="$1"
  local tver="$2"
  stop_build_heartbeat
  local hb_sec=$(( TTL_SEC / 3 ))
  if [ "$hb_sec" -lt 5 ]; then hb_sec=5; fi
  if [ "$hb_sec" -gt 30 ]; then hb_sec=30; fi
  (
    trap 'exit 0' TERM INT
    while true; do
      sleep "$hb_sec" &
      wait $! || exit 0
      write_state "building" "$msg" "$tver" || true
    done
  ) &
  BUILD_HEARTBEAT_PID="$!"
}

stop_build_heartbeat() {
  if [ -n "${BUILD_HEARTBEAT_PID:-}" ]; then
    kill "$BUILD_HEARTBEAT_PID" 2>/dev/null || true
    wait "$BUILD_HEARTBEAT_PID" 2>/dev/null || true
    BUILD_HEARTBEAT_PID=""
  fi
}

clear_state() {
  stop_build_heartbeat
  rm -f "$PRIVATE_DIR/.deploying.json" 2>/dev/null || true
  if [ -n "$MAINTENANCE_MIRROR" ]; then
    rm -f "$MAINTENANCE_MIRROR" 2>/dev/null || true
  fi
}

handoff_online_slots() {
  local active_slots_csv="${1:-}"
  local mark_handed_off="${2:-0}"
  python3 -B - "$PRIVATE_DIR" "$active_slots_csv" "$mark_handed_off" <<'PY'
import json, os, pathlib, re, sys, time

priv = pathlib.Path(sys.argv[1])
active_arg = sys.argv[2].strip()
mark_handed_off = sys.argv[3].strip() == "1"
if not priv.is_dir():
    raise SystemExit(0)

if active_arg.upper() == "NONE":
    raise SystemExit(0)

explicit_active_sids = None
if active_arg:
    explicit_active_sids = {s.strip() for s in active_arg.split(",") if s.strip().isdigit()}
    if not explicit_active_sids:
        raise SystemExit(0)

now = time.time()
stopping_file = priv / "console.stop-requested"
if stopping_file.is_file():
    try:
        if (now - stopping_file.stat().st_mtime) <= 300:
            print("[deploy-update] 检测到显式停止进行中，跳过在线槽位保活交接。")
            raise SystemExit(0)
    except OSError:
        pass

explicit_stop_file = priv / ".explicit-stop-release"
if explicit_stop_file.is_file():
    active_stop = False
    try:
        first = explicit_stop_file.read_text(encoding="utf-8", errors="ignore").splitlines()[0].strip()
        if first.isdigit() and len(first) >= 9:
            age = now - int(first)
            if -10 <= age <= 120:
                active_stop = True
        elif (now - explicit_stop_file.stat().st_mtime) <= 120:
            active_stop = True
    except (OSError, IndexError):
        try:
            if (now - explicit_stop_file.stat().st_mtime) <= 120:
                active_stop = True
        except OSError:
            pass
    if active_stop:
        print("[deploy-update] 检测到显式释放冷却窗口内，跳过在线槽位保活交接。")
        raise SystemExit(0)

session_re = re.compile(r"^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,63}$")
account_re = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
slot_file_re = re.compile(r"^slot-(\d+)\.status\.json$")

def resolve_private_owner(pdir: pathlib.Path):
    raw_owner = (os.environ.get("COLAB_PRIVATE_OWNER") or "").strip()
    if raw_owner and ":" in raw_owner:
        u_s, g_s = raw_owner.split(":", 1)
        if u_s.isdigit() and g_s.isdigit():
            return int(u_s), int(g_s)
    if os.geteuid() != 0:
        return None
    try:
        st = pdir.stat()
    except OSError:
        return None
    if st.st_uid != 0:
        return st.st_uid, st.st_gid
    for probe in (
        pdir / "console-config.json",
        *sorted(pdir.glob("slot-*.status.json")),
        *sorted(pdir.glob("keepalive-*.pid")),
        *sorted(pdir.glob("keepalive-*.meta.json")),
        pdir / "accounts" / "accounts.json",
    ):
        try:
            fst = probe.stat()
            if fst.st_uid != 0:
                return fst.st_uid, fst.st_gid
        except OSError:
            continue
    if st.st_gid != 0:
        return st.st_gid, st.st_gid
    return None

owner = resolve_private_owner(priv)

def atomic_write_json(target: pathlib.Path, payload: dict, mode: int = 0o600):
    existed = target.parent.exists()
    target.parent.mkdir(parents=True, exist_ok=True)
    if mode == 0o600:
        try:
            pst = target.parent.stat()
            if (not existed and os.geteuid() != 0) or (pst.st_uid == os.geteuid() and (pst.st_uid != 0 or pst.st_gid == 0)):
                os.chmod(str(target.parent), 0o700)
        except OSError:
            pass
    tmp = target.parent / f".{target.name}.tmp.{os.getpid()}"
    try:
        fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(payload, ensure_ascii=False, indent=2) + "\n")
            fh.flush()
            os.fsync(fh.fileno())
        if owner is not None and os.geteuid() == 0:
            try:
                os.chown(str(tmp), owner[0], owner[1])
            except OSError:
                pass
        os.chmod(str(tmp), mode)
        tmp.replace(target)
    except Exception:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise

for st_path in sorted(priv.glob("slot-*.status.json")):
    m_sid = slot_file_re.match(st_path.name)
    if not m_sid:
        continue
    sid = m_sid.group(1)
    if explicit_active_sids is not None:
        if sid not in explicit_active_sids:
            continue
    else:
        pid_path = priv / f"slot-{sid}.pid"
        if not pid_path.is_file():
            continue
        try:
            pid_val = int(pid_path.read_text(encoding="utf-8", errors="ignore").strip())
        except (OSError, ValueError):
            continue
        if pid_val <= 1:
            continue
    try:
        data = json.loads(st_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, ValueError):
        continue
    if not isinstance(data, dict):
        continue
    if str(data.get("state") or "").strip().lower() != "online":
        continue
    sess = str(data.get("session") or "").strip()
    if not sess or not session_re.match(sess):
        continue
    raw_aid = data.get("account_id")
    if raw_aid is None or str(raw_aid).strip() == "":
        aid = "default"
    else:
        aid = str(raw_aid).strip().lower()
        if not account_re.fullmatch(aid):
            continue
    ka_key = sess if aid == "default" else f"{aid}--{sess}"
    ka_status = priv / f"keepalive-{ka_key}.status"
    if ka_status.is_file():
        try:
            st_head = ka_status.read_text(encoding="utf-8", errors="ignore").strip()
            if st_head == "GONE" or st_head.startswith("GONE "):
                continue
        except OSError:
            pass
    meta_path = priv / f"keepalive-{ka_key}.meta.json"
    armed_at = now
    retries = 0
    if meta_path.is_file():
        try:
            old_meta = json.loads(meta_path.read_text(encoding="utf-8"))
            if (
                isinstance(old_meta, dict)
                and old_meta.get("armed") is True
                and str(old_meta.get("session") or "").strip() == sess
                and str(old_meta.get("account_id") or "default").strip().lower() == aid
            ):
                armed_at = float(old_meta.get("armed_at") or now)
                retries = int(old_meta.get("retries") or 0)
        except (OSError, json.JSONDecodeError, TypeError, ValueError):
            pass
    payload = {
        "session": sess,
        "account_id": aid,
        "armed": True,
        "armed_at": armed_at,
        "retries": retries,
        "source": "deploy_handoff",
    }
    atomic_write_json(meta_path, payload, mode=0o600)
    print(f"[deploy-update] 已写入在线槽位保活交接元数据：{meta_path.name}（账号：{aid}）")
    if mark_handed_off:
        try:
            updated_slot = dict(data)
            updated_slot["state"] = "handed_off"
            updated_slot["handed_off_at"] = int(now)
            st_mode = (st_path.stat().st_mode & 0o777) or 0o600
            atomic_write_json(st_path, updated_slot, mode=st_mode)
        except OSError:
            pass
PY
}

mark_slots_handed_off() {
  local sids_csv="${1:-}"
  [ -n "$sids_csv" ] || return 0
  [ "$sids_csv" != "NONE" ] || return 0
  python3 -B - "$PRIVATE_DIR" "$sids_csv" <<'PY'
import json, os, pathlib, sys, time

priv = pathlib.Path(sys.argv[1])
sids = {s.strip() for s in sys.argv[2].split(",") if s.strip().isdigit()}
if not priv.is_dir() or not sids:
    raise SystemExit(0)

owner = None
if os.geteuid() == 0:
    try:
        st = priv.stat()
        if st.st_uid != 0:
            owner = (st.st_uid, st.st_gid)
    except OSError:
        pass

now = int(time.time())
for sid in sorted(sids):
    st_path = priv / f"slot-{sid}.status.json"
    if not st_path.is_file():
        continue
    try:
        data = json.loads(st_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, ValueError):
        continue
    if not isinstance(data, dict) or str(data.get("state") or "").strip().lower() != "online":
        continue
    data["state"] = "handed_off"
    data["handed_off_at"] = now
    try:
        fst = st_path.stat()
        st_mode = (fst.st_mode & 0o777) or 0o600
        file_owner = (fst.st_uid, fst.st_gid) if (os.geteuid() == 0 and fst.st_uid != 0) else owner
        tmp = st_path.parent / f".{st_path.name}.tmp.{os.getpid()}"
        fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, st_mode)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(data, ensure_ascii=False, indent=2) + "\n")
            fh.flush()
            os.fsync(fh.fileno())
        if file_owner is not None and os.geteuid() == 0:
            try:
                os.chown(str(tmp), file_owner[0], file_owner[1])
            except OSError:
                pass
        os.chmod(str(tmp), st_mode)
        tmp.replace(st_path)
    except OSError:
        pass
PY
}

if [ "$HANDOFF_ONLY" -eq 1 ]; then
  handoff_online_slots "$ACTIVE_SLOTS_ARG" "1"
  exit 0
fi

trap 'clear_state' EXIT
trap 'clear_state; exit 130' INT
trap 'clear_state; exit 143' TERM

cd "$ROOT"

echo "[deploy-update] 1/4 写入更新状态标记（当前版本 v${FROM_VERSION:-unknown}）..."
write_state "building" "宿主机正在拉取代码并构建新镜像（云端 GPU 保持在线）…" "$TARGET_VERSION"

if [ "$DO_PULL" -eq 1 ]; then
  echo "[deploy-update] 拉取远端 main 最新代码..."
  git fetch --prune --tags origin
  git pull --ff-only origin main
fi

if [ -z "$TARGET_VERSION" ]; then
  TARGET_VERSION="$(read_app_version)"
fi
BUILD_MSG="正在构建 v${TARGET_VERSION:-latest} 新镜像（云端 GPU 保持在线）…"
write_state "building" "$BUILD_MSG" "$TARGET_VERSION"

echo "[deploy-update] 2/4 构建 Docker 镜像（target=v${TARGET_VERSION:-latest}）..."
start_build_heartbeat "$BUILD_MSG" "$TARGET_VERSION"
docker compose build
stop_build_heartbeat

if [ "$BUILD_ONLY" -eq 1 ]; then
  echo "[deploy-update] 已按 --build-only 完成镜像构建，未重启运行中容器。"
  exit 0
fi

echo "[deploy-update] 3/4 标记切换中并安全解绑运行中 slot_worker（绝不释放云端 GPU）..."
write_state "restarting" "新镜像 v${TARGET_VERSION:-latest} 已就绪，正在平滑切换容器（云端 GPU 保持在线）…" "$TARGET_VERSION"

if docker ps --format '{{.Names}}' | grep -Fxq "$CONTAINER_NAME"; then
  ACTIVE_SLOTS="$(docker exec "$CONTAINER_NAME" bash -lc '
    PDIR="${COLAB_PRIVATE_DIR:-/app/private}"
    for pf in "$PDIR"/slot-*.pid; do
      [ -f "$pf" ] || continue
      base="$(basename "$pf")"
      sid="${base#slot-}"
      sid="${sid%.pid}"
      [[ "$sid" =~ ^[0-9]+$ ]] || continue
      spid="$(tr -d "[:space:]" < "$pf" 2>/dev/null || true)"
      if [[ "$spid" =~ ^[0-9]+$ ]] && [ "$spid" -gt 1 ] && ps -p "$spid" -o args= 2>/dev/null | grep -q "slot_worker.py"; then
        echo "$sid"
      fi
    done
  ' 2>/dev/null | tr '\n' ',' | sed 's/,$//')"
  if [ -n "$ACTIVE_SLOTS" ]; then
    handoff_online_slots "$ACTIVE_SLOTS" "0" || true
  else
    handoff_online_slots "NONE" "0" || true
  fi
  docker exec "$CONTAINER_NAME" bash -lc '
    PDIR="${COLAB_PRIVATE_DIR:-/app/private}"
    for pf in "$PDIR"/slot-*.pid; do
      [ -f "$pf" ] || continue
      spid="$(tr -d "[:space:]" < "$pf" 2>/dev/null || true)"
      if [[ "$spid" =~ ^[0-9]+$ ]] && [ "$spid" -gt 1 ] && ps -p "$spid" -o args= 2>/dev/null | grep -q "slot_worker.py"; then
        kill -9 "$spid" 2>/dev/null || true
        echo "[deploy-update] 已安全解绑 slot_worker PID=$spid（保留云端 GPU）"
      fi
      rm -f "$pf"
    done
  ' || true
  if [ -n "$ACTIVE_SLOTS" ]; then
    mark_slots_handed_off "$ACTIVE_SLOTS" || true
  fi
fi

docker compose up -d --force-recreate

echo "[deploy-update] 4/4 等待新容器就绪（$HEALTH_URL）..."
READY=0
for i in $(seq 1 45); do
  if body="$(curl -fsS -m 2 "$HEALTH_URL" 2>/dev/null)"; then
    if printf '%s' "$body" | python3 -B -c 'import json,sys; d=json.load(sys.stdin); sys.exit(0 if d.get("ok") and not d.get("updating") else 1)' 2>/dev/null; then
      echo "[deploy-update] 新容器已就绪（${i}s）：$body"
      READY=1
      break
    fi
  fi
  sleep 1
done

clear_state

if [ "$READY" -ne 1 ]; then
  echo "[deploy-update] 警告：45 秒内未等到 $HEALTH_URL 退出更新态，请检查 docker logs $CONTAINER_NAME" >&2
  exit 1
fi

echo "[deploy-update] 发布完成：已无损切换至 v${TARGET_VERSION:-latest}。"
