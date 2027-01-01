#!/bin/bash
# 双保险真保活脚本（v6.0）：
#   1. 控制面核对：通过 colab_state.py 交叉确认会话分配存在（OFFLINE 立即退出，UNKNOWN 绝不误杀）；
#   2. 活跃面真保活（KEEPALIVE_MODE=dual，默认）：每轮通过 stdin 管道调用短连接 `colab exec`
#      刷新官方 Runtime Proxy Token、激活 Jupyter 内核执行态并探测 127.0.0.1:18080/health；
#   3. 零残留轻量 Torch CUDA 微计算（KEEPALIVE_TORCH_ENABLED=true，默认每 300s 一次）：
#      先用零显存占用的 nvidia-smi 核对空闲显存 >= 1536 MiB，再在短命子进程中跑一次
#      256x256 FP16 微计算后立刻退出子进程，100% 归还 CUDA primary context 绝不常驻吃显存；
#      关闭 Torch 时全程不 import torch；
#   4. 兼容纯只读模式（KEEPALIVE_MODE=readonly），并支持 SIGTERM 秒级中断退出。
set -uo pipefail
umask 077

SESSION="${1:-}"
INTERVAL="${2:-${KEEPALIVE_INTERVAL:-120}}"
if [[ ! "$SESSION" =~ ^[a-zA-Z0-9_][a-zA-Z0-9_.-]*$ || ! "$INTERVAL" =~ ^[1-9][0-9]*$ ]]; then
  echo "用法：$0 <会话名> [正整数间隔秒数]" >&2
  exit 1
fi

MODE="${KEEPALIVE_MODE:-dual}"
case "$MODE" in
  dual|readonly) ;;
  *) MODE="dual" ;;
esac
TORCH_ENABLED="${KEEPALIVE_TORCH_ENABLED:-true}"
TORCH_INTERVAL="${KEEPALIVE_TORCH_INTERVAL:-300}"
TORCH_MIN_FREE_MB="${KEEPALIVE_TORCH_MIN_FREE_MB:-1536}"
[[ "$TORCH_INTERVAL" =~ ^[1-9][0-9]*$ ]] || TORCH_INTERVAL=300
[[ "$TORCH_MIN_FREE_MB" =~ ^[1-9][0-9]*$ ]] || TORCH_MIN_FREE_MB=1536

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PRIVATE_DIR="${COLAB_PRIVATE_DIR:-$ROOT/private}"
ACCT_ID="${COLAB_ACCOUNT_ID:-default}"
[[ "$ACCT_ID" =~ ^[a-z0-9][a-z0-9_-]{0,31}$ ]] || ACCT_ID="default"
if [ "$ACCT_ID" = "default" ]; then
  KA_KEY="$SESSION"
else
  KA_KEY="${ACCT_ID}--${SESSION}"
fi
STATUS="$PRIVATE_DIR/keepalive-${KA_KEY}.status"
LOG="$PRIVATE_DIR/logs/keepalive-${KA_KEY}.log"
PIDFILE="$PRIVATE_DIR/keepalive-${KA_KEY}.pid"
export PATH="${PATH:+${PATH}:}$HOME/.local/bin:/usr/local/bin:/opt/homebrew/bin:/usr/bin:/bin"
export COLAB_CLI_REQUEST_TIMEOUT=45

mkdir -p "$PRIVATE_DIR/logs" || exit 1
echo "$$" >"$PIDFILE"
spid=""
active_cmd_pid=""
active_tmp_out=""
cleanup_ka() {
  [ -n "${spid:-}" ] && kill "$spid" 2>/dev/null || true
  [ -n "${active_cmd_pid:-}" ] && kill -TERM "$active_cmd_pid" 2>/dev/null || true
  [ -n "${active_tmp_out:-}" ] && rm -f "$active_tmp_out" 2>/dev/null || true
  rm -f "$PIDFILE"
}
trap 'cleanup_ka; exit 0' TERM INT
trap 'cleanup_ka' EXIT

# 可被单 PID SIGTERM 秒级中断的命令输出捕获封装
run_capture_interruptible() {
  local out_var="$1"
  local rc_var="$2"
  shift 2
  local tmp_file
  tmp_file="$(mktemp "${PRIVATE_DIR}/.ka-out.XXXXXX")" || return 1
  active_tmp_out="$tmp_file"
  "$@" >"$tmp_file" &
  active_cmd_pid=$!
  local rc=0
  wait "$active_cmd_pid" || rc=$?
  active_cmd_pid=""
  local content=""
  if [ -f "$tmp_file" ]; then
    content="$(cat "$tmp_file" 2>/dev/null || true)"
    rm -f "$tmp_file" 2>/dev/null || true
  fi
  active_tmp_out=""
  printf -v "$out_var" '%s' "$content"
  printf -v "$rc_var" '%d' "$rc"
}

stamp() { date '+%F %T'; }
report() {
  local tmp="${STATUS}.tmp.$$"
  printf '%s %s %s\n' "$1" "$(stamp)" "${2:-}" >"$tmp" && mv -f "$tmp" "$STATUS"
  printf '%s %s %s\n' "$(stamp)" "$1" "${2:-}" >>"$LOG"
}

run_with_hard_timeout() {
  local sec="$1"
  shift
  python3 -c '
import os, signal, subprocess, sys

sec = float(sys.argv[1])
cmd = sys.argv[2:]
proc = subprocess.Popen(cmd, start_new_session=True)

def _kill_tree():
    if proc.poll() is not None:
        return
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except OSError:
        pass
    try:
        proc.wait(timeout=3)
    except subprocess.TimeoutExpired:
        if proc.poll() is None:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except OSError:
                pass
        try:
            proc.wait(timeout=2)
        except Exception:
            pass

def _on_sig(signum, _frame):
    _kill_tree()
    sys.exit(128 + signum)

signal.signal(signal.SIGTERM, _on_sig)
signal.signal(signal.SIGINT, _on_sig)
try:
    sys.exit(proc.wait(timeout=sec))
except subprocess.TimeoutExpired:
    _kill_tree()
    sys.exit(124)
' "$sec" "$@"
}

run_kernel_heartbeat() {
  local do_torch="$1"
  local min_free="$2"
  local hard_to="${KEEPALIVE_EXEC_HARD_TIMEOUT:-50}"
  [[ "$hard_to" =~ ^[1-9][0-9]*$ ]] || hard_to=50
  local py_code
  py_code="import base64, json, os, subprocess, sys, time, urllib.error, urllib.request
t0 = time.monotonic()
hcode = '0'
try:
    with urllib.request.urlopen('http://127.0.0.1:18080/health', timeout=3) as r:
        hcode = str(r.status)
except urllib.error.HTTPError as e:
    hcode = str(e.code)
except Exception:
    hcode = '0'
usage_part = ''
try:
    with urllib.request.urlopen('http://127.0.0.1:18080/_compat/usage-stats', timeout=2) as ur:
        if getattr(ur, 'status', 200) == 200:
            raw_u = ur.read(65536)
            ud = json.loads(raw_u.decode('utf-8'))
            if isinstance(ud, dict) and (int(ud.get('requests') or 0) > 0 or str(ud.get('boot_id') or '').strip()):
                slim = {
                    'boot_id': str(ud.get('boot_id') or ''),
                    'requests': int(ud.get('requests') or 0),
                    'errors': int(ud.get('errors') or 0),
                    'input_tokens': int(ud.get('input_tokens') or 0),
                    'cache_read_tokens': int(ud.get('cache_read_tokens') or 0),
                    'cache_creation_tokens': int(ud.get('cache_creation_tokens') or 0),
                    'output_tokens': int(ud.get('output_tokens') or 0),
                    'reasoning_tokens': int(ud.get('reasoning_tokens') or 0),
                    'cache_hit_requests': int(ud.get('cache_hit_requests') or 0),
                    'fallback_retries': int(ud.get('fallback_retries') or 0),
                    'ttft_hit_ms_sum': int(ud.get('ttft_hit_ms_sum') or 0),
                    'ttft_hit_count': int(ud.get('ttft_hit_count') or 0),
                    'ttft_miss_ms_sum': int(ud.get('ttft_miss_ms_sum') or 0),
                    'ttft_miss_count': int(ud.get('ttft_miss_count') or 0),
                    'tps_weighted_sum': float(ud.get('tps_weighted_sum') or 0.0),
                    'tps_weight_count': int(ud.get('tps_weight_count') or 0),
                    'peak_decode_tps': float(ud.get('peak_decode_tps') or 0.0),
                    'last_event_seq': int(ud.get('last_event_seq') or 0),
                }
                bm = ud.get('by_model')
                if isinstance(bm, dict) and bm:
                    top_bm = sorted(
                        bm.items(),
                        key=lambda kv: int((kv[1] or {}).get('requests', 0)) if isinstance(kv[1], dict) else 0,
                        reverse=True,
                    )[:8]
                    slim['by_model'] = {str(k): v for k, v in top_bm if isinstance(v, dict)}
                revs = ud.get('recent_events')
                if isinstance(revs, list) and revs:
                    kept_rev = []
                    base_sz = len(json.dumps(slim, ensure_ascii=False, separators=(',', ':')).encode('utf-8')) + 20
                    for ev in reversed(revs[-64:]):
                        if not isinstance(ev, dict):
                            continue
                        ev_sz = len(json.dumps(ev, ensure_ascii=False, separators=(',', ':')).encode('utf-8')) + 1
                        if base_sz + ev_sz > 9600:
                            break
                        kept_rev.append(ev)
                        base_sz += ev_sz
                    if kept_rev:
                        kept_rev.reverse()
                        slim['recent_events'] = kept_rev
                tok = base64.urlsafe_b64encode(
                    json.dumps(slim, ensure_ascii=False, separators=(',', ':')).encode('utf-8')
                ).decode('ascii')
                if tok:
                    usage_part = f' usage_b64={tok}'
            else:
                usage_part = ' usage_st=empty'
        else:
            ur_st = getattr(ur, 'status', 0)
            usage_part = f' usage_st=http{ur_st}'
except urllib.error.HTTPError as ue:
    usage_part = f' usage_st=http{ue.code}'
except Exception:
    usage_part = ' usage_st=err' if hcode == '200' else ' usage_st=wait'
free_mb = -1
free_tag = '-'
try:
    out = subprocess.check_output(
        ['nvidia-smi', '--query-gpu=memory.free', '--format=csv,noheader,nounits'],
        stderr=subprocess.DEVNULL, text=True, timeout=5
    ).strip().splitlines()
    if out:
        free_mb = int(float(out[0].strip()))
        free_tag = f'{free_mb / 1024.0:.1f}G'
except Exception:
    pass
uptime_sec = -1
try:
    uptime_sec = max(0, int(time.time() - os.stat('/proc/1').st_ctime))
except Exception:
    try:
        with open('/proc/uptime') as uf:
            uptime_sec = int(float(uf.read().split()[0]))
    except Exception:
        uptime_sec = -1
torch_tag = 'off'
if ${do_torch}:
    if free_mb >= 0 and free_mb < ${min_free}:
        torch_tag = 'skip_low_vram'
    else:
        sub_code = (
            'import time, torch\n'
            'if not torch.cuda.is_available(): print(\"no_cuda\"); raise SystemExit(0)\n'
            'ts = time.monotonic()\n'
            'a = torch.randn((256, 256), device=\"cuda\", dtype=torch.float16)\n'
            'b = torch.randn((256, 256), device=\"cuda\", dtype=torch.float16)\n'
            '_ = float((a @ b).sum().item())\n'
            'torch.cuda.synchronize()\n'
            'print(f\"{(time.monotonic() - ts) * 1000.0:.1f}ms\")\n'
        )
        try:
            r = subprocess.run([sys.executable, '-c', sub_code], capture_output=True, text=True, timeout=18)
            line = (r.stdout or '').strip().splitlines()
            torch_tag = line[-1].strip() if (r.returncode == 0 and line) else 'none'
        except Exception:
            torch_tag = 'none'
up_part = f' uptime={uptime_sec}' if uptime_sec >= 0 else ''
print(f'HB_OK kernel=OK torch={torch_tag} free={free_tag} health={hcode}{up_part} rtt={int((time.monotonic()-t0)*1000)}ms{usage_part}', flush=True)
"
  # google-colab-cli 0.8.1 exec 无 -c 选项，内联代码须通过 stdin 管道传入；外层加进程组硬超时防止 websocket 挂死
  printf '%s\n' "$py_code" | run_with_hard_timeout "$hard_to" colab exec -s "$SESSION" --timeout 35 2>>"$LOG"
}

run_ssh_heartbeat_fallback() {
  local ssh_to="${KEEPALIVE_SSH_FALLBACK_TIMEOUT:-22}"
  [[ "$ssh_to" =~ ^[1-9][0-9]*$ ]] || ssh_to=22
  local b64_code
  b64_code="$(python3 -c '
import base64
src = """import base64, json, os, subprocess, time, urllib.error, urllib.request
t0 = time.monotonic()
h = "0"
try:
    with urllib.request.urlopen("http://127.0.0.1:18080/health", timeout=3) as r:
        h = str(r.status)
except urllib.error.HTTPError as e:
    h = str(e.code)
except Exception:
    h = "0"
usage_part = ""
try:
    with urllib.request.urlopen("http://127.0.0.1:18080/_compat/usage-stats", timeout=2) as ur:
        if getattr(ur, "status", 200) == 200:
            raw_u = ur.read(65536)
            ud = json.loads(raw_u.decode("utf-8"))
            if isinstance(ud, dict) and (int(ud.get("requests") or 0) > 0 or str(ud.get("boot_id") or "").strip()):
                slim = {
                    "boot_id": str(ud.get("boot_id") or ""),
                    "requests": int(ud.get("requests") or 0),
                    "errors": int(ud.get("errors") or 0),
                    "input_tokens": int(ud.get("input_tokens") or 0),
                    "cache_read_tokens": int(ud.get("cache_read_tokens") or 0),
                    "cache_creation_tokens": int(ud.get("cache_creation_tokens") or 0),
                    "output_tokens": int(ud.get("output_tokens") or 0),
                    "reasoning_tokens": int(ud.get("reasoning_tokens") or 0),
                    "cache_hit_requests": int(ud.get("cache_hit_requests") or 0),
                    "fallback_retries": int(ud.get("fallback_retries") or 0),
                    "ttft_hit_ms_sum": int(ud.get("ttft_hit_ms_sum") or 0),
                    "ttft_hit_count": int(ud.get("ttft_hit_count") or 0),
                    "ttft_miss_ms_sum": int(ud.get("ttft_miss_ms_sum") or 0),
                    "ttft_miss_count": int(ud.get("ttft_miss_count") or 0),
                    "tps_weighted_sum": float(ud.get("tps_weighted_sum") or 0.0),
                    "tps_weight_count": int(ud.get("tps_weight_count") or 0),
                    "peak_decode_tps": float(ud.get("peak_decode_tps") or 0.0),
                    "last_event_seq": int(ud.get("last_event_seq") or 0),
                }
                bm = ud.get("by_model")
                if isinstance(bm, dict) and bm:
                    top_bm = sorted(
                        bm.items(),
                        key=lambda kv: int((kv[1] or {}).get("requests", 0)) if isinstance(kv[1], dict) else 0,
                        reverse=True,
                    )[:8]
                    slim["by_model"] = {str(k): v for k, v in top_bm if isinstance(v, dict)}
                revs = ud.get("recent_events")
                if isinstance(revs, list) and revs:
                    kept_rev = []
                    base_sz = len(json.dumps(slim, ensure_ascii=False, separators=(",", ":")).encode("utf-8")) + 20
                    for ev in reversed(revs[-64:]):
                        if not isinstance(ev, dict):
                            continue
                        ev_sz = len(json.dumps(ev, ensure_ascii=False, separators=(",", ":")).encode("utf-8")) + 1
                        if base_sz + ev_sz > 9600:
                            break
                        kept_rev.append(ev)
                        base_sz += ev_sz
                    if kept_rev:
                        kept_rev.reverse()
                        slim["recent_events"] = kept_rev
                tok = base64.urlsafe_b64encode(
                    json.dumps(slim, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
                ).decode("ascii")
                if tok:
                    usage_part = f" usage_b64={tok}"
            else:
                usage_part = " usage_st=empty"
        else:
            ur_st = getattr(ur, "status", 0)
            usage_part = f" usage_st=http{ur_st}"
except urllib.error.HTTPError as ue:
    usage_part = f" usage_st=http{ue.code}"
except Exception:
    usage_part = " usage_st=err" if h == "200" else " usage_st=wait"
ft = "-"
try:
    o = subprocess.check_output(
        ["nvidia-smi", "--query-gpu=memory.free", "--format=csv,noheader,nounits"],
        stderr=subprocess.DEVNULL, text=True, timeout=5
    ).strip().splitlines()
    if o:
        ft = f"{int(float(o[0].strip())) / 1024.0:.1f}G"
except Exception:
    pass
up = -1
try:
    up = max(0, int(time.time() - os.stat("/proc/1").st_ctime))
except Exception:
    try:
        with open("/proc/uptime") as f:
            up = int(float(f.read().split()[0]))
    except Exception:
        up = -1
upp = f" uptime={up}" if up >= 0 else ""
print(f"HB_SSH free={ft} health={h}{upp} rtt={int((time.monotonic()-t0)*1000)}ms{usage_part}", flush=True)
"""
print(base64.b64encode(src.encode("utf-8")).decode("ascii"))
')"
  local remote_cmd="python3 -c \"import base64;exec(base64.b64decode('${b64_code}'))\""
  local ssh_id="${COLAB_SSH_IDENTITY:-}"
  if [ -z "$ssh_id" ] && [ "$ACCT_ID" != "default" ] && [ -n "${HOME:-}" ]; then
    ssh_id="${HOME}/.ssh/id_ed25519"
  fi
  local id_args=()
  if [ -n "$ssh_id" ] && [ -f "$ssh_id" ] && [ -f "${ssh_id}.pub" ]; then
    id_args=(--identity "$ssh_id")
  fi
  run_with_hard_timeout "$ssh_to" colab ssh ${id_args[@]+"${id_args[@]}"} -s "$SESSION" -- "$remote_cmd" </dev/null 2>>"$LOG"
}

count=0
last_torch_epoch=0
if [ "$MODE" = "dual" ]; then
  if [ "$TORCH_ENABLED" = "true" ]; then
    report START "双保险真保活启动（内核每 ${INTERVAL}s + 轻量 Torch 每 ${TORCH_INTERVAL}s，安全显存余量 ${TORCH_MIN_FREE_MB}MiB）"
  else
    report START "双保险真保活启动（内核与官方通道每 ${INTERVAL}s，Torch 关闭）"
  fi
else
  report START "只读监测启动，间隔 ${INTERVAL}s"
fi

while true; do
  state=""
  state_rc=0
  run_capture_interruptible state state_rc run_with_hard_timeout 55 python3 "$ROOT/scripts/ninfer/colab_state.py" session "$SESSION" 2>>"$LOG"
  [ "$state_rc" -eq 0 ] || state=UNKNOWN
  case "$state" in
    ONLINE)
      count=$((count + 1))
      if [ "$MODE" = "dual" ]; then
        now_ep="$(date +%s)"
        do_torch="False"
        if [ "$TORCH_ENABLED" = "true" ] && [ $((now_ep - last_torch_epoch)) -ge "$TORCH_INTERVAL" ]; then
          do_torch="True"
        fi
        hb_out=""
        hb_rc=0
        run_capture_interruptible hb_out hb_rc run_kernel_heartbeat "$do_torch" "$TORCH_MIN_FREE_MB"
        hb_line="$(printf '%s\n' "$hb_out" | grep -E 'HB_OK ' | tail -n 1 || true)"
        if [ "$hb_rc" -eq 0 ] && [ -n "$hb_line" ]; then
          if [ "$do_torch" = "True" ]; then
            last_torch_epoch="$now_ep"
          fi
          meta_kv="${hb_line#*HB_OK }"
          report ALIVE "第 ${count} 次双保险真保活在线（mode=dual ${meta_kv}）"
        else
          # exec 偶发网络抖动或内核正忙：尝试轻量 SSH 补采远端健康、显存与开机时长，云端列表仍确认 ONLINE 绝不误杀
          ssh_out=""
          ssh_rc=0
          ssh_line=""
          run_capture_interruptible ssh_out ssh_rc run_ssh_heartbeat_fallback
          if [ "$ssh_rc" -eq 0 ]; then
            ssh_line="$(printf '%s\n' "$ssh_out" | grep -E 'HB_SSH ' | tail -n 1 || true)"
          fi
          if [ -n "$ssh_line" ]; then
            ssh_kv="${ssh_line#*HB_SSH }"
            report ALIVE "第 ${count} 次保活在线（mode=dual exec_warn=rc${hb_rc} fallback=ssh ${ssh_kv}）"
          else
            report ALIVE "第 ${count} 次保活在线（mode=dual exec_warn=rc${hb_rc}，云端会话仍在列表）"
          fi
        fi
      else
        report ALIVE "第 ${count} 次只读巡检在线（mode=readonly usage_st=readonly 会话仍在分配列表）"
      fi
      ;;
    OFFLINE)
      report GONE "会话不在列表，分配数量已核对，结束原因未知"
      exit 1
      ;;
    *)
      report UNKNOWN "会话状态无法确认，等待下次检查"
      ;;
  esac
  sleep "$INTERVAL" &
  spid=$!
  wait "$spid" || exit 0
  spid=""
done
