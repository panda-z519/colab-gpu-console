#!/usr/bin/env bash
# 本地与 CI 统一开发契约校验入口（对齐 .github/workflows/ci.yml 的 test-and-lint 阶段与 AGENTS.md）
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

MODE=""
VERBOSE_FLAG="-v"

usage() {
  cat <<'EOF'
用法：bash scripts/check.sh [选项]

选项：
  --fast         快速校验：Shell 语法 + Python 编译 + 前端 JS 语法 + 契约守卫单测
  --contracts    仅运行开发契约机器守卫单测（tests/test_dev_contracts.py）
  --quiet, -q    unittest 静默模式（仅输出摘要与失败详情）
  -h, --help     显示本帮助信息

默认（无参数）执行全量提交前校验：
  1. Shell 语法检查（bash -n）
  2. Python 语法与字节码编译检查（纯内存 compile，零 __pycache__ 落盘）
  3. web/index.html 内联 JavaScript 语法检查（node --check）
  4. 全量隔离单元测试（tests/ 与 scripts/ninfer/tests/，含契约守卫）
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --fast)
      if [[ -n "$MODE" && "$MODE" != "fast" ]]; then
        echo "[check] 错误：--fast 与 --${MODE} 不能同时使用" >&2
        exit 2
      fi
      MODE="fast"
      shift
      ;;
    --contracts)
      if [[ -n "$MODE" && "$MODE" != "contracts" ]]; then
        echo "[check] 错误：--contracts 与 --${MODE} 不能同时使用" >&2
        exit 2
      fi
      MODE="contracts"
      shift
      ;;
    --quiet|-q)
      VERBOSE_FLAG=""
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "[check] 错误：不支持的参数：$1" >&2
      usage >&2
      exit 2
      ;;
  esac
done
MODE="${MODE:-all}"

run_shell_check() {
  echo "[check] 1/4 Shell 脚本语法检查（bash -n）..."
  local f
  for f in colab.sh scripts/dev-local.sh scripts/deploy-update.sh scripts/check.sh scripts/ninfer/*.sh; do
    bash -n "$f"
  done
  echo "[check]   通过"
}

run_py_compile_check() {
  echo "[check] 2/4 Python 编译检查（内存 compile，零 __pycache__ 污染）..."
  python3 -B - <<'PY'
import pathlib

patterns = (
    "app/*.py",
    "scripts/ninfer/*.py",
    "tests/*.py",
    "scripts/ninfer/tests/*.py",
)
root = pathlib.Path(".")
checked = 0
for pat in patterns:
    for path in sorted(root.glob(pat)):
        src = path.read_text(encoding="utf-8")
        compile(src, str(path), "exec")
        checked += 1
assert checked > 0, "未找到任何待检查的 Python 文件"
print(f"[check]   通过（已校验 {checked} 个 Python 文件）")
PY
}

run_web_js_check() {
  echo "[check] 3/4 web/*.html 内联 JS 语法检查（node --check）..."
  if ! command -v node >/dev/null 2>&1; then
    echo "[check] 错误：未找到 node 命令，无法校验 web/*.html 内联 JavaScript 语法（请先安装 Node.js >= 18）" >&2
    exit 1
  fi
  python3 -B - <<'PY'
import pathlib, re, subprocess, tempfile

html_files = [p for p in sorted(pathlib.Path("web").glob("*.html"))]
assert html_files, "No HTML files found in web/"
checked = 0
with tempfile.TemporaryDirectory(prefix="colab-js-check-") as tmpdir:
    tmp_root = pathlib.Path(tmpdir)
    for html_path in html_files:
        if not html_path.is_file():
            continue
        html = html_path.read_text(encoding="utf-8")
        blocks = re.findall(r"<script[^>]*>(.*?)</script>", html, flags=re.S | re.I)
        assert blocks, f"No <script> block found in {html_path}"
        for idx, code in enumerate(blocks, 1):
            if not code.strip():
                continue
            tmp = tmp_root / f"{html_path.stem}_script_{idx}.js"
            tmp.write_text(code, encoding="utf-8")
            res = subprocess.run(["node", "--check", str(tmp)], capture_output=True, text=True)
            if res.returncode != 0:
                raise SystemExit(f"JS syntax error in {html_path} script #{idx}:\n{res.stderr}")
            checked += 1
assert checked > 0, "web/*.html 中所有 <script> 块均为空"
print(f"[check]   通过（已校验 {len(html_files)} 个页面共 {checked} 个内联 <script> 块）")
PY
}

run_contract_tests() {
  echo "[check] 4/4 运行开发契约守卫单测（tests/test_dev_contracts.py）..."
  if [[ -n "$VERBOSE_FLAG" ]]; then
    python3 -B -m unittest tests/test_dev_contracts.py "$VERBOSE_FLAG"
  else
    python3 -B -m unittest tests/test_dev_contracts.py
  fi
}

run_all_tests() {
  echo "[check] 4/4 运行全量隔离单元测试（tests/ 与 scripts/ninfer/tests/）..."
  if [[ -n "$VERBOSE_FLAG" ]]; then
    python3 -B -m unittest discover -s tests "$VERBOSE_FLAG"
    python3 -B -m unittest discover -s scripts/ninfer/tests "$VERBOSE_FLAG"
  else
    python3 -B -m unittest discover -s tests
    python3 -B -m unittest discover -s scripts/ninfer/tests
  fi
}

case "$MODE" in
  contracts)
    run_contract_tests
    ;;
  fast)
    run_shell_check
    run_py_compile_check
    run_web_js_check
    run_contract_tests
    ;;
  all)
    run_shell_check
    run_py_compile_check
    run_web_js_check
    run_all_tests
    ;;
esac

echo "[check] 全部校验通过（模式：${MODE}）"
