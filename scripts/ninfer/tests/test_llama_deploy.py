"""离线验证 llama-server 的 CUDA 归档选择、恢复、编译与回传。"""

import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch


REMOTE = Path(__file__).resolve().parents[1] / "deploy-unified-remote.sh"
SCRIPT = REMOTE.read_text(encoding="utf-8")
INSTALL = SCRIPT[SCRIPT.index("verify_llama_server_cuda()"):SCRIPT.index("install_sd_server()")]
ARCH = SCRIPT[SCRIPT.index('NINFER_ALL_ARCH=""'):SCRIPT.index('log "开始远端统一部署流程')]
BACKFILL = SCRIPT[SCRIPT.index('        if [ "$LLAMA_SERVER_FRESH_INSTALL"'):SCRIPT.index('        if [ "$SD_SERVER_FRESH_INSTALL"')]


class TestLlamaRuntime(unittest.TestCase):
    def test_cache_contracts(self):
        self.assertIn("LLAMA_SERVER_FRESH_INSTALL=0", SCRIPT)
        self.assertIn('llama-server-ubuntu-x64-${LLAMA_CUDA_TAG}-${LLAMA_GPU_ARCH}.tar.gz', ARCH)
        self.assertIn('llama-server-ubuntu-x64-cuda-${LLAMA_GPU_ARCH}.tar.gz', INSTALL)
        self.assertIn('llama-server-ubuntu-x64-cuda.tar.gz', INSTALL)
        self.assertNotIn('rm -rf "${CONTENT_ROOT}/llama.cpp"', INSTALL)
        self.assertIn('--replace-existing', BACKFILL)
        self.assertIn('nvidia-smi --query-gpu=compute_cap --format=csv,noheader', ARCH)
        self.assertIn('verify_llama_server_cuda "$dir"', INSTALL)
        self.assertIn('-DCMAKE_CUDA_ARCHITECTURES=${LLAMA_CUDA_ARCH}', INSTALL)
        self.assertIn('"${cmake_arch_args[@]}"', INSTALL)
        self.assertEqual(INSTALL.count("LLAMA_SERVER_FRESH_INSTALL=1"), 1)
        self.assertNotIn("/releases", INSTALL)
        self.assertNotIn("ldd", INSTALL)
        self.assertIn("CUDA[0-9]+:", INSTALL)
        self.assertLess(INSTALL.index("if ! fetch_drive_named_archive"), INSTALL.index("if install_llama_archive"))
        self.assertLess(INSTALL.index("if install_llama_archive"), INSTALL.index("LLAMA_DRIVE_CACHE_INVALID=1"))
        self.assertIn('if [ "$name" = "$REMOTE_LLAMA_ARC" ]', INSTALL)
        self.assertIn('if [ "$LLAMA_SERVER_FRESH_INSTALL" -eq 1 ] && [ -n "$REMOTE_LLAMA_ARC" ]', BACKFILL)
        self.assertLess(SCRIPT.index('if [ "$AUTO_CACHE" = "true" ]'), SCRIPT.index("/health 2>/dev/null"))
        self.assertLess(SCRIPT.index("/health 2>/dev/null"), SCRIPT.index(BACKFILL))
        self.assertIn('trap cleanup_backfill EXIT', SCRIPT)
        self.assertIn('nice -n 15 tar -czf "$BACKFILL_ARC" -C "${CONTENT_ROOT}/llama.cpp" .', BACKFILL)
        self.assertIn('nice -n 15 python3 "$RESTORE_PY" --root "$CONTENT_ROOT" --upload-archive "$BACKFILL_ARC" '
                      '--remote-name "$REMOTE_LLAMA_ARC" --drive-api "$SNAP_API"', BACKFILL)
        self.assertIn('rm -f "$BACKFILL_ARC"', BACKFILL)
        self.assertNotIn("rclone", BACKFILL)


class TestDriveRuntimeRepair(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.local = self.root / "archive"
        self.local.write_bytes(b"good")
        self.name = "llama-server-ubuntu-x64-cu13-sm80.tar.gz"
        spec = importlib.util.spec_from_file_location("llama_test_cache", REMOTE.with_name("restore_cache.py"))
        self.cache = importlib.util.module_from_spec(spec)
        # Windows 没有 fcntl。仅在测试模块导入期间替代进程锁，其余文件操作均使用真实临时目录。
        modules = {spec.name: self.cache}
        if os.name != "posix":
            modules["fcntl"] = MagicMock()
        with patch.dict(sys.modules, modules):
            spec.loader.exec_module(self.cache)
        self.cache.UPLOAD_LOCK = self.root / "lock"

    def test_mounted_equal_size_and_failed_replace(self):
        drive = self.root / "drive"
        drive.mkdir()
        target = drive / self.name
        target.write_bytes(b"junk")
        with patch.object(self.cache, "load_drive_api_config", return_value=None):
            upload = self.cache.upload_runtime_archive_to_drive
            upload(self.local, self.name, drive)
            self.assertEqual(target.read_bytes(), b"junk")
            with patch.object(os, "replace", side_effect=OSError("failed")) as replace:
                upload(self.local, self.name, drive, replace_existing=True)
                replace.assert_called_once()
            self.assertEqual(target.read_bytes(), b"junk")
            upload(self.local, self.name, drive, replace_existing=True)
            self.assertEqual(target.read_bytes(), b"good")
            self.assertEqual(list(drive.iterdir()), [target])

    def test_concurrent_publication_is_preserved(self):
        cache = self.cache
        drive = self.root / "drive"
        drive.mkdir()
        target = drive / self.name
        target.write_bytes(b"another runtime")
        with patch.object(cache, "load_drive_api_config", return_value=None):
            cache.upload_runtime_archive_to_drive(self.local, self.name, drive)
            self.assertEqual(target.read_bytes(), b"another runtime")

        cfg = {"folder_id": "folder_01", "access_token": "stub", "files": {self.name: {"id": "original_01"}}}
        live = {"files": [{"name": self.name, "id": "new_file_02", "parents": ["folder_01"], "size": "15"}]}
        for repair, listing in ((False, live), (True, live), (True, {"files": []})):
            with self.subTest(repair=repair, listing=listing), \
                 patch.object(cache, "load_drive_api_config", return_value=cfg), \
                 patch.object(cache.shutil, "which", return_value="curl"), \
                 patch.object(cache, "_drive_api_request_json", return_value=listing) as requests, \
                 patch.object(cache, "_drive_api_resumable_upload") as upload:
                cache.upload_runtime_archive_to_drive(self.local, self.name, None, replace_existing=repair)
                requests.assert_called_once()
                upload.assert_not_called()

    def test_mounted_corruption_does_not_authorize_api_repair_without_snapshot_id(self):
        cache = self.cache
        cfg = {"folder_id": "folder_01", "access_token": "stub", "files": {}}
        live = {"files": [{"id": fid, "name": self.name, "parents": ["folder_01"]}
                          for fid in ("valid_001", "valid_002")]}
        with patch.object(cache, "load_drive_api_config", return_value=cfg), \
             patch.object(cache.shutil, "which", return_value="curl"), \
             patch.object(cache, "_drive_api_request_json", return_value=live) as requests, \
             patch.object(cache, "_drive_api_resumable_upload") as upload:
            cache.upload_runtime_archive_to_drive(self.local, self.name, None, replace_existing=True)
            requests.assert_called_once()
            self.assertEqual(requests.call_args.kwargs.get("method", "GET"), "GET")
            upload.assert_not_called()

    def test_drive_patch_before_duplicate_cleanup(self):
        cache = self.cache
        cfg = {"folder_id": "folder_01", "access_token": "test-placeholder", "files": {self.name: {"id": "object_02"}}}
        entry = {"name": self.name, "size": "4", "parents": [cfg["folder_id"]],
                 "version": "5", "modifiedTime": "2026-03-01T12:00:00Z"}
        first = {"files": [dict(entry, id="object_02"), dict(entry, id="other_001", name="other.tar.gz"),
                           dict(entry, id="other_002", parents=["other_dir"])], "nextPageToken": "page2"}
        second = {"files": [dict(entry, id="object_01"), dict(entry, id="object_02")]}
        damaged = dict(entry, id="object_02", version="6")
        duplicate = dict(entry, id="object_01")
        for case, post in (
            ("upload_failed", None),
            ("unchanged", {"files": [damaged, duplicate, dict(entry, id="new_object")]}),
            ("absent", {"files": [damaged]}),
            ("renamed", {"files": [damaged, dict(duplicate, name="renamed.tar.gz")]}),
            ("moved", {"files": [damaged, dict(duplicate, parents=["other_dir"])]}),
            ("updated", {"files": [damaged, dict(duplicate, version="6")]}),
            ("modified", {"files": [damaged, dict(duplicate, modifiedTime="2026-03-01T12:00:01Z")]}),
            ("unverified", {"files": [damaged, dict(duplicate, version=None)]}),
            ("incomplete", {"files": [damaged, duplicate], "incompleteSearch": True}),
            ("probe_failed", OSError("offline")),
        ):
            success = case != "upload_failed"
            with self.subTest(case=case), \
                 patch.object(cache, "load_drive_api_config", return_value=cfg), \
                 patch.object(cache.shutil, "which", return_value="curl"), \
                 patch.object(cache, "drive_api_remote_free_bytes", return_value=None), \
                 patch.object(cache, "_drive_api_request_json", side_effect=[first, second, post, {}]) as requests, \
                 patch.object(cache.urllib.request, "urlopen") as init, \
                 patch.object(cache.subprocess, "run") as put:
                init.return_value.__enter__.return_value.headers = {"Location": cache.DRIVE_UPLOAD_BASE + "/files/session"}
                put.return_value = subprocess.CompletedProcess([], 0 if success else 1, '{"id":"object_02"}')
                cache.upload_runtime_archive_to_drive(self.local, self.name, None, replace_existing=True)
                init.assert_called_once()
                req = init.call_args.args[0]
                self.assertEqual(req.get_method(), "PATCH")
                self.assertEqual(req.full_url, cache.DRIVE_UPLOAD_BASE + "/files/object_02?uploadType=resumable")
                self.assertIn("pageToken=page2", requests.call_args_list[1].args[1])
                self.assertEqual(requests.call_count, 2 + int(success) + int(case == "unchanged"))
                for call in requests.call_args_list[:2 + int(success)]:
                    self.assertEqual(call.kwargs.get("method", "GET"), "GET")
                    self.assertIn("version", call.args[1])
                    self.assertIn("modifiedTime", call.args[1])
                if case == "unchanged":
                    requests.assert_called_with(cfg["access_token"], cache.DRIVE_API_BASE + "/files/object_01",
                                                method="PATCH", payload={"trashed": True})

    def test_failed_live_probe_does_not_create_duplicate(self):
        cache = self.cache
        with patch.object(cache, "load_drive_api_config", return_value={"folder_id": "folder_01", "access_token": "stub"}), \
             patch.object(cache.shutil, "which", return_value="curl"), \
             patch.object(cache, "_drive_api_request_json", side_effect=OSError), \
             patch.object(cache, "_drive_api_resumable_upload") as upload:
            cache.upload_runtime_archive_to_drive(self.local, self.name, None, replace_existing=True)
            upload.assert_not_called()


@unittest.skipUnless(os.name == "posix" and shutil.which("bash"), "需要可运行的 POSIX Bash")
class TestLlamaRuntimeBash(unittest.TestCase):
    def test_bash_syntax(self):
        subprocess.run(["bash", "-n", str(REMOTE)], check=True, timeout=10)

    def test_arch_resolution(self):
        code = r"""
ENGINE=llama.cpp
GPU_ID="$1"
probe="$2"
nvidia-smi() { printf '%s\n' "$probe" 7.5; }
nvcc() { echo "Cuda compilation tools, release 13.0, V13.0"; }
""" + ARCH + r"""
echo "$NINFER_ALL_CUDA_ARCH/$LLAMA_CUDA_ARCH/$LLAMA_GPU_ARCH/$REMOTE_LLAMA_ARC"
"""
        def resolve(gpu, cap):
            return subprocess.check_output(["bash", "-euo", "pipefail", "-c", code, "test", gpu, cap],
                                           text=True, timeout=10).strip()

        for gpu, cap in (("a100", "80"), ("a100_std", "80"), ("h100", "90"), ("g4", "120"), ("l4", "89"), ("t4", "75")):
            with self.subTest(gpu=gpu):
                self.assertEqual(resolve(gpu, "8.6"), f"{cap}/{cap}/sm{cap}/llama-server-ubuntu-x64-cu13-sm{cap}.tar.gz")
        self.assertEqual(resolve("", "12.0"), "/120/sm120/llama-server-ubuntu-x64-cu13-sm120.tar.gz")
        for bad in ("", "8.0;bad", "1234", "8.0.1"):
            self.assertEqual(resolve("unknown", bad), "///")

    @staticmethod
    def make_server(folder, devices="CUDA0: Fake GPU", rc=0):
        folder.mkdir(parents=True, exist_ok=True)
        server = folder / "llama-server"
        server.write_text(
            '#!/bin/sh\ncase "$1" in\n--version) exit 0;;\n'
            f'--list-devices) echo "{devices}"; exit {rc};;\n*) exit 1;;\nesac\n', encoding="utf-8")
        server.chmod(0o755)

    def test_devices_required_even_with_cuda_libraries(self):
        code = INSTALL
        code += '\nldd() { echo "$LINKS"; }\nverify_llama_server_cuda "$PWD"\n'
        linked = "libcudart.so.13 => /cuda/libcudart.so.13 (0x123)"
        ancient = "error: unknown option: --list-devices"
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "libggml-cuda.so.1").touch()
            for devices, rc, deps, ok in (
                ("CPU", 0, "", False), ("Available devices:", 0, linked, False),
                ("libcudart.so.13: cannot open shared object file", 1, linked, False),
                ("CUDA0: Fake GPU", 1, linked, False), ("  CUDA0: Fake GPU", 0, "", True),
                ("CUDA0: Tesla T4", 0, linked, True), ("CUDA0: NVIDIA A100-SXM4-80GB", 0, "", True),
                ("ggml_cuda_init: found 0 CUDA devices", 0, linked, False),
                ("CUDA: no devices", 0, linked, False), ("CUDA0 unavailable", 0, linked, False),
                (ancient, 1, linked, False), (ancient, 1, "", False),
                (ancient, 1, linked + "\nlibggml.so => not found", False),
            ):
                with self.subTest(devices=devices, deps=deps):
                    self.make_server(root, devices, rc)
                    res = subprocess.run(["bash", "-euo", "pipefail", "-c", code], cwd=root, timeout=10,
                                         env={**os.environ, "LINKS": deps})
                    self.assertEqual(res.returncode, 0 if ok else 1)

    # BASH_ENV 函数优先于脚本重置的系统 PATH。保持部署脚本原样运行，隔离所有外部副作用。
    STUBS = r"""
pkill() { :; }
pgrep() { return 1; }
apt-get() { :; }
sleep() { :; }
nvcc() { echo 'Cuda compilation tools, release 13.0, V13.0'; }
git() { mkdir -p "${!#}"; }
rm() {
  local arg args=()
  for arg in "$@"; do
    case "$arg" in
      /root/*|"") continue ;;
      -*|"$PWD"/*) args+=("$arg") ;;
      *) echo "unexpected rm path: $arg" >&2; exit 70 ;;
    esac
  done
  command rm "${args[@]}"
}
mktemp() {
  if [[ "$1" = /tmp/* ]]; then
    command mktemp "$PWD/tmp/${1##*/}"
  else
    command mktemp "$@"
  fi
}
cmake() {
  echo "$*" >> cmake.log
  if [ "$1" = --build ]; then
    [ "$CASE" != fail ] || return 1
    mkdir -p "$2/bin"
    cp -a good/. "$2/bin/"
  fi
}
mv() {
  if [ "$1" = -T ] && [[ "$2" = "$PWD"/.llama-install.*/build/bin ]] && [ "$CASE" = rename_error ]; then
    return 1
  fi
  command mv "$@" || return 1
  if [ "$1" = -T ] && [ "$2" = "$PWD/llama.cpp" ] && [ "$CASE" = rename_term ]; then
    kill -TERM "$BASHPID"
  fi
}
curl() {
  if [[ "${!#}" = */health ]]; then
    if [ ! -f health ]; then
      echo 302 > health
      echo 302
    else
      echo 200 >> health
      echo 200
    fi
    return 0
  fi
  if [ "$CASE" = transport ] && [[ "${!#}" = */files/runtime_01\?* ]]; then
    touch download_failed
    return 28
  fi
  touch unexpected_download
  return 1
}
nice() {
  [ "$1" = "-n" ] && [ "$2" = 15 ] || exit 71
  shift 2
  if [ "$1" = tar ]; then "$@"; return; fi
  if [ "$5" = "--upload-archive" ]; then
    [ "$(tail -1 health)" = 200 ] || exit 72
    tar -tzf "$6" | grep -Fx './llama-server' || exit 73
    echo "$6" >> archives
    echo "$8" >> uploads
    [[ "${!#}" = --replace-existing ]] && touch repair
    if [ "$CASE" = terminate ]; then
      kill -TERM "$BASHPID"
      exit 74
    fi
    [ "$CASE" != upload_error ] || return 1
  fi
  "$@"
}
"""

    def run_deploy(self, root, case):
        for name in ("tmp", "drive/MyDrive/LLM_Models"):
            (root / name).mkdir(parents=True)
        self.make_server(root / "good")
        self.make_server(root / "cpu", "CPU")
        (root / "cpu/libggml-cuda.so").touch()
        runtime = root / "llama.cpp"
        self.make_server(runtime, "CUDA0: Fake GPU" if case == "local" else "CPU")
        (runtime / "sentinel").write_text("user files", encoding="utf-8")
        if case == "managed":
            (runtime / ".colab-console-managed").touch()
        drive = root / "drive/MyDrive/LLM_Models"
        primary = "llama-server-ubuntu-x64-cu13-sm89.tar.gz"
        for kind, filename in (("scoped", primary), ("arch", "llama-server-ubuntu-x64-cuda-sm89.tar.gz"),
                               ("generic", "llama-server-ubuntu-x64-cuda.tar.gz")):
            if kind == "scoped" and case in ("missing", "transport"):
                continue
            with tarfile.open(drive / filename, "w:gz") as arc:
                arc.add(root / ("good" if kind == case else "cpu"), arcname=".")
        if case == "transport":
            manifest = {"access_token": "stub", "files": {primary: {"id": "runtime_01"}}}
            (root / ".drive-api.json").write_text(json.dumps(manifest), encoding="utf-8")
        spec = {"engine": "llama.cpp", "gpu_id": "l4", "auto_cache_drive": case != "disabled"}
        (root / "deploy-spec.json").write_text(json.dumps(spec), encoding="utf-8")
        (root / "stubs.sh").write_text(self.STUBS, encoding="utf-8")
        (root / "restore_cache.py").write_text("import sys\nsys.exit(0)\n", encoding="utf-8")
        # exec 后接管原进程的后台回传子进程，等 EXIT 清理完再断言。
        (root / "supervise.py").write_text(
            "import os\nfrom pathlib import Path\nPath('supervised').touch()\n"
            "try:\n    os.wait()\nexcept ChildProcessError:\n    pass\n", encoding="utf-8")
        env = dict(os.environ, COLAB_CONTENT_ROOT=str(root), COLAB_DRIVE_API_DIR=str(root / "drive-config"),
                   COLAB_HF_TOKEN_DIR=str(root / "hf"), CASE=case, BASH_ENV=str(root / "stubs.sh"),
                   DEPLOY_DISK_FREE_BYTES_OVERRIDE=str(20 * 1024 ** 3))
        result = subprocess.run(["bash", str(REMOTE)], cwd=root, env=env, timeout=20, text=True, capture_output=True)
        log = (root / "logs/deploy-unified.log").read_text(encoding="utf-8")
        expected_rc = {"fail": 1, "rename_error": 1, "rename_term": 143}.get(case, 0)
        self.assertEqual(result.returncode, expected_rc, log + result.stderr)
        self.assertFalse((root / "unexpected_download").exists())
        self.assertEqual((root / "download_failed").exists(), case == "transport")
        self.assertFalse(list(root.glob(".llama-install.*")), log)
        self.assertFalse(list((root / "tmp").iterdir()), log)
        backups = list(root.glob("llama.cpp.bak.*"))
        if expected_rc or case == "local":
            self.assertEqual((runtime / "sentinel").read_text(), "user files")
            self.assertFalse(backups)
            self.assertFalse((runtime / ".colab-console-managed").exists())
        else:
            self.assertTrue((runtime / ".colab-console-managed").is_file())
            self.assertFalse((runtime / "sentinel").exists())
            if case == "managed":
                self.assertFalse(backups)
            else:
                self.assertEqual(len(backups), 1)
                self.assertEqual((backups[0] / "sentinel").read_text(), "user files")
        self.assertEqual((root / "supervised").exists(), not expected_rc)
        if expected_rc or case == "disabled":
            self.assertFalse((root / "health").exists())
        else:
            self.assertEqual((root / "health").read_text().splitlines(), ["302", "200"])
        if case in ("local", "scoped", "arch", "generic"):
            self.assertFalse((root / "cmake.log").exists())
        else:
            self.assertIn("-DCMAKE_CUDA_ARCHITECTURES=89", (root / "cmake.log").read_text())
        if expected_rc or case in ("disabled", "local", "scoped", "arch", "generic"):
            self.assertFalse((root / "uploads").exists(), log)
        else:
            self.assertEqual((root / "uploads").read_text().splitlines(), [primary], log)
            self.assertEqual((root / "repair").exists(), case not in ("missing", "transport"))
            self.assertFalse(Path((root / "archives").read_text().strip()).exists())

    def test_restore_original_between_renames(self):
        for case in ("rename_error", "rename_term"):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as td:
                self.run_deploy(Path(td), case)

    def test_real_dispatch_replacement_and_backfill(self):
        for case in ("fail", "disabled", "local", "scoped", "arch", "generic", "missing", "transport", "build", "managed",
                     "upload_error", "terminate"):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as td:
                self.run_deploy(Path(td), case)
