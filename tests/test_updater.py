#!/usr/bin/env python3
"""在线版本检测与安全远程热更新单元测试（含真实 tar 归档、回滚与 HTTP 接口接缝）。"""

import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR / "app"))

import server  # noqa: E402
import updater  # noqa: E402


def _make_release_tarball(dest_path, files_map, top_dir="panda-z519-colab-gpu-console-abc1234", extra_members=None):
    """构造真实 .tar.gz 源码归档用于端到端安全解压与替换测试。"""
    with tarfile.open(dest_path, "w:gz") as tf:
        for rel, content in files_map.items():
            data = content.encode("utf-8") if isinstance(content, str) else content
            info = tarfile.TarInfo(name=f"{top_dir}/{rel}" if top_dir else rel)
            info.size = len(data)
            info.mode = 0o644
            tf.addfile(info, io.BytesIO(data))
        for item in (extra_members or []):
            tf.addfile(item[0], item[1])


class UpdaterUnitTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="test-updater-"))
        self.root = self.tmp / "app_root"
        self.private = self.root / "private"
        (self.root / "app").mkdir(parents=True)
        (self.root / "web").mkdir(parents=True)
        (self.root / "scripts" / "ninfer").mkdir(parents=True)
        (self.private / "credentials").mkdir(parents=True)

        (self.root / "app" / "server.py").write_text('APP_VERSION = "6.2.0"\n', encoding="utf-8")
        (self.root / "web" / "index.html").write_text("<html>v6.2.0</html>\n", encoding="utf-8")
        (self.root / "scripts" / "ninfer" / "demo.sh").write_text("#!/bin/bash\necho v6.2.0\n", encoding="utf-8")
        (self.root / "colab.sh").write_text("#!/bin/bash\necho old\n", encoding="utf-8")
        (self.root / "requirements.txt").write_text("google-colab-cli==0.8.1\nkeyring==25.7.0\n", encoding="utf-8")
        (self.private / "credentials" / "ninfer.env").write_text("API_TOKEN=keep-secret\n", encoding="utf-8")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_semver_parsing_and_comparison(self):
        self.assertTrue(updater.is_newer_version("v6.2.1", "6.2.0"))
        self.assertTrue(updater.is_newer_version("6.3.0", "6.2.9"))
        self.assertTrue(updater.is_newer_version("6.2.0", "6.2.0-rc.1"))
        self.assertFalse(updater.is_newer_version("v6.2.0", "6.2.0"))
        self.assertFalse(updater.is_newer_version("6.1.9", "6.2.0"))
        self.assertFalse(updater.is_newer_version("invalid-tag", "6.2.0"))

    def test_trusted_download_url_and_managed_paths(self):
        repo = "panda-z519/colab-gpu-console"
        self.assertTrue(updater.is_trusted_download_url(f"https://api.github.com/repos/{repo}/tarball/v6.3.0", repo))
        self.assertTrue(updater.is_trusted_download_url(f"https://codeload.github.com/{repo}/legacy.tar.gz/v6.3.0", repo))
        self.assertFalse(updater.is_trusted_download_url(f"http://api.github.com/repos/{repo}/tarball/v6.3.0", repo))
        self.assertFalse(updater.is_trusted_download_url("https://evil.example.com/tarball/v6.3.0", repo))
        self.assertFalse(updater.is_trusted_download_url("https://api.github.com/repos/other/repo/tarball/v6.3.0", repo))
        # 拒绝端口篡改、凭据段与路径穿越 URL
        self.assertFalse(updater.is_trusted_download_url(f"https://api.github.com:8443/repos/{repo}/tarball/v6.3.0", repo))
        self.assertFalse(updater.is_trusted_download_url(f"https://user@api.github.com/repos/{repo}/tarball/v6.3.0", repo))
        self.assertFalse(updater.is_trusted_download_url(f"https://api.github.com/repos/{repo}/tarball/../../../other/evil/tarball/v1", repo))
        self.assertFalse(updater.is_trusted_download_url(f"https://api.github.com/repos/{repo}/tarball/%2e%2e/evil", repo))

        # release_url 必须拦截 javascript: 与非指定仓库链接
        self.assertTrue(updater.sanitize_release_url("javascript:alert(1)", repo, "v6.3.0").startswith(f"https://github.com/{repo}/"))
        self.assertTrue(updater.sanitize_release_url("https://evil.example.com/phish", repo, "v6.3.0").startswith(f"https://github.com/{repo}/"))
        self.assertEqual(
            updater.sanitize_release_url(f"https://github.com/{repo}/releases/tag/v6.3.0", repo, "v6.3.0"),
            f"https://github.com/{repo}/releases/tag/v6.3.0",
        )

        # 跨主机重定向必须剥离 Authorization 头
        handler = updater._SafeGitHubRedirectHandler()
        orig_req = urllib.request.Request(
            f"https://api.github.com/repos/{repo}/tarball/v6.3.0",
            headers={"Authorization": "Bearer ghp_secret_token", "User-Agent": "test"},
        )
        redir_req = handler.redirect_request(
            orig_req,
            None,
            302,
            "Found",
            {},
            f"https://codeload.github.com/{repo}/legacy.tar.gz/v6.3.0",
        )
        self.assertIsNotNone(redir_req)
        self.assertNotIn("Authorization", redir_req.headers)
        self.assertNotIn("Authorization", redir_req.unredirected_hdrs)

        self.assertTrue(updater.is_managed_rel_path("app/server.py"))
        self.assertTrue(updater.is_managed_rel_path("web/index.html"))
        self.assertTrue(updater.is_managed_rel_path("README.md"))
        self.assertFalse(updater.is_managed_rel_path("private/credentials/ninfer.env"))
        self.assertFalse(updater.is_managed_rel_path(".env"))
        self.assertFalse(updater.is_managed_rel_path(".git/config"))
        self.assertFalse(updater.is_managed_rel_path("../outside.py"))

    def test_safe_extract_blocks_traversal_symlink_and_ignores_private(self):
        # 1) 即使归档包含合法核心文件，夹带 ../top/app/evil.py 或 /top/app/evil.py 也必须明确因路径非法/穿越被拦截
        bad_tar = self.tmp / "traversal.tar.gz"
        _make_release_tarball(
            bad_tar,
            {
                "top/app/server.py": "x=1\n",
                "top/web/index.html": "<html/>",
                "../top/app/evil.py": "print(1)\n",
            },
            top_dir="",
        )
        with self.assertRaisesRegex(ValueError, "路径穿越"):
            updater.safe_extract_managed_tarball(bad_tar, self.tmp / "stage1")

        abs_tar = self.tmp / "abs.tar.gz"
        _make_release_tarball(
            abs_tar,
            {
                "top/app/server.py": "x=1\n",
                "top/web/index.html": "<html/>",
                "/top/app/evil.py": "print(1)\n",
            },
            top_dir="",
        )
        with self.assertRaisesRegex(ValueError, "非法路径"):
            updater.safe_extract_managed_tarball(abs_tar, self.tmp / "stage1b")

        # 2) 符号链接必须报错拦截
        sym_tar = self.tmp / "symlink.tar.gz"
        sym_info = tarfile.TarInfo(name="top/app/link.py")
        sym_info.type = tarfile.SYMTYPE
        sym_info.linkname = "/etc/passwd"
        _make_release_tarball(
            sym_tar,
            {"app/server.py": "x=1\n", "web/index.html": "<html/>"},
            extra_members=[(sym_info, None)],
        )
        with self.assertRaises(ValueError):
            updater.safe_extract_managed_tarball(sym_tar, self.tmp / "stage2")

        # 3) 合法归档中的 private/ 与 .env 必须被自动跳过，绝不提取
        ok_tar = self.tmp / "clean.tar.gz"
        _make_release_tarball(
            ok_tar,
            {
                "app/server.py": 'APP_VERSION = "6.3.0"\n',
                "web/index.html": "<html>v6.3.0</html>\n",
                "private/credentials/ninfer.env": "API_TOKEN=hacked\n",
                ".env": "COLAB_CONSOLE_AUTH_TOKEN=hacked\n",
            },
        )
        stage3 = self.tmp / "stage3"
        extracted = updater.safe_extract_managed_tarball(ok_tar, stage3)
        self.assertEqual(extracted, ["app/server.py", "web/index.html"])
        self.assertFalse((stage3 / "private").exists())
        self.assertFalse((stage3 / ".env").exists())

    def test_end_to_end_apply_update_with_backup_and_restart_callback(self):
        release_tar = self.tmp / "v6.3.0.tar.gz"
        _make_release_tarball(
            release_tar,
            {
                "app/server.py": 'APP_VERSION = "6.3.0"\n',
                "web/index.html": "<html>v6.3.0</html>\n",
                "colab.sh": "#!/bin/bash\necho v6.3.0\n",
                "scripts/ninfer/demo.sh": "#!/bin/bash\necho new\n",
                "requirements.txt": "google-colab-cli==0.8.1\nkeyring==25.7.0\n",
                "private/credentials/ninfer.env": "API_TOKEN=should-never-overwrite\n",
            },
        )
        restarted = []
        mgr = updater.UpdateManager(
            root_dir=self.root,
            private_dir=self.private,
            current_version="6.2.0",
            restart_callback=lambda ver: restarted.append(ver),
        )
        fake_release = {
            "tag_name": "v6.3.0",
            "name": "v6.3.0 正式版",
            "body": "新增在线更新功能",
            "html_url": "https://github.com/panda-z519/colab-gpu-console/releases/tag/v6.3.0",
            "tarball_url": "https://api.github.com/repos/panda-z519/colab-gpu-console/tarball/v6.3.0",
            "published_at": "2026-12-28T10:00:00Z",
        }

        def fake_download(url, repo, user_agent, dest_path, **_kw):
            shutil.copy2(release_tar, dest_path)
            return Path(dest_path).stat().st_size

        with mock.patch.object(updater, "_http_get_json", return_value=fake_release), \
             mock.patch.object(updater, "_download_tarball", side_effect=fake_download):
            snap = mgr.check_for_updates(force=True)
            self.assertTrue(snap["has_update"])
            self.assertEqual(snap["latest_version"], "6.3.0")

            ok, code, msg, final_snap = mgr.start_update(force_check=False, async_run=False)
            self.assertTrue(ok, msg)
            self.assertEqual(code, 200)
            self.assertEqual(restarted, ["6.3.0"])
            self.assertEqual(final_snap["apply_state"]["stage"], "restarting")

        # 验证代码已原子更新且保留可执行权限，同时 private/ 凭据纹丝不动
        self.assertIn("6.3.0", (self.root / "app" / "server.py").read_text(encoding="utf-8"))
        self.assertIn("6.3.0", (self.root / "web" / "index.html").read_text(encoding="utf-8"))
        self.assertTrue(os.access(str(self.root / "colab.sh"), os.X_OK))
        self.assertEqual(
            (self.private / "credentials" / "ninfer.env").read_text(encoding="utf-8"),
            "API_TOKEN=keep-secret\n",
        )
        # 验证备份与持久化记录存在
        self.assertTrue(Path(final_snap["apply_state"]["backup_dir"]).is_dir())
        self.assertTrue((self.private / "update-state.json").is_file())

    def test_requirements_change_blocks_blind_hot_update(self):
        release_tar = self.tmp / "v7.0.0.tar.gz"
        _make_release_tarball(
            release_tar,
            {
                "app/server.py": 'APP_VERSION = "7.0.0"\n',
                "web/index.html": "<html>v7.0.0</html>\n",
                "requirements.txt": "google-colab-cli==0.9.0\nkeyring==25.7.0\n",
            },
        )
        restarted = []
        mgr = updater.UpdateManager(
            root_dir=self.root,
            private_dir=self.private,
            current_version="6.2.0",
            restart_callback=lambda ver: restarted.append(ver),
        )
        fake_release = {
            "tag_name": "v7.0.0",
            "tarball_url": "https://api.github.com/repos/panda-z519/colab-gpu-console/tarball/v7.0.0",
        }
        def fake_dl(_url, repo, user_agent, dest_path, **_kw):
            shutil.copy2(release_tar, dest_path)
            return Path(dest_path).stat().st_size

        with mock.patch.object(updater, "_http_get_json", return_value=fake_release), \
             mock.patch.object(updater, "_download_tarball", side_effect=fake_dl):
            ok, code, msg, snap = mgr.start_update(force_check=True, async_run=False)
            self.assertFalse(ok)
            self.assertEqual(code, 409)
            self.assertTrue(snap["apply_state"]["requires_rebuild"])
            self.assertEqual(restarted, [])
            # 确认旧代码未被覆盖
            self.assertIn("6.2.0", (self.root / "app" / "server.py").read_text(encoding="utf-8"))

    def test_apply_rolls_back_on_write_failure(self):
        stage = self.tmp / "stage_rb"
        (stage / "app").mkdir(parents=True)
        (stage / "web").mkdir(parents=True)
        (stage / "app" / "server.py").write_text('APP_VERSION = "6.3.0"\n', encoding="utf-8")
        (stage / "web" / "index.html").write_text("<html>new</html>\n", encoding="utf-8")

        real_replace = Path.replace
        calls = {"n": 0}

        def flaky_replace(self_path, target):
            calls["n"] += 1
            if calls["n"] == 2:
                raise OSError("disk full simulated")
            return real_replace(self_path, target)

        with mock.patch.object(Path, "replace", flaky_replace):
            with self.assertRaises(RuntimeError):
                updater._apply_staged_with_rollback(
                    self.root,
                    self.private,
                    stage,
                    ["app/server.py", "web/index.html"],
                    "6.2.0",
                )

        # 第一个已被替换的文件必须成功回滚回 6.2.0，且不得残留 .upd. 隐藏临时文件
        self.assertEqual((self.root / "app" / "server.py").read_text(encoding="utf-8"), 'APP_VERSION = "6.2.0"\n')
        self.assertEqual((self.root / "web" / "index.html").read_text(encoding="utf-8"), "<html>v6.2.0</html>\n")
        leftover = list(self.root.rglob("*.upd.*"))
        self.assertEqual(leftover, [], f"回滚后不应残留临时文件：{leftover}")

    def test_check_falls_back_to_tags_when_release_404_and_skips_prerelease(self):
        mgr = updater.UpdateManager(root_dir=self.root, private_dir=self.private, current_version="6.2.0")

        def fake_get(url, _ua, timeout=10.0):
            if url.endswith("/releases/latest"):
                raise urllib.error.HTTPError(url, 404, "Not Found", {}, None)
            return [
                {"name": "v6.9.0-alpha.1", "tarball_url": "https://api.github.com/repos/panda-z519/colab-gpu-console/tarball/v6.9.0-alpha.1"},
                {"name": "v6.2.5", "tarball_url": "https://api.github.com/repos/panda-z519/colab-gpu-console/tarball/v6.2.5"},
                {"name": "v6.1.0", "tarball_url": "https://api.github.com/repos/panda-z519/colab-gpu-console/tarball/v6.1.0"},
            ]

        with mock.patch.object(updater, "_http_get_json", side_effect=fake_get):
            snap = mgr.check_for_updates(force=True)
            self.assertTrue(snap["has_update"])
            self.assertEqual(snap["latest_version"], "6.2.5")

    def test_auto_update_failure_triggers_cooldown(self):
        mgr = updater.UpdateManager(root_dir=self.root, private_dir=self.private, current_version="6.2.0")
        fake_rel = {
            "tag_name": "v6.4.0",
            "tarball_url": "https://api.github.com/repos/panda-z519/colab-gpu-console/tarball/v6.4.0",
        }
        with mock.patch.object(updater, "_http_get_json", return_value=fake_rel), \
             mock.patch.object(updater, "_download_tarball", side_effect=RuntimeError("network broken")):
            ok, _, _, _ = mgr.start_update(force_check=True, async_run=False)
            self.assertFalse(ok)
            # 刚失败的同版本在冷却期内不得被 maybe_run_auto_update 重复触发
            self.assertFalse(mgr.maybe_run_auto_update(auto_update_enabled=True))

    def test_etag_304_preserves_cache_and_zero_interval_skips_auto_check(self):
        self.assertEqual(updater.DEFAULT_CHECK_INTERVAL_SEC, 1800)
        mgr = updater.UpdateManager(root_dir=self.root, private_dir=self.private, current_version="6.2.0")
        calls = []

        def fake_etag_get(url, _ua, timeout=10.0, etag=""):
            calls.append((url, etag))
            if not etag:
                return (
                    {
                        "tag_name": "v6.8.0",
                        "name": "v6.8.0 正式版",
                        "body": "定时检测测试说明",
                        "html_url": "https://github.com/panda-z519/colab-gpu-console/releases/tag/v6.8.0",
                        "tarball_url": "https://api.github.com/repos/panda-z519/colab-gpu-console/tarball/v6.8.0",
                    },
                    'W/"etag-v680"',
                    False,
                )
            return None, etag, True

        with mock.patch.object(updater, "_http_get_json_with_etag", side_effect=fake_etag_get):
            # interval_sec=0 表示仅手动检查，自动轮询不得触发网络请求
            snap_manual = mgr.check_for_updates(force=False, interval_sec=0)
            self.assertEqual(len(calls), 0)
            self.assertEqual(snap_manual["check_interval_sec"], 0)

            # 手动强制检查仍应发起请求并缓存 ETag
            snap1 = mgr.check_for_updates(force=True, interval_sec=0)
            self.assertEqual(len(calls), 1)
            self.assertEqual(calls[0][1], "")
            self.assertTrue(snap1["has_update"])
            self.assertEqual(snap1["latest_version"], "6.8.0")
            self.assertEqual(snap1["release_notes"], "定时检测测试说明")

            # 模拟到达下一轮定时检查周期：应携带 If-None-Match 并在 304 时完整保留缓存
            mgr._last_check_monotonic = 0.0
            snap2 = mgr.check_for_updates(force=False, interval_sec=1800)
            self.assertEqual(len(calls), 2)
            self.assertEqual(calls[1][1], 'W/"etag-v680"')
            self.assertTrue(snap2["has_update"])
            self.assertEqual(snap2["latest_version"], "6.8.0")
            self.assertEqual(snap2["release_notes"], "定时检测测试说明")
            self.assertEqual(snap2["error"], "")
            self.assertEqual(snap2["check_interval_sec"], 1800)

            # force=True 同样携带 ETag 零配额校验（304 保留缓存，新版本 200 立即切换）
            mgr._last_force_monotonic = 0.0
            snap3 = mgr.check_for_updates(force=True, interval_sec=1800)
            self.assertEqual(len(calls), 3)
            self.assertEqual(calls[2][1], 'W/"etag-v680"')
            self.assertEqual(snap3["latest_version"], "6.8.0")

            # 前端交互守卫：点击版本号胶囊必须强制查更，且页面加载包含静默检查更新入口
            repo_root = Path(__file__).resolve().parent.parent
            html = (repo_root / "web" / "index.html").read_text(encoding="utf-8")
            self.assertIn('document.getElementById("btnVersionUpdate")?.addEventListener("click", () => openUpdateModal(true))', html)
            self.assertIn("function triggerPageLoadUpdateCheck()", html)


class UpdaterServerIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="test-updater-srv-"))
        self.priv = self.tmp / "private"
        self.log_dir = self.priv / "logs"
        self.log_dir.mkdir(parents=True)
        (self.priv / "credentials").mkdir(parents=True)
        self.orig = {
            "PRIVATE_DIR": server.PRIVATE_DIR,
            "LOG_DIR": server.LOG_DIR,
            "CONFIG_FILE": server.CONFIG_FILE,
            "CONSOLE_AUTH_TOKEN": server.CONSOLE_AUTH_TOKEN,
            "_UPDATE_MANAGER": server._UPDATE_MANAGER,
            "_UPDATE_MANAGER_KEY": server._UPDATE_MANAGER_KEY,
        }
        server.PRIVATE_DIR = self.priv
        server.LOG_DIR = self.log_dir
        server.CONFIG_FILE = self.priv / "console_config.json"
        server.CONSOLE_AUTH_TOKEN = ""
        server._UPDATE_MANAGER = None
        server._UPDATE_MANAGER_KEY = None

        self.httpd = server.ReusableThreadingTCPServer(("127.0.0.1", 0), server.ConsoleHandler)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        for k, v in self.orig.items():
            setattr(server, k, v)
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _req(self, method, path, body=None, headers=None):
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.port}{path}",
            data=body,
            headers=headers or {},
            method=method,
        )
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            try:
                return exc.code, json.loads(exc.read().decode("utf-8"))
            finally:
                exc.close()

    def test_update_endpoints_auth_csrf_and_auto_update_config(self):
        cur_parts = [int(p) for p in str(server.APP_VERSION).lstrip("vV").split(".")[:3]]
        next_ver = f"{cur_parts[0]}.{cur_parts[1] + 1}.0"
        next_tag = f"v{next_ver}"
        fake_rel = {
            "tag_name": next_tag,
            "name": next_tag,
            "body": "远程新版本说明",
            "html_url": f"https://github.com/panda-z519/colab-gpu-console/releases/tag/{next_tag}",
            "tarball_url": f"https://api.github.com/repos/panda-z519/colab-gpu-console/tarball/{next_tag}",
        }
        with mock.patch.object(updater, "_http_get_json", return_value=fake_rel):
            st, data = self._req("GET", "/api/update/status?force=1")
            self.assertEqual(st, 200)
            self.assertTrue(data["ok"])
            self.assertTrue(data["update"]["has_update"])
            self.assertEqual(data["update"]["latest_version"], next_ver)

        # 跨站 POST /api/update/apply 必须被 CSRF 拦截（403）
        st_csrf, _ = self._req(
            "POST",
            "/api/update/apply",
            body=b"{}",
            headers={"Content-Type": "application/json", "Origin": "https://evil.example.com"},
        )
        self.assertEqual(st_csrf, 403)

        # 开启控制台令牌后，未携带令牌访问 /api/update/status 必须返回 401
        server.CONSOLE_AUTH_TOKEN = "secret-console-tok"
        st_unauth, _ = self._req("GET", "/api/update/status")
        self.assertEqual(st_unauth, 401)
        st_authed, _ = self._req("GET", "/api/update/status", headers={"X-Console-Token": "secret-console-tok"})
        self.assertEqual(st_authed, 200)
        server.CONSOLE_AUTH_TOKEN = ""

        # 已有 console_config.json 但未显式设置 autoUpdate 时，必须尊重 COLAB_AUTO_UPDATE 环境变量
        server.CONFIG_FILE.write_text(json.dumps({"mode": "g4"}) + "\n", encoding="utf-8")
        with mock.patch.dict(os.environ, {"COLAB_AUTO_UPDATE": "1"}):
            self.assertTrue(server._is_auto_update_enabled())

        # 通过 /api/config 显式持久化 autoUpdate 开关后，以配置文件为准
        hdrs = {"Content-Type": "application/json", "Origin": f"http://127.0.0.1:{self.port}"}
        st_cfg, cfg_res = self._req("POST", "/api/config", body=json.dumps({"autoUpdate": False}).encode("utf-8"), headers=hdrs)
        self.assertEqual(st_cfg, 200)
        with mock.patch.dict(os.environ, {"COLAB_AUTO_UPDATE": "1"}):
            self.assertFalse(server._is_auto_update_enabled())
        st_cfg2, cfg_res2 = self._req("POST", "/api/config", body=json.dumps({"autoUpdate": True, "updateCheckIntervalSec": 900}).encode("utf-8"), headers=hdrs)
        self.assertEqual(st_cfg2, 200)
        self.assertTrue(cfg_res2["config"]["autoUpdate"])
        self.assertEqual(cfg_res2["config"]["updateCheckIntervalSec"], 900)
        st_interval, interval_res = self._req("GET", "/api/update/status")
        self.assertEqual(st_interval, 200)
        self.assertEqual(interval_res["update"]["check_interval_sec"], 900)

        st_manual, manual_res = self._req("POST", "/api/config", body=json.dumps({"updateCheckIntervalSec": 0}).encode("utf-8"), headers=hdrs)
        self.assertEqual(st_manual, 200)
        self.assertEqual(manual_res["config"]["updateCheckIntervalSec"], 0)

        # 热重启窗口期写接口必须返回 503 拒流
        server._SERVER_REEXEC_REQUESTED.set()
        try:
            st_reexec, _ = self._req("POST", "/api/update/apply", body=b"{}", headers=hdrs)
            self.assertEqual(st_reexec, 503)
        finally:
            server._SERVER_REEXEC_REQUESTED.clear()

        # 前端页面必须包含更新提示横幅、弹窗、定时频率下拉和 GitHub 仓库直达入口
        html = (ROOT_DIR / "web" / "index.html").read_text(encoding="utf-8")
        for token in (
            "btnVersionUpdate",
            "updateBanner",
            "updateModal",
            "btnApplyUpdateNow",
            "cfgAutoUpdateToggle",
            "cfgUpdateCheckInterval",
            "btnTopGithubRepo",
            "btnMenuGithubRepo",
            "updateRepoLink",
            "/api/update/status",
            "/api/update/apply",
        ):
            self.assertIn(token, html)


class UpdaterFrontendSandboxTests(unittest.TestCase):
    """纯前端热更新轮询与防缓存刷新逻辑的 Node vm 真执行单测（不启停 HTTP 服务）。"""

    def test_frontend_update_restart_probe_rejects_false_success_and_cache_busts(self):
        """Node vm 真执行验证：502/503/504 反代断连、sawDisconnect=false 反例、防缓存 URL 与轮询状态机。"""
        if not shutil.which("node"):
            self.skipTest("缺少 node 运行时")
        node_code = r"""
            const fs = require("fs");
            const vm = require("vm");
            const html = fs.readFileSync(process.argv[1], "utf8");
            const extractFn = name => {
              const idx = html.indexOf(`function ${name}(`);
              if (idx < 0) throw new Error(`未找到函数 ${name}`);
              let depth = 0, started = false, end = -1;
              for (let i = idx; i < html.length; i += 1) {
                const ch = html[i];
                if (ch === "{") { depth += 1; started = true; }
                else if (ch === "}") {
                  depth -= 1;
                  if (started && depth === 0) { end = i + 1; break; }
                }
              }
              if (end < 0) throw new Error(`函数 ${name} 大括号未闭合`);
              return html.slice(idx, end);
            };
            const src = [
              extractFn("evaluateUpdateRestartProbe"),
              extractFn("buildCacheBustedReloadUrl"),
              extractFn("isUpdateTransientError"),
              extractFn("watchServerRestartAfterUpdate"),
              extractFn("startUpdateProgressPolling"),
            ].join("\n");

            const toasts = [];
            const replacedUrls = [];
            let timerFn = null;
            const sandbox = {
              URL,
              Date,
              Number,
              String,
              Boolean,
              App: { version: "6.8.3", updatePollTimer: 0, updateRestartWatchTimer: 0, updateReloadPending: false },
              stopUpdatePolling: () => { timerFn = null; sandbox.App.updatePollTimer = 0; sandbox.App.updateRestartWatchTimer = 0; },
              showToast: msg => toasts.push(String(msg)),
              fetchUpdateStatus: async () => { throw new Error("HTTP 502 Bad Gateway"); },
              setInterval: fn => { timerFn = fn; return 1; },
              clearInterval: () => { timerFn = null; },
              setTimeout: fn => { fn(); return 1; },
              clearTimeout: () => {},
              window: {
                location: {
                  href: "https://vps.example.com/sub/?tab=1&_upd=old_1#sec",
                  replace: u => replacedUrls.push(String(u)),
                  reload: () => replacedUrls.push("RELOAD"),
                },
              },
              fetch: null,
            };
            vm.createContext(sandbox);
            vm.runInContext(src, sandbox);

            // 1. 反例：sawDisconnect=false 时连续 3 次返回旧版本仍必须 wait（绝不误报 stale_failed）
            let s0 = 0;
            const noDisc = [];
            for (let i = 0; i < 3; i += 1) {
              const r = sandbox.evaluateUpdateRestartProbe({ version: "6.8.3" }, "6.9.0", "6.8.3", false, s0);
              s0 = r.nextSameVerStreak;
              noDisc.push(r.action);
            }

            // 2. 反例：断连后连续 3 次返回旧版本 -> wait, wait, stale_failed
            const r1 = sandbox.evaluateUpdateRestartProbe({ version: "6.8.3" }, "6.9.0", "6.8.3", true, 0);
            const r2 = sandbox.evaluateUpdateRestartProbe({ version: "6.8.3" }, "6.9.0", "6.8.3", true, r1.nextSameVerStreak);
            const r3 = sandbox.evaluateUpdateRestartProbe({ version: "6.8.3" }, "6.9.0", "6.8.3", true, r2.nextSameVerStreak);
            const rOk = sandbox.evaluateUpdateRestartProbe({ version: "6.9.0" }, "6.9.0", "6.8.3", true, 0);

            // 3. buildCacheBustedReloadUrl：保留原参数与 #hash、覆写旧 _upd、过滤特殊字符
            const bustHash = sandbox.buildCacheBustedReloadUrl("https://vps.example.com/?tab=1&_upd=old_0#usage", "6.9.0<script>", 1700000000);

            // 4. isUpdateTransientError：502/503/504 与网络错为 true，401/403/500 为 false
            const transientChecks = {
              n502: sandbox.isUpdateTransientError(502),
              n503: sandbox.isUpdateTransientError(503),
              n504: sandbox.isUpdateTransientError(504),
              e502: sandbox.isUpdateTransientError(new Error("HTTP 502 Bad Gateway")),
              eNet: sandbox.isUpdateTransientError(new TypeError("Failed to fetch")),
              e401: sandbox.isUpdateTransientError(new Error("未授权访问，请先配置令牌")),
              e403: sandbox.isUpdateTransientError(new Error("HTTP 403 Forbidden")),
              e500: sandbox.isUpdateTransientError(new Error("HTTP 500 Internal Server Error")),
            };

            // 5. 端到端沙盒：startUpdateProgressPolling 遇反代 HTTP 502 -> 切入重启监测 -> 502 后收到 6.9.1 -> 带 _upd 刷新
            (async () => {
              const responses = [
                { ok: false, status: 502, json: async () => ({}) },
                { ok: true, status: 200, json: async () => ({ version: "6.9.1" }) },
              ];
              sandbox.fetch = async () => responses.shift();
              sandbox.startUpdateProgressPolling("6.9.1", "6.8.3");
              // tick 1: fetchUpdateStatus 抛 HTTP 502 -> 必须切入 watchServerRestartAfterUpdate 而非中止
              await timerFn();
              const enteredWatch = Boolean(sandbox.App.updateRestartWatchTimer);
              // tick 2: /healthz 502
              await timerFn();
              // tick 3: /healthz 200 version=6.9.1 -> 触发防缓存跳转
              await timerFn();
              console.log(JSON.stringify({
                noDisc,
                r1, r2, r3, rOk,
                bustHash,
                transientChecks,
                enteredWatch,
                reloadPending: sandbox.App.updateReloadPending,
                replacedUrls,
                toasts,
              }));
            })().catch(e => { console.error(e); process.exit(1); });
        """
        proc = subprocess.run(
            ["node", "-e", node_code, str(ROOT_DIR / "web" / "index.html")],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=f"Node vm 执行失败: {proc.stderr}")
        res = json.loads(proc.stdout.strip())
        self.assertEqual(res["noDisc"], ["wait", "wait", "wait"])
        self.assertEqual(res["r1"]["action"], "wait")
        self.assertEqual(res["r2"]["action"], "wait")
        self.assertEqual(res["r3"]["action"], "stale_failed")
        self.assertIn("旧版本", res["r3"]["msg"])
        self.assertEqual(res["rOk"]["action"], "reload")
        self.assertIn("tab=1", res["bustHash"])
        self.assertIn("_upd=6.9.0script_1700000000", res["bustHash"])
        self.assertTrue(res["bustHash"].endswith("#usage"))
        self.assertNotIn("old_0", res["bustHash"])
        self.assertNotIn("<", res["bustHash"])
        tc = res["transientChecks"]
        self.assertTrue(tc["n502"] and tc["n503"] and tc["n504"] and tc["e502"] and tc["eNet"])
        self.assertFalse(tc["e401"] or tc["e403"] or tc["e500"])
        self.assertTrue(res["enteredWatch"])
        self.assertTrue(res["reloadPending"])
        self.assertEqual(len(res["replacedUrls"]), 1)
        self.assertIn("_upd=6.9.1_", res["replacedUrls"][0])
        self.assertTrue(res["replacedUrls"][0].endswith("#sec"))

    def test_deploying_state_ttl_mirror_and_auto_resume_standalone_keepalive(self):
        """S1/S2/S4/S5/S6/S8/S10：验证 .deploying.json 0600 落盘、镜像、TTL/坏数据清理与容器重启独立保活自愈。"""
        with tempfile.TemporaryDirectory(prefix="colab-deploy-state-") as td:
            priv = Path(td) / "private"
            priv.mkdir(parents=True, exist_ok=True)
            mirror = Path(td) / "maintenance-state.json"

            with mock.patch.dict(os.environ, {"COLAB_MAINTENANCE_MIRROR_FILE": str(mirror)}, clear=False):
                # 1. 写入与读取正常活跃态 + 0600 / 0644 权限
                now_base = int(time.time())
                written = updater.write_deploying_state(
                    priv,
                    stage="building",
                    source="docker_deploy",
                    from_version="6.9.1",
                    target_version="6.9.2",
                    message="构建镜像中",
                    ttl_sec=120,
                    started_at=now_base - 5,
                )
                self.assertTrue(written["active"])
                st_file = updater.get_deploying_state_path(priv)
                self.assertEqual(st_file.stat().st_mode & 0o777, 0o600)
                self.assertTrue(mirror.is_file())
                self.assertEqual(mirror.stat().st_mode & 0o777, 0o644)

                read_ok = updater.read_deploying_state(priv, now_ts=int(written["updated_at"]) + 10)
                self.assertTrue(read_ok["active"])
                self.assertEqual(read_ok["stage"], "building")
                self.assertEqual(read_ok["source"], "docker_deploy")
                self.assertEqual(read_ok["target_version"], "6.9.2")

                # /healthz 脱敏暴露 updating=True 与最小字段（S8）
                with mock.patch.object(server, "PRIVATE_DIR", priv), \
                     mock.patch.object(server, "is_dev_test_mode", return_value=True):
                    snap_m = server._get_maintenance_snapshot()
                    self.assertTrue(snap_m["active"])
                    self.assertEqual(snap_m["stage"], "building")
                    self.assertNotIn("backup_dir", snap_m)

                # 2. 超 TTL 自动过期清理（S10 防永久卡死）
                read_exp = updater.read_deploying_state(priv, now_ts=int(written["updated_at"]) + 125)
                self.assertFalse(read_exp["active"])
                self.assertFalse(st_file.exists())
                self.assertFalse(mirror.exists())

                # 3. 损坏 JSON 自动清理不崩（S6）
                st_file.write_text("{bad-json", encoding="utf-8")
                self.assertFalse(updater.read_deploying_state(priv)["active"])
                self.assertFalse(st_file.exists())

            # 4. 容器重启后独立保活自愈（S4/S5：恢复布防中的 default，跳过 GONE 与显式停止）
            (priv / "keepalive-g4-ninfer.meta.json").write_text(
                json.dumps({"session": "g4-ninfer", "account_id": "default", "armed": True}),
                encoding="utf-8",
            )
            (priv / "keepalive-a100-ninfer.meta.json").write_text(
                json.dumps({"session": "a100-ninfer", "account_id": "default", "armed": True}),
                encoding="utf-8",
            )
            (priv / "keepalive-a100-ninfer.status").write_text(
                "GONE 2026-12-31 19:00:00 会话已下线\n",
                encoding="utf-8",
            )
            updater.write_deploying_state(
                priv,
                stage="restarting",
                source="docker_deploy",
                from_version="6.9.1",
                target_version=server.APP_VERSION,
                message="平滑切换中",
            )

            started_calls = []

            def fake_start_ka(sess, cfg=None, account_id="default"):
                started_calls.append((sess, account_id))
                return True, f"started {sess}"

            with mock.patch.object(server, "PRIVATE_DIR", priv), \
                 mock.patch.object(server, "RESUME_FILE", priv / ".resume-on-boot"), \
                 mock.patch.object(server, "STOPPING_FILE", priv / "console.stop-requested"), \
                 mock.patch.object(server, "EXPLICIT_STOP_FILE", priv / ".explicit-stop-release"), \
                 mock.patch.object(server, "is_keepalive_running", return_value=False), \
                 mock.patch.object(server, "start_session_keepalive", side_effect=fake_start_ka), \
                 mock.patch.object(server, "load_config", return_value={}):
                res = server._auto_resume_after_restart()
                self.assertTrue(res["resumed"])
                self.assertEqual(started_calls, [("g4-ninfer", "default")])
                # 启动自愈完成后 .deploying.json 已自动清理，并进入 45s 保活宽限期
                self.assertFalse(updater.read_deploying_state(priv)["active"])
                maint = server._get_maintenance_snapshot(keepalive_info={"status": "STARTING"})
                self.assertFalse(maint["active"])
                self.assertTrue(maint["keepalive_recovering"])

                # 反例：显式停止期间绝不误拉任何独立保活（S5）
                started_calls.clear()
                (priv / ".explicit-stop-release").write_text(f"{int(time.time())}\nmanual\n", encoding="utf-8")
                res_stop = server._resume_standalone_keepalives_after_restart()
                self.assertEqual(res_stop["resumed"], [])
                self.assertEqual(res_stop["skipped"], "explicit_stop")
                self.assertEqual(started_calls, [])

    def test_frontend_maintenance_and_keepalive_recovery_state_matrix(self):
        """S1/S2/S4/S9/S10：在 Node vm 真实执行前端更新态与保活恢复状态组合表。"""
        node_code = r"""
            const fs = require("fs");
            const vm = require("vm");
            const html = fs.readFileSync(process.argv[1], "utf8");

            function extractFn(name) {
              const idx = html.indexOf("function " + name + "(");
              if (idx < 0) throw new Error("missing " + name);
              const open = html.indexOf("{", idx);
              let depth = 0, inStr = "", esc = false;
              for (let i = open; i < html.length; i++) {
                const ch = html[i];
                if (inStr) {
                  if (esc) { esc = false; continue; }
                  if (ch === "\\") { esc = true; continue; }
                  if (ch === inStr) inStr = "";
                  continue;
                }
                if (ch === '"' || ch === "'" || ch === "`") { inStr = ch; continue; }
                if (ch === "{") depth++;
                else if (ch === "}") {
                  depth--;
                  if (depth === 0) return html.slice(idx, i + 1);
                }
              }
              throw new Error("unclosed " + name);
            }

            const sandbox = { App: { version: "6.9.1" }, Date, Math, Number, String, Boolean, Array };
            vm.createContext(sandbox);
            const snippet = [
              extractFn("resolveEffectiveMaintenance"),
              extractFn("formatMaintenanceStageCopy"),
              extractFn("computeCommandState"),
            ].join("\n\n");
            vm.runInContext(snippet, sandbox);

            const now = 1798717000000;
            const baseFr = { rows: [], counts: { online: 0, acquiring: 0, running: 0, ready: 1, pending: 0, cloud: 0, total: 1 }, globalBlocked: false };

            // 1) 在线 + 构建中 -> mode=updating（禁写按钮）
            const m1 = sandbox.resolveEffectiveMaintenance({
              online: true, version: "6.9.1",
              maintenance: { active: true, stage: "building", source: "docker_deploy", target_version: "6.9.2", elapsed_sec: 12, ttl_sec: 180 }
            }, now);
            const c1 = sandbox.computeCommandState(baseFr, { online: true, updating: m1.active, maintenance: m1 });

            // 2) 断连 + 未超 TTL 更新快照 -> mode=updating（不报红灯离线）
            const m2 = sandbox.resolveEffectiveMaintenance({
              online: false, version: "6.9.1",
              lastMaintenanceActiveAt: now - 8000,
              lastMaintenanceSnapshot: { active: true, stage: "restarting", source: "docker_deploy", target_version: "6.9.2", ttl_sec: 180 }
            }, now);
            const c2 = sandbox.computeCommandState(baseFr, { online: false, updating: m2.active, maintenance: m2 });

            // 3) 断连 + 无更新标记 -> mode=offline（S9 真故障不被遮掩）
            const m3 = sandbox.resolveEffectiveMaintenance({ online: false, version: "6.9.1" }, now);
            const c3 = sandbox.computeCommandState(baseFr, { online: false, updating: m3.active, maintenance: m3 });

            // 4) 断连 + 超 TTL 更新快照 -> mode=offline（S10 超时退出更新态）
            const m4 = sandbox.resolveEffectiveMaintenance({
              online: false, version: "6.9.1",
              lastMaintenanceActiveAt: now - 200000,
              lastMaintenanceSnapshot: { active: true, stage: "restarting", source: "docker_deploy", target_version: "6.9.2", ttl_sec: 180 }
            }, now);
            const c4 = sandbox.computeCommandState(baseFr, { online: false, updating: m4.active, maintenance: m4 });

            // 5) 在线 + 保活刚起 STARTING <=45s -> keepaliveRecovering=true（S4 不闪红）
            const m5 = sandbox.resolveEffectiveMaintenance({
              online: true, version: "6.9.2",
              keepalive: { status: "STARTING", process_running: true, elapsed_seconds: 12 }
            }, now);

            // 6) 在线 + 保活 STARTING >45s 且无后端宽限 -> keepaliveRecovering=false（S4 超期报红）
            const m6 = sandbox.resolveEffectiveMaintenance({
              online: true, version: "6.9.2",
              keepalive: { status: "STARTING", process_running: true, elapsed_seconds: 60 }
            }, now);

            // 7) 反例回归：曾在线收到 maintenance.active=true 后断连且超 TTL -> 必须退出更新态转为 offline（防永久假更新）
            const m7 = sandbox.resolveEffectiveMaintenance({
              online: false, version: "6.9.1",
              maintenance: { active: true, stage: "restarting", source: "docker_deploy", target_version: "6.9.2", ttl_sec: 180 },
              lastMaintenanceActiveAt: now - 200000,
              lastMaintenanceSnapshot: { active: true, stage: "restarting", source: "docker_deploy", target_version: "6.9.2", ttl_sec: 180 }
            }, now);
            const c7 = sandbox.computeCommandState(baseFr, { online: false, updating: m7.active, maintenance: m7 });

            console.log(JSON.stringify({ m1, c1, m2, c2, m3, c3, m4, c4, m5, m6, m7, c7 }));
        """
        proc = subprocess.run(
            ["node", "-e", node_code, str(ROOT_DIR / "web" / "index.html")],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=f"Node vm 执行失败: {proc.stderr}")
        res = json.loads(proc.stdout.strip())
        self.assertTrue(res["m1"]["active"])
        self.assertEqual(res["c1"]["mode"], "updating")
        self.assertEqual(res["c1"]["pillText"], "镜像构建中")
        self.assertTrue(res["c1"]["buttons"][0]["disabled"])
        self.assertTrue(res["m2"]["active"])
        self.assertEqual(res["c2"]["mode"], "updating")
        self.assertEqual(res["c2"]["pillText"], "正在切换服务")
        self.assertFalse(res["m3"]["active"])
        self.assertEqual(res["c3"]["mode"], "offline")
        self.assertEqual(res["c3"]["pillText"], "本地服务离线")
        self.assertFalse(res["m4"]["active"])
        self.assertEqual(res["c4"]["mode"], "offline")
        self.assertTrue(res["m5"]["keepaliveRecovering"])
        self.assertFalse(res["m6"]["keepaliveRecovering"])
        self.assertFalse(res["m7"]["active"])
        self.assertEqual(res["c7"]["mode"], "offline")

    def test_multi_account_keepalive_resume_building_preserve_healthz_redaction_and_deploy_script_cli(self):
        """S3/S5/S7/S8：多账号保活自愈边界、building 不被旧容器重启误清、真实 HTTP /healthz 脱敏与发布脚本参数校验。"""
        with tempfile.TemporaryDirectory(prefix="colab-maint-e2e-") as td:
            priv = Path(td) / "private"
            priv.mkdir(parents=True, exist_ok=True)
            # 1) 多账号：acct-2 已注册且布防；acct-ghost 未注册跳过；acct-disarmed armed=False 跳过
            (priv / "keepalive-acct-2--g4-ninfer.meta.json").write_text(
                json.dumps({"session": "g4-ninfer", "account_id": "acct-2", "armed": True}),
                encoding="utf-8",
            )
            (priv / "keepalive-acct-ghost--l4-ninfer.meta.json").write_text(
                json.dumps({"session": "l4-ninfer", "account_id": "acct-ghost", "armed": True}),
                encoding="utf-8",
            )
            (priv / "keepalive-t4-ninfer.meta.json").write_text(
                json.dumps({"session": "t4-ninfer", "account_id": "default", "armed": False}),
                encoding="utf-8",
            )
            # 2) docker_deploy building 阶段即使旧容器重启也不得被自动清除（#5 回归）
            updater.write_deploying_state(
                priv,
                stage="building",
                source="docker_deploy",
                from_version=server.APP_VERSION,
                target_version=server.APP_VERSION,
                message="构建中 token=sk-secret1234567890abcdef",
            )
            resumed_calls = []

            def fake_start(sess, cfg=None, account_id="default"):
                resumed_calls.append((sess, account_id))
                return True, "ok"

            with mock.patch.object(server, "PRIVATE_DIR", priv), \
                 mock.patch.object(server, "RESUME_FILE", priv / ".resume-on-boot"), \
                 mock.patch.object(server, "STOPPING_FILE", priv / "console.stop-requested"), \
                 mock.patch.object(server, "EXPLICIT_STOP_FILE", priv / ".explicit-stop-release"), \
                 mock.patch.object(server, "is_keepalive_running", return_value=False), \
                 mock.patch.object(server, "start_session_keepalive", side_effect=fake_start), \
                 mock.patch.object(server, "load_config", return_value={}), \
                 mock.patch.object(server.account_pool, "list_accounts", return_value=[{"id": "default"}, {"id": "acct-2"}]):
                server._auto_resume_after_restart()
                self.assertEqual(resumed_calls, [("g4-ninfer", "acct-2")])
                # building 阶段标记必须保持活跃不被误清
                self.assertTrue(updater.read_deploying_state(priv)["active"])
                self.assertEqual(updater.read_deploying_state(priv)["stage"], "building")
                # 保活宽限期内 IDLE/STALE 也受保护（#3 回归）
                maint_idle = server._get_maintenance_snapshot(keepalive_info={"status": "IDLE"})
                self.assertTrue(maint_idle["keepalive_recovering"])

                # 3) 真实 HTTP /healthz 接缝验证脱敏（S8）
                httpd = server.ReusableThreadingTCPServer(("127.0.0.1", 0), server.ConsoleHandler)
                port = httpd.server_address[1]
                t = threading.Thread(target=httpd.serve_forever, daemon=True)
                t.start()
                try:
                    with mock.patch.object(server, "is_dev_test_mode", return_value=True):
                        with urllib.request.urlopen(f"http://127.0.0.1:{port}/healthz", timeout=5) as resp:
                            self.assertEqual(resp.status, 200)
                            body = json.loads(resp.read().decode("utf-8"))
                            self.assertTrue(body["ok"])
                            self.assertTrue(body["updating"])
                            self.assertEqual(body["maintenance"]["stage"], "building")
                            self.assertNotIn("sk-secret1234567890abcdef", body["maintenance"]["message"])
                finally:
                    httpd.shutdown()
                    httpd.server_close()

        # 4) scripts/deploy-update.sh 参数校验（--help 与非法 --ttl）
        script_path = str(ROOT_DIR / "scripts" / "deploy-update.sh")
        p_help = subprocess.run(["bash", script_path, "--help"], capture_output=True, text=True, timeout=10)
        self.assertEqual(p_help.returncode, 0)
        p_bad = subprocess.run(["bash", script_path, "--ttl", "abc"], capture_output=True, text=True, timeout=10)
        self.assertEqual(p_bad.returncode, 2)
        p_miss = subprocess.run(["bash", script_path, "--ttl"], capture_output=True, text=True, timeout=10)
        self.assertEqual(p_miss.returncode, 2)

    def test_frontend_sync_status_reaches_window_update_watchers(self):
        """High #1 回归：DOMContentLoaded 挂载到 window 后，顶层 syncStatus() 可真实调用 watchServerRestartAfterUpdate 与 probeStaticMaintenanceState。"""
        node_code = r"""
            const fs = require("fs");
            const vm = require("vm");
            const html = fs.readFileSync(process.argv[1], "utf8");

            // 静态核验挂载与调用走 window.*
            for (const needle of [
              "window.stopUpdatePolling = stopUpdatePolling;",
              "window.probeStaticMaintenanceState = probeStaticMaintenanceState;",
              "window.watchServerRestartAfterUpdate = watchServerRestartAfterUpdate;",
              "typeof window.watchServerRestartAfterUpdate === \"function\"",
              "typeof window.probeStaticMaintenanceState === \"function\"",
            ]) {
              if (!html.includes(needle)) throw new Error("missing expected binding: " + needle);
            }

            function extractFn(name) {
              let idx = html.indexOf("async function " + name + "(");
              if (idx < 0) idx = html.indexOf("function " + name + "(");
              if (idx < 0) throw new Error("missing " + name);
              const open = html.indexOf("{", idx);
              let depth = 0, inStr = "", esc = false;
              for (let i = open; i < html.length; i++) {
                const ch = html[i];
                if (inStr) {
                  if (esc) { esc = false; continue; }
                  if (ch === "\\") { esc = true; continue; }
                  if (ch === inStr) inStr = "";
                  continue;
                }
                if (ch === '"' || ch === "'" || ch === "`") { inStr = ch; continue; }
                if (ch === "{") depth++;
                else if (ch === "}") {
                  depth--;
                  if (depth === 0) return html.slice(idx, i + 1);
                }
              }
              throw new Error("unclosed " + name);
            }

            let nextTimerId = 100;
            const timers = new Map();
            let apiStatusBehavior = async () => ({});
            let fetchCalls = [];
            const sandbox = {
              Date, Math, Number, String, Boolean, Array, Object, URL, Promise, console,
              setInterval(fn, ms) { const id = ++nextTimerId; timers.set(id, { fn, ms }); return id; },
              clearInterval(id) { timers.delete(id); },
              setTimeout(fn, ms) { return 1; },
              clearTimeout() {},
              document: { getElementById: () => null },
              App: {
                version: "6.9.1",
                online: false,
                syncInFlight: false,
                pollTick: 0,
                updatePollTimer: 0,
                updateRestartWatchTimer: 0,
                updateReloadPending: false,
                maintenance: null,
                lastMaintenanceSnapshot: null,
                lastMaintenanceActiveAt: 0,
                _maintProbeInFlight: false,
                prevNotify: { init: true, pos: 0, acquired: false, hasMachine: false, publicOk: false, circuitOpen: false },
                milestone: { key: "" },
              },
              apiRequest: async (path) => apiStatusBehavior(path),
              fetch: async (url) => {
                fetchCalls.push(String(url));
                return {
                  ok: true,
                  json: async () => ({
                    active: true,
                    stage: "restarting",
                    source: "docker_deploy",
                    from_version: "6.9.1",
                    target_version: "6.9.2",
                    started_at: Math.floor(Date.now() / 1000) - 5,
                    updated_at: Math.floor(Date.now() / 1000) - 2,
                    ttl_sec: 180,
                  }),
                };
              },
              renderGpuStage() {},
              renderCockpit() {},
              applyOrphanVisibility() {},
              pruneStartingSlotIds() {},
              hasManagedMachineForOrb: () => false,
              isKeepaliveRunningForOrb: () => false,
              showToast() {},
              pushLocalEvent() {},
              maybeBrowserNotify() {},
              triggerMilestone() {},
              dismissMilestone() {},
              resolveDisplayEndpoint: (ep) => ep,
              gpuShort: (g) => String(g || ""),
              fetchLogs: async () => {},
              loadOrbKeepaliveLogs() {},
              buildCacheBustedReloadUrl: () => "",
              evaluateUpdateRestartProbe: () => ({ action: "wait", nextSameVerStreak: 0 }),
              fetchUpdateStatus: async () => ({}),
            };
            sandbox.window = { location: { href: "http://127.0.0.1:18889/", replace() {}, reload() {} } };
            vm.createContext(sandbox);

            // 模拟真实作用域：syncStatus 与 resolveEffectiveMaintenance 在顶层，3 个 watcher 在 DOMContentLoaded 闭包内
            const topCode = [
              extractFn("resolveEffectiveMaintenance"),
              extractFn("syncStatus"),
            ].join("\n\n");
            const closureCode = `(function () {
              ${extractFn("stopUpdatePolling")}
              window.stopUpdatePolling = stopUpdatePolling;
              ${extractFn("probeStaticMaintenanceState")}
              window.probeStaticMaintenanceState = probeStaticMaintenanceState;
              ${extractFn("watchServerRestartAfterUpdate")}
              window.watchServerRestartAfterUpdate = watchServerRestartAfterUpdate;
            })();`;
            vm.runInContext(topCode + "\n" + closureCode, sandbox);

            (async () => {
              // 场景 A：/api/status 返回 stage === "restarting" -> 顶层 syncStatus 必须真实拉起 updateRestartWatchTimer
              apiStatusBehavior = async () => ({
                ok: true,
                version: "6.9.1",
                maintenance: {
                  active: true,
                  stage: "restarting",
                  source: "docker_deploy",
                  from_version: "6.9.1",
                  target_version: "6.9.2",
                  ttl_sec: 180,
                },
              });
              await sandbox.syncStatus();
              const timerAfterRestarting = sandbox.App.updateRestartWatchTimer;
              if (!timerAfterRestarting) throw new Error("expected App.updateRestartWatchTimer to be started in restarting stage");

              // 清理后测试场景 B：/api/status 失败且无本地维护快照 -> 顶层 syncStatus 必须真实触发 window.probeStaticMaintenanceState()
              sandbox.window.stopUpdatePolling();
              sandbox.App.maintenance = null;
              sandbox.App.lastMaintenanceSnapshot = null;
              sandbox.App.lastMaintenanceActiveAt = 0;
              fetchCalls = [];
              apiStatusBehavior = async () => { throw new Error("HTTP 502"); };
              await sandbox.syncStatus();
              await new Promise((r) => setTimeout(r, 20));
              const probedStatic = fetchCalls.some((u) => u.startsWith("/maintenance-state.json"));
              const timerAfterStaticProbe = sandbox.App.updateRestartWatchTimer;
              sandbox.window.stopUpdatePolling();

              console.log(JSON.stringify({
                timerAfterRestarting,
                probedStatic,
                timerAfterStaticProbe,
                hasWindowExports: {
                  stop: typeof sandbox.window.stopUpdatePolling === "function",
                  probe: typeof sandbox.window.probeStaticMaintenanceState === "function",
                  watch: typeof sandbox.window.watchServerRestartAfterUpdate === "function",
                },
              }));
            })().catch((err) => {
              console.error(err);
              process.exit(1);
            });
        """
        proc = subprocess.run(
            ["node", "-e", node_code, str(ROOT_DIR / "web" / "index.html")],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=f"Node vm 校验失败: {proc.stderr}")
        res = json.loads(proc.stdout.strip())
        self.assertGreater(res["timerAfterRestarting"], 0)
        self.assertTrue(res["probedStatic"])
        self.assertGreater(res["timerAfterStaticProbe"], 0)
        self.assertTrue(all(res["hasWindowExports"].values()))

    def test_deploy_update_handoff_online_slots_and_restart_resume_loop(self):
        """High #2 回归：deploy-update.sh 仅对存在活跃 PID 的在线槽位写 0600 meta 并标记 handed_off，严禁误复活残留旧槽位。"""
        script_path = str(ROOT_DIR / "scripts" / "deploy-update.sh")
        with tempfile.TemporaryDirectory(prefix="colab-handoff-test-") as td:
            priv = Path(td) / "private"
            priv.mkdir(parents=True, exist_ok=True)
            # 1) 合法在线 default 槽位（带活跃 slot-1.pid）
            (priv / "slot-1.pid").write_text("12345\n", encoding="utf-8")
            (priv / "slot-1.status.json").write_text(
                json.dumps({"state": "online", "session": "g4-ninfer", "account_id": "default"}),
                encoding="utf-8",
            )
            # 2) 合法在线多账号槽位（带活跃 slot-2.pid）
            (priv / "slot-2.pid").write_text("12346\n", encoding="utf-8")
            (priv / "slot-2.status.json").write_text(
                json.dumps({"state": "online", "session": "l4-ninfer-2", "account_id": "acct-2"}),
                encoding="utf-8",
            )
            # 3) 非在线（acquiring）槽位 -> 跳过
            (priv / "slot-3.pid").write_text("12347\n", encoding="utf-8")
            (priv / "slot-3.status.json").write_text(
                json.dumps({"state": "acquiring", "session": "a100-ninfer-3", "account_id": "default"}),
                encoding="utf-8",
            )
            # 4) 非法会话名与非法账号 ID -> 严格拒绝，不得静默回退 default
            (priv / "slot-4.pid").write_text("12348\n", encoding="utf-8")
            (priv / "slot-4.status.json").write_text(
                json.dumps({"state": "online", "session": "../evil", "account_id": "default"}),
                encoding="utf-8",
            )
            (priv / "slot-5.pid").write_text("12349\n", encoding="utf-8")
            (priv / "slot-5.status.json").write_text(
                json.dumps({"state": "online", "session": "t4-ninfer-5", "account_id": "INVALID!!"}),
                encoding="utf-8",
            )
            # 5) 无 slot-6.pid 的历史残留在线文件（上次发布 kill -9 后已停止的旧槽位）-> 必须跳过，严禁复活
            (priv / "slot-6.status.json").write_text(
                json.dumps({"state": "online", "session": "stale-old-ninfer", "account_id": "default"}),
                encoding="utf-8",
            )

            env = os.environ.copy()
            env["COLAB_PRIVATE_DIR"] = str(priv)
            p_handoff = subprocess.run(
                ["bash", script_path, "--handoff-only"],
                env=env,
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(p_handoff.returncode, 0, msg=f"handoff 失败: {p_handoff.stderr}")

            meta_def = priv / "keepalive-g4-ninfer.meta.json"
            meta_a2 = priv / "keepalive-acct-2--l4-ninfer-2.meta.json"
            self.assertTrue(meta_def.is_file())
            self.assertTrue(meta_a2.is_file())
            self.assertEqual(meta_def.stat().st_mode & 0o777, 0o600)
            self.assertEqual(meta_a2.stat().st_mode & 0o777, 0o600)
            self.assertFalse((priv / "keepalive-a100-ninfer-3.meta.json").exists())
            self.assertFalse((priv / "keepalive-t4-ninfer-5.meta.json").exists())
            self.assertFalse((priv / "keepalive-stale-old-ninfer.meta.json").exists())

            # 交接完成后 slot-1/2 状态已收敛为 handed_off，模拟用户事后停保活再发布也不会二次复活
            s1_after = json.loads((priv / "slot-1.status.json").read_text(encoding="utf-8"))
            self.assertEqual(s1_after["state"], "handed_off")
            self.assertGreater(int(s1_after.get("handed_off_at") or 0), 0)

            d_def = json.loads(meta_def.read_text(encoding="utf-8"))
            d_a2 = json.loads(meta_a2.read_text(encoding="utf-8"))
            self.assertEqual((d_def["session"], d_def["account_id"], d_def["armed"]), ("g4-ninfer", "default", True))
            self.assertEqual((d_a2["session"], d_a2["account_id"], d_a2["armed"]), ("l4-ninfer-2", "acct-2", True))

            # 闭环验证：新容器启动调用 _resume_standalone_keepalives_after_restart() 必须全部接管
            resumed = []

            def fake_start(sess, cfg=None, account_id="default"):
                resumed.append((sess, account_id))
                return True, "ok"

            with mock.patch.object(server, "PRIVATE_DIR", priv), \
                 mock.patch.object(server, "STOPPING_FILE", priv / "console.stop-requested"), \
                 mock.patch.object(server, "EXPLICIT_STOP_FILE", priv / ".explicit-stop-release"), \
                 mock.patch.object(server, "is_keepalive_running", return_value=False), \
                 mock.patch.object(server, "start_session_keepalive", side_effect=fake_start), \
                 mock.patch.object(server, "load_config", return_value={}), \
                 mock.patch.object(server.account_pool, "list_accounts", return_value=[{"id": "default"}, {"id": "acct-2"}]):
                out = server._resume_standalone_keepalives_after_restart()
                self.assertEqual(sorted(resumed), [("g4-ninfer", "default"), ("l4-ninfer-2", "acct-2")])
                self.assertEqual(len(out["resumed"]), 2)

            # 模拟用户事后手动撤防（删除 meta.json），再次执行 deploy-update.sh 绝不复活已 handed_off 槽位
            meta_def.unlink()
            p_second = subprocess.run(
                ["bash", script_path, "--handoff-only"],
                env=env,
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(p_second.returncode, 0)
            self.assertFalse(meta_def.exists())

            # 反例：容器内无任何存活 slot_worker（--active-slots NONE）时，即使盘上有 slot-7.pid+online 也不交接
            priv_none = Path(td) / "private-none"
            priv_none.mkdir(parents=True, exist_ok=True)
            (priv_none / "slot-7.pid").write_text("54321\n", encoding="utf-8")
            (priv_none / "slot-7.status.json").write_text(
                json.dumps({"state": "online", "session": "dead-worker-ninfer", "account_id": "default"}),
                encoding="utf-8",
            )
            env_none = os.environ.copy()
            env_none["COLAB_PRIVATE_DIR"] = str(priv_none)
            p_none = subprocess.run(
                ["bash", script_path, "--handoff-only", "--active-slots", "NONE"],
                env=env_none,
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(p_none.returncode, 0)
            self.assertEqual(list(priv_none.glob("keepalive-*.meta.json")), [])

            # 反例：处于显式停止窗口内不得写入任何交接 meta
            priv_stop = Path(td) / "private-stop"
            priv_stop.mkdir(parents=True, exist_ok=True)
            (priv_stop / "slot-1.pid").write_text("12345\n", encoding="utf-8")
            (priv_stop / "slot-1.status.json").write_text(
                json.dumps({"state": "online", "session": "g4-ninfer", "account_id": "default"}),
                encoding="utf-8",
            )
            (priv_stop / ".explicit-stop-release").write_text(f"{int(time.time())}\nmanual\n", encoding="utf-8")
            env_stop = os.environ.copy()
            env_stop["COLAB_PRIVATE_DIR"] = str(priv_stop)
            p_stop = subprocess.run(
                ["bash", script_path, "--handoff-only"],
                env=env_stop,
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(p_stop.returncode, 0)
            self.assertEqual(list(priv_stop.glob("keepalive-*.meta.json")), [])

    def test_read_deploying_state_preserves_files_on_transient_permission_error(self):
        """Medium #3 回归：瞬时 OSError（如 PermissionError）仅返回非活跃态，绝不误删 .deploying.json 与镜像文件。"""
        with tempfile.TemporaryDirectory(prefix="colab-deploy-eperm-") as td:
            priv = Path(td) / "private"
            mirror = Path(td) / "mirror" / "maintenance-state.json"
            with mock.patch.dict(os.environ, {"COLAB_MAINTENANCE_MIRROR_FILE": str(mirror)}):
                updater.write_deploying_state(
                    priv,
                    stage="restarting",
                    source="docker_deploy",
                    from_version="6.9.1",
                    target_version="6.9.2",
                    message="切换容器中",
                    ttl_sec=180,
                )
                st_file = updater.get_deploying_state_path(priv)
                self.assertTrue(st_file.is_file())
                self.assertTrue(mirror.is_file())

                orig_read_text = Path.read_text

                def flaky_read_text(self_path, *args, **kwargs):
                    if self_path == st_file:
                        raise PermissionError("transient EACCES")
                    return orig_read_text(self_path, *args, **kwargs)

                with mock.patch.object(Path, "read_text", flaky_read_text):
                    res = updater.read_deploying_state(priv)
                    self.assertFalse(res["active"])

                # 瞬时 OSError 后两个文件均完好保留
                self.assertTrue(st_file.is_file())
                self.assertTrue(mirror.is_file())
                recovered = updater.read_deploying_state(priv)
                self.assertTrue(recovered["active"])
                self.assertEqual(recovered["stage"], "restarting")

                # 对比：内容损坏（JSONDecodeError）仍按预期清理两个文件
                st_file.write_text("{corrupt", encoding="utf-8")
                self.assertFalse(updater.read_deploying_state(priv)["active"])
                self.assertFalse(st_file.exists())
                self.assertFalse(mirror.exists())

    def test_startup_keepalive_recovery_serializes_reload_before_resume(self):
        """Medium #4 回归：启动保活自愈必须在单锁内先重载旧保活再补拉独立保活，严禁并发双起 keepalive.sh。"""
        events = []
        active_workers = 0
        max_concurrent = 0
        ev_lock = threading.Lock()

        def fake_reload():
            nonlocal active_workers, max_concurrent
            with ev_lock:
                active_workers += 1
                max_concurrent = max(max_concurrent, active_workers)
                events.append("reload:start")
            time.sleep(0.05)
            with ev_lock:
                events.append("reload:end")
                active_workers -= 1
            return ["g4-ninfer"]

        def fake_resume(max_age_seconds=900):
            nonlocal active_workers, max_concurrent
            with ev_lock:
                active_workers += 1
                max_concurrent = max(max_concurrent, active_workers)
                events.append("resume:start")
            time.sleep(0.02)
            with ev_lock:
                events.append("resume:end")
                active_workers -= 1
            return {"resumed": True, "reason": "ok", "standalone_resumed": []}

        with mock.patch.object(server, "_reload_stale_keepalives_after_restart", side_effect=fake_reload), \
             mock.patch.object(server, "_auto_resume_after_restart", side_effect=fake_resume):
            t1 = threading.Thread(target=server._run_startup_keepalive_recovery)
            t2 = threading.Thread(target=server._run_startup_keepalive_recovery)
            t1.start()
            t2.start()
            t1.join(timeout=5)
            t2.join(timeout=5)

        self.assertEqual(max_concurrent, 1)
        self.assertEqual(
            events,
            [
                "reload:start", "reload:end", "resume:start", "resume:end",
                "reload:start", "reload:end", "resume:start", "resume:end",
            ],
        )

        # 异常兜底：reload 抛异常时 resume 仍须执行以清理 .deploying.json
        resumed_after_err = []
        with mock.patch.object(server, "_reload_stale_keepalives_after_restart", side_effect=RuntimeError("boom")), \
             mock.patch.object(server, "_auto_resume_after_restart", side_effect=lambda max_age_seconds=900: resumed_after_err.append(True) or {"resumed": False}):
            out = server._run_startup_keepalive_recovery()
            self.assertEqual(out["reloaded"], [])
            self.assertEqual(resumed_after_err, [True])

        # 源码接缝：__main__ 仅启动单一 _run_startup_keepalive_recovery 线程，绝不并排双线程
        server_src = (ROOT_DIR / "app" / "server.py").read_text(encoding="utf-8")
        main_block = server_src.split('if __name__ == "__main__":', 1)[1]
        self.assertIn("target=_run_startup_keepalive_recovery", main_block)
        self.assertNotIn("target=_auto_resume_after_restart", main_block)
        self.assertNotIn("target=_reload_stale_keepalives_after_restart", main_block)

    def test_maintenance_html_recovery_redirect_preserves_path_query_and_hash(self):
        """Low #5 回归：web/maintenance.html 就绪跳转保留原路径/查询参数/#hash，仅在 /maintenance.html 时回退 /。"""
        node_code = r"""
            const fs = require("fs");
            const vm = require("vm");
            const html = fs.readFileSync(process.argv[1], "utf8");
            const idx = html.indexOf("function buildRecoveryRedirectUrl(");
            if (idx < 0) throw new Error("missing buildRecoveryRedirectUrl");
            const open = html.indexOf("{", idx);
            let depth = 0, inStr = "", esc = false, fnSrc = "";
            for (let i = open; i < html.length; i++) {
              const ch = html[i];
              if (inStr) {
                if (esc) { esc = false; continue; }
                if (ch === "\\") { esc = true; continue; }
                if (ch === inStr) inStr = "";
                continue;
              }
              if (ch === '"' || ch === "'" || ch === "`") { inStr = ch; continue; }
              if (ch === "{") depth++;
              else if (ch === "}") {
                depth--;
                if (depth === 0) { fnSrc = html.slice(idx, i + 1); break; }
              }
            }
            if (!fnSrc) throw new Error("unclosed buildRecoveryRedirectUrl");
            const sandbox = { URL, Date, Number, String, encodeURIComponent, window: { location: { href: "https://example.com/" } } };
            vm.createContext(sandbox);
            vm.runInContext(fnSrc, sandbox);

            const r1 = sandbox.buildRecoveryRedirectUrl("https://console.example.com/sub/path?slot=2&tab=logs#detail", "6.9.2", 1700000000000);
            const r2 = sandbox.buildRecoveryRedirectUrl("https://console.example.com/maintenance.html?from=nginx#top", "6.9.2", 1700000000000);
            const r3 = sandbox.buildRecoveryRedirectUrl("https://console.example.com/?_upd=old_1&slot=1#panel", "6.9.2", 1700000000000);
            const r4 = sandbox.buildRecoveryRedirectUrl("not a valid url", "6.9.2", 1700000000000);
            console.log(JSON.stringify({ r1, r2, r3, r4 }));
        """
        proc = subprocess.run(
            ["node", "-e", node_code, str(ROOT_DIR / "web" / "maintenance.html")],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=f"Node vm 执行失败: {proc.stderr}")
        res = json.loads(proc.stdout.strip())
        self.assertEqual(res["r1"], "https://console.example.com/sub/path?slot=2&tab=logs&_upd=6.9.2_1700000000000#detail")
        self.assertEqual(res["r2"], "https://console.example.com/?from=nginx&_upd=6.9.2_1700000000000#top")
        self.assertEqual(res["r3"], "https://console.example.com/?_upd=6.9.2_1700000000000&slot=1#panel")
        self.assertEqual(res["r4"], "/?_upd=6.9.2_1700000000000")

    def test_deploy_update_root_owner_preservation_and_build_heartbeat(self):
        """Review High #1 & Medium #4 回归：宿主机 root 写盘自动对齐容器 UID/不锁死目录；docker build 期间有心跳且退出先停心跳再清标记。"""
        script_src = (ROOT_DIR / "scripts" / "deploy-update.sh").read_text(encoding="utf-8")
        # 1) 验证脚本在 build 前后挂接心跳，且 clear_state 先停心跳再删除标记
        self.assertIn("start_build_heartbeat", script_src)
        self.assertIn("stop_build_heartbeat", script_src)
        idx_clear = script_src.index("clear_state() {")
        clear_body = script_src[idx_clear : idx_clear + 260]
        self.assertLess(clear_body.index("stop_build_heartbeat"), clear_body.index(".deploying.json"))
        idx_build = script_src.index("docker compose build")
        self.assertLess(script_src.index('start_build_heartbeat "$BUILD_MSG"'), idx_build)
        self.assertGreater(script_src.index("stop_build_heartbeat", idx_build), idx_build)

        # 2) 提取 write_state 内嵌 Python 并在模拟 root(euid=0) 下真执行，验证自动 chown 至 private 目录非 root 属主且不误 chmod 0700
        m_py = re.search(r"write_state\(\)\s*\{.*?<<'PY'\n(.*?)\nPY", script_src, flags=re.S)
        self.assertIsNotNone(m_py)
        write_py = m_py.group(1)

        with tempfile.TemporaryDirectory(prefix="colab-owner-test-") as td:
            priv = Path(td) / "private"
            priv.mkdir(parents=True, exist_ok=True)
            mirror = Path(td) / "mirror" / "maintenance-state.json"

            chown_calls = []
            chmod_calls = []
            orig_stat = Path.stat
            orig_chmod = os.chmod

            class _FakeStat:
                def __init__(self, real_st, uid, gid):
                    self._real = real_st
                    self.st_uid = uid
                    self.st_gid = gid

                def __getattr__(self, name):
                    return getattr(self._real, name)

            def fake_stat(self_p, *args, **kwargs):
                real = orig_stat(self_p, *args, **kwargs)
                if self_p == priv:
                    return _FakeStat(real, 1000, 1000)
                return real

            def fake_chown(path_str, uid, gid):
                chown_calls.append((Path(path_str).name, uid, gid))

            def fake_chmod(path_str, mode):
                chmod_calls.append((str(path_str), mode))
                return orig_chmod(path_str, mode)

            fake_argv = [
                "write_state",
                str(priv),
                str(mirror),
                "building",
                "6.9.2",
                "6.9.3",
                "构建测试",
                "180",
                str(int(time.time())),
            ]
            with mock.patch.object(sys, "argv", fake_argv), \
                 mock.patch.object(os, "geteuid", return_value=0), \
                 mock.patch.object(os, "chown", side_effect=fake_chown), \
                 mock.patch.object(os, "chmod", side_effect=fake_chmod), \
                 mock.patch.object(Path, "stat", fake_stat):
                exec(compile(write_py, "deploy-update:write_state", "exec"), {"__name__": "__main__"})

            # 0600 的 .deploying.json 临时文件必须被 chown 为 1000:1000；0644 镜像文件不 chown；priv 目录不被覆写为 0700
            self.assertTrue(any(name.startswith("..deploying.json.tmp.") and (u, g) == (1000, 1000) for name, u, g in chown_calls), msg=f"chown_calls={chown_calls}")
            self.assertFalse(any("maintenance-state.json" in name for name, _, _ in chown_calls), msg=f"mirror should not be chowned: {chown_calls}")
            self.assertFalse(any(p == str(priv) and m == 0o700 for p, m in chmod_calls), msg=f"should not chmod foreign-owned priv dir: {chmod_calls}")
            self.assertTrue((priv / ".deploying.json").is_file())
            self.assertTrue(mirror.is_file())
            self.assertEqual(mirror.stat().st_mode & 0o777, 0o644)

    def test_frontend_same_version_docker_deploy_fast_switch_reloads_immediately(self):
        """Review Medium #3 回归：同版本 docker_deploy 极速切完容器时，首轮 /healthz 即可立即刷新而不卡死 90s 超时。"""
        node_code = r"""
            const fs = require("fs");
            const vm = require("vm");
            const html = fs.readFileSync(process.argv[1], "utf8");

            function extractFn(name) {
              let idx = html.indexOf("async function " + name + "(");
              if (idx < 0) idx = html.indexOf("function " + name + "(");
              if (idx < 0) throw new Error("missing " + name);
              const open = html.indexOf("{", idx);
              let depth = 0, inStr = "", esc = false;
              for (let i = open; i < html.length; i++) {
                const ch = html[i];
                if (inStr) {
                  if (esc) { esc = false; continue; }
                  if (ch === "\\") { esc = true; continue; }
                  if (ch === inStr) inStr = "";
                  continue;
                }
                if (ch === '"' || ch === "'" || ch === "`") { inStr = ch; continue; }
                if (ch === "{") depth++;
                else if (ch === "}") {
                  depth--;
                  if (depth === 0) return html.slice(idx, i + 1);
                }
              }
              throw new Error("unclosed " + name);
            }

            async function runCase(sourceKind, fromVer, targetVer, healthVer) {
              let nextId = 10;
              const intervals = new Map();
              const replacedUrls = [];
              const toasts = [];
              const sandbox = {
                Date, Math, Number, String, Boolean, Array, Object, URL, Promise, console,
                setInterval(fn, ms) { const id = ++nextId; intervals.set(id, fn); return id; },
                clearInterval(id) { intervals.delete(id); },
                setTimeout(fn, ms) { fn(); return 1; },
                clearTimeout() {},
                document: { getElementById: () => null },
                App: {
                  version: fromVer,
                  online: true,
                  syncInFlight: false,
                  pollTick: 0,
                  updatePollTimer: 0,
                  updateRestartWatchTimer: 0,
                  updateReloadPending: false,
                  maintenance: null,
                  lastMaintenanceSnapshot: null,
                  lastMaintenanceActiveAt: 0,
                  _maintProbeInFlight: false,
                  prevNotify: { init: true, pos: 0, acquired: false, hasMachine: false, publicOk: false, circuitOpen: false },
                  milestone: { key: "" },
                },
                apiRequest: async () => ({
                  ok: true,
                  version: fromVer,
                  maintenance: {
                    active: true,
                    stage: "restarting",
                    source: sourceKind,
                    from_version: fromVer,
                    target_version: targetVer,
                    ttl_sec: 180,
                  },
                }),
                // 模拟极速切换：首轮 /healthz 探测时新容器已恢复且 updating=false
                fetch: async () => ({
                  ok: true,
                  status: 200,
                  json: async () => ({ ok: true, version: healthVer, updating: false }),
                }),
                renderGpuStage() {},
                renderCockpit() {},
                applyOrphanVisibility() {},
                pruneStartingSlotIds() {},
                hasManagedMachineForOrb: () => false,
                isKeepaliveRunningForOrb: () => false,
                showToast(m) { toasts.push(String(m)); },
                pushLocalEvent() {},
                maybeBrowserNotify() {},
                triggerMilestone() {},
                dismissMilestone() {},
                resolveDisplayEndpoint: (ep) => ep,
                gpuShort: (g) => String(g || ""),
                fetchLogs: async () => {},
                loadOrbKeepaliveLogs() {},
                fetchUpdateStatus: async () => ({}),
              };
              sandbox.window = {
                location: {
                  href: "https://console.example.com/?tab=overview",
                  replace(u) { replacedUrls.push(String(u)); },
                  reload() { replacedUrls.push("RELOAD"); },
                },
              };
              vm.createContext(sandbox);
              const code = [
                extractFn("resolveEffectiveMaintenance"),
                extractFn("syncStatus"),
                `(function () {
                  ${extractFn("stopUpdatePolling")}
                  window.stopUpdatePolling = stopUpdatePolling;
                  ${extractFn("evaluateUpdateRestartProbe")}
                  ${extractFn("buildCacheBustedReloadUrl")}
                  ${extractFn("watchServerRestartAfterUpdate")}
                  window.watchServerRestartAfterUpdate = watchServerRestartAfterUpdate;
                })();`,
              ].join("\n\n");
              vm.runInContext(code, sandbox);

              await sandbox.syncStatus();
              const timerId = sandbox.App.updateRestartWatchTimer;
              const tick = intervals.get(timerId);
              if (typeof tick !== "function") throw new Error("watch timer not started");
              await tick();
              const out = {
                reloadPending: sandbox.App.updateReloadPending,
                timerAfterTick: sandbox.App.updateRestartWatchTimer,
                replacedUrls,
                toasts,
              };
              sandbox.window.stopUpdatePolling();
              return out;
            }

            (async () => {
              // 同版本 docker_deploy（targetVer 为空，evaluateUpdateRestartProbe 不会命中版本变化，纯靠 initialSawUpdating+allowSameVerReload 立即刷新）
              const dockerRes = await runCase("docker_deploy", "6.9.2", "", "6.9.2");
              // 反例：hot_update 升级目标 6.9.2，但首轮仍返回旧版 6.9.1 且未断连，绝不得误刷
              const hotRes = await runCase("hot_update", "6.9.1", "6.9.2", "6.9.1");
              console.log(JSON.stringify({ dockerRes, hotRes }));
            })().catch((e) => { console.error(e); process.exit(1); });
        """
        proc = subprocess.run(
            ["node", "-e", node_code, str(ROOT_DIR / "web" / "index.html")],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=f"Node vm 失败: {proc.stderr}")
        res = json.loads(proc.stdout.strip())
        # 同版本 docker_deploy 极速切换 -> 首轮探测即刻刷新
        self.assertTrue(res["dockerRes"]["reloadPending"])
        self.assertEqual(res["dockerRes"]["timerAfterTick"], 0)
        self.assertEqual(len(res["dockerRes"]["replacedUrls"]), 1)
        self.assertIn("_upd=6.9.2_", res["dockerRes"]["replacedUrls"][0])
        # 反例：hot_update 同版本未断连不得在首轮误刷
        self.assertFalse(res["hotRes"]["reloadPending"])
        self.assertEqual(res["hotRes"]["replacedUrls"], [])

    def test_write_deploying_state_redacts_secrets_in_disk_and_mirror(self):
        """Review Low #5 回归：write_deploying_state 落盘 0600 与 0644 公开镜像文件前必须脱敏所有凭据。"""
        with tempfile.TemporaryDirectory(prefix="colab-deploy-redact-") as td:
            priv = Path(td) / "private"
            mirror = Path(td) / "mirror" / "maintenance-state.json"
            dirty_msg = (
                "更新异常 https://alice:superpass123@example.com/a "
                "Authorization: Bearer eyJhbGciOiJ_secret_tok "
                "sk-live1234567890abcdef token=my_raw_tok_999"
            )
            with mock.patch.dict(os.environ, {"COLAB_MAINTENANCE_MIRROR_FILE": str(mirror)}):
                updater.write_deploying_state(
                    priv,
                    stage="building",
                    source="hot_update",
                    from_version="6.9.1",
                    target_version="6.9.2",
                    message=dirty_msg,
                )
                raw_priv = updater.get_deploying_state_path(priv).read_text(encoding="utf-8")
                raw_mirror = mirror.read_text(encoding="utf-8")
                read_back = updater.read_deploying_state(priv)["message"]

            for secret in ("superpass123", "eyJhbGciOiJ_secret_tok", "sk-live1234567890abcdef", "my_raw_tok_999"):
                self.assertNotIn(secret, raw_priv)
                self.assertNotIn(secret, raw_mirror)
                self.assertNotIn(secret, read_back)


if __name__ == "__main__":
    unittest.main()
