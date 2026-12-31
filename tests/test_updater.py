#!/usr/bin/env python3
"""在线版本检测与安全远程热更新单元测试（含真实 tar 归档、回滚与 HTTP 接口接缝）。"""

import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import threading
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


if __name__ == "__main__":
    unittest.main()
