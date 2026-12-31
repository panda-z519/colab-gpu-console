#!/usr/bin/env python3
"""内置安全登录门禁与后台「安全与密钥」设置离线隔离全链路测试。"""

import http.client
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "app"))

import console_auth  # noqa: E402
import server  # noqa: E402


class _NoRedirectOpener:
    """用标准库 http.client 直接发请求，完整保留 302、Set-Cookie 与头信息。"""

    def __init__(self, host, port):
        self.host = host
        self.port = port

    def request(self, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection(self.host, self.port, timeout=10)
        hdrs = dict(headers or {})
        payload = None
        if body is not None:
            if isinstance(body, (dict, list)):
                payload = json.dumps(body, ensure_ascii=False).encode("utf-8")
                hdrs.setdefault("Content-Type", "application/json")
            elif isinstance(body, str):
                payload = body.encode("utf-8")
            else:
                payload = body
        try:
            conn.request(method, path, body=payload, headers=hdrs)
            resp = conn.getresponse()
            raw = resp.read()
            resp_headers = resp.getheaders()
            return resp.status, resp_headers, raw
        finally:
            conn.close()


def _extract_cookie(headers, cookie_name=console_auth.SESSION_COOKIE_NAME):
    """提取指定名称的 Set-Cookie 值及完整属性列表。"""
    matched = []
    for k, v in headers:
        if k.lower() == "set-cookie":
            first = v.split(";", 1)[0].strip()
            name, _, val = first.partition("=")
            if name.strip() == cookie_name:
                matched.append((val.strip(), v))
    return matched[-1] if matched else ("", "")


class ConsoleAuthCoreUnitTest(unittest.TestCase):
    """纯模块单元测试：凭据初始化、0600 落盘、明文迁移、防枚举、限流、会话持久化与 PAT。"""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.private_dir = Path(self.tmp.name)
        self.env_patch = mock.patch.dict(
            os.environ,
            {
                "COLAB_CONSOLE_AUTH_DISABLED": "",
                "COLAB_CONSOLE_AUTH_USER": "",
                "COLAB_CONSOLE_AUTH_PASS": "",
            },
            clear=False,
        )
        self.env_patch.start()

    def tearDown(self):
        self.env_patch.stop()
        self.tmp.cleanup()

    def test_first_boot_initializes_0600_hashed_default_credentials(self):
        mgr = console_auth.ConsoleAuthManager(self.private_dir)
        cfg = mgr.ensure_initialized()

        cred_dir = self.private_dir / "credentials"
        auth_file = cred_dir / "console_auth.json"
        self.assertTrue(auth_file.exists())
        self.assertEqual(stat.S_IMODE(cred_dir.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(auth_file.stat().st_mode), 0o600)

        disk = json.loads(auth_file.read_text(encoding="utf-8"))
        self.assertTrue(disk["enabled"])
        self.assertEqual(disk["username"], console_auth.DEFAULT_USERNAME)
        self.assertTrue(disk["using_default_password"])
        self.assertNotIn("password", disk)
        self.assertNotIn(console_auth.DEFAULT_PASSWORD, auth_file.read_text(encoding="utf-8"))
        self.assertTrue(disk["password_hash"].startswith(("scrypt$", "pbkdf2_sha256$")))
        self.assertEqual(cfg["username"], console_auth.DEFAULT_USERNAME)

    def test_manual_plaintext_password_migrates_to_hash_and_revokes_sessions(self):
        mgr = console_auth.ConsoleAuthManager(self.private_dir)
        mgr.ensure_initialized()
        sess = mgr.create_session("admin", remember=True)
        self.assertIsNotNone(mgr.validate_session(sess["token"]))

        # 先制造失败限流记录，随后通过编辑配置文件重置密码应清空限流并吊销旧会话
        for _ in range(console_auth.RATE_LIMIT_MAX_FAILURES):
            mgr.verify_login("admin", "wrong-pass", "10.0.0.5")
        allowed, _ = mgr.check_rate_limit("10.0.0.5")
        self.assertFalse(allowed)

        auth_file = self.private_dir / "credentials" / "console_auth.json"
        raw = json.loads(auth_file.read_text(encoding="utf-8"))
        raw["username"] = "ops_admin"
        raw["password"] = "OpsReset#2026!"
        auth_file.write_text(json.dumps(raw, indent=2), encoding="utf-8")
        # 显式修改 mtime 确保触发热重载
        future = time.time() + 5
        os.utime(auth_file, (future, future))

        reloaded = mgr.ensure_initialized()
        self.assertEqual(reloaded["username"], "ops_admin")
        self.assertFalse(reloaded["using_default_password"])
        self.assertEqual(stat.S_IMODE(auth_file.stat().st_mode), 0o600)

        disk = json.loads(auth_file.read_text(encoding="utf-8"))
        self.assertNotIn("password", disk)
        self.assertNotIn("OpsReset#2026!", auth_file.read_text(encoding="utf-8"))

        # 旧会话已被吊销，旧 IP 限流已清空，新凭据可立即登录
        self.assertIsNone(mgr.validate_session(sess["token"]))
        allowed_after, _ = mgr.check_rate_limit("10.0.0.5")
        self.assertTrue(allowed_after)
        ok_res = mgr.verify_login("ops_admin", "OpsReset#2026!", "10.0.0.5")
        self.assertTrue(ok_res["ok"])
        self.assertFalse(ok_res["using_default_password"])

    def test_anti_enumeration_and_rate_limit_lockout_and_lru_cap(self):
        mgr = console_auth.ConsoleAuthManager(self.private_dir)
        mgr.ensure_initialized()

        bad_user = mgr.verify_login("nonexistent", "whatever", "192.0.2.10")
        bad_pass = mgr.verify_login("admin", "wrong-pass", "192.0.2.11")
        self.assertFalse(bad_user["ok"])
        self.assertFalse(bad_pass["ok"])
        self.assertEqual(bad_user["status"], 401)
        self.assertEqual(bad_pass["status"], 401)
        self.assertEqual(bad_user["msg"], bad_pass["msg"])
        # 失败响应绝不泄露是否仍在使用默认密码
        self.assertFalse(bad_user.get("using_default_password"))
        self.assertFalse(bad_pass.get("using_default_password"))

        # 连续 5 次失败后第 6 次即使密码正确也返回 429
        ip = "198.51.100.77"
        for i in range(console_auth.RATE_LIMIT_MAX_FAILURES):
            r = mgr.verify_login("admin", f"bad-{i}", ip)
            self.assertEqual(r["status"], 401)
            self.assertEqual(r["remaining_attempts"], console_auth.RATE_LIMIT_MAX_FAILURES - i - 1)

        locked = mgr.verify_login(console_auth.DEFAULT_USERNAME, console_auth.DEFAULT_PASSWORD, ip)
        self.assertFalse(locked["ok"])
        self.assertEqual(locked["status"], 429)
        self.assertGreater(locked["retry_after"], 0)

        # LRU 上限校验（不会因海量伪造 IP 无限膨胀）
        for idx in range(console_auth.RATE_LIMIT_MAX_ENTRIES + 50):
            mgr._record_login_failure_unlocked(f"198.18.{idx // 256}.{idx % 256}")
        self.assertLessEqual(len(mgr._rate_limits), console_auth.RATE_LIMIT_MAX_ENTRIES)

    def test_session_persistence_across_reload_and_pat_lifecycle(self):
        mgr1 = console_auth.ConsoleAuthManager(self.private_dir)
        mgr1.ensure_initialized()
        s1 = mgr1.create_session("admin", remember=False)
        s2 = mgr1.create_session("admin", remember=True)
        self.assertEqual(s1["max_age"], console_auth.SESSION_TTL_SHORT_SEC)
        self.assertEqual(s2["max_age"], console_auth.SESSION_TTL_REMEMBER_SEC)

        sess_file = self.private_dir / "credentials" / "console_sessions.json"
        self.assertEqual(stat.S_IMODE(sess_file.stat().st_mode), 0o600)
        # 磁盘中仅存摘要，不存明文会话令牌
        raw_text = sess_file.read_text(encoding="utf-8")
        self.assertNotIn(s1["token"], raw_text)
        self.assertNotIn(s2["token"], raw_text)

        # 模拟重启后新实例加载会话表
        mgr2 = console_auth.ConsoleAuthManager(self.private_dir)
        info = mgr2.validate_session(s2["token"])
        self.assertIsNotNone(info)
        self.assertEqual(info["username"], "admin")

        # 脚本 PAT：生成 -> 校验 -> 吊销
        pat = mgr2.generate_pat()
        self.assertTrue(pat["ok"])
        self.assertTrue(pat["token"].startswith("cgc_pat_"))
        self.assertTrue(mgr2.verify_pat(pat["token"]))
        self.assertFalse(mgr2.verify_pat(pat["token"] + "x"))
        auth_text = (self.private_dir / "credentials" / "console_auth.json").read_text(encoding="utf-8")
        self.assertNotIn(pat["token"], auth_text)

        mgr2.revoke_pat()
        self.assertFalse(mgr2.verify_pat(pat["token"]))
        self.assertFalse(mgr2.get_pat_status()["enabled"])

    def test_mask_and_generate_gateway_api_token(self):
        tok = console_auth.generate_gateway_api_token()
        self.assertRegex(tok, r"^sk-colab-[0-9a-f]{32}$")
        masked = console_auth.mask_secret_key(tok)
        self.assertTrue(masked.startswith("sk-colab-"))
        self.assertTrue(masked.endswith(tok[-4:]))
        self.assertNotIn(tok[10:-4], masked)
        short_masked = console_auth.mask_secret_key("short")
        self.assertNotIn("short", short_masked)
        self.assertTrue(len(short_masked) >= 8 and set(short_masked) == {"•"})

    def test_corrupt_empty_hash_invalid_plaintext_and_runtime_delete_fail_closed(self):
        mgr = console_auth.ConsoleAuthManager(self.private_dir)
        mgr.ensure_initialized()
        auth_file = self.private_dir / "credentials" / "console_auth.json"

        # 1) 先改掉默认密码并建立会话
        upd = mgr.update_credentials(
            console_auth.DEFAULT_PASSWORD,
            new_password="StrongCustom!2026",
            client_ip="10.1.1.1",
        )
        self.assertTrue(upd["ok"])
        sess = mgr.create_session("admin", remember=True)
        self.assertIsNotNone(mgr.validate_session(sess["token"]))

        # 2) 手工写入非法短明文 password -> 必须立即从磁盘擦除明文且不覆盖原有效哈希
        raw = json.loads(auth_file.read_text(encoding="utf-8"))
        raw["password"] = "123"
        auth_file.write_text(json.dumps(raw), encoding="utf-8")
        future = time.time() + 10
        os.utime(auth_file, (future, future))
        mgr.ensure_initialized()
        disk_after = json.loads(auth_file.read_text(encoding="utf-8"))
        self.assertNotIn("password", disk_after)
        self.assertTrue(mgr.verify_login("admin", "StrongCustom!2026", "10.1.1.2")["ok"])

        # 3) 已存在文件清空 password_hash -> 绝不 Fail-Open 重置为默认密码 colab-admin
        raw2 = json.loads(auth_file.read_text(encoding="utf-8"))
        raw2["password_hash"] = ""
        auth_file.write_text(json.dumps(raw2), encoding="utf-8")
        os.utime(auth_file, (future + 10, future + 10))
        mgr2 = console_auth.ConsoleAuthManager(self.private_dir)
        mgr2.ensure_initialized()
        self.assertFalse(mgr2.verify_login("admin", console_auth.DEFAULT_PASSWORD, "10.1.1.3")["ok"])

        # 4) 损坏 JSON -> 保持 Fail-Closed，拒绝默认密码
        auth_file.write_text("{broken-json", encoding="utf-8")
        os.utime(auth_file, (future + 20, future + 20))
        mgr3 = console_auth.ConsoleAuthManager(self.private_dir)
        mgr3.ensure_initialized()
        self.assertFalse(mgr3.verify_login("admin", console_auth.DEFAULT_PASSWORD, "10.1.1.4")["ok"])

        # 5) 运行期删除 console_auth.json 重建时，必须吊销旧会话
        auth_file.unlink()
        mgr.ensure_initialized()
        self.assertIsNone(mgr.validate_session(sess["token"]))


class ConsoleAuthHttpIntegrationTest(unittest.TestCase):
    """全链路 HTTP 集成测试：门禁、防爆破、反代边界、改密、API 密钥热轮换、PAT、/v1 Fail-Closed 与脱敏。"""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.private_dir = Path(self.tmp.name)
        patches = [
            mock.patch.dict(
                os.environ,
                {
                    "COLAB_PRIVATE_DIR": str(self.private_dir),
                    "COLAB_CONSOLE_AUTH_TOKEN": "",
                    "COLAB_CONSOLE_AUTH_DISABLED": "",
                    "COLAB_CONSOLE_AUTH_USER": "",
                    "COLAB_CONSOLE_AUTH_PASS": "",
                    "COLAB_TRUST_PROXY_HEADERS": "0",
                    "API_TOKEN": "",
                },
                clear=False,
            ),
            mock.patch.object(server, "PRIVATE_DIR", self.private_dir),
            mock.patch.object(server, "LOG_DIR", self.private_dir / "logs"),
            mock.patch.object(server, "CONFIG_FILE", self.private_dir / "console_config.json"),
            mock.patch.object(server, "CONSOLE_AUTH_TOKEN", ""),
            mock.patch.object(server, "_CONSOLE_AUTH_BOOTSTRAPPED", True),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)

        # 初始化默认凭据（模拟 main() 启动）
        server.get_console_auth().ensure_initialized()

        self.httpd = server.ReusableThreadingTCPServer(("127.0.0.1", 0), server.ConsoleHandler)
        self.addCleanup(self.httpd.server_close)
        self.addCleanup(self.httpd.shutdown)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        self.client = _NoRedirectOpener("127.0.0.1", self.port)

    def tearDown(self):
        pass

    def _same_origin_headers(self, extra=None):
        h = {"Origin": f"http://127.0.0.1:{self.port}"}
        if extra:
            h.update(extra)
        return h

    def _login(self, username=console_auth.DEFAULT_USERNAME, password=console_auth.DEFAULT_PASSWORD, remember=True, extra_headers=None):
        return self.client.request(
            "POST",
            "/api/auth/login",
            {"username": username, "password": password, "remember": remember},
            headers=self._same_origin_headers(extra_headers),
        )

    def test_unauthenticated_redirect_401_and_v1_fail_closed(self):
        # 1) 未登录访问 / 与 /index.html -> 302 -> /login + no-store
        for path in ("/", "/index.html", "/console"):
            status, hdrs, _ = self.client.request("GET", path)
            self.assertEqual(status, 302, f"{path} should redirect to /login")
            hmap = {k.lower(): v for k, v in hdrs}
            self.assertEqual(hmap.get("location"), "/login")
            self.assertIn("no-store", hmap.get("cache-control", "").lower())

        # 2) GET /login 返回 200，提供静态折叠帮助且绝不泄露当前是否仍使用默认密码的动态状态
        status, hdrs, raw_default = self.client.request("GET", "/login")
        self.assertEqual(status, 200)
        html = raw_default.decode("utf-8")
        self.assertIn("Colab 算力驾驶舱", html)
        self.assertIn("首次登录 / 忘记密码？", html)
        self.assertIn("console_auth.json", html)
        self.assertNotIn("using_default_password", html)

        # 修改为自定义密码后，未登录 GET /login 响应字节必须完全一致（零动态状态泄露）
        upd = server.get_console_auth().update_credentials(
            console_auth.DEFAULT_PASSWORD,
            new_password="ChangedPass#2026!",
            client_ip="127.0.0.1",
        )
        self.assertTrue(upd["ok"])
        status2, _, raw_changed = self.client.request("GET", "/login")
        self.assertEqual(status2, 200)
        self.assertEqual(raw_default, raw_changed)

        # 3) 未登录调管理 API 返回 401
        for path in ("/api/auth/me", "/api/auth/api-keys", "/api/status"):
            status, _, _ = self.client.request("GET", path)
            self.assertEqual(status, 401, f"unauthenticated {path} must return 401")

        # 4) 开启登录门禁且未配 API_TOKEN 时，同端口 /v1/* 必须 Fail-Closed 返回 401
        status, _, raw = self.client.request(
            "POST",
            "/v1/chat/completions",
            {"model": "test", "messages": [{"role": "user", "content": "hi"}]},
        )
        self.assertEqual(status, 401)
        self.assertIn("API_TOKEN", raw.decode("utf-8"))

    def test_login_csrf_rate_limit_spoofed_xff_and_https_secure_cookie(self):
        # 1) 跨站 Origin 写登录接口被 403 拦截
        status, _, _ = self.client.request(
            "POST",
            "/api/auth/login",
            {"username": "admin", "password": console_auth.DEFAULT_PASSWORD},
            headers={"Origin": "https://evil.example"},
        )
        self.assertEqual(status, 403)

        # 2) TRUST_PROXY_HEADERS=False 时，伪造不同 X-Forwarded-For 无法绕过 5 次失败限流
        for i in range(console_auth.RATE_LIMIT_MAX_FAILURES):
            st, _, raw = self._login(
                "admin",
                f"wrong-{i}",
                extra_headers={"X-Forwarded-For": f"203.0.113.{i + 1}"},
            )
            self.assertEqual(st, 401)
            body = json.loads(raw.decode("utf-8"))
            self.assertNotIn("using_default_password", body)
            self.assertNotIn("must_change_default", body)

        st_lock, hdrs_lock, raw_lock = self._login(
            console_auth.DEFAULT_USERNAME,
            console_auth.DEFAULT_PASSWORD,
            extra_headers={"X-Forwarded-For": "203.0.113.99"},
        )
        self.assertEqual(st_lock, 429)
        hmap_lock = {k.lower(): v for k, v in hdrs_lock}
        self.assertIn("retry-after", hmap_lock)
        self.assertGreater(json.loads(raw_lock.decode("utf-8")).get("retry_after", 0), 0)

        # 3) 开启可信反代后，不同 X-Forwarded-For 与 X-Forwarded-Proto: https 下正常登录且签发 Secure Cookie
        with mock.patch.dict(os.environ, {"COLAB_TRUST_PROXY_HEADERS": "1"}):
            st_ok, hdrs_ok, raw_ok = self._login(
                console_auth.DEFAULT_USERNAME,
                console_auth.DEFAULT_PASSWORD,
                remember=True,
                extra_headers={
                    "X-Forwarded-For": "198.51.100.8",
                    "X-Forwarded-Proto": "https",
                },
            )
            self.assertEqual(st_ok, 200)
            body_ok = json.loads(raw_ok.decode("utf-8"))
            self.assertTrue(body_ok["ok"])
            self.assertTrue(body_ok["must_change_default"])
            tok, full_cookie = _extract_cookie(hdrs_ok)
            self.assertTrue(tok)
            self.assertIn("HttpOnly", full_cookie)
            self.assertIn("SameSite=Lax", full_cookie)
            self.assertIn("Secure", full_cookie)

            # 已登录访问 /login 自动重定向回 /
            st_red, hdrs_red, _ = self.client.request(
                "GET", "/login", headers={"Cookie": f"{console_auth.SESSION_COOKIE_NAME}={tok}"}
            )
            self.assertEqual(st_red, 302)
            self.assertEqual({k.lower(): v for k, v in hdrs_red}.get("location"), "/")

    def test_credentials_update_username_password_and_session_rotation(self):
        # 签发两个会话（模拟两台设备）
        st1, hdrs1, _ = self._login()
        self.assertEqual(st1, 200)
        tok1, _ = _extract_cookie(hdrs1)

        st2, hdrs2, _ = self._login()
        self.assertEqual(st2, 200)
        tok2, _ = _extract_cookie(hdrs2)

        # 1) 错误 current_password 返回 403
        st_bad, _, _ = self.client.request(
            "POST",
            "/api/auth/credentials",
            {"current_password": "wrong-current", "username": "ops", "new_password": ""},
            headers=self._same_origin_headers({"Cookie": f"{console_auth.SESSION_COOKIE_NAME}={tok1}"}),
        )
        self.assertEqual(st_bad, 403)

        # 2) 仅改账号（new_password 留空）
        st_u, hdrs_u, raw_u = self.client.request(
            "POST",
            "/api/auth/credentials",
            {"current_password": console_auth.DEFAULT_PASSWORD, "username": "ops.user", "new_password": "", "revoke_other_sessions": False},
            headers=self._same_origin_headers({"Cookie": f"{console_auth.SESSION_COOKIE_NAME}={tok1}"}),
        )
        self.assertEqual(st_u, 200)
        body_u = json.loads(raw_u.decode("utf-8"))
        self.assertEqual(body_u["username"], "ops.user")
        new_tok, _ = _extract_cookie(hdrs_u)
        tok1 = new_tok or tok1

        # /api/auth/me 反映新用户名与默认密码状态
        st_me, _, raw_me = self.client.request(
            "GET", "/api/auth/me", headers={"Cookie": f"{console_auth.SESSION_COOKIE_NAME}={tok1}"}
        )
        self.assertEqual(st_me, 200)
        me = json.loads(raw_me.decode("utf-8"))
        self.assertEqual(me["username"], "ops.user")
        self.assertTrue(me["using_default_password"])

        # 3) 修改密码并吊销其他设备会话
        st_p, hdrs_p, raw_p = self.client.request(
            "POST",
            "/api/auth/credentials",
            {
                "current_password": console_auth.DEFAULT_PASSWORD,
                "username": "ops.user",
                "new_password": "NewStrong!Pass2026",
                "revoke_other_sessions": True,
            },
            headers=self._same_origin_headers({"Cookie": f"{console_auth.SESSION_COOKIE_NAME}={tok1}"}),
        )
        self.assertEqual(st_p, 200)
        body_p = json.loads(raw_p.decode("utf-8"))
        self.assertFalse(body_p["using_default_password"])
        rotated_tok, _ = _extract_cookie(hdrs_p)
        self.assertTrue(rotated_tok)
        self.assertNotEqual(rotated_tok, tok1)

        # 旧会话 tok1 与其他设备 tok2 均失效，新会话 rotated_tok 有效
        for old_t in (tok1, tok2):
            st_old, _, _ = self.client.request(
                "GET", "/api/auth/me", headers={"Cookie": f"{console_auth.SESSION_COOKIE_NAME}={old_t}"}
            )
            self.assertEqual(st_old, 401)

        st_new, _, raw_new = self.client.request(
            "GET", "/api/auth/me", headers={"Cookie": f"{console_auth.SESSION_COOKIE_NAME}={rotated_tok}"}
        )
        self.assertEqual(st_new, 200)
        self.assertFalse(json.loads(raw_new.decode("utf-8"))["using_default_password"])

        # 4) logout 立即失效并清除 Cookie
        st_out, hdrs_out, _ = self.client.request(
            "POST",
            "/api/auth/logout",
            {},
            headers=self._same_origin_headers({"Cookie": f"{console_auth.SESSION_COOKIE_NAME}={rotated_tok}"}),
        )
        self.assertEqual(st_out, 200)
        _, clear_cookie = _extract_cookie(hdrs_out)
        self.assertIn("Max-Age=0", clear_cookie)
        st_after, _, _ = self.client.request(
            "GET", "/api/auth/me", headers={"Cookie": f"{console_auth.SESSION_COOKIE_NAME}={rotated_tok}"}
        )
        self.assertEqual(st_after, 401)

    def test_api_keys_reveal_rotate_env_readonly_and_pat_and_legacy_token(self):
        st, hdrs, _ = self._login()
        self.assertEqual(st, 200)
        tok, _ = _extract_cookie(hdrs)
        cookie_hdr = {"Cookie": f"{console_auth.SESSION_COOKIE_NAME}={tok}"}

        # 准备 ninfer.env（含其他字段，验证轮换不会破坏非 API_TOKEN 配置）
        cred_dir = self.private_dir / "credentials"
        cred_dir.mkdir(parents=True, exist_ok=True)
        ninfer_env = cred_dir / "ninfer.env"
        ninfer_env.write_text("API_TOKEN=sk-old-token-1234567890abcd\nFRP_TOKEN=keep-frp-value\n", encoding="utf-8")
        os.chmod(ninfer_env, 0o600)

        # 1) 默认 GET /api/auth/api-keys 仅返回掩码，不返回明文
        st_m, hdrs_m, raw_m = self.client.request("GET", "/api/auth/api-keys", headers=cookie_hdr)
        self.assertEqual(st_m, 200)
        self.assertIn("no-store", {k.lower(): v for k, v in hdrs_m}.get("cache-control", "").lower())
        data_m = json.loads(raw_m.decode("utf-8"))
        self.assertTrue(data_m["gateway"]["configured"])
        self.assertEqual(data_m["gateway"]["source"], "ninfer.env")
        self.assertTrue(data_m["gateway"]["rotatable"])
        self.assertNotIn("key", data_m["gateway"])
        self.assertNotIn("sk-old-token-1234567890abcd", raw_m.decode("utf-8"))

        # 2) ?reveal=1 返回明文
        st_r, _, raw_r = self.client.request("GET", "/api/auth/api-keys?reveal=1", headers=cookie_hdr)
        self.assertEqual(st_r, 200)
        self.assertEqual(json.loads(raw_r.decode("utf-8"))["gateway"]["key"], "sk-old-token-1234567890abcd")

        # 3) 轮换文件托管的 API_TOKEN：原子写回 0600、保留其他字段、热同步 _MODEL_GATEWAY
        fake_gw = mock.MagicMock()
        with mock.patch.object(server, "_MODEL_GATEWAY", fake_gw):
            st_rot, _, raw_rot = self.client.request(
                "POST",
                "/api/auth/api-keys/rotate-gateway",
                {},
                headers=self._same_origin_headers(cookie_hdr),
            )
        self.assertEqual(st_rot, 200)
        rot = json.loads(raw_rot.decode("utf-8"))
        new_gw_key = rot["key"]
        self.assertRegex(new_gw_key, r"^sk-colab-[0-9a-f]{32}$")
        self.assertEqual(fake_gw.api_token, new_gw_key)
        env_text = ninfer_env.read_text(encoding="utf-8")
        self.assertIn(new_gw_key, env_text)
        self.assertIn("keep-frp-value", env_text)
        self.assertEqual(stat.S_IMODE(ninfer_env.stat().st_mode), 0o600)

        # 4) 环境变量托管 API_TOKEN 拒绝网页轮换返回 400
        with mock.patch.dict(os.environ, {"API_TOKEN": "sk-env-fixed-9999999999"}):
            st_env_info, _, raw_env_info = self.client.request("GET", "/api/auth/api-keys", headers=cookie_hdr)
            self.assertEqual(st_env_info, 200)
            gw_info = json.loads(raw_env_info.decode("utf-8"))["gateway"]
            self.assertEqual(gw_info["source"], "env")
            self.assertFalse(gw_info["rotatable"])

            st_env_rot, _, _ = self.client.request(
                "POST",
                "/api/auth/api-keys/rotate-gateway",
                {},
                headers=self._same_origin_headers(cookie_hdr),
            )
            self.assertEqual(st_env_rot, 400)

        # 5) 控制台脚本 PAT：生成 -> Bearer 鉴权通过 -> 吊销 -> 401
        st_pat, _, raw_pat = self.client.request(
            "POST",
            "/api/auth/api-keys/pat",
            {"action": "generate"},
            headers=self._same_origin_headers(cookie_hdr),
        )
        self.assertEqual(st_pat, 200)
        pat_token = json.loads(raw_pat.decode("utf-8"))["token"]
        self.assertTrue(pat_token.startswith("cgc_pat_"))

        st_pat_me, _, _ = self.client.request(
            "GET", "/api/auth/me", headers={"Authorization": f"Bearer {pat_token}"}
        )
        self.assertEqual(st_pat_me, 200)

        st_rev, _, _ = self.client.request(
            "POST",
            "/api/auth/api-keys/pat",
            {"action": "revoke"},
            headers=self._same_origin_headers(cookie_hdr),
        )
        self.assertEqual(st_rev, 200)
        st_pat_gone, _, _ = self.client.request(
            "GET", "/api/auth/me", headers={"Authorization": f"Bearer {pat_token}"}
        )
        self.assertEqual(st_pat_gone, 401)

        # 6) 向后兼容旧 COLAB_CONSOLE_AUTH_TOKEN
        with mock.patch.object(server, "CONSOLE_AUTH_TOKEN", "legacy-admin-token-77"):
            st_leg, _, _ = self.client.request(
                "GET", "/api/auth/me", headers={"X-Console-Token": "legacy-admin-token-77"}
            )
            self.assertEqual(st_leg, 200)

    def test_redact_secrets_covers_console_auth_secrets(self):
        sample = (
            "Cookie: colab_console_sid=abcDEF1234567890_secret "
            "token=cgc_pat_0123456789abcdef0123456789abcdef "
            '{"key": "sk-colab-0123456789abcdef0123456789abcdef"} '
            "password_hash=scrypt$16384$8$1$c2FsdA==$ZGtleQ== "
            "pbkdf2_sha256$260000$c2FsdA==$ZGtleQ== "
            '{"current_password": "Old Secret With Spaces!1", "new_password": "New Secret Pass!2"}'
        )
        redacted = server.redact_secrets(sample)
        self.assertNotIn("abcDEF1234567890_secret", redacted)
        self.assertNotIn("cgc_pat_0123456789abcdef0123456789abcdef", redacted)
        self.assertNotIn("sk-colab-0123456789abcdef0123456789abcdef", redacted)
        self.assertNotIn("scrypt$16384$8$1$c2FsdA==$ZGtleQ==", redacted)
        self.assertNotIn("pbkdf2_sha256$260000$c2FsdA==$ZGtleQ==", redacted)
        self.assertNotIn("Old Secret", redacted)
        self.assertNotIn("With Spaces", redacted)
        self.assertNotIn("New Secret Pass", redacted)

        # ReDoS 防回归：未闭合引号 + 超长连续反斜杠必须保持线性时间 O(N) 完成（远小于 0.2s）
        t0 = time.monotonic()
        evil = 'password=" ' + ("\\" * 4000)
        out = server.redact_secrets(evil)
        elapsed = time.monotonic() - t0
        self.assertLess(elapsed, 0.2, f"redact_secrets suspected ReDoS: took {elapsed:.3f}s")
        self.assertIsInstance(out, str)

    def test_xff_rightmost_anti_spoof_ipv6_norm_and_credentials_rate_limit(self):
        # 1) 开启可信反代时，攻击者伪造 X-Forwarded-For 最左值无法绕过对最右真实 IP 的限流
        with mock.patch.dict(os.environ, {"COLAB_TRUST_PROXY_HEADERS": "1"}):
            for i in range(console_auth.RATE_LIMIT_MAX_FAILURES):
                st, _, _ = self._login(
                    "admin",
                    f"bad-{i}",
                    extra_headers={"X-Forwarded-For": f"1.2.3.{i + 1}, 198.51.100.55"},
                )
                self.assertEqual(st, 401)
            # 第 6 次继续伪造新的左值且带 IPv4-mapped IPv6 形式，仍被同一真实 IP 429 锁定
            st_locked, hdrs_locked, _ = self._login(
                console_auth.DEFAULT_USERNAME,
                console_auth.DEFAULT_PASSWORD,
                extra_headers={"X-Forwarded-For": "9.9.9.9, ::ffff:198.51.100.55"},
            )
            self.assertEqual(st_locked, 429)
            self.assertIn("retry-after", {k.lower(): v for k, v in hdrs_locked})

            # IPv6 不同文本写法必须规范化为同一限流键
            v6_forms = ["2001:db8::1", "2001:0db8::1", "2001:DB8:0:0::1", "2001:db8:0:0:0:0:0:1", "2001:0DB8::0001"]
            for idx, v6 in enumerate(v6_forms):
                st_v6, _, _ = self._login("admin", f"v6bad-{idx}", extra_headers={"X-Forwarded-For": v6})
                self.assertEqual(st_v6, 401)
            st_v6_lock, _, _ = self._login(
                console_auth.DEFAULT_USERNAME,
                console_auth.DEFAULT_PASSWORD,
                extra_headers={"X-Forwarded-For": "2001:db8::1"},
            )
            self.assertEqual(st_v6_lock, 429)

        # 2) POST /api/auth/credentials 对错误 current_password 执行防爆破限流（5 次失败锁 429）
        st_ok, hdrs_ok, _ = self._login()
        self.assertEqual(st_ok, 200)
        tok, _ = _extract_cookie(hdrs_ok)
        for i in range(console_auth.RATE_LIMIT_MAX_FAILURES - 1):
            st_c, _, _ = self.client.request(
                "POST",
                "/api/auth/credentials",
                {"current_password": f"wrong-{i}", "username": "ops", "new_password": ""},
                headers=self._same_origin_headers({"Cookie": f"{console_auth.SESSION_COOKIE_NAME}={tok}"}),
            )
            self.assertEqual(st_c, 403)
        st_c_lock, hdrs_c_lock, _ = self.client.request(
            "POST",
            "/api/auth/credentials",
            {"current_password": "wrong-final", "username": "ops", "new_password": ""},
            headers=self._same_origin_headers({"Cookie": f"{console_auth.SESSION_COOKIE_NAME}={tok}"}),
        )
        self.assertEqual(st_c_lock, 429)
        self.assertIn("retry-after", {k.lower(): v for k, v in hdrs_c_lock})

        # 3) 凭旧 CONSOLE_AUTH_TOKEN 附带伪造失效 Cookie 修改凭据，绝不为其签发新会话 Cookie
        with mock.patch.object(server, "CONSOLE_AUTH_TOKEN", "admin-static-tok"):
            with mock.patch.dict(os.environ, {"COLAB_TRUST_PROXY_HEADERS": "1"}):
                st_nomint, hdrs_nomint, _ = self.client.request(
                    "POST",
                    "/api/auth/credentials",
                    {"current_password": console_auth.DEFAULT_PASSWORD, "username": "ops2", "new_password": ""},
                    headers=self._same_origin_headers(
                        {
                            "X-Console-Token": "admin-static-tok",
                            "Cookie": f"{console_auth.SESSION_COOKIE_NAME}=fake-expired-sid",
                            "X-Forwarded-For": "198.51.100.88",
                        }
                    ),
                )
        self.assertEqual(st_nomint, 200)
        minted, _ = _extract_cookie(hdrs_nomint)
        self.assertEqual(minted, "")

    def test_401_contract_logout_legacy_cookie_disabled_mode_and_env_comments(self):
        # 1) 会话模式下未登录 401 包含 login_required=True 与 auth_mode="session"
        st401, _, raw401 = self.client.request("GET", "/api/status")
        self.assertEqual(st401, 401)
        body401 = json.loads(raw401.decode("utf-8"))
        self.assertTrue(body401.get("login_required"))
        self.assertEqual(body401.get("auth_mode"), "session")

        # 2) logout 同步清理 colab_console_sid 与旧 colab_console_token Cookie
        st_out, hdrs_out, _ = self.client.request(
            "POST", "/api/auth/logout", {}, headers=self._same_origin_headers()
        )
        self.assertEqual(st_out, 200)
        _, clear_sid = _extract_cookie(hdrs_out, console_auth.SESSION_COOKIE_NAME)
        _, clear_legacy = _extract_cookie(hdrs_out, "colab_console_token")
        self.assertIn("Max-Age=0", clear_sid)
        self.assertIn("Max-Age=0", clear_legacy)

        # 3) 轮换 ninfer.env 原地保留注释、export 前缀与含单引号的无关变量
        st_in, hdrs_in, _ = self._login()
        self.assertEqual(st_in, 200)
        tok, _ = _extract_cookie(hdrs_in)
        ninfer_env = self.private_dir / "credentials" / "ninfer.env"
        ninfer_env.write_text(
            "# 运维自定义注释\nexport API_TOKEN='sk-old-111111111111'\nexport CUSTOM_NOTE=\"it's-fine\"\n",
            encoding="utf-8",
        )
        os.chmod(ninfer_env, 0o600)
        st_rot, _, raw_rot = self.client.request(
            "POST",
            "/api/auth/api-keys/rotate-gateway",
            {},
            headers=self._same_origin_headers({"Cookie": f"{console_auth.SESSION_COOKIE_NAME}={tok}"}),
        )
        self.assertEqual(st_rot, 200)
        new_k = json.loads(raw_rot.decode("utf-8"))["key"]
        updated_env = ninfer_env.read_text(encoding="utf-8")
        self.assertIn("# 运维自定义注释", updated_env)
        self.assertIn(f"export API_TOKEN='{new_k}'", updated_env)
        self.assertIn("export CUSTOM_NOTE=\"it's-fine\"", updated_env)

        # 4) COLAB_CONSOLE_AUTH_DISABLED=1 时：/login 重定向回 /，凭据/PAT/全端注销写接口返回 400
        with mock.patch.dict(os.environ, {"COLAB_CONSOLE_AUTH_DISABLED": "1"}):
            st_l, hdrs_l, _ = self.client.request("GET", "/login")
            self.assertEqual(st_l, 302)
            self.assertEqual({k.lower(): v for k, v in hdrs_l}.get("location"), "/")
            for ep, payload in (
                ("/api/auth/credentials", {"current_password": "x", "username": "y"}),
                ("/api/auth/logout-all", {"include_current": True}),
                ("/api/auth/api-keys/pat", {"action": "generate"}),
            ):
                st_dis, _, _ = self.client.request(
                    "POST", ep, payload, headers=self._same_origin_headers()
                )
                self.assertEqual(st_dis, 400, f"{ep} should return 400 when login gate disabled")

            # 旧静态令牌模式下的 401 返回 login_required=False, auth_mode="token"
            with mock.patch.object(server, "CONSOLE_AUTH_TOKEN", "only-legacy-tok"):
                st_t401, _, raw_t401 = self.client.request("GET", "/api/status")
                self.assertEqual(st_t401, 401)
                t401 = json.loads(raw_t401.decode("utf-8"))
                self.assertFalse(t401.get("login_required"))
                self.assertEqual(t401.get("auth_mode"), "token")


class ConsoleAuthFrontendContractTest(unittest.TestCase):
    """前端契约与 Node vm 真执行单测（覆盖 web/login.html 与 web/index.html 安全与密钥）。"""

    @staticmethod
    def _has_nested_media(css_text):
        cleaned = re.sub(r"/\*.*?\*/", "", css_text, flags=re.S)
        depth = 0
        i = 0
        n = len(cleaned)
        while i < n:
            if cleaned.startswith("@media", i) and depth > 0:
                return True
            ch = cleaned[i]
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth = max(0, depth - 1)
            i += 1
        return depth != 0

    def test_login_html_css_and_inline_eye_contracts(self):
        html = (ROOT / "web" / "login.html").read_text(encoding="utf-8")
        styles = re.findall(r"<style[^>]*>(.*?)</style>", html, flags=re.S | re.I)
        self.assertTrue(styles)
        for css in styles:
            self.assertFalse(self._has_nested_media(css), "web/login.html 禁止嵌套 @media 或括号失衡")
            for bad_var in ("--panel", "--panel-2", "--mono"):
                self.assertNotIn(f"var({bad_var})", css)

        # 版本号与 app/server.py 保持同步
        self.assertIn(f"v{server.APP_VERSION}", html)
        # 登录页内嵌小眼睛显隐，不使用文字显隐按钮
        self.assertNotIn("显示完整", html)
        self.assertIn("data-eye-target", html)

    def test_settings_security_tab_uses_inline_eye_and_scoped_mobile_key_box(self):
        html = (ROOT / "web" / "index.html").read_text(encoding="utf-8")
        self.assertIn('data-pane="paneSecurity"', html)
        self.assertIn('id="paneSecurity"', html)
        self.assertIn('id="btnConsoleLogout"', html)
        self.assertIn('id="btnSecToggleGatewayKey"', html)
        self.assertIn('id="btnSecTogglePatKey"', html)
        # 禁止对密钥显隐使用文字按钮「显示完整」
        self.assertNotIn(">显示完整<", html)
        # 确保 .key-display-row > .key-value-box 限定作用域，防止纵向 .pat-once-box 挤压变形
        self.assertIn(".key-display-row > .key-value-box", html)

    def test_frontend_auth_pure_helpers_in_node_vm(self):
        login_html = (ROOT / "web" / "login.html").read_text(encoding="utf-8")
        index_html = (ROOT / "web" / "index.html").read_text(encoding="utf-8")

        node_script = r"""
const fs = require("fs");
const vm = require("vm");

function extractFunctions(html, names) {
  const scripts = [...html.matchAll(/<script[^>]*>([\s\S]*?)<\/script>/gi)].map(m => m[1]);
  const full = scripts.join("\n;\n");
  const out = [];
  for (const name of names) {
    const rx = new RegExp(`function\\s+${name}\\s*\\([^)]*\\)\\s*\\{`);
    const m = rx.exec(full);
    if (!m) throw new Error("Function not found: " + name);
    let idx = m.index + m[0].length - 1;
    let depth = 0;
    let end = idx;
    for (let i = idx; i < full.length; i++) {
      if (full[i] === "{") depth++;
      else if (full[i] === "}") {
        depth--;
        if (depth === 0) { end = i + 1; break; }
      }
    }
    out.push(full.slice(m.index, end));
  }
  const ctx = { Math, RegExp, String, Number, Date, Object, Array };
  vm.createContext(ctx);
  vm.runInContext(out.join("\n;\n"), ctx);
  return ctx;
}

const loginHtml = fs.readFileSync(process.argv[1], "utf8");
const indexHtml = fs.readFileSync(process.argv[2], "utf8");

const loginCtx = extractFunctions(loginHtml, [
  "validateUsernameFormat",
  "evaluatePasswordStrength",
  "formatCountdownSeconds",
]);

if (!loginCtx.validateUsernameFormat("admin")) throw new Error("valid username rejected");
if (loginCtx.validateUsernameFormat("a!")) throw new Error("invalid username accepted");
if (loginCtx.evaluatePasswordStrength("Abcd1234!@#99").score < 4) throw new Error("strong pass score too low");
if (loginCtx.evaluatePasswordStrength("123").score > 1) throw new Error("weak pass score too high");
if (loginCtx.formatCountdownSeconds(65) !== "01:05") throw new Error("countdown format mismatch");

const indexCtx = extractFunctions(indexHtml, [
  "validateConsoleUsername",
  "maskSecretKeyDisplay",
  "formatSessionRemaining",
  "generateStrongPassword",
]);

if (!indexCtx.validateConsoleUsername("ops_01")) throw new Error("index username check failed");
const masked = indexCtx.maskSecretKeyDisplay("sk-colab-0123456789abcdef0123456789abcdef");
if (!masked.startsWith("sk-colab-") || !masked.endsWith("cdef") || masked.includes("0123456789")) {
  throw new Error("maskSecretKeyDisplay failed: " + masked);
}
const gen = indexCtx.generateStrongPassword(16);
if (gen.length !== 16) throw new Error("generated password length mismatch");
const rem = indexCtx.formatSessionRemaining(Math.floor(Date.now() / 1000) + 3700);
if (!rem || typeof rem !== "string") throw new Error("formatSessionRemaining failed");

console.log("NODE_VM_AUTH_UI_OK");
"""
        res = subprocess.run(
            ["node", "-e", node_script, str(ROOT / "web" / "login.html"), str(ROOT / "web" / "index.html")],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0, f"Node vm check failed:\nstdout={res.stdout}\nstderr={res.stderr}")
        self.assertIn("NODE_VM_AUTH_UI_OK", res.stdout)


if __name__ == "__main__":
    unittest.main()
