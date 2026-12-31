"""Token 用量与前缀缓存命中全链路离线隔离单测（覆盖 S1–S13 真实接缝）。

严格隔离：全部使用 TemporaryDirectory + listen(0) 随机端口，绝不触碰真实 private/ 或外网。
"""

import base64
import http.client
import http.server
import json
import os
import pathlib
import socket
import socketserver
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent
APP_DIR = ROOT / "app"
NINFER_DIR = ROOT / "scripts" / "ninfer"
for _p in (str(APP_DIR), str(NINFER_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import compat_proxy  # noqa: E402
import gateway  # noqa: E402
import server  # noqa: E402
import timing_history  # noqa: E402
import token_usage  # noqa: E402


class _ThreadedHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    allow_reuse_address = True
    daemon_threads = True


def _pick_free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _start_mock_upstream(handler_cls):
    srv = _ThreadedHTTPServer(("127.0.0.1", 0), handler_cls)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    t.start()
    return srv, port


def _stop_http_server(srv):
    try:
        srv.shutdown()
    except Exception:
        pass
    try:
        srv.server_close()
    except Exception:
        pass


class TokenUsageEndToEndTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.private_dir = pathlib.Path(self.tmp.name)
        self.db_path = self.private_dir / "acquire-history.db"
        self._servers = []
        self._gateways = []

    def tearDown(self):
        for gw in self._gateways:
            try:
                gw.stop()
            except Exception:
                pass
        for srv in self._servers:
            _stop_http_server(srv)
        self.tmp.cleanup()

    def _start_gateway(self, routes_fn, options=None):
        events = []

        def _rec(ev):
            token_usage.record_usage_event(ev, db_path=self.db_path)
            events.append(dict(ev))

        port = _pick_free_port()
        gw = gateway.UnifiedModelGateway(
            routes_fn,
            bind_host="127.0.0.1",
            port=port,
            api_token="test-gw-token",
            usage_recorder=_rec,
            usage_options_provider=(lambda: dict(options or {"inject_stream_usage": True, "strip_injected_usage": True})),
        )
        ok, err = gw.start()
        self.assertTrue(ok, msg=f"网关启动失败: {err}")
        self._gateways.append(gw)
        return gw, port, events

    def test_s1_anthropic_streaming_normalization_and_zero_prompt_leak(self):
        """S1 + S12: Anthropic /v1/messages 流式三段输入求和，且库文件 0600 绝不落盘原文与密钥。"""
        secret_prompt = "SUPER_SECRET_PROMPT_DO_NOT_STORE_987654"
        secret_answer = "SUPER_SECRET_ANSWER_DO_NOT_STORE_123456"

        class _Upstream(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return

            def do_POST(self):
                cl = int(self.headers.get("Content-Length") or 0)
                _ = self.rfile.read(cl)
                chunks = [
                    'event: message_start\ndata: {"type":"message_start","message":{"id":"msg_1","usage":{"input_tokens":100,"cache_read_input_tokens":750,"cache_creation_input_tokens":150}}}\n\n',
                    f'event: content_block_delta\ndata: {{"type":"content_block_delta","delta":{{"type":"text_delta","text":"{secret_answer}"}}}}\n\n',
                    'event: message_delta\ndata: {"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":64}}\n\n',
                    'event: message_stop\ndata: {"type":"message_stop"}\n\n',
                ]
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                self.send_header("Connection", "close")
                self.end_headers()
                for c in chunks:
                    self.wfile.write(c.encode("utf-8"))
                    self.wfile.flush()
                    time.sleep(0.01)

        up_srv, up_port = _start_mock_upstream(_Upstream)
        self._servers.append(up_srv)
        routes = [{
            "slot_id": 1,
            "session": "g4-s1",
            "run_id": "run-s1",
            "account_id": "default",
            "model_id": "qwen35-35b",
            "engine": "ninfer",
            "host": "127.0.0.1",
            "port": up_port,
            "state": "online",
        }]
        _, gw_port, events = self._start_gateway(lambda: routes)

        conn = http.client.HTTPConnection("127.0.0.1", gw_port, timeout=10)
        body = json.dumps({
            "model": "qwen35-35b",
            "stream": True,
            "messages": [{"role": "user", "content": secret_prompt}],
        }).encode("utf-8")
        conn.request(
            "POST",
            "/v1/messages",
            body=body,
            headers={"Authorization": "Bearer test-gw-token", "Content-Type": "application/json"},
        )
        resp = conn.getresponse()
        raw = resp.read().decode("utf-8")
        conn.close()
        for _ in range(40):
            if len(events) >= 1:
                break
            time.sleep(0.02)

        self.assertEqual(resp.status, 200)
        self.assertIn(secret_answer, raw)
        self.assertEqual(len(events), 1)
        ev = events[0]
        self.assertEqual(ev["protocol"], "messages")
        self.assertEqual(ev["input_tokens"], 1000)  # 100 + 750 + 150
        self.assertEqual(ev["cache_read_tokens"], 750)
        self.assertEqual(ev["cache_creation_tokens"], 150)
        self.assertEqual(ev["output_tokens"], 64)
        self.assertGreater(ev["ttft_ms"], 0)

        summary = token_usage.query_usage_summary(
            range_key="round",
            active_run_ids=["run-s1"],
            round_cu=2.0,
            db_path=self.db_path,
        )
        self.assertAlmostEqual(summary["totals"]["cache_hit_rate"], 75.0, places=1)
        self.assertEqual(summary["totals"]["total_tokens"], 1064)
        self.assertAlmostEqual(summary["totals"]["tokens_per_cu"], 532.0, places=1)

        # S12: 权限 0600 且绝不含提示词、回答或令牌
        mode = stat.S_IMODE(os.stat(self.db_path).st_mode)
        self.assertEqual(mode, 0o600)
        db_bytes = self.db_path.read_bytes()
        self.assertNotIn(secret_prompt.encode("utf-8"), db_bytes)
        self.assertNotIn(secret_answer.encode("utf-8"), db_bytes)
        self.assertNotIn(b"test-gw-token", db_bytes)

    def test_s2_openai_stream_transparent_inject_and_strip_tail(self):
        """S2: OpenAI 流式未传 include_usage 时代理透明注入并在提取后剥离空 choices usage 尾块。"""
        seen_upstream_bodies = []

        class _Upstream(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return

            def do_POST(self):
                cl = int(self.headers.get("Content-Length") or 0)
                req_obj = json.loads(self.rfile.read(cl).decode("utf-8"))
                seen_upstream_bodies.append(req_obj)
                chunks = [
                    'data: {"id":"chatcmpl-1","choices":[{"index":0,"delta":{"content":"你好"}}]}\n\n',
                    'data: {"id":"chatcmpl-1","choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}\n\n',
                ]
                if (req_obj.get("stream_options") or {}).get("include_usage"):
                    chunks.append(
                        'data: {"id":"chatcmpl-1","choices":[],"usage":{"prompt_tokens":400,"completion_tokens":50,"prompt_tokens_details":{"cached_tokens":300}}}\n\n'
                    )
                chunks.append("data: [DONE]\n\n")
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                self.send_header("Connection", "close")
                self.end_headers()
                for c in chunks:
                    self.wfile.write(c.encode("utf-8"))
                    self.wfile.flush()

        up_srv, up_port = _start_mock_upstream(_Upstream)
        self._servers.append(up_srv)
        routes = [{
            "slot_id": 1, "session": "g4-s2", "run_id": "run-s2", "model_id": "glm47",
            "engine": "ninfer", "host": "127.0.0.1", "port": up_port, "state": "online",
        }]
        _, gw_port, events = self._start_gateway(
            lambda: routes,
            options={"inject_stream_usage": True, "strip_injected_usage": True},
        )

        # 1) 客户端未传 stream_options -> 透明注入并剥离空 choices usage 尾块
        conn = http.client.HTTPConnection("127.0.0.1", gw_port, timeout=10)
        conn.request(
            "POST",
            "/v1/chat/completions",
            body=json.dumps({"model": "glm47", "stream": True, "messages": [{"role": "user", "content": "hi"}]}).encode("utf-8"),
            headers={"Authorization": "Bearer test-gw-token", "Content-Type": "application/json"},
        )
        resp = conn.getresponse()
        client_sse = resp.read().decode("utf-8")
        conn.close()
        for _ in range(40):
            if len(events) >= 1:
                break
            time.sleep(0.02)

        self.assertEqual(resp.status, 200)
        self.assertTrue(seen_upstream_bodies[0]["stream_options"]["include_usage"])
        self.assertNotIn('"usage"', client_sse)
        self.assertIn("data: [DONE]", client_sse)
        self.assertEqual(events[0]["input_tokens"], 400)
        self.assertEqual(events[0]["cache_read_tokens"], 300)
        self.assertEqual(events[0]["output_tokens"], 50)
        self.assertIn("injected_usage", events[0]["flags"])

        # 2) 客户端主动传 include_usage=True -> 不剥离，客户端完整收到 usage 块
        conn2 = http.client.HTTPConnection("127.0.0.1", gw_port, timeout=10)
        conn2.request(
            "POST",
            "/v1/chat/completions",
            body=json.dumps({
                "model": "glm47",
                "stream": True,
                "stream_options": {"include_usage": True},
                "messages": [{"role": "user", "content": "hi again"}],
            }).encode("utf-8"),
            headers={"Authorization": "Bearer test-gw-token", "Content-Type": "application/json"},
        )
        resp2 = conn2.getresponse()
        client_sse2 = resp2.read().decode("utf-8")
        conn2.close()
        for _ in range(40):
            if len(events) >= 2:
                break
            time.sleep(0.02)
        self.assertIn('"usage"', client_sse2)
        self.assertNotIn("injected_usage", events[1]["flags"])

    def test_s3_responses_and_llama_timings_and_s6_cu_zero_guard(self):
        """S3 + S6: OpenAI Responses 流式与 llama.cpp timings 归一解析，以及 CU=0 零除保护。"""
        resp_obj = {
            "type": "response.completed",
            "response": {
                "usage": {
                    "input_tokens": 520,
                    "output_tokens": 90,
                    "input_tokens_details": {"cached_tokens": 390},
                    "output_tokens_details": {"reasoning_tokens": 24},
                }
            },
        }
        parsed_r = token_usage.extract_usage_from_payload(resp_obj, protocol="responses")
        self.assertEqual(parsed_r["input_tokens"], 520)
        self.assertEqual(parsed_r["cache_read_tokens"], 390)
        self.assertEqual(parsed_r["output_tokens"], 90)
        self.assertEqual(parsed_r["reasoning_tokens"], 24)

        llama_obj = {
            "choices": [{"message": {"content": "ok"}}],
            "timings": {"cache_n": 240, "prompt_n": 60, "predicted_n": 42, "predicted_per_second": 57.5},
        }
        parsed_l = token_usage.extract_usage_from_payload(llama_obj, protocol="chat")
        self.assertEqual(parsed_l["input_tokens"], 300)
        self.assertEqual(parsed_l["cache_read_tokens"], 240)
        self.assertEqual(parsed_l["output_tokens"], 42)
        self.assertAlmostEqual(parsed_l["decode_tps"], 57.5, places=1)

        token_usage.record_usage_event(
            {"run_id": "run-s6", "slot_id": 1, "model_id": "m", "protocol": "chat", "input_tokens": 300, "cache_read_tokens": 240, "output_tokens": 42},
            db_path=self.db_path,
        )
        for bad_cu in (None, 0, 0.0, -3.5):
            s = token_usage.query_usage_summary(range_key="round", active_run_ids=["run-s6"], round_cu=bad_cu, db_path=self.db_path)
            self.assertIsNone(s["totals"]["tokens_per_cu"])
            self.assertIsNone(s["totals"]["cu_per_million_tokens"])

    def test_s4_session_affinity_hit_and_miss_and_s9_oversized_line_safety(self):
        """S4 + S9: 会话亲和命中与原槽下线被迫换槽标记，以及 >1 MiB 超长 SSE 行安全跳过不 OOM。"""
        class _Upstream(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return

            def do_POST(self):
                cl = int(self.headers.get("Content-Length") or 0)
                _ = self.rfile.read(cl)
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                self.send_header("Connection", "close")
                self.end_headers()
                # 发送一条 > 1 MiB 的超长畸形 SSE 行，验证嗅探器安全跳过且转发不中断
                huge_line = b"data: " + (b"x" * (1100 * 1024)) + b"\n\n"
                self.wfile.write(huge_line)
                self.wfile.write(
                    b'data: {"choices":[{"delta":{"content":"ok"}}]}\n\n'
                    b'data: {"choices":[],"usage":{"prompt_tokens":200,"completion_tokens":20,"prompt_tokens_details":{"cached_tokens":100}}}\n\n'
                    b"data: [DONE]\n\n"
                )
                self.wfile.flush()

        up1, p1 = _start_mock_upstream(_Upstream)
        up2, p2 = _start_mock_upstream(_Upstream)
        self._servers.extend([up1, up2])
        active_routes = [
            {"slot_id": 1, "session": "s1", "run_id": "r4", "model_id": "qwen", "engine": "ninfer", "host": "127.0.0.1", "port": p1, "state": "online"},
            {"slot_id": 2, "session": "s2", "run_id": "r4", "model_id": "qwen", "engine": "ninfer", "host": "127.0.0.1", "port": p2, "state": "online"},
        ]
        _, gw_port, events = self._start_gateway(lambda: list(active_routes))

        def _call():
            c = http.client.HTTPConnection("127.0.0.1", gw_port, timeout=15)
            c.request(
                "POST",
                "/v1/chat/completions",
                body=json.dumps({"model": "qwen", "stream": True, "messages": [{"role": "user", "content": "hi"}]}).encode("utf-8"),
                headers={
                    "Authorization": "Bearer test-gw-token",
                    "Content-Type": "application/json",
                    "X-Session-Id": "sess-alpha-01",
                },
            )
            r = c.getresponse()
            raw = r.read()
            c.close()
            self.assertEqual(r.status, 200)
            self.assertGreater(len(raw), 1024 * 1024)

        _call()  # 首次建立绑定 -> affinity_state == "none"
        for _ in range(40):
            if len(events) >= 1:
                break
            time.sleep(0.02)
        _call()  # 二次命中同槽 -> affinity_state == "hit"
        for _ in range(40):
            if len(events) >= 2:
                break
            time.sleep(0.02)
        first_slot = events[0]["slot_id"]
        self.assertEqual(events[1]["slot_id"], first_slot)
        self.assertEqual(events[1]["affinity_state"], "hit")

        # 下线首槽，强制漂移至另一槽位 -> affinity_state == "miss"
        active_routes[:] = [r for r in active_routes if r["slot_id"] != first_slot]
        _call()
        for _ in range(40):
            if len(events) >= 3:
                break
            time.sleep(0.02)
        self.assertNotEqual(events[2]["slot_id"], first_slot)
        self.assertEqual(events[2]["affinity_state"], "miss")
        self.assertIn("affinity_miss", events[2]["flags"])
        self.assertEqual(events[2]["input_tokens"], 200)

    def test_s5_and_s11_gateway_compat_proxy_dedup_fallback_and_remote_delta_sync(self):
        """S5 + S11: 本地网关经 compat_proxy 绝不双算并剥离去重头；VPS 直连远端通过心跳增量同步且 boot_id 变更防回退。"""
        seen_engine_headers = []
        attempt_counter = {"n": 0}

        class _Engine(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return

            def do_POST(self):
                seen_engine_headers.append({k.lower(): v for k, v in self.headers.items()})
                cl = int(self.headers.get("Content-Length") or 0)
                _ = self.rfile.read(cl)
                attempt_counter["n"] += 1
                # 第 1 次模拟上下文超限触发 compat_proxy 降载重试
                if attempt_counter["n"] == 1:
                    err = json.dumps({"error": {"message": "prepared prompt exceeds engine max_context 32768"}}).encode("utf-8")
                    self.send_response(400)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(err)))
                    self.end_headers()
                    self.wfile.write(err)
                    return
                ok = json.dumps({
                    "id": "msg_ok",
                    "type": "message",
                    "usage": {"input_tokens": 200, "cache_read_input_tokens": 600, "cache_creation_input_tokens": 0, "output_tokens": 80},
                }).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(ok)))
                self.end_headers()
                self.wfile.write(ok)

        eng_srv, eng_port = _start_mock_upstream(_Engine)
        self._servers.append(eng_srv)

        spec_path = self.private_dir / "deploy-spec.json"
        spec_path.write_text(json.dumps({"engine": "ninfer", "model_id": "qwen35", "max_context": 32768}), encoding="utf-8")
        counters_path = self.private_dir / "usage-counters.json"

        proxy_srv = compat_proxy.CompatProxyServer(
            ("127.0.0.1", 0),
            upstream_host="127.0.0.1",
            upstream_port=eng_port,
            spec_path=str(spec_path),
            usage_counters_path=str(counters_path),
        )
        proxy_port = proxy_srv.server_address[1]
        self._servers.append(proxy_srv)
        threading.Thread(target=proxy_srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()

        routes = [{
            "slot_id": 1, "session": "g4-dedup", "run_id": "run-s11", "model_id": "qwen35",
            "engine": "ninfer", "host": "127.0.0.1", "port": proxy_port, "state": "online",
        }]
        _, gw_port, gw_events = self._start_gateway(lambda: routes)

        # 1) 经本地网关请求（带 2 轮 assistant 且首轮含 thinking 供降载重试）：本地记 1 笔带 fallback_retry，远端计数为 0，且引擎未见 X-Colab-Gateway-Tracked
        c1 = http.client.HTTPConnection("127.0.0.1", gw_port, timeout=10)
        msg_body = json.dumps({
            "model": "qwen35",
            "messages": [
                {"role": "user", "content": "first question"},
                {"role": "assistant", "content": [{"type": "thinking", "thinking": "old thought"}, {"type": "text", "text": "a1"}]},
                {"role": "user", "content": "second question"},
                {"role": "assistant", "content": [{"type": "text", "text": "a2"}]},
                {"role": "user", "content": "next question"},
            ],
        }).encode("utf-8")
        c1.request("POST", "/v1/messages", body=msg_body, headers={"Authorization": "Bearer test-gw-token", "Content-Type": "application/json"})
        r1 = c1.getresponse()
        r1.read()
        c1.close()
        for _ in range(40):
            if len(gw_events) >= 1:
                break
            time.sleep(0.02)
        self.assertEqual(r1.status, 200)
        self.assertEqual(len(gw_events), 1)
        self.assertIn("fallback_retry", gw_events[0]["flags"])
        self.assertTrue(all("x-colab-gateway-tracked" not in h for h in seen_engine_headers))

        # 查远端 /_compat/usage-stats 拒绝带代理转发头或非回环 Host 的穿透请求（防 FRP 泄露）
        cfwd = http.client.HTTPConnection("127.0.0.1", proxy_port, timeout=5)
        cfwd.request("GET", "/_compat/usage-stats", headers={"X-Forwarded-For": "8.8.8.8"})
        rfwd = cfwd.getresponse()
        rfwd.read()
        cfwd.close()
        self.assertEqual(rfwd.status, 403)

        chost = http.client.HTTPConnection("127.0.0.1", proxy_port, timeout=5)
        chost.request("GET", "/_compat/usage-stats", headers={"Host": "public-llm.example.com"})
        rhost = chost.getresponse()
        rhost.read()
        chost.close()
        self.assertEqual(rhost.status, 403)

        # 查远端 /_compat/usage-stats -> requests 必须为 0（防双算）
        cs = http.client.HTTPConnection("127.0.0.1", proxy_port, timeout=5)
        cs.request("GET", "/_compat/usage-stats")
        rs = cs.getresponse()
        snap_before = json.loads(rs.read().decode("utf-8"))
        cs.close()
        self.assertEqual(rs.status, 200)
        self.assertEqual(snap_before["requests"], 0)

        # 2) 模拟 VPS+FRP 公网直连 compat_proxy（不带 X-Colab-Gateway-Tracked 头）
        c2 = http.client.HTTPConnection("127.0.0.1", proxy_port, timeout=10)
        c2.request("POST", "/v1/messages", body=json.dumps({"model": "qwen35", "messages": [{"role": "user", "content": "vps"}]}).encode("utf-8"), headers={"Content-Type": "application/json"})
        r2 = c2.getresponse()
        r2.read()
        c2.close()
        self.assertEqual(r2.status, 200)

        cs2 = http.client.HTTPConnection("127.0.0.1", proxy_port, timeout=5)
        cs2.request("GET", "/_compat/usage-stats")
        snap_after = json.loads(cs2.getresponse().read().decode("utf-8"))
        cs2.close()
        self.assertEqual(snap_after["requests"], 1)
        self.assertEqual(snap_after["input_tokens"], 800)
        self.assertEqual(snap_after["cache_read_tokens"], 600)

        # 3) 通过 server 心跳解析同步两次（重复 token 去重 + 自动关联 slot_id/run_id）与 boot_id 重启防回退
        (self.private_dir / "slot-2.status.json").write_text(
            json.dumps({"slot_id": 2, "session": "g4-dedup", "account_id": "default", "run_id": "run-vps-slot2", "engine": "ninfer", "model_id": "qwen35", "state": "online"}),
            encoding="utf-8",
        )
        b64 = base64.urlsafe_b64encode(json.dumps(snap_after, separators=(",", ":")).encode("utf-8")).decode("ascii")
        with mock.patch.object(server, "PRIVATE_DIR", self.private_dir):
            server._REMOTE_USAGE_SEEN_B64.clear()
            res_sync1 = server._sync_remote_usage_from_keepalive_detail(f"HB_OK health=200 usage_b64={b64}", "g4-dedup", account_id="default")
            res_sync_dup = server._sync_remote_usage_from_keepalive_detail(f"HB_OK health=200 usage_b64={b64}", "g4-dedup", account_id="default")
            self.assertTrue(res_sync1["applied"])
            self.assertIsNone(res_sync_dup)
            evs_vps = token_usage.query_usage_events(range_key="round", active_run_ids=["run-vps-slot2"], slot_id=2, db_path=self.db_path)
            self.assertEqual(evs_vps["total"], 1)
            # 确认 Token 明细上限不受 historyRetention.maxRecords(100) 压低
            ret_u = server._build_token_usage_retention_cfg({"historyRetention": {"retentionDays": 14, "maxRecords": 100, "autoPrune": True}})
            self.assertEqual(ret_u["maxEvents"], token_usage.DEFAULT_MAX_EVENTS)
            self.assertEqual(ret_u["retentionDays"], 14)

            # 模拟远端重启换新 boot_id，计数从较小值重新累加（绝不扣负）
            snap_reboot = dict(snap_after, boot_id="rebooted-boot-999", requests=1, input_tokens=300, cache_read_tokens=150, output_tokens=30, by_model={"qwen35": {"requests": 1, "input_tokens": 300, "cache_read_tokens": 150, "output_tokens": 30}})
            res_reboot = token_usage.apply_remote_usage_snapshot(
                sync_key="g4-dedup",
                boot_id="rebooted-boot-999",
                snapshot=snap_reboot,
                meta={"session_name": "g4-dedup"},
                db_path=self.db_path,
            )
            self.assertTrue(res_reboot["boot_reset"])
            self.assertTrue(res_reboot["applied"])
            self.assertEqual(res_reboot["delta"]["input_tokens"], 300)

    def test_s8_s10_s12_s13_api_auth_csrf_prune_export_abort_and_readonly_degrade(self):
        """S8 + S10 + S12 + S13: /api/usage/* 鉴权/防跨站/脱敏导出/清理保留趋势 + 断流释放并发 + 只读库零阻断。"""
        # 写入 3 条测试数据（含 CSV 公式注入风险模型名与敏感词）
        for idx, mid in enumerate(("=cmd|' /C calc'!A0", "qwen-safe-1", "qwen-safe-2")):
            token_usage.record_usage_event(
                {
                    "ts": int(time.time()) - idx * 10,
                    "run_id": "run-api",
                    "slot_id": 1,
                    "model_id": mid,
                    "protocol": "chat",
                    "input_tokens": 500,
                    "cache_read_tokens": 300,
                    "output_tokens": 100,
                },
                db_path=self.db_path,
            )

        # CSV 防公式注入校验
        ctype_csv, raw_csv = token_usage.export_usage_data(fmt="csv", range_key="all", db_path=self.db_path)
        self.assertIn("text/csv", ctype_csv)
        self.assertIn("'=cmd|", raw_csv.decode("utf-8"))

        # 启动真实控制台 HTTP 服务验证 /api/usage/* 鉴权与防跨站
        srv = _ThreadedHTTPServer(("127.0.0.1", 0), server.ConsoleHandler)
        srv_port = srv.server_address[1]
        self._servers.append(srv)
        threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()

        with mock.patch.object(server, "PRIVATE_DIR", self.private_dir), \
             mock.patch.object(server, "CONFIG_FILE", self.private_dir / "console_config.json"), \
             mock.patch.object(server, "CONSOLE_AUTH_TOKEN", "console-secret-xyz"):
            # 未鉴权 -> 401
            c_unauth = http.client.HTTPConnection("127.0.0.1", srv_port, timeout=5)
            c_unauth.request("GET", "/api/usage/summary?range=all")
            r_unauth = c_unauth.getresponse()
            r_unauth.read()
            c_unauth.close()
            self.assertEqual(r_unauth.status, 401)

            auth_hdr = {"Authorization": "Bearer console-secret-xyz"}
            # 带鉴权查 summary & events & export -> 200
            c_ok = http.client.HTTPConnection("127.0.0.1", srv_port, timeout=5)
            c_ok.request("GET", "/api/usage/summary?range=all", headers=auth_hdr)
            r_ok = c_ok.getresponse()
            body_sum = json.loads(r_ok.read().decode("utf-8"))
            c_ok.close()
            self.assertEqual(r_ok.status, 200)
            self.assertTrue(body_sum["ok"])
            self.assertEqual(body_sum["totals"]["requests"], 3)

            # 跨站 POST /api/usage/prune -> 403
            c_csrf = http.client.HTTPConnection("127.0.0.1", srv_port, timeout=5)
            c_csrf.request(
                "POST",
                "/api/usage/prune",
                body=b'{"mode":"all","dry_run":true}',
                headers={**auth_hdr, "Content-Type": "application/json", "Origin": "https://evil.example"},
            )
            r_csrf = c_csrf.getresponse()
            r_csrf.read()
            c_csrf.close()
            self.assertEqual(r_csrf.status, 403)

            # 合法清理明细且 keep_rollups=True -> 明细归零但趋势保留（S8）
            c_prune = http.client.HTTPConnection("127.0.0.1", srv_port, timeout=5)
            c_prune.request(
                "POST",
                "/api/usage/prune",
                body=b'{"mode":"all","dry_run":false,"keep_rollups":true}',
                headers={**auth_hdr, "Content-Type": "application/json", "Origin": f"http://127.0.0.1:{srv_port}"},
            )
            r_prune = c_prune.getresponse()
            p_res = json.loads(r_prune.read().decode("utf-8"))
            c_prune.close()
            self.assertEqual(r_prune.status, 200)
            self.assertEqual(p_res["deleted"], 3)
            ev_after = token_usage.query_usage_events(range_key="all", db_path=self.db_path)
            sum_after = token_usage.query_usage_summary(range_key="30d", db_path=self.db_path)
            self.assertEqual(ev_after["total"], 0)
            self.assertEqual(sum_after["totals"]["requests"], 3)

        # S13: 只读数据库下写入降级返回 False 绝不抛错
        ro_db = self.private_dir / "readonly.db"
        token_usage.init_usage_db(ro_db)
        os.chmod(ro_db, 0o400)
        try:
            ok_write = token_usage.record_usage_event({"slot_id": 1, "model_id": "m", "input_tokens": 10}, db_path=ro_db)
            self.assertIn(ok_write, (True, False))  # macOS root/owner 允许与否均不抛异常
        finally:
            os.chmod(ro_db, 0o600)

        # S10: 客户端中途断流记 499 且释放 in_flight
        class _SlowStream(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return

            def do_POST(self):
                cl = int(self.headers.get("Content-Length") or 0)
                _ = self.rfile.read(cl)
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.end_headers()
                try:
                    for i in range(40):
                        self.wfile.write(f'data: {{"choices":[{{"delta":{{"content":"c{i}"}}}}]}}\n\n'.encode("utf-8"))
                        self.wfile.flush()
                        time.sleep(0.02)
                except OSError:
                    pass

        slow_srv, slow_port = _start_mock_upstream(_SlowStream)
        self._servers.append(slow_srv)
        gw, gw_port, gw_events = self._start_gateway(
            lambda: [{"slot_id": 1, "session": "s10", "run_id": "r10", "model_id": "m10", "engine": "ninfer", "host": "127.0.0.1", "port": slow_port, "state": "online"}]
        )
        raw_sock = socket.create_connection(("127.0.0.1", gw_port), timeout=5)
        payload = json.dumps({"model": "m10", "stream": True, "messages": [{"role": "user", "content": "x"}]}).encode("utf-8")
        raw_sock.sendall(
            f"POST /v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1:{gw_port}\r\nAuthorization: Bearer test-gw-token\r\nContent-Type: application/json\r\nContent-Length: {len(payload)}\r\nConnection: close\r\n\r\n".encode("utf-8")
            + payload
        )
        _ = raw_sock.recv(256)
        raw_sock.close()
        # 等待网关处理完断流回收
        for _ in range(40):
            if gw_events and gw.snapshot_usage_summary()["in_flight_total"] == 0:
                break
            time.sleep(0.05)
        self.assertEqual(gw.snapshot_usage_summary()["in_flight_total"], 0)
        self.assertTrue(len(gw_events) >= 1)
        self.assertEqual(gw_events[-1]["status_code"], 499)
        self.assertIn("aborted", gw_events[-1]["flags"])

    def test_single_machine_ensure_unified_gateway_real_startup(self):
        """回归：本机单机默认配置下真实调用 server.ensure_unified_gateway(force_start=False) 不报 NameError 并成功启动网关。"""
        free_port = _pick_free_port()
        with mock.patch.object(server, "PRIVATE_DIR", self.private_dir), \
             mock.patch.object(server, "CONFIG_FILE", self.private_dir / "console_config.json"), \
             mock.patch.object(server, "PID_FILE", self.private_dir / "daily-window.pid"), \
             mock.patch.object(server, "GATEWAY_AUTO_START", True), \
             mock.patch.object(server, "resolve_endpoint_info", return_value={"access_mode": "local_forward", "local_port": free_port}), \
             mock.patch.dict(os.environ, {"COLAB_GATEWAY_BIND": "127.0.0.1"}, clear=False):
            server.stop_unified_gateway()
            try:
                ok, err = server.ensure_unified_gateway(force_start=False)
                self.assertTrue(ok, msg=f"单机默认收口启动统一网关失败: {err}")
                st = server.get_gateway_status()
                self.assertTrue(st["active"])
                self.assertEqual(st["port"], free_port)
            finally:
                server.stop_unified_gateway()

    def test_round_context_no_name_error_and_keepalive_log_strips_usage_b64(self):
        """回归：_resolve_usage_round_context 正确计算本轮 CU；保活详情与人读日志剥离原始 usage_b64 长串。"""
        snap = {
            "boot_id": "boot-strip-001",
            "requests": 2,
            "errors": 0,
            "input_tokens": 1000,
            "cache_read_tokens": 800,
            "cache_creation_tokens": 0,
            "output_tokens": 120,
            "reasoning_tokens": 20,
            "cache_hit_requests": 2,
            "fallback_retries": 0,
            "by_model": {
                "qwen4-35b-a3b-uncensored": {
                    "requests": 2,
                    "errors": 0,
                    "input_tokens": 1000,
                    "cache_read_tokens": 800,
                    "cache_creation_tokens": 0,
                    "output_tokens": 120,
                    "reasoning_tokens": 20,
                    "cache_hit_requests": 2,
                    "fallback_retries": 0,
                }
            },
        }
        tok = base64.urlsafe_b64encode(json.dumps(snap, separators=(",", ":")).encode("utf-8")).decode("ascii")
        raw_line = f"ALIVE 2026-12-31 19:24:37 第 1 次双保险真保活在线（mode=dual kernel=OK torch=off free=1.0G health=200 uptime=1234 rtt=13ms usage_b64={tok}）"
        ka_file = self.private_dir / "keepalive-g4-ninfer.status"
        ka_file.write_text(raw_line + "\n", encoding="utf-8")
        meta_file = self.private_dir / "daily-window.meta"
        now_ts = int(time.time())
        meta_file.write_text(
            f"RUN_STARTED_AT={now_ts - 3600}\nONLINE_SINCE={now_ts - 1800}\nSTART_BALANCE=100.0\n",
            encoding="utf-8",
        )
        with mock.patch.object(server, "PRIVATE_DIR", self.private_dir), \
             mock.patch.object(server, "LOG_DIR", self.private_dir / "logs"), \
             mock.patch.object(server, "META_FILE", meta_file), \
             mock.patch.object(server, "ACTIVE_PLAN_FILE", self.private_dir / "active-deploy-plan.json"), \
             mock.patch.object(server, "PID_FILE", self.private_dir / "daily-window.pid"), \
             mock.patch.object(server, "_REMOTE_USAGE_SEEN_B64", {}), \
             mock.patch.object(server, "is_keepalive_running", return_value=True), \
             mock.patch.object(server, "get_running_process", return_value=(99999, False)), \
             mock.patch.object(server, "get_colab_usage", return_value={"known": True, "balance": 95.5, "rate": 2.0}):
            info = server.parse_keepalive_info("g4-ninfer", 99999, {}, account_id="default")
            self.assertEqual(info["status"], "ONLINE")
            self.assertEqual(info["remote_health"], "200")
            self.assertNotIn("usage_b64=", info["detail"])
            self.assertIn("health=200", info["detail"])

            human_line = server.humanize_log_text(raw_line)
            self.assertNotIn("usage_b64=", human_line)
            self.assertIn("rtt=13ms", human_line)

            sm = token_usage.query_usage_summary(range_key="all", db_path=self.db_path)
            self.assertEqual(sm["totals"]["requests"], 2)
            self.assertEqual(sm["totals"]["cache_read_tokens"], 800)

            dummy_handler = object.__new__(server.ConsoleHandler)
            _rids, round_cu = dummy_handler._resolve_usage_round_context("round")
            self.assertIsNotNone(round_cu)
            self.assertAlmostEqual(float(round_cu), 4.5, places=2)

    def test_analytics_granularity_percentiles_heatmap_and_log_query(self):
        """验证小时/日双粒度趋势、P50/P95 分位数、缓存节省估算、84 天热力图、低命中告警与日志搜索/过滤/排序。"""
        now = int(time.time())
        # 写入跨多小时与多天样本，含高命中、未命中、低命中模型、降载、错误与客户端断流
        samples = [
            # 模型 A（高命中，4 笔，覆盖 2 个小时）
            dict(ts=now - 7200, run_id="r-a", slot_id=1, session_name="g4-1", model_id="Qwen3.5-35B-A3B", protocol="messages", status_code=200, input_tokens=20000, cache_read_tokens=16000, cache_creation_tokens=1000, output_tokens=600, reasoning_tokens=120, ttft_ms=300, duration_ms=10300, decode_tps=60.0, affinity_state="hit", flags=[]),
            dict(ts=now - 7000, run_id="r-a", slot_id=1, session_name="g4-1", model_id="Qwen3.5-35B-A3B", protocol="responses", status_code=200, input_tokens=30000, cache_read_tokens=24000, cache_creation_tokens=500, output_tokens=900, reasoning_tokens=200, ttft_ms=360, duration_ms=14360, decode_tps=64.0, affinity_state="hit", flags=[]),
            dict(ts=now - 3400, run_id="r-a", slot_id=1, session_name="g4-1", model_id="Qwen3.5-35B-A3B", protocol="messages", status_code=200, input_tokens=25000, cache_read_tokens=20000, cache_creation_tokens=400, output_tokens=700, reasoning_tokens=100, ttft_ms=420, duration_ms=11420, decode_tps=63.0, affinity_state="hit", flags=[]),
            dict(ts=now - 3200, run_id="r-a", slot_id=1, session_name="g4-1", model_id="Qwen3.5-35B-A3B", protocol="messages", status_code=499, input_tokens=10000, cache_read_tokens=8000, cache_creation_tokens=0, output_tokens=100, reasoning_tokens=0, ttft_ms=380, duration_ms=2380, decode_tps=50.0, affinity_state="hit", flags=["client_abort"]),
            # 模型 B（低命中 <30%，3 笔，含降载与换槽）
            dict(ts=now - 1800, run_id="r-b", slot_id=2, session_name="a100-2", model_id="Cold-Model-70B", protocol="chat", status_code=200, input_tokens=10000, cache_read_tokens=0, cache_creation_tokens=2000, output_tokens=500, reasoning_tokens=0, ttft_ms=2200, duration_ms=12200, decode_tps=50.0, affinity_state="miss", flags=["fallback_retry"]),
            dict(ts=now - 1200, run_id="r-b", slot_id=2, session_name="a100-2", model_id="Cold-Model-70B", protocol="chat", status_code=200, input_tokens=10000, cache_read_tokens=1000, cache_creation_tokens=1000, output_tokens=400, reasoning_tokens=0, ttft_ms=2400, duration_ms=10400, decode_tps=50.0, affinity_state="hit", flags=[]),
            dict(ts=now - 86400 * 3, run_id="r-old", slot_id=2, session_name="a100-2", model_id="Cold-Model-70B", protocol="chat", status_code=502, input_tokens=10000, cache_read_tokens=0, cache_creation_tokens=0, output_tokens=0, reasoning_tokens=0, ttft_ms=2600, duration_ms=2600, decode_tps=0.0, affinity_state="miss", flags=[]),
        ]
        for s in samples:
            token_usage.record_usage_event(s, db_path=self.db_path)

        # 1) 小时粒度 & P50/P95 & 节省估算 & 热力图 & 低命中模型提醒
        sm_hour = token_usage.query_usage_summary(range_key="all", granularity="hour", db_path=self.db_path)
        self.assertEqual(sm_hour["granularity"], "hour")
        self.assertGreaterEqual(len(sm_hour["series"]), 3)
        tot = sm_hour["totals"]
        self.assertEqual(tot["saved_input_tokens"], tot["cache_read_tokens"])
        self.assertIsNotNone(tot["ttft_p50_ms"])
        self.assertIsNotNone(tot["ttft_p95_ms"])
        self.assertGreaterEqual(tot["ttft_p95_ms"], tot["ttft_p50_ms"])
        self.assertIsNotNone(tot["saved_wait_ms"])
        self.assertGreater(tot["saved_wait_ms"], 0)
        self.assertAlmostEqual(tot["peak_decode_tps"], 64.0, places=1)
        self.assertAlmostEqual(tot["peak_cluster_tps"], 64.0, places=1)
        self.assertEqual(tot["peak_cluster_concurrency"], 1)
        self.assertEqual(len(sm_hour["heatmap"]), 182)
        self.assertTrue(any(c["level"] > 0 for c in sm_hour["heatmap"]))
        self.assertGreaterEqual(len(sm_hour["by_protocol"]), 2)
        low_ids = [m["model_id"] for m in sm_hour["low_cache_models"]]
        self.assertIn("Cold-Model-70B", low_ids)
        self.assertNotIn("Qwen3.5-35B-A3B", low_ids)

        # 2) 按天粒度
        sm_day = token_usage.query_usage_summary(range_key="all", granularity="day", db_path=self.db_path)
        self.assertEqual(sm_day["granularity"], "day")
        self.assertGreaterEqual(len(sm_day["series"]), 2)

        # 3) 日志搜索、状态过滤、列排序与 decode_ms
        ev_q = token_usage.query_usage_events(range_key="all", q="a100-2", db_path=self.db_path)
        self.assertEqual(ev_q["total"], 3)
        ev_fb = token_usage.query_usage_events(range_key="all", status_filter="fallback", db_path=self.db_path)
        self.assertEqual(ev_fb["total"], 1)
        ev_ab = token_usage.query_usage_events(range_key="all", status_filter="abort", db_path=self.db_path)
        self.assertEqual(ev_ab["total"], 1)
        ev_err = token_usage.query_usage_events(range_key="all", status_filter="error", db_path=self.db_path)
        self.assertEqual(ev_err["total"], 2)
        ev_sorted = token_usage.query_usage_events(range_key="all", sort_by="tokens_desc", db_path=self.db_path)
        toks = [e["total_tokens"] for e in ev_sorted["events"]]
        self.assertEqual(toks, sorted(toks, reverse=True))
        self.assertEqual(ev_sorted["events"][0]["decode_ms"], ev_sorted["events"][0]["duration_ms"] - ev_sorted["events"][0]["ttft_ms"])

        # 4) HTTP 接口非法参数 400 防守
        import urllib.error
        import urllib.request
        port = _pick_free_port()
        with mock.patch.object(server, "PRIVATE_DIR", self.private_dir), \
             mock.patch.object(server, "CONFIG_FILE", self.private_dir / "console_config.json"), \
             mock.patch.object(server, "CONSOLE_AUTH_TOKEN", ""), \
             mock.patch.object(server, "get_gateway_status", return_value={"active": False}):
            srv = http.server.ThreadingHTTPServer(("127.0.0.1", port), server.ConsoleHandler)
            th = threading.Thread(target=srv.serve_forever, daemon=True)
            th.start()
            try:
                for bad_url in (
                    f"http://127.0.0.1:{port}/api/usage/summary?range=all&granularity=year",
                    f"http://127.0.0.1:{port}/api/usage/events?range=all&status=drop_table",
                    f"http://127.0.0.1:{port}/api/usage/events?range=all&sort=id;DROP",
                ):
                    with self.assertRaises(urllib.error.HTTPError) as cm:
                        urllib.request.urlopen(bad_url, timeout=5)
                    self.assertEqual(cm.exception.code, 400)
                with urllib.request.urlopen(
                    f"http://127.0.0.1:{port}/api/usage/events?range=all&status=fallback&sort=ttft_desc",
                    timeout=5,
                ) as resp:
                    body = json.loads(resp.read().decode("utf-8"))
                    self.assertTrue(body["ok"])
                    self.assertEqual(body["total"], 1)
            finally:
                srv.shutdown()
                srv.server_close()

    def test_peak_decode_tps_cluster_peak_and_legacy_rollup_migration(self):
        """验证单请求峰值 tok/s、多路并发扫描线集群峰值 tok/s、零值反例边界与旧库缺列平滑迁移。"""
        # 1) 空/全错误/零速率反例边界：返回 None 且并发为 0
        now = int(time.time())
        token_usage.record_usage_event(
            dict(
                ts=now - 500,
                run_id="r-err",
                slot_id=1,
                model_id="Err-Model",
                protocol="chat",
                status_code=502,
                input_tokens=1200,
                output_tokens=0,
                ttft_ms=0,
                duration_ms=800,
                decode_tps=0.0,
            ),
            db_path=self.db_path,
        )
        sm_err = token_usage.query_usage_summary(range_key="all", db_path=self.db_path)
        self.assertIsNone(sm_err["totals"]["peak_decode_tps"])
        self.assertIsNone(sm_err["totals"]["peak_cluster_tps"])
        self.assertEqual(sm_err["totals"]["peak_cluster_concurrency"], 0)

        # 1.5) 反例边界：背靠背纯串行请求 [t-10, t] 与 [t, t+10] 绝不能被误判为 2 路并发叠加
        serial_db = self.private_dir / "serial-boundary.db"
        token_usage.record_usage_event(
            dict(ts=now - 100, run_id="r-s", slot_id=1, model_id="Serial-M", protocol="chat", status_code=200, input_tokens=5000, output_tokens=800, ttft_ms=0, duration_ms=10000, decode_tps=80.0),
            db_path=serial_db,
        )
        token_usage.record_usage_event(
            dict(ts=now - 90, run_id="r-s", slot_id=1, model_id="Serial-M", protocol="chat", status_code=200, input_tokens=5000, output_tokens=800, ttft_ms=0, duration_ms=10000, decode_tps=80.0),
            db_path=serial_db,
        )
        sm_serial = token_usage.query_usage_summary(range_key="all", db_path=serial_db)
        self.assertAlmostEqual(sm_serial["totals"]["peak_decode_tps"], 80.0, places=1)
        self.assertAlmostEqual(sm_serial["totals"]["peak_cluster_tps"], 80.0, places=1)
        self.assertEqual(sm_serial["totals"]["peak_cluster_concurrency"], 1)

        # 2) 多机并发重叠请求：槽位 1/2/3 在同一 12s 区间重叠解码（92.5 + 118.4 + 64.1 = 275.0 tok/s）
        t_peak = now - 60
        concurrent_samples = [
            dict(ts=t_peak, run_id="r-c", slot_id=1, model_id="Qwen3.5-35B-A3B", protocol="messages", status_code=200, input_tokens=20000, cache_read_tokens=16000, output_tokens=925, ttft_ms=300, duration_ms=10300, decode_tps=92.5),
            dict(ts=t_peak - 2, run_id="r-c", slot_id=2, model_id="GLM-4.7-32B", protocol="chat", status_code=200, input_tokens=18000, cache_read_tokens=12000, output_tokens=1184, ttft_ms=400, duration_ms=10400, decode_tps=118.4),
            dict(ts=t_peak - 3, run_id="r-c", slot_id=3, model_id="Qwen3.5-35B-A3B", protocol="responses", status_code=200, input_tokens=15000, cache_read_tokens=11000, output_tokens=641, ttft_ms=350, duration_ms=10350, decode_tps=64.1),
            # 错峰请求：不参与上述并发叠加
            dict(ts=t_peak - 300, run_id="r-c", slot_id=1, model_id="Qwen3.5-35B-A3B", protocol="messages", status_code=200, input_tokens=12000, cache_read_tokens=9000, output_tokens=400, ttft_ms=300, duration_ms=5300, decode_tps=80.0),
        ]
        for s in concurrent_samples:
            token_usage.record_usage_event(s, db_path=self.db_path)

        sm = token_usage.query_usage_summary(range_key="all", granularity="hour", db_path=self.db_path)
        tot = sm["totals"]
        self.assertAlmostEqual(tot["peak_decode_tps"], 118.4, places=1)
        self.assertAlmostEqual(tot["peak_cluster_tps"], 275.0, places=1)
        self.assertEqual(tot["peak_cluster_concurrency"], 3)
        self.assertIsNotNone(tot["peak_cluster_ts"])
        by_m = {m["model_id"]: m for m in sm["by_model"]}
        self.assertAlmostEqual(by_m["GLM-4.7-32B"]["peak_decode_tps"], 118.4, places=1)
        self.assertAlmostEqual(by_m["Qwen3.5-35B-A3B"]["peak_decode_tps"], 92.5, places=1)
        by_s = {s["slot_id"]: s for s in sm["by_slot"]}
        self.assertAlmostEqual(by_s[1]["peak_decode_tps"], 92.5, places=1)
        self.assertAlmostEqual(by_s[2]["peak_decode_tps"], 118.4, places=1)
        self.assertTrue(any(p.get("peak_decode_tps") == 118.4 for p in sm["series"]))

        # 3) 模拟旧版 SQLite（usage_rollups 缺少 max_decode_tps 列）平滑迁移并自动回填历史峰值
        import sqlite3
        legacy_db = self.private_dir / "legacy-acquire-history.db"
        conn = sqlite3.connect(str(legacy_db))
        try:
            conn.executescript(
                """
                CREATE TABLE usage_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts INTEGER NOT NULL,
                    day_str TEXT NOT NULL,
                    run_id TEXT NOT NULL DEFAULT '',
                    slot_id INTEGER NOT NULL DEFAULT 0,
                    account_id TEXT NOT NULL DEFAULT 'default',
                    session_name TEXT NOT NULL DEFAULT '',
                    model_id TEXT NOT NULL DEFAULT '',
                    engine TEXT NOT NULL DEFAULT '',
                    protocol TEXT NOT NULL DEFAULT 'chat',
                    source TEXT NOT NULL DEFAULT 'gateway',
                    status_code INTEGER NOT NULL DEFAULT 200,
                    input_tokens INTEGER NOT NULL DEFAULT 0,
                    cache_read_tokens INTEGER NOT NULL DEFAULT 0,
                    cache_creation_tokens INTEGER NOT NULL DEFAULT 0,
                    output_tokens INTEGER NOT NULL DEFAULT 0,
                    reasoning_tokens INTEGER NOT NULL DEFAULT 0,
                    ttft_ms INTEGER NOT NULL DEFAULT 0,
                    duration_ms INTEGER NOT NULL DEFAULT 0,
                    decode_tps REAL NOT NULL DEFAULT 0.0,
                    affinity_state TEXT NOT NULL DEFAULT 'none',
                    flags_json TEXT NOT NULL DEFAULT '[]'
                );
                CREATE TABLE usage_rollups (
                    day_str TEXT NOT NULL,
                    slot_id INTEGER NOT NULL DEFAULT 0,
                    account_id TEXT NOT NULL DEFAULT 'default',
                    model_id TEXT NOT NULL DEFAULT '',
                    engine TEXT NOT NULL DEFAULT '',
                    protocol TEXT NOT NULL DEFAULT 'chat',
                    requests_count INTEGER NOT NULL DEFAULT 0,
                    success_count INTEGER NOT NULL DEFAULT 0,
                    error_count INTEGER NOT NULL DEFAULT 0,
                    input_tokens INTEGER NOT NULL DEFAULT 0,
                    cache_read_tokens INTEGER NOT NULL DEFAULT 0,
                    cache_creation_tokens INTEGER NOT NULL DEFAULT 0,
                    output_tokens INTEGER NOT NULL DEFAULT 0,
                    reasoning_tokens INTEGER NOT NULL DEFAULT 0,
                    cache_hit_requests INTEGER NOT NULL DEFAULT 0,
                    ttft_hit_ms_sum INTEGER NOT NULL DEFAULT 0,
                    ttft_hit_count INTEGER NOT NULL DEFAULT 0,
                    ttft_miss_ms_sum INTEGER NOT NULL DEFAULT 0,
                    ttft_miss_count INTEGER NOT NULL DEFAULT 0,
                    tps_weighted_sum REAL NOT NULL DEFAULT 0.0,
                    tps_weight_count INTEGER NOT NULL DEFAULT 0,
                    affinity_hit_count INTEGER NOT NULL DEFAULT 0,
                    affinity_miss_count INTEGER NOT NULL DEFAULT 0,
                    fallback_retry_count INTEGER NOT NULL DEFAULT 0,
                    updated_at INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY (day_str, slot_id, account_id, model_id, protocol)
                );
                CREATE TABLE usage_remote_sync (
                    sync_key TEXT PRIMARY KEY,
                    boot_id TEXT NOT NULL DEFAULT '',
                    last_counters_json TEXT NOT NULL DEFAULT '{}',
                    last_sync_at INTEGER NOT NULL DEFAULT 0,
                    last_error TEXT NOT NULL DEFAULT ''
                );
                """
            )
            conn.execute(
                "INSERT INTO usage_events (ts, day_str, slot_id, account_id, model_id, protocol, input_tokens, output_tokens, ttft_ms, duration_ms, decode_tps) VALUES (?, '2026-12-20', 1, 'default', 'Legacy-Model', 'chat', 5000, 500, 200, 5200, 108.6)",
                (now - 86400 * 5,),
            )
            conn.execute(
                "INSERT INTO usage_rollups (day_str, slot_id, account_id, model_id, protocol, requests_count, success_count, input_tokens, output_tokens, tps_weighted_sum, tps_weight_count, updated_at) VALUES ('2026-12-20', 1, 'default', 'Legacy-Model', 'chat', 1, 1, 5000, 500, 54300.0, 500, ?)",
                (now - 86400 * 5,),
            )
            conn.commit()
        finally:
            conn.close()

        token_usage._INITIALIZED_DBS.discard(str(legacy_db.resolve()))
        sm_legacy = token_usage.query_usage_summary(range_key="all", db_path=legacy_db)
        self.assertAlmostEqual(sm_legacy["totals"]["peak_decode_tps"], 108.6, places=1)
        self.assertAlmostEqual(sm_legacy["by_model"][0]["peak_decode_tps"], 108.6, places=1)

    def test_frontend_global_panel_hooks_and_node_vm_helpers(self):
        """S7 + S14: 验证 v6.8.2 顶栏入口、独立宽屏全局工作台、主页零新增及 Node vm 真执行纯函数。"""
        html = (ROOT / "web" / "index.html").read_text(encoding="utf-8")
        for needle in (
            'id="btnOpenTokenUsage"',
            'id="btnMobileMenuUsage"',
            'id="tokenUsageWorkbenchModal"',
            'id="tuwViewTabs"',
            'id="tuwTrendCard"',
            'id="tuwDonutCard"',
            'id="tuwHeatmapCard"',
            'id="tuwLogSearch"',
            'id="tuwLogStatusSeg"',
            'id="tuwLogSort"',
            'id="tuwLogDetailDrawer"',
            'id="cfgInjectStreamUsage"',
            'id="cfgStripInjectedUsage"',
            "/api/usage/summary",
            "/api/usage/events",
            "/api/usage/export",
            "/api/usage/prune",
            "openTokenUsageWorkbench",
        ):
            self.assertIn(needle, html, msg=f"web/index.html 缺少独立全屏 3-Tab 观测台必要钩子: {needle}")

        # 确认主页完全零改动（不嵌主页面板/指挥条药丸/灵动岛用量带）且原有抢占耗时历史弹窗纯粹不变
        self.assertNotIn('id="tokenUsageGlobalPanel"', html)
        self.assertNotIn('id="roundTokenPill"', html)
        self.assertNotIn('id="orbUsageBand"', html)
        self.assertIn('id="timingHistoryModal"', html)
        self.assertNotIn("paneUsage", html)

        # 确认请求流水表格具备表头冻结样式（独立滚动容器 + sticky 表头 + 不透明底色）
        tuw_table_css = html[html.index(".tuw-table-wrap {"):html.index(".tuw-cell-main {")]
        self.assertIn("overflow: auto;", tuw_table_css)
        self.assertIn("position: sticky;", tuw_table_css)
        self.assertIn("top: 0;", tuw_table_css)
        self.assertIn("background: var(--surface-subtle);", tuw_table_css)

        # 用 Node vm 真执行 web/index.html 中导出的纯辅助函数
        node_script = r"""
const fs = require('fs');
const vm = require('vm');
const html = fs.readFileSync(process.argv[1], 'utf8');
const scripts = [...html.matchAll(/<script\b[^>]*>([\s\S]*?)<\/script>/gi)].map(m => m[1]);
const mainJs = scripts[scripts.length - 1];
const fnNames = [
  'formatTokenCount',
  'computeCacheHitRate',
  'buildTokenUsagePillText',
  'buildSlotUsageSignature',
  'tuwFormatSavedDuration',
  'tuwFormatMs',
  'tuwFormatTs',
  'renderTuwKpis',
];
function extractFn(src, name) {
  const re = new RegExp(`function\\s+${name}\\s*\\([^)]*\\)\\s*\\{`);
  const m = re.exec(src);
  if (!m) throw new Error('missing fn: ' + name);
  let i = m.index + m[0].length - 1;
  let depth = 0, inStr = null, esc = false;
  for (; i < src.length; i++) {
    const ch = src[i];
    if (inStr) {
      if (esc) { esc = false; continue; }
      if (ch === '\\') { esc = true; continue; }
      if (ch === inStr) inStr = null;
      continue;
    }
    if (ch === '"' || ch === "'" || ch === '`') { inStr = ch; continue; }
    if (ch === '{') depth++;
    else if (ch === '}') { depth--; if (depth === 0) return src.slice(m.index, i + 1); }
  }
  throw new Error('unclosed fn: ' + name);
}
const extracted = fnNames.map(n => extractFn(mainJs, n)).join('\n');
const domMap = new Map();
const getEl = id => {
  if (!domMap.has(id)) domMap.set(id, { id, textContent: '', innerHTML: '', className: '', title: '' });
  return domMap.get(id);
};
const sandbox = {
  document: { getElementById: getEl },
  escapeHtml: v => String(v ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;'),
  Number, Math, String, Boolean, Array, Object, Date, RegExp, isFinite,
};
vm.createContext(sandbox);
vm.runInContext(extracted, sandbox);

sandbox.renderTuwKpis({
  requests: 27,
  error_count: 1,
  total_tokens: 1094600,
  input_tokens: 885000,
  output_tokens: 209600,
  cache_read_tokens: 618000,
  cache_creation_tokens: 42000,
  cache_hit_requests: 21,
  cache_hit_rate: 69.8,
  saved_wait_ms: 40700,
  saved_input_tokens: 618000,
  ttft_p50_ms: 370,
  ttft_p95_ms: 2430,
  ttft_hit_p50_ms: 310,
  ttft_miss_p50_ms: 2150,
  avg_decode_tps: 46.5,
  peak_decode_tps: 68.4,
  peak_cluster_tps: 162.8,
  peak_cluster_concurrency: 3,
  peak_cluster_ts: 1798700000,
  fallback_retries: 0,
});
const kpiDualPeak = {
  avgHtml: getEl('tuwKpiTps').innerHTML,
  badgeTxt: getEl('tuwKpiFallbackBadge').textContent,
  badgeCls: getEl('tuwKpiFallbackBadge').className,
  subTxt: getEl('tuwKpiPerfSub').textContent,
};
sandbox.renderTuwKpis({ requests: 0, total_tokens: 0, avg_decode_tps: 0, peak_decode_tps: 0, peak_cluster_tps: 0 });
const kpiEmptyPeak = {
  avgTxt: getEl('tuwKpiTps').textContent,
  badgeTxt: getEl('tuwKpiFallbackBadge').textContent,
};

const out = {
  fmt0: sandbox.formatTokenCount(0),
  fmtK: sandbox.formatTokenCount(14820),
  fmtM: sandbox.formatTokenCount(1974500),
  fmtBad: sandbox.formatTokenCount(NaN),
  hitZero: sandbox.computeCacheHitRate(0, 0),
  hitVal: sandbox.computeCacheHitRate(750, 1000),
  pillEmpty: sandbox.buildTokenUsagePillText({ requests: 0, total_tokens: 0 }),
  pillLive: sandbox.buildTokenUsagePillText({ requests: 12, total_tokens: 148200, input_tokens: 120000, cache_read_tokens: 90000, cache_hit_rate: 75.0 }),
  sig1: sandbox.buildSlotUsageSignature({ requests: 1, total_tokens: 100, cache_read_tokens: 50, in_flight: 0 }),
  sig2: sandbox.buildSlotUsageSignature({ requests: 2, total_tokens: 200, cache_read_tokens: 100, in_flight: 1 }),
  kpiDualPeak,
  kpiEmptyPeak,
};
console.log(JSON.stringify(out));
"""
        proc = subprocess.run(
            ["node", "-e", node_script, str(ROOT / "web" / "index.html")],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=f"Node vm 沙盒执行失败: {proc.stderr}")
        res = json.loads(proc.stdout.strip())
        self.assertEqual(res["fmt0"], "0")
        self.assertIn("K", res["fmtK"])
        self.assertIn("M", res["fmtM"])
        self.assertEqual(res["fmtBad"], "0")
        self.assertIn(res["hitZero"], (None, 0))
        self.assertAlmostEqual(float(res["hitVal"]), 75.0, places=1)
        self.assertTrue(bool(res["pillLive"]))
        self.assertNotEqual(res["sig1"], res["sig2"])
        self.assertIn("46.5", res["kpiDualPeak"]["avgHtml"])
        self.assertIn("集群峰 162.8 t/s (3路)", res["kpiDualPeak"]["badgeTxt"])
        self.assertIn("is-ok", res["kpiDualPeak"]["badgeCls"])
        self.assertIn("单峰 68.4 t/s", res["kpiDualPeak"]["subTxt"])
        self.assertIn("并发 3路", res["kpiDualPeak"]["subTxt"])
        self.assertEqual(res["kpiEmptyPeak"]["avgTxt"], "--")
        self.assertEqual(res["kpiEmptyPeak"]["badgeTxt"], "集群峰 --")

    def _patch_server_private_dir(self):
        return mock.patch.multiple(
            server,
            PRIVATE_DIR=self.private_dir,
            LOG_DIR=self.private_dir / "logs",
            SLOTS_FILE=self.private_dir / "cluster-slots.json",
            CONFIG_FILE=self.private_dir / "console_config.json",
        )

    def test_vps_frp_usage_st_404_and_readonly_degraded_and_auto_upgrade(self):
        """验证 VPS+FRP 模式下 keepalive 输出 usage_st=http404/readonly 会透出明确降级并触发热升，local_forward 不误报。"""
        with self._patch_server_private_dir(), \
             mock.patch.object(server, "_REMOTE_USAGE_SEEN_B64", {}), \
             mock.patch.object(server, "_REMOTE_USAGE_SEEN_ST", {}), \
             mock.patch.object(server, "_sync_or_upgrade_remote_compat_proxy") as m_upg:
            # 反例：local_forward 模式不误报远端降级，也不触发远端热升
            with mock.patch.object(server, "_is_vps_frp_mode", return_value=False):
                server._sync_remote_usage_from_keepalive_detail(
                    "第 2 次双保险真保活在线（mode=dual health=200 usage_st=http404）",
                    "sess-local",
                    account_id="default",
                )
            self.assertEqual(m_upg.call_count, 0)
            s_local = token_usage.query_usage_summary(range_key="all", db_path=self.db_path)
            self.assertFalse(s_local["remote_sync"]["degraded"])

            # 正例 1：VPS+FRP 模式下 http404 记录明确提示并异步触发无感热升
            done_ev = threading.Event()
            m_upg.side_effect = lambda *a, **kw: done_ev.set()
            with mock.patch.object(server, "_is_vps_frp_mode", return_value=True):
                server._sync_remote_usage_from_keepalive_detail(
                    "第 3 次双保险真保活在线（mode=dual health=200 usage_st=http404）",
                    "sess-vps-old",
                    account_id="default",
                )
                self.assertTrue(done_ev.wait(timeout=2.0), "http404 未触发后台远端代理热升级")
                s_404 = token_usage.query_usage_summary(range_key="all", db_path=self.db_path)
                self.assertTrue(s_404["remote_sync"]["degraded"])
                self.assertIn("compat_proxy", s_404["remote_sync"]["message"])

                # 正例 2：纯只读保活模式明确提示切换双保险真保活
                server._sync_remote_usage_from_keepalive_detail(
                    "第 4 次只读巡检在线（mode=readonly usage_st=readonly 会话仍在分配列表）",
                    "sess-vps-ro",
                    account_id="default",
                )
                s_ro = token_usage.query_usage_summary(range_key="all", db_path=self.db_path)
                self.assertTrue(s_ro["remote_sync"]["degraded"])
                ro_entry = next((e for e in s_ro["remote_sync"]["entries"] if e.get("sync_key") == "sess-vps-ro"), None)
                self.assertIsNotNone(ro_entry)
                self.assertIn("纯只读", ro_entry["last_error"])

        # 回归：直接调用 parse_keepalive_info 解析含 usage_b64= 的状态文件绝不触发 NameError 且正确入账
        snap_payload = {
            "boot_id": "boot-parse-ka-1",
            "requests": 3,
            "errors": 0,
            "input_tokens": 900,
            "cache_read_tokens": 450,
            "cache_creation_tokens": 50,
            "output_tokens": 200,
            "reasoning_tokens": 0,
            "cache_hit_requests": 2,
            "fallback_retries": 0,
            "by_model": {
                "Qwen/Qwen3-32B": {
                    "requests": 3,
                    "errors": 0,
                    "input_tokens": 900,
                    "cache_read_tokens": 450,
                    "cache_creation_tokens": 50,
                    "output_tokens": 200,
                    "reasoning_tokens": 0,
                    "cache_hit_requests": 2,
                    "fallback_retries": 0,
                }
            },
        }
        tok_b64 = base64.urlsafe_b64encode(
            json.dumps(snap_payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        ).decode("ascii")
        (self.private_dir / "keepalive-sess-ka-b64.status").write_text(
            f"ALIVE 2026-12-31 18:30:00 第 6 次双保险真保活在线（mode=dual health=200 usage_b64={tok_b64}）\n",
            encoding="utf-8",
        )
        with self._patch_server_private_dir(), \
             mock.patch.object(server, "_REMOTE_USAGE_SEEN_B64", {}), \
             mock.patch.object(server, "is_keepalive_running", return_value=True):
            ka_info = server.parse_keepalive_info("sess-ka-b64", None, {"interval": 120}, account_id="default")
        self.assertEqual(ka_info["status"], "ONLINE")
        summ_ka = token_usage.query_usage_summary(range_key="all", db_path=self.db_path)
        self.assertEqual(summ_ka["totals"]["requests"], 3)
        self.assertEqual(summ_ka["totals"]["input_tokens"], 900)

    def test_sync_or_upgrade_remote_compat_proxy_direct_200_and_404_hot_upgrade(self):
        """验证远端代理已是新版 200 时直接入账零重启；旧版 404 时原子上传并热切后入账且清零告警。"""
        snap_200 = {
            "boot_id": "boot-ready-1",
            "requests": 2,
            "errors": 0,
            "input_tokens": 1200,
            "cache_read_tokens": 600,
            "cache_creation_tokens": 100,
            "output_tokens": 300,
            "reasoning_tokens": 0,
            "cache_hit_requests": 1,
            "fallback_retries": 0,
            "by_model": {
                "Qwen/Qwen3-32B": {
                    "requests": 2,
                    "errors": 0,
                    "input_tokens": 1200,
                    "cache_read_tokens": 600,
                    "cache_creation_tokens": 100,
                    "output_tokens": 300,
                    "reasoning_tokens": 0,
                    "cache_hit_requests": 1,
                    "fallback_retries": 0,
                }
            },
        }
        calls = []

        def fake_run_200(cmd, **kwargs):
            calls.append(cmd)
            out = f"USAGE_SYNC_STATUS=200\nUSAGE_SYNC_JSON={json.dumps(snap_200)}\n"
            return subprocess.CompletedProcess(cmd, 0, stdout=out, stderr="")

        with self._patch_server_private_dir(), \
             mock.patch.object(server, "_REMOTE_PROXY_UPGRADE_COOLDOWN", {}), \
             mock.patch.object(server, "_REMOTE_PROXY_UPGRADE_INFLIGHT", set()), \
             mock.patch.object(server.subprocess, "run", side_effect=fake_run_200):
            r1 = server._sync_or_upgrade_remote_compat_proxy("sess-new", account_id="default", force=True)
        self.assertTrue(r1["ok"])
        self.assertEqual(r1["action"], "synced")
        self.assertEqual(len(calls), 1, "远端已是新版时不得额外上传或重启代理")
        summ1 = token_usage.query_usage_summary(range_key="all", db_path=self.db_path)
        self.assertEqual(summ1["totals"]["requests"], 2)
        self.assertEqual(summ1["totals"]["input_tokens"], 1200)

        # 路径 B：首次探活 404 -> 原子上传至 .compat_proxy.py.new -> 热切后返回 200 并清零历史错误
        token_usage.record_remote_sync_error("sess-old", "旧版 compat_proxy 404", db_path=self.db_path)
        snap_upgraded = dict(snap_200, boot_id="boot-upgraded-2", requests=1)
        upgrade_calls = []

        def fake_run_404_then_upgrade(cmd, **kwargs):
            upgrade_calls.append(cmd)
            if len(upgrade_calls) == 1:
                return subprocess.CompletedProcess(cmd, 0, stdout="USAGE_SYNC_STATUS=http404\n", stderr="")
            if len(upgrade_calls) == 2:
                return subprocess.CompletedProcess(cmd, 0, stdout="uploaded\n", stderr="")
            out = f"USAGE_SYNC_STATUS=200\nUSAGE_SYNC_JSON={json.dumps(snap_upgraded)}\n"
            return subprocess.CompletedProcess(cmd, 0, stdout=out, stderr="")

        with self._patch_server_private_dir(), \
             mock.patch.object(server, "_REMOTE_PROXY_UPGRADE_COOLDOWN", {}), \
             mock.patch.object(server, "_REMOTE_PROXY_UPGRADE_INFLIGHT", set()), \
             mock.patch.object(server.subprocess, "run", side_effect=fake_run_404_then_upgrade):
            r2 = server._sync_or_upgrade_remote_compat_proxy("sess-old", account_id="default", force=True)
        self.assertTrue(r2["ok"])
        self.assertEqual(r2["action"], "upgraded")
        self.assertEqual(len(upgrade_calls), 3)
        self.assertIn("upload", upgrade_calls[1])
        self.assertIn("/content/.compat_proxy.py.new", upgrade_calls[1])
        summ2 = token_usage.query_usage_summary(range_key="all", db_path=self.db_path)
        self.assertFalse(summ2["remote_sync"]["degraded"])

    def test_reload_stale_keepalive_preserves_reapply_meta_and_reloads_script(self):
        """验证热更新后重载旧版 keepalive.sh 绝不撤销自动续抢布防且拉起新版脚本。"""
        sess = "sess-ka-stale"
        pid_path = self.private_dir / f"keepalive-{sess}.pid"
        st_path = self.private_dir / f"keepalive-{sess}.status"
        meta_path = self.private_dir / f"keepalive-{sess}.meta.json"
        pid_path.write_text("43210\n", encoding="utf-8")
        st_path.write_text("ALIVE 2026-12-31 12:00:00 第 5 次双保险真保活在线（mode=dual health=200）\n", encoding="utf-8")
        meta_path.write_text(json.dumps({"reapply": True, "slot_id": 1}), encoding="utf-8")
        # 人为把 pid_path 时间戳调旧，模拟热更新覆盖 keepalive.sh 之前的旧保活进程
        old_ts = (ROOT / "scripts" / "ninfer" / "keepalive.sh").stat().st_mtime - 600
        os.utime(pid_path, (old_ts, old_ts))

        killed = []
        spawned = []

        def fake_killpg(pgid, sig):
            killed.append((pgid, sig))

        def fake_popen(cmd, **kwargs):
            spawned.append((cmd, kwargs.get("env", {})))
            return mock.MagicMock(pid=54321)

        with self._patch_server_private_dir(), \
             mock.patch.object(server, "_KEEPALIVE_RELOAD_COOLDOWN", {}), \
             mock.patch.object(server, "_KEEPALIVE_RELOAD_INFLIGHT", set()), \
             mock.patch.object(server, "_is_keepalive_pid_for_session", side_effect=lambda *a: len(killed) == 0), \
             mock.patch.object(server.os, "getpgid", return_value=43210), \
             mock.patch.object(server.os, "getpgrp", return_value=11111), \
             mock.patch.object(server.os, "killpg", side_effect=fake_killpg), \
             mock.patch.object(server.subprocess, "Popen", side_effect=fake_popen):
            ok, reason = server._reload_stale_keepalive_for_session(sess, account_id="default", force=False)

        self.assertTrue(ok)
        self.assertEqual(reason, "reloaded")
        self.assertEqual(len(killed), 1)
        self.assertEqual(len(spawned), 1)
        self.assertIn("keepalive.sh", " ".join(spawned[0][0]))
        self.assertEqual(spawned[0][1].get("COLAB_PRIVATE_DIR"), str(self.private_dir))
        # 自动续抢布防文件必须保持原样，绝不被误撤防
        self.assertTrue(meta_path.is_file())
        self.assertTrue(json.loads(meta_path.read_text(encoding="utf-8"))["reapply"])

        # 反例 1：PID 被系统复用给无关 bash 进程（如 deploy-unified.sh）时，必须拒绝杀掉进程
        pid_path.write_text("43210\n", encoding="utf-8")
        killed_unrelated = []
        with self._patch_server_private_dir(), \
             mock.patch.object(server, "_KEEPALIVE_RELOAD_COOLDOWN", {}), \
             mock.patch.object(server, "_KEEPALIVE_RELOAD_INFLIGHT", set()), \
             mock.patch.object(server, "_procfs_read_pid_state_cmd", return_value=("S", "bash scripts/ninfer/deploy-unified.sh")), \
             mock.patch.object(server.os, "killpg", side_effect=lambda *a: killed_unrelated.append(a)), \
             mock.patch.object(server.os, "kill", side_effect=lambda *a: killed_unrelated.append(a)):
            ok_bad, reason_bad = server._reload_stale_keepalive_for_session(sess, account_id="default", force=True)
        self.assertFalse(ok_bad)
        self.assertEqual(reason_bad, "not_keepalive")
        self.assertEqual(killed_unrelated, [])

        # 反例 2：keepalive_only 槽位即使有运行中 keepalive-*.pid，也不得混入在线模型同步列表
        (self.private_dir / "slot-2.status.json").write_text(
            json.dumps({
                "slot_id": 2,
                "state": "online",
                "session": "sess-ka-only",
                "account_id": "default",
                "keepalive_only": True,
            }),
            encoding="utf-8",
        )
        (self.private_dir / "keepalive-sess-ka-only.pid").write_text("43211\n", encoding="utf-8")
        with self._patch_server_private_dir(), \
             mock.patch.object(server, "is_keepalive_running", return_value=True), \
             mock.patch.object(server, "get_slot_worker_pid", return_value=0):
            online_list = server._collect_online_non_keepalive_sessions()
        self.assertNotIn("sess-ka-only", [s for _, s, _ in online_list])

        # 反例 3：usage_st=wait（模型加载中 health!=200）不得触发降级告警或循环重载
        with self._patch_server_private_dir(), \
             mock.patch.object(server, "_is_vps_frp_mode", return_value=True), \
             mock.patch.object(server, "_REMOTE_USAGE_SEEN_ST", {}):
            server._sync_remote_usage_from_keepalive_detail(
                "第 1 次双保险真保活在线（mode=dual health=503 usage_st=wait）",
                "sess-loading",
                account_id="default",
            )
        summ_wait = token_usage.query_usage_summary(range_key="all", db_path=self.db_path)
        self.assertFalse(summ_wait["remote_sync"]["degraded"])

    def test_keepalive_ssh_fallback_inline_python_compiles_and_handles_non_200(self):
        """验证 keepalive.sh 中内核与 SSH 降级心跳内联 Python 展开编译通过、读上限 32KB 且含 empty/wait 兜底。"""
        ka_text = (ROOT / "scripts" / "ninfer" / "keepalive.sh").read_text(encoding="utf-8")
        # 1. 验证 run_ssh_heartbeat_fallback 真实 bash 展开与语法编译
        m = __import__("re").search(r'b64_code="\$\(python3 -c \'([\s\S]*?)\'\)"', ka_text)
        self.assertIsNotNone(m, "未找到 run_ssh_heartbeat_fallback 的内联 Python 块")
        proc = subprocess.run(
            ["bash", "-c", f"python3 -c '{m.group(1)}'"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=f"bash 展开失败: {proc.stderr}")
        decoded_src = base64.b64decode(proc.stdout.strip()).decode("utf-8")
        compile(decoded_src, "<keepalive-ssh-fallback>", "exec")
        self.assertNotIn("getattr(ur, status", decoded_src)
        self.assertIn('getattr(ur, "status", 0)', decoded_src)
        self.assertIn("ur.read(65536)", decoded_src)
        self.assertIn("usage_st=empty", decoded_src)
        self.assertIn("usage_st=wait", decoded_src)

        # 2. 验证 run_kernel_heartbeat 内联 Python 真实展开编译通过
        m_kern = __import__("re").search(r'run_kernel_heartbeat\(\) \{[\s\S]*?py_code="([\s\S]*?)"\n  # google-colab-cli', ka_text)
        self.assertIsNotNone(m_kern, "未找到 run_kernel_heartbeat 的内联 Python 块")
        kern_py = m_kern.group(1).replace("${do_torch}", "False").replace("${min_free}", "1536").replace('\\"', '"')
        compile(kern_py, "<keepalive-kernel-hb>", "exec")
        self.assertIn("ur.read(65536)", kern_py)
        self.assertIn("usage_st=empty", kern_py)
        self.assertIn("usage_st=wait", kern_py)

    def test_keepalive_pid_matching_scoped_split_frozen_plan_and_early_boot_reload(self):
        """回归 B1/B2/B3/M2/M3/M4/L5：精确首参匹配、防 -- 误拆伪造账号、冻结参数继承、停机守卫与开机前 180s 重载。"""
        # B1：严格首位置参数匹配，杜绝 other-sess-1 / gpu--prod / interval=120 跨会话误匹配
        with mock.patch.object(server, "_procfs_read_pid_state_cmd", return_value=("S", "bash /app/scripts/ninfer/keepalive.sh other-sess-1 120")):
            self.assertFalse(server._is_keepalive_pid_for_session(20001, "sess-1"))
            self.assertFalse(server._is_keepalive_pid_for_session(20001, "120"))
            self.assertTrue(server._is_keepalive_pid_for_session(20001, "other-sess-1"))
        with mock.patch.object(server, "_procfs_read_pid_state_cmd", return_value=("S", "bash /app/scripts/ninfer/keepalive.sh gpu--prod 120")):
            self.assertFalse(server._is_keepalive_pid_for_session(20002, "prod"))
            self.assertTrue(server._is_keepalive_pid_for_session(20002, "gpu--prod"))

        # B2：主账号含 -- 会话名绝不被误拆为伪造账号并创建孤儿沙箱；已注册非默认账号正常拆分
        with self._patch_server_private_dir():
            aid_def, sess_def = server._split_keepalive_scoped_key("gpu--prod")
            self.assertEqual((aid_def, sess_def), ("default", "gpu--prod"))
            self.assertFalse((self.private_dir / "accounts" / "gpu").exists())
            accts_dir = self.private_dir / "accounts"
            accts_dir.mkdir(parents=True, exist_ok=True)
            (accts_dir / "accounts.json").write_text(
                json.dumps({"accounts": [
                    {"id": "default", "label": "默认账号", "is_default": True},
                    {"id": "acct-2", "label": "二号", "is_default": False},
                ]}),
                encoding="utf-8",
            )
            aid_two, sess_two = server._split_keepalive_scoped_key("acct-2--gpu--prod")
            self.assertEqual((aid_two, sess_two), ("acct-2", "gpu--prod"))

        # B3：重载优先继承 slot-<sid>.plan.json 冻结保活参数，而非被全局配置覆盖
        (self.private_dir / "slot-1.status.json").write_text(
            json.dumps({"slot_id": 1, "state": "online", "session": "sess-frozen", "account_id": "default"}),
            encoding="utf-8",
        )
        (self.private_dir / "slot-1.plan.json").write_text(
            json.dumps({"keepaliveInterval": 75, "keepaliveMode": "dual", "keepaliveTorchEnabled": False, "keepaliveTorchInterval": 420}),
            encoding="utf-8",
        )
        (self.private_dir / "console_config.json").write_text(
            json.dumps({"interval": 180, "keepaliveMode": "readonly", "keepaliveTorchEnabled": True, "keepaliveTorchInterval": 300}),
            encoding="utf-8",
        )
        with self._patch_server_private_dir():
            fp = server._resolve_frozen_keepalive_params("sess-frozen", account_id="default")
        self.assertEqual(fp["interval"], 75)
        self.assertEqual(fp["keepaliveMode"], "dual")
        self.assertFalse(fp["keepaliveTorchEnabled"])
        self.assertEqual(fp["keepaliveTorchInterval"], 420)

        # L5：全局停机期间禁止重载拉起新保活
        with self._patch_server_private_dir(), \
             mock.patch.object(server, "_KEEPALIVE_RELOAD_COOLDOWN", {}), \
             mock.patch.object(server, "_KEEPALIVE_RELOAD_INFLIGHT", set()), \
             mock.patch.object(server, "is_stopping", return_value=True):
            ok_st, rsn_st = server._reload_stale_keepalive_for_session("sess-frozen", account_id="default", force=True)
        self.assertFalse(ok_st)
        self.assertEqual(rsn_st, "stopping")

        # M4：容器/主机开机前 180s（monotonic=45s）首次自动重载不得被假冷却拦截，且二次并发不重复建线程
        (self.private_dir / "keepalive-sess-boot.status").write_text(
            "ALIVE 2026-12-31 18:30:00 第 1 次双保险真保活在线（mode=dual health=200）\n",
            encoding="utf-8",
        )
        spawned_calls = []
        done_boot = threading.Event()

        def fake_reload_boot(*a, **kw):
            spawned_calls.append((a, kw))
            done_boot.set()

        with self._patch_server_private_dir(), \
             mock.patch.object(server, "_KEEPALIVE_RELOAD_COOLDOWN", {}), \
             mock.patch.object(server, "_KEEPALIVE_RELOAD_INFLIGHT", set()), \
             mock.patch.object(server, "_is_vps_frp_mode", return_value=True), \
             mock.patch.object(server, "is_keepalive_running", return_value=True), \
             mock.patch.object(server.time, "monotonic", return_value=45.0), \
             mock.patch.object(server, "_reload_stale_keepalive_for_session", side_effect=fake_reload_boot):
            server.parse_keepalive_info("sess-boot", None, {"interval": 120}, account_id="default")
            server.parse_keepalive_info("sess-boot", None, {"interval": 120}, account_id="default")
            self.assertTrue(done_boot.wait(timeout=2.0), "开机前 180s 首次自动重载被假冷却误拦")
        self.assertEqual(len(spawned_calls), 1, "锁内预占位失败，并发触发了多次重载")
        self.assertTrue(spawned_calls[0][1].get("pre_claimed"))

        # M2：非 compat_proxy 引擎（probe 返回 proxy_disabled）直接跳过且不写降级报错
        with self._patch_server_private_dir(), \
             mock.patch.object(server, "_REMOTE_PROXY_UPGRADE_COOLDOWN", {}), \
             mock.patch.object(server, "_REMOTE_PROXY_UPGRADE_INFLIGHT", set()), \
             mock.patch.object(
                 server.subprocess,
                 "run",
                 return_value=subprocess.CompletedProcess(["colab"], 0, stdout="USAGE_SYNC_STATUS=proxy_disabled\n", stderr=""),
             ) as m_p_run:
            r_skip = server._sync_or_upgrade_remote_compat_proxy("sess-vllm", account_id="default", force=True)
        self.assertTrue(r_skip["ok"])
        self.assertEqual(r_skip["action"], "skipped_no_proxy")
        self.assertEqual(m_p_run.call_count, 1, "proxy_disabled 必须跳过上传")
        summ_skip = token_usage.query_usage_summary(range_key="all", db_path=self.db_path)
        self.assertFalse(summ_skip["remote_sync"]["degraded"])

        # M3：local_forward 模式下 POST /api/usage/sync-remote 早退且绝不触发重载或 SSH
        with self._patch_server_private_dir(), \
             mock.patch.object(server, "_is_vps_frp_mode", return_value=False), \
             mock.patch.object(server, "_reload_stale_keepalives_after_restart") as m_rel, \
             mock.patch.object(server, "_sync_or_upgrade_remote_compat_proxy") as m_sy:
            httpd = _ThreadedHTTPServer(("127.0.0.1", 0), server.ConsoleHandler)
            port = httpd.server_address[1]
            t = threading.Thread(target=httpd.serve_forever, daemon=True)
            t.start()
            try:
                req = urllib.request.Request(
                    f"http://127.0.0.1:{port}/api/usage/sync-remote",
                    data=b"{}",
                    headers={"Content-Type": "application/json", "Origin": f"http://127.0.0.1:{port}"},
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=5) as r:
                    loc_data = json.loads(r.read().decode("utf-8"))
                self.assertTrue(loc_data["ok"])
                self.assertEqual(loc_data["upgraded"], 0)
                self.assertIn("无需同步远端代理", loc_data["msg"])
                self.assertEqual(m_rel.call_count, 0)
                self.assertEqual(m_sy.call_count, 0)
            finally:
                httpd.shutdown()
                httpd.server_close()

    def test_api_usage_sync_remote_auth_csrf_and_vps_empty_hint(self):
        """验证 POST /api/usage/sync-remote 鉴权/CSRF 与 VPS+FRP 尚未同步时的降级提示。"""
        # 构造 VPS+FRP 在线槽位，但尚未有任何远端同步记录
        (self.private_dir / "slot-1.status.json").write_text(
            json.dumps({
                "slot_id": 1,
                "state": "online",
                "session": "sess-vps-1",
                "account_id": "default",
                "run_id": "run-vps-1",
                "keepalive_only": False,
            }),
            encoding="utf-8",
        )
        with self._patch_server_private_dir(), \
             mock.patch.object(server, "CONSOLE_AUTH_TOKEN", "sync-secret-tok"), \
             mock.patch.object(server, "_is_vps_frp_mode", return_value=True), \
             mock.patch.object(server, "get_slot_worker_pid", return_value=99999):
            httpd = _ThreadedHTTPServer(("127.0.0.1", 0), server.ConsoleHandler)
            port = httpd.server_address[1]
            t = threading.Thread(target=httpd.serve_forever, daemon=True)
            t.start()
            try:
                def call(method, path, body=None, headers=None):
                    req = urllib.request.Request(
                        f"http://127.0.0.1:{port}{path}",
                        data=body,
                        headers=headers or {},
                        method=method,
                    )
                    try:
                        with urllib.request.urlopen(req, timeout=5) as r:
                            return r.status, json.loads(r.read().decode("utf-8"))
                    except urllib.error.HTTPError as exc:
                        try:
                            return exc.code, json.loads(exc.read().decode("utf-8"))
                        finally:
                            exc.close()

                # 1. 未鉴权 401
                st_u, _ = call("POST", "/api/usage/sync-remote", body=b"{}", headers={"Content-Type": "application/json"})
                self.assertEqual(st_u, 401)
                # 2. 跨站 CSRF 403
                st_c, _ = call(
                    "POST",
                    "/api/usage/sync-remote",
                    body=b"{}",
                    headers={
                        "Content-Type": "application/json",
                        "X-Console-Token": "sync-secret-tok",
                        "Origin": "https://evil.example.com",
                    },
                )
                self.assertEqual(st_c, 403)
                # 3. VPS+FRP 有在线机但 last_sync_at=0 -> /api/usage/summary 提示同步远端代理
                st_sum, sum_data = call("GET", "/api/usage/summary?range=all", headers={"X-Console-Token": "sync-secret-tok"})
                self.assertEqual(st_sum, 200)
                self.assertTrue(sum_data["remote_sync"]["degraded"])
                self.assertIn("同步远端代理", sum_data["remote_sync"]["message"])
                # 4. 合法 POST /api/usage/sync-remote 调用重载保活与远端热升
                with mock.patch.object(server, "_reload_stale_keepalives_after_restart", return_value=["sess-vps-1"]), \
                     mock.patch.object(
                         server,
                         "_sync_or_upgrade_remote_compat_proxy",
                         return_value={"ok": True, "action": "upgraded", "session": "sess-vps-1", "msg": "ok"},
                     ) as m_sync:
                    st_ok, ok_data = call(
                        "POST",
                        "/api/usage/sync-remote",
                        body=b"{}",
                        headers={
                            "Content-Type": "application/json",
                            "X-Console-Token": "sync-secret-tok",
                            "Origin": f"http://127.0.0.1:{port}",
                        },
                    )
                self.assertEqual(st_ok, 200)
                self.assertTrue(ok_data["ok"])
                self.assertEqual(ok_data["upgraded"], 1)
                self.assertEqual(m_sync.call_count, 1)
            finally:
                httpd.shutdown()
                httpd.server_close()

    def test_route_a_remote_compat_proxy_sse_timing_peaks_and_burst_residual(self):
        """路线 A 端到端回归：compat_proxy 采集 SSE 首字延迟/解码吞吐并经私有同步写入 SQLite，驱动双峰值与缓存加速，且突发溢出零双算。"""
        import concurrent.futures
        import http.client
        import sqlite3

        class TimingSseUpstream(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt, *args):
                return

            def do_POST(self):
                cl = int(self.headers.get("Content-Length") or "0")
                payload = json.loads((self.rfile.read(cl) if cl > 0 else b"{}").decode("utf-8"))
                hit = bool(payload.get("cache_hit"))
                ttft_sleep = 0.035 if hit else 0.14
                decode_sleep = 0.22
                in_tok = 2000 if hit else 1000
                cr_tok = 1800 if hit else 0
                out_tok = 80 if hit else 40

                time.sleep(ttft_sleep)
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Transfer-Encoding", "chunked")
                self.send_header("Connection", "keep-alive")
                self.end_headers()

                def _send_chunk(data_bytes: bytes):
                    self.wfile.write(f"{len(data_bytes):x}\r\n".encode("ascii") + data_bytes + b"\r\n")
                    self.wfile.flush()

                _send_chunk(
                    b'data: {"id":"c1","model":"qwen4-35b-a3b-uncensored","choices":[{"delta":{"content":"hello"}}]}\n\n'
                )
                time.sleep(decode_sleep)
                usage_ev = {
                    "id": "c1",
                    "model": "qwen4-35b-a3b-uncensored",
                    "choices": [],
                    "usage": {
                        "prompt_tokens": in_tok,
                        "completion_tokens": out_tok,
                        "prompt_tokens_details": {"cached_tokens": cr_tok},
                    },
                }
                _send_chunk(f"data: {json.dumps(usage_ev)}\n\n".encode("utf-8"))
                _send_chunk(b"data: [DONE]\n\n")
                self.wfile.write(b"0\r\n\r\n")
                self.wfile.flush()

        up_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), TimingSseUpstream)
        up_port = up_srv.server_address[1]
        up_th = threading.Thread(target=up_srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        up_th.start()

        proxy_srv = compat_proxy.CompatProxyServer(
            ("127.0.0.1", 0),
            upstream_host="127.0.0.1",
            upstream_port=up_port,
            spec_path="",
            usage_counters_path=str(self.private_dir / "proxy-counters.json"),
        )
        proxy_port = proxy_srv.server_address[1]
        proxy_th = threading.Thread(target=proxy_srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        proxy_th.start()

        try:
            def _call_sse(cache_hit: bool):
                c = http.client.HTTPConnection("127.0.0.1", proxy_port, timeout=10)
                c.request(
                    "POST",
                    "/v1/chat/completions",
                    body=json.dumps({
                        "model": "qwen4-35b-a3b-uncensored",
                        "stream": True,
                        "cache_hit": cache_hit,
                        "messages": [{"role": "user", "content": "hi"}],
                    }).encode("utf-8"),
                    headers={"Content-Type": "application/json", "Connection": "close"},
                )
                r = c.getresponse()
                raw = r.read().decode("utf-8")
                c.close()
                return r.status, raw

            # 1) 先跑 1 笔冷启未命中 SSE，再并发跑 2 笔命中缓存 SSE（构造真实重叠解码窗口）
            st_miss, _ = _call_sse(False)
            self.assertEqual(st_miss, 200)
            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as ex:
                f1 = ex.submit(_call_sse, True)
                f2 = ex.submit(_call_sse, True)
                self.assertEqual(f1.result()[0], 200)
                self.assertEqual(f2.result()[0], 200)

            # 2) 从 /_compat/usage-stats 读取快照并验证 recent_events 含真实 ttft/dur/tps
            cs = http.client.HTTPConnection("127.0.0.1", proxy_port, timeout=5)
            cs.request("GET", "/_compat/usage-stats")
            snap1 = json.loads(cs.getresponse().read().decode("utf-8"))
            cs.close()
            self.assertEqual(snap1["requests"], 3)
            self.assertEqual(len(snap1["recent_events"]), 3)
            for ev in snap1["recent_events"]:
                self.assertGreater(ev["ttft"], 0)
                self.assertGreater(ev["dur"], ev["ttft"])
                self.assertGreater(ev["tps"], 0.0)
            self.assertGreater(snap1["peak_decode_tps"], 0.0)

            # 3) 入账到 SQLite（重复同步第二次必须幂等零双算）
            r_sync1 = token_usage.apply_remote_usage_snapshot(
                sync_key="g4-route-a",
                boot_id=snap1["boot_id"],
                snapshot=snap1,
                meta={"slot_id": 1, "run_id": "run-route-a", "session_name": "g4-ninfer", "engine": "ninfer"},
                db_path=self.db_path,
            )
            self.assertTrue(r_sync1["ok"] and r_sync1["applied"])
            r_sync_dup = token_usage.apply_remote_usage_snapshot(
                sync_key="g4-route-a",
                boot_id=snap1["boot_id"],
                snapshot=snap1,
                meta={"slot_id": 1, "run_id": "run-route-a", "session_name": "g4-ninfer", "engine": "ninfer"},
                db_path=self.db_path,
            )
            self.assertTrue(r_sync_dup["ok"])
            self.assertFalse(r_sync_dup["applied"])

            # 4) 验证观测台聚合：TTFT 命中/未命中、P50、缓存省时、平均吞吐、单请求峰值与集群并发峰值全部有真实数据
            summ = token_usage.query_usage_summary(range_key="all", db_path=self.db_path)
            tot = summ["totals"]
            self.assertEqual(tot["requests"], 3)
            self.assertEqual(tot["input_tokens"], 5000)
            self.assertEqual(tot["cache_read_tokens"], 3600)
            self.assertEqual(tot["output_tokens"], 200)
            self.assertIsNotNone(tot["ttft_hit_ms"])
            self.assertIsNotNone(tot["ttft_miss_ms"])
            self.assertGreater(tot["ttft_miss_ms"], tot["ttft_hit_ms"])
            self.assertIsNotNone(tot["ttft_p50_ms"])
            self.assertGreater(tot["saved_wait_ms"] or 0, 0)
            self.assertGreater(tot["avg_decode_tps"] or 0.0, 0.0)
            self.assertGreater(tot["peak_decode_tps"] or 0.0, 0.0)
            self.assertGreater(tot["peak_cluster_tps"] or 0.0, tot["peak_decode_tps"] or 0.0)
            self.assertGreaterEqual(tot["peak_cluster_concurrency"], 2)

            ev_list = token_usage.query_usage_events(range_key="all", db_path=self.db_path)
            self.assertEqual(ev_list["total"], 3)
            self.assertTrue(all(item["source"] == "remote_sync" for item in ev_list["events"]))

            # 5) 突发溢出边界：同 boot_id 下累计增加 7 笔，但 recent_events 仅保留最后 2 笔（seq=9,10）-> 零丢量零双算
            now_ts = int(time.time())
            bm = dict(snap1["by_model"]["qwen4-35b-a3b-uncensored"])
            bm["requests"] += 7
            bm["input_tokens"] += 7000
            bm["cache_read_tokens"] += 5000
            bm["output_tokens"] += 700
            bm["cache_hit_requests"] += 5
            bm["ttft_hit_ms_sum"] += 5 * 60
            bm["ttft_hit_count"] += 5
            bm["ttft_miss_ms_sum"] += 2 * 220
            bm["ttft_miss_count"] += 2
            bm["tps_weighted_sum"] = round(bm["tps_weighted_sum"] + 700 * 310.0, 2)
            bm["tps_weight_count"] += 700
            bm["peak_decode_tps"] = max(bm["peak_decode_tps"], 420.5)

            snap_burst = dict(snap1)
            snap_burst.update({
                "requests": bm["requests"],
                "input_tokens": bm["input_tokens"],
                "cache_read_tokens": bm["cache_read_tokens"],
                "output_tokens": bm["output_tokens"],
                "cache_hit_requests": bm["cache_hit_requests"],
                "ttft_hit_ms_sum": bm["ttft_hit_ms_sum"],
                "ttft_hit_count": bm["ttft_hit_count"],
                "ttft_miss_ms_sum": bm["ttft_miss_ms_sum"],
                "ttft_miss_count": bm["ttft_miss_count"],
                "tps_weighted_sum": bm["tps_weighted_sum"],
                "tps_weight_count": bm["tps_weight_count"],
                "peak_decode_tps": bm["peak_decode_tps"],
                "last_event_seq": 10,
                "by_model": {"qwen4-35b-a3b-uncensored": bm},
                "recent_events": [
                    {"s": 9, "ts": now_ts, "m": "qwen4-35b-a3b-uncensored", "p": "chat", "st": 200, "in": 1000, "cr": 1000, "cc": 0, "out": 100, "rsn": 0, "ttft": 55, "dur": 380, "tps": 307.7, "fb": 0},
                    {"s": 10, "ts": now_ts + 1, "m": "qwen4-35b-a3b-uncensored", "p": "chat", "st": 200, "in": 1000, "cr": 0, "cc": 0, "out": 100, "rsn": 0, "ttft": 210, "dur": 530, "tps": 312.5, "fb": 0},
                ],
            })
            r_burst = token_usage.apply_remote_usage_snapshot(
                sync_key="g4-route-a",
                boot_id=snap1["boot_id"],
                snapshot=snap_burst,
                meta={"slot_id": 1, "run_id": "run-route-a", "session_name": "g4-ninfer", "engine": "ninfer"},
                db_path=self.db_path,
            )
            self.assertTrue(r_burst["ok"] and r_burst["applied"])
            self.assertEqual(r_burst["delta"]["requests"], 7)
            self.assertEqual(r_burst["delta"]["input_tokens"], 7000)
            self.assertEqual(r_burst["delta"]["output_tokens"], 700)

            summ_after = token_usage.query_usage_summary(range_key="all", db_path=self.db_path)
            self.assertEqual(summ_after["totals"]["requests"], 10)
            self.assertEqual(summ_after["totals"]["input_tokens"], 12000)
            self.assertEqual(summ_after["totals"]["output_tokens"], 900)
            self.assertGreaterEqual(summ_after["totals"]["peak_decode_tps"] or 0.0, 420.5)

            # 6) 审查回归：无 by_model 时 raw_top_delta 同样扣除已入账 recent_events 的时序累加值（杜绝 ttft_count/tps_weight_count 双算）
            db_top = self.private_dir / "top-delta.db"
            snap_no_bm = {
                "boot_id": "boot-no-bm-1",
                "requests": 3,
                "errors": 0,
                "input_tokens": 3000,
                "cache_read_tokens": 2000,
                "cache_creation_tokens": 0,
                "output_tokens": 300,
                "reasoning_tokens": 0,
                "cache_hit_requests": 2,
                "fallback_retries": 0,
                "ttft_hit_ms_sum": 160,
                "ttft_hit_count": 2,
                "ttft_miss_ms_sum": 240,
                "ttft_miss_count": 1,
                "tps_weighted_sum": 300 * 250.0,
                "tps_weight_count": 300,
                "peak_decode_tps": 310.0,
                "last_event_seq": 3,
                "recent_events": [
                    {"s": 3, "ts": now_ts, "m": "demo-top", "p": "chat", "st": 200, "in": 1000, "cr": 1000, "cc": 0, "out": 100, "rsn": 0, "ttft": 60, "dur": 460, "tps": 250.0, "fb": 0},
                ],
            }
            r_nbm = token_usage.apply_remote_usage_snapshot(
                sync_key="g4-no-bm",
                boot_id="boot-no-bm-1",
                snapshot=snap_no_bm,
                meta={"model_id": "demo-top"},
                db_path=db_top,
            )
            self.assertTrue(r_nbm["ok"] and r_nbm["applied"])
            con_top = sqlite3.connect(str(db_top))
            try:
                roll = con_top.execute(
                    "SELECT requests_count, ttft_hit_count, ttft_miss_count, tps_weight_count FROM usage_rollups WHERE model_id='demo-top'"
                ).fetchone()
            finally:
                con_top.close()
            self.assertEqual(roll, (3, 2, 1, 300))
        finally:
            proxy_srv.shutdown()
            proxy_srv.server_close()
            up_srv.shutdown()
            up_srv.server_close()

    def test_legacy_cursor_upgrade_preserves_recent_events_and_usage_api_drains_keepalive_status(self):
        """回归验证：
        1) 从 v6.10.0 升级到 v6.10.1+ 时旧游标缺少 last_event_seq，同 boot_id 下仅逐条入账新增 seq 明细、绝不整批丢弃；
        2) 全新 boot_id 若明细超出权威差值仍触发反伪造回退；
        3) _sync_all_keepalive_usage_snapshots() 无需访问首页 /api/status 即可直接落库 keepalive-*.status 最新心跳，且未变文件短接幂等。
        """
        import base64
        import sqlite3

        db_upg = self.private_dir / "upgrade-cursor.db"
        now_ts = int(time.time())

        # 1) 先模拟 v6.10.0 旧版本写入：同 boot_id 已累计 19 次请求，但 last_counters_json 无 last_event_seq
        legacy_snap = {
            "boot_id": "boot-live-upg",
            "requests": 19,
            "errors": 0,
            "input_tokens": 19000,
            "cache_read_tokens": 17000,
            "cache_creation_tokens": 0,
            "output_tokens": 1900,
            "reasoning_tokens": 0,
            "cache_hit_requests": 17,
            "fallback_retries": 0,
            "by_model": {
                "qwen4-35b-a3b-uncensored": {
                    "requests": 19,
                    "errors": 0,
                    "input_tokens": 19000,
                    "cache_read_tokens": 17000,
                    "cache_creation_tokens": 0,
                    "output_tokens": 1900,
                    "reasoning_tokens": 0,
                    "cache_hit_requests": 17,
                    "fallback_retries": 0,
                }
            },
        }
        r0 = token_usage.apply_remote_usage_snapshot(
            sync_key="g4-ninfer",
            boot_id="boot-live-upg",
            snapshot=legacy_snap,
            meta={"slot_id": 1, "model_id": "qwen4-35b-a3b-uncensored", "session_name": "g4-ninfer"},
            db_path=db_upg,
        )
        self.assertTrue(r0["ok"] and r0["applied"])
        # 显式抹除 last_event_seq 以精确复现 v6.10.0 升级前数据库形态
        con_u = sqlite3.connect(str(db_upg))
        try:
            old_json = json.loads(
                con_u.execute("SELECT last_counters_json FROM usage_remote_sync WHERE sync_key='g4-ninfer'").fetchone()[0]
            )
            old_json.pop("last_event_seq", None)
            con_u.execute(
                "UPDATE usage_remote_sync SET last_counters_json = ? WHERE sync_key='g4-ninfer'",
                (json.dumps(old_json),),
            )
            con_u.commit()
        finally:
            con_u.close()

        # 2) 升级后同 boot_id 收到 requests=22 且 recent_events 携带 s=1..22（其中 s=20..22 为新增 3 笔，含真实 TTFT/dur/tps）
        recent_all = []
        for s in range(1, 20):
            recent_all.append({
                "s": s, "ts": now_ts - 600 + s, "m": "qwen4-35b-a3b-uncensored", "p": "chat",
                "st": 200, "in": 1000, "cr": 900 if s > 2 else 0, "cc": 0, "out": 100, "rsn": 0,
                "ttft": 120, "dur": 400, "tps": 350.0, "fb": 0,
            })
        recent_all.extend([
            {"s": 20, "ts": now_ts - 4, "m": "qwen4-35b-a3b-uncensored", "p": "chat", "st": 200, "in": 2000, "cr": 1950, "cc": 0, "out": 200, "rsn": 10, "ttft": 115, "dur": 520, "tps": 495.5, "fb": 0},
            {"s": 21, "ts": now_ts - 4, "m": "qwen4-35b-a3b-uncensored", "p": "chat", "st": 200, "in": 3000, "cr": 2900, "cc": 0, "out": 300, "rsn": 20, "ttft": 140, "dur": 680, "tps": 642.8, "fb": 0},
            {"s": 22, "ts": now_ts - 1, "m": "qwen4-35b-a3b-uncensored", "p": "chat", "st": 200, "in": 1000, "cr": 0, "cc": 0, "out": 100, "rsn": 0, "ttft": 410, "dur": 660, "tps": 400.0, "fb": 0},
        ])
        new_snap = {
            "boot_id": "boot-live-upg",
            "requests": 22,
            "errors": 0,
            "input_tokens": 25000,
            "cache_read_tokens": 21850,
            "cache_creation_tokens": 0,
            "output_tokens": 2500,
            "reasoning_tokens": 30,
            "cache_hit_requests": 19,
            "fallback_retries": 0,
            "ttft_hit_ms_sum": 17 * 120 + 115 + 140,
            "ttft_hit_count": 19,
            "ttft_miss_ms_sum": 2 * 120 + 410,
            "ttft_miss_count": 3,
            "tps_weighted_sum": 1900 * 350.0 + 200 * 495.5 + 300 * 642.8 + 100 * 400.0,
            "tps_weight_count": 2500,
            "peak_decode_tps": 642.8,
            "last_event_seq": 22,
            "by_model": {
                "qwen4-35b-a3b-uncensored": {
                    "requests": 22,
                    "errors": 0,
                    "input_tokens": 25000,
                    "cache_read_tokens": 21850,
                    "cache_creation_tokens": 0,
                    "output_tokens": 2500,
                    "reasoning_tokens": 30,
                    "cache_hit_requests": 19,
                    "fallback_retries": 0,
                    "ttft_hit_ms_sum": 17 * 120 + 115 + 140,
                    "ttft_hit_count": 19,
                    "ttft_miss_ms_sum": 2 * 120 + 410,
                    "ttft_miss_count": 3,
                    "tps_weighted_sum": 1900 * 350.0 + 200 * 495.5 + 300 * 642.8 + 100 * 400.0,
                    "tps_weight_count": 2500,
                    "peak_decode_tps": 642.8,
                }
            },
            "recent_events": recent_all,
        }
        r1 = token_usage.apply_remote_usage_snapshot(
            sync_key="g4-ninfer",
            boot_id="boot-live-upg",
            snapshot=new_snap,
            meta={"slot_id": 1, "model_id": "qwen4-35b-a3b-uncensored", "session_name": "g4-ninfer"},
            db_path=db_upg,
        )
        self.assertTrue(r1["ok"] and r1["applied"])

        ev_list = token_usage.query_usage_events(range_key="all", db_path=db_upg)["events"]
        sync_rows = [e for e in ev_list if e["source"] == "remote_sync"]
        self.assertEqual(len(sync_rows), 3, "旧游标升级后必须逐条入账 3 笔新请求，而非整批退化为 remote_delta")
        summ = token_usage.query_usage_summary(range_key="all", db_path=db_upg)
        self.assertEqual(summ["totals"]["requests"], 22)
        self.assertEqual(summ["totals"]["input_tokens"], 25000)
        self.assertEqual(summ["totals"]["output_tokens"], 2500)
        self.assertEqual(summ["totals"]["ttft_p50_ms"], 140)
        self.assertEqual(summ["totals"]["ttft_hit_p50_ms"], 128)
        self.assertEqual(summ["totals"]["ttft_miss_p50_ms"], 410)
        self.assertAlmostEqual(summ["totals"]["peak_decode_tps"], 642.8, places=1)
        self.assertGreater(summ["totals"]["peak_cluster_tps"], 1000.0)
        self.assertEqual(summ["totals"]["peak_cluster_concurrency"], 2)

        # 3) 反例：全新 boot_id 下 recent_events 超出权威累计差值，必须回退权威计数器绝不超计
        bad_snap = {
            "boot_id": "boot-bad-forged",
            "requests": 1,
            "errors": 0,
            "input_tokens": 500,
            "cache_read_tokens": 0,
            "cache_creation_tokens": 0,
            "output_tokens": 50,
            "reasoning_tokens": 0,
            "cache_hit_requests": 0,
            "fallback_retries": 0,
            "last_event_seq": 2,
            "recent_events": [
                {"s": 1, "ts": now_ts, "m": "m-bad", "p": "chat", "st": 200, "in": 400, "cr": 0, "cc": 0, "out": 40, "ttft": 100, "dur": 200, "tps": 200.0},
                {"s": 2, "ts": now_ts, "m": "m-bad", "p": "chat", "st": 200, "in": 400, "cr": 0, "cc": 0, "out": 40, "ttft": 100, "dur": 200, "tps": 200.0},
            ],
        }
        r_bad = token_usage.apply_remote_usage_snapshot(
            sync_key="g4-bad",
            boot_id="boot-bad-forged",
            snapshot=bad_snap,
            meta={"model_id": "m-bad"},
            db_path=db_upg,
        )
        self.assertTrue(r_bad["ok"] and r_bad["applied"])
        bad_summ = token_usage.query_usage_summary(range_key="all", model_id="m-bad", db_path=db_upg)
        self.assertEqual(bad_summ["totals"]["requests"], 1)
        self.assertEqual(bad_summ["totals"]["input_tokens"], 500)

        # 4) 验证 _sync_all_keepalive_usage_snapshots() 独立扫描 keepalive-*.status 入库且支持 mtime/size 短接幂等
        ka_snap = {
            "boot_id": "boot-ka-drain-1",
            "requests": 1,
            "errors": 0,
            "input_tokens": 1200,
            "cache_read_tokens": 1000,
            "cache_creation_tokens": 0,
            "output_tokens": 150,
            "reasoning_tokens": 0,
            "cache_hit_requests": 1,
            "fallback_retries": 0,
            "peak_decode_tps": 512.4,
            "last_event_seq": 1,
            "by_model": {
                "drain-demo-model": {
                    "requests": 1, "errors": 0, "input_tokens": 1200, "cache_read_tokens": 1000,
                    "cache_creation_tokens": 0, "output_tokens": 150, "reasoning_tokens": 0,
                    "cache_hit_requests": 1, "fallback_retries": 0,
                    "ttft_hit_ms_sum": 132, "ttft_hit_count": 1, "tps_weighted_sum": 150 * 512.4,
                    "tps_weight_count": 150, "peak_decode_tps": 512.4,
                }
            },
            "recent_events": [
                {"s": 1, "ts": now_ts, "m": "drain-demo-model", "p": "chat", "st": 200, "in": 1200, "cr": 1000, "cc": 0, "out": 150, "rsn": 0, "ttft": 132, "dur": 425, "tps": 512.4, "fb": 0}
            ],
        }
        b64_payload = base64.urlsafe_b64encode(json.dumps(ka_snap, separators=(",", ":")).encode("utf-8")).decode("ascii")
        st_file = self.private_dir / "keepalive-g4-ninfer.status"
        st_file.write_text(
            f"ALIVE 2027-01-01 01:05:00 第 3 次双保险真保活在线（mode=dual health=200 usage_b64={b64_payload}）\n",
            encoding="utf-8",
        )
        with self._patch_server_private_dir(), \
             mock.patch.object(server, "_REMOTE_USAGE_SEEN_B64", {}), \
             mock.patch.object(server, "_REMOTE_USAGE_SEEN_ST", {}), \
             mock.patch.object(server, "_REMOTE_USAGE_STATUS_FILE_SIG", {}):
            n1 = server._sync_all_keepalive_usage_snapshots()
            n2 = server._sync_all_keepalive_usage_snapshots()
            self.assertEqual(n1, 1)
            self.assertEqual(n2, 0, "未变更的 keepalive-*.status 应走文件签名短接跳过")
            drain_summ = token_usage.query_usage_summary(
                range_key="all",
                model_id="drain-demo-model",
                db_path=self.private_dir / "acquire-history.db",
            )
            self.assertEqual(drain_summ["totals"]["requests"], 1)
            self.assertEqual(drain_summ["totals"]["ttft_p50_ms"], 132)
            self.assertAlmostEqual(drain_summ["totals"]["peak_decode_tps"], 512.4, places=1)

    def test_review_regressions_failure_no_poison_http_drain_multimodel_and_antiforge(self):
        """代码审查回归闭环（H1/H2/M1/M7/L1/L3）：
        1) H1：apply_remote_usage_snapshot 临时失败（ok=False）绝不写入 _REMOTE_USAGE_SEEN_B64 / _REMOTE_USAGE_STATUS_FILE_SIG，恢复后补同步成功；
        2) H2：常规同版本路径（prev_last_seq > 0）伪造超界 cache_read_tokens 触发整批回退权威计数器；
        3) M1：旧游标升级多模型交替（model-a 超额不截断 model-b）保留全部合法明细；
        4) M8：真实 HTTP GET /api/usage/summary 与 /api/usage/events 无需访问首页 /api/status 即可自动同步 keepalive-*.status（含非默认多账号）；
        5) L3：已删除非默认账号残留 keepalive-deleted--sess.status（无 pid）跳过不误标 default。
        """
        import base64
        import sqlite3
        import urllib.request

        now_ts = int(time.time())
        db_reg = self.private_dir / "review-reg.db"

        # 1) H2：常规同版本（prev_last_seq=1）伪造超界 cache_read_tokens=900（权威差值 cr=0），必须整批回退权威计数器
        base_snap = {
            "boot_id": "boot-h2",
            "requests": 1, "errors": 0, "input_tokens": 1000, "cache_read_tokens": 0,
            "cache_creation_tokens": 0, "output_tokens": 100, "reasoning_tokens": 0,
            "cache_hit_requests": 0, "fallback_retries": 0, "last_event_seq": 1,
            "by_model": {
                "m-h2": {
                    "requests": 1, "errors": 0, "input_tokens": 1000, "cache_read_tokens": 0,
                    "cache_creation_tokens": 0, "output_tokens": 100, "reasoning_tokens": 0,
                    "cache_hit_requests": 0, "fallback_retries": 0,
                }
            },
            "recent_events": [
                {"s": 1, "ts": now_ts - 10, "m": "m-h2", "p": "chat", "st": 200, "in": 1000, "cr": 0, "cc": 0, "out": 100, "ttft": 100, "dur": 200, "tps": 200.0},
            ],
        }
        r_h2_0 = token_usage.apply_remote_usage_snapshot("k-h2", "boot-h2", base_snap, {"model_id": "m-h2"}, db_path=db_reg)
        self.assertTrue(r_h2_0["ok"] and r_h2_0["applied"])
        forged_snap = {
            "boot_id": "boot-h2",
            "requests": 2, "errors": 0, "input_tokens": 2000, "cache_read_tokens": 0,
            "cache_creation_tokens": 0, "output_tokens": 200, "reasoning_tokens": 0,
            "cache_hit_requests": 0, "fallback_retries": 0, "last_event_seq": 3,
            "by_model": {
                "m-h2": {
                    "requests": 2, "errors": 0, "input_tokens": 2000, "cache_read_tokens": 0,
                    "cache_creation_tokens": 0, "output_tokens": 200, "reasoning_tokens": 0,
                    "cache_hit_requests": 0, "fallback_retries": 0,
                }
            },
            "recent_events": [
                {"s": 2, "ts": now_ts - 5, "m": "m-h2", "p": "chat", "st": 200, "in": 1000, "cr": 0, "cc": 0, "out": 100, "ttft": 100, "dur": 200, "tps": 200.0},
                {"s": 3, "ts": now_ts - 2, "m": "m-h2", "p": "chat", "st": 200, "in": 1000, "cr": 900, "cc": 0, "out": 100, "ttft": 80, "dur": 180, "tps": 300.0},
            ],
        }
        r_h2_1 = token_usage.apply_remote_usage_snapshot("k-h2", "boot-h2", forged_snap, {"model_id": "m-h2"}, db_path=db_reg)
        self.assertTrue(r_h2_1["ok"] and r_h2_1["applied"])
        h2_summ = token_usage.query_usage_summary(range_key="all", model_id="m-h2", db_path=db_reg)
        self.assertEqual(h2_summ["totals"]["requests"], 2)
        self.assertEqual(h2_summ["totals"]["cache_read_tokens"], 0, "常规路径伪造 cache_read_tokens 不得突破权威差值")

        # 2) M1：旧游标升级多模型交替（model-a: +1, model-b: +2；候选序列含多余的 model-a 旧事件）不得截断 model-b
        m1_base = {
            "boot_id": "boot-m1",
            "requests": 10, "errors": 0, "input_tokens": 10000, "cache_read_tokens": 0,
            "cache_creation_tokens": 0, "output_tokens": 1000, "reasoning_tokens": 0,
            "cache_hit_requests": 0, "fallback_retries": 0,
            "by_model": {
                "model-a": {"requests": 5, "errors": 0, "input_tokens": 5000, "cache_read_tokens": 0, "cache_creation_tokens": 0, "output_tokens": 500, "reasoning_tokens": 0, "cache_hit_requests": 0, "fallback_retries": 0},
                "model-b": {"requests": 5, "errors": 0, "input_tokens": 5000, "cache_read_tokens": 0, "cache_creation_tokens": 0, "output_tokens": 500, "reasoning_tokens": 0, "cache_hit_requests": 0, "fallback_retries": 0},
            },
        }
        token_usage.apply_remote_usage_snapshot("k-m1", "boot-m1", m1_base, {"slot_id": 1}, db_path=db_reg)
        con_m1 = sqlite3.connect(str(db_reg))
        try:
            old_j = json.loads(con_m1.execute("SELECT last_counters_json FROM usage_remote_sync WHERE sync_key='k-m1'").fetchone()[0])
            old_j.pop("last_event_seq", None)
            con_m1.execute("UPDATE usage_remote_sync SET last_counters_json = ? WHERE sync_key='k-m1'", (json.dumps(old_j),))
            con_m1.commit()
        finally:
            con_m1.close()

        m1_next = {
            "boot_id": "boot-m1",
            "requests": 13, "errors": 0, "input_tokens": 13000, "cache_read_tokens": 0,
            "cache_creation_tokens": 0, "output_tokens": 1300, "reasoning_tokens": 0,
            "cache_hit_requests": 0, "fallback_retries": 0, "last_event_seq": 14,
            "by_model": {
                "model-a": {"requests": 6, "errors": 0, "input_tokens": 6000, "cache_read_tokens": 0, "cache_creation_tokens": 0, "output_tokens": 600, "reasoning_tokens": 0, "cache_hit_requests": 0, "fallback_retries": 0},
                "model-b": {"requests": 7, "errors": 0, "input_tokens": 7000, "cache_read_tokens": 0, "cache_creation_tokens": 0, "output_tokens": 700, "reasoning_tokens": 0, "cache_hit_requests": 0, "fallback_retries": 0},
            },
            "recent_events": [
                {"s": 11, "ts": now_ts - 4, "m": "model-b", "p": "chat", "st": 200, "in": 1000, "cr": 0, "cc": 0, "out": 100, "ttft": 150, "dur": 400, "tps": 310.0},
                {"s": 12, "ts": now_ts - 3, "m": "model-a", "p": "chat", "st": 200, "in": 1000, "cr": 0, "cc": 0, "out": 100, "ttft": 140, "dur": 380, "tps": 320.0},
                {"s": 13, "ts": now_ts - 2, "m": "model-b", "p": "chat", "st": 200, "in": 1000, "cr": 0, "cc": 0, "out": 100, "ttft": 160, "dur": 420, "tps": 330.0},
                {"s": 14, "ts": now_ts - 1, "m": "model-a", "p": "chat", "st": 200, "in": 1000, "cr": 0, "cc": 0, "out": 100, "ttft": 130, "dur": 350, "tps": 340.0},
            ],
        }
        r_m1 = token_usage.apply_remote_usage_snapshot("k-m1", "boot-m1", m1_next, {"slot_id": 1}, db_path=db_reg)
        self.assertTrue(r_m1["ok"] and r_m1["applied"])
        ev_b = [e for e in token_usage.query_usage_events(range_key="all", model_id="model-b", db_path=db_reg)["events"] if e["source"] == "remote_sync"]
        self.assertEqual(len(ev_b), 2, "model-a 达额时不得截断 model-b 的合法明细 s=11 与 s=13")

        # 3) H1：apply_remote_usage_snapshot 首次失败返回 ok=False，不得污染 sig/b64 缓存；恢复后再次同步必须落库
        fail_snap = {
            "boot_id": "boot-h1-retry",
            "requests": 1, "errors": 0, "input_tokens": 900, "cache_read_tokens": 800,
            "cache_creation_tokens": 0, "output_tokens": 90, "reasoning_tokens": 0,
            "cache_hit_requests": 1, "fallback_retries": 0, "last_event_seq": 1,
            "by_model": {
                "retry-ok-model": {
                    "requests": 1, "errors": 0, "input_tokens": 900, "cache_read_tokens": 800,
                    "cache_creation_tokens": 0, "output_tokens": 90, "reasoning_tokens": 0,
                    "cache_hit_requests": 1, "fallback_retries": 0,
                    "ttft_hit_ms_sum": 118, "ttft_hit_count": 1, "tps_weighted_sum": 90 * 440.0,
                    "tps_weight_count": 90, "peak_decode_tps": 440.0,
                }
            },
            "recent_events": [
                {"s": 1, "ts": now_ts, "m": "retry-ok-model", "p": "chat", "st": 200, "in": 900, "cr": 800, "cc": 0, "out": 90, "ttft": 118, "dur": 320, "tps": 440.0}
            ],
        }
        fail_b64 = base64.urlsafe_b64encode(json.dumps(fail_snap, separators=(",", ":")).encode("utf-8")).decode("ascii")
        st_retry = self.private_dir / "keepalive-g4-retry.status"
        st_retry.write_text(f"ALIVE 2027-01-01 06:20:00 第 1 次（mode=dual health=200 usage_b64={fail_b64}）\n", encoding="utf-8")
        # 同时放一个已删除非默认账号残留状态文件（无 pid），应被 L3 跳过不入 default 账
        orphan_snap = dict(fail_snap, boot_id="boot-orphan-del", by_model={"orphan-del-model": fail_snap["by_model"]["retry-ok-model"]}, recent_events=[dict(fail_snap["recent_events"][0], m="orphan-del-model")])
        orphan_b64 = base64.urlsafe_b64encode(json.dumps(orphan_snap, separators=(",", ":")).encode("utf-8")).decode("ascii")
        (self.private_dir / "keepalive-deletedacct--g4-old.status").write_text(
            f"ALIVE 2027-01-01 06:20:00 第 1 次（mode=dual health=200 usage_b64={orphan_b64}）\n",
            encoding="utf-8",
        )

        orig_apply = token_usage.apply_remote_usage_snapshot
        call_n = {"n": 0}

        def flaky_apply(*args, **kwargs):
            call_n["n"] += 1
            if call_n["n"] == 1:
                return {"ok": False, "applied": False, "error": "database is locked"}
            return orig_apply(*args, **kwargs)

        with self._patch_server_private_dir(), \
             mock.patch.object(server, "_REMOTE_USAGE_SEEN_B64", {}), \
             mock.patch.object(server, "_REMOTE_USAGE_SEEN_ST", {}), \
             mock.patch.object(server, "_REMOTE_USAGE_STATUS_FILE_SIG", {}), \
             mock.patch.object(token_usage, "apply_remote_usage_snapshot", side_effect=flaky_apply):
            n_fail = server._sync_all_keepalive_usage_snapshots()
            self.assertEqual(n_fail, 0)
            self.assertNotIn(str(st_retry), server._REMOTE_USAGE_STATUS_FILE_SIG, "同步失败不得缓存文件签名")
            self.assertNotIn("g4-retry", server._REMOTE_USAGE_SEEN_B64, "同步失败不得缓存 b64 去重键")

            # 恢复后直接通过真实 HTTP GET /api/usage/summary 与 /api/usage/events 验证端到端自动落库
            httpd = server.ReusableThreadingTCPServer(("127.0.0.1", 0), server.ConsoleHandler, max_workers=4)
            port = httpd.server_address[1]
            t_srv = threading.Thread(target=httpd.serve_forever, daemon=True)
            t_srv.start()
            try:
                with mock.patch.object(server, "CONSOLE_AUTH_TOKEN", ""), \
                     mock.patch.object(server, "_is_console_login_active", return_value=False):
                    with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/usage/summary?range=all&model=retry-ok-model", timeout=5) as r:
                        body_sum = json.loads(r.read().decode("utf-8"))
                    with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/usage/events?range=all&model=retry-ok-model", timeout=5) as r:
                        body_ev = json.loads(r.read().decode("utf-8"))
                    with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/usage/summary?range=all&model=orphan-del-model", timeout=5) as r:
                        body_orp = json.loads(r.read().decode("utf-8"))
            finally:
                httpd.shutdown()
                httpd.server_close()

            self.assertTrue(body_sum["ok"])
            self.assertEqual(body_sum["totals"]["requests"], 1)
            self.assertEqual(body_sum["totals"]["ttft_p50_ms"], 118)
            self.assertAlmostEqual(body_sum["totals"]["peak_decode_tps"], 440.0, places=1)
            self.assertEqual(body_ev["total"], 1)
            self.assertEqual(body_ev["events"][0]["source"], "remote_sync")
            self.assertEqual(body_orp["totals"]["requests"], 0, "已删除非默认账号残留状态文件（无 pid）不得误归 default 入账")


if __name__ == "__main__":
    unittest.main()
