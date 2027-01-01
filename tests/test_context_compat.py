#!/usr/bin/env python3
"""OpenSpec ai-context-compression-guard 全量单元与真实本地 HTTP 接缝测试（覆盖 S1～S14）。"""

import http.client
import http.server
import json
import os
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "app"))
sys.path.insert(0, str(ROOT / "scripts" / "ninfer"))

import compat_proxy as cp_mod
import gateway as gw_mod
import model_catalog as mc_mod
import render_unified_config as ruc_mod
import supervise as sup_mod


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class _ThreadedHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def _start_mock_upstream(handler_cls):
    port = _free_port()
    srv = _ThreadedHTTPServer(("127.0.0.1", port), handler_cls)
    t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    t.start()
    return srv, port


def _stop_server(srv):
    if srv is None:
        return
    try:
        srv.shutdown()
    except Exception:
        pass
    try:
        srv.server_close()
    except Exception:
        pass


def _http_json(port, method, path, body=None, headers=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    try:
        req_headers = dict(headers or {})
        raw_body = None
        if body is not None:
            raw_body = json.dumps(body, ensure_ascii=False).encode("utf-8") if isinstance(body, (dict, list)) else body
            req_headers.setdefault("Content-Type", "application/json")
        conn.request(method, path, body=raw_body, headers=req_headers)
        resp = conn.getresponse()
        data = resp.read()
        try:
            parsed = json.loads(data.decode("utf-8"))
        except Exception:
            parsed = data.decode("utf-8", errors="replace")
        return resp.status, dict(resp.getheaders()), parsed
    finally:
        conn.close()


def _send_chunked_raw(port, path, chunks, headers=None):
    hdrs = [
        f"POST {path} HTTP/1.1",
        f"Host: 127.0.0.1:{port}",
        "Content-Type: application/json",
        "Transfer-Encoding: chunked",
        "Connection: close",
    ]
    for k, v in (headers or {}).items():
        hdrs.append(f"{k}: {v}")
    wire = ("\r\n".join(hdrs) + "\r\n\r\n").encode("ascii")
    body_parts = []
    for c in chunks:
        b = c.encode("utf-8") if isinstance(c, str) else c
        body_parts.append(f"{len(b):x}\r\n".encode("ascii") + b + b"\r\n")
    body_parts.append(b"0\r\n\r\n")
    payload = wire + b"".join(body_parts)
    with socket.create_connection(("127.0.0.1", port), timeout=10) as sock:
        try:
            sock.sendall(payload)
        except OSError:
            pass
        out = bytearray()
        while True:
            try:
                buf = sock.recv(8192)
            except OSError:
                break
            if not buf:
                break
            out.extend(buf)
    head, _, body = bytes(out).partition(b"\r\n\r\n")
    status_line = head.split(b"\r\n", 1)[0].decode("ascii", errors="replace")
    status = int(status_line.split()[1])
    try:
        parsed = json.loads(body.decode("utf-8"))
    except Exception:
        parsed = body.decode("utf-8", errors="replace")
    return status, parsed


class TestCompatProxyEndToEnd(unittest.TestCase):
    """覆盖 S1、S2、S3、S4、S5、S8、S10、S12、S14：真实 HTTP 兼容代理接缝。"""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.spec_path = Path(self.tmp.name) / "deploy-spec.json"
        self.spec_path.write_text(
            json.dumps(
                {
                    "engine": "ninfer-all",
                    "model_id": "qwen4-35b-a3b-uncensored",
                    "max_context": 262144,
                    "aliases": ["qwen4-35b-a3b-uncensored-256k"],
                    "engine_args": {"vision_memory_budget": "2GiB"},
                },
                ensure_ascii=False,
            ),
            encoding="utf-8",
        )

    def tearDown(self):
        self.tmp.cleanup()

    def _start_proxy(self, up_port, **kwargs):
        port = _free_port()
        srv = cp_mod.CompatProxyServer(
            ("127.0.0.1", port),
            upstream_host="127.0.0.1",
            upstream_port=up_port,
            spec_path=str(self.spec_path),
            **kwargs,
        )
        t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        t.start()
        return srv, port

    def test_s1_s2_s3_s4_s5_s10_s12_s14_real_http_flows(self):
        state = {
            "health_ok": True,
            "calls": [],
            "mode": "ok",
            "attempt": 0,
            "required_token": "sec-token-123",
        }

        class MockNInfer(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt, *args):
                return

            def _send(self, status, obj, ct="application/json"):
                raw = obj if isinstance(obj, bytes) else json.dumps(obj, ensure_ascii=False).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", ct)
                self.send_header("Content-Length", str(len(raw)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(raw)

            def _authed(self):
                auth = (self.headers.get("Authorization") or "").strip()
                xkey = (self.headers.get("x-api-key") or "").strip()
                return auth == f"Bearer {state['required_token']}" or xkey == state["required_token"]

            def do_GET(self):
                if self.path == "/health":
                    if state["health_ok"]:
                        self._send(200, {"ok": True})
                    else:
                        self._send(503, {"ok": False})
                    return
                if self.path == "/v1/models":
                    if not self._authed():
                        self._send(401, {"error": {"message": "unauthorized"}})
                        return
                    self._send(200, {"object": "list", "data": [{"id": "qwen4-35b-a3b-uncensored", "object": "model"}]})
                    return
                self._send(404, {"error": "not found"})

            def do_POST(self):
                if not self._authed():
                    self._send(401, {"error": {"type": "authentication_error", "message": "invalid token"}})
                    return
                cl = int(self.headers.get("Content-Length") or "0")
                raw = self.rfile.read(cl) if cl > 0 else b"{}"
                payload = json.loads(raw.decode("utf-8"))
                state["calls"].append((self.path, payload))
                state["attempt"] += 1
                mode = state["mode"]

                if mode == "ok":
                    self._send(200, {"id": "msg_ok", "model": payload.get("model"), "content": [{"type": "text", "text": "ok"}]})
                elif mode == "sse":
                    self.send_response(200)
                    self.send_header("Content-Type", "text/event-stream")
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(b"event: message_start\ndata: {\"ok\":true}\n\n")
                    self.wfile.flush()
                    self.wfile.write(b"event: message_stop\ndata: {}\n\n")
                    self.wfile.flush()
                elif mode == "max_ctx_always":
                    self._send(
                        400,
                        {"error": {"type": "invalid_request_error", "message": "prepared prompt exceeds Engine max_context 262144 Bearer sec-token-123"}},
                    )
                elif mode == "vision_recover":
                    # 首次含多张图报视觉预算超限，剥离旧图重试后成功
                    img_cnt = json.dumps(payload).count('"type": "image"')
                    if img_cnt >= 2:
                        self._send(400, {"error": {"type": "invalid_request_error", "message": "messages: vision raw patches exceed processor budget"}})
                    else:
                        self._send(200, {"id": "msg_vision_ok", "remaining_images": img_cnt})
                elif mode == "thinking_recover":
                    th_cnt = json.dumps(payload).count('"type": "thinking"')
                    if th_cnt >= 2:
                        self._send(400, {"error": {"type": "invalid_request_error", "message": "prepared prompt exceeds Engine max_context 262144"}})
                    else:
                        self._send(200, {"id": "msg_think_ok", "remaining_thinking": th_cnt})
                elif mode == "plain_400":
                    self._send(400, {"error": {"type": "invalid_request_error", "message": "temperature must be between 0 and 2"}})
                elif mode == "html_502":
                    self._send(502, b"<html><body>502 Bad Gateway Cloudflare</body></html>", ct="text/html")

        up_srv, up_port = _start_mock_upstream(MockNInfer)
        proxy_srv, proxy_port = self._start_proxy(up_port, max_body_bytes=4096)
        auth_h = {"x-api-key": "sec-token-123"}
        try:
            # S5: /health 穿透 200 & 503
            st, _, obj = _http_json(proxy_port, "GET", "/health")
            self.assertEqual(st, 200)
            state["health_ok"] = False
            st, _, obj = _http_json(proxy_port, "GET", "/health")
            self.assertEqual(st, 503)
            state["health_ok"] = True

            # S10: 鉴权透传（无凭据返 401）
            st, _, _ = _http_json(proxy_port, "GET", "/v1/models")
            self.assertEqual(st, 401)

            # S6: /v1/models 注入真实容量元数据
            st, _, obj = _http_json(proxy_port, "GET", "/v1/models", headers=auth_h)
            self.assertEqual(st, 200)
            m0 = obj["data"][0]
            self.assertEqual(m0["context_length"], 262144)
            self.assertEqual(m0["max_context"], 262144)
            self.assertEqual(m0["max_model_len"], 262144)
            self.assertEqual(m0["x_engine"], "ninfer-all")
            self.assertEqual(m0["x_vision_budget"], "2GiB")

            # S2 + S14: 无损协议清洗 + [1m] 剥离 + messages 字节级零改动
            orig_messages = [
                {"role": "user", "content": [{"type": "text", "text": "hello"}, {"type": "image", "source": {"type": "base64", "data": "AAAA"}}]},
                {"role": "assistant", "content": [{"type": "thinking", "thinking": "chain1"}, {"type": "text", "text": "hi"}]},
                {"role": "user", "content": "next"},
            ]
            state["calls"].clear()
            state["mode"] = "ok"
            st, _, obj = _http_json(
                proxy_port,
                "POST",
                "/v1/messages",
                body={
                    "model": "qwen4-35b-a3b-uncensored[1m]",
                    "messages": orig_messages,
                    "tools": [{"name": "bash", "defer_loading": True}],
                    "thinking": {"type": "enabled", "budget_tokens": 1024},
                    "output_config": {"effort": "high"},
                },
                headers=auth_h,
            )
            self.assertEqual(st, 200)
            forwarded = state["calls"][-1][1]
            self.assertEqual(forwarded["model"], "qwen4-35b-a3b-uncensored")
            self.assertNotIn("defer_loading", forwarded["tools"][0])
            self.assertNotIn("output_config", forwarded)
            self.assertEqual(forwarded["messages"], orig_messages)

            # 别名自动映射回上游 model_id
            state["calls"].clear()
            st, _, _ = _http_json(
                proxy_port,
                "POST",
                "/v1/messages",
                body={"model": "qwen4-35b-a3b-uncensored-256k", "messages": [{"role": "user", "content": "hi"}]},
                headers=auth_h,
            )
            self.assertEqual(st, 200)
            self.assertEqual(state["calls"][-1][1]["model"], "qwen4-35b-a3b-uncensored")

            # S1 + S4 + S10: ninfer-all 超限报错归一化 + 单次重试封顶 + 脱敏不漏 Bearer 令牌
            state["calls"].clear()
            state["mode"] = "max_ctx_always"
            st, _, obj = _http_json(
                proxy_port,
                "POST",
                "/v1/messages",
                body={
                    "model": "qwen4-35b-a3b-uncensored",
                    "messages": [
                        {"role": "assistant", "content": [{"type": "thinking", "thinking": "old"}, {"type": "text", "text": "a"}]},
                        {"role": "assistant", "content": [{"type": "thinking", "thinking": "new"}, {"type": "text", "text": "b"}]},
                    ],
                },
                headers=auth_h,
            )
            self.assertEqual(st, 400)
            self.assertEqual(len(state["calls"]), 2)  # 首次 + 最多 1 次兜底重试
            self.assertEqual(obj["type"], "error")
            self.assertEqual(obj["error"]["type"], "invalid_request_error")
            self.assertIn("prompt is too long", obj["error"]["message"].lower())
            self.assertIn("maximum context length", obj["error"]["message"].lower())
            self.assertIn("262144", obj["error"]["message"])
            self.assertNotIn("sec-token-123", obj["error"]["message"])

            # S1b: OpenAI 路径映射为 context_length_exceeded
            state["calls"].clear()
            st, _, obj = _http_json(
                proxy_port,
                "POST",
                "/v1/chat/completions",
                body={"model": "qwen4-35b-a3b-uncensored[1m]", "messages": [{"role": "user", "content": "hi"}]},
                headers=auth_h,
            )
            self.assertEqual(st, 400)
            self.assertEqual(obj["error"]["code"], "context_length_exceeded")

            # S3: 视觉预算超限剥离早期图片后重试成功（保留最后一张）
            state["calls"].clear()
            state["mode"] = "vision_recover"
            st, _, obj = _http_json(
                proxy_port,
                "POST",
                "/v1/messages",
                body={
                    "model": "qwen4-35b-a3b-uncensored",
                    "messages": [
                        {"role": "user", "content": [{"type": "tool_result", "content": [{"type": "image", "source": {"type": "base64", "data": "OLDIMG"}}]}]},
                        {"role": "user", "content": [{"type": "image", "source": {"type": "base64", "data": "NEWIMG"}}]},
                    ],
                },
                headers=auth_h,
            )
            self.assertEqual(st, 200)
            self.assertEqual(len(state["calls"]), 2)
            self.assertEqual(obj["remaining_images"], 1)
            self.assertIn("早期历史截图已自动省略", json.dumps(state["calls"][1][1], ensure_ascii=False))

            # S3b: 上下文超限剥离早期 thinking 重试成功
            state["calls"].clear()
            state["mode"] = "thinking_recover"
            st, _, obj = _http_json(
                proxy_port,
                "POST",
                "/v1/messages",
                body={
                    "model": "qwen4-35b-a3b-uncensored",
                    "messages": [
                        {"role": "assistant", "content": [{"type": "thinking", "thinking": "old_chain"}, {"type": "text", "text": "r1"}]},
                        {"role": "user", "content": "q2"},
                        {"role": "assistant", "content": [{"type": "thinking", "thinking": "latest_chain"}, {"type": "text", "text": "r2"}]},
                    ],
                },
                headers=auth_h,
            )
            self.assertEqual(st, 200)
            self.assertEqual(len(state["calls"]), 2)
            self.assertEqual(obj["remaining_thinking"], 1)

            # S12: 普通非超限 400 原样透传、不重试
            state["calls"].clear()
            state["mode"] = "plain_400"
            st, _, obj = _http_json(
                proxy_port,
                "POST",
                "/v1/messages",
                body={"model": "qwen4-35b-a3b-uncensored", "messages": [{"role": "user", "content": "hi"}]},
                headers=auth_h,
            )
            self.assertEqual(st, 400)
            self.assertEqual(len(state["calls"]), 1)
            self.assertEqual(obj["error"]["message"], "temperature must be between 0 and 2")

            # S12b: 上游返回 HTML 502 不崩且安全返回 JSON 502
            state["mode"] = "html_502"
            st, _, obj = _http_json(
                proxy_port,
                "POST",
                "/v1/messages",
                body={"model": "qwen4-35b-a3b-uncensored", "messages": [{"role": "user", "content": "hi"}]},
                headers=auth_h,
            )
            self.assertEqual(st, 502)
            self.assertEqual(obj["type"], "error")

            # S8: chunked 合法请求与超上限 413 熔断 + SSE 透传
            state["mode"] = "ok"
            st, obj = _send_chunked_raw(
                proxy_port,
                "/v1/messages",
                ['{"model":"qwen4-35b-a3b-uncensored",', '"messages":[{"role":"user","content":"chunked"}]}'],
                headers=auth_h,
            )
            self.assertEqual(st, 200)
            self.assertEqual(obj["id"], "msg_ok")

            st, obj = _send_chunked_raw(
                proxy_port,
                "/v1/messages",
                ["A" * 3000, "B" * 3000],  # 6000 > max_body_bytes(4096)
                headers=auth_h,
            )
            self.assertEqual(st, 413)

            state["mode"] = "sse"
            st, hdrs, raw_text = _http_json(
                proxy_port,
                "POST",
                "/v1/messages",
                body={"model": "qwen4-35b-a3b-uncensored", "stream": True, "messages": [{"role": "user", "content": "hi"}]},
                headers=auth_h,
            )
            self.assertEqual(st, 200)
            self.assertIn("message_start", raw_text)
            self.assertIn("message_stop", raw_text)
        finally:
            _stop_server(proxy_srv)
            _stop_server(up_srv)


class TestGatewayAffinityAndCapacity(unittest.TestCase):
    """覆盖 S6、S7、S8、S9、S10、S14：统一网关亲和、容量避坑、别名聚合与 chunked。"""

    def _make_node(self, node_name, model_id, max_ctx, context_key="context_length"):
        hits = []

        class NodeHandler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt, *args):
                return

            def do_GET(self):
                if self.path == "/health":
                    raw = b'{"ok":true}'
                elif self.path == "/v1/models":
                    raw = json.dumps(
                        {"object": "list", "data": [{"id": model_id, "object": "model", context_key: max_ctx}]}
                    ).encode("utf-8")
                else:
                    raw = b'{"error":"not found"}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(raw)

            def do_POST(self):
                cl = int(self.headers.get("Content-Length") or "0")
                raw = self.rfile.read(cl) if cl > 0 else b"{}"
                hits.append(raw)
                out = json.dumps({"node": node_name, "bytes": len(raw)}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(out)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(out)

        srv, port = _start_mock_upstream(NodeHandler)
        return srv, port, hits

    def test_llama_live_context_through_proxy_gateway_and_capacity(self):
        self._check_llama_capacity(("max_model_len", 4096), ("context_length", 32768))

    def test_llama_native_context_through_proxy_gateway_and_capacity(self):
        self._check_llama_capacity(("meta", {"n_ctx": 4096, "n_ctx_train": 131072}),
                                   ("meta", {"n_ctx": 16384, "n_ctx_train": 131072}))

    def _check_llama_capacity(self, small, large):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        spec = {"engine": "llama.cpp", "model_id": "test-gguf", "max_context": 131072,
                "engine_args": {"ctx_size": 65536, "parallel": 4}}
        spec_path = Path(tmp.name) / "deploy-spec.json"
        spec_path.write_text(json.dumps(spec), encoding="utf-8")
        routes = []
        for slot, (key, limit) in enumerate((small, large), 1):
            node, port, _ = self._make_node(str(slot), spec["model_id"], limit, key)
            self.addCleanup(_stop_server, node)
            proxy = cp_mod.CompatProxyServer(
                ("127.0.0.1", _free_port()), upstream_host="127.0.0.1", upstream_port=port,
                spec_path=str(spec_path),
            )
            threading.Thread(target=proxy.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
            self.addCleanup(_stop_server, proxy)
            routes.append({"slot_id": slot, "engine": "llama.cpp", "model_id": spec["model_id"],
                           "internal_port": proxy.server_address[1], "max_context": 16384,
                           "aliases": [f"slot-{slot}", "shared"]})

        gw = gw_mod.UnifiedModelGateway(lambda: routes, port=_free_port(), api_token="gw-tok")
        ok, err = gw.start()
        self.assertTrue(ok, err)
        self.addCleanup(gw.stop)
        # 首次请求可以直接推理，不能依赖客户端预先列模型。
        for i in range(4):
            st, _, reply = _http_json(
                gw.port, "POST", "/v1/chat/completions",
                body={"model": "test-gguf", "messages": [{"role": "user", "content": "x" * 24000}]},
                headers={"Authorization": "Bearer gw-tok", "X-Session-Id": f"request-{i}"},
            )
            self.assertEqual(st, 200, reply)
            self.assertEqual(reply["node"], "2")
        st, _, payload = _http_json(gw.port, "GET", "/v1/models", headers={"x-api-key": "gw-tok"})
        self.assertEqual(st, 200)
        models = {m["id"]: m for m in payload["data"]}
        for mid, low, high in (("test-gguf", 4096, 16384), ("shared", 4096, 16384),
                               ("slot-1", 4096, 4096), ("slot-2", 16384, 16384)):
            for field in ("context_length", "max_context", "x_min_context"):
                self.assertEqual(models[mid][field], low)
            self.assertEqual(models[mid]["x_max_context"], high)
        self.assertEqual(models["test-gguf"]["max_model_len"], 4096)
        if small[0] == "meta":
            self.assertEqual(models["test-gguf"]["meta"], small[1])
        with patch.object(gw, "_fetch_backend_models", return_value=[{"max_model_len": 8192}]) as fetch:
            for estimate in (8000, 20000):
                chosen, _, _ = gw.select_route_with_meta("shared", estimated_tokens=estimate)
                self.assertEqual(chosen["slot_id"], 2)
            fetch.assert_not_called()
            routes[0]["run_id"] = "new-run"
            chosen, _, _ = gw.select_route_with_meta("slot-1", estimated_tokens=2000)
            self.assertEqual(chosen["max_context"], 8192)
            fetch.assert_called_once()

    def test_llama_failed_probe_cannot_erase_newer_limit(self):
        routes = [{"slot_id": i, "model_id": "test-gguf", "engine": "llama.cpp",
                   "internal_port": 18100 + i, "max_context": 16384} for i in (1, 2)]
        gw = gw_mod.UnifiedModelGateway(lambda: routes)
        started, release = threading.Event(), threading.Event()

        def slow_failure(*args, **kwargs):
            started.set()
            self.assertTrue(release.wait(timeout=5))
            return []

        first, second = gw.get_routes()
        with patch.object(gw, "_fetch_backend_models", side_effect=slow_failure) as fetch, ThreadPoolExecutor(1) as pool:
            pending = pool.submit(gw._llama_route_context, first)
            try:
                self.assertTrue(started.wait(timeout=5))
                self.assertEqual(gw._llama_route_context(first, [{"meta": {"n_ctx": 4096}}]), 4096)
                self.assertEqual(gw._llama_route_context(second, [{"meta": {"n_ctx": 16384}}]), 16384)
            finally:
                release.set()
            self.assertEqual(pending.result(timeout=5), 4096)
            for _ in range(6):
                chosen, _, _ = gw.select_route_with_meta("test-gguf", estimated_tokens=8000)
                self.assertEqual(chosen["slot_id"], 2)
            fetch.assert_called_once()

    def test_llama_stale_models_listing_cannot_replace_new_deployment(self):
        routes = [{"slot_id": i, "run_id": "old", "model_id": "test-gguf", "engine": "llama.cpp",
                   "internal_port": 18100 + i, "max_context": 16384} for i in (1, 2)]
        gw = gw_mod.UnifiedModelGateway(lambda: routes, port=_free_port(), api_token="gw-tok")
        ok, err = gw.start()
        self.assertTrue(ok, err)
        self.addCleanup(gw.stop)
        started, release = threading.Event(), threading.Event()

        def fetch(route, **kwargs):
            if route["slot_id"] == 1:
                started.set()
                self.assertTrue(release.wait(timeout=5))
                return [{"id": "test-gguf"}]  # 旧部署仅返回健康探测合成条目
            return [{"id": "test-gguf", "meta": {"n_ctx": 16384}}]

        with patch.object(gw, "_fetch_backend_models", side_effect=fetch) as probe, ThreadPoolExecutor(1) as pool:
            pending = pool.submit(_http_json, gw.port, "GET", "/v1/models", headers={"x-api-key": "gw-tok"})
            try:
                self.assertTrue(started.wait(timeout=5))
                routes[0]["run_id"] = "new"
                new_route = gw.get_routes()[0]
                self.assertEqual(gw._llama_route_context(new_route, [{"meta": {"n_ctx": 4096}}]), 4096)
            finally:
                release.set()
            self.assertEqual(pending.result(timeout=5)[0], 200)
            self.assertEqual(gw._llama_route_context(new_route), 4096)
            for _ in range(4):
                chosen, _, _ = gw.select_route_with_meta("test-gguf", estimated_tokens=8000)
                self.assertEqual(chosen["slot_id"], 2)
            self.assertEqual(probe.call_count, 2)

    def test_llama_native_context_validation_and_cold_probe_retry(self):
        route = {"slot_id": 1, "engine": "llama.cpp", "max_context": 16384}
        spec = {"engine": "llama.cpp", "engine_args": {"ctx_size": 65536, "parallel": 4}}
        gw = gw_mod.UnifiedModelGateway(lambda: [])
        for invalid in (None, "1024", 0, -1, True, 1024.0):
            item = {"meta": {"n_ctx_train": 1024, "n_ctx": invalid}}
            enriched = cp_mod.enrich_models_payload({"data": [item]}, spec)["data"][0]
            self.assertEqual(enriched["context_length"], 16384)
            self.assertEqual(gw._llama_route_context(route, [item]), 16384)
        raw = {"meta": {"n_ctx": 8192, "n_ctx_train": 1024}, "max_model_len": 4096}
        self.assertEqual(cp_mod.enrich_models_payload({"data": [raw]}, spec)["data"][0]["context_length"], 4096)
        self.assertEqual(gw._llama_route_context(route, [raw]), 4096)

        route["run_id"] = "cold"
        with patch.object(gw, "_fetch_backend_models", side_effect=[[], [{"meta": {"n_ctx": 4096}}]]) as fetch:
            with patch.object(gw_mod.time, "monotonic", return_value=100):
                self.assertEqual(gw._llama_route_context(route), 16384)
            with patch.object(gw_mod.time, "monotonic", return_value=105):
                self.assertEqual(gw._llama_route_context(route), 4096)
            self.assertEqual(fetch.call_count, 2)

    def test_s6_s7_s8_s9_s10_s14_gateway_routing(self):
        srv_g4, port_g4, _ = self._make_node("g4-512k", "qwen4-35b-a3b-uncensored", 524288)
        srv_a100, port_a100, _ = self._make_node("a100-256k", "qwen4-35b-a3b-uncensored", 262144)
        routes_ref = [
            {
                "slot_id": 1,
                "session": "g4-ninfer",
                "gpu": "g4",
                "model_id": "qwen4-35b-a3b-uncensored",
                "model_name": "Qwen4 G4",
                "aliases": ["qwen4-35b-a3b-uncensored-512k"],
                "max_context": 524288,
                "engine": "ninfer",
                "internal_port": port_g4,
                "state": "online",
            },
            {
                "slot_id": 2,
                "session": "a100-ninfer",
                "gpu": "a100",
                "model_id": "qwen4-35b-a3b-uncensored",
                "model_name": "Qwen4 A100",
                "aliases": ["qwen4-35b-a3b-uncensored-256k"],
                "max_context": 262144,
                "engine": "ninfer-all",
                "internal_port": port_a100,
                "state": "online",
            },
        ]
        gw_port = _free_port()
        gw = gw_mod.UnifiedModelGateway(lambda: list(routes_ref), bind_host="127.0.0.1", port=gw_port, api_token="gw-tok")
        ok, err = gw.start()
        self.assertTrue(ok, err)
        try:
            # S10: 未鉴权 401，x-api-key 放行
            st, _, _ = _http_json(gw_port, "GET", "/v1/models")
            self.assertEqual(st, 401)
            st, _, models_resp = _http_json(gw_port, "GET", "/v1/models", headers={"x-api-key": "gw-tok"})
            self.assertEqual(st, 200)
            by_id = {m["id"]: m for m in models_resp["data"]}
            # S6: 主条目暴露安全最小公共值 + 独立别名暴露真实容量
            self.assertEqual(by_id["qwen4-35b-a3b-uncensored"]["context_length"], 262144)
            self.assertEqual(by_id["qwen4-35b-a3b-uncensored"]["x_min_context"], 262144)
            self.assertEqual(by_id["qwen4-35b-a3b-uncensored"]["x_max_context"], 524288)
            self.assertEqual(by_id["qwen4-35b-a3b-uncensored-512k"]["context_length"], 524288)
            self.assertEqual(by_id["qwen4-35b-a3b-uncensored-256k"]["context_length"], 262144)

            # S7: 同会话连续 10 次请求固定命中同一槽位（保 prefix_reuse）
            auth = {"Authorization": "Bearer gw-tok", "X-Session-Id": "sess-alpha"}
            seen_nodes = set()
            for i in range(10):
                st, _, resp = _http_json(
                    gw_port,
                    "POST",
                    "/v1/messages",
                    body={"model": "qwen4-35b-a3b-uncensored", "messages": [{"role": "user", "content": f"turn {i}"}]},
                    headers=auth,
                )
                self.assertEqual(st, 200)
                seen_nodes.add(resp["node"])
            self.assertEqual(len(seen_nodes), 1)

            # S7b: 估算 > 256K 的长请求自动避开 A100，精准命中 G4 (512K)
            big_text = "x" * (280000 * 3)  # ~280K tokens
            st, _, resp = _http_json(
                gw_port,
                "POST",
                "/v1/messages",
                body={"model": "qwen4-35b-a3b-uncensored", "messages": [{"role": "user", "content": big_text}]},
                headers={"Authorization": "Bearer gw-tok", "X-Session-Id": "sess-big"},
            )
            self.assertEqual(st, 200)
            self.assertEqual(resp["node"], "g4-512k")

            # S14: 带 [1m] 后缀的模型名可正常路由
            st, _, resp = _http_json(
                gw_port,
                "POST",
                "/v1/messages",
                body={"model": "qwen4-35b-a3b-uncensored[1m]", "messages": [{"role": "user", "content": "hi"}]},
                headers={"Authorization": "Bearer gw-tok"},
            )
            self.assertEqual(st, 200)

            # S8: 网关原生支持 Transfer-Encoding: chunked
            st, resp = _send_chunked_raw(
                gw_port,
                "/v1/messages",
                ['{"model":"qwen4-35b-a3b-uncensored-256k",', '"messages":[{"role":"user","content":"ok"}]}'],
                headers={"x-api-key": "gw-tok"},
            )
            self.assertEqual(st, 200)
            self.assertEqual(resp["node"], "a100-256k")

            # S9: 亲和槽位下线后平滑漂移至剩余在线槽位
            pinned = next(iter(seen_nodes))
            for r in routes_ref:
                if (pinned == "g4-512k" and r["slot_id"] == 1) or (pinned == "a100-256k" and r["slot_id"] == 2):
                    r["state"] = "deploying"
            st, _, resp = _http_json(
                gw_port,
                "POST",
                "/v1/messages",
                body={"model": "qwen4-35b-a3b-uncensored", "messages": [{"role": "user", "content": "after drop"}]},
                headers=auth,
            )
            self.assertEqual(st, 200)
            self.assertNotEqual(resp["node"], pinned)
        finally:
            gw.stop()
            _stop_server(srv_g4)
            _stop_server(srv_a100)


class TestCatalogRenderAndSupervise(unittest.TestCase):
    """覆盖 S5、S11、S13：模型目录白名单、引擎配置渲染与双进程守护。"""

    def test_llama_drive_archives_classified_as_runtime(self):
        names = ["llama-server-ubuntu-x64-cuda.tar.gz", "llama-server-ubuntu-x64-cuda-sm120.tar.gz",
                 "llama-server-ubuntu-x64-cu13-sm120.tar.gz"]
        listing = json.dumps([{"Name": name, "Size": 4096} for name in names + ["test.gguf"]])
        with tempfile.TemporaryDirectory() as td:
            conf = Path(td) / "credentials" / "rclone.conf"
            conf.parent.mkdir()
            conf.write_text("[gdrive]\n", encoding="utf-8")
            with patch.object(mc_mod, "DRIVE_INDEX_CACHE", dict(mc_mod.DRIVE_INDEX_CACHE)), \
                 patch.object(mc_mod.shutil, "which", return_value="fake"), \
                 patch.object(mc_mod, "probe_drive_quota", return_value={"known": False}), \
                 patch.object(mc_mod.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, listing)):
                scan = mc_mod._execute_drive_scan_sync(Path(td), force=True)
            kinds = {entry["name"]: entry["kind"] for entry in scan["files"]}
            self.assertEqual(kinds, {**dict.fromkeys(names, "runtime"), "test.gguf": "weight"})

    def test_llama_throughput_round_trip(self):
        args = {
            "ctx_size": 131072, "parallel": 8, "cache_type_k": "Q8_0", "cache_type_v": "q8_0",
            "batch_size": 4096, "ubatch_size": 1024,
        }
        model = mc_mod.normalize_selected_model({
            "file": "test.gguf", "size_bytes": 1024, "engine": "llama.cpp", "engine_args": args,
        }, strict=True)
        spec = mc_mod.build_deploy_spec("a100", {"selectedModel": model})
        self.assertEqual(spec["schema_version"], 1)
        self.assertEqual(spec["engine_args"], dict(args, cache_type_k="q8_0"))
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            env = {"API_TOKEN": "test-llama-key", "CONCURRENCY": "17"}
            ruc_mod.render_config(spec, root, env=env)
            path = root / "llama-server.json"
            cfg = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(cfg["flash_attn"], "on")
            self.assertEqual(cfg["cache_reuse"], 256)
            cmd, child_env = sup_mod.resolve_serve_command(td)
            for flag, value in (
                ("--parallel", "8"), ("-c", "131072"), ("-ngl", "999"), ("--flash-attn", "on"),
                ("-ctk", "q8_0"), ("-ctv", "q8_0"), ("--cache-reuse", "256"), ("-b", "4096"), ("-ub", "1024"),
            ):
                self.assertEqual(cmd.count(flag), 1)
                self.assertEqual(cmd[cmd.index(flag) + 1], value)
            self.assertIn("--metrics", cmd)
            self.assertNotIn(env["API_TOKEN"], " ".join(cmd))
            self.assertEqual(child_env["LLAMA_API_KEY"], env["API_TOKEN"])

            ruc_mod.render_config(dict(spec, engine_args={"cache_reuse": 0}), root, env=env)
            cfg = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual((cfg["parallel"], cfg["flash_attn"], cfg["cache_reuse"]), (4, "auto", 0))
            with patch.dict(os.environ, {"LLAMA_ARG_CACHE_REUSE": "512"}):
                cmd, child_env = sup_mod.resolve_serve_command(td)
                self.assertNotIn("LLAMA_ARG_CACHE_REUSE", child_env)
                self.assertEqual(cmd[cmd.index("--cache-reuse") + 1], "0")
                self.assertEqual(os.environ["LLAMA_ARG_CACHE_REUSE"], "512")

            ruc_mod.render_config(dict(spec, engine_args=None), root, env=env)
            cfg = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual((cfg["parallel"], cfg["cache_reuse"], cfg["flash_attn"]), (4, 256, "auto"))
            for key in ("cache_type_k", "cache_type_v", "batch_size", "ubatch_size"):
                self.assertNotIn(key, cfg)

    def test_llama_legacy_and_handwritten_server_json(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "llama-server.json"

            def resolve(**args):
                path.write_text(json.dumps(dict(args, model_path="test.gguf")), encoding="utf-8")
                return sup_mod.resolve_serve_command(td)[0]

            legacy = resolve()
            self.assertEqual(legacy[legacy.index("--parallel") + 1], "4")
            self.assertEqual(legacy[legacy.index("--flash-attn") + 1], "auto")
            for flag in ("--cache-reuse", "-ctk", "-ctv", "-b", "-ub"):
                self.assertNotIn(flag, legacy)
            cmd = resolve(cache_type_v="q4_0")
            self.assertEqual(cmd[cmd.index("--flash-attn") + 1], "on")
            self.assertNotIn("-ctk", cmd)
            self.assertEqual(cmd[cmd.index("-ctv") + 1], "q4_0")
            for args in (
                {"cache_type_k": "--help"}, {"cache_reuse": True}, {"batch_size": "512\n"},
                {"flash_attn": "off", "cache_type_k": "q8_0"}, {"batch_size": 128, "ubatch_size": 256},
                {"parallel": 33}, {"ctx_size": "--help"}, {"ubatch_size": 4096},
            ):
                with self.subTest(args=args), self.assertRaises(ValueError):
                    resolve(**args)

    def test_llama_legacy_decimal_migration(self):
        model = {"file": "test.gguf", "size_bytes": 1024, "engine": "llama.cpp",
                 "engine_args": {"ctx_size": " 65536 ", "parallel": "08"}}
        import server as srv_mod

        self.assertFalse(mc_mod.normalize_selected_model(model, strict=False).get("engine_args"))
        self.assertFalse(srv_mod.normalize_config({"selectedModel": model})["selectedModel"].get("engine_args"))
        with tempfile.TemporaryDirectory() as td, patch.object(srv_mod, "PRIVATE_DIR", Path(td)):
            for key, config in (("top", {"selectedModel": model}), ("nested", {"machines": [{"selectedModel": model}]})):
                path = Path(td) / (key + ".json")
                path.write_text(json.dumps(config), encoding="utf-8")
                with patch.object(srv_mod, "CONFIG_FILE", path):
                    migrated = srv_mod.load_config()
                expected = {"ctx_size": 65536, "parallel": 8}
                self.assertEqual(migrated["selectedModel"]["engine_args"], expected)
                if key == "nested":
                    self.assertEqual(migrated["machines"][0]["selectedModel"]["engine_args"], expected)
        with self.assertRaises(ValueError):
            mc_mod.normalize_selected_model(model, strict=True)
        for val in (True, 4.0, "-4", "+4", "0x4", "４", "4\n", "4\t", "4\x00", "33", "9" * 5000):
            args = {"parallel": val, "ctx_size": "1024", "batch_size": "4096", "cache_reuse": "0"}
            with self.subTest(value=val):
                self.assertEqual(mc_mod._sanitize_engine_args(
                    args, strict=False, engine="llama.cpp", migrate_legacy_llama_strings=True,
                ), {})

    def test_llama_per_slot_limits(self):
        for args, expected in (
            ({"ctx_size": 32768, "parallel": 16}, 2048),
            ({"parallel": 4}, 16384),
            ({"ctx_size": 32768, "parallel": 6}, 5461),
            ({"ctx_size": 131072}, 32768),
        ):
            spec = {"engine": "llama.cpp", "max_context": 131072, "engine_args": args}
            with self.subTest(args=args):
                self.assertEqual(mc_mod.request_context_limit(spec), expected)
                self.assertEqual(cp_mod.get_effective_max_context(spec), expected)
                data = [{"context_length": 1024}, {"max_context": 512}, {}, {"context_length": True},
                        {"context_length": 131072}, {"max_model_len": 256, "max_context": 512}]
                enriched = cp_mod.enrich_models_payload({"data": data}, spec)
                for entry, limit in zip(enriched["data"], [1024, 512, expected, expected, expected, 256]):
                    for key in ("max_model_len", "context_length", "max_context"):
                        self.assertEqual(entry[key], limit)
                self.assertEqual(data[2], {})
        spec["engine"] = "ninfer"
        self.assertEqual(cp_mod.get_effective_max_context(spec), 131072)
        self.assertEqual(mc_mod.request_context_limit(spec), 131072)

    def test_llama_worker_reports_per_slot_after_reacquire(self):
        import importlib.util

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            path = root / "plan.json"
            model = {"engine": "llama.cpp", "max_context": 131072, "engine_args": {"parallel": 4}}
            path.write_text(json.dumps({"selectedModel": model}), encoding="utf-8")
            spec = importlib.util.spec_from_file_location("worker_test", ROOT / "scripts/ninfer/slot_worker.py")
            worker = importlib.util.module_from_spec(spec)
            modules = {"fcntl": unittest.mock.MagicMock()} if os.name != "posix" else {}
            with patch.dict(os.environ, COLAB_PRIVATE_DIR=td), patch.dict(sys.modules, modules):
                spec.loader.exec_module(worker)
                slot = worker.IndependentSlotWorker(1, path)
                self.assertEqual(slot.state["max_context"], 16384)
                slot.selected_model["engine_args"] = {"ctx_size": 32768, "parallel": 16}
                with patch.object(slot, "_sync_history"), patch.object(slot, "write_status"):
                    slot.reset_for_reacquire()
                self.assertEqual(slot.state["max_context"], 2048)

    def test_llama_argument_boundaries(self):
        def catalog(args, strict=True):
            return mc_mod._sanitize_engine_args(args, strict=strict, engine="llama.cpp")

        validate = ruc_mod._validate_llama_engine_args
        invalid = [
            [], {"kv_dtype": "bf16"}, {"cache_type_k": "int8"}, {"cache_type_v": "q8_0\n"},
            {"cache_type_k": "\tf16"}, {"cache_type_v": False}, {"flash_attn": "yes"},
            {"flash_attn": "auto\x7f"}, {"flash_attn": 1}, {"parallel\n": 4},
            {"cache_type_v": "q4_0", "flash_attn": "OFF"}, {"flash_attn": "off", "cache_type_k": "Q8_0"},
            {"batch_size": 512, "ubatch_size": 513}, {"cache_type_k": "f16;echo bad"}, {"ubatch_size": 2049},
        ]
        for key, lo, hi in (
            ("ctx_size", 2048, 262144), ("parallel", 1, 32), ("cache_reuse", 0, 65536),
            ("batch_size", 128, 16384), ("ubatch_size", 64, 8192),
        ):
            for value in (lo, hi):
                args = {key: value}
                if key == "ubatch_size" and value > 2048:
                    args["batch_size"] = value
                self.assertEqual(catalog(args), args)
                self.assertEqual(validate(args), args)
            invalid.extend({key: value} for value in (lo - 1, hi + 1, True, float(lo), str(lo), "4\n"))
        for args in invalid:
            with self.subTest(args=args):
                with self.assertRaises(ValueError):
                    catalog(args)
                with self.assertRaises(SystemExit):
                    validate(args)
        for key in ("cache_type_k", "cache_type_v"):
            for dtype in ("f16", "bf16", "q8_0", "q4_0"):
                raw = {key: dtype.upper()}
                self.assertEqual(catalog(raw), {key: dtype})
                self.assertEqual(validate(raw)[key], dtype)
                if dtype.startswith("q"):
                    self.assertEqual(validate(raw)["flash_attn"], "on")
                self.assertEqual(validate(dict(raw, flash_attn="AUTO"))["flash_attn"], "auto")
        for mode in ("on", "off", "auto"):
            raw = {"cache_type_k": "F16", "cache_type_v": "BF16", "flash_attn": mode.upper()}
            self.assertEqual(validate(raw), catalog(raw))
            self.assertEqual(catalog(raw)["flash_attn"], mode)
        self.assertEqual(catalog({"batch_size": 512, "ubatch_size": 512}), {"batch_size": 512, "ubatch_size": 512})
        self.assertEqual(catalog({"batch_size": 128, "ubatch_size": 256, "cache_type_v": "q4_0",
                                  "flash_attn": "off"}, strict=False), {"batch_size": 128, "cache_type_v": "q4_0"})
        with self.assertRaises(ValueError):
            mc_mod._sanitize_engine_args({"cache_reuse": 1}, strict=True, engine="ninfer")

    def test_s11_s13_builtin_overrides_and_render_compat(self):
        # 内置模型包含别名，且支持安全覆写 max_context 与 engine_args
        raw = {
            "id": "qwen4-35b-a3b-iq3-xxs-v3",
            "max_context": 393216,
            "engine_args": {
                "max_concurrency": 4,
                "kv_dtype": "INT8",
                "vision": False,
            },
        }
        norm = mc_mod.normalize_selected_model(raw, strict=True)
        self.assertEqual(norm["max_context"], 393216)
        self.assertIn("qwen4-35b-a3b-uncensored-256k", norm.get("aliases") or [])
        self.assertEqual(norm["engine_args"], {"max_concurrency": 4, "kv_dtype": "int8", "vision": False})

        # 非法值 Fail-Fast 拦截
        with self.assertRaises(ValueError):
            mc_mod.normalize_selected_model({"id": "qwen4-35b-a3b-allowa4", "engine_args": {"kv_dtype": "fp4\nmalicious"}}, strict=True)
        with self.assertRaises(ValueError):
            mc_mod.normalize_selected_model({"id": "qwen4-35b-a3b-allowa4", "engine_args": {"max_concurrency": True}}, strict=True)
        # ninfer-all 严禁误选 fp8（Ampere 等硬件不支持原生 fp8 KV，易引发乱码崩坏）；非严格模式自动丢弃，ninfer 仍允许 fp8
        with self.assertRaises(ValueError):
            mc_mod.normalize_selected_model({"id": "qwen4-35b-a3b-iq3-xxs-v3", "engine_args": {"kv_dtype": "fp8"}}, strict=True)
        norm_drop_fp8 = mc_mod.normalize_selected_model({"id": "qwen4-35b-a3b-iq3-xxs-v3", "engine_args": {"kv_dtype": "fp8"}}, strict=False)
        self.assertNotIn("kv_dtype", norm_drop_fp8.get("engine_args") or {})
        norm_ninfer_fp8 = mc_mod.normalize_selected_model({"id": "qwen4-35b-a3b-allowa4", "engine_args": {"kv_dtype": "fp8"}}, strict=True)
        self.assertEqual(norm_ninfer_fp8["engine_args"]["kv_dtype"], "fp8")

        spec = mc_mod.build_deploy_spec("a100", {"selectedModel": norm})
        self.assertEqual(spec["schema_version"], 1)
        self.assertEqual(spec["max_context"], 393216)
        self.assertEqual(spec["engine_args"]["kv_dtype"], "int8")
        self.assertIn("qwen4-35b-a3b-uncensored-256k", spec["aliases"])

        with tempfile.TemporaryDirectory() as td:
            out_dir = Path(td)
            # render_unified_config 同样拦截 ninfer-all 的 fp8（含 engine_args 与 KV_DTYPE 环境变量）
            with self.assertRaises(SystemExit):
                ruc_mod.render_config(dict(spec, engine_args={"kv_dtype": "fp8"}), out_dir, env={"API_TOKEN": "tok-1"})
            with self.assertRaises(SystemExit):
                ruc_mod.render_config(dict(spec, engine_args={}), out_dir, env={"API_TOKEN": "tok-1", "KV_DTYPE": "fp8"})
            # 未启 compat_proxy 时保持 18080；启用 compat_proxy 时切 18081 而 frpc 仍为 18080
            env = {"API_TOKEN": "tok-1", "VPS_HOST": "vps.example.com", "FRP_TOKEN": "frp-1", "FRP_LB_GROUP": "ninfer-256k"}
            ruc_mod.render_config(spec, out_dir, env=env)
            ini_default = (out_dir / "ninfer-a100.ini").read_text(encoding="utf-8")
            self.assertIn("port = 18080", ini_default)
            self.assertIn("max-context = 393216", ini_default)
            self.assertIn("max-concurrency = 4", ini_default)
            self.assertIn("kv-dtype = int8", ini_default)
            self.assertIn("vision = false", ini_default)
            frpc_txt = (out_dir / "frpc.toml").read_text(encoding="utf-8")
            self.assertIn('loadBalancer.group = "ninfer-256k"', frpc_txt)
            self.assertIn("localPort = 18080", frpc_txt)

            spec_proxy = dict(spec, compat_proxy=True, upstream_port=18081)
            ruc_mod.render_config(spec_proxy, out_dir, env=env)
            ini_proxy = (out_dir / "ninfer-a100.ini").read_text(encoding="utf-8")
            self.assertIn("port = 18081", ini_proxy)

            # S5: supervise.py 对 LLM 与 sd.cpp（compat_proxy=True）返回代理启动命令，vllm-omni 仍返回 None
            (out_dir / "compat_proxy.py").write_text("# stub\n", encoding="utf-8")
            (out_dir / "deploy-spec.json").write_text(json.dumps(spec_proxy), encoding="utf-8")
            proxy_cmd, _ = sup_mod.resolve_compat_proxy_command(str(out_dir))
            self.assertIsNotNone(proxy_cmd)
            self.assertIn("18081", proxy_cmd)

            (out_dir / "deploy-spec.json").write_text(json.dumps({"engine": "sd.cpp", "compat_proxy": True}), encoding="utf-8")
            sd_proxy_cmd, _ = sup_mod.resolve_compat_proxy_command(str(out_dir))
            self.assertIsNotNone(sd_proxy_cmd)
            self.assertIn("18081", sd_proxy_cmd)

            (out_dir / "deploy-spec.json").write_text(json.dumps({"engine": "vllm-omni", "compat_proxy": True}), encoding="utf-8")
            self.assertIsNone(sup_mod.resolve_compat_proxy_command(str(out_dir)))

            # P2 #1: 跨引擎 engine_args 提早在 normalize_selected_model(strict=True) 拦截
            with self.assertRaises(ValueError):
                mc_mod.normalize_selected_model(
                    {"id": "qwen4-35b-a3b-iq3-xxs-v3", "engine_args": {"vision_memory_budget": "4GiB"}},
                    strict=True,
                )

            # P2 #5: render_unified_config 对非法注入 Fail-Fast 退出
            bad_spec = dict(spec, engine_args={"kv_dtype": "bf16\nbad=1"})
            with self.assertRaises(SystemExit):
                ruc_mod.render_config(bad_spec, out_dir, env=env)


class TestSecurityTimeoutAndEdgeBoundaries(unittest.TestCase):
    """补齐 P1/P2 审查专项边界：客户端读超时 408、非法 chunk 400、多行 base64 脱敏、网关 chunked 413/400 与上游断流 502。"""

    def test_compat_proxy_timeout_bad_chunk_eof_and_multiline_base64_redact(self):
        # 多行折行 base64 与 x-api-key 脱敏
        multiline_b64 = ("A" * 76 + "\n") * 3 + "AAAA=="
        redacted = cp_mod.redact_sensitive(f"x-api-key: sk-secret-999 data={multiline_b64}")
        self.assertNotIn("sk-secret-999", redacted)
        self.assertNotIn("A" * 40, redacted)
        self.assertIn("[REDACTED_BASE64]", redacted)

        # 上游直接关闭连接模拟断流 EOF
        class DropHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return

            def do_POST(self):
                self.connection.close()

        up_srv, up_port = _start_mock_upstream(DropHandler)
        proxy_port = _free_port()
        proxy_srv = cp_mod.CompatProxyServer(
            ("127.0.0.1", proxy_port),
            upstream_host="127.0.0.1",
            upstream_port=up_port,
            spec_path="",
            client_read_timeout_sec=0.35,
        )
        t = threading.Thread(target=proxy_srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        t.start()
        try:
            # 上游断流 EOF -> 安全返回 502
            st, _, obj = _http_json(
                proxy_port,
                "POST",
                "/v1/messages",
                body={"model": "demo", "messages": [{"role": "user", "content": "hi"}]},
            )
            self.assertEqual(st, 502)
            self.assertEqual(obj["type"], "error")

            # 非标十六进制 chunk size (0x10) -> 400
            with socket.create_connection(("127.0.0.1", proxy_port), timeout=5) as sock:
                sock.sendall(
                    b"POST /v1/messages HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0x10\r\nabc\r\n0\r\n\r\n"
                )
                resp = sock.recv(4096).decode("utf-8", errors="replace")
            self.assertIn("400", resp.splitlines()[0])

            # 半开 chunked 超时 -> 408
            with socket.create_connection(("127.0.0.1", proxy_port), timeout=5) as sock:
                sock.sendall(
                    b"POST /v1/messages HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n10\r\npart"
                )
                resp = sock.recv(4096).decode("utf-8", errors="replace")
            self.assertIn("408", resp.splitlines()[0])

            # Content-Length 截断 EOF -> 400
            with socket.create_connection(("127.0.0.1", proxy_port), timeout=5) as sock:
                sock.sendall(
                    b"POST /v1/messages HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 100\r\nConnection: close\r\n\r\nshort"
                )
                sock.shutdown(socket.SHUT_WR)
                resp = sock.recv(4096).decode("utf-8", errors="replace")
            self.assertIn("400", resp.splitlines()[0])
        finally:
            _stop_server(proxy_srv)
            _stop_server(up_srv)

    def test_gateway_chunked_413_and_invalid_chunk_400(self):
        # 直接校验 gateway.read_chunked_body 严格 413 与非法 chunk 400
        import io

        body, err, status = gw_mod.read_chunked_body(io.BytesIO(b"10\r\n" + b"a" * 16 + b"\r\n0\r\n\r\n"), max_bytes=10)
        self.assertIsNone(body)
        self.assertEqual(status, 413)

        body2, err2, status2 = gw_mod.read_chunked_body(io.BytesIO(b"0x10\r\nabc\r\n0\r\n\r\n"), max_bytes=1024)
        self.assertIsNone(body2)
        self.assertEqual(status2, 400)

    def test_ocr_fixes_count_tokens_no_retry_and_204_no_chunked(self):
        """OCR #1 & #3 回归：/v1/messages/count_tokens 400 绝不裁剪重试；204 No Content 严禁加 chunked 头和 body。"""
        calls = []

        class UpstreamHandler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt, *args):
                return

            def do_POST(self):
                cl = int(self.headers.get("Content-Length") or "0")
                raw = self.rfile.read(cl) if cl > 0 else b"{}"
                calls.append((self.path, json.loads(raw.decode("utf-8"))))
                err = json.dumps({"error": {"message": "prepared prompt exceeds Engine max_context 262144"}}).encode("utf-8")
                self.send_response(400)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(err)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(err)

            def do_DELETE(self):
                self.send_response(204)
                self.send_header("Connection", "close")
                self.end_headers()

        up_srv, up_port = _start_mock_upstream(UpstreamHandler)
        proxy_port = _free_port()
        proxy_srv = cp_mod.CompatProxyServer(
            ("127.0.0.1", proxy_port),
            upstream_host="127.0.0.1",
            upstream_port=up_port,
            spec_path="",
        )
        t = threading.Thread(target=proxy_srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        t.start()
        try:
            # #1: count_tokens 即使带历史 thinking 与图片，也只发 1 次绝不静默降载重试
            st, _, obj = _http_json(
                proxy_port,
                "POST",
                "/v1/messages/count_tokens",
                body={
                    "model": "qwen4-35b-a3b-uncensored[1m]",
                    "messages": [
                        {"role": "assistant", "content": [{"type": "thinking", "thinking": "old"}, {"type": "text", "text": "a"}]},
                        {"role": "assistant", "content": [{"type": "thinking", "thinking": "new"}, {"type": "text", "text": "b"}]},
                    ],
                },
            )
            self.assertEqual(st, 400)
            self.assertEqual(len(calls), 1)
            self.assertEqual(calls[0][1]["model"], "qwen4-35b-a3b-uncensored")
            self.assertIn("maximum context length", obj["error"]["message"].lower())

            # #3: DELETE 返回 204 无 Content-Length 时不得出现 Transfer-Encoding: chunked 或 0\r\n\r\n
            with socket.create_connection(("127.0.0.1", proxy_port), timeout=5) as sock:
                sock.sendall(b"DELETE /v1/videos/vid_1 HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
                raw_resp = b""
                while True:
                    chunk = sock.recv(4096)
                    if not chunk:
                        break
                    raw_resp += chunk
            head, _, body = raw_resp.partition(b"\r\n\r\n")
            self.assertIn(b"204", head.splitlines()[0])
            self.assertNotIn(b"transfer-encoding", head.lower())
            self.assertEqual(body, b"")
        finally:
            _stop_server(proxy_srv)
            _stop_server(up_srv)

    def test_ocr_fixes_gateway_model_rewrite_and_catalog_bool_and_deploy_early_stop(self):
        """OCR #2/#4/#5/#6 回归：网关转发改写 [1m]/别名、非内置 bool max_context 拒收、早停监控 compat_proxy、前端 GGUF 默认 32K。"""
        # #4: gateway.rewrite_json_model_for_route 仅改写顶层 model 不碰 messages
        route = {"model_id": "qwen4-35b-a3b-uncensored", "aliases": ["qwen4-35b-a3b-uncensored-512k"]}
        msgs = [{"role": "user", "content": "keep exact prefix"}]
        raw_1m = json.dumps({"model": "qwen4-35b-a3b-uncensored[1m]", "messages": msgs}).encode("utf-8")
        rewritten_1m = json.loads(
            gw_mod.rewrite_json_model_for_route("application/json", raw_1m, "qwen4-35b-a3b-uncensored[1m]", route).decode("utf-8")
        )
        self.assertEqual(rewritten_1m["model"], "qwen4-35b-a3b-uncensored")
        self.assertEqual(rewritten_1m["messages"], msgs)

        raw_alias = json.dumps({"model": "qwen4-35b-a3b-uncensored-512k", "messages": msgs}).encode("utf-8")
        rewritten_alias = json.loads(
            gw_mod.rewrite_json_model_for_route("application/json", raw_alias, "qwen4-35b-a3b-uncensored-512k", route).decode("utf-8")
        )
        self.assertEqual(rewritten_alias["model"], "qwen4-35b-a3b-uncensored")

        # #5: 非内置模型 max_context 传入 bool 严格报错
        with self.assertRaises(ValueError):
            mc_mod.normalize_selected_model(
                {
                    "name": "custom.gguf",
                    "file": "custom.gguf",
                    "max_context": True,
                    "assets": [{"role": "model", "name": "custom.gguf", "size": 1024 * 1024 * 1024}],
                },
                strict=True,
            )

        # #2: supervise.py 与 deploy-unified.sh 同步纳入 compat_proxy.restarts 早停
        with tempfile.TemporaryDirectory() as td:
            sup_mod.write_restart_count(5, logdir=td, filename="compat_proxy.restarts")
            self.assertEqual((Path(td) / "compat_proxy.restarts").read_text(encoding="utf-8").strip(), "5")
        deploy_txt = (ROOT / "scripts" / "ninfer" / "deploy-unified.sh").read_text(encoding="utf-8")
        self.assertIn("compat_proxy.restarts", deploy_txt)
        self.assertIn("compat_proxy False|compat_proxy exited rc=", deploy_txt)

        # #6: 前端 llama.cpp 默认上下文与后端对齐为 32768
        ui_txt = (ROOT / "web" / "index.html").read_text(encoding="utf-8")
        self.assertIn('if (eng === "llama.cpp") return 32768;', ui_txt)

    def test_llama_raw_models_rejected_before_save_start_or_restart(self):
        import server as srv_mod

        with tempfile.TemporaryDirectory() as td, \
             patch.object(srv_mod, "PRIVATE_DIR", Path(td)), \
             patch.object(srv_mod, "CONFIG_FILE", Path(td) / "cfg.json"), \
             patch.object(srv_mod, "CONSOLE_AUTH_TOKEN", ""), \
             patch.object(srv_mod, "_get_drive_scan", return_value={"files": []}), \
             patch.object(srv_mod, "restart_independent_slot") as restart, \
             patch.object(srv_mod.ConsoleHandler, "log_message"):
            srv, port = _start_mock_upstream(srv_mod.ConsoleHandler)
            self.addCleanup(_stop_server, srv)
            headers = {"Origin": f"http://127.0.0.1:{port}"}
            valid = {"file": "test.gguf", "size_bytes": 1024, "engine": "llama.cpp"}
            for args in ({"parallel": "16"}, {"cache_reuse": False}, {"ubatch_size": 8192},
                         {"flash_attn": "off", "cache_type_v": "q4_0"}):
                invalid = dict(valid, engine_args=args)
                default = {"accountId": "default", "selectedModel": invalid}
                second = {"accountId": "secondary", "selectedModel": invalid}
                for config in ({"selectedModel": invalid}, {"machines": [default]}, {"machines": [second]},
                               {"machines": [{"selectedModel": valid}, second]},
                               {"selectedModel": invalid, "machines": [{"selectedModel": valid}]}):
                    for action in ("", "start", "save_and_restart", "restart_slot", "start_slot", "start_slots"):
                        with self.subTest(action=action, config=config):
                            path = "/api/action" if action else "/api/config"
                            body = {"config": config, "action": action, "slot_id": 1}
                            st, _, result = _http_json(port, "POST", path, body=body, headers=headers)
                            self.assertEqual(st, 400, result)
                            self.assertIn(next(iter(args)), result["msg"])
                body = {"action": "restart_slot", "slot_id": 1, "slot_config": default}
                st, _, result = _http_json(port, "POST", "/api/action", body=body, headers=headers)
                self.assertEqual(st, 400, result)
            for fields in ({"aliases": False}, {"aliases": ["bad\nname"]}, {"max_context": True},
                           {"max_context": 1}, {"engine_args": {"parallel": "16"}}):
                model = {"file": "uncached.gguf", "repo": "DemoOrg/Uncached", **fields}
                st, _, result = _http_json(port, "POST", "/api/config", body={"selectedModel": model}, headers=headers)
                self.assertEqual(st, 400, result)
                self.assertNotIn("字节大小", result["msg"])
            restart.assert_not_called()
            self.assertFalse(srv_mod.CONFIG_FILE.exists())

    def test_ocr_fixes_server_multi_machine_strict_validation_and_truncated_body_400(self):
        """OCR #5 & #7 回归：多机 POST /api/config 严格拒收跨引擎 engine_args(400)，同端口 /v1/* 截断 Content-Length 返 400。"""
        import server as srv_mod

        with tempfile.TemporaryDirectory() as td:
            priv = Path(td)
            (priv / "credentials").mkdir(parents=True, exist_ok=True)
            (priv / "logs").mkdir(parents=True, exist_ok=True)
            import account_pool
            ok_a, _, acct2 = account_pool.add_account(priv, label="测试2")
            self.assertTrue(ok_a)

            orig_priv = srv_mod.PRIVATE_DIR
            orig_cfg = srv_mod.CONFIG_FILE
            orig_tok = srv_mod.CONSOLE_AUTH_TOKEN
            srv_mod.PRIVATE_DIR = priv
            srv_mod.CONFIG_FILE = priv / "console_config.json"
            srv_mod.CONSOLE_AUTH_TOKEN = ""
            port = _free_port()
            httpd = _ThreadedHTTPServer(("127.0.0.1", port), srv_mod.ConsoleHandler)
            th = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
            th.start()
            try:
                # #5: 多机配置给 ninfer-all 误传 ninfer 专属 vision_memory_budget，必须返回 400 而非静默丢弃返回 200
                bad_cfg = {
                    "machines": [
                        {
                            "slot_id": 1,
                            "label": "机器 #1",
                            "accountId": "default",
                            "gpuPool": ["g4"],
                            "selectedModel": {"id": "qwen4-35b-a3b-allowa4"},
                            "keepaliveOnly": False,
                            "autoCacheDrive": False,
                        },
                        {
                            "slot_id": 2,
                            "label": "机器 #2",
                            "accountId": acct2["id"],
                            "gpuPool": ["a100"],
                            "selectedModel": {
                                "id": "qwen4-35b-a3b-iq3-xxs-v3",
                                "engine_args": {"vision_memory_budget": "4GiB"},
                            },
                            "keepaliveOnly": False,
                            "autoCacheDrive": False,
                        },
                    ]
                }
                st, _, obj = _http_json(
                    port,
                    "POST",
                    "/api/config",
                    body={"config": bad_cfg},
                    headers={"Origin": f"http://127.0.0.1:{port}"},
                )
                self.assertEqual(st, 400)
                self.assertIn("vision_memory_budget", obj.get("msg", ""))

                # #7: 同端口 /v1/chat/completions 声明 Content-Length: 200 但客户端提前断连只发 10 字节 -> 400
                (priv / "credentials" / "local-api.token").write_text("tok-eof\n", encoding="utf-8")
                with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
                    sock.sendall(
                        b"POST /v1/chat/completions HTTP/1.1\r\n"
                        b"Host: 127.0.0.1\r\n"
                        b"Authorization: Bearer tok-eof\r\n"
                        b"Content-Type: application/json\r\n"
                        b"Content-Length: 200\r\n"
                        b"Connection: close\r\n\r\n"
                        b'{"model":"'
                    )
                    sock.shutdown(socket.SHUT_WR)
                    resp = sock.recv(4096).decode("utf-8", errors="replace")
                self.assertIn("400", resp.splitlines()[0])
            finally:
                _stop_server(httpd)
                srv_mod.PRIVATE_DIR = orig_priv
                srv_mod.CONFIG_FILE = orig_cfg
                srv_mod.CONSOLE_AUTH_TOKEN = orig_tok

    def test_frontend_sync_adv_context_panel_real_vm_execution(self):
        """回归防呆：Node vm 真执行 web/index.html 的 syncAdvContextPanel()，覆盖 ninfer / ninfer-all(禁fp8) / llama.cpp。"""
        import subprocess

        html = (ROOT / "web" / "index.html").read_text(encoding="utf-8")
        start = html.index("const BUILTIN_DEFAULT_MAX_CONTEXT = {")
        end = html.index("function applyAdvContextFromControls(", start)
        snippet = html[start:end]

        node_driver = r"""
const vm = require("vm");
const snippet = process.env.SNIPPET;

function makeOption(val, text = "") {
  return { value: val, textContent: text, hidden: false, disabled: false, dataset: {}, remove() {} };
}
function makeSelect(opts) {
  return {
    value: "",
    disabled: false,
    options: opts,
    querySelector(sel) {
      const m = sel.match(/option\[value="([^"]*)"\]/);
      return m ? this.options.find(o => o.value === m[1]) || null : null;
    },
    querySelectorAll(sel) {
      if (sel.includes('data-adv-custom="1"')) return this.options.filter(o => o.dataset.advCustom === "1");
      return [];
    },
    appendChild(o) { this.options.push(o); },
  };
}
const fields = {};
const box = {
  hidden: false,
  open: false,
  querySelector(sel) {
    const m = sel.match(/data-adv-field="([^"]+)"/);
    if (!m) return null;
    if (!fields[m[1]]) fields[m[1]] = { hidden: false };
    return fields[m[1]];
  },
};
const els = {
  advContextBox: box,
  advMaxContext: makeSelect([makeOption(""), makeOption("262144"), makeOption("524288")]),
  advMaxConcurrency: makeSelect([makeOption(""), makeOption("8")]),
  advKvDtype: makeSelect([makeOption(""), makeOption("fp8"), makeOption("bf16"), makeOption("int8")]),
  advVisionEnabled: { checked: true },
  advVisionBudget: makeSelect([makeOption(""), makeOption("2GiB")]),
  advLlamaParallel: makeSelect([makeOption(""), makeOption("4")]),
  advLlamaCtxSize: makeSelect([makeOption(""), makeOption("32768")]),
  advCtxSummaryBadge: { textContent: "" },
  advClientCtxHint: { textContent: "" },
};

const ctx = {
  App: { activeMachineIdx: 0, draftMachines: [{ keepaliveOnly: false }], draftModel: null },
  document: {
    getElementById: (id) => els[id] || null,
    createElement: () => makeOption(""),
  },
  setTextIfChanged(el, txt) { if (el) el.textContent = txt; },
};
vm.createContext(ctx);
vm.runInContext(snippet, ctx);

// 1) ninfer: 允许 fp8
ctx.App.draftModel = { id: "qwen4-35b-a3b-allowa4", engine: "ninfer", max_context: 524288, engine_args: { kv_dtype: "fp8" } };
ctx.syncAdvContextPanel();
const fp8Opt = els.advKvDtype.querySelector('option[value="fp8"]');
if (fp8Opt.hidden !== false || fp8Opt.disabled !== false || els.advKvDtype.value !== "fp8") {
  throw new Error("ninfer should allow fp8: " + JSON.stringify({ fp8Opt, val: els.advKvDtype.value }));
}

// 2) ninfer-all: 必须禁用并隐藏 fp8，且将历史 fp8 回退为默认 ""
ctx.App.draftModel = { id: "qwen4-35b-a3b-iq3-xxs-v3", engine: "ninfer-all", max_context: 262144, engine_args: { kv_dtype: "fp8" } };
ctx.syncAdvContextPanel();
if (fp8Opt.hidden !== true || fp8Opt.disabled !== true || els.advKvDtype.value !== "") {
  throw new Error("ninfer-all must disable fp8 and reset value: " + JSON.stringify({ fp8Opt, val: els.advKvDtype.value }));
}

// 3) llama.cpp: 正常渲染且不抛错
ctx.App.draftModel = { id: "custom-gguf", engine: "llama.cpp", format: "gguf", max_context: 32768, engine_args: {} };
ctx.syncAdvContextPanel();
const assert = require("node:assert/strict");
for (const [args, expected] of [
  [{ ctx_size: 32768, parallel: 16 }, 2048],
  [{ parallel: 4 }, 16384],
  [{ ctx_size: 32768, parallel: 6 }, 5461],
]) {
  ctx.App.draftModel.max_context = 131072;
  ctx.App.draftModel.engine_args = args;
  ctx.syncAdvContextPanel();
  assert.equal(ctx.getEffectiveModelMaxContext(ctx.App.draftModel), expected);
  const hint = els.advClientCtxHint.textContent;
  assert.ok(hint.includes("单槽可用") && hint.includes("总上下文"));
  assert.equal(hint.includes("默认上限 64K"), !args.ctx_size);
  assert.ok(hint.includes("≤ " + ctx.computeRecommendedClientCtxK(expected) + "K"));
  assert.ok(ctx.computeRecommendedClientCtxK(expected) * 1024 < expected);
  if (expected === 2048) assert.ok(hint.includes("单槽可用 2K"));
}
console.log("VM_ADV_CONTEXT_OK");
"""
        res = subprocess.run(
            ["node", "-e", node_driver],
            env={**os.environ, "SNIPPET": snippet},
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(res.returncode, 0, f"syncAdvContextPanel VM execution failed:\n{res.stderr}\n{res.stdout}")
        self.assertIn("VM_ADV_CONTEXT_OK", res.stdout)

    def test_compat_proxy_deferred_tool_search_and_history_blocks_end_to_end(self):
        """覆盖 NInfer 延迟工具全链路：defer_loading、服务端 tool_search_tool_*、tool_choice 联动、cache_control 迁移与历史块降级。"""
        import copy

        def _validate_like_ninfer(payload):
            tools = payload.get("tools")
            tool_names = set()
            if isinstance(tools, list):
                for item in tools:
                    if not isinstance(item, dict):
                        return 400, "tools entries must be objects"
                    t_type = item.get("type")
                    if t_type is not None and t_type != "custom":
                        return 400, f"Anthropic-provided tool type '{t_type}' requires server executor"
                    if item.get("defer_loading") is True:
                        return 400, "defer_loading=true requires a deferred tool loader that NInfer does not provide"
                    if isinstance(item.get("name"), str) and item["name"]:
                        tool_names.add(item["name"])
            tc = payload.get("tool_choice")
            if isinstance(tc, dict):
                if tc.get("type") == "tool" and tc.get("name") not in tool_names:
                    return 400, f"tool_choice references unknown tool: {tc.get('name')}"
                if tc.get("type") == "any" and not tool_names:
                    return 400, "tool_choice requires tools"
            for msg in payload.get("messages") or []:
                if not isinstance(msg, dict) or not isinstance(msg.get("content"), list):
                    continue
                for blk in msg["content"]:
                    if not isinstance(blk, dict):
                        continue
                    btype = blk.get("type")
                    if (
                        btype in ("server_tool_use", "tool_reference")
                        or (isinstance(btype, str) and btype.endswith("_tool_result") and btype != "tool_result")
                    ):
                        return 400, f"server tool block '{btype}' not supported"
                    if btype == "tool_result" and isinstance(blk.get("content"), list):
                        for sub in blk["content"]:
                            if isinstance(sub, dict) and sub.get("type") not in ("text", "image"):
                                return 400, f"unsupported tool_result content block: {sub.get('type')}"
            return 200, "ok"

        # 1. 纯函数边界：省略 name 的服务端工具 + 大写变体 + cache_control 迁移 + tool_choice 降级 + 原入参不被修改
        orig_payload = {
            "model": "qwen4-35b-a3b-uncensored[1m]",
            "tools": [
                {
                    "name": "ToolSearch",
                    "description": "Client custom ToolSearch",
                    "input_schema": {"type": "object", "properties": {"query": {"type": "string"}}},
                },
                {
                    "name": "mcp__dbx__query",
                    "description": "Query DB",
                    "input_schema": {"type": "object", "properties": {"sql": {"type": "string"}}},
                    "defer_loading": True,
                },
                {
                    "type": "TOOL_SEARCH_TOOL_BM25_20251119",
                    "cache_control": {"type": "ephemeral", "ttl": "5m"},
                },
            ],
            "tool_choice": {
                "type": "tool",
                "name": " TOOL_SEARCH_TOOL_BM25 ",
                "disable_parallel_tool_use": True,
            },
            "messages": [
                {"role": "user", "content": "check db"},
                {
                    "role": "assistant",
                    "content": [
                        {
                            "type": "server_tool_use",
                            "id": "srv_1",
                            "name": "TOOL_SEARCH_TOOL_BM25",
                            "input": {"query": "dbx"},
                            "cache_control": {"type": "ephemeral"},
                        },
                        {
                            "type": "tool_search_tool_result",
                            "tool_use_id": "srv_1",
                            "content": {
                                "type": "tool_search_tool_search_result",
                                "tool_references": [{"type": "tool_reference", "tool_name": "mcp__dbx__query"}],
                            },
                        },
                        {
                            "type": "tool_search_tool_result",
                            "tool_use_id": "srv_2",
                            "content": {"type": "tool_search_tool_result_error", "error_code": "rate_limited"},
                        },
                        {"type": "tool_use", "id": "tu_1", "name": "ToolSearch", "input": {"query": "dbx"}},
                    ],
                },
                {
                    "role": "user",
                    "content": [
                        {
                            "type": "tool_result",
                            "tool_use_id": "tu_1",
                            "content": [
                                {
                                    "type": "tool_reference",
                                    "tool_name": "mcp__dbx__query",
                                    "cache_control": {"type": "ephemeral"},
                                }
                            ],
                        },
                        {"type": "tool_reference", "tool_name": "mcp__extra"},
                    ],
                },
            ],
        }
        snapshot_before = copy.deepcopy(orig_payload)
        cleaned = cp_mod.sanitize_messages_payload(orig_payload)
        # 绝不原地修改调用方入参
        self.assertEqual(orig_payload, snapshot_before)
        self.assertEqual([t["name"] for t in cleaned["tools"]], ["ToolSearch", "mcp__dbx__query"])
        self.assertNotIn("defer_loading", cleaned["tools"][1])
        self.assertEqual(cleaned["tools"][1]["cache_control"], {"type": "ephemeral", "ttl": "5m"})
        self.assertEqual(cleaned["tool_choice"], {"type": "auto", "disable_parallel_tool_use": True})
        self.assertEqual(
            cleaned["messages"][1]["content"][0],
            {"type": "text", "text": "Tool search query: dbx", "cache_control": {"type": "ephemeral"}},
        )
        self.assertEqual(
            cleaned["messages"][1]["content"][1],
            {"type": "text", "text": "Tools available: mcp__dbx__query"},
        )
        self.assertEqual(
            cleaned["messages"][1]["content"][2],
            {"type": "text", "text": "Tool search error: rate_limited"},
        )
        self.assertEqual(
            cleaned["messages"][2]["content"][0]["content"][0],
            {"type": "text", "text": "Tool available: mcp__dbx__query", "cache_control": {"type": "ephemeral"}},
        )
        self.assertEqual(
            cleaned["messages"][2]["content"][1],
            {"type": "text", "text": "Tool available: mcp__extra"},
        )
        st_valid, msg_valid = _validate_like_ninfer(cleaned)
        self.assertEqual(st_valid, 200, msg_valid)

        # 2. 移除服务端搜索工具后 tools 为空时，清理 tool/any/auto 并保留 none；含未来子类型变体兜底
        for tc_obj, expect_removed in (
            ({"type": "any"}, True),
            ({"type": "auto"}, True),
            ({"type": "tool", "name": "tool_search_tool_semantic"}, True),
            ({"type": "none"}, False),
        ):
            only_srv = {
                "model": "qwen4-35b-a3b-uncensored",
                "tools": [{"type": "tool_search_tool_semantic_20260101"}],
                "tool_choice": dict(tc_obj),
                "messages": [{"role": "user", "content": "hi"}],
            }
            c_only = cp_mod.sanitize_messages_payload(only_srv)
            self.assertEqual(c_only["tools"], [])
            if expect_removed:
                self.assertNotIn("tool_choice", c_only)
            else:
                self.assertEqual(c_only.get("tool_choice"), {"type": "none"})
            self.assertIs(c_only["messages"], only_srv["messages"])
            self.assertEqual(_validate_like_ninfer(c_only)[0], 200)

        # 未来子类型（省略 name）+ 保留工具 -> tool_choice 指向该子类型默认名应安全降级为 auto
        semantic_req = {
            "model": "qwen4-35b-a3b-uncensored",
            "tools": [
                {"type": "tool_search_tool_semantic_20260101"},
                {"name": "Bash", "input_schema": {"type": "object"}},
            ],
            "tool_choice": {"type": "tool", "name": "tool_search_tool_semantic"},
            "messages": [{"role": "user", "content": "hi"}],
        }
        c_sem = cp_mod.sanitize_messages_payload(semantic_req)
        self.assertEqual(c_sem["tool_choice"], {"type": "auto"})
        self.assertEqual(_validate_like_ninfer(c_sem)[0], 200)

        # 3. 常规不含延迟工具块的请求（含普通 tool_result[text/image] + defer_loading）：messages 零复制、保持原引用
        normal_req = {
            "model": "qwen4-35b-a3b-uncensored",
            "tools": [{"name": "Read", "input_schema": {"type": "object"}, "defer_loading": True}],
            "messages": [
                {"role": "user", "content": [{"type": "text", "text": "plain"}]},
                {
                    "role": "user",
                    "content": [
                        {
                            "type": "tool_result",
                            "tool_use_id": "tu_normal",
                            "content": [
                                {"type": "text", "text": "ok"},
                                {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": "AA=="}},
                            ],
                        }
                    ],
                },
            ],
        }
        c_normal = cp_mod.sanitize_messages_payload(normal_req)
        self.assertIs(c_normal["messages"], normal_req["messages"])

        # 3.5. 延迟工具清洗与降载重试（strip_old_thinking / strip_old_images）联合回归无冲突
        mixed_retry = copy.deepcopy(cleaned)
        mixed_retry["messages"].insert(
            0,
            {"role": "assistant", "content": [{"type": "thinking", "thinking": "old thought"}, {"type": "text", "text": "a"}]},
        )
        mixed_retry["messages"].append(
            {"role": "assistant", "content": [{"type": "thinking", "thinking": "new thought"}, {"type": "text", "text": "b"}]},
        )
        stripped_th, th_changed = cp_mod.strip_old_thinking_for_fallback(mixed_retry)
        self.assertTrue(th_changed)
        self.assertEqual(_validate_like_ninfer(stripped_th)[0], 200)

        # 4. 真实 HTTP 接缝：先直连严格 NInfer Mock 确认 400 反例，再经 CompatProxyServer 返回 200 SSE 与 count_tokens
        received = []

        class StrictNInferMock(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt, *args):
                return

            def do_POST(self):
                cl = int(self.headers.get("Content-Length") or "0")
                payload = json.loads(self.rfile.read(cl).decode("utf-8")) if cl else {}
                received.append((self.path, payload))
                code, reason = _validate_like_ninfer(payload)
                if code != 200:
                    raw = json.dumps({"type": "error", "error": {"type": "invalid_request_error", "message": reason}}).encode("utf-8")
                    self.send_response(400)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(raw)))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(raw)
                    return
                if self.path.startswith("/v1/messages/count_tokens"):
                    raw = json.dumps({"input_tokens": 321}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(raw)))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(raw)
                    return
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(b'event: message_start\ndata: {"type":"message_start"}\n\n')
                self.wfile.flush()
                self.wfile.write(b'event: message_stop\ndata: {"type":"message_stop"}\n\n')
                self.wfile.flush()

        up_srv, up_port = _start_mock_upstream(StrictNInferMock)
        with tempfile.TemporaryDirectory() as td:
            spec_p = Path(td) / "deploy-spec.json"
            spec_p.write_text(
                json.dumps({"engine": "ninfer-all", "model_id": "qwen4-35b-a3b-uncensored", "max_context": 262144}),
                encoding="utf-8",
            )
            proxy_port = _free_port()
            proxy_srv = cp_mod.CompatProxyServer(
                ("127.0.0.1", proxy_port),
                upstream_host="127.0.0.1",
                upstream_port=up_port,
                spec_path=str(spec_p),
            )
            proxy_th = threading.Thread(target=proxy_srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
            proxy_th.start()
            try:
                # 反例对照：直接发往严格 NInfer 上游必返 400
                raw_st, _, _ = _http_json(up_port, "POST", "/v1/messages?beta=true", body=orig_payload)
                self.assertEqual(raw_st, 400)
                received.clear()

                # 经 compat_proxy 转发 /v1/messages?beta=true -> 200 SSE
                st_msg, hdrs_msg, body_msg = _http_json(proxy_port, "POST", "/v1/messages?beta=true", body=orig_payload)
                self.assertEqual(st_msg, 200, body_msg)
                self.assertIn("text/event-stream", hdrs_msg.get("Content-Type", ""))
                self.assertIn("message_stop", str(body_msg))
                self.assertEqual(len(received), 1)
                self.assertEqual(received[0][1]["model"], "qwen4-35b-a3b-uncensored")

                # 经 compat_proxy 转发 /v1/messages/count_tokens -> 200
                st_ct, _, body_ct = _http_json(proxy_port, "POST", "/v1/messages/count_tokens", body=orig_payload)
                self.assertEqual(st_ct, 200, body_ct)
                self.assertEqual(body_ct, {"input_tokens": 321})
            finally:
                _stop_server(proxy_srv)
                _stop_server(up_srv)

    def test_compat_proxy_document_search_result_and_unknown_tool_result_blocks(self):
        """覆盖 NInfer 拒收的 document / search_result 及未知 tool_result 子块：全 source 类型清洗、顶层与嵌套、缓存标记与真实 HTTP 接缝。"""
        import base64
        import copy

        def _validate_like_ninfer_strict(payload):
            for msg in payload.get("messages") or []:
                if not isinstance(msg, dict) or not isinstance(msg.get("content"), list):
                    continue
                for blk in msg["content"]:
                    if not isinstance(blk, dict):
                        continue
                    btype = blk.get("type")
                    if btype in ("document", "search_result", "server_tool_use", "tool_reference"):
                        return 400, f"messages: unsupported content block: {btype}"
                    if btype == "tool_result" and isinstance(blk.get("content"), list):
                        for sub in blk["content"]:
                            if isinstance(sub, dict) and sub.get("type") not in ("text", "image"):
                                return 400, f"messages: unsupported tool_result content block: {sub.get('type')}"
            return 200, "ok"

        pdf_b64 = base64.b64encode(b"%PDF-1.7\n" + b"0" * 2048).decode("ascii")
        md_b64 = base64.b64encode("\ufeff# 标题\n正文内容".encode("utf-8")).decode("ascii")
        nul_b64 = base64.b64encode(b"fake\x00binary").decode("ascii")
        png_b64 = base64.b64encode(b"\x89PNG\r\n\x1a\n" + b"A" * 64).decode("ascii")
        huge_secret_b64 = "B" * 300

        orig_payload = {
            "model": "qwen4-35b-a3b-uncensored[1m]",
            "messages": [
                {
                    "role": "user",
                    "content": [
                        {"type": "text", "text": "请阅读下面附件与工具结果"},
                        {
                            "type": "document",
                            "title": "top-note.txt",
                            "context": "用户附带说明",
                            "source": {
                                "type": "text",
                                "media_type": "text/plain",
                                "data": "第一行\n第二行",
                            },
                            "cache_control": {"type": "ephemeral"},
                        },
                        {
                            "type": "search_result",
                            "source": "https://example.com/spec",
                            "title": "架构规范",
                            "content": [{"type": "text", "text": "仅允许 text 与 image"}],
                            "cache_control": {"type": "ephemeral"},
                        },
                    ],
                },
                {
                    "role": "assistant",
                    "content": [{"type": "tool_use", "id": "tu_doc_1", "name": "Read", "input": {"file_path": "/tmp/a.pdf"}}],
                },
                {
                    "role": "user",
                    "content": [
                        {
                            "type": "tool_result",
                            "tool_use_id": "tu_doc_1",
                            "content": [
                                {
                                    "type": "document",
                                    "title": "report.pdf",
                                    "context": "季度财报",
                                    "source": {
                                        "type": "base64",
                                        "media_type": "application/pdf",
                                        "data": pdf_b64,
                                    },
                                    "cache_control": {"type": "ephemeral"},
                                },
                                {
                                    "type": "document",
                                    "title": "readme.md",
                                    "source": {
                                        "type": "base64",
                                        "media_type": "text/markdown; charset=utf-8",
                                        "data": md_b64,
                                    },
                                },
                                {
                                    "type": "document",
                                    "title": "disguised.txt",
                                    "source": {
                                        "type": "base64",
                                        "media_type": "text/plain",
                                        "data": nul_b64,
                                    },
                                },
                                {
                                    "type": "document",
                                    "title": "bad-b64.json",
                                    "source": {
                                        "type": "base64",
                                        "media_type": "application/json",
                                        "data": "!!!not-valid-base64!!!",
                                    },
                                },
                                {
                                    "type": "document",
                                    "title": "chart.png",
                                    "source": {
                                        "type": "base64",
                                        "media_type": "image/png",
                                        "data": png_b64,
                                    },
                                    "cache_control": {"type": "ephemeral"},
                                },
                                {
                                    "type": "document",
                                    "title": "mixed-doc",
                                    "source": {
                                        "type": "content",
                                        "content": [
                                            {"type": "text", "text": "段落A"},
                                            {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": png_b64}},
                                        ],
                                    },
                                    "cache_control": {"type": "ephemeral"},
                                },
                                {
                                    "type": "document",
                                    "title": "remote.pdf",
                                    "source": {"type": "url", "url": "https://example.com/remote.pdf"},
                                },
                                {
                                    "type": "document",
                                    "title": "uploaded.pdf",
                                    "source": {"type": "file", "file_id": "file_011CNha8"},
                                },
                                {
                                    "type": "document",
                                    "title": "broken-doc",
                                    "source": {"type": "mystery"},
                                },
                                {
                                    "type": "search_result",
                                    "source": "kb://doc-42",
                                    "title": "知识库条目",
                                    "content": [{"type": "text", "text": "命中片段"}],
                                },
                                {
                                    "type": "container_upload",
                                    "file_id": "file_xyz",
                                    "data": huge_secret_b64,
                                    "cache_control": {"type": "ephemeral"},
                                },
                            ],
                        }
                    ],
                },
            ],
        }

        snapshot_before = copy.deepcopy(orig_payload)
        cleaned = cp_mod.sanitize_messages_payload(orig_payload)
        # 绝不原地修改入参
        self.assertEqual(orig_payload, snapshot_before)
        # 通过严格 NInfer 校验（无 document/search_result/非法 tool_result 子块）
        st_clean, reason_clean = _validate_like_ninfer_strict(cleaned)
        self.assertEqual(st_clean, 200, reason_clean)

        # 验证顶层 document(text) 与 search_result
        top_blocks = cleaned["messages"][0]["content"]
        self.assertEqual(top_blocks[1]["type"], "text")
        self.assertIn("top-note.txt", top_blocks[1]["text"])
        self.assertIn("用户附带说明", top_blocks[1]["text"])
        self.assertIn("第一行\n第二行", top_blocks[1]["text"])
        self.assertEqual(top_blocks[1].get("cache_control"), {"type": "ephemeral"})
        self.assertEqual(top_blocks[2]["type"], "text")
        self.assertIn("架构规范", top_blocks[2]["text"])
        self.assertIn("https://example.com/spec", top_blocks[2]["text"])
        self.assertIn("仅允许 text 与 image", top_blocks[2]["text"])
        self.assertEqual(top_blocks[2].get("cache_control"), {"type": "ephemeral"})

        # 验证 tool_result.content 内全部子块转换结果
        tr_subs = cleaned["messages"][2]["content"][0]["content"]
        # 1) PDF base64：不泄原始 base64，保留标题/上下文/类型/体积/cache_control
        pdf_blk = tr_subs[0]
        self.assertEqual(pdf_blk["type"], "text")
        self.assertIn("report.pdf", pdf_blk["text"])
        self.assertIn("季度财报", pdf_blk["text"])
        self.assertIn("application/pdf", pdf_blk["text"])
        self.assertNotIn(pdf_b64[:20], pdf_blk["text"])
        self.assertEqual(pdf_blk.get("cache_control"), {"type": "ephemeral"})

        # 2) Markdown base64：无损解码为真文本且去 BOM
        md_blk = tr_subs[1]
        self.assertEqual(md_blk["type"], "text")
        self.assertIn("# 标题\n正文内容", md_blk["text"])
        self.assertNotIn("\ufeff", md_blk["text"])

        # 3) 含 NUL 字节的伪装文本与损坏 base64：安全降级不崩溃也不含 NUL
        self.assertNotIn("\x00", tr_subs[2]["text"])
        self.assertIn("disguised.txt", tr_subs[2]["text"])
        self.assertIn("bad-b64.json", tr_subs[3]["text"])

        # 4) image/png base64 文档：转成 title text + 原生 image 块，cache_control 落在末块
        self.assertEqual(tr_subs[4]["type"], "text")
        self.assertIn("chart.png", tr_subs[4]["text"])
        self.assertEqual(tr_subs[5]["type"], "image")
        self.assertEqual(tr_subs[5]["source"]["media_type"], "image/png")
        self.assertEqual(tr_subs[5].get("cache_control"), {"type": "ephemeral"})

        # 5) content 复合文档：展开为 text + image，cache_control 落在末块
        self.assertEqual(tr_subs[6]["type"], "text")
        self.assertIn("mixed-doc", tr_subs[6]["text"])
        self.assertIn("段落A", tr_subs[6]["text"])
        self.assertEqual(tr_subs[7]["type"], "image")
        self.assertEqual(tr_subs[7].get("cache_control"), {"type": "ephemeral"})

        # 6) url / file / broken / search_result / 未知块均安全降级且不泄超长 base64
        tail_texts = "\n".join(b.get("text", "") for b in tr_subs[8:] if b.get("type") == "text")
        self.assertIn("https://example.com/remote.pdf", tail_texts)
        self.assertIn("file_011CNha8", tail_texts)
        self.assertIn("broken-doc", tail_texts)
        self.assertIn("知识库条目", tail_texts)
        self.assertIn("命中片段", tail_texts)
        self.assertIn("container_upload", tail_texts)
        self.assertIn("file_xyz", tail_texts)
        self.assertNotIn(huge_secret_b64, tail_texts)
        self.assertEqual(tr_subs[-1].get("cache_control"), {"type": "ephemeral"})

        # 7) 与视觉降载重试联合回归：剥离图片后不仅通过严格校验，且转换出的 image 块全部被替换为占位文本
        stripped_img, img_changed = cp_mod.strip_old_images_for_fallback(cleaned)
        self.assertTrue(img_changed)
        self.assertEqual(_validate_like_ninfer_strict(stripped_img)[0], 200)
        stripped_subs = stripped_img["messages"][2]["content"][0]["content"]
        self.assertFalse(any(isinstance(b, dict) and b.get("type") == "image" for b in stripped_subs))
        self.assertTrue(any(isinstance(b, dict) and b.get("text") == cp_mod.IMAGE_OMITTED_TEXT for b in stripped_subs))

        # 7.5) P1/P2 边界加固回归：非法图片 base64 降级、无 padding 合法图片补齐 '='、data:/token URL 脱敏、畸形/深层嵌套文档与空 tool_result 零复制
        unpadded_png = base64.b64encode(b"\x89PNG\r\n\x1a\n12").decode("ascii").rstrip("=")
        self.assertEqual(len(unpadded_png) % 4, 2)
        nested_doc = {"type": "document", "source": {"type": "text", "data": "leaf"}}
        for _ in range(6):
            nested_doc = {"type": "document", "source": {"type": "content", "content": [nested_doc]}}
        edge_payload = {
            "model": "qwen4-35b-a3b-uncensored",
            "messages": [
                {
                    "role": "user",
                    "content": [
                        {
                            "type": "tool_result",
                            "tool_use_id": "tu_edge",
                            "content": [
                                {"type": "document", "source": {"type": "base64", "media_type": "image/png", "data": "=="}},
                                {"type": "document", "source": {"type": "base64", "media_type": "image/png", "data": "A="}},
                                {"type": "document", "source": {"type": "base64", "media_type": "image/png", "data": unpadded_png}},
                                {
                                    "type": "document",
                                    "source": {"type": "url", "url": f"data:application/pdf;base64,{pdf_b64}"},
                                },
                                {
                                    "type": "document",
                                    "source": {"type": "url", "url": "https://example.com/a.pdf?token=secret-tok-999"},
                                },
                                {"type": "document"},
                                {"type": "document", "source": None},
                                {"type": "document", "source": {"type": "content", "content": [{"type": "text", "text": ""}]}},
                                nested_doc,
                            ],
                        }
                    ],
                }
            ],
        }
        cleaned_edge = cp_mod.sanitize_messages_payload(edge_payload)
        self.assertEqual(_validate_like_ninfer_strict(cleaned_edge)[0], 200)
        edge_subs = cleaned_edge["messages"][0]["content"][0]["content"]
        # 非法 base64 图片 ("==" / "A=") 必须降级为 text，严禁直发上游
        self.assertEqual(edge_subs[0]["type"], "text")
        self.assertEqual(edge_subs[1]["type"], "text")
        # 无 padding 合法 PNG 必须补齐 '=' 并能严格 b64decode
        self.assertEqual(edge_subs[2]["type"], "image")
        padded_out = edge_subs[2]["source"]["data"]
        self.assertEqual(len(padded_out) % 4, 0)
        self.assertEqual(base64.b64decode(padded_out.encode("ascii"), validate=True), b"\x89PNG\r\n\x1a\n12")
        # data: URI 与 token 查询参数必须脱敏
        self.assertNotIn(pdf_b64[:24], edge_subs[3]["text"])
        self.assertIn("[REDACTED_BASE64]", edge_subs[3]["text"])
        self.assertNotIn("secret-tok-999", edge_subs[4]["text"])
        # 空 content 文档归一化为 [Empty document]，深层嵌套不抛 RecursionError
        self.assertEqual(edge_subs[7]["text"], "[Empty document]")
        self.assertEqual(edge_subs[8]["type"], "text")

        # 空 tool_result.content=[] 保持常规零复制
        empty_tr_req = {
            "model": "qwen4-35b-a3b-uncensored",
            "messages": [{"role": "user", "content": [{"type": "tool_result", "tool_use_id": "tu_empty", "content": []}]}],
        }
        self.assertIs(cp_mod.sanitize_messages_payload(empty_tr_req)["messages"], empty_tr_req["messages"])

        # 8) 真实 HTTP 接缝：直连严格 NInfer Mock 必返 400（精确复现原报错），经 CompatProxyServer 返 200
        received = []

        class StrictDocNInferMock(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt, *args):
                return

            def do_POST(self):
                cl = int(self.headers.get("Content-Length") or "0")
                payload = json.loads(self.rfile.read(cl).decode("utf-8")) if cl else {}
                received.append((self.path, payload))
                code, reason = _validate_like_ninfer_strict(payload)
                if code != 200:
                    raw = json.dumps({"type": "error", "error": {"type": "invalid_request_error", "message": reason}}).encode("utf-8")
                    self.send_response(400)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(raw)))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(raw)
                    return
                if self.path.startswith("/v1/messages/count_tokens"):
                    raw = json.dumps({"input_tokens": 456}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(raw)))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(raw)
                    return
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(b'event: message_start\ndata: {"type":"message_start"}\n\n')
                self.wfile.flush()
                self.wfile.write(b'event: message_stop\ndata: {"type":"message_stop"}\n\n')
                self.wfile.flush()

        # 只含 tool_result[document] 的最小真实 Claude Code 读 PDF 载荷
        claude_pdf_payload = {
            "model": "qwen4-35b-a3b-uncensored",
            "messages": [
                {"role": "user", "content": "read doc.pdf"},
                {"role": "assistant", "content": [{"type": "tool_use", "id": "tu_pdf", "name": "Read", "input": {"file_path": "doc.pdf"}}]},
                {
                    "role": "user",
                    "content": [
                        {
                            "type": "tool_result",
                            "tool_use_id": "tu_pdf",
                            "content": [
                                {
                                    "type": "document",
                                    "source": {"type": "base64", "media_type": "application/pdf", "data": pdf_b64},
                                }
                            ],
                        }
                    ],
                },
            ],
        }

        up_srv, up_port = _start_mock_upstream(StrictDocNInferMock)
        with tempfile.TemporaryDirectory() as td:
            spec_p = Path(td) / "deploy-spec.json"
            spec_p.write_text(
                json.dumps({"engine": "ninfer-all", "model_id": "qwen4-35b-a3b-uncensored", "max_context": 262144}),
                encoding="utf-8",
            )
            proxy_port = _free_port()
            proxy_srv = cp_mod.CompatProxyServer(
                ("127.0.0.1", proxy_port),
                upstream_host="127.0.0.1",
                upstream_port=up_port,
                spec_path=str(spec_p),
            )
            proxy_th = threading.Thread(target=proxy_srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
            proxy_th.start()
            try:
                raw_st, _, raw_body = _http_json(up_port, "POST", "/v1/messages?beta=true", body=claude_pdf_payload)
                self.assertEqual(raw_st, 400)
                self.assertIn("unsupported tool_result content block: document", str(raw_body))
                received.clear()

                st_msg, hdrs_msg, body_msg = _http_json(proxy_port, "POST", "/v1/messages?beta=true", body=claude_pdf_payload)
                self.assertEqual(st_msg, 200, body_msg)
                self.assertIn("text/event-stream", hdrs_msg.get("Content-Type", ""))
                self.assertIn("message_stop", str(body_msg))
                self.assertEqual(len(received), 1)
                fwd_sub = received[0][1]["messages"][2]["content"][0]["content"][0]
                self.assertEqual(fwd_sub["type"], "text")
                self.assertIn("application/pdf", fwd_sub["text"])
                self.assertNotIn(pdf_b64[:24], fwd_sub["text"])

                st_ct, _, body_ct = _http_json(proxy_port, "POST", "/v1/messages/count_tokens", body=orig_payload)
                self.assertEqual(st_ct, 200, body_ct)
                self.assertEqual(body_ct, {"input_tokens": 456})
            finally:
                _stop_server(proxy_srv)
                _stop_server(up_srv)

    def test_dual_protocol_strict_whitelist_canonicalizer_and_gateway_reuse(self):
        """根治契约测试：Claude(/v1/messages*) + OpenAI Chat(/v1/chat/completions) + OpenAI Responses(/v1/responses) 双协议严格白名单、幂等零复制、400 骨架日志与本地网关双跳接缝。"""
        import base64
        import copy
        import time
        import urllib.parse

        pdf_b64 = base64.b64encode(b"%PDF-1.7\n" + b"X" * 1024).decode("ascii")
        md_b64 = base64.b64encode("# 说明\nhello world".encode("utf-8")).decode("ascii")
        png_b64 = base64.b64encode(b"\x89PNG\r\n\x1a\n" + b"Z" * 32).decode("ascii")
        audio_b64 = base64.b64encode(b"RIFF" + b"0" * 256).decode("ascii")

        def _assert_valid_canonical_anthropic_image(blk):
            src = blk.get("source")
            if not (isinstance(src, dict) and src.get("type") == "base64"):
                return False, f"unsupported image source: {src}"
            mt = src.get("media_type")
            if mt is not None and mt not in ("image/jpeg", "image/png", "image/gif", "image/webp"):
                return False, f"non-canonical image media_type: {mt}"
            data = src.get("data")
            if not isinstance(data, str) or not data or any(ch.isspace() for ch in data) or len(data) % 4 != 0:
                return False, f"non-canonical image base64: {data!r}"
            try:
                if not base64.b64decode(data.encode("ascii"), validate=True):
                    return False, "empty image base64"
            except Exception as exc:
                return False, f"invalid image base64: {exc}"
            return True, "ok"

        def _assert_strict_anthropic_whitelist(payload):
            for t in payload.get("tools") or []:
                if not isinstance(t, dict):
                    return 400, f"Anthropic tool entry must be object: {type(t).__name__}"
                tt = t.get("type")
                if tt is not None and tt != "custom":
                    return 400, f"Anthropic server tool not allowed: {tt}"
                if not (isinstance(t.get("name"), str) and t["name"].strip()):
                    return 400, f"Anthropic tool missing valid name: {t}"
                if "defer_loading" in t:
                    return 400, "defer_loading not allowed"
            kept_tools = {t["name"] for t in (payload.get("tools") or [])}
            tc = payload.get("tool_choice")
            if tc is not None:
                if not isinstance(tc, dict) or tc.get("type") not in ("auto", "any", "tool", "none"):
                    return 400, f"invalid Anthropic tool_choice: {tc}"
                if isinstance(payload.get("tools"), list) and not payload["tools"] and tc.get("type") != "none":
                    return 400, f"tool_choice not allowed with empty tools: {tc}"
                if tc.get("type") == "tool" and tc.get("name") not in kept_tools:
                    return 400, f"tool_choice unknown tool: {tc.get('name')}"
            sys_val = payload.get("system")
            if sys_val is not None:
                if isinstance(sys_val, list):
                    for blk in sys_val:
                        if not isinstance(blk, dict) or blk.get("type") != "text":
                            return 400, f"unsupported system block: {blk}"
                elif not isinstance(sys_val, str):
                    return 400, f"unsupported system type: {type(sys_val).__name__}"
            for msg in payload.get("messages") or []:
                if not isinstance(msg, dict):
                    return 400, f"message must be object: {type(msg).__name__}"
                role = str(msg.get("role") or "user").strip().lower()
                content = msg.get("content")
                if content is None or isinstance(content, str):
                    continue
                if not isinstance(content, list):
                    return 400, f"unsupported message content type: {type(content).__name__}"
                for blk in content:
                    if not isinstance(blk, dict):
                        return 400, f"non-dict message block: {blk!r}"
                    bt = blk.get("type")
                    if bt not in ("text", "image", "tool_use", "tool_result", "thinking", "redacted_thinking"):
                        return 400, f"unsupported message block: {bt}"
                    if bt == "image":
                        if role != "user":
                            return 400, f"image not allowed in role={role}"
                        ok_img, img_msg = _assert_valid_canonical_anthropic_image(blk)
                        if not ok_img:
                            return 400, img_msg
                    if bt == "tool_result":
                        sub_val = blk.get("content")
                        if sub_val is None or isinstance(sub_val, str):
                            continue
                        if not isinstance(sub_val, list):
                            return 400, f"unsupported tool_result content type: {type(sub_val).__name__}"
                        for sub in sub_val:
                            if not isinstance(sub, dict):
                                return 400, f"non-dict tool_result block: {sub!r}"
                            st = sub.get("type")
                            if st == "text":
                                continue
                            if st == "image":
                                if role != "user":
                                    return 400, f"tool_result image not allowed in role={role}"
                                ok_img, img_msg = _assert_valid_canonical_anthropic_image(sub)
                                if not ok_img:
                                    return 400, img_msg
                                continue
                            return 400, f"unsupported tool_result content block: {st}"
            return 200, "ok"

        def _assert_strict_openai_chat_whitelist(payload):
            kept_names = set()
            for t in payload.get("tools") or []:
                if not isinstance(t, dict) or t.get("type") != "function":
                    return 400, f"unsupported openai chat tool: {t}"
                fn = t.get("function")
                tname = fn.get("name") if isinstance(fn, dict) else t.get("name")
                if not (isinstance(tname, str) and tname.strip()):
                    return 400, f"openai chat tool missing name: {t}"
                kept_names.add(tname)
            tc = payload.get("tool_choice")
            if tc is not None:
                if isinstance(tc, str):
                    if tc not in ("auto", "none", "required"):
                        return 400, f"unsupported openai chat tool_choice str: {tc}"
                    if isinstance(payload.get("tools"), list) and not payload["tools"] and tc != "none":
                        return 400, f"tool_choice not allowed with empty tools: {tc}"
                elif isinstance(tc, dict):
                    fn = tc.get("function")
                    if tc.get("type") != "function" or not isinstance(fn, dict) or "name" in tc:
                        return 400, f"unsupported openai chat tool_choice shape: {tc}"
                    if fn.get("name") not in kept_names:
                        return 400, f"openai chat tool_choice unknown function: {fn.get('name')}"
                else:
                    return 400, f"unsupported openai chat tool_choice type: {type(tc).__name__}"
            for msg in payload.get("messages") or []:
                if not isinstance(msg, dict):
                    return 400, f"chat message must be object: {type(msg).__name__}"
                role = str(msg.get("role") or "user").strip().lower()
                content = msg.get("content")
                if content is None or isinstance(content, str):
                    continue
                if not isinstance(content, list):
                    return 400, f"unsupported chat content type: {type(content).__name__}"
                for part in content:
                    if not isinstance(part, dict):
                        return 400, f"non-dict chat part: {part!r}"
                    pt = part.get("type")
                    if pt == "text":
                        continue
                    if pt == "image_url":
                        if role != "user":
                            return 400, f"chat image_url not allowed in role={role}"
                        img = part.get("image_url")
                        ok_u = (isinstance(img, str) and bool(img.strip())) or (isinstance(img, dict) and isinstance(img.get("url"), str) and bool(img["url"].strip()))
                        if not ok_u:
                            return 400, f"invalid chat image_url: {part}"
                        continue
                    return 400, f"unsupported openai chat content part: {pt}"
            return 200, "ok"

        def _assert_strict_openai_responses_whitelist(payload):
            kept_names = set()
            for t in payload.get("tools") or []:
                if not isinstance(t, dict) or t.get("type") != "function":
                    return 400, f"unsupported openai responses tool: {t}"
                fn = t.get("function")
                tname = t.get("name") if isinstance(t.get("name"), str) else (fn.get("name") if isinstance(fn, dict) else None)
                if not (isinstance(tname, str) and tname.strip()):
                    return 400, f"openai responses tool missing name: {t}"
                kept_names.add(tname)
            tc = payload.get("tool_choice")
            if tc is not None:
                if isinstance(tc, str):
                    if tc not in ("auto", "none", "required"):
                        return 400, f"unsupported openai responses tool_choice str: {tc}"
                    if isinstance(payload.get("tools"), list) and not payload["tools"] and tc != "none":
                        return 400, f"tool_choice not allowed with empty tools: {tc}"
                elif isinstance(tc, dict):
                    if tc.get("type") != "function" or "function" in tc or tc.get("name") not in kept_names:
                        return 400, f"unsupported openai responses tool_choice: {tc}"
                else:
                    return 400, f"unsupported openai responses tool_choice type: {type(tc).__name__}"
            inp = payload.get("input")
            if inp is not None and not isinstance(inp, str):
                if not isinstance(inp, list):
                    return 400, f"unsupported responses input type: {type(inp).__name__}"
                for item in inp:
                    if not isinstance(item, dict):
                        return 400, f"non-dict responses input item: {item!r}"
                    it = item.get("type")
                    if it in (None, "message"):
                        role = str(item.get("role") or "user").strip().lower()
                        content = item.get("content")
                        if content is None or isinstance(content, str):
                            continue
                        if not isinstance(content, list):
                            return 400, f"unsupported responses message content type: {type(content).__name__}"
                        for part in content:
                            if not isinstance(part, dict):
                                return 400, f"non-dict responses message part: {part!r}"
                            pt = part.get("type")
                            if pt in ("input_text", "output_text", "text"):
                                continue
                            if pt == "input_image":
                                if role != "user":
                                    return 400, f"responses input_image not allowed in role={role}"
                                if isinstance(part.get("image_url"), str) and part["image_url"].strip():
                                    continue
                            return 400, f"unsupported responses message part: {pt}"
                    elif it in ("function_call", "reasoning"):
                        continue
                    elif it == "function_call_output":
                        out = item.get("output")
                        if out is None or isinstance(out, str):
                            continue
                        if not isinstance(out, list):
                            return 400, f"unsupported function_call_output type: {type(out).__name__}"
                        for part in out:
                            if not isinstance(part, dict):
                                return 400, f"non-dict function_call_output part: {part!r}"
                            pt = part.get("type")
                            if pt in ("input_text", "output_text", "text"):
                                continue
                            if pt == "input_image" and isinstance(part.get("image_url"), str) and part["image_url"].strip():
                                continue
                            return 400, f"unsupported function_call_output part: {pt}"
                    else:
                        return 400, f"unsupported responses input item: {it}"
            return 200, "ok"

        # 1) Anthropic 全量脏载荷：服务端工具 + system 非文本 + 各种已知与未来未知块 + 非 base64 image
        anth_dirty = {
            "model": "qwen4-35b-a3b-uncensored[1m]",
            "system": [
                {"type": "text", "text": "You are helpful."},
                {"type": "document", "title": "sys.png", "source": {"type": "base64", "media_type": "image/png", "data": png_b64}},
            ],
            "tools": [
                {"name": "Read", "input_schema": {"type": "object"}, "defer_loading": True},
                {"type": "web_search_20250305", "name": "web_search", "cache_control": {"type": "ephemeral"}},
                {"type": "web_fetch_20250910", "name": "web_fetch"},
                {"type": "code_execution_20250522", "name": "code_execution"},
                {"type": "bash_20250124", "name": "bash"},
                {"type": "memory_20250818", "name": "memory"},
            ],
            "tool_choice": {"type": "tool", "name": "web_search"},
            "messages": [
                {
                    "role": "user",
                    "content": [
                        {"type": "text", "text": "检查所有新块"},
                        {"type": "image", "source": {"type": "file", "file_id": "file_img_01"}},
                        {"type": "image", "source": {"type": "url", "url": "https://example.com/p.png?token=tok_secret_123"}},
                        {"type": "future_top_block_2027", "title": "未来块", "data": pdf_b64},
                    ],
                },
                {
                    "role": "assistant",
                    "content": [
                        {"type": "server_tool_use", "id": "ws_1", "name": "web_search", "input": {"query": "colab ninfer"}},
                        {
                            "type": "web_search_tool_result",
                            "tool_use_id": "ws_1",
                            "content": [{"type": "web_search_result", "title": "NInfer Docs", "url": "https://example.com/docs?api_key=k999"}],
                        },
                        {
                            "type": "code_execution_tool_result",
                            "tool_use_id": "ce_1",
                            "content": {"stdout": "42", "stderr": ""},
                        },
                        {"type": "mcp_tool_use", "id": "mcp_1", "name": "db_query", "input": {"query": "select 1"}},
                        {"type": "mcp_tool_result", "tool_use_id": "mcp_1", "content": [{"type": "text", "text": "ok"}]},
                        {"type": "compaction", "content": "前文压缩摘要"},
                        {"type": "tool_use", "id": "tu_1", "name": "Read", "input": {"path": "a.pdf"}},
                    ],
                },
                {
                    "role": "user",
                    "content": [
                        {
                            "type": "tool_result",
                            "tool_use_id": "tu_1",
                            "content": [
                                {"type": "document", "source": {"type": "base64", "media_type": "application/pdf", "data": pdf_b64}},
                                {"type": "image", "source": {"type": "file", "file_id": "file_tr_img"}},
                                {"type": "future_tr_block_2027", "file_id": "file_f27", "data": pdf_b64},
                            ],
                        }
                    ],
                },
            ],
        }
        anth_snap = copy.deepcopy(anth_dirty)
        anth_clean = cp_mod.sanitize_messages_payload(anth_dirty)
        self.assertEqual(anth_dirty, anth_snap)
        self.assertEqual(_assert_strict_anthropic_whitelist(anth_clean), (200, "ok"))
        # 幂等性：二次清洗必须零修改直接返回同一引用
        self.assertIs(cp_mod.sanitize_messages_payload(anth_clean), anth_clean)
        # 敏感信息脱敏验证
        anth_dump = json.dumps(anth_clean, ensure_ascii=False)
        self.assertNotIn("tok_secret_123", anth_dump)
        self.assertNotIn("k999", anth_dump)
        self.assertNotIn(pdf_b64[:24], anth_dump)
        self.assertEqual([t["name"] for t in anth_clean["tools"]], ["Read"])
        self.assertEqual(anth_clean["tools"][0].get("cache_control"), {"type": "ephemeral"})
        self.assertEqual(anth_clean["tool_choice"], {"type": "auto"})

        # 常规纯净 Anthropic 请求：直接返回原 payload 引用（100% 零复制）
        anth_pure = {
            "model": "qwen4-35b-a3b-uncensored",
            "system": [{"type": "text", "text": "sys"}],
            "tools": [{"name": "Read", "input_schema": {"type": "object"}}],
            "messages": [
                {"role": "user", "content": [{"type": "text", "text": "hi"}, {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": png_b64}}]},
                {"role": "assistant", "content": [{"type": "thinking", "thinking": "t"}, {"type": "tool_use", "id": "1", "name": "Read", "input": {}}]},
                {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "1", "content": [{"type": "text", "text": "done"}]}]},
            ],
        }
        self.assertIs(cp_mod.sanitize_messages_payload(anth_pure), anth_pure)

        # 2) OpenAI Chat Completions (/v1/chat/completions) 全量脏载荷
        oai_chat_dirty = {
            "model": "qwen4-35b-a3b-uncensored[1m]",
            "tools": [
                {"type": "function", "function": {"name": "get_weather", "parameters": {"type": "object"}}},
                {"type": "web_search_preview"},
                {"type": "code_interpreter"},
            ],
            "tool_choice": {"type": "web_search_preview"},
            "messages": [
                {
                    "role": "user",
                    "content": [
                        {"type": "text", "text": "请分析文件"},
                        {"type": "image_url", "image_url": {"url": f"data:image/png;base64,{png_b64}"}},
                        {"type": "file", "file": {"filename": "doc.pdf", "file_data": f"data:application/pdf;base64,{pdf_b64}"}},
                        {"type": "file", "file": {"filename": "note.md", "file_data": f"data:text/markdown;base64,{md_b64}"}},
                        {"type": "file", "file": {"filename": "pic.png", "file_data": png_b64}},
                        {"type": "file", "file": {"filename": "cloud.pdf", "file_id": "file-abc123"}},
                        {"type": "input_audio", "input_audio": {"format": "wav", "data": audio_b64}},
                        {"type": "refusal", "refusal": "cannot comply"},
                        {"type": "future_chat_part_2027", "title": "未知聊天块", "data": pdf_b64},
                    ],
                }
            ],
        }
        chat_snap = copy.deepcopy(oai_chat_dirty)
        chat_clean = cp_mod.sanitize_openai_payload(oai_chat_dirty, path="/v1/chat/completions")
        self.assertEqual(oai_chat_dirty, chat_snap)
        self.assertEqual(_assert_strict_openai_chat_whitelist(chat_clean), (200, "ok"))
        self.assertIs(cp_mod.sanitize_openai_payload(chat_clean, path="/v1/chat/completions"), chat_clean)
        self.assertEqual(chat_clean["model"], "qwen4-35b-a3b-uncensored")
        self.assertEqual(chat_clean["tool_choice"], "auto")
        self.assertEqual(len(chat_clean["tools"]), 1)
        chat_parts = chat_clean["messages"][0]["content"]
        self.assertIn("# 说明\nhello world", chat_parts[3]["text"])
        self.assertEqual(chat_parts[4]["type"], "image_url")
        chat_dump = json.dumps(chat_clean, ensure_ascii=False)
        self.assertNotIn(pdf_b64[:24], chat_dump)
        self.assertNotIn(audio_b64[:24], chat_dump)

        oai_chat_pure = {
            "model": "qwen4-35b-a3b-uncensored",
            "tools": [{"type": "function", "function": {"name": "ping", "parameters": {"type": "object"}}}],
            "messages": [{"role": "user", "content": [{"type": "text", "text": "hello"}]}],
        }
        self.assertIs(cp_mod.sanitize_openai_payload(oai_chat_pure, path="/v1/chat/completions"), oai_chat_pure)

        # 3) OpenAI Responses (/v1/responses) 全量脏载荷
        oai_resp_dirty = {
            "model": "qwen4-35b-a3b-uncensored[256k]",
            "tools": [
                {"type": "function", "name": "run_sql", "parameters": {"type": "object"}},
                {"type": "web_search_preview_2025_03_11"},
                {"type": "file_search"},
            ],
            "tool_choice": {"type": "file_search"},
            "input": [
                {
                    "type": "message",
                    "role": "user",
                    "content": [
                        {"type": "input_text", "text": "检查响应协议"},
                        {"type": "input_image", "image_url": f"data:image/png;base64,{png_b64}"},
                        {"type": "input_image", "file_id": "file_resp_img"},
                        {"type": "input_file", "filename": "a.pdf", "file_data": f"data:application/pdf;base64,{pdf_b64}"},
                        {"type": "input_file", "filename": "b.md", "file_data": f"data:text/markdown;base64,{md_b64}"},
                        {"type": "input_audio", "input_audio": {"format": "mp3", "data": audio_b64}},
                        {"type": "future_resp_part_2027", "data": pdf_b64},
                    ],
                },
                {"type": "web_search_call", "id": "ws_call_1", "status": "completed"},
                {"type": "reasoning", "id": "rs_1", "summary": []},
                {"type": "function_call", "call_id": "fc_1", "name": "run_sql", "arguments": "{}"},
                {
                    "type": "function_call_output",
                    "call_id": "fc_1",
                    "output": [
                        {"type": "input_text", "text": "row=1"},
                        {"type": "input_file", "filename": "out.pdf", "file_data": f"data:application/pdf;base64,{pdf_b64}"},
                        {"type": "future_fco_part", "data": pdf_b64},
                    ],
                },
            ],
        }
        resp_snap = copy.deepcopy(oai_resp_dirty)
        resp_clean = cp_mod.sanitize_openai_payload(oai_resp_dirty, path="/v1/responses")
        self.assertEqual(oai_resp_dirty, resp_snap)
        self.assertEqual(_assert_strict_openai_responses_whitelist(resp_clean), (200, "ok"))
        self.assertIs(cp_mod.sanitize_openai_payload(resp_clean, path="/v1/responses"), resp_clean)
        self.assertEqual(resp_clean["tool_choice"], "auto")
        self.assertEqual(len(resp_clean["tools"]), 1)
        resp_dump = json.dumps(resp_clean, ensure_ascii=False)
        self.assertIn("# 说明\nhello world", resp_clean["input"][0]["content"][4]["text"])
        self.assertNotIn(pdf_b64[:24], resp_dump)
        self.assertNotIn(audio_b64[:24], resp_dump)

        oai_resp_pure = {
            "model": "qwen4-35b-a3b-uncensored",
            "input": [{"type": "message", "role": "user", "content": [{"type": "input_text", "text": "hi"}]}],
        }
        self.assertIs(cp_mod.sanitize_openai_payload(oai_resp_pure, path="/v1/responses"), oai_resp_pure)

        # 4) 400 骨架诊断日志脱敏与防换行注入校验：含结构字段与块名，零正文/零密钥/零 base64/零换行
        fake_skel_tok = "sk" + "-demo-skel-12345678901234567890"
        evil_skel_payload = {
            "model": "qwen4",
            f"bad\nkey Bearer {fake_skel_tok}": 1,
            "system": [{"type": "text", "text": "secret_sys"}, {"type": "document"}],
            "messages": anth_dirty["messages"],
            "input": [{"type": "function_call_output", "output": [{"type": "input_text", "text": "x"}]}],
        }
        skel = cp_mod._summarize_payload_skeleton(evil_skel_payload)
        self.assertIn("keys=[", skel)
        self.assertIn("system=[", skel)
        self.assertIn("tool_result(", skel)
        self.assertIn("function_call_output(", skel)
        self.assertNotIn("\n", skel)
        self.assertNotIn("\r", skel)
        self.assertNotIn("检查所有新块", skel)
        self.assertNotIn("tok_secret_123", skel)
        self.assertNotIn(fake_skel_tok, skel)
        self.assertNotIn(pdf_b64[:20], skel)
        self.assertLessEqual(len(skel), 810)

        # 4.5) Round 1 审查 P0/P1/P2 全量反例回归
        # P0: 非字符串 unhashable type ([] / {}) 绝不抛 TypeError 崩溃
        for unhash_anth in (
            {"model": "m", "messages": [{"role": "user", "content": [{"type": []}, {"type": {}}]}]},
            {"model": "m", "system": [{"type": []}, "bare", 123, None], "messages": [{"role": "user", "content": [{"type": "tool_result", "tool_use_id": "1", "content": [{"type": []}]}]}]},
        ):
            res_u = cp_mod.sanitize_messages_payload(unhash_anth)
            self.assertEqual(_assert_strict_anthropic_whitelist(res_u), (200, "ok"))
            self.assertIs(cp_mod.sanitize_messages_payload(res_u), res_u)

        unhash_chat = {"model": "m", "messages": [{"role": "user", "content": [{"type": []}, "bare", None]}]}
        res_uc = cp_mod.sanitize_openai_payload(unhash_chat, path="/v1/chat/completions")
        self.assertEqual(_assert_strict_openai_chat_whitelist(res_uc), (200, "ok"))

        unhash_resp = {
            "model": "m",
            "input": [
                {"type": [], "summary": [{"type": "summary_text", "text": "保留列表摘要"}]},
                "bare_input",
                None,
                {"type": "message", "role": "user", "content": [{"type": {}}, "bare_part", None]},
                {"type": "function_call_output", "call_id": "c1", "output": {"type": "input_file", "filename": "x.pdf", "file_data": f"data:application/pdf;base64,{pdf_b64}"}},
            ],
        }
        res_ur = cp_mod.sanitize_openai_payload(unhash_resp, path="/v1/responses")
        self.assertEqual(_assert_strict_openai_responses_whitelist(res_ur), (200, "ok"))
        self.assertIn("保留列表摘要", res_ur["input"][0]["content"][0]["text"])

        # P1-1: 大 base64 file_data / data:application/pdf;base64,... 不污染 gateway token 估算
        big_pdf_b64 = base64.b64encode(b"%PDF-1.7\n" + b"Q" * (900 * 1024)).decode("ascii")
        big_oai_body = json.dumps({
            "model": "qwen4",
            "messages": [{"role": "user", "content": [{"type": "file", "file": {"filename": "big.pdf", "file_data": f"data:application/pdf;base64,{big_pdf_b64}"}}]}],
        }).encode("utf-8")
        _, _, est_tok_oai = gw_mod.extract_routing_hints("application/json", big_oai_body)
        self.assertLess(est_tok_oai, 2000)

        big_anth_body = json.dumps({
            "model": "qwen4",
            "messages": [{"role": "user", "content": [{"type": "document", "source": {"type": "url", "url": f"data:application/pdf;base64,{big_pdf_b64}"}}]}],
        }).encode("utf-8")
        _, _, est_tok_anth = gw_mod.extract_routing_hints("application/json", big_anth_body)
        self.assertLess(est_tok_anth, 2000)

        # P1-3: OpenAI tools 未变时的非法 tool_choice、空 function name、无 type 的 function 工具及非 dict 项
        oai_tc_case = {
            "model": "qwen4",
            "tools": [{"type": "function", "function": {"name": "ping", "parameters": {"type": "object"}}}],
            "tool_choice": {"type": "web_search_preview"},
            "messages": [{"role": "user", "content": "hi"}],
        }
        res_tc1 = cp_mod.sanitize_openai_payload(oai_tc_case, path="/v1/chat/completions")
        self.assertEqual(res_tc1["tool_choice"], "auto")

        oai_tc_empty_name = {
            "model": "qwen4",
            "tools": [{"function": {"name": "ping"}}, "bad_tool_junk"],
            "tool_choice": {"type": "function", "function": {}},
            "messages": [{"role": "user", "content": "hi"}],
        }
        res_tc2 = cp_mod.sanitize_openai_payload(oai_tc_empty_name, path="/v1/chat/completions")
        self.assertEqual(len(res_tc2["tools"]), 1)
        self.assertEqual(res_tc2["tools"][0]["type"], "function")
        self.assertEqual(res_tc2["tool_choice"], "auto")

        # P1-4 & P1-5: 角色图片限制、畸形图片、单 dict tool_result.content、带空白 " custom " 工具
        anth_role_edge = {
            "model": "qwen4",
            "tools": [{"type": " custom ", "name": "bad_ws"}, {"name": "Read", "input_schema": {"type": "object"}}],
            "messages": [
                {"role": "assistant", "content": [
                    {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": png_b64}},
                    {"type": "document", "source": {"type": "base64", "media_type": "image/png", "data": png_b64}},
                ]},
                {"role": "user", "content": [
                    {"type": "image", "source": {"type": "base64", "media_type": "image/svg+xml", "data": png_b64}},
                    {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": "=="}},
                    {"type": "tool_result", "tool_use_id": "t1", "content": {"type": "document", "source": {"type": "text", "data": "single-dict-doc"}}},
                    "bare_user_str",
                ]},
            ],
        }
        res_are = cp_mod.sanitize_messages_payload(anth_role_edge)
        self.assertEqual(_assert_strict_anthropic_whitelist(res_are), (200, "ok"))
        self.assertEqual([t["name"] for t in res_are["tools"]], ["Read"])
        # assistant 绝不产出 image 块且文案准确
        self.assertTrue(all(b["type"] == "text" for b in res_are["messages"][0]["content"]))
        self.assertIn("role or context", res_are["messages"][0]["content"][0]["text"])
        # user 畸形 svg / "==" image 降级为 text，单 dict tool_result 规约为 list[text]
        self.assertEqual(res_are["messages"][1]["content"][0]["type"], "text")
        self.assertEqual(res_are["messages"][1]["content"][1]["type"], "text")
        self.assertEqual(res_are["messages"][1]["content"][2]["content"][0]["text"], "single-dict-doc")

        # OpenAI Chat / Responses 非 user 角色图片降级与畸形 image_url 降级
        chat_role_img = {
            "model": "qwen4",
            "messages": [
                {"role": "assistant", "content": [{"type": "image_url", "image_url": {"url": f"data:image/png;base64,{png_b64}"}}]},
                {"role": "user", "content": [{"type": "image_url", "image_url": {"url": ""}}, {"type": "image_url"}]},
            ],
        }
        res_cri = cp_mod.sanitize_openai_payload(chat_role_img, path="/v1/chat/completions")
        self.assertTrue(all(p["type"] == "text" for m in res_cri["messages"] for p in m["content"]))

        resp_role_img = {
            "model": "qwen4",
            "input": [
                {"type": "message", "role": "system", "content": [{"type": "input_image", "image_url": f"data:image/png;base64,{png_b64}"}]},
                {"type": "message", "role": "assistant", "content": [{"type": "input_image", "image_url": f"data:image/png;base64,{png_b64}"}]},
            ],
        }
        res_rri = cp_mod.sanitize_openai_payload(resp_role_img, path="/v1/responses")
        self.assertEqual(res_rri["input"][0]["content"][0]["type"], "input_text")
        self.assertEqual(res_rri["input"][1]["content"][0]["type"], "output_text")

        # P2: strip_old_images_for_fallback 保留 image 块上的 cache_control；gateway 媒体路由零触碰
        cc_img_payload = {
            "messages": [
                {"role": "user", "content": [{"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": png_b64}, "cache_control": {"type": "ephemeral"}}]},
                {"role": "user", "content": [{"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": png_b64}}]},
            ]
        }
        stripped_cc, ch_cc = cp_mod.strip_old_images_for_fallback(cc_img_payload)
        self.assertTrue(ch_cc)
        self.assertEqual(stripped_cc["messages"][0]["content"][0].get("cache_control"), {"type": "ephemeral"})

        raw_media = json.dumps({"model": "sd", "messages": [{"role": "user", "content": [{"type": "document"}]}]}).encode("utf-8")
        self.assertIs(gw_mod.sanitize_llm_request_body("/v1/images/generations", "application/json", raw_media, {"engine": "sd.cpp"}), raw_media)
        self.assertIs(gw_mod.sanitize_llm_request_body("/v1/videos", "application/json", raw_media, {"engine": "vllm-omni"}), raw_media)
        self.assertIs(gw_mod.sanitize_llm_request_body("/v1/messages", "multipart/form-data; boundary=x", raw_media, {"engine": "ninfer-all"}), raw_media)
        self.assertIs(gw_mod.sanitize_llm_request_body("/v1/messages", "application/json", raw_media, {"engine": "sd.cpp"}), raw_media)

        # 4.6) Round 2 复审 P1-1 / P1-2 / P1-3 / P2-2 全部反例回归
        # P1-1: OpenAI tool_choice 4 处边界（{"type":"none"}、大写空白 " FUNCTION "、垃圾 tools 清空 + "required"/非法串/123、kept_names 空集短路）
        r2_oai_1 = cp_mod.sanitize_openai_payload(
            {"model": "q", "tools": [{"type": "web_search_preview"}], "tool_choice": {"type": "none"}, "messages": [{"role": "user", "content": "hi"}]},
            path="/v1/chat/completions",
        )
        self.assertEqual(r2_oai_1["tool_choice"], "none")
        self.assertEqual(_assert_strict_openai_chat_whitelist(r2_oai_1), (200, "ok"))

        r2_oai_2 = cp_mod.sanitize_openai_payload(
            {"model": "q", "tools": [{"type": "function", "function": {"name": "ping"}}], "tool_choice": {"type": " FUNCTION ", "function": {"name": "ping"}}, "messages": [{"role": "user", "content": "hi"}]},
            path="/v1/chat/completions",
        )
        self.assertEqual(r2_oai_2["tool_choice"]["type"], "function")
        self.assertEqual(_assert_strict_openai_chat_whitelist(r2_oai_2), (200, "ok"))

        for bad_tc in ("required", "web_search_preview", 123):
            r2_oai_3 = cp_mod.sanitize_openai_payload(
                {"model": "q", "tools": ["junk"], "tool_choice": bad_tc, "messages": [{"role": "user", "content": "hi"}]},
                path="/v1/chat/completions",
            )
            self.assertNotIn("tool_choice", r2_oai_3)
            self.assertEqual(r2_oai_3["tools"], [])
            self.assertEqual(_assert_strict_openai_chat_whitelist(r2_oai_3), (200, "ok"))

        r2_oai_4 = cp_mod.sanitize_openai_payload(
            {"model": "q", "tools": [{"type": "function", "function": {}}], "tool_choice": {"type": "function", "function": {"name": "ghost"}}, "messages": [{"role": "user", "content": "hi"}]},
            path="/v1/chat/completions",
        )
        self.assertEqual(r2_oai_4["tools"], [])
        self.assertNotIn("tool_choice", r2_oai_4)
        self.assertEqual(_assert_strict_openai_chat_whitelist(r2_oai_4), (200, "ok"))

        r2_oai_4b = cp_mod.sanitize_openai_payload(
            {"model": "q", "tools": [{"type": "function", "function": {"name": "real_fn"}}], "tool_choice": {"type": "function", "function": {"name": "ghost"}}, "messages": [{"role": "user", "content": "hi"}]},
            path="/v1/chat/completions",
        )
        self.assertEqual(r2_oai_4b["tool_choice"], "auto")
        self.assertEqual(_assert_strict_openai_chat_whitelist(r2_oai_4b), (200, "ok"))

        # P1-2: Anthropic 非 dict tools 垃圾项剔除 + tool_choice 独立于 removed_server_tool 校验
        r2_anth_1 = cp_mod.sanitize_messages_payload({
            "model": "q",
            "tools": ["junk", None, {"name": "Read", "input_schema": {"type": "object"}}],
            "tool_choice": {"type": "tool", "name": "ghost", "disable_parallel_tool_use": True},
            "messages": [{"role": "user", "content": "hi"}],
        })
        self.assertEqual(_assert_strict_anthropic_whitelist(r2_anth_1), (200, "ok"))
        self.assertEqual(len(r2_anth_1["tools"]), 1)
        self.assertEqual(r2_anth_1["tool_choice"], {"type": "auto", "disable_parallel_tool_use": True})

        r2_anth_2 = cp_mod.sanitize_messages_payload({
            "model": "q",
            "tools": [{"type": "web_search_20250305"}, "junk"],
            "tool_choice": {"type": "web_search_20250305"},
            "messages": [{"role": "user", "content": "hi"}],
        })
        self.assertEqual(_assert_strict_anthropic_whitelist(r2_anth_2), (200, "ok"))
        self.assertNotIn("tool_choice", r2_anth_2)

        r2_anth_3 = cp_mod.sanitize_messages_payload({
            "model": "q",
            "tools": [],
            "tool_choice": {"type": "any"},
            "messages": [{"role": "user", "content": "hi"}],
        })
        self.assertEqual(_assert_strict_anthropic_whitelist(r2_anth_3), (200, "ok"))
        self.assertNotIn("tool_choice", r2_anth_3)

        # P1-3 & P2-2: 非字符串/超大含密钥 type 脱敏截断；assistant 内畸形 tool_result 禁图
        evil_blob = "A" * 2000
        fake_type_tok = "sk" + "-demo-type-token-99999"
        fake_title_tok = "sk" + "-demo-title-token-88888"
        r2_secret = cp_mod.sanitize_messages_payload({
            "model": "q",
            "messages": [
                {
                    "role": "assistant",
                    "content": [
                        {"type": {"auth": f"Bearer {fake_type_tok}", "blob": evil_blob}, "title": f"Bearer {fake_title_tok}"},
                        {"type": ("x" * 200) + "_tool_result", "content": "ok"},
                        {"type": "tool_result", "tool_use_id": "bad_asst", "content": [{"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": png_b64}}]},
                    ],
                }
            ],
        })
        self.assertEqual(_assert_strict_anthropic_whitelist(r2_secret), (200, "ok"))
        r2_dump = json.dumps(r2_secret, ensure_ascii=False)
        self.assertNotIn(fake_type_tok, r2_dump)
        self.assertNotIn(fake_title_tok, r2_dump)
        self.assertNotIn("A" * 200, r2_dump)
        self.assertLess(len(r2_secret["messages"][0]["content"][1]["text"]), 200)
        self.assertEqual(r2_secret["messages"][0]["content"][2]["content"][0]["type"], "text")

        # 4.7) 深度逐文件审查根因回归：image 规范回写、tool_choice 规范名与同名共存、非 list 畸形容器、非 base64 data URI、元数据脱敏、gateway 长文估算与冷却恢复
        unpadded_multiline_png = base64.b64encode(b"\x89PNG\r\n\x1a\n12").decode("ascii").rstrip("=")
        unpadded_multiline_png = unpadded_multiline_png[:6] + "\n" + unpadded_multiline_png[6:]
        fake_sys_tok = "sk" + "-demo-sys-12345678901234567890"
        fake_q_tok = "sk" + "-demo-query-12345678901234567890"
        fake_ref_tok = "sk" + "-demo-ref-12345678901234567890"
        r4_anth = cp_mod.sanitize_messages_payload({
            "model": "qwen4",
            "system": {"type": "document", "title": f'bad"title\nBearer {fake_sys_tok}', "source": {"type": "text", "data": "sys-body"}},
            "tools": [
                {"name": "WebSearch", "input_schema": {"type": "object"}},
                {"type": "web_search_20250305", "name": "websearch"},
                {"input_schema": {"type": "object"}},  # 缺 name 畸形工具应被剔除
            ],
            "tool_choice": {"type": "tool", "name": " websearch "},
            "messages": [
                "non_dict_msg_junk",
                {"role": "user", "content": {"type": "image", "source": {"type": "base64", "media_type": "IMAGE/PNG; charset=utf-8", "data": unpadded_multiline_png}}},
                {"role": "developer", "content": [{"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": png_b64}}]},
                {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t9", "content": 12345}]},
                {"role": "assistant", "content": [
                    {"type": "server_tool_use", "name": "tool_search_tool_bm25", "input": {"query": f"Bearer {fake_q_tok}\nline2"}},
                    {"type": "tool_reference", "tool_name": f"Bearer {fake_ref_tok}"},
                ]},
                {"role": "user", "content": [
                    {"type": "document", "source": {"type": "content", "content": [{"type": "text", "text": ""}, {"type": "text", "text": "real-body", "cache_control": {"type": "ephemeral"}}]}, "cache_control": {"type": "ephemeral"}},
                ]},
            ],
        })
        self.assertEqual(_assert_strict_anthropic_whitelist(r4_anth), (200, "ok"))
        self.assertIs(cp_mod.sanitize_messages_payload(r4_anth), r4_anth)
        # 同名自定义工具 WebSearch 与被移除服务端工具 web_search_20250305 共存：保留自定义工具并将 tool_choice 规范回写为精确名
        self.assertEqual([t["name"] for t in r4_anth["tools"]], ["WebSearch"])
        self.assertEqual(r4_anth["tool_choice"], {"type": "tool", "name": "WebSearch"})
        # 顶层多行/无 padding/大写带参 image 块已规范回写
        norm_img = r4_anth["messages"][0]["content"][0]
        self.assertEqual(norm_img["source"]["media_type"], "image/png")
        self.assertNotIn("\n", norm_img["source"]["data"])
        self.assertEqual(len(norm_img["source"]["data"]) % 4, 0)
        # 非 user 角色 (developer) 禁图；标量 tool_result.content 转 str
        self.assertEqual(r4_anth["messages"][1]["content"][0]["type"], "text")
        self.assertEqual(r4_anth["messages"][2]["content"][0]["content"], "12345")
        # 复合 document 跳过空 text: "" 且只保留 1 个 cache_control
        self.assertEqual(len(r4_anth["messages"][4]["content"]), 1)
        self.assertEqual(r4_anth["messages"][4]["content"][0]["text"], "real-body")
        r4_dump = json.dumps(r4_anth, ensure_ascii=False)
        self.assertNotIn(fake_sys_tok, r4_dump)
        self.assertNotIn(fake_q_tok, r4_dump)
        self.assertNotIn(fake_ref_tok, r4_dump)

        # 全 None system 弹出；OpenAI 非 base64 data URI、空 PDF base64、非法 UTF-8 伪装 text、Chat/Responses tool_choice 形态规约
        r4_none_sys = cp_mod.sanitize_messages_payload({"model": "q", "system": [None], "messages": [{"role": "user", "content": "hi"}]})
        self.assertNotIn("system", r4_none_sys)

        bad_utf8_b64 = base64.b64encode(b"\xff\xfe\xfd\xfc").decode("ascii")
        r4_chat = cp_mod.sanitize_openai_payload(
            {
                "model": "q",
                "tools": [{"type": "function", "function": {"name": "CalcTool"}}, {"type": "function", "function": {}}],
                "tool_choice": {"type": "function", "name": " calctool "},
                "messages": [
                    "bad_msg",
                    {"role": "user", "content": [
                        {"type": "file", "file": {"filename": "../dir/notes\"bad.txt", "file_data": "data:text/plain;charset=utf-8,hello%20world"}},
                        {"type": "file", "file": {"filename": "empty.pdf", "file_data": "data:application/pdf;base64,"}},
                        {"type": "file", "file": {"filename": "bin.txt", "file_data": f"data:text/plain;base64,{bad_utf8_b64}"}},
                    ]},
                ],
            },
            path="/v1/chat/completions",
        )
        self.assertEqual(_assert_strict_openai_chat_whitelist(r4_chat), (200, "ok"))
        self.assertEqual(r4_chat["tool_choice"], {"type": "function", "function": {"name": "CalcTool"}})
        self.assertIn("hello world", r4_chat["messages"][0]["content"][0]["text"])
        self.assertNotIn("../dir", r4_chat["messages"][0]["content"][0]["text"])
        self.assertNotIn("size=", r4_chat["messages"][0]["content"][1]["text"])
        self.assertIn("[File omitted:", r4_chat["messages"][0]["content"][2]["text"])

        r4_resp = cp_mod.sanitize_openai_payload(
            {
                "model": "q",
                "tools": [{"type": "function", "name": "RunSql"}],
                "tool_choice": {"type": "function", "function": {"name": "runsql"}},
                "input": {"type": "function_call_output", "call_id": "c9", "output": 999},
            },
            path="/v1/responses",
        )
        self.assertEqual(_assert_strict_openai_responses_whitelist(r4_resp), (200, "ok"))
        self.assertEqual(r4_resp["tool_choice"], {"type": "function", "name": "RunSql"})
        self.assertEqual(r4_resp["input"][0]["output"], "999")

        # strip_old_thinking_for_fallback 保留全 thinking 替换时的 cache_control
        th_cc = {
            "messages": [
                {"role": "assistant", "content": [{"type": "thinking", "thinking": "old", "cache_control": {"type": "ephemeral"}}]},
                {"role": "assistant", "content": [{"type": "thinking", "thinking": "new"}]},
            ]
        }
        th_out, th_ch = cp_mod.strip_old_thinking_for_fallback(th_cc)
        self.assertTrue(th_ch)
        self.assertEqual(th_out["messages"][0]["content"][0].get("cache_control"), {"type": "ephemeral"})

        # gateway: 长纯文本 document 正确计入 token，/v1/responses 提取 session_key，模块加载冷却可恢复
        long_text_doc = json.dumps({
            "model": "qwen4",
            "messages": [{"role": "user", "content": [{"type": "document", "source": {"type": "text", "data": "x" * 180000}}]}],
        }).encode("utf-8")
        _, _, est_long_doc = gw_mod.extract_routing_hints("application/json", long_text_doc)
        self.assertGreater(est_long_doc, 50000)

        resp_sess_body = json.dumps({
            "model": "qwen4",
            "instructions": "Be concise.",
            "input": [{"type": "message", "role": "user", "content": [{"type": "input_text", "text": "hello responses"}]}],
        }).encode("utf-8")
        _, sk_resp, _ = gw_mod.extract_routing_hints("application/json", resp_sess_body)
        self.assertTrue(len(sk_resp) == 16)
        resp_dict_body = json.dumps({
            "model": "qwen4",
            "input": {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "hello single dict"}]},
        }).encode("utf-8")
        resp_list_body = json.dumps({
            "model": "qwen4",
            "input": [{"type": "message", "role": "user", "content": [{"type": "input_text", "text": "hello single dict"}]}],
        }).encode("utf-8")
        _, sk_single_dict, _ = gw_mod.extract_routing_hints("application/json", resp_dict_body)
        _, sk_single_list, _ = gw_mod.extract_routing_hints("application/json", resp_list_body)
        self.assertEqual(len(sk_single_dict), 16)
        self.assertEqual(sk_single_dict, sk_single_list)

        # 验证 _load_compat_proxy_module 在冷却到期后可自动恢复（非永久毒化）
        orig_mod = gw_mod._COMPAT_PROXY_MOD
        orig_retry = gw_mod._COMPAT_PROXY_RETRY_AFTER
        try:
            gw_mod._COMPAT_PROXY_MOD = None
            gw_mod._COMPAT_PROXY_RETRY_AFTER = time.monotonic() + 60.0
            self.assertIsNone(gw_mod._load_compat_proxy_module())
            gw_mod._COMPAT_PROXY_RETRY_AFTER = 0.0
            self.assertIsNotNone(gw_mod._load_compat_proxy_module())
        finally:
            gw_mod._COMPAT_PROXY_MOD = orig_mod
            gw_mod._COMPAT_PROXY_RETRY_AFTER = orig_retry

        # 4.8) 复审新增反例：ReDoS 线性性能、恶意 data: URI MIME 净化、非 str refusal 脱敏、非 list tools 骨架
        t0 = time.monotonic()
        red_long = cp_mod.redact_sensitive("A" * 40000)
        red_meta = cp_mod._sanitize_meta_text("A" * 40000, max_chars=200)
        elapsed_red = time.monotonic() - t0
        self.assertLess(elapsed_red, 0.2, f"redact_sensitive ReDoS regression: {elapsed_red:.3f}s")
        self.assertEqual(red_long, "[REDACTED_BASE64]")
        self.assertEqual(red_meta, "[REDACTED_BASE64]")

        fake_mime_tok = "sk" + "-demo-mime-1234567890"
        fake_ref_chat_tok = "sk" + "-demo-refusal-999999"
        fake_ref_resp_tok = "sk" + "-demo-resp-refusal-999"
        evil_mime_chat = cp_mod.sanitize_openai_payload(
            {
                "model": "q",
                "messages": [{
                    "role": "user",
                    "content": [
                        {"type": "file", "file": {"filename": "a.bin", "file_data": f"data:application/pdf\nINJECT Bearer {fake_mime_tok};base64,AAAA"}},
                        {"type": "file", "file": {"filename": "b.bin", "file_data": 'data:application/pdf"evil;base64,AAAA'}},
                        {"type": "refusal", "refusal": {"auth": f"Bearer {fake_ref_chat_tok}", "blob": "A" * 500}},
                    ],
                }],
            },
            path="/v1/chat/completions",
        )
        self.assertEqual(_assert_strict_openai_chat_whitelist(evil_mime_chat), (200, "ok"))
        evil_chat_txt = evil_mime_chat["messages"][0]["content"][0]["text"]
        self.assertNotIn("\n", evil_chat_txt)
        self.assertNotIn(fake_mime_tok, evil_chat_txt)
        self.assertNotIn('pdf"evil', evil_mime_chat["messages"][0]["content"][1]["text"])
        self.assertEqual(evil_mime_chat["messages"][0]["content"][2]["text"], "[Refusal]")

        evil_ref_resp = cp_mod.sanitize_openai_payload(
            {
                "model": "q",
                "input": [{"type": "message", "role": "assistant", "content": [{"type": "refusal", "refusal": {"secret": fake_ref_resp_tok}}]}],
            },
            path="/v1/responses",
        )
        self.assertEqual(_assert_strict_openai_responses_whitelist(evil_ref_resp), (200, "ok"))
        self.assertEqual(evil_ref_resp["input"][0]["content"][0]["text"], "[Refusal]")

        skel_non_list_tools = cp_mod._summarize_payload_skeleton({"model": "q", "tools": 123, "messages": [{"role": "user", "content": "hi"}]})
        self.assertIn("tools=int", skel_non_list_tools)

        # 5) 真实 HTTP 接缝：本地 UnifiedModelGateway 直连严格上游 Mock（模拟老 Colab 无新版 compat_proxy）+ 双跳幂等验证
        received = []

        class StrictDualProtocolUpstream(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt, *args):
                return

            def do_GET(self):
                if self.path == "/health":
                    raw = b'{"status":"ok"}'
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                    return
                self.send_response(404)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def do_POST(self):
                cl = int(self.headers.get("Content-Length") or "0")
                raw_in = self.rfile.read(cl) if cl else b""
                payload = json.loads(raw_in.decode("utf-8")) if raw_in else {}
                received.append((self.path, raw_in, payload))
                clean_p = urllib.parse.urlsplit(self.path).path
                if clean_p.startswith("/v1/messages"):
                    code, reason = _assert_strict_anthropic_whitelist(payload)
                elif clean_p.startswith("/v1/responses"):
                    code, reason = _assert_strict_openai_responses_whitelist(payload)
                else:
                    code, reason = _assert_strict_openai_chat_whitelist(payload)
                if code != 200:
                    raw = json.dumps({"error": {"type": "invalid_request_error", "message": reason}}).encode("utf-8")
                    self.send_response(400)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                    return
                raw = json.dumps({"ok": True, "path": clean_p}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        up_srv, up_port = _start_mock_upstream(StrictDualProtocolUpstream)
        gw_port = _free_port()
        routes = [
            {
                "slot_id": 0,
                "session": "s-dual",
                "gpu": "a100",
                "host": "127.0.0.1",
                "port": up_port,
                "model_id": "qwen4-35b-a3b-uncensored",
                "model_name": "Qwen4",
                "modality": "text",
                "engine": "ninfer-all",
                "max_context": 262144,
                "state": "online",
            }
        ]
        gw = gw_mod.UnifiedModelGateway(lambda: routes, bind_host="127.0.0.1", port=gw_port, api_token="dual-tok")
        ok_start, start_err = gw.start()
        self.assertTrue(ok_start, start_err)
        proxy_srv = None
        try:
            # 反例：直连严格上游，三条协议脏载荷均必返 400
            for path_ep, dirty_p in (
                ("/v1/messages", anth_dirty),
                ("/v1/chat/completions", oai_chat_dirty),
                ("/v1/responses", oai_resp_dirty),
            ):
                st_raw, _, _ = _http_json(up_port, "POST", path_ep, body=dirty_p)
                self.assertEqual(st_raw, 400, f"expected raw upstream 400 on {path_ep}")
            received.clear()

            # 经本地 UnifiedModelGateway 转发三条协议脏载荷 -> 全部 200（旧 Colab 无需重装即生效），并记录单跳送达上游的原始字节
            auth_hdr = {"Authorization": "Bearer dual-tok"}
            single_hop_raw_by_path = {}
            for path_ep, dirty_p in (
                ("/v1/messages", anth_dirty),
                ("/v1/chat/completions", oai_chat_dirty),
                ("/v1/responses", oai_resp_dirty),
            ):
                received.clear()
                st_gw, _, body_gw = _http_json(gw_port, "POST", path_ep, headers=auth_hdr, body=dirty_p)
                self.assertEqual(st_gw, 200, f"gateway failed on {path_ep}: {body_gw}")
                self.assertEqual(body_gw, {"ok": True, "path": path_ep})
                single_hop_raw_by_path[path_ep] = received[-1][1]

            # 纯净请求经本地网关原字节零改写透传
            received.clear()
            pure_bytes = json.dumps(anth_pure, ensure_ascii=False, indent=2).encode("utf-8")
            conn = http.client.HTTPConnection("127.0.0.1", gw_port, timeout=5)
            conn.request(
                "POST",
                "/v1/messages",
                body=pure_bytes,
                headers={"Authorization": "Bearer dual-tok", "Content-Type": "application/json"},
            )
            r = conn.getresponse()
            r.read()
            conn.close()
            self.assertEqual(r.status, 200)
            self.assertEqual(received[-1][1], pure_bytes)

            # 双跳幂等验证：UnifiedModelGateway -> CompatProxyServer -> 严格上游 Mock，且第二跳送达上游字节与单跳完全一致
            with tempfile.TemporaryDirectory() as td:
                spec_p = Path(td) / "deploy-spec.json"
                spec_p.write_text(
                    json.dumps({"engine": "ninfer-all", "model_id": "qwen4-35b-a3b-uncensored", "max_context": 262144}),
                    encoding="utf-8",
                )
                proxy_port = _free_port()
                proxy_srv = cp_mod.CompatProxyServer(
                    ("127.0.0.1", proxy_port),
                    upstream_host="127.0.0.1",
                    upstream_port=up_port,
                    spec_path=str(spec_p),
                )
                threading.Thread(target=proxy_srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
                routes[0]["port"] = proxy_port
                for path_ep, dirty_p in (
                    ("/v1/messages", anth_dirty),
                    ("/v1/chat/completions", oai_chat_dirty),
                    ("/v1/responses", oai_resp_dirty),
                ):
                    received.clear()
                    st_2hop, _, body_2hop = _http_json(gw_port, "POST", path_ep, headers=auth_hdr, body=dirty_p)
                    self.assertEqual(st_2hop, 200, f"double-hop failed on {path_ep}: {body_2hop}")
                    self.assertEqual(received[-1][1], single_hop_raw_by_path[path_ep])
        finally:
            gw.stop()
            if proxy_srv is not None:
                _stop_server(proxy_srv)
            _stop_server(up_srv)

    def test_sd_cpp_compat_proxy_health_models_and_auth_isolation(self):
        """验证 sd.cpp 接入 compat_proxy：匿名 /health 内部鉴权探 /v1/models 返 200，业务接口严守 API Key 鉴权并映射 model_id。"""
        expected_key = "sd-secret-key-9527"
        model_loaded = {"ready": True}

        class MockSdServerHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return

            def _check_auth(self):
                auth = self.headers.get("Authorization") or ""
                if auth != f"Bearer {expected_key}":
                    raw = json.dumps({"error": {"code": 401, "message": "Invalid API Key"}}).encode("utf-8")
                    self.send_response(401)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                    return False
                return True

            def do_GET(self):
                if not self._check_auth():
                    return
                if self.path == "/health":
                    self.send_response(404)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                if self.path == "/v1/models":
                    items = [{"id": "sd-cpp-local", "object": "model", "owned_by": "local"}] if model_loaded["ready"] else []
                    raw = json.dumps({"data": items}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                    return
                self.send_response(404)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def do_POST(self):
                cl = int(self.headers.get("Content-Length") or "0")
                if cl > 0:
                    self.rfile.read(cl)
                if not self._check_auth():
                    return
                raw = json.dumps({"created": 1, "data": [{"b64_json": "AAAA"}]}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            spec_path = root / "deploy-spec.json"
            spec_path.write_text(
                json.dumps({
                    "engine": "sd.cpp",
                    "modality": "image",
                    "model_id": "minimax_h3_image_pruned_w4a8",
                    "compat_proxy": True,
                    "upstream_port": 18081,
                }),
                encoding="utf-8",
            )
            key_file = root / ".sd-api-key"
            key_file.write_text(expected_key + "\n", encoding="utf-8")

            up_srv, up_port = _start_mock_upstream(MockSdServerHandler)
            proxy_port = _free_port()
            proxy_srv = cp_mod.CompatProxyServer(
                ("127.0.0.1", proxy_port),
                upstream_host="127.0.0.1",
                upstream_port=up_port,
                spec_path=str(spec_path),
            )
            self.assertEqual(proxy_srv.effective_max_body_bytes(), 64 * 1024 * 1024)
            t = threading.Thread(target=proxy_srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
            t.start()
            try:
                # 1. 匿名 GET /health 必须返回 200（兼容 deploy-unified / frpc / keepalive / gateway）
                conn = http.client.HTTPConnection("127.0.0.1", proxy_port, timeout=5)
                conn.request("GET", "/health")
                r = conn.getresponse()
                body = json.loads(r.read().decode("utf-8"))
                conn.close()
                self.assertEqual(r.status, 200)
                self.assertEqual(body.get("status"), "ok")
                self.assertEqual(body.get("engine"), "sd.cpp")

                # 2. 匿名 GET /v1/models 绝不得绕过鉴权，仍返回 401
                conn = http.client.HTTPConnection("127.0.0.1", proxy_port, timeout=5)
                conn.request("GET", "/v1/models")
                r = conn.getresponse()
                r.read()
                conn.close()
                self.assertEqual(r.status, 401)

                # 3. 带正确 Key GET /v1/models 返 200 且把 sd-cpp-local 映射为真实 model_id
                conn = http.client.HTTPConnection("127.0.0.1", proxy_port, timeout=5)
                conn.request("GET", "/v1/models", headers={"Authorization": f"Bearer {expected_key}"})
                r = conn.getresponse()
                m_body = json.loads(r.read().decode("utf-8"))
                conn.close()
                self.assertEqual(r.status, 200)
                self.assertEqual(m_body["data"][0]["id"], "minimax_h3_image_pruned_w4a8")
                self.assertEqual(m_body["data"][0]["x_upstream_model_id"], "sd-cpp-local")
                self.assertEqual(m_body["data"][0]["x_engine"], "sd.cpp")
                self.assertEqual(m_body["data"][0]["x_modality"], "image")

                # 4. 生图接口鉴权隔离：无 Key 401，有 Key 200
                conn = http.client.HTTPConnection("127.0.0.1", proxy_port, timeout=5)
                conn.request("POST", "/v1/images/generations", body=b'{"prompt":"cat"}', headers={"Content-Type": "application/json"})
                r = conn.getresponse()
                r.read()
                conn.close()
                self.assertEqual(r.status, 401)

                conn = http.client.HTTPConnection("127.0.0.1", proxy_port, timeout=5)
                conn.request(
                    "POST",
                    "/v1/images/generations",
                    body=b'{"model":"minimax_h3_image_pruned_w4a8","prompt":"cat"}',
                    headers={"Content-Type": "application/json", "Authorization": f"Bearer {expected_key}"},
                )
                r = conn.getresponse()
                img_body = json.loads(r.read().decode("utf-8"))
                conn.close()
                self.assertEqual(r.status, 200)
                self.assertEqual(img_body["data"][0]["b64_json"], "AAAA")

                # 5. 反例：sd-server 已监听但未加载模型（/v1/models 返回 200 {"data": []}）时，/health 必须返 503 绝不假报 200
                model_loaded["ready"] = False
                conn = http.client.HTTPConnection("127.0.0.1", proxy_port, timeout=5)
                conn.request("GET", "/health")
                r = conn.getresponse()
                empty_h = json.loads(r.read().decode("utf-8"))
                conn.close()
                self.assertEqual(r.status, 503)
                self.assertIn("no loaded model", empty_h.get("error", ""))
                model_loaded["ready"] = True

                # 6. 反例：密钥错配时匿名 /health 必须诚实返 503，严禁假报 200
                key_file.write_text("wrong-key\n", encoding="utf-8")
                conn = http.client.HTTPConnection("127.0.0.1", proxy_port, timeout=5)
                conn.request("GET", "/health")
                r = conn.getresponse()
                bad_h = json.loads(r.read().decode("utf-8"))
                conn.close()
                self.assertEqual(r.status, 503)
                self.assertEqual(bad_h.get("upstream_status"), 401)
            finally:
                _stop_server(proxy_srv)
                _stop_server(up_srv)


class TestMaxConcurrencyAndLowLatencyOptimizations(unittest.TestCase):
    """覆盖高并发与低延迟优化：HTTP/1.1 Keep-Alive、上游连接池与陈旧连接透明重试、desync 防护、frpc 连接池与 ninfer 高并发参数。"""

    def test_compat_proxy_keepalive_upstream_pooling_stale_retry_and_desync_guard(self):
        import time

        upstream_client_ports = []
        close_after_first = {"enabled": False}
        close_idle_now = threading.Event()
        slow_gate = threading.Event()
        slow_entered = threading.Event()

        class KeepAliveUpstreamHandler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt, *args):
                return

            def _record_peer(self):
                upstream_client_ports.append(self.client_address[1])

            def do_GET(self):
                self._record_peer()
                body = b'{"status":"ok"}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                if close_after_first["enabled"]:
                    self.send_header("Connection", "keep-alive")
                    self.end_headers()
                    self.wfile.write(body)
                    self.wfile.flush()
                    # 等代理确认将该连接放回空闲池后，再由上游主动关闭（100% 确定性触发陈旧池连接驱逐/重试）
                    close_after_first["enabled"] = False
                    close_idle_now.wait(timeout=2.0)
                    self.close_connection = True
                    return
                self.send_header("Connection", "keep-alive")
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self):
                self._record_peer()
                cl = int(self.headers.get("Content-Length") or "0")
                raw = self.rfile.read(cl) if cl > 0 else b"{}"
                payload = json.loads(raw.decode("utf-8"))
                if payload.get("slow"):
                    slow_entered.set()
                    slow_gate.wait(timeout=3.0)
                if payload.get("stream"):
                    chunks = [
                        b'data: {"id":"cmpl-1","choices":[{"delta":{"content":"hi"}}]}\n\n',
                        b"data: [DONE]\n\n",
                    ]
                    self.send_response(200)
                    self.send_header("Content-Type", "text/event-stream")
                    self.send_header("Transfer-Encoding", "chunked")
                    self.send_header("Connection", "keep-alive")
                    self.end_headers()
                    for part in chunks:
                        self.wfile.write(f"{len(part):x}\r\n".encode("ascii") + part + b"\r\n")
                    self.wfile.write(b"0\r\n\r\n")
                    self.wfile.flush()
                    return
                body = json.dumps({"ok": True, "echo": payload.get("tag", "")}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "keep-alive")
                self.end_headers()
                self.wfile.write(body)

        up_srv, up_port = _start_mock_upstream(KeepAliveUpstreamHandler)
        proxy_port = _free_port()
        proxy_srv = cp_mod.CompatProxyServer(
            ("127.0.0.1", proxy_port),
            upstream_host="127.0.0.1",
            upstream_port=up_port,
            spec_path="",
            max_body_bytes=1024,
        )
        self.assertEqual(proxy_srv.request_queue_size, 128)
        self.assertEqual(proxy_srv.max_concurrent_requests, 128)

        t = threading.Thread(target=proxy_srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        t.start()
        try:
            # 1) 客户端复用单条 Keep-Alive TCP 连接连续完成 GET /health + POST JSON + POST SSE
            conn = http.client.HTTPConnection("127.0.0.1", proxy_port, timeout=5)
            conn.request("GET", "/health", headers={"Connection": "keep-alive"})
            r1 = conn.getresponse()
            self.assertEqual(r1.status, 200)
            self.assertEqual(r1.getheader("Connection"), "keep-alive")
            r1.read()
            local_port_1 = conn.sock.getsockname()[1]

            conn.request(
                "POST",
                "/v1/chat/completions",
                body=json.dumps({"model": "demo", "tag": "ka-json", "messages": [{"role": "user", "content": "hi"}]}).encode("utf-8"),
                headers={"Content-Type": "application/json", "Connection": "keep-alive"},
            )
            r2 = conn.getresponse()
            self.assertEqual(r2.status, 200)
            self.assertEqual(r2.getheader("Connection"), "keep-alive")
            self.assertEqual(json.loads(r2.read().decode("utf-8"))["echo"], "ka-json")
            self.assertEqual(conn.sock.getsockname()[1], local_port_1)

            conn.request(
                "POST",
                "/v1/chat/completions",
                body=json.dumps({"model": "demo", "stream": True, "messages": [{"role": "user", "content": "hi"}]}).encode("utf-8"),
                headers={"Content-Type": "application/json", "Connection": "keep-alive"},
            )
            r3 = conn.getresponse()
            self.assertEqual(r3.status, 200)
            self.assertEqual(r3.getheader("Connection"), "keep-alive")
            sse_data = r3.read().decode("utf-8")
            self.assertIn("data: [DONE]", sse_data)
            self.assertEqual(conn.sock.getsockname()[1], local_port_1)
            conn.close()

            # 上游连接池复用：3 次请求应全部复用了同一条上游 TCP 连接（端口唯一）
            self.assertEqual(len(upstream_client_ports), 3)
            self.assertEqual(len(set(upstream_client_ports)), 1)

            # 2) 陈旧池化连接透明重试：先放回一条即将被上游断开的空闲连接，确认真正入池后再由上游断开并验证透明重建返回 200
            proxy_srv.upstream_pool.close_all()
            proxy_srv.upstream_pool._closed = False
            close_idle_now.clear()
            close_after_first["enabled"] = True
            conn2 = http.client.HTTPConnection("127.0.0.1", proxy_port, timeout=5)
            conn2.request("GET", "/health", headers={"Connection": "keep-alive"})
            ra = conn2.getresponse()
            self.assertEqual(ra.status, 200)
            ra.read()
            # 等待代理将热连接归还到空闲池（100% 验证入池，绝不空跑）
            deadline = time.monotonic() + 1.0
            pooled_seen = False
            while time.monotonic() < deadline:
                with proxy_srv.upstream_pool._lock:
                    if len(proxy_srv.upstream_pool._idle) >= 1:
                        pooled_seen = True
                        break
                time.sleep(0.01)
            self.assertTrue(pooled_seen, "首次请求后连接应实际归还到连接池中")
            # 触发上游主动断开空闲连接，使池中连接变为陈旧死连接
            close_idle_now.set()
            time.sleep(0.05)
            conn2.request("GET", "/health", headers={"Connection": "keep-alive"})
            rb = conn2.getresponse()
            self.assertEqual(rb.status, 200)
            rb.read()
            conn2.close()
            self.assertGreaterEqual(len(set(upstream_client_ports[-2:])), 2)

            # 3) 反例：超限 413 在客户端声明 keep-alive 时也必须强制 Connection: close 防 HTTP desync
            with socket.create_connection(("127.0.0.1", proxy_port), timeout=5) as sock:
                sock.sendall(
                    b"POST /v1/chat/completions HTTP/1.1\r\n"
                    b"Host: 127.0.0.1\r\n"
                    b"Connection: keep-alive\r\n"
                    b"Content-Type: application/json\r\n"
                    b"Content-Length: 4096\r\n\r\n"
                )
                raw_resp = sock.recv(4096).decode("utf-8", errors="replace")
            self.assertIn("413", raw_resp.splitlines()[0])
            self.assertIn("connection: close", raw_resp.lower())

            # 4) 反例：503 过载早拒同样必须强制 Connection: close
            proxy_port_tiny = _free_port()
            tiny_srv = cp_mod.CompatProxyServer(
                ("127.0.0.1", proxy_port_tiny),
                upstream_host="127.0.0.1",
                upstream_port=up_port,
                spec_path="",
                max_concurrent_requests=1,
            )
            tt = threading.Thread(target=tiny_srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
            tt.start()
            try:
                def _hold_slot():
                    c = http.client.HTTPConnection("127.0.0.1", proxy_port_tiny, timeout=5)
                    c.request(
                        "POST",
                        "/v1/chat/completions",
                        body=json.dumps({"model": "demo", "slow": True, "messages": [{"role": "user", "content": "hold"}]}).encode("utf-8"),
                        headers={"Content-Type": "application/json", "Connection": "close"},
                    )
                    r = c.getresponse()
                    r.read()
                    c.close()

                holder = threading.Thread(target=_hold_slot, daemon=True)
                holder.start()
                self.assertTrue(slow_entered.wait(timeout=2.0))
                with socket.create_connection(("127.0.0.1", proxy_port_tiny), timeout=5) as sock:
                    sock.sendall(
                        b"POST /v1/chat/completions HTTP/1.1\r\n"
                        b"Host: 127.0.0.1\r\n"
                        b"Connection: keep-alive\r\n"
                        b"Content-Type: application/json\r\n"
                        b"Content-Length: 2\r\n\r\n{}"
                    )
                    raw_503 = sock.recv(4096).decode("utf-8", errors="replace")
                self.assertIn("503", raw_503.splitlines()[0])
                self.assertIn("connection: close", raw_503.lower())
                slow_gate.set()
                holder.join(timeout=3.0)
            finally:
                slow_gate.set()
                _stop_server(tiny_srv)
        finally:
            close_idle_now.set()
            _stop_server(proxy_srv)
            _stop_server(up_srv)

    def test_frpc_pool_and_ninfer_high_concurrency_config_and_negative_guards(self):
        # 1) 默认 ninfer 配置：frpc 保持 tcpMux=true 与标准 frps 协议一致 + 开启 16 预建连接池，ninfer 启用高并发低延迟默认值
        base_spec = mc_mod.build_deploy_spec("g4", {"selectedModel": {"id": "qwen4-35b-a3b-allowa4"}})
        with tempfile.TemporaryDirectory() as td:
            out_dir = Path(td)
            env = {"API_TOKEN": "tok-1", "VPS_HOST": "vps.example.com", "FRP_TOKEN": "frp-1", "NINFER_SESSION": "g4-ninfer"}
            ruc_mod.render_config(base_spec, out_dir, env=env)
            frpc_txt = (out_dir / "frpc.toml").read_text(encoding="utf-8")
            self.assertIn("transport.tcpMux = true", frpc_txt)
            self.assertIn("transport.poolCount = 16", frpc_txt)

            toml_txt = (out_dir / "ninfer.local.toml").read_text(encoding="utf-8")
            self.assertIn("max_concurrency = 16", toml_txt)
            self.assertIn("max_pending_requests = 64", toml_txt)
            self.assertIn('pending_timeout = "90s"', toml_txt)
            self.assertIn('kv_dtype = "fp8"', toml_txt)
            self.assertIn('swa_kv_dtype = "fp8"', toml_txt)
            self.assertIn("prefill_chunk = 2048", toml_txt)
            self.assertIn('memory_headroom = "512MiB"', toml_txt)
            self.assertIn('proposal_head = "full"', toml_txt)
            self.assertIn("draft_tokens = 7", toml_txt)
            self.assertNotIn("host_capacity =", toml_txt)

            # 支持通过环境变量覆写 FRP_POOL_COUNT 与 FRP_TCP_MUX=false（需 frps 同步关闭 tcpMux 时使用）
            ruc_mod.render_config(base_spec, out_dir, env=dict(env, FRP_POOL_COUNT="24"))
            frpc_pool = (out_dir / "frpc.toml").read_text(encoding="utf-8")
            self.assertIn("transport.tcpMux = true", frpc_pool)
            self.assertIn("transport.poolCount = 24", frpc_pool)

            ruc_mod.render_config(base_spec, out_dir, env=dict(env, FRP_TCP_MUX="false", FRP_POOL_COUNT="12"))
            frpc_nomux = (out_dir / "frpc.toml").read_text(encoding="utf-8")
            self.assertIn("transport.tcpMux = false", frpc_nomux)
            self.assertIn("transport.poolCount = 12", frpc_nomux)

        # 2) 自定义 ninfer 高并发参数完整通过 catalog 校验与 TOML 渲染
        tuned_raw = {
            "id": "qwen4-35b-a3b-allowa4",
            "engine_args": {
                "max_concurrency": 24,
                "max_pending_requests": 128,
                "pending_timeout": "120s",
                "kv_dtype": "nvfp4",
                "swa_kv_dtype": "bf16",
                "prefill_chunk": 4096,
                "memory_headroom": "768MiB",
                "host_cache_capacity": "48GiB",
                "proposal_head": "optimized",
                "draft_tokens": 5,
            },
        }
        tuned_norm = mc_mod.normalize_selected_model(tuned_raw, strict=True)
        self.assertEqual(tuned_norm["engine_args"]["max_concurrency"], 24)
        self.assertEqual(tuned_norm["engine_args"]["kv_dtype"], "nvfp4")
        self.assertEqual(tuned_norm["engine_args"]["host_cache_capacity"], "48GiB")
        tuned_spec = mc_mod.build_deploy_spec("g4", {"selectedModel": tuned_norm})
        with tempfile.TemporaryDirectory() as td:
            out_dir = Path(td)
            ruc_mod.render_config(tuned_spec, out_dir, env={"API_TOKEN": "tok-1"})
            toml_txt = (out_dir / "ninfer.local.toml").read_text(encoding="utf-8")
            self.assertIn("max_concurrency = 24", toml_txt)
            self.assertIn("max_pending_requests = 128", toml_txt)
            self.assertIn('pending_timeout = "120s"', toml_txt)
            self.assertIn('kv_dtype = "nvfp4"', toml_txt)
            self.assertIn('swa_kv_dtype = "bf16"', toml_txt)
            self.assertIn("prefill_chunk = 4096", toml_txt)
            self.assertIn('memory_headroom = "768MiB"', toml_txt)
            self.assertIn('host_capacity = "48GiB"', toml_txt)
            self.assertIn('proposal_head = "optimized"', toml_txt)
            self.assertIn("draft_tokens = 5", toml_txt)

        # 3) 反例：跨引擎拦截 + 非法参数 Fail-Fast（含 High-1/Medium-4：host_cache_capacity 两端严格对齐 + FRP_TCP_MUX 控制字符拦截）
        bad_catalog_cases = [
            {"id": "qwen4-35b-a3b-iq3-xxs-v3", "engine_args": {"kv_dtype": "nvfp4"}},
            {"id": "qwen4-35b-a3b-iq3-xxs-v3", "engine_args": {"swa_kv_dtype": "fp8"}},
            {"id": "qwen4-35b-a3b-iq3-xxs-v3", "engine_args": {"prefill_chunk": 2048}},
            {"id": "qwen4-35b-a3b-allowa4", "engine_args": {"prefill_chunk": 1000}},
            {"id": "qwen4-35b-a3b-allowa4", "engine_args": {"max_concurrency": 64}},
            {"id": "qwen4-35b-a3b-allowa4", "engine_args": {"pending_timeout": "90"}},
            {"id": "qwen4-35b-a3b-allowa4", "engine_args": {"draft_tokens": 20}},
            {"id": "qwen4-35b-a3b-allowa4", "engine_args": {"host_cache_capacity": "0"}},
            {"id": "qwen4-35b-a3b-allowa4", "engine_args": {"host_cache_capacity": "0GiB"}},
            {"id": "qwen4-35b-a3b-allowa4", "engine_args": {"host_cache_capacity": "48GiB\nbad=1"}},
        ]
        for bad in bad_catalog_cases:
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    mc_mod.normalize_selected_model(bad, strict=True)

        # High-1: host_cache_capacity="default" 与 "0B" 均写入 [context_cache]（避免 supervise.py 动态覆写 "default"）
        for cap_val in ("default", "0B"):
            norm_cap = mc_mod.normalize_selected_model(
                {"id": "qwen4-35b-a3b-allowa4", "engine_args": {"host_cache_capacity": cap_val}},
                strict=True,
            )
            spec_cap = mc_mod.build_deploy_spec("g4", {"selectedModel": norm_cap})
            with tempfile.TemporaryDirectory() as td:
                ruc_mod.render_config(spec_cap, Path(td), env={"API_TOKEN": "tok-1"})
                toml_txt = (Path(td) / "ninfer.local.toml").read_text(encoding="utf-8")
                self.assertIn(f'host_capacity = "{cap_val}"', toml_txt)

        # Medium-4: FRP_TCP_MUX 含控制字符必须 Fail-Fast 退出
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(SystemExit):
                ruc_mod.render_config(
                    base_spec,
                    Path(td),
                    env={"API_TOKEN": "tok-1", "VPS_HOST": "vps.example.com", "FRP_TOKEN": "frp-1", "FRP_TCP_MUX": "false\n"},
                )

    def test_review_regressions_timeout_no_retry_truncation_smuggling_and_pool_lifecycle(self):
        """覆盖审查全部高危回归：非幂等 POST 超时/推理中途崩溃绝不重试、定长提前 EOF 断连且不回池、RFC 9112 防走私、池关闭防泄漏与超时刷新。"""
        import time

        post_counts = {"timeout": 0, "mid_crash": 0, "fresh_drop": 0}

        class AdversarialUpstreamHandler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt, *args):
                return

            def do_GET(self):
                if self.path == "/eof-no-cl":
                    body = b'{"eof_delimited":true}'
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(body)
                    self.wfile.flush()
                    self.close_connection = True
                    return
                if self.path == "/truncated-cl":
                    # 声明 Content-Length: 100 但仅写 10 字节后直接断开（模拟上游崩溃）
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", "100")
                    self.send_header("Connection", "keep-alive")
                    self.end_headers()
                    self.wfile.write(b'{"part":1}')
                    self.wfile.flush()
                    self.close_connection = True
                    return
                body = b'{"status":"ok"}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "keep-alive")
                self.end_headers()
                self.wfile.write(body)

            def do_HEAD(self):
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                if self.path != "/head-no-cl":
                    self.send_header("Content-Length", "15")
                self.send_header("Connection", "keep-alive")
                self.end_headers()

            def do_DELETE(self):
                self.send_response(204)
                self.send_header("Connection", "keep-alive")
                self.end_headers()

            def do_POST(self):
                cl = int(self.headers.get("Content-Length") or "0")
                raw = self.rfile.read(cl) if cl > 0 else b"{}"
                payload = json.loads(raw.decode("utf-8"))
                mode = payload.get("mode", "")
                if mode == "timeout":
                    post_counts["timeout"] += 1
                    time.sleep(0.55)
                    return
                if mode == "mid_crash":
                    post_counts["mid_crash"] += 1
                    # 模拟已开始推理 0.6s 后上游 OOM 崩溃断连
                    time.sleep(0.6)
                    self.close_connection = True
                    self.connection.close()
                    return
                if mode == "fresh_drop":
                    post_counts["fresh_drop"] += 1
                    self.close_connection = True
                    self.connection.close()
                    return
                body = b'{"ok":true}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "keep-alive")
                self.end_headers()
                self.wfile.write(body)

        up_srv, up_port = _start_mock_upstream(AdversarialUpstreamHandler)
        proxy_port = _free_port()
        proxy_srv = cp_mod.CompatProxyServer(
            ("127.0.0.1", proxy_port),
            upstream_host="127.0.0.1",
            upstream_port=up_port,
            spec_path="",
            timeout_sec=0.35,
            client_read_timeout_sec=0.4,
        )
        t = threading.Thread(target=proxy_srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        t.start()
        try:
            # 1) Critical-1a: 预热池连接后，POST 推理超时绝不二次重发
            st, _, _ = _http_json(proxy_port, "GET", "/health")
            self.assertEqual(st, 200)
            st, _, _ = _http_json(
                proxy_port,
                "POST",
                "/v1/chat/completions",
                body={"model": "demo", "mode": "timeout", "messages": [{"role": "user", "content": "hi"}]},
            )
            self.assertEqual(st, 502)
            self.assertEqual(post_counts["timeout"], 1)

            # 2) Critical-1b: 新连接（reused=False）断连绝不重试非幂等 POST
            proxy_srv.upstream_pool.close_all()
            proxy_srv.upstream_pool._closed = False
            st, _, _ = _http_json(
                proxy_port,
                "POST",
                "/v1/chat/completions",
                body={"model": "demo", "mode": "fresh_drop", "messages": [{"role": "user", "content": "hi"}]},
            )
            self.assertEqual(st, 502)
            self.assertEqual(post_counts["fresh_drop"], 1)

            # 3) Critical-1c: 复用连接推理中途（>0.5s）OOM 断连绝不二次重发
            proxy_srv.timeout_sec = 2.0
            st, _, _ = _http_json(proxy_port, "GET", "/health")
            self.assertEqual(st, 200)
            st, _, _ = _http_json(
                proxy_port,
                "POST",
                "/v1/chat/completions",
                body={"model": "demo", "mode": "mid_crash", "messages": [{"role": "user", "content": "hi"}]},
            )
            self.assertEqual(st, 502)
            self.assertEqual(post_counts["mid_crash"], 1)

            # 4) Critical-2: 上游定长提前 EOF 截断时，代理必须关闭客户端连接（不死锁）且严禁将死连接回池
            proxy_srv.upstream_pool.close_all()
            proxy_srv.upstream_pool._closed = False
            with socket.create_connection(("127.0.0.1", proxy_port), timeout=3) as sock:
                sock.sendall(b"GET /truncated-cl HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\n\r\n")
                chunks = []
                while True:
                    data = sock.recv(4096)
                    if not data:
                        break
                    chunks.append(data)
            raw_trunc = b"".join(chunks)
            self.assertIn(b'{"part":1}', raw_trunc)
            # 池内严禁残留任何死连接
            with proxy_srv.upstream_pool._lock:
                self.assertEqual(len(proxy_srv.upstream_pool._idle), 0)

            # 5) Critical-3a: 未消费请求体的路由（POST /_compat/usage-stats、带 body GET /health）强制 Connection: close 防走私
            for raw_req, expected_code in (
                (
                    b"POST /_compat/usage-stats HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\nContent-Length: 16\r\n\r\nGET /health HTTP",
                    "405",
                ),
                (
                    b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\nContent-Length: 10\r\n\r\n0123456789",
                    "200",
                ),
            ):
                with socket.create_connection(("127.0.0.1", proxy_port), timeout=3) as sock:
                    sock.sendall(raw_req)
                    resp_raw = sock.recv(4096).decode("utf-8", errors="replace")
                self.assertIn(expected_code, resp_raw.splitlines()[0])
                self.assertIn("connection: close", resp_raw.lower())

            # 6) Critical-3b: RFC 9112 走私/歧义头（CL+TE、双不等 CL、非 chunked TE）必须 400 + Connection: close
            smuggle_reqs = [
                b"POST /v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\nTransfer-Encoding: chunked\r\nContent-Length: 2\r\n\r\n0\r\n\r\n",
                b"POST /v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\nContent-Length: 2\r\nContent-Length: 10\r\n\r\n{}",
                b"POST /v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\nTransfer-Encoding: gzip\r\n\r\n{}",
            ]
            for sreq in smuggle_reqs:
                with socket.create_connection(("127.0.0.1", proxy_port), timeout=3) as sock:
                    sock.sendall(sreq)
                    resp_raw = sock.recv(4096).decode("utf-8", errors="replace")
                self.assertIn("400", resp_raw.splitlines()[0])
                self.assertIn("connection: close", resp_raw.lower())

            # 7) Medium-3 / NEW-1 & Keep-Alive 复用覆盖：EOF 界定上游响应升级 chunked + HEAD(保留原 CL 且不伪造 0) + 204 后同连接续发正常
            conn = http.client.HTTPConnection("127.0.0.1", proxy_port, timeout=5)
            conn.request("GET", "/eof-no-cl", headers={"Connection": "keep-alive"})
            r_eof = conn.getresponse()
            self.assertEqual(r_eof.status, 200)
            self.assertEqual(r_eof.getheader("Transfer-Encoding"), "chunked")
            self.assertEqual(json.loads(r_eof.read().decode("utf-8")), {"eof_delimited": True})
            port_ka = conn.sock.getsockname()[1]

            conn.request("HEAD", "/v1/models", headers={"Connection": "keep-alive"})
            r_head = conn.getresponse()
            self.assertEqual(r_head.status, 200)
            self.assertIsNone(r_head.getheader("Transfer-Encoding"))
            self.assertEqual(r_head.getheader("Content-Length"), "15")
            r_head.read()
            self.assertEqual(conn.sock.getsockname()[1], port_ka)

            conn.request("HEAD", "/head-no-cl", headers={"Connection": "keep-alive"})
            r_head_nocl = conn.getresponse()
            self.assertEqual(r_head_nocl.status, 200)
            self.assertIsNone(r_head_nocl.getheader("Transfer-Encoding"))
            self.assertIsNone(r_head_nocl.getheader("Content-Length"))
            r_head_nocl.read()
            self.assertEqual(conn.sock.getsockname()[1], port_ka)

            conn.request("DELETE", "/v1/videos/1", headers={"Connection": "keep-alive"})
            r_204 = conn.getresponse()
            self.assertEqual(r_204.status, 204)
            self.assertIsNone(r_204.getheader("Transfer-Encoding"))
            r_204.read()
            self.assertEqual(conn.sock.getsockname()[1], port_ka)

            conn.request("GET", "/health", headers={"Connection": "keep-alive"})
            r_after = conn.getresponse()
            self.assertEqual(r_after.status, 200)
            r_after.read()
            self.assertEqual(conn.sock.getsockname()[1], port_ka)
            conn.close()

            # 7b) NEW-4: 多行 Connection 头中第二行含 close 时必须关闭连接
            with socket.create_connection(("127.0.0.1", proxy_port), timeout=3) as sock:
                sock.sendall(
                    b"GET /health HTTP/1.1\r\n"
                    b"Host: 127.0.0.1\r\n"
                    b"Connection: keep-alive\r\n"
                    b"Connection: close\r\n\r\n"
                )
                raw_mc = sock.recv(4096).decode("utf-8", errors="replace")
            self.assertIn("200", raw_mc.splitlines()[0])
            self.assertIn("connection: close", raw_mc.lower())

            # 8) 超时刷新校验：/health（3s）回池后被 timeout_sec=7.0 的 POST 复用时，socket timeout 必须刷新为 7.0
            def _wait_idle_timeout(expected_timeout):
                deadline = time.monotonic() + 1.0
                last_len = 0
                last_to = None
                while time.monotonic() < deadline:
                    with proxy_srv.upstream_pool._lock:
                        last_len = len(proxy_srv.upstream_pool._idle)
                        if last_len == 1 and proxy_srv.upstream_pool._idle[-1][0].sock is not None:
                            last_to = proxy_srv.upstream_pool._idle[-1][0].sock.gettimeout()
                            if abs(last_to - expected_timeout) < 0.05:
                                return last_len, last_to
                    time.sleep(0.01)
                return last_len, last_to

            proxy_srv.timeout_sec = 7.0
            proxy_srv.upstream_pool.close_all()
            proxy_srv.upstream_pool._closed = False
            st, _, _ = _http_json(proxy_port, "GET", "/health")
            self.assertEqual(st, 200)
            n_idle, to_val = _wait_idle_timeout(3.0)
            self.assertEqual(n_idle, 1)
            self.assertAlmostEqual(to_val, 3.0, places=2)
            st, _, _ = _http_json(
                proxy_port,
                "POST",
                "/v1/chat/completions",
                body={"model": "demo", "messages": [{"role": "user", "content": "hi"}]},
            )
            self.assertEqual(st, 200)
            n_idle2, to_val2 = _wait_idle_timeout(7.0)
            self.assertEqual(n_idle2, 1)
            self.assertAlmostEqual(to_val2, 7.0, places=2)

            # 9) Medium-1: 池关闭屏障与左端过期清理（close_all 后 release 必须立即关闭而非重新入池）
            pool = cp_mod._UpstreamConnectionPool("127.0.0.1", up_port, max_size=4, idle_ttl_sec=1.0)
            c_old = http.client.HTTPConnection("127.0.0.1", up_port, timeout=3)
            c_old.connect()
            c_new = http.client.HTTPConnection("127.0.0.1", up_port, timeout=3)
            c_new.connect()
            with pool._lock:
                pool._idle.append((c_old, time.monotonic() - 10.0))
            pool.release(c_new, True)
            self.assertIsNone(c_old.sock)  # 左端过期连接已在 release 时自动清理关闭
            pool.close_all()
            self.assertIsNone(c_new.sock)
            c_late = http.client.HTTPConnection("127.0.0.1", up_port, timeout=3)
            c_late.connect()
            pool.release(c_late, True)
            self.assertIsNone(c_late.sock)  # close_all 后晚到归还的连接被立即关闭，绝不泄漏回池
            with pool._lock:
                self.assertEqual(len(pool._idle), 0)
        finally:
            _stop_server(proxy_srv)
            _stop_server(up_srv)

    def test_frontend_apply_adv_context_preserves_nvfp4_custom_concurrency_and_extra_args(self):
        """High-2 回归：Node vm 真执行 syncAdvContextPanel + applyAdvContextFromControls，确保保存时不清空 nvfp4/自定义并发/扩展 engine_args。"""
        import subprocess

        html = (ROOT / "web" / "index.html").read_text(encoding="utf-8")
        start = html.index("const BUILTIN_DEFAULT_MAX_CONTEXT = {")
        end = html.index("function renderFleetContextWarning(", start)
        snippet = html[start:end]
        parallel = html.split('id="advLlamaParallel"', 1)[1].split("</select>", 1)[0]
        for value in (1, 2, 4, 8, 12, 16):
            self.assertIn(f'<option value="{value}">', parallel)
        listener = 'document.getElementById(id)?.addEventListener("change", () => applyAdvContextFromControls())'
        listeners = html[:html.index(listener)].rsplit("[", 1)[-1]
        for suffix in ("KvCache", "CacheReuse", "BatchSize", "UbatchSize"):
            self.assertIn(f'id="advLlama{suffix}"', html)
            self.assertIn(f'"advLlama{suffix}"', listeners)

        node_driver = r"""
const vm = require("vm");
const snippet = process.env.SNIPPET;

function makeOption(val, text = "") {
  return {
    value: val, textContent: text, hidden: false, disabled: false, dataset: {},
    remove() { if (this._parent) this._parent.options = this._parent.options.filter(o => o !== this); },
  };
}
function makeSelect(opts) {
  const sel = {
    value: "",
    disabled: false,
    options: opts,
    querySelector(s) {
      const m = s.match(/option\[value="([^"]*)"\]/);
      return m ? this.options.find(o => o.value === m[1]) || null : null;
    },
    querySelectorAll(s) {
      if (s.includes('data-adv-custom="1"')) return this.options.filter(o => o.dataset.advCustom === "1");
      return [];
    },
    appendChild(o) { o._parent = this; this.options.push(o); },
  };
  opts.forEach(o => { o._parent = sel; });
  return sel;
}
const fields = {};
const box = {
  hidden: false,
  open: false,
  querySelector(s) {
    const m = s.match(/data-adv-field="([^"]+)"/);
    if (!m) return null;
    if (!fields[m[1]]) fields[m[1]] = { hidden: false };
    return fields[m[1]];
  },
};
const els = {
  advContextBox: box,
  advMaxContext: makeSelect([makeOption(""), makeOption("262144"), makeOption("524288")]),
  advMaxConcurrency: makeSelect([makeOption(""), makeOption("8"), makeOption("16"), makeOption("24"), makeOption("32")]),
  advKvDtype: makeSelect([makeOption(""), makeOption("fp8"), makeOption("bf16"), makeOption("int8"), makeOption("nvfp4"), makeOption("k8v4")]),
  advVisionEnabled: { checked: true },
  advVisionBudget: makeSelect([makeOption(""), makeOption("2GiB")]),
  advLlamaParallel: makeSelect([makeOption(""), makeOption("4")]),
  advLlamaCtxSize: makeSelect([makeOption(""), makeOption("32768")]),
  advLlamaKvCache: makeSelect(["", "f16", "bf16", "q8_0", "q4_0"].map(v => makeOption(v))),
  advLlamaCacheReuse: makeSelect(["", "0", "256"].map(v => makeOption(v))),
  advLlamaBatchSize: makeSelect(["", "512", "4096"].map(v => makeOption(v))),
  advLlamaUbatchSize: makeSelect(["", "1024", "8192"].map(v => makeOption(v))),
  advCtxSummaryBadge: { textContent: "" },
  advClientCtxHint: { textContent: "" },
};

const ctx = {
  App: { activeMachineIdx: 0, draftMachines: [{ keepaliveOnly: false }], draftModel: null, draftDirty: false },
  document: {
    getElementById: (id) => els[id] || null,
    createElement: () => makeOption(""),
  },
  setTextIfChanged(el, txt) { if (el) el.textContent = txt; },
  cloneModelDraft(m) { return JSON.parse(JSON.stringify(m)); },
  syncCurrentDraftToActiveMachine() {},
  renderMachineFleet() {},
  updateConfigDrawerSummary() {},
  scheduleAutoSave() {},
};
vm.createContext(ctx);
vm.runInContext(snippet, ctx);

// 1) ninfer 携带 kv_dtype="nvfp4"、非枚举 max_concurrency=12 及新增非 UI engine_args，切换视觉开关并保存后全部必须完整保留
ctx.App.draftModel = {
  id: "qwen4-35b-a3b-allowa4",
  engine: "ninfer",
  max_context: 524288,
  engine_args: {
    kv_dtype: "nvfp4",
    max_concurrency: 12,
    prefill_chunk: 2048,
    swa_kv_dtype: "fp8",
    host_cache_capacity: "48GiB",
  },
};
ctx.syncAdvContextPanel();
if (els.advKvDtype.value !== "nvfp4" || els.advMaxConcurrency.value !== "12") {
  throw new Error("sync failed to keep nvfp4/12: " + JSON.stringify({ kv: els.advKvDtype.value, conc: els.advMaxConcurrency.value }));
}
els.advVisionEnabled.checked = false;
ctx.applyAdvContextFromControls();
const savedArgs = ctx.App.draftModel.engine_args || {};
if (
  savedArgs.kv_dtype !== "nvfp4" ||
  savedArgs.max_concurrency !== 12 ||
  savedArgs.prefill_chunk !== 2048 ||
  savedArgs.swa_kv_dtype !== "fp8" ||
  savedArgs.host_cache_capacity !== "48GiB" ||
  savedArgs.vision !== false
) {
  throw new Error("applyAdvContextFromControls lost args: " + JSON.stringify(savedArgs));
}

// 2) ninfer-all 必须隐藏/禁用 fp8、nvfp4、k8v4，且保存时绝不保留 nvfp4
ctx.App.draftModel = {
  id: "qwen4-35b-a3b-iq3-xxs-v3",
  engine: "ninfer-all",
  max_context: 262144,
  engine_args: { kv_dtype: "nvfp4" },
};
ctx.syncAdvContextPanel();
for (const blocked of ["fp8", "nvfp4", "k8v4"]) {
  const opt = els.advKvDtype.querySelector(`option[value="${blocked}"]`);
  if (!opt.hidden || !opt.disabled) {
    throw new Error("ninfer-all must block " + blocked);
  }
}
if (els.advKvDtype.value !== "") {
  throw new Error("ninfer-all must reset nvfp4 to empty");
}
ctx.applyAdvContextFromControls();
if (ctx.App.draftModel.engine_args && ctx.App.draftModel.engine_args.kv_dtype) {
  throw new Error("ninfer-all saved illegal kv_dtype: " + JSON.stringify(ctx.App.draftModel.engine_args));
}
const assert = require("node:assert/strict");
const llamaFields = ["llama_kv_cache", "llama_cache_reuse", "llama_batch_size", "llama_ubatch_size"];
for (const field of llamaFields) assert.equal(fields[field].hidden, true);
const original = {
  parallel: 23, ctx_size: 98304, cache_reuse: 0, batch_size: 4096, ubatch_size: 1024,
  cache_type_k: "q8_0", cache_type_v: "f16", flash_attn: "auto", future_option: 123,
};
ctx.App.draftModel = { engine: "llama.cpp", format: "gguf", engine_args: original };
ctx.syncAdvContextPanel();
for (const field of llamaFields) assert.equal(fields[field].hidden, false);
assert.equal(els.advLlamaParallel.value, "23");
assert.ok(els.advLlamaParallel.options.some(o => o.value === "23" && o.dataset.advCustom === "1"));
assert.equal(els.advLlamaCacheReuse.value, "0");
assert.equal(els.advLlamaKvCache.value, "custom");
assert.equal(els.advLlamaBatchSize.querySelector('option[value="512"]').disabled, true);
assert.equal(els.advLlamaUbatchSize.querySelector('option[value="8192"]').disabled, true);
ctx.applyAdvContextFromControls();
const saved = () => JSON.parse(JSON.stringify(ctx.App.draftModel.engine_args));
assert.deepEqual(saved(), original);
els.advLlamaParallel.value = "4";
els.advLlamaCacheReuse.value = "256";
els.advLlamaUbatchSize.value = "";
ctx.applyAdvContextFromControls();
const updated = { ...original, parallel: 4, cache_reuse: 256 };
delete updated.ubatch_size;
assert.deepEqual(saved(), updated);
assert.ok(!els.advLlamaParallel.options.some(o => o.value === "23"));
for (const kv of ["q8_0", "q4_0"]) {
  els.advLlamaKvCache.value = kv;
  ctx.applyAdvContextFromControls();
  assert.equal(saved().cache_type_k, kv);
  assert.equal(saved().cache_type_v, kv);
  assert.equal(saved().flash_attn, "auto");
}
els.advLlamaKvCache.value = "";
els.advLlamaCacheReuse.value = "";
els.advLlamaBatchSize.value = "";
ctx.applyAdvContextFromControls();
assert.deepEqual(saved(), { parallel: 4, ctx_size: 98304, flash_attn: "auto", future_option: 123 });
assert.equal(els.advLlamaUbatchSize.querySelector('option[value="8192"]').disabled, true);
els.advLlamaUbatchSize.value = "8192";
ctx.applyAdvContextFromControls();
assert.equal(saved().ubatch_size, undefined);
ctx.App.draftModel.engine_args = { batch_size: 8192, ubatch_size: 8192 };
ctx.syncAdvContextPanel();
assert.equal(els.advLlamaBatchSize.querySelector('option[value=""]').disabled, true);
ctx.App.draftModel.engine_args = { cache_type_k: "bf16", flash_attn: "off" };
ctx.syncAdvContextPanel();
ctx.applyAdvContextFromControls();
assert.deepEqual(saved(), { cache_type_k: "bf16", flash_attn: "off" });
els.advLlamaKvCache.value = "q4_0";
ctx.applyAdvContextFromControls();
assert.deepEqual(saved(), { cache_type_k: "q4_0", cache_type_v: "q4_0" });
console.log("VM_ADV_APPLY_OK");
"""
        res = subprocess.run(
            ["node", "-e", node_driver],
            env={**os.environ, "SNIPPET": snippet},
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(res.returncode, 0, f"applyAdvContextFromControls VM failed:\n{res.stderr}\n{res.stdout}")
        self.assertIn("VM_ADV_APPLY_OK", res.stdout)


if __name__ == "__main__":
    unittest.main()
