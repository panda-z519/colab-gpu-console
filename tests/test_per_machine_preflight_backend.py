"""OpenSpec per-machine-preflight 第 1 组：按机器开抢门禁后端回归测试。

全部用例运行在 COLAB_PRIVATE_DIR 等价的临时私有目录中（绝不碰正式 private/），外部探针一律打桩，绝不触网。
"""
import http.client
import http.server
import json
import os
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "app"))
import server  # noqa: E402

GIB = 1024 ** 3

HF_MODEL = {
    "id": "hf-demo",
    "name": "Demo HF 7B",
    "source": "hf",
    "repo": "DemoOrg/DemoRepo",
    "file": "demo-7b.gguf",
    "assets": [{"role": "model", "name": "demo-7b.gguf", "remote_path": "demo-7b.gguf", "size": 4 * GIB, "repo": "DemoOrg/DemoRepo"}],
}
DRIVE_MODEL = {
    "id": "drv-demo",
    "name": "Drive 7B",
    "source": "drive",
    "file": "drv-7b.gguf",
    "assets": [{"role": "model", "name": "drv-7b.gguf", "size": 4 * GIB}],
}
HF_BIG_MODEL = {
    "id": "hf-big",
    "name": "Demo HF 14B",
    "source": "hf",
    "repo": "DemoOrg/BigRepo",
    "file": "big-14b.gguf",
    "assets": [{"role": "model", "name": "big-14b.gguf", "remote_path": "big-14b.gguf", "size": 10 * GIB, "repo": "DemoOrg/BigRepo"}],
}

DRIVE_DOWN = {"available": False, "stale": False, "files": [], "quota": {"known": False}, "error": "未找到 rclone.conf"}
DRIVE_SMALL = {
    "available": True,
    "stale": False,
    "files": [],
    "quota": {"known": True, "free": 5 * GIB, "free_text": "5.00 GiB"},
    "error": "",
}
EP_LOCAL = {"access_mode": "local_forward", "base_url": "http://127.0.0.1:18081", "local_port": 18081, "env_ready": True}
EP_VPS = {"access_mode": "vps_frp", "base_url": "https://chat.example.invalid", "display_host": "chat.example.invalid", "local_port": 18081, "env_ready": True}
VPS_OK = {"known": True, "ok": True, "mode": "local_forward", "latency_ms": 3}
VPS_DOWN = {"known": True, "ok": False, "mode": "vps_frp", "error": "VPS 7000 穿透端口不可达"}
AUTH_OK = {"ok": True, "msg": ""}


def acct(aid, label, balance=100.0, known=True, token=True, occupied=False, occ_reason="", blocker="", status=None, email=""):
    """构造与 get_accounts_overview 同形的账号视图（只含门禁需要的字段）。"""
    if status is None:
        status = "blocked" if blocker else ("occupied" if occupied else ("ready" if known else "unknown"))
    meta = server._ACCOUNT_BLOCKER_META.get(blocker, {})
    return {
        "id": aid,
        "label": label,
        "email": email,
        "token_present": token,
        "authorized": token or known,
        "known": known,
        "balance": balance if known else None,
        "cloud_occupied": occupied,
        "cloud_occupied_reason": occ_reason,
        "error": "" if known else "尚未授权登录",
        "readiness": {
            "ready": status == "ready",
            "status": status,
            "blocker_code": blocker or ("CLOUD_OCCUPIED" if occupied else ""),
            "blocker_title": meta.get("title", "") if (blocker or occupied) else "",
            "blocker_detail": meta.get("detail", ""),
        },
    }


def machine(sid, aid, model=None, pool=("g4",), keepalive=False, auto_cache=False, label=None):
    return {
        "slot_id": sid,
        "label": label or f"机器 #{sid}",
        "accountId": aid,
        "gpuPool": list(pool),
        "selectedModel": model,
        "keepaliveOnly": keepalive,
        "autoCacheDrive": auto_cache,
    }


def drive_ctx(scan):
    return {
        "configured": bool(scan.get("available")),
        "available": bool(scan.get("available")),
        "stale": bool(scan.get("stale")),
        "error": scan.get("error") or "",
        "files_map": {f["name"]: f for f in scan.get("files") or []},
        "quota": scan.get("quota") or {"known": False},
    }


def check_of(gate, cid):
    return next(c for c in gate["checks"] if c["id"] == cid)


class PerMachinePreflightBackendTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.private_dir = self.root / "private"
        self.log_dir = self.private_dir / "logs"
        self.cred_dir = self.private_dir / "credentials"
        self.log_dir.mkdir(parents=True, exist_ok=True)
        self.cred_dir.mkdir(parents=True, exist_ok=True)

        self.patches = [
            mock.patch.dict(os.environ, {"COLAB_PRIVATE_DIR": str(self.private_dir), "COLAB_DISABLE_AUTO_ONBOARDING_CHECK": "1"}),
            mock.patch.object(server, "PRIVATE_DIR", self.private_dir),
            mock.patch.object(server, "LOG_DIR", self.log_dir),
            mock.patch.object(server, "CONFIG_FILE", self.private_dir / "console_config.json"),
            mock.patch.object(server, "META_FILE", self.private_dir / "daily-window.meta"),
            mock.patch.object(server, "PID_FILE", self.private_dir / "daily-window.pid"),
            mock.patch.object(server, "STATUS_FILE", self.private_dir / "daily-window.status"),
            mock.patch.object(server, "PAUSE_FILE", self.private_dir / "daily-window.paused"),
            mock.patch.object(server, "STOPPING_FILE", self.private_dir / "daily-window.stopping"),
            mock.patch.object(server, "WINNER_FILE", self.private_dir / "acquire-gpu.winner"),
            mock.patch.object(server, "RESUME_FILE", self.private_dir / "daily-window.resume"),
            mock.patch.object(server, "SLOTS_FILE", self.private_dir / "cluster-slots.json"),
            mock.patch.object(server, "ACTIVE_PLAN_FILE", self.private_dir / "active-deploy-plan.json"),
            mock.patch.object(server, "CONSOLE_AUTH_TOKEN", ""),
        ]
        for p in self.patches:
            p.start()
        with server._FILE_CACHE_LOCK:
            server._CONFIG_FILE_CACHE["key"] = None
            server._CONFIG_FILE_CACHE["value"] = None

        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), server.ConsoleHandler)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=2)
        for p in reversed(self.patches):
            p.stop()
        self.tmp.cleanup()

    # ---------- 工具 ----------
    def request(self, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        conn.request(method, path, body=body, headers=headers or {})
        resp = conn.getresponse()
        raw = resp.read()
        conn.close()
        return resp.status, raw

    def post_action(self, payload):
        st, raw = self.request(
            "POST", "/api/action", body=json.dumps(payload),
            headers={"Content-Type": "application/json", "Origin": f"http://127.0.0.1:{self.port}"},
        )
        return st, json.loads(raw.decode("utf-8"))

    def add_accounts(self, *labels):
        ids = []
        for lbl in labels:
            ok, _, entry = server.account_pool.add_account(self.private_dir, lbl)
            self.assertTrue(ok)
            ids.append(entry["id"])
        return ids

    def probe_patches(self, default_usage, default_cloud, extra=None, default_token=True, drive=DRIVE_DOWN, vps=VPS_OK):
        """打桩全部外部探针，让真实 get_accounts_overview / build_account_readiness 在离线环境运行。"""
        extra = extra or {}

        def fake_extra(aid, force=False):
            u, c = extra.get(aid, ({"known": False, "balance": None, "assignments": 0, "error": "尚未授权登录"}, {"known": True, "items": [], "error": ""}))
            return dict(u), dict(c)

        return [
            mock.patch.object(server, "get_colab_usage", return_value=dict(default_usage)),
            mock.patch.object(server, "get_cloud_sessions", return_value=dict(default_cloud)),
            mock.patch.object(server, "_has_local_colab_token", return_value=(True, default_token)),
            mock.patch.object(server.account_pool, "has_account_token", side_effect=lambda _pd, aid: aid in extra),
            mock.patch.object(server, "_get_extra_account_snapshot", side_effect=fake_extra),
            mock.patch.object(server, "get_vps_tunnel_status", return_value=dict(vps)),
            mock.patch.object(server.model_catalog, "scan_drive_files", return_value=dict(drive)),
            mock.patch.object(server.model_catalog, "list_hf_model_files", return_value={"ok": False, "http_status": 503, "msg": "offline mock"}),
            mock.patch.object(server, "get_external_runtime", return_value={"available": False, "active": False, "status_line": ""}),
        ]

    def run_with(self, patches, fn):
        for p in patches:
            p.start()
        try:
            return fn()
        finally:
            for p in reversed(patches):
                p.stop()

    # ---------- 1.1 evaluate_slot_gate ----------
    def test_slot_gate_four_states_and_fix_enum(self):
        """单台判定覆盖 running / cloud_managed / ready / pending，4 项检查固定顺序且 fix 取固定枚举。"""
        cfg = {"minRemainingCu": 0.0}
        dctx = drive_ctx(DRIVE_DOWN)
        ok_acct = acct("acct-2", "研发副账号", email="dev@example.com")

        g_ready = server.evaluate_slot_gate(machine(2, "acct-2", HF_MODEL), ok_acct, dctx, cfg, [])
        self.assertEqual(g_ready["status"], "ready")
        self.assertTrue(g_ready["ready"])
        self.assertEqual([c["id"] for c in g_ready["checks"]], ["auth", "admission", "model", "source"])
        self.assertEqual([c["label"] for c in g_ready["checks"]], ["账号授权", "账号准入", "模型与显卡", "模型来源"])
        self.assertTrue(all(c["state"] == "ok" and c["fix"] == "" for c in g_ready["checks"]))
        self.assertEqual(g_ready["first_blocker"], "")
        self.assertEqual(g_ready["account_email"], "dev@example.com")

        g_pending = server.evaluate_slot_gate(machine(3, "acct-3", None), acct("acct-3", "副账号3"), dctx, cfg, [])
        self.assertEqual(g_pending["status"], "pending")
        self.assertEqual(check_of(g_pending, "model")["state"], "fail")
        self.assertEqual(check_of(g_pending, "model")["fix"], "model")
        self.assertEqual(check_of(g_pending, "source")["state"], "wait")
        self.assertIn("模型", g_pending["first_blocker"])

        g_cloud = server.evaluate_slot_gate(
            machine(1, "default", HF_MODEL),
            acct("default", "主账号", occupied=True, occ_reason="未认领实例 m-s-demo"),
            dctx, cfg, [],
        )
        self.assertEqual(g_cloud["status"], "cloud_managed")
        self.assertFalse(g_cloud["ready"])
        self.assertIn("云端管理中", g_cloud["first_blocker"])

        g_run = server.evaluate_slot_gate(
            machine(4, "acct-4", HF_MODEL), acct("acct-4", "副账号4", occupied=True), dctx, cfg, [4]
        )
        self.assertEqual(g_run["status"], "running", "工作进程在运行时优先归为 running，而不是 cloud_managed")

        # fix 枚举映射
        g_auth = server.evaluate_slot_gate(machine(2, "acct-2", HF_MODEL), acct("acct-2", "副", known=False, token=False, blocker="NO_AUTH"), dctx, cfg, [])
        self.assertEqual(check_of(g_auth, "auth")["fix"], "auth")
        self.assertEqual(check_of(g_auth, "admission")["state"], "wait")
        g_gcp = server.evaluate_slot_gate(machine(2, "acct-2", HF_MODEL), acct("acct-2", "副", blocker="NO_GCP_PROJECT"), dctx, cfg, [])
        self.assertEqual(check_of(g_gcp, "admission")["fix"], "gcp_project")
        g_zero = server.evaluate_slot_gate(machine(2, "acct-2", HF_MODEL), acct("acct-2", "副", balance=0.0, blocker="ZERO_BALANCE"), dctx, cfg, [])
        self.assertEqual(check_of(g_zero, "admission")["fix"], "balance")
        g_floor = server.evaluate_slot_gate(machine(2, "acct-2", HF_MODEL), acct("acct-2", "副", balance=8.0), dctx, {"minRemainingCu": 10.0}, [])
        self.assertEqual(check_of(g_floor, "admission")["fix"], "balance")
        self.assertIn("保护线", g_floor["first_blocker"])
        g_ws = server.evaluate_slot_gate(machine(2, "acct-2", HF_MODEL), acct("acct-2", "副", blocker="WORKSPACE_BLOCKED"), dctx, cfg, [])
        self.assertEqual(check_of(g_ws, "admission")["fix"], "admission")
        g_drv = server.evaluate_slot_gate(machine(2, "acct-2", DRIVE_MODEL), ok_acct, dctx, cfg, [])
        self.assertEqual(check_of(g_drv, "source")["fix"], "drive")
        self.assertTrue(g_drv["needs_drive"])
        down_cfgd = dict(dctx, configured=True)
        g_hf_cache = server.evaluate_slot_gate(machine(2, "acct-2", HF_MODEL, auto_cache=True), ok_acct, down_cfgd, cfg, [])
        self.assertEqual(check_of(g_hf_cache, "source")["fix"], "drive_or_hf")
        g_space = server.evaluate_slot_gate(machine(2, "acct-2", HF_BIG_MODEL, auto_cache=True), ok_acct, drive_ctx(DRIVE_SMALL), cfg, [])
        self.assertEqual(check_of(g_space, "source")["fix"], "drive_space")
        for g in (g_ready, g_pending, g_cloud, g_run, g_auth, g_gcp, g_zero, g_floor, g_ws, g_drv, g_hf_cache, g_space):
            self.assertIn(g["status"], ("running", "cloud_managed", "ready", "pending"))
            for c in g["checks"]:
                self.assertIn(c["state"], ("ok", "fail", "wait"))
                self.assertIn(c["fix"], server.SLOT_GATE_FIX_VALUES)

    def test_primary_unauthorized_does_not_lock_secondary_machine(self):
        """主账号未授权时，绑定已就绪副账号的机器 #2 仍为 ready，整体 ready=True。"""
        a2, a3 = self.add_accounts("研发副账号", "副账号3")
        cfg = {"minRemainingCu": 0.0, "machines": [
            machine(1, "default", HF_MODEL),
            machine(2, a2, HF_MODEL),
            machine(3, a3, None),
        ]}
        overview = [
            acct("default", "主账号", known=False, token=False, blocker="NO_AUTH"),
            acct(a2, "研发副账号"),
            acct(a3, "副账号3"),
        ]
        pf = server.evaluate_preflight_gate(
            cfg, {"ok": False, "msg": "主账号未登录"}, {"known": False, "error": "未登录"}, DRIVE_DOWN, VPS_OK,
            {"valid": False, "errors": ["x"]}, EP_LOCAL, accounts_overview=overview, running_slot_ids=[],
        )
        by = {g["slot_id"]: g for g in pf["slot_gates"]}
        self.assertEqual(by[1]["status"], "pending")
        self.assertEqual(check_of(by[1], "auth")["state"], "fail")
        self.assertEqual(by[2]["status"], "ready")
        self.assertEqual(by[3]["status"], "pending")
        self.assertEqual(check_of(by[3], "model")["state"], "fail")
        self.assertEqual(check_of(by[3], "source")["state"], "wait")
        self.assertTrue(pf["ready"])
        self.assertEqual(pf["ready_slot_ids"], [2])
        self.assertEqual(pf["counts"], {"running": 0, "ready": 1, "pending": 2, "cloud_managed": 0, "total": 3})
        self.assertFalse(pf["global_blocked"])
        self.assertEqual(pf["blockers"], [], "blockers 只承载全局阻断原因")
        for key in ("summary", "checks", "accounts_summary", "shared", "global_blockers"):
            self.assertIn(key, pf)
        self.assertEqual([c["id"] for c in pf["checks"]], ["colab", "drive", "model_gpu", "access"])

    def test_legacy_single_config_synthesizes_one_machine(self):
        """没有多机列表的旧单机配置：输出 1 台编号 1、绑定主账号的机器，规则与多机一致。"""
        cfg = server.normalize_config({"autoCacheDrive": False, "minRemainingCu": 0})
        match = server.model_catalog.evaluate_strict_match(HF_MODEL, ["g4"], drive_files_by_name={}, strict=False)
        pf = server.evaluate_preflight_gate(
            cfg, AUTH_OK, {"known": True, "balance": 50.0}, DRIVE_DOWN, VPS_OK, match, EP_LOCAL, running_slot_ids=[],
        )
        self.assertEqual(len(pf["slot_gates"]), 1)
        g = pf["slot_gates"][0]
        self.assertEqual(g["slot_id"], 1)
        self.assertEqual(g["account_id"], "default")
        self.assertEqual(g["status"], "ready")
        self.assertTrue(pf["ready"])
        self.assertEqual(pf["ready_slot_ids"], [1])
        self.assertEqual(pf["summary"], "1 台可开抢")

        # 未选模型的旧单机配置：唯一机器 pending，ready=False，summary 给出首台待处理机器原因
        pf2 = server.evaluate_preflight_gate(
            cfg, AUTH_OK, {"known": True, "balance": 50.0}, DRIVE_DOWN, VPS_OK,
            {"valid": False, "unselected": True, "model": None, "gpu_pool": ["g4"], "errors": ["请选择目标模型"]}, EP_LOCAL, running_slot_ids=[],
        )
        self.assertFalse(pf2["ready"])
        self.assertEqual(pf2["slot_gates"][0]["status"], "pending")
        self.assertIn("机器 #1", pf2["summary"])

    def test_drive_no_dependents_does_not_block(self):
        """云盘未连接，所有机器纯 HF 直下/未开回传/未选模型：受影响列表为空，无全局阻断，来源检查不 fail。"""
        a2, a3 = self.add_accounts("副2", "副3")
        cfg = {"machines": [machine(1, "default", HF_MODEL), machine(2, a2, HF_MODEL), machine(3, a3, None)]}
        overview = [acct("default", "主账号"), acct(a2, "副2"), acct(a3, "副3")]
        pf = server.evaluate_preflight_gate(cfg, AUTH_OK, {"known": True, "balance": 1}, DRIVE_DOWN, VPS_OK, {}, EP_LOCAL, accounts_overview=overview, running_slot_ids=[])
        self.assertEqual(pf["shared"]["drive"]["dependents"], [])
        self.assertEqual(pf["shared"]["drive"]["state"], "idle")
        self.assertFalse(pf["global_blocked"])
        self.assertTrue(all(check_of(g, "source")["state"] != "fail" for g in pf["slot_gates"]))
        self.assertEqual(pf["ready_slot_ids"], [1, 2])
        drive_old = next(c for c in pf["checks"] if c["id"] == "drive")
        self.assertTrue(drive_old["ok"])
        self.assertFalse(drive_old["required"])

    def test_drive_only_blocks_dependent_machine(self):
        """云盘未连接时只影响模型来源依赖云盘的机器 #1，机器 #2（纯 HF）不受影响，受影响列表为 [1]。"""
        a2 = self.add_accounts("副2")[0]
        cfg = {"machines": [machine(1, "default", DRIVE_MODEL), machine(2, a2, HF_MODEL)]}
        overview = [acct("default", "主账号"), acct(a2, "副2")]
        pf = server.evaluate_preflight_gate(cfg, AUTH_OK, {"known": True, "balance": 1}, DRIVE_DOWN, VPS_OK, {}, EP_LOCAL, accounts_overview=overview, running_slot_ids=[])
        by = {g["slot_id"]: g for g in pf["slot_gates"]}
        self.assertEqual(check_of(by[1], "source")["state"], "fail")
        self.assertEqual(by[1]["status"], "pending")
        self.assertEqual(by[2]["status"], "ready")
        self.assertEqual(pf["shared"]["drive"]["dependents"], [1])
        self.assertEqual(pf["shared"]["drive"]["state"], "warn")
        self.assertFalse(pf["global_blocked"])
        self.assertTrue(pf["ready"])
        self.assertEqual(pf["ready_slot_ids"], [2])

    def test_vps_unreachable_is_global_block(self):
        """VPS 公网模式且穿透端口不可达：全局阻断，ready=False，原因指向访问通道。"""
        cfg = server.normalize_config({"autoCacheDrive": False})
        match = server.model_catalog.evaluate_strict_match(HF_MODEL, ["g4"], drive_files_by_name={}, strict=False)
        pf = server.evaluate_preflight_gate(cfg, AUTH_OK, {"known": True, "balance": 50.0}, DRIVE_DOWN, VPS_DOWN, match, EP_VPS, running_slot_ids=[])
        self.assertTrue(pf["global_blocked"])
        self.assertFalse(pf["ready"])
        self.assertEqual(pf["shared"]["access"]["state"], "err")
        self.assertEqual(pf["shared"]["access"]["mode"], "vps_frp")
        self.assertTrue(pf["global_blockers"] and "通道" in pf["global_blockers"][0])
        self.assertEqual(pf["blockers"], pf["global_blockers"])
        self.assertIn("通道", pf["summary"])
        self.assertEqual(pf["ready_slot_ids"], [1], "机器本身仍判 ready，只是被全局阻断拦下")
        # 本机转发模式下访问通道视为可用
        pf_local = server.evaluate_preflight_gate(cfg, AUTH_OK, {"known": True, "balance": 50.0}, DRIVE_DOWN, VPS_DOWN, match, EP_LOCAL, running_slot_ids=[])
        self.assertEqual(pf_local["shared"]["access"]["state"], "ok")
        self.assertFalse(pf_local["global_blocked"])

    def test_preflight_output_never_leaks_secrets(self):
        """门禁说明文案与日志不得回显令牌：账号/VPS/云盘错误里的 Bearer/hf_/ya29. 必须全量脱敏。"""
        a2 = self.add_accounts("副2")[0]
        cfg = {"machines": [machine(1, "default", DRIVE_MODEL), machine(2, a2, HF_MODEL)]}
        leaky = acct(a2, "副2", known=False, token=True, status="unknown")
        leaky["error"] = "Authorization: Bearer ya29.SECRETSECRETSECRET hf_AbCdEfGhIjKlMnOpQrStUv"
        leaky_vps = {
            "known": True,
            "ok": False,
            "mode": "vps_frp",
            "error": "VPS 握手失败 Authorization: Bearer ya29.VPSSECRETTOKEN1234 hf_VpsLeakToken12345678",
        }
        leaky_drive = {
            "available": False,
            "stale": False,
            "files": [],
            "quota": {"known": False},
            "error": "Drive API 401 ya29.DRIVEBAREKEY999999 hf_DriveLeakToken987654",
        }
        pf = server.evaluate_preflight_gate(
            cfg, AUTH_OK, {"known": True, "balance": 1}, leaky_drive, leaky_vps, {}, EP_VPS,
            accounts_overview=[acct("default", "主账号"), leaky], running_slot_ids=[],
        )
        blob = json.dumps(pf, ensure_ascii=False)
        for secret in (
            "ya29.SECRETSECRETSECRET",
            "hf_AbCdEfGhIjKlMnOpQrStUv",
            "ya29.VPSSECRETTOKEN1234",
            "hf_VpsLeakToken12345678",
            "ya29.DRIVEBAREKEY999999",
            "hf_DriveLeakToken987654",
        ):
            self.assertNotIn(secret, blob, f"脱敏遗漏：{secret}")

        # 定时开抢被带令牌的全局阻断拦截时，写入运行日志与 AUTO_START_STATE 也不得泄露
        server.save_config(server.normalize_config({
            "autoStartEnabled": True, "autoStartHour": 9, "autoStartMinute": 0, "autoCacheDrive": False,
            "machines": [
                {"label": "机器 #1", "accountId": "default", "gpuPool": ["g4"], "selectedModel": DRIVE_MODEL, "autoCacheDrive": False},
                {"label": "机器 #2", "accountId": a2, "gpuPool": ["g4"], "selectedModel": HF_MODEL, "autoCacheDrive": False},
            ],
        }))
        ok_u = {"known": True, "balance": 80.0, "rate": 0.0, "assignments": 0, "error": ""}
        patches = self.probe_patches(
            default_usage=ok_u, default_cloud={"known": True, "items": [], "error": ""},
            extra={a2: (ok_u, {"known": True, "items": [], "error": ""})},
            drive=leaky_drive, vps=leaky_vps,
        )
        patches += [
            mock.patch.object(server, "get_running_process", return_value=(None, False)),
            mock.patch.object(server, "is_stopping", return_value=False),
            mock.patch.object(server, "resolve_endpoint_info", side_effect=lambda *a, **k: dict(EP_VPS)),
            mock.patch.object(server, "fetch_status_probes", return_value={
                "cloud": {"known": True, "items": [], "error": ""},
                "usage": ok_u,
                "public_health": {"known": True, "ok": False},
                "vps_tunnel": leaky_vps,
            }),
        ]
        res = self.run_with(patches, lambda: server.maybe_trigger_auto_start(now_dt=server.datetime(2026, 12, 29, 9, 1, 0)))
        self.assertEqual(res["status"], "blocked")
        log_txt = (self.log_dir / "daily-window.log").read_text(encoding="utf-8")
        combined_log = log_txt + "\n" + str(res.get("msg") or "") + "\n" + str(server.AUTO_START_STATE.get("last_msg") or "")
        self.assertNotIn("ya29.VPSSECRETTOKEN1234", combined_log)
        self.assertNotIn("hf_VpsLeakToken12345678", combined_log)

    # ---------- 1.3 / 1.4 HTTP 接缝 ----------
    def _save_three_machine_cfg(self):
        a2, a3 = self.add_accounts("研发副账号", "副账号3")
        server.save_config(server.normalize_config({
            "autoCacheDrive": False,
            "machines": [
                {"label": "机器 #1", "accountId": "default", "gpuPool": ["g4"], "selectedModel": HF_MODEL, "autoCacheDrive": False},
                {"label": "机器 #2", "accountId": a2, "gpuPool": ["g4"], "selectedModel": HF_MODEL, "autoCacheDrive": False},
                {"label": "机器 #3", "accountId": a3, "gpuPool": ["g4"], "selectedModel": None, "autoCacheDrive": False},
            ],
        }))
        return a2, a3

    def test_http_start_only_launches_ready_machines(self):
        """action=start：#1 云端管理中、#2 就绪、#3 待处理 → 只启动 #2，响应标明跳过原因（真实 HTTP + 真实账号池概况）。"""
        a2, a3 = self._save_three_machine_cfg()
        ok_u = {"known": True, "balance": 120.0, "rate": 0.0, "assignments": 0, "error": ""}
        patches = self.probe_patches(
            default_usage={"known": True, "balance": 50.0, "rate": 0.0, "assignments": 1, "error": ""},
            default_cloud={"known": True, "items": [{"name": "", "endpoint": "m-s-orphan", "orphaned": True}], "error": ""},
            extra={a2: (ok_u, {"known": True, "items": [], "error": ""}), a3: (ok_u, {"known": True, "items": [], "error": ""})},
        )
        patches.append(mock.patch.object(server, "start_independent_slot", return_value=(True, "已独立启动", 200)))
        patches.append(mock.patch.object(server, "start_window_with_config", return_value=(True, "legacy")))

        def go():
            st, data = self.post_action({"action": "start"})
            return st, data, server.start_independent_slot, server.start_window_with_config

        st, data, slot_mock, legacy_mock = self.run_with(patches, go)
        self.assertEqual(st, 200, data)
        self.assertTrue(data["ok"])
        self.assertEqual(data["started"], [2])
        slot_mock.assert_called_once()
        self.assertEqual(slot_mock.call_args[0][0], 2)
        legacy_mock.assert_not_called()
        skipped = {s["slot_id"]: s for s in data["skipped"]}
        self.assertEqual(set(skipped), {1, 3})
        self.assertEqual(skipped[1]["status"], "cloud_managed")
        self.assertIn("云端管理中", skipped[1]["reason"])
        self.assertEqual(skipped[3]["status"], "pending")
        self.assertIn("模型", skipped[3]["reason"])
        self.assertEqual(data["preflight"]["ready_slot_ids"], [2])

    def test_http_start_multi_account_does_not_fall_back_to_primary_balance(self):
        """回归：主账号未登录/0 余额时，多账号开抢必须按副账号判定放行，不再退回主账号余额分支误拦截。"""
        a2, a3 = self._save_three_machine_cfg()
        ok_u = {"known": True, "balance": 80.0, "rate": 0.0, "assignments": 0, "error": ""}
        patches = self.probe_patches(
            default_usage={"known": True, "balance": 0.0, "rate": 0.0, "assignments": 0, "error": ""},
            default_cloud={"known": True, "items": [], "error": ""},
            extra={a2: (ok_u, {"known": True, "items": [], "error": ""})},
            default_token=False,
        )
        patches.append(mock.patch.object(server, "start_independent_slot", return_value=(True, "已独立启动", 200)))

        def go():
            st, data = self.post_action({"action": "start"})
            return st, data, server.start_independent_slot

        st, data, slot_mock = self.run_with(patches, go)
        self.assertEqual(st, 200, data)
        self.assertEqual(data["started"], [2])
        self.assertEqual([c[0][0] for c in slot_mock.call_args_list], [2])
        skipped = {s["slot_id"]: s for s in data["skipped"]}
        self.assertIn("余额", skipped[1]["reason"])
        self.assertEqual(skipped[3]["status"], "pending", "未授权的副账号 3 也应被跳过")

    def test_http_start_merges_fallback_failure_into_skipped(self):
        """单台实时兜底校验失败的就绪机器并入 skipped（status=start_failed），其他就绪机器照常启动。"""
        a2, a3 = self.add_accounts("副2", "副3")
        server.save_config(server.normalize_config({
            "autoCacheDrive": False,
            "machines": [
                {"label": "机器 #1", "accountId": "default", "gpuPool": ["g4"], "keepaliveOnly": True},
                {"label": "机器 #2", "accountId": a2, "gpuPool": ["g4"], "selectedModel": HF_MODEL, "autoCacheDrive": False},
            ],
        }))
        ok_u = {"known": True, "balance": 80.0, "rate": 0.0, "assignments": 0, "error": ""}
        patches = self.probe_patches(
            default_usage=ok_u, default_cloud={"known": True, "items": [], "error": ""},
            extra={a2: (ok_u, {"known": True, "items": [], "error": ""})},
        )
        patches.append(mock.patch.object(
            server, "start_independent_slot",
            side_effect=lambda sid, cfg, **kw: (True, "ok", 200) if sid == 1 else (False, "账号「副2」Colab 授权异常：请重新授权", 400),
        ))
        st, data = self.run_with(patches, lambda: self.post_action({"action": "start"}))
        self.assertEqual(st, 200, data)
        self.assertEqual(data["started"], [1])
        self.assertEqual(data["skipped"], [{"slot_id": 2, "label": "机器 #2", "status": "start_failed", "reason": "账号「副2」Colab 授权异常：请重新授权"}])

    def test_http_start_rejects_when_no_ready_machine(self):
        """所有机器都是 pending / cloud_managed 时返回 400，不启动任何机器，并附逐台原因。"""
        a2, a3 = self._save_three_machine_cfg()
        patches = self.probe_patches(
            default_usage={"known": True, "balance": 50.0, "rate": 0.0, "assignments": 1, "error": ""},
            default_cloud={"known": True, "items": [{"name": "", "endpoint": "m-s-orphan", "orphaned": True}], "error": ""},
            extra={},  # 副账号均未授权
        )
        patches.append(mock.patch.object(server, "start_independent_slot", return_value=(True, "x", 200)))

        def go():
            st, data = self.post_action({"action": "start"})
            return st, data, server.start_independent_slot

        st, data, slot_mock = self.run_with(patches, go)
        self.assertEqual(st, 400)
        self.assertFalse(data["ok"])
        slot_mock.assert_not_called()
        self.assertEqual(data["started"], [])
        self.assertEqual({s["slot_id"] for s in data["skipped"]}, {1, 2, 3})
        self.assertTrue(all(s["reason"] for s in data["skipped"]))
        self.assertFalse(data["preflight"]["ready"])

    def test_http_start_rejects_on_global_block(self):
        """VPS 公网通道不可达（全局阻断）时返回 400，即使有就绪机器也一台都不启动。"""
        a2, a3 = self._save_three_machine_cfg()
        ok_u = {"known": True, "balance": 80.0, "rate": 0.0, "assignments": 0, "error": ""}
        patches = self.probe_patches(
            default_usage=ok_u, default_cloud={"known": True, "items": [], "error": ""},
            extra={a2: (ok_u, {"known": True, "items": [], "error": ""})}, vps=VPS_DOWN,
        )
        patches.append(mock.patch.object(server, "resolve_endpoint_info", side_effect=lambda *a, **k: dict(EP_VPS)))
        patches.append(mock.patch.object(server, "start_independent_slot", return_value=(True, "x", 200)))

        def go():
            st, data = self.post_action({"action": "start"})
            return st, data, server.start_independent_slot

        st, data, slot_mock = self.run_with(patches, go)
        self.assertEqual(st, 400)
        slot_mock.assert_not_called()
        self.assertTrue(data["preflight"]["global_blocked"])
        self.assertIn("通道", data["msg"])

    def test_auto_start_follows_same_rule_and_logs_skipped(self):
        """定时开抢：#2 ready、#3 pending → 只启动 #2，并把跳过 #3 及原因写入运行日志。"""
        a2, a3 = self.add_accounts("副2", "副3")
        server.save_config(server.normalize_config({
            "autoStartEnabled": True, "autoStartHour": 9, "autoStartMinute": 0, "autoCacheDrive": False,
            "machines": [
                {"label": "机器 #1", "accountId": "default", "gpuPool": ["g4"], "selectedModel": HF_MODEL, "autoCacheDrive": False},
                {"label": "机器 #2", "accountId": a2, "gpuPool": ["g4"], "selectedModel": HF_MODEL, "autoCacheDrive": False},
                {"label": "机器 #3", "accountId": a3, "gpuPool": ["g4"], "selectedModel": None},
            ],
        }))
        ok_u = {"known": True, "balance": 80.0, "rate": 0.0, "assignments": 0, "error": ""}
        main_cloud = {"known": True, "items": [{"name": "", "endpoint": "m-s-orphan", "orphaned": True}], "error": ""}
        main_usage = {"known": True, "balance": 50.0, "rate": 0.0, "assignments": 1, "error": ""}
        patches = self.probe_patches(
            default_usage=main_usage, default_cloud=main_cloud,
            extra={a2: (ok_u, {"known": True, "items": [], "error": ""}), a3: (ok_u, {"known": True, "items": [], "error": ""})},
        )
        patches += [
            mock.patch.object(server, "get_running_process", return_value=(None, False)),
            mock.patch.object(server, "is_stopping", return_value=False),
            mock.patch.object(server, "fetch_status_probes", return_value={
                "cloud": main_cloud, "usage": main_usage, "public_health": {"known": True, "ok": False}, "vps_tunnel": VPS_OK,
            }),
            mock.patch.object(server, "start_independent_slot", return_value=(True, "已独立启动", 200)),
            mock.patch.object(server, "start_window_with_config", return_value=(True, "legacy")),
        ]

        def go():
            res = server.maybe_trigger_auto_start(now_dt=server.datetime(2026, 12, 29, 9, 1, 0))
            return res, server.start_independent_slot, server.start_window_with_config

        res, slot_mock, legacy_mock = self.run_with(patches, go)
        self.assertEqual(res["status"], "triggered", res)
        self.assertEqual([c[0][0] for c in slot_mock.call_args_list], [2])
        legacy_mock.assert_not_called()
        self.assertEqual(res["started"], [2])
        log_txt = (self.log_dir / "daily-window.log").read_text(encoding="utf-8")
        self.assertIn("跳过", log_txt)
        self.assertIn("机器 #3", log_txt)
        self.assertIn("机器 #1", log_txt)

    def test_status_api_preflight_uses_accounts_overview_and_new_contract(self):
        """/api/status 的 preflight 带账号池概况：主账号未登录不误锁副账号机器，并输出 D2 新字段。"""
        a2, a3 = self._save_three_machine_cfg()
        ok_u = {"known": True, "balance": 120.0, "rate": 0.0, "assignments": 0, "error": ""}
        main_usage = {"known": True, "balance": 50.0, "rate": 0.0, "assignments": 1, "error": "", "checked_at": "09:00:00"}
        main_cloud = {"known": True, "items": [{"name": "", "endpoint": "m-s-orphan", "orphaned": True, "hardware": "T4"}], "error": "", "checked_at": "09:00:00"}
        patches = self.probe_patches(
            default_usage=main_usage, default_cloud=main_cloud,
            extra={a2: (ok_u, {"known": True, "items": [], "error": ""})},
        )
        patches += [
            mock.patch.object(server, "fetch_status_probes", return_value={
                "cloud": main_cloud, "usage": main_usage, "public_health": {"known": True, "ok": False, "code": 502, "error": ""}, "vps_tunnel": VPS_OK,
            }),
            mock.patch.object(server, "get_running_process", return_value=(None, False)),
        ]
        st, raw = self.run_with(patches, lambda: self.request("GET", "/api/status"))
        self.assertEqual(st, 200)
        pf = json.loads(raw.decode("utf-8"))["preflight"]
        if os.environ.get("PRINT_PREFLIGHT_EXAMPLE"):
            print(json.dumps(pf, ensure_ascii=False, indent=2))
        by = {g["slot_id"]: g for g in pf["slot_gates"]}
        self.assertEqual(by[1]["status"], "cloud_managed")
        self.assertEqual(by[2]["status"], "ready")
        self.assertEqual(by[3]["status"], "pending")
        self.assertEqual(pf["counts"], {"running": 0, "ready": 1, "pending": 1, "cloud_managed": 1, "total": 3})
        self.assertEqual(pf["ready_slot_ids"], [2])
        self.assertTrue(pf["ready"])
        self.assertEqual(pf["summary"], "1 台可开抢 · 1 台待处理 · 1 台云端管理中")
        self.assertEqual(set(pf["shared"]), {"service", "access", "drive"})

    # ---------- 复核回归：P1-1 / P2-2 ~ P2-7 ----------
    def test_http_save_and_restart_legacy_pid_with_managed_cloud_instance_restarts(self):
        """P1-1：旧单机有 legacy pid 且主账号云端为自家受控实例 → save_and_restart 返回 200 并先停后重启。"""
        server.save_config(server.normalize_config({
            "autoCacheDrive": False,
            "gpuPool": ["g4"],
            "selectedModel": HF_MODEL,
        }))
        ok_u = {"known": True, "balance": 80.0, "rate": 1.2, "assignments": 1, "error": ""}
        managed_cloud = {"known": True, "items": [{"name": "g4-main-1", "endpoint": "m-s-managed", "orphaned": False}], "error": ""}
        patches = self.probe_patches(default_usage=ok_u, default_cloud=managed_cloud)
        patches += [
            mock.patch.object(server, "get_running_process", return_value=(43210, False)),
            mock.patch.object(server, "wake_paused_process"),
            mock.patch.object(server.subprocess, "run", return_value=mock.Mock(returncode=0, stdout="stopped", stderr="")),
            mock.patch.object(server, "start_window_with_config", return_value=(True, "已重启旧单机")),
        ]

        def go():
            st, data = self.post_action({"action": "save_and_restart", "config": {"retryWait": 60}})
            return st, data, server.subprocess.run, server.start_window_with_config

        st, data, run_mock, start_mock = self.run_with(patches, go)
        self.assertEqual(st, 200, data)
        self.assertTrue(data["ok"])
        run_mock.assert_called_once()
        start_mock.assert_called_once()
        self.assertEqual(data["started"], [1])

    def test_http_save_and_restart_orphan_without_legacy_pid_still_blocked(self):
        """P1-1 反例：无 legacy pid 且主账号云端有未纳管外部孤儿机 → 仍判 cloud_managed 拦截，绝不误杀。"""
        server.save_config(server.normalize_config({
            "autoCacheDrive": False,
            "gpuPool": ["g4"],
            "selectedModel": HF_MODEL,
        }))
        ok_u = {"known": True, "balance": 80.0, "rate": 1.2, "assignments": 1, "error": ""}
        orphan_cloud = {"known": True, "items": [{"name": "", "endpoint": "m-s-ext-orphan", "orphaned": True}], "error": ""}
        patches = self.probe_patches(default_usage=ok_u, default_cloud=orphan_cloud)
        patches += [
            mock.patch.object(server, "get_running_process", return_value=(None, False)),
            mock.patch.object(server.subprocess, "run", return_value=mock.Mock(returncode=0, stdout="", stderr="")),
            mock.patch.object(server, "start_window_with_config", return_value=(True, "should not run")),
        ]

        def go():
            st, data = self.post_action({"action": "save_and_restart", "config": {"retryWait": 60}})
            return st, data, server.subprocess.run, server.start_window_with_config

        st, data, run_mock, start_mock = self.run_with(patches, go)
        self.assertEqual(st, 400, data)
        self.assertFalse(data["ok"])
        run_mock.assert_not_called()
        start_mock.assert_not_called()
        self.assertEqual(data["preflight"]["slot_gates"][0]["status"], "cloud_managed")

    def test_http_save_and_restart_multi_launches_ready_slots(self):
        """P1-1 多机：旧单机有 legacy pid 切换多机 save_and_restart → 停旧后启动主账号 #1 与就绪副账号 #2，跳过 #3。"""
        a2, a3 = self.add_accounts("副2", "副3")
        server.save_config(server.normalize_config({
            "autoCacheDrive": False,
            "gpuPool": ["g4"],
            "selectedModel": HF_MODEL,
        }))
        ok_u_main = {"known": True, "balance": 80.0, "rate": 1.2, "assignments": 1, "error": ""}
        ok_u_free = {"known": True, "balance": 80.0, "rate": 0.0, "assignments": 0, "error": ""}
        managed_cloud = {"known": True, "items": [{"name": "g4-main-1", "endpoint": "m-s-managed", "orphaned": False}], "error": ""}
        patches = self.probe_patches(
            default_usage=ok_u_main,
            default_cloud=managed_cloud,
            extra={a2: (ok_u_free, {"known": True, "items": [], "error": ""}), a3: (ok_u_free, {"known": True, "items": [], "error": ""})},
        )
        patches += [
            mock.patch.object(server, "get_running_process", return_value=(43211, False)),
            mock.patch.object(server, "wake_paused_process"),
            mock.patch.object(server.subprocess, "run", return_value=mock.Mock(returncode=0, stdout="stopped", stderr="")),
            mock.patch.object(server, "start_independent_slot", return_value=(True, "已独立启动", 200)),
            mock.patch.object(server, "start_window_with_config", return_value=(True, "legacy")),
        ]
        patch_cfg = {
            "autoCacheDrive": False,
            "machines": [
                {"label": "机器 #1", "accountId": "default", "gpuPool": ["g4"], "selectedModel": HF_MODEL, "autoCacheDrive": False},
                {"label": "机器 #2", "accountId": a2, "gpuPool": ["g4"], "selectedModel": HF_MODEL, "autoCacheDrive": False},
                {"label": "机器 #3", "accountId": a3, "gpuPool": ["g4"], "selectedModel": None, "autoCacheDrive": False},
            ],
        }

        def go():
            st, data = self.post_action({"action": "save_and_restart", "config": patch_cfg})
            return st, data, server.start_independent_slot, server.start_window_with_config

        st, data, slot_mock, legacy_mock = self.run_with(patches, go)
        self.assertEqual(st, 200, data)
        self.assertTrue(data["ok"])
        self.assertEqual(data["started"], [1, 2])
        self.assertEqual([c[0][0] for c in slot_mock.call_args_list], [1, 2])
        legacy_mock.assert_not_called()
        skipped_ids = [s["slot_id"] for s in data["skipped"]]
        self.assertEqual(skipped_ids, [3])

    def test_http_start_malformed_machines_with_active_slot_returns_409(self):
        """P2-2：畸形请求体 machines: [{默认机}, 'bad'] 在有独立槽位在跑时返回 409，绝不绕过进入旧单机启动。"""
        ok_u = {"known": True, "balance": 80.0, "rate": 0.0, "assignments": 0, "error": ""}
        patches = self.probe_patches(default_usage=ok_u, default_cloud={"known": True, "items": [], "error": ""})
        patches += [
            mock.patch.object(server, "list_active_slot_workers", return_value={2: 9999}),
            mock.patch.object(server, "start_window_with_config", return_value=(True, "should not run")),
            mock.patch.object(server, "start_independent_slot", return_value=(True, "should not run", 200)),
        ]
        malformed_cfg = {
            "autoCacheDrive": False,
            "machines": [
                {"label": "机器 #1", "accountId": "default", "gpuPool": ["g4"], "selectedModel": HF_MODEL, "autoCacheDrive": False},
                "bad",
            ],
        }

        def go():
            st, data = self.post_action({"action": "start", "config": malformed_cfg})
            return st, data, server.start_window_with_config, server.start_independent_slot

        st, data, legacy_mock, slot_mock = self.run_with(patches, go)
        self.assertEqual(st, 409, data)
        self.assertFalse(data["ok"])
        legacy_mock.assert_not_called()
        slot_mock.assert_not_called()

    def test_http_start_defers_uncached_hf_size_and_ignores_keepalive_model(self):
        a2, a3 = self.add_accounts("副2", "副3")
        usage = {"known": True, "balance": 80.0, "rate": 0.0, "assignments": 0, "error": ""}
        cloud = {"known": True, "items": [], "error": ""}
        repo, filename = "DemoOrg/Uncached", "uncached.gguf"
        uncached = {"repo": repo, "file": filename, "assets": [{"name": filename, "repo": repo}],
                    "engine_args": {"parallel": 8}}
        stale = {"file": "stale.gguf", "engine_args": {"parallel": "16"}, "size_bytes": "stale"}
        for found in (True, False):
            with self.subTest(found=found):
                def lookup(requested_repo, **kwargs):
                    if requested_repo != repo:
                        return {"ok": False, "http_status": 503, "msg": "offline"}
                    if not found:
                        return {"ok": False, "http_status": 404, "msg": "HF 404: missing model"}
                    server.model_catalog._put_cached_hf_asset_meta(repo, filename, 4 * GIB, "")
                    return {"ok": True}

                patches = self.probe_patches(usage, cloud, extra={a2: (usage, cloud), a3: (usage, cloud)})
                start = mock.Mock(return_value=(True, "已独立启动", 200))
                patches.extend([
                    mock.patch.object(server.model_catalog, "HF_META_CACHE", {}),
                    mock.patch.object(server.model_catalog, "list_hf_model_files", side_effect=lookup),
                    mock.patch.object(server, "start_independent_slot", start),
                ])
                config = {"autoCacheDrive": False, "machines": [
                    machine(1, "default", HF_MODEL), machine(2, a2, uncached), machine(3, a3, stale, keepalive=True),
                ]}
                st, data = self.run_with(patches, lambda: self.post_action({"action": "start", "config": config}))
                self.assertEqual(st, 200, data)
                expected = [1, 2, 3] if found else [1, 3]
                self.assertEqual(data["started"], expected)
                self.assertEqual([c.args[0] for c in start.call_args_list], expected)
                machines = start.call_args_list[0].args[1]["machines"]
                self.assertIsNone(machines[2]["selectedModel"])
                if found:
                    self.assertEqual(machines[1]["selectedModel"]["size_bytes"], 4 * GIB)
                    self.assertEqual(machines[1]["selectedModel"]["engine_args"], {"parallel": 8})
                    self.assertFalse(data["skipped"])
                else:
                    self.assertEqual([row["slot_id"] for row in data["skipped"]], [2])
                    self.assertEqual(data["skipped"][0]["status"], "pending")
                    self.assertIn("HF 404", data["skipped"][0]["reason"])

    def test_restart_slot_resolves_missing_size_before_stopping(self):
        aid, = self.add_accounts("副2")
        repo, name = "DemoOrg/Restart", "restart.gguf"
        model = {"file": name, "repo": repo, "engine_args": {"parallel": 8}}
        for shape, sid, payload in (
            ("top", 1, {"config": {"selectedModel": model, "gpuPool": ["g4"], "machines": []}}),
            ("default", 1, {"config": {"machines": [machine(1, "default", model)]}}),
            ("override", 1, {"slot_config": machine(1, "default", model)}),
            ("combined", 1, {"config": {"machines": [machine(1, "default", keepalive=True)]},
                             "slot_config": machine(1, "default", model)}),
            ("multi", 2, {"config": {"machines": [machine(1, "default", keepalive=True), machine(2, aid, model)]}}),
        ):
            events = []
            body = {"action": "restart_slot", "slot_id": sid, **payload}

            def resolve(requested_repo, **kwargs):
                events.append("lookup")
                self.assertEqual(requested_repo, repo)
                if not found:
                    return {"ok": False, "http_status": 404, "msg": "HF 404"}
                server.model_catalog._put_cached_hf_asset_meta(repo, name, 4 * GIB, "")
                return {"ok": True}

            original_save = server.save_config

            def save(cfg):
                events.append("save")
                return original_save(cfg)

            with self.subTest(shape=shape), \
                 mock.patch.object(server, "CONFIG_FILE", self.private_dir / f"{shape}.json"), \
                 mock.patch.object(server.model_catalog, "HF_META_CACHE", {}), \
                 mock.patch.object(server, "_get_drive_scan", return_value=DRIVE_DOWN), \
                 mock.patch.object(server.model_catalog, "list_hf_model_files", side_effect=resolve), \
                 mock.patch.object(server, "get_slot_worker_pid", return_value=12345), \
                 mock.patch.object(server, "save_config", side_effect=save) as saved, \
                 mock.patch.object(server, "stop_independent_slot", side_effect=lambda _: events.append("stop") or {"ok": True}) as stop, \
                 mock.patch.object(server, "start_independent_slot", return_value=(True, "ok", 200)) as start:
                found = False
                st, data = self.post_action(body)
                self.assertEqual(st, 400, data)
                self.assertIn("HF 404", data["msg"])
                self.assertEqual(events, ["lookup"])
                saved.assert_not_called()
                stop.assert_not_called()
                start.assert_not_called()
                self.assertFalse(server.CONFIG_FILE.exists())

                found = True
                events.clear()
                st, data = self.post_action(body)
                self.assertEqual(st, 200, data)
                self.assertEqual(events, ["lookup"] + (["save"] if "config" in payload else []) + ["stop"])
                start.assert_called_once()
                cfg = start.call_args.args[1]
                target = server._resolve_slot_config_from_cfg(sid, cfg, start.call_args.kwargs["slot_override"])
                self.assertEqual(target["selectedModel"]["size_bytes"], 4 * GIB)
                if "slot_config" not in payload:
                    persisted = json.loads(server.CONFIG_FILE.read_text(encoding="utf-8"))
                    if sid == 1:
                        self.assertEqual(persisted["selectedModel"]["size_bytes"], 4 * GIB)
                    if persisted["machines"]:
                        self.assertEqual(persisted["machines"][sid - 1]["selectedModel"]["assets"][0]["size"], 4 * GIB)

    def test_restart_slot_keepalive_override_and_start_validation_error(self):
        override = machine(1, "default", {"repo": "DemoOrg/Stale", "file": "old.gguf"}, keepalive=True)
        body = {"action": "restart_slot", "slot_id": 1, "slot_config": override}
        with mock.patch.object(server, "_get_drive_scan", return_value=DRIVE_DOWN), \
             mock.patch.object(server.model_catalog, "list_hf_model_files") as lookup, \
             mock.patch.object(server, "get_slot_worker_pid", return_value=None), \
             mock.patch.object(server, "start_independent_slot", side_effect=ValueError("startup validation")):
            st, data = self.post_action(body)
            self.assertEqual(st, 400, data)
            self.assertIn("startup validation", data["msg"])
            lookup.assert_not_called()

    def test_http_start_with_config_patch_incompatible_model_skips_only_bad_machine(self):
        """P2-3：带 config 补丁开抢，机器 #2 就绪、机器 #3 选了不兼容显卡的模型 → 返回 200，只启动 #2，#3 记入 skipped。"""
        a2, a3 = self.add_accounts("副2", "副3")
        ok_u = {"known": True, "balance": 80.0, "rate": 0.0, "assignments": 0, "error": ""}
        # 需 48GB 显存的超大模型却配在 T4 (15GB) 上，必然不兼容
        huge_model = {
            "id": "hf-70b-huge",
            "name": "Huge 70B",
            "source": "hf",
            "repo": "DemoOrg/Huge70B",
            "file": "huge-70b.gguf",
            "min_vram_gb": 48,
            "assets": [{"role": "model", "name": "huge-70b.gguf", "remote_path": "huge-70b.gguf", "size": 42 * GIB, "repo": "DemoOrg/Huge70B"}],
        }
        patches = self.probe_patches(
            default_usage=ok_u,
            default_cloud={"known": True, "items": [{"name": "", "endpoint": "m-s-orphan", "orphaned": True}], "error": ""},
            extra={a2: (ok_u, {"known": True, "items": [], "error": ""}), a3: (ok_u, {"known": True, "items": [], "error": ""})},
        )
        patches.append(mock.patch.object(server, "start_independent_slot", return_value=(True, "已独立启动", 200)))
        patch_cfg = {
            "autoCacheDrive": False,
            "machines": [
                {"slot_id": 1, "label": "机器 #1", "accountId": "default", "gpuPool": ["g4"], "selectedModel": HF_MODEL, "autoCacheDrive": False},
                {"slot_id": 2, "label": "机器 #2", "accountId": a2, "gpuPool": ["g4"], "selectedModel": HF_MODEL, "autoCacheDrive": False},
                {"slot_id": 3, "label": "机器 #3", "accountId": a3, "gpuPool": ["t4"], "selectedModel": huge_model, "autoCacheDrive": False},
            ],
        }

        def go():
            st, data = self.post_action({"action": "start", "config": patch_cfg})
            return st, data, server.start_independent_slot

        st, data, slot_mock = self.run_with(patches, go)
        self.assertEqual(st, 200, data)
        self.assertTrue(data["ok"])
        self.assertEqual(data["started"], [2])
        self.assertEqual([c[0][0] for c in slot_mock.call_args_list], [2])
        skipped = {s["slot_id"]: s for s in data["skipped"]}
        self.assertIn(3, skipped)
        self.assertEqual(skipped[3]["status"], "pending")
        self.assertTrue("不兼容" in skipped[3]["reason"] or "显存" in skipped[3]["reason"], skipped[3])
        gate3 = next(g for g in data["preflight"]["slot_gates"] if g["slot_id"] == 3)
        self.assertEqual(check_of(gate3, "model")["state"], "fail")
        self.assertEqual(check_of(gate3, "model")["fix"], "model")

        # 结构性错误（重复绑定同一账号）依然整单返回 400
        dup_cfg = {
            "autoCacheDrive": False,
            "machines": [
                {"slot_id": 1, "label": "机器 #1", "accountId": a2, "gpuPool": ["g4"], "selectedModel": HF_MODEL, "autoCacheDrive": False},
                {"slot_id": 2, "label": "机器 #2", "accountId": a2, "gpuPool": ["g4"], "selectedModel": HF_MODEL, "autoCacheDrive": False},
            ],
        }
        st_dup, data_dup = self.run_with(patches, lambda: self.post_action({"action": "start", "config": dup_cfg}))
        self.assertEqual(st_dup, 400, data_dup)
        self.assertFalse(data_dup["ok"])

        # 单台远程 HF 仓库 404 校验失败也下沉为该台 pending，不拖累另一台就绪机器
        bad_hf_model = {
            "id": "hf-missing",
            "name": "Missing HF 7B",
            "source": "hf",
            "repo": "DemoOrg/MissingRepo",
            "file": "missing-7b.gguf",
            "assets": [{"role": "model", "name": "missing-7b.gguf", "remote_path": "missing-7b.gguf", "size": 4 * GIB, "repo": "DemoOrg/MissingRepo"}],
        }
        hf_patches = list(patches)
        hf_patches.append(mock.patch.object(
            server.model_catalog,
            "list_hf_model_files",
            side_effect=lambda repo, **kw: {"ok": False, "http_status": 404, "msg": f"仓库不存在：{repo}"}
            if repo == "DemoOrg/MissingRepo"
            else {"ok": False, "http_status": 503, "msg": "offline"},
        ))
        patch_hf_cfg = {
            "autoCacheDrive": False,
            "machines": [
                {"slot_id": 1, "label": "机器 #1", "accountId": "default", "gpuPool": ["g4"], "selectedModel": HF_MODEL, "autoCacheDrive": False},
                {"slot_id": 2, "label": "机器 #2", "accountId": a2, "gpuPool": ["g4"], "selectedModel": HF_MODEL, "autoCacheDrive": False},
                {"slot_id": 3, "label": "机器 #3", "accountId": a3, "gpuPool": ["g4"], "selectedModel": bad_hf_model, "autoCacheDrive": False},
            ],
        }
        st_hf, data_hf = self.run_with(hf_patches, lambda: self.post_action({"action": "start", "config": patch_hf_cfg}))
        self.assertEqual(st_hf, 200, data_hf)
        self.assertEqual(data_hf["started"], [2])
        skipped_hf = {s["slot_id"]: s for s in data_hf["skipped"]}
        self.assertEqual(skipped_hf[3]["status"], "pending")
        self.assertIn("仓库不存在", skipped_hf[3]["reason"])
        gate3_hf = next(g for g in data_hf["preflight"]["slot_gates"] if g["slot_id"] == 3)
        self.assertEqual(check_of(gate3_hf, "model")["state"], "fail")
        self.assertEqual(check_of(gate3_hf, "model")["fix"], "model")

    def test_auto_start_multi_skips_running_and_pending_launches_ready(self):
        """P2-4：多机定时开抢时 #1 已在运行、#2 就绪、#3 待处理 → 只启动 #2，跳过 #1 与 #3 并写日志。"""
        a2, a3 = self.add_accounts("副2", "副3")
        server.save_config(server.normalize_config({
            "autoStartEnabled": True, "autoStartHour": 9, "autoStartMinute": 0, "autoCacheDrive": False,
            "machines": [
                {"label": "机器 #1", "accountId": "default", "gpuPool": ["g4"], "selectedModel": HF_MODEL, "autoCacheDrive": False},
                {"label": "机器 #2", "accountId": a2, "gpuPool": ["g4"], "selectedModel": HF_MODEL, "autoCacheDrive": False},
                {"label": "机器 #3", "accountId": a3, "gpuPool": ["g4"], "selectedModel": None, "autoCacheDrive": False},
            ],
        }))
        ok_u = {"known": True, "balance": 80.0, "rate": 0.0, "assignments": 0, "error": ""}
        patches = self.probe_patches(
            default_usage=ok_u,
            default_cloud={"known": True, "items": [], "error": ""},
            extra={a2: (ok_u, {"known": True, "items": [], "error": ""}), a3: (ok_u, {"known": True, "items": [], "error": ""})},
        )
        patches += [
            mock.patch.object(server, "get_running_process", return_value=(None, False)),
            mock.patch.object(server, "list_active_slot_workers", return_value={1: 8888}),
            mock.patch.object(server, "is_stopping", return_value=False),
            mock.patch.object(server, "fetch_status_probes", return_value={
                "cloud": {"known": True, "items": [], "error": ""},
                "usage": ok_u,
                "public_health": {"known": True, "ok": False},
                "vps_tunnel": VPS_OK,
            }),
            mock.patch.object(server, "start_independent_slot", return_value=(True, "已独立启动", 200)),
            mock.patch.object(server, "start_window_with_config", return_value=(True, "legacy")),
        ]

        def go():
            res = server.maybe_trigger_auto_start(now_dt=server.datetime(2026, 12, 29, 9, 1, 0))
            return res, server.start_independent_slot, server.start_window_with_config

        res, slot_mock, legacy_mock = self.run_with(patches, go)
        self.assertEqual(res["status"], "triggered", res)
        self.assertEqual(res["started"], [2])
        self.assertEqual([c[0][0] for c in slot_mock.call_args_list], [2])
        legacy_mock.assert_not_called()
        skipped = {s["slot_id"]: s for s in res["skipped"]}
        self.assertEqual(set(skipped), {1, 3})
        self.assertEqual(skipped[1]["status"], "running")
        self.assertEqual(skipped[3]["status"], "pending")
        log_txt = (self.log_dir / "daily-window.log").read_text(encoding="utf-8")
        self.assertIn("机器 #1", log_txt)
        self.assertIn("已在运行中", log_txt)
        self.assertIn("机器 #3", log_txt)

    def test_legacy_gate_machine_prefers_model_match_model_over_machines_first(self):
        """P2-6：旧单机合成机器优先取 model_match.model 再回退 machines[0].selectedModel，保证模型校验与云盘需求一致。"""
        # machines[0] 是依赖云盘的 DRIVE_MODEL，但 model_match.model 是纯 HF_MODEL；云盘断开时应按 HF_MODEL 判 ready
        cfg_drive_first = {
            "autoCacheDrive": False,
            "gpuPool": ["g4"],
            "machines": [{"slot_id": 1, "label": "机器 #1", "accountId": "default", "gpuPool": ["g4"], "selectedModel": DRIVE_MODEL, "autoCacheDrive": False}],
        }
        match_hf = server.model_catalog.evaluate_strict_match(HF_MODEL, ["g4"], drive_files_by_name={}, strict=False)
        pf_hf = server.evaluate_preflight_gate(
            cfg_drive_first, AUTH_OK, {"known": True, "balance": 50.0}, DRIVE_DOWN, VPS_OK, match_hf, EP_LOCAL, running_slot_ids=[],
        )
        self.assertFalse(pf_hf["slot_gates"][0]["needs_drive"])
        self.assertEqual(pf_hf["slot_gates"][0]["status"], "ready")

        # 反过来：machines[0] 是 HF_MODEL，但 model_match.model 是 DRIVE_MODEL；云盘断开时应判 needs_drive=True 且 pending
        cfg_hf_first = {
            "autoCacheDrive": False,
            "gpuPool": ["g4"],
            "machines": [{"slot_id": 1, "label": "机器 #1", "accountId": "default", "gpuPool": ["g4"], "selectedModel": HF_MODEL, "autoCacheDrive": False}],
        }
        match_drv = server.model_catalog.evaluate_strict_match(DRIVE_MODEL, ["g4"], drive_files_by_name={}, strict=False)
        pf_drv = server.evaluate_preflight_gate(
            cfg_hf_first, AUTH_OK, {"known": True, "balance": 50.0}, DRIVE_DOWN, VPS_OK, match_drv, EP_LOCAL, running_slot_ids=[],
        )
        self.assertTrue(pf_drv["slot_gates"][0]["needs_drive"])
        self.assertEqual(pf_drv["slot_gates"][0]["status"], "pending")

    def test_duplicate_account_binding_in_auth_check_without_fix(self):
        """P2-7：重复绑定同一账号归在 auth 检查，fix 为空，detail 明确写清「与机器 #N 重复绑定同一账号，请换绑」。"""
        cfg = {
            "machines": [
                machine(1, "default", HF_MODEL, label="主力机"),
                machine(2, "default", HF_MODEL, label="备用机"),
            ],
        }
        pf = server.evaluate_preflight_gate(
            cfg, AUTH_OK, {"known": True, "balance": 50.0}, DRIVE_DOWN, VPS_OK, {}, EP_LOCAL,
            accounts_overview=[acct("default", "主账号")], running_slot_ids=[],
        )
        g2 = next(g for g in pf["slot_gates"] if g["slot_id"] == 2)
        auth_c = check_of(g2, "auth")
        self.assertEqual(auth_c["state"], "fail")
        self.assertEqual(auth_c["fix"], "")
        self.assertEqual(auth_c["detail"], "与机器 #1 重复绑定同一账号，请换绑")

    def test_http_start_multi_skips_already_running_slot(self):
        """P2-7：多机 action=start 且机器 #1 正在运行 → 跳过 #1 且绝不对 #1 调用 start_independent_slot，仅启动就绪的 #2。"""
        a2 = self.add_accounts("副2")[0]
        server.save_config(server.normalize_config({
            "autoCacheDrive": False,
            "machines": [
                {"label": "机器 #1", "accountId": "default", "gpuPool": ["g4"], "selectedModel": HF_MODEL, "autoCacheDrive": False},
                {"label": "机器 #2", "accountId": a2, "gpuPool": ["g4"], "selectedModel": HF_MODEL, "autoCacheDrive": False},
            ],
        }))
        ok_u = {"known": True, "balance": 80.0, "rate": 0.0, "assignments": 0, "error": ""}
        patches = self.probe_patches(
            default_usage=ok_u,
            default_cloud={"known": True, "items": [], "error": ""},
            extra={a2: (ok_u, {"known": True, "items": [], "error": ""})},
        )
        patches += [
            mock.patch.object(server, "list_active_slot_workers", return_value={1: 7777}),
            mock.patch.object(server, "start_independent_slot", return_value=(True, "已独立启动", 200)),
        ]

        def go():
            st, data = self.post_action({"action": "start"})
            return st, data, server.start_independent_slot

        st, data, slot_mock = self.run_with(patches, go)
        self.assertEqual(st, 200, data)
        self.assertEqual(data["started"], [2])
        self.assertEqual([c[0][0] for c in slot_mock.call_args_list], [2])
        self.assertEqual(data["skipped"], [{"slot_id": 1, "label": "机器 #1", "status": "running", "reason": "已在运行中"}])

    def test_status_api_legacy_running_pid_marks_machine_1_running(self):
        """P2-7：/api/status 旧单机有 legacy pid 时，机器 #1 的 status 必须为 running。"""
        server.save_config(server.normalize_config({
            "autoCacheDrive": False,
            "gpuPool": ["g4"],
            "selectedModel": HF_MODEL,
        }))
        main_usage = {"known": True, "balance": 50.0, "rate": 1.2, "assignments": 1, "error": "", "checked_at": "09:00:00"}
        main_cloud = {"known": True, "items": [{"name": "g4-legacy-1", "endpoint": "m-s-leg", "orphaned": False, "hardware": "G4"}], "error": "", "checked_at": "09:00:00"}
        patches = self.probe_patches(default_usage=main_usage, default_cloud=main_cloud)
        patches += [
            mock.patch.object(server, "fetch_status_probes", return_value={
                "cloud": main_cloud, "usage": main_usage, "public_health": {"known": True, "ok": True, "code": 200, "error": ""}, "vps_tunnel": VPS_OK,
            }),
            mock.patch.object(server, "get_running_process", return_value=(55555, False)),
        ]
        st, raw = self.run_with(patches, lambda: self.request("GET", "/api/status"))
        self.assertEqual(st, 200)
        pf = json.loads(raw.decode("utf-8"))["preflight"]
        self.assertEqual(len(pf["slot_gates"]), 1)
        self.assertEqual(pf["slot_gates"][0]["slot_id"], 1)
        self.assertEqual(pf["slot_gates"][0]["status"], "running")


if __name__ == "__main__":
    unittest.main()
