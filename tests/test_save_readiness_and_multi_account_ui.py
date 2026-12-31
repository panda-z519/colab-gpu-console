#!/usr/bin/env python3
"""覆盖配置草稿保存、跨端暂不处理、多账号准入/Fail-Fast、多账号 CU 止损与前端去重逻辑的离线隔离单测。"""

import http.client
from http.server import ThreadingHTTPServer
import json
import os
import re
import shutil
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
sys.path.insert(0, str(ROOT / "scripts" / "ninfer"))

import account_pool  # noqa: E402
import server  # noqa: E402
import slot_worker  # noqa: E402


class SaveReadinessAndMultiAccountTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_dir = Path(self._tmp.name)
        self.private_dir = self.tmp_dir / "private"
        self.private_dir.mkdir(parents=True, exist_ok=True)
        self.logs_dir = self.private_dir / "logs"
        self.logs_dir.mkdir(parents=True, exist_ok=True)
        self.config_file = self.private_dir / "console_config.json"

        self._patches = [
            mock.patch.object(server, "PRIVATE_DIR", self.private_dir),
            mock.patch.object(server, "LOG_DIR", self.logs_dir),
            mock.patch.object(server, "CONFIG_FILE", self.config_file),
            mock.patch.object(server, "PID_FILE", self.private_dir / "daily-window.pid"),
            mock.patch.object(server, "STATUS_FILE", self.private_dir / "daily-window.status"),
            mock.patch.object(server, "PAUSE_FILE", self.private_dir / "daily-window.paused"),
            mock.patch.object(server, "STOPPING_FILE", self.private_dir / "daily-window.stopping"),
            mock.patch.object(server, "EXPLICIT_STOP_FILE", self.private_dir / "daily-window.explicit-stop"),
            mock.patch.object(server, "RESUME_FILE", self.private_dir / ".resume-on-boot"),
            mock.patch.object(server, "WINNER_FILE", self.private_dir / "winner.session"),
            mock.patch.object(server, "META_FILE", self.private_dir / "runtime.meta"),
            mock.patch.object(server, "SLOTS_FILE", self.private_dir / "cluster-slots.json"),
            mock.patch.object(server, "CONSOLE_AUTH_TOKEN", ""),
            mock.patch.dict(os.environ, {"COLAB_DISABLE_AUTO_ONBOARDING_CHECK": "1"}),
        ]
        for p in self._patches:
            p.start()
        self.httpd = None
        self.port = 0

    def tearDown(self):
        if self.httpd is not None:
            self.httpd.shutdown()
            self.httpd.server_close()
        for p in reversed(self._patches):
            p.stop()
        self._tmp.cleanup()

    def _start_http(self):
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), server.ConsoleHandler)
        self.port = self.httpd.server_address[1]
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def _post_json(self, path, payload):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        conn.request(
            "POST",
            path,
            body=body,
            headers={
                "Content-Type": "application/json",
                "Origin": f"http://127.0.0.1:{self.port}",
            },
        )
        resp = conn.getresponse()
        raw = resp.read().decode("utf-8", errors="ignore")
        conn.close()
        return resp.status, json.loads(raw)

    def test_s2_s3_incomplete_draft_save_and_per_slot_config_dirty(self):
        """S2/S3：允许保存含未选模型草稿槽位的多机配置，但仍拦截重复账号；按槽位独立判定 config_dirty。"""
        ok_a, _, a2 = account_pool.add_account(self.private_dir, label="副账号2")
        self.assertTrue(ok_a)
        aid2 = a2["id"]
        m_builtin = dict(server.model_catalog.BUILTIN_BY_ID["qwen4-35b-a3b-iq3-xxs-v3"])

        self._start_http()
        with mock.patch.object(server, "_get_drive_scan", return_value={"available": True, "files": []}):
            # 机器 #1 已选模型、机器 #2 空白草稿 -> 必须允许落盘保存
            st, data = self._post_json("/api/config", {
                "targetMachines": 2,
                "machines": [
                    {"slot_id": 1, "label": "机器 #1", "accountId": "default", "gpuPool": ["g4"], "selectedModel": m_builtin, "keepaliveOnly": False},
                    {"slot_id": 2, "label": "机器 #2", "accountId": aid2, "gpuPool": ["l4"], "selectedModel": None, "keepaliveOnly": False},
                ],
            })
            self.assertEqual(st, 200, data)
            self.assertTrue(data["ok"])
            saved_cfg = server.load_config()
            self.assertEqual(len(saved_cfg["machines"]), 2)
            self.assertIsNone(saved_cfg["machines"][1]["selectedModel"])

            # 反例：跨槽位重复绑定同一账号依然严格返回 400
            st_dup, data_dup = self._post_json("/api/config", {
                "targetMachines": 2,
                "machines": [
                    {"slot_id": 1, "label": "机器 #1", "accountId": "default", "gpuPool": ["g4"], "selectedModel": m_builtin, "keepaliveOnly": False},
                    {"slot_id": 2, "label": "机器 #2", "accountId": "default", "gpuPool": ["l4"], "selectedModel": None, "keepaliveOnly": False},
                ],
            })
            self.assertEqual(st_dup, 400)
            self.assertIn("重复绑定", data_dup["msg"])

        # 按槽位独立判定 config_dirty：仅改待命槽位 #2 时，运行中槽位 #1 必须仍为 False
        plan1 = {
            "slot_id": 1,
            "accountId": "default",
            "gpuPool": ["g4"],
            "selectedModel": dict(saved_cfg["machines"][0]["selectedModel"]),
            "keepaliveOnly": False,
        }
        (self.private_dir / "slot-1.plan.json").write_text(json.dumps(plan1), encoding="utf-8")
        with mock.patch.object(server, "get_slot_worker_pid", side_effect=lambda sid: 99991 if sid == 1 else None):
            cur_cfg = server.load_config()
            self.assertFalse(server.is_slot_config_dirty(1, cur_cfg))
            # 修改机器 #1 的显卡池后仅槽位 #1 标 dirty
            cur_cfg["machines"][0]["gpuPool"] = ["g4", "a100"]
            self.assertTrue(server.is_slot_config_dirty(1, cur_cfg))
            self.assertFalse(server.is_slot_config_dirty(2, cur_cfg))

    def test_s5_backend_deferred_orphans_persist_prune_and_clear(self):
        """S5/4A：外部孤儿机「暂不处理」持久化到后端 0600 文件，云端消失自动清理，非法输入返回 400。"""
        ok_a, _, a2 = account_pool.add_account(self.private_dir, label="副号2")
        self.assertTrue(ok_a)
        aid2 = a2["id"]
        self._start_http()

        st, res = self._post_json("/api/action", {
            "action": "defer_orphan",
            "account_id": aid2,
            "endpoint": "ep-orphan-987",
            "deferred": True,
        })
        self.assertEqual(st, 200, res)
        self.assertTrue(res["ok"])
        items = server.load_deferred_orphans()
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["key"], f"{aid2}::ep-orphan-987")

        # 反例：非法账号或非法布尔值报错
        st_bad, _ = self._post_json("/api/action", {"action": "defer_orphan", "account_id": "../bad", "endpoint": "ep-1", "deferred": True})
        self.assertEqual(st_bad, 400)
        st_bad2, _ = self._post_json("/api/action", {"action": "defer_orphan", "account_id": aid2, "endpoint": "ep-1", "deferred": "not-bool"})
        self.assertEqual(st_bad2, 400)

        # 当 aid2 云端探针 known 且该孤儿机不再存在时自动清理
        pruned = server.prune_deferred_orphans([], known_account_ids=[aid2])
        self.assertEqual(pruned, [])
        self.assertEqual(server.load_deferred_orphans(), [])

    def test_s7_s8_s13_s14_multi_account_preflight_readiness_and_gcp_project(self):
        """S7/S8/S13/S14：主账号未登不误锁正常副账号；缺 GCP 工作区标 blocked 禁止选中/启动；手填 Project ID 隔离写入。"""
        ok_a, _, a2 = account_pool.add_account(self.private_dir, label="可用副号")
        self.assertTrue(ok_a)
        aid2 = a2["id"]
        m_builtin = dict(server.model_catalog.BUILTIN_BY_ID["qwen4-35b-a3b-iq3-xxs-v3"])

        # 1) 主账号未登录（0 CU），但槽位 #1 绑定可用副号（60 CU）-> 门禁放行不误锁
        cfg = server.normalize_config({
            "targetMachines": 1,
            "machines": [
                {"slot_id": 1, "label": "机器 #1", "accountId": aid2, "gpuPool": ["g4"], "selectedModel": m_builtin, "keepaliveOnly": False}
            ],
        })
        accounts_ov = [
            {"id": "default", "label": "主账号", "known": False, "balance": None, "authorized": False, "readiness": {"ready": False, "selectable": False, "status": "blocked", "blocker_code": "NO_AUTH", "blocker_title": "未授权登录"}},
            {"id": aid2, "label": "可用副号", "known": True, "balance": 60.0, "authorized": True, "cloud_occupied": False, "readiness": {"ready": True, "selectable": True, "status": "ready", "blocker_code": ""}},
        ]
        pf = server.evaluate_preflight_gate(
            cfg,
            {"ok": False, "msg": "主账号未登录"},
            {"known": False, "balance": None, "error": "未登录"},
            {"available": True, "stale": False, "files": [{"name": m_builtin["file"], "kind": "weight", "size": 1024}], "quota": {"known": True, "free": 10**11, "free_text": "100 GiB"}},
            {"known": False, "ok": False},
            {"valid": True, "gpu_pool": ["g4"], "model": m_builtin},
            {"access_mode": "local_forward", "base_url": "http://127.0.0.1:18080"},
            accounts_overview=accounts_ov,
        )
        self.assertTrue(pf["ready"], pf)
        self.assertTrue(pf["slot_gates"][0]["ready"])

        # 2) 为 aid2 写入 NO_GCP_PROJECT 阻断 -> readiness 必须返回 blocked & selectable=False
        account_pool.save_account_readiness(self.private_dir, aid2, {"blocker_code": "NO_GCP_PROJECT", "blocker_detail": "无可用 GCP 项目"})
        rd = server.build_account_readiness(aid2, {"known": True, "balance": 60.0}, {"known": True, "items": []}, True, cfg=cfg)
        self.assertEqual(rd["status"], "blocked")
        self.assertFalse(rd["selectable"])
        self.assertEqual(rd["blocker_code"], "NO_GCP_PROJECT")

        # 3) 手动填写合法 GCP Project ID 隔离落盘（不污染 default），非法 Project ID 返回 400
        self._start_http()
        st_bad, _ = self._post_json("/api/accounts/project", {"account_id": aid2, "project_id": "INVALID_PROJ!!", "verify": False})
        self.assertEqual(st_bad, 400)
        st_ok, res_ok = self._post_json("/api/accounts/project", {"account_id": aid2, "project_id": "my-colab-proj-01", "verify": False})
        self.assertEqual(st_ok, 200, res_ok)
        self.assertEqual(account_pool.get_account_project_id(self.private_dir, aid2), "my-colab-proj-01")
        self.assertEqual(account_pool.get_account_project_id(self.private_dir, "default"), "")

    def test_s9_diag_connectivity_isolated_per_account(self):
        """S9：acct-2 运行中时，对空闲 acct-3 执行指定账号连通自检必须放行且隔离运行，对忙碌 acct-2 拦截。"""
        ok2, _, a2 = account_pool.add_account(self.private_dir, label="忙碌副号")
        ok3, _, a3 = account_pool.add_account(self.private_dir, label="空闲副号")
        self.assertTrue(ok2 and ok3)
        aid2, aid3 = a2["id"], a3["id"]

        fake_proc = mock.MagicMock(returncode=0, stdout="[colab] Session READY.\n", stderr="")
        with mock.patch.object(server, "_running_slots_for_account", side_effect=lambda a: [1] if a == aid2 else []), \
             mock.patch.object(server, "get_account_cloud_sessions", return_value={"known": True, "items": [], "error": ""}), \
             mock.patch.object(server.subprocess, "run", return_value=fake_proc) as run_mock:
            # 忙碌账号被拒绝
            res_busy = server.run_connectivity_diag(target="cpu", account_id=aid2)
            self.assertFalse(res_busy["ok"])
            self.assertIn("使用", res_busy["msg"])

            # 空闲账号正常隔离执行
            res_ok = server.run_connectivity_diag(target="cpu", account_id=aid3)
            self.assertTrue(res_ok["ok"], res_ok)
            self.assertTrue(res_ok["passed"])
            self.assertEqual(res_ok["account_id"], aid3)
            # 确认传入子进程 env 指向 aid3 隔离沙箱
            call_env = run_mock.call_args_list[0].kwargs.get("env") or {}
            self.assertEqual(call_env.get("COLAB_ACCOUNT_ID"), aid3)
            self.assertIn(aid3, call_env.get("HOME", ""))
            # 确认自检结果同步落盘到 aid3 readiness.json
            rd3 = account_pool.load_account_readiness(self.private_dir, aid3)
            self.assertEqual((rd3.get("cpu_check") or {}).get("status"), "passed")

    def test_s10_per_account_cu_guard_isolates_breached_account(self):
        """S10/3A：acct-2 触发 CU 保底线并经二次强制实时复核后，仅精准停止 acct-2 对应槽位，绝不误杀余额充裕的主账号槽位。"""
        ok2, _, a2 = account_pool.add_account(self.private_dir, label="低余额副号")
        self.assertTrue(ok2)
        aid2 = a2["id"]
        server.save_config(server.normalize_config({"minRemainingCu": 10.0, "maxConsumedCu": 0.0}))

        def fake_usage(aid, force=False):
            return {"known": True, "balance": 6.5 if aid == aid2 else 85.0, "rate": 10.0, "assignments": 1}

        with mock.patch.object(server, "get_running_process", return_value=(None, False)), \
             mock.patch.object(server, "list_active_slot_workers", return_value={1: 11111, 2: 22222}), \
             mock.patch.object(server, "_get_running_slot_account_id", side_effect=lambda sid: "default" if sid == 1 else aid2), \
             mock.patch.object(server, "get_colab_usage", side_effect=lambda force=False: fake_usage("default", force)), \
             mock.patch.object(server, "get_account_usage", side_effect=fake_usage), \
             mock.patch.object(server, "get_cloud_sessions", return_value={"known": True, "items": []}), \
             mock.patch.object(server, "get_account_cloud_sessions", return_value={"known": True, "items": []}), \
             mock.patch.object(server, "stop_independent_slot", return_value={"ok": True}) as stop_slot_mock, \
             mock.patch.object(server, "stop_all_independent_slots") as stop_all_mock:
            res = server.maybe_enforce_cu_guard()
            self.assertEqual(res["status"], "triggered")
            self.assertEqual(res["account_id"], aid2)
            stop_slot_mock.assert_called_once_with(2)
            stop_all_mock.assert_not_called()

    def test_s16_s17_slot_worker_fail_fast_blocker_classification(self):
        """S16/S17：slot_worker 精准识别不可重试阻断（工作区/API/账单/0额度/CAPTCHA风控），放行纯缺货与 429。"""
        # 纯缺货与限流不可判为致命阻断
        self.assertIsNone(slot_worker.classify_fatal_blocker("[colab-api] NO_RUNTIMES (allocating G4, code=412): no runtimes available"))
        self.assertIsNone(slot_worker.classify_fatal_blocker("[colab-api] RESOURCE_EXHAUSTED (code=429): rate limit exceeded"))

        # 各类真实账号/平台壁垒必须立即识别
        cases = [
            ("[colab-api] PROJECT_ERROR: 当前 Google 账号下没有可用的 ACTIVE GCP 项目", "NO_GCP_PROJECT"),
            ("[colab-api] SERVICE_DISABLED: colaboratory.googleapis.com has not been used in project", "API_NOT_ENABLED"),
            ("[colab-api] PERMISSION_DENIED: Google Workspace admin has disabled Colab API", "WORKSPACE_BLOCKED"),
            ("[colab-api] FAILED_PRECONDITION: billing account pre-authorization pending", "BILLING_PENDING"),
            ("[colab-api] FAILED_PRECONDITION: insufficient compute units", "ZERO_BALANCE"),
            ("[colab-api] FAILED_PRECONDITION: captcha verification required before continuing", "VERIFICATION_REQUIRED"),
            ("[colab-api] PERMISSION_DENIED (code=403): accelerator H100 not allowed for current subscription plan", "GPU_TIER_INELIGIBLE"),
        ]
        for raw_err, expected_code in cases:
            got = slot_worker.classify_fatal_blocker(raw_err)
            self.assertIsNotNone(got, f"未识别阻断：{raw_err}")
            self.assertEqual(got[0], expected_code, f"分类不符：{raw_err} -> {got}")

        # 边界反例：正常 Creating session 行内 project_id 含 401/workspace 时，瞬态错误绝不可误判为致命阻断
        noisy = "[colab-api] Creating session 'g4-ninfer' (G4/SHAPE_STANDARD, project=my-workspace-0401)...\n[colab-api] UNKNOWN_TEMP_ERR: transient glitch"
        self.assertIsNone(slot_worker.classify_fatal_blocker(noisy))

    def test_code_review_regressions_strict_account_id_and_restart_slot_validation(self):
        """回归：非法 account_id 绝不回退 default；check-readiness(async=true) 拦截非法/不存在账号；restart_slot 拦截重复账号并强刷探针。"""
        # 1) build_account_readiness / _orphan_storage_key 遇非法 ID 严禁回退 default
        bad_rd = server.build_account_readiness("../bad", {"known": True, "balance": 50}, {"known": True, "items": []}, True)
        self.assertEqual(bad_rd["blocker_code"], "INVALID_ACCOUNT")
        self.assertFalse(bad_rd["selectable"])
        self.assertEqual(server._orphan_storage_key("../bad", "ep-1"), "")

        self._start_http()
        # 2) check-readiness(async=true) 对非法账号返回 400、不存在账号返回 404
        st_bad, _ = self._post_json("/api/accounts/check-readiness", {"account_id": "../bad", "async": True})
        self.assertEqual(st_bad, 400)
        st_nf, _ = self._post_json("/api/accounts/check-readiness", {"account_id": "acct-99", "async": True})
        self.assertEqual(st_nf, 404)
        st_bool, _ = self._post_json("/api/accounts/project", {"account_id": False, "project_id": "my-colab-proj-01"})
        self.assertEqual(st_bool, 400)

        # 3) restart_slot 必须校验多机跨槽重复账号（返回 400），且正常重启时传 force_refresh_probes=True
        m_builtin = dict(server.model_catalog.BUILTIN_BY_ID["qwen4-35b-a3b-iq3-xxs-v3"])
        with mock.patch.object(server, "_get_drive_scan", return_value={"available": True, "files": []}):
            st_dup, data_dup = self._post_json("/api/action", {
                "action": "restart_slot",
                "slot_id": 1,
                "config": {
                    "targetMachines": 2,
                    "machines": [
                        {"slot_id": 1, "label": "机器 #1", "accountId": "default", "gpuPool": ["g4"], "selectedModel": m_builtin, "keepaliveOnly": False},
                        {"slot_id": 2, "label": "机器 #2", "accountId": "default", "gpuPool": ["l4"], "selectedModel": None, "keepaliveOnly": False},
                    ],
                },
            })
            self.assertEqual(st_dup, 400)
            self.assertIn("重复绑定", data_dup["msg"])

        with mock.patch.object(server, "get_slot_worker_pid", return_value=12345), \
             mock.patch.object(server, "stop_independent_slot", return_value={"ok": True}), \
             mock.patch.object(server, "start_independent_slot", return_value=(True, "ok", 200)) as start_mock:
            ok_rs, _, st_rs = server.restart_independent_slot(1, server.load_config())
            self.assertTrue(ok_rs)
            self.assertEqual(st_rs, 200)
            self.assertTrue(start_mock.call_args.kwargs.get("force_refresh_probes"))

    def test_s1_s6_s7_frontend_node_vm_save_readiness_and_dedup(self):
        """前端 Node vm 真执行：验证未准入账号禁选、主号未登副号放行、受控机收敛隐藏云端面板与保存徽章四态。"""
        html = (ROOT / "web" / "index.html").read_text(encoding="utf-8")
        # 静态守卫：无未定义令牌，且关键新锚点存在
        for forbidden in ("var(--panel)", "var(--panel-2", "var(--mono)", "var(--surface-2)"):
            self.assertNotIn(forbidden, html)
        for required in (
            'id="globalSaveBadge"',
            'id="drawerSaveBadge"',
            'id="clusterCommandBar"',
            'id="healthAccountsWrap"',
            'id="settingsCuAccountsWrap"',
            'id="settingsDirtyConfirmBar"',
            'id="diagAccountSelect"',
            'id="selftestModelSelect"',
            'id="remoteTargetSelect"',
            "function getAccountReadiness(",
            "function scheduleAutoSave(",
            "function updateSaveBadgeUi(",
            "/api/accounts/project",
            "/api/accounts/check-readiness",
            "defer_orphan",
            "restart_slot",
        ):
            self.assertIn(required, html)

        # 提取主 <script> 内核心函数在 Node vm 中真执行
        scripts = re.findall(r"<script>([\s\S]*?)</script>", html)
        main_js = scripts[-1]

        def extract_fn(name):
            idx = main_js.index(f"function {name}(")
            brace = main_js.index("{", idx)
            depth = 0
            for pos in range(brace, len(main_js)):
                ch = main_js[pos]
                if ch == "{":
                    depth += 1
                elif ch == "}":
                    depth -= 1
                    if depth == 0:
                        return main_js[idx:pos + 1]
            raise AssertionError(f"无法提取函数 {name}")

        snippet = "\n\n".join(extract_fn(fn) for fn in ("getAccountReadiness", "updateSaveBadgeUi"))
        harness = f"""
const vm = require("vm");
const elements = {{
  globalSaveBadge: {{ className: "", textContent: "", title: "" }},
  drawerSaveBadge: {{ className: "", textContent: "", title: "" }},
}};
const sandbox = {{
  App: {{ saveState: "saving", draftDirty: true, lastSavedAt: "14:20:00", lastSaveError: "" }},
  document: {{ getElementById: id => elements[id] || null }},
  setClassIfChanged: (el, cls) => {{ el.className = cls; }},
  setTextIfChanged: (el, txt) => {{ el.textContent = txt; }},
}};
vm.createContext(sandbox);
vm.runInContext({json.dumps(snippet)}, sandbox);

// 1. 准入状态与下拉框禁选验证（A2）
const rdNoProj = sandbox.getAccountReadiness({{ id: "acct-2", authorized: true, known: true, balance: 50, readiness: {{ ready: false, selectable: false, status: "blocked", blocker_code: "NO_GCP_PROJECT", blocker_title: "缺少 GCP 工作区项目" }} }});
const rdZero = sandbox.getAccountReadiness({{ id: "acct-3", authorized: true, known: true, balance: 0 }});
const rdOk = sandbox.getAccountReadiness({{ id: "acct-4", authorized: true, known: true, balance: 45, readiness: {{ ready: true, selectable: true, status: "ready", blocker_code: "" }} }});

// 2. 保存状态徽章四态验证（S1/S12）
sandbox.updateSaveBadgeUi();
const savingTxt = elements.globalSaveBadge.textContent;
sandbox.App.saveState = "saved";
sandbox.App.draftDirty = false;
sandbox.updateSaveBadgeUi();
const savedTxt = elements.globalSaveBadge.textContent;
sandbox.App.saveState = "error";
sandbox.App.lastSaveError = "timeout";
sandbox.updateSaveBadgeUi();
const errTxt = elements.drawerSaveBadge.textContent;

console.log(JSON.stringify({{
  noProjSelectable: rdNoProj.selectable,
  zeroSelectable: rdZero.selectable,
  okSelectable: rdOk.selectable,
  savingTxt,
  savedTxt,
  errTxt,
}}));
"""
        proc = subprocess.run(["node", "-e", harness], capture_output=True, text=True, timeout=15)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        out = json.loads(proc.stdout.strip())
        self.assertFalse(out["noProjSelectable"])
        self.assertFalse(out["zeroSelectable"])
        self.assertTrue(out["okSelectable"])
        self.assertIn("保存中", out["savingTxt"])
        self.assertIn("已保存 14:20:00", out["savedTxt"])
        self.assertIn("保存失败", out["errTxt"])

    def test_fleet_cloud_managed_distinct_accounts_and_prereq_jump(self):
        """前端 Node vm 回归：云端管理中置灰标语、多机显示不同账号标识、新建机器前置诊断与直达按钮。"""
        html = (ROOT / "web" / "index.html").read_text(encoding="utf-8")
        # 1. 静态钩子与 CSS 守卫
        self.assertIn("is-cloud-managed", html)
        self.assertIn("云端管理中", html)
        self.assertIn("fleet-acct-chip", html)
        self.assertIn("fleetAddHint", html)
        self.assertIn("function evaluateAddMachinePrereq()", html)

        # 2. Node vm 真执行验证 evaluateAddMachinePrereq 全分支 + formatAccountIdentityText
        scripts = re.findall(r"<script(?:\s[^>]*)?>(.*?)</script>", html, flags=re.S | re.I)
        main_js = max(scripts, key=len)

        def extract_fn(name):
            idx = main_js.index(f"function {name}(")
            brace = main_js.index("{", idx)
            depth = 0
            for pos in range(brace, len(main_js)):
                ch = main_js[pos]
                if ch == "{":
                    depth += 1
                elif ch == "}":
                    depth -= 1
                    if depth == 0:
                        return main_js[idx:pos + 1]
            raise AssertionError(f"无法提取函数 {name}")

        snippet = "\n\n".join(
            extract_fn(fn)
            for fn in ("getAccountsPool", "getAccountReadiness", "formatAccountIdentityText", "evaluateAddMachinePrereq")
        )
        harness = f"""
const vm = require("vm");
const sandbox = {{
  App: {{
    maxMachines: 5,
    maxAccounts: 5,
    draftMachines: [{{ slot_id: 1, label: "机器 #1", accountId: "default", gpuPool: ["g4"] }}],
    accounts: [],
  }},
}};
vm.createContext(sandbox);
vm.runInContext({json.dumps(snippet)}, sandbox);

// 多账号身份标识区分
const id1 = sandbox.formatAccountIdentityText({{ id: "default", label: "主账号", email: "main@example.com" }}, "default");
const id2 = sandbox.formatAccountIdentityText({{ id: "acct-2", label: "账号 #2", email: "sub2@example.com" }}, "acct-2");

// 场景 A: 空闲账号未授权 -> unauth_free
sandbox.App.accounts = [
  {{ id: "default", label: "主账号", authorized: true, known: true, balance: 100, cloud_occupied: true }},
  {{ id: "acct-2", label: "账号 #2", authorized: false, token_present: false, known: false }},
];
const pUnauth = sandbox.evaluateAddMachinePrereq();

// 场景 B: 空闲账号缺 GCP 工作区 -> blocked_free
sandbox.App.accounts[1] = {{
  id: "acct-2", label: "账号 #2", authorized: true, token_present: true, known: true, balance: 80,
  readiness: {{ ready: false, selectable: false, status: "blocked", blocker_code: "NO_GCP_PROJECT", blocker_title: "缺少 GCP 工作区项目", fix_label: "去创建 GCP 项目" }},
}};
const pBlocked = sandbox.evaluateAddMachinePrereq();

// 场景 C: 空闲账号云端已占坑 -> occupied_free
sandbox.App.accounts[1] = {{
  id: "acct-2", label: "账号 #2", authorized: true, token_present: true, known: true, balance: 80,
  cloud_occupied: true,
  readiness: {{ ready: true, selectable: true, status: "ready", blocker_code: "" }},
}};
const pOccupied = sandbox.evaluateAddMachinePrereq();

// 场景 D: 全部账号均已绑定机器且未满上限 -> need_new_account
sandbox.App.accounts = [
  {{ id: "default", label: "主账号", authorized: true, known: true, balance: 100, cloud_occupied: true }},
];
const pNeedNew = sandbox.evaluateAddMachinePrereq();

// 场景 E: 存在就绪空闲账号 -> ok: true
sandbox.App.accounts.push({{
  id: "acct-3", label: "账号 #3", authorized: true, token_present: true, known: true, balance: 95,
  cloud_occupied: false,
  readiness: {{ ready: true, selectable: true, status: "ready", blocker_code: "" }},
}});
const pReady = sandbox.evaluateAddMachinePrereq();

console.log(JSON.stringify({{ id1, id2, pUnauth, pBlocked, pOccupied, pNeedNew, pReady }}));
"""
        proc = subprocess.run(["node", "-e", harness], capture_output=True, text=True, timeout=15)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        out = json.loads(proc.stdout.strip())
        self.assertNotEqual(out["id1"], out["id2"])
        self.assertIn("main@example.com", out["id1"])
        self.assertIn("sub2@example.com", out["id2"])
        self.assertEqual(out["pUnauth"]["kind"], "unauth_free")
        self.assertEqual(out["pUnauth"]["actionMode"], "auth")
        self.assertEqual(out["pBlocked"]["kind"], "blocked_free")
        self.assertEqual(out["pBlocked"]["actionMode"], "fix")
        self.assertEqual(out["pOccupied"]["kind"], "occupied_free")
        self.assertEqual(out["pOccupied"]["actionMode"], "cloud")
        self.assertEqual(out["pNeedNew"]["kind"], "need_new_account")
        self.assertEqual(out["pNeedNew"]["actionMode"], "add")
        self.assertIsNone(out["pReady"])

    def test_frontend_setup_modal_sync_detects_check_completion_and_progress_sig(self):
        """回归：配置弹窗打开期间，轮询 syncSetupModalFromAccounts 必须感知步骤变化并在检测完成/失败时自动刷新与提示反馈。"""
        if not shutil.which("node"):
            self.skipTest("node 不可用，跳过前端逻辑真执行测试")
        html = (ROOT / "web" / "index.html").read_text(encoding="utf-8")
        scripts = re.findall(r"<script(?:\s[^>]*)?>([\s\S]*?)</script>", html)
        main_js = max(scripts, key=len)

        def extract_fn(name: str) -> str:
            marker = f"function {name}("
            idx = main_js.find(marker)
            self.assertGreaterEqual(idx, 0, f"缺少前端函数 {name}")
            brace = main_js.find("{", idx)
            depth = 0
            for pos in range(brace, len(main_js)):
                ch = main_js[pos]
                if ch == "{":
                    depth += 1
                elif ch == "}":
                    depth -= 1
                    if depth == 0:
                        return main_js[idx:pos + 1]
            raise AssertionError(f"无法提取函数 {name}")

        snippet = "\n\n".join(
            extract_fn(fn)
            for fn in (
                "formatRoundedCu",
                "getAccountsPool",
                "getAccountById",
                "getAccountReadiness",
                "computeSetupAccountsRenderSig",
                "summarizeAccountCheckResult",
                "syncSetupModalFromAccounts",
                "updateSetupFormVisibility",
            )
        )
        harness = f"""
const vm = require("vm");
const calls = {{ visibility: 0, loadSetup: 0, results: [], toasts: [] }};
const modalEl = {{ classList: {{ contains: (c) => c === "open" }} }};
const bindFormEl = {{ style: {{ display: "" }} }};
const sandbox = {{
  Date,
  Math,
  Number,
  String,
  Boolean,
  Array,
  Object,
  document: {{
    getElementById: (id) => {{
      if (id === "setupModal") return modalEl;
      if (id === "setupColabBindForm") return bindFormEl;
      return null;
    }},
  }},
  App: {{
    accounts: [],
    setup: {{
      colabAccountId: "acct-2",
      colabRebindOpen: false,
      driveRebindOpen: false,
      checkingIds: {{}},
      accountsRenderSig: "",
      lastStatus: {{ colab: {{ authorized: true, token_present: true, balance: 100 }}, drive: {{}}, accounts: [] }},
    }},
  }},
  escapeHtml: (s) => String(s || ""),
  renderSetupAccountsList: () => {{}},
  renderDriveStateCard: () => {{}},
  updateWizardNavUi: () => {{}},
  setSetupResultBox: (id, kind, html) => {{ calls.results.push({{ id, kind, html }}); }},
  showToast: (msg) => {{ calls.toasts.push(msg); }},
  loadSetupStatus: () => {{ calls.loadSetup += 1; return Promise.resolve(); }},
}};
vm.createContext(sandbox);
vm.runInContext({json.dumps(snippet)}, sandbox);
const realUpdateVis = sandbox.updateSetupFormVisibility;
sandbox.updateSetupFormVisibility = () => {{
  calls.visibility += 1;
  realUpdateVis();
  sandbox.App.setup.accountsRenderSig = sandbox.computeSetupAccountsRenderSig(
    sandbox.App.setup.lastStatus.accounts,
    sandbox.App.setup.colabAccountId
  );
}};

const step1Accts = [
  {{
    id: "acct-2", label: "账号 #2", authorized: true, token_present: true, known: false,
    readiness: {{
      ready: false, status: "checking", checking: true,
      check_progress: {{ step: 1, total: 3, stage: "sync_usage", msg: "步骤 1/3：同步余额…" }},
    }},
  }},
];
const step2Accts = [
  {{
    id: "acct-2", label: "账号 #2", authorized: true, token_present: true, known: true, balance: 150,
    readiness: {{
      ready: false, status: "checking", checking: true,
      check_progress: {{ step: 2, total: 3, stage: "probe_gcp", msg: "步骤 2/3：探测 GCP…" }},
    }},
  }},
];
const doneOkAccts = [
  {{
    id: "acct-2", label: "账号 #2", authorized: true, token_present: true, known: true, balance: 150,
    readiness: {{
      ready: true, status: "ready", checking: false, gcp_project: "my-colab-proj",
      cpu_check: {{ status: "passed", msg: "纯 CPU 零扣费实测通过（4.2s，已立即释放）", checked_at: "20:30:00" }},
    }},
  }},
];
const doneErrAccts = [
  {{
    id: "acct-2", label: "账号 #2", authorized: true, token_present: true, known: true, balance: 150,
    readiness: {{
      ready: false, status: "blocked", checking: false,
      blocker_code: "NO_GCP_PROJECT", blocker_title: "缺少 GCP 工作区项目", blocker_detail: "没有可用的 ACTIVE GCP 项目",
    }},
  }},
];
const expiredAccts = [
  {{
    id: "acct-2", label: "账号 #2", authorized: true, token_present: true, known: false,
    readiness: {{
      ready: false, status: "blocked", checking: false,
      blocker_code: "AUTH_EXPIRED", blocker_title: "授权已过期", blocker_detail: "凭据已过期",
    }},
  }},
];

// 1) 步骤 1 -> 步骤 2 必须产生不同签名并触发重绘
const sig1 = sandbox.computeSetupAccountsRenderSig(step1Accts, "acct-2");
const sig2 = sandbox.computeSetupAccountsRenderSig(step2Accts, "acct-2");
sandbox.App.accounts = step1Accts;
sandbox.syncSetupModalFromAccounts([], step1Accts);
const visAfterStep1 = calls.visibility;
const formDispChecking = bindFormEl.style.display;
sandbox.App.accounts = step2Accts;
sandbox.syncSetupModalFromAccounts(step1Accts, step2Accts);
const visAfterStep2 = calls.visibility;
// 同数据重复轮询不得重复重绘
sandbox.syncSetupModalFromAccounts(step2Accts, step2Accts);
const visAfterSame = calls.visibility;

// 2) 检测完成（通过）必须自动弹出成功结果并触发 loadSetupStatus
sandbox.App.accounts = doneOkAccts;
sandbox.syncSetupModalFromAccounts(step2Accts, doneOkAccts);
const okResult = calls.results[calls.results.length - 1];
const okToast = calls.toasts[calls.toasts.length - 1];
const loadCountAfterOk = calls.loadSetup;

// 3) 再次进入检测并失败时必须给出 err 结果反馈
sandbox.App.accounts = step1Accts;
sandbox.syncSetupModalFromAccounts(doneOkAccts, step1Accts);
sandbox.App.accounts = doneErrAccts;
sandbox.syncSetupModalFromAccounts(step1Accts, doneErrAccts);
const errResult = calls.results[calls.results.length - 1];

// 4) AUTH_EXPIRED 授权过期即使 token_present=true 也必须保持授权表单展开
sandbox.App.accounts = expiredAccts;
sandbox.syncSetupModalFromAccounts(doneErrAccts, expiredAccts);
const formDispExpired = bindFormEl.style.display;

console.log(JSON.stringify({{
  sigChanged: sig1 !== sig2,
  visAfterStep1,
  visAfterStep2,
  visAfterSame,
  formDispChecking,
  formDispExpired,
  okResult,
  okToast,
  loadCountAfterOk,
  errResult,
}}));
"""
        proc = subprocess.run(["node", "-e", harness], capture_output=True, text=True, timeout=15)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        out = json.loads(proc.stdout.strip())
        self.assertTrue(out["sigChanged"])
        self.assertEqual(out["visAfterStep1"], 1)
        self.assertEqual(out["visAfterStep2"], 2)
        self.assertEqual(out["visAfterSame"], 2)
        self.assertEqual(out["formDispChecking"], "none")
        self.assertEqual(out["formDispExpired"], "flex")
        self.assertEqual(out["okResult"]["kind"], "ok")
        self.assertIn("准入检测通过", out["okResult"]["html"])
        self.assertIn("my-colab-proj", out["okResult"]["html"])
        self.assertIn("准入检测通过", out["okToast"])
        self.assertEqual(out["loadCountAfterOk"], 1)
        self.assertEqual(out["errResult"]["kind"], "err")
        self.assertIn("缺少 GCP 工作区项目", out["errResult"]["html"])

    def test_per_account_policies_cu_guard_and_auto_start(self):
        """按账号独立 CU 止损与按账号独立每日定时开抢：支持 inherit/custom/off，精准只停超限账号，各账号独立时刻互不锁死。"""
        ok2, _, a2 = account_pool.add_account(self.private_dir, label="副号")
        self.assertTrue(ok2)
        aid2 = a2["id"]
        m_builtin = dict(server.model_catalog.BUILTIN_BY_ID["qwen4-35b-a3b-iq3-xxs-v3"])

        # 1) normalize_config 规范化与非法 ID 拦截
        cfg = server.normalize_config({
            "maxConsumedCu": 50.0,
            "minRemainingCu": 10.0,
            "autoStartEnabled": True,
            "autoStartHour": "09",
            "autoStartMinute": "00",
            "targetMachines": 2,
            "machines": [
                {"slot_id": 1, "label": "机器 #1", "accountId": "default", "gpuPool": ["g4"], "selectedModel": m_builtin, "keepaliveOnly": False, "autoCacheDrive": False},
                {"slot_id": 2, "label": "机器 #2", "accountId": aid2, "gpuPool": ["a100"], "selectedModel": m_builtin, "keepaliveOnly": False, "autoCacheDrive": False},
            ],
            "accountPolicies": {
                "default": {"cuMode": "custom", "maxConsumedCu": 80, "minRemainingCu": 500, "autoStartMode": "custom", "autoStartHour": "08", "autoStartMinute": "00"},
                aid2: {"cuMode": "custom", "maxConsumedCu": 30, "minRemainingCu": 20, "autoStartMode": "custom", "autoStartHour": "14", "autoStartMinute": "30"},
                "../evil": {"cuMode": "off"},
            },
        })
        self.assertNotIn("../evil", cfg["accountPolicies"])
        p1_cu = server.resolve_account_cu_policy(cfg, "default")
        p2_cu = server.resolve_account_cu_policy(cfg, aid2)
        self.assertEqual((p1_cu["mode"], p1_cu["min_remaining_cu"], p1_cu["max_consumed_cu"]), ("custom", 500.0, 80.0))
        self.assertEqual((p2_cu["mode"], p2_cu["min_remaining_cu"], p2_cu["max_consumed_cu"]), ("custom", 20.0, 30.0))

        # 2) 按账号独立 CU 止损：default 余额 1775 安全，aid2 余额 18 <= 20 命中独立保底线 -> 仅停槽位 2
        server.save_config(cfg)
        usage_map = {
            "default": {"known": True, "balance": 1775.0, "rate": 15.9, "assignments": 1},
            aid2: {"known": True, "balance": 18.0, "rate": 11.0, "assignments": 1},
        }
        with mock.patch.object(server, "get_running_process", return_value=(None, False)), \
             mock.patch.object(server, "list_active_slot_workers", return_value={1: 11111, 2: 22222}), \
             mock.patch.object(server, "_get_running_slot_account_id", side_effect=lambda sid: "default" if sid == 1 else aid2), \
             mock.patch.object(server, "get_colab_usage", side_effect=lambda force=False: dict(usage_map["default"])), \
             mock.patch.object(server, "get_account_usage", side_effect=lambda aid, force=False: dict(usage_map[aid])), \
             mock.patch.object(server, "get_cloud_sessions", return_value={"known": True, "items": []}), \
             mock.patch.object(server, "get_account_cloud_sessions", return_value={"known": True, "items": []}), \
             mock.patch.object(server, "stop_independent_slot", return_value={"ok": True}) as stop_slot_mock, \
             mock.patch.object(server, "send_webhook_async"):
            res_cu = server.maybe_enforce_cu_guard()
        self.assertEqual(res_cu["status"], "triggered")
        self.assertEqual(res_cu["account_id"], aid2)
        stop_slot_mock.assert_called_once_with(2)

        # 反例：当 aid2 把 cuMode 设为 off 时，即使余额 5 <= 全局保底 10 也不应误杀 aid2
        cfg_off = dict(cfg)
        cfg_off["accountPolicies"] = dict(cfg["accountPolicies"])
        cfg_off["accountPolicies"][aid2] = {**cfg["accountPolicies"][aid2], "cuMode": "off"}
        server.save_config(cfg_off)
        usage_map[aid2] = {"known": True, "balance": 5.0, "rate": 11.0, "assignments": 1}
        with mock.patch.object(server, "get_running_process", return_value=(None, False)), \
             mock.patch.object(server, "list_active_slot_workers", return_value={1: 11111, 2: 22222}), \
             mock.patch.object(server, "_get_running_slot_account_id", side_effect=lambda sid: "default" if sid == 1 else aid2), \
             mock.patch.object(server, "get_colab_usage", side_effect=lambda force=False: dict(usage_map["default"])), \
             mock.patch.object(server, "get_account_usage", side_effect=lambda aid, force=False: dict(usage_map[aid])), \
             mock.patch.object(server, "get_cloud_sessions", return_value={"known": True, "items": []}), \
             mock.patch.object(server, "get_account_cloud_sessions", return_value={"known": True, "items": []}), \
             mock.patch.object(server, "stop_independent_slot") as stop_slot_mock2:
            res_off = server.maybe_enforce_cu_guard()
        self.assertNotEqual(res_off["status"], "triggered")
        stop_slot_mock2.assert_not_called()

        # 3) 按账号独立每日定时开抢：08:05 只启动 default（#1），14:35 独立启动 aid2（#2）
        server.save_config(cfg)
        fake_pf = {
            "ready": True,
            "global_blocked": False,
            "global_blockers": [],
            "ready_slot_ids": [1, 2],
            "slot_gates": [
                {"slot_id": 1, "account_id": "default", "status": "ready", "ready": True, "first_blocker": ""},
                {"slot_id": 2, "account_id": aid2, "status": "ready", "ready": True, "first_blocker": ""},
            ],
        }
        import datetime as _dt
        t_morning = _dt.datetime(2026, 12, 29, 8, 2, 0)
        t_afternoon = _dt.datetime(2026, 12, 29, 14, 32, 0)
        fake_probes = {
            "cloud": {"known": True, "items": []},
            "usage": {"known": True, "balance": 1775.0},
            "vps_tunnel": {"known": True, "ok": True},
        }
        with mock.patch.object(server, "get_running_process", return_value=(None, False)), \
             mock.patch.object(server, "get_external_runtime", return_value={"available": False, "active": False}), \
             mock.patch.object(server, "list_active_slot_workers", return_value={}), \
             mock.patch.object(server, "fetch_status_probes", return_value=fake_probes), \
             mock.patch.object(server, "get_auth_health", return_value={"ok": True, "msg": ""}), \
             mock.patch.object(server.model_catalog, "scan_drive_files", return_value={"available": True, "stale": False, "files": [], "quota": {"known": False}}), \
             mock.patch.object(server, "get_accounts_overview", return_value=[]), \
             mock.patch.object(server, "evaluate_preflight_gate", return_value=fake_pf), \
             mock.patch.object(server, "launch_ready_slots", return_value=([1], [], 200)) as launch_mock:
            r_morn = server.maybe_trigger_auto_start(now_dt=t_morning)
            self.assertEqual(r_morn["status"], "triggered")
            self.assertEqual(launch_mock.call_args.args[1]["ready_slot_ids"], [1])

            launch_mock.reset_mock()
            launch_mock.return_value = ([2], [], 200)
            r_aft = server.maybe_trigger_auto_start(now_dt=t_afternoon)
            self.assertEqual(r_aft["status"], "triggered")
            self.assertEqual(launch_mock.call_args.args[1]["ready_slot_ids"], [2])

    def test_prefer_slots_single_machine_and_legacy_pid_gate_lock(self):
        """网页单机开抢传 prefer_slots=True 统一走独立槽位；旧单机 legacy_pid 在跑时门禁必须锁定其余槽位防点报错。"""
        ok2, _, a2 = account_pool.add_account(self.private_dir, label="副号")
        self.assertTrue(ok2)
        aid2 = a2["id"]
        m_builtin = dict(server.model_catalog.BUILTIN_BY_ID["qwen4-35b-a3b-iq3-xxs-v3"])

        # 1) 单机 + prefer_slots=True 必须走 launch_ready_slots 而非旧 start_window_with_config
        cfg1 = server.normalize_config({
            "targetMachines": 1,
            "autoCacheDrive": False,
            "machines": [
                {"slot_id": 1, "label": "机器 #1", "accountId": "default", "gpuPool": ["g4"], "selectedModel": m_builtin, "keepaliveOnly": False, "autoCacheDrive": False}
            ],
        })
        server.save_config(cfg1)
        self._start_http()
        fake_pf1 = {
            "ready": True, "global_blocked": False, "global_blockers": [],
            "ready_slot_ids": [1],
            "slot_gates": [{"slot_id": 1, "account_id": "default", "status": "ready", "ready": True, "first_blocker": ""}],
        }
        with mock.patch.object(server, "get_running_process", return_value=(None, False)), \
             mock.patch.object(server, "get_auth_health", return_value={"ok": True, "msg": ""}), \
             mock.patch.object(server, "get_colab_usage", return_value={"known": True, "balance": 1775.0}), \
             mock.patch.object(server, "get_vps_tunnel_status", return_value={"known": True, "ok": True}), \
             mock.patch.object(server, "get_accounts_overview", return_value=[]), \
             mock.patch.object(server, "evaluate_preflight_gate", return_value=fake_pf1), \
             mock.patch.object(server, "_get_drive_scan", return_value={"available": True, "files": []}), \
             mock.patch.object(server, "launch_ready_slots", return_value=([1], [], 200)) as slot_launch_mock, \
             mock.patch.object(server, "start_window_with_config") as legacy_start_mock:
            st, data = self._post_json("/api/action", {"action": "start", "prefer_slots": True, "config": cfg1})
        self.assertEqual(st, 200, data)
        self.assertTrue(data["ok"])
        slot_launch_mock.assert_called_once()
        legacy_start_mock.assert_not_called()

        # 2) 旧单机 legacy_pid=39600 运行中时，机器 #2 必须标记 legacy_locked=True 且不在 ready_slot_ids 中
        cfg2 = server.normalize_config({
            "targetMachines": 2,
            "autoCacheDrive": False,
            "machines": [
                {"slot_id": 1, "label": "机器 #1", "accountId": "default", "gpuPool": ["g4"], "selectedModel": m_builtin, "keepaliveOnly": False, "autoCacheDrive": False},
                {"slot_id": 2, "label": "机器 #2", "accountId": aid2, "gpuPool": ["a100"], "selectedModel": m_builtin, "keepaliveOnly": False, "autoCacheDrive": False},
            ],
        })
        accounts_ov = [
            {"id": "default", "label": "个人", "known": True, "balance": 1775.0, "authorized": True, "readiness": {"ready": True, "selectable": True, "status": "ready"}},
            {"id": aid2, "label": "陈剑", "known": True, "balance": 200.0, "authorized": True, "readiness": {"ready": True, "selectable": True, "status": "ready"}},
        ]
        pf_leg = server.evaluate_preflight_gate(
            cfg2,
            {"ok": True, "msg": ""},
            {"known": True, "balance": 1775.0},
            {"available": True, "stale": False, "files": [{"name": m_builtin["file"], "kind": "weight", "size": 1024}], "quota": {"known": True, "free": 10**11, "free_text": "100 GiB"}},
            {"known": True, "ok": True},
            {"valid": True, "gpu_pool": ["g4"], "model": m_builtin},
            {"access_mode": "local_forward", "base_url": "http://127.0.0.1:18080"},
            accounts_overview=accounts_ov,
            running_slot_ids={1},
            legacy_pid=39600,
        )
        self.assertEqual(pf_leg["ready_slot_ids"], [])
        g2 = pf_leg["slot_gates"][1]
        self.assertTrue(g2["legacy_locked"])
        self.assertEqual(g2["legacy_pid"], 39600)
        self.assertFalse(g2["ready"])
        self.assertEqual(g2["status"], "pending")
        self.assertIn("39600", g2["first_blocker"])

    @staticmethod
    def _extract_js_fn(js, name):
        marker = f"function {name}("
        idx = js.index(marker)
        brace = js.index("{", js.index(")", idx))
        depth = 0
        for pos in range(brace, len(js)):
            ch = js[pos]
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    return js[idx:pos + 1]
        raise AssertionError(name)

    def test_frontend_per_account_policies_legacy_lock_and_acquiring_guard(self):
        """Node vm 实测前端：按账号止损/定时解析、副账号保底红线精准预警、旧单机 legacyPid 禁用追加与抢卡态隐藏申请按钮。"""
        if not shutil.which("node"):
            self.skipTest("需要 node 执行前端逻辑回归")
        html = (ROOT / "web" / "index.html").read_text(encoding="utf-8")
        scripts = re.findall(r"<script(?:\s[^>]*)?>(.*?)</script>", html, flags=re.S | re.I)
        js = max(scripts, key=len)

        fn_names = (
            "getAccountsPool", "getAccountById", "getAccountReadiness", "getMachineSlotId",
            "getLiveSlotForId", "isStandaloneOccupiedSlot", "isLiveSlotActive", "isPureHfModel",
            "slotHasModel", "slotNeedsDrive", "classifyAccountBlockerFix", "buildClientSlotChecks",
            "computeSlotReadiness", "computeFleetReadiness",
            "resolveAccountCuPolicy", "resolveAccountAutoStartPolicy", "computeAccountPolicyRisk",
            "computeCommandState",
        )
        snippet = "\n\n".join(self._extract_js_fn(js, n) for n in fn_names)
        harness = f"""
        const vm = require("vm");
        const sandbox = {{
          App: {{
            maxMachines: 5, maxAccounts: 5, online: true, running: true, draftDirty: false,
            legacyPid: 39600, activeMachineIdx: 0, matchPreview: null,
            accounts: [
              {{ id: "default", label: "主号", authorized: true, known: true, balance: 1775, readiness: {{ ready: true, selectable: true, status: "ready" }} }},
              {{ id: "acct-2", label: "副号", authorized: true, known: true, balance: 18, readiness: {{ ready: true, selectable: true, status: "ready" }} }},
            ],
            draftMachines: [
              {{ slot_id: 1, label: "机器 #1", accountId: "default", gpuPool: ["g4"], selectedModel: {{ id: "m1", name: "Qwen", source: "hf", repo: "Q/Q" }}, autoCacheDrive: false }},
              {{ slot_id: 2, label: "机器 #2", accountId: "acct-2", gpuPool: ["h100", "a100"], selectedModel: {{ id: "m2", name: "Wan", source: "hf", repo: "W/W" }}, autoCacheDrive: false }},
            ],
            policy: {{
              maxConsumedCu: 50, minRemainingCu: 10, autoStartEnabled: false, autoStartHour: "09", autoStartMinute: "00",
              accountPolicies: {{
                default: {{ cuMode: "custom", maxConsumedCu: 80, minRemainingCu: 500, autoStartMode: "custom", autoStartHour: "08", autoStartMinute: "00" }},
                "acct-2": {{ cuMode: "custom", maxConsumedCu: 30, minRemainingCu: 20, autoStartMode: "off" }},
              }},
            }},
            cluster: {{ slots: [{{ slot_id: 1, running: true, state: "online" }}] }},
            preflight: null, driveData: {{ available: true, stale: false }}, driveConfigured: true,
            authHealth: {{ ok: true }}, usage: {{ known: true, balance: 1775 }},
            endpoint: {{ access_mode: "local_forward", base_url: "http://127.0.0.1:18080" }}, vpsTunnel: null,
          }},
          gpuShort: id => String(id || "").toUpperCase(),
          formatRoundedCu: v => String(Math.round(Number(v) || 0)),
          computeDraftStorageFit: () => ({{ needed: false, sufficient: true, reason: "" }}),
          console,
        }};
        vm.createContext(sandbox);
        vm.runInContext({json.dumps(snippet)}, sandbox);
        const p1 = sandbox.resolveAccountCuPolicy("default", sandbox.App.policy);
        const p2 = sandbox.resolveAccountCuPolicy("acct-2", sandbox.App.policy);
        const a1 = sandbox.resolveAccountAutoStartPolicy("default", sandbox.App.policy);
        const a2 = sandbox.resolveAccountAutoStartPolicy("acct-2", sandbox.App.policy);
        const risk1 = sandbox.computeAccountPolicyRisk(sandbox.App.accounts[0], p1, null);
        const risk2 = sandbox.computeAccountPolicyRisk(sandbox.App.accounts[1], p2, null);
        const frLeg = sandbox.computeFleetReadiness();
        const cmdLeg = sandbox.computeCommandState(frLeg, {{
          online: true, loading: false, schedulerRunning: true, paused: false, hasManagedMachine: true, legacyPid: 39600, gatewayBase: "127.0.0.1:18080"
        }});
        // 切到独立槽位抢卡态验证 slot #2 标记为 acquiring 且 ready 为 false
        sandbox.App.legacyPid = 0;
        sandbox.App.cluster.slots.push({{ slot_id: 2, running: true, state: "acquiring", account_id: "acct-2" }});
        const frAcq = sandbox.computeFleetReadiness();
        console.log(JSON.stringify({{
          p1, p2, a1, a2, risk1, risk2,
          leg2Locked: frLeg.rows[1].legacy_locked,
          leg2Status: frLeg.rows[1].status,
          leg2Ready: frLeg.rows[1].ready,
          cmdLegBtns: cmdLeg.buttons.map(b => b.id),
          cmdLegHint: cmdLeg.hint,
          acq2Status: frAcq.rows[1].status,
          acq2RunKind: frAcq.rows[1].runKind,
          acq2Ready: frAcq.rows[1].ready,
        }}));
        """
        proc = subprocess.run(["node", "-e", harness], capture_output=True, text=True, timeout=15)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        out = json.loads(proc.stdout.strip())
        self.assertEqual(out["p1"]["minRemaining"], 500)
        self.assertEqual(out["p2"]["minRemaining"], 20)
        self.assertTrue(out["a1"]["enabled"])
        self.assertEqual(out["a1"]["timeStr"], "08:00")
        self.assertFalse(out["a2"]["enabled"])
        self.assertEqual(out["risk1"], "")
        self.assertIn("20", out["risk2"])
        self.assertTrue(out["leg2Locked"])
        self.assertEqual(out["leg2Status"], "pending")
        self.assertFalse(out["leg2Ready"])
        self.assertNotIn("btnStartMain", out["cmdLegBtns"])
        self.assertIn("39600", out["cmdLegHint"])
        self.assertEqual(out["acq2Status"], "running")
        self.assertEqual(out["acq2RunKind"], "acquiring")
        self.assertFalse(out["acq2Ready"])
        # 静态锚点确认：新指挥条更多菜单、显眼账号算力卡与抢卡扫描遥测盒均在 HTML 中
        for anchor in ('id="cmdMoreWrap"', 'id="btnCmdMore"', 'id="accountQuotaSection"', 'id="btnManageAcctPolicies"', 'acq-telemetry', 'mc-legacy-box', 'prefer_slots: true'):
            self.assertIn(anchor, html)

    def test_ocr_review_fixes_starting_slot_prune_strict_top_level_and_markers(self):
        """OCR 审查 5 项修复回归：startingSlotIds 防永久卡死、prefer_slots 空 machines 严格校验、全局切换按账号防重与 CU 摘要一致。"""
        ok2, _, a2 = account_pool.add_account(self.private_dir, label="副号")
        self.assertTrue(ok2)
        aid2 = a2["id"]

        # 1) get_cu_guard_status(accounts_overview=None) 在仅按账号启用止损时仍必须报 enabled=True
        cfg_custom_cu = server.normalize_config({
            "maxConsumedCu": 0.0,
            "minRemainingCu": 0.0,
            "accountPolicies": {
                aid2: {"cuMode": "custom", "maxConsumedCu": 25.0, "minRemainingCu": 15.0},
            },
        })
        cu_st = server.get_cu_guard_status(cfg_custom_cu, None, {"known": True, "balance": 100.0}, accounts_overview=None)
        self.assertTrue(cu_st["enabled"])
        self.assertEqual(cu_st["enabled_account_count"], 1)
        self.assertEqual(cu_st["total_account_count"], 2)

        # 2) 同 5 分钟窗口内全局已触发写入 auto-start.last 后，把副号改 off 切入按账号分支时，继承全局的主号不得重复触发
        cfg_inherit_mix = server.normalize_config({
            "autoStartEnabled": True,
            "autoStartHour": "08",
            "autoStartMinute": "00",
            "accountPolicies": {
                aid2: {"autoStartMode": "off"},
            },
        })
        server.save_config(cfg_inherit_mix)
        server._auto_start_marker_path().write_text("2026-12-29 08:00\n", encoding="utf-8")
        import datetime as _dt
        with mock.patch.object(server, "launch_ready_slots") as launch_dup_mock:
            r_dup = server.maybe_trigger_auto_start(now_dt=_dt.datetime(2026, 12, 29, 8, 2, 0))
        self.assertEqual(r_dup["status"], "waiting")
        launch_dup_mock.assert_not_called()

        # 3) prefer_slots=True + 无 machines 的纯顶层单机补丁若模型与显卡不兼容必须 400 拦截（不再跳过 strict=True）
        server.save_config(server.normalize_config({"machines": [], "gpuPool": ["l4"], "selectedModel": None}))
        self._start_http()
        m_big = dict(server.model_catalog.BUILTIN_BY_ID["qwen4-35b-a3b-iq3-xxs-v3"])
        m_big["min_vram_gb"] = 80
        with mock.patch.object(server, "get_running_process", return_value=(None, False)), \
             mock.patch.object(server, "list_active_slot_workers", return_value={}), \
             mock.patch.object(server, "get_cloud_sessions", return_value={"known": True, "items": []}), \
             mock.patch.object(server, "_get_drive_scan", return_value={"available": True, "files": []}), \
             mock.patch.object(server.model_catalog, "scan_drive_files", return_value={"available": True, "files": []}), \
             mock.patch.object(server, "launch_ready_slots") as bad_launch_mock:
            st_bad, data_bad = self._post_json("/api/action", {
                "action": "start",
                "prefer_slots": True,
                "config": {"gpuPool": ["l4"], "selectedModel": m_big},
            })
        self.assertEqual(st_bad, 400, data_bad)
        bad_launch_mock.assert_not_called()

        # 4) 前端 Node vm 实测：pruneStartingSlotIds 在 blocked/超时/stopping 时可靠清理，绝不永久卡死
        if shutil.which("node"):
            html = (ROOT / "web" / "index.html").read_text(encoding="utf-8")
            scripts = re.findall(r"<script(?:\s[^>]*)?>(.*?)</script>", html, flags=re.S | re.I)
            js = max(scripts, key=len)
            prune_src = self._extract_js_fn(js, "pruneStartingSlotIds")
            harness = f"""
            const vm = require("vm");
            const sandbox = {{ App: {{ stopping: false, startingSlotIds: new Map([[1, 1000], [2, 1000], [3, 9500]]) }} }};
            vm.createContext(sandbox);
            vm.runInContext({json.dumps(prune_src)}, sandbox);
            // #1 快速 blocked 退出、#2 超时 9s、#3 仍在 500ms 宽限期内
            sandbox.pruneStartingSlotIds([{{ slot_id: 1, running: false, state: "blocked" }}], 10000);
            const remain1 = [...sandbox.App.startingSlotIds.keys()];
            // 触发停止全部时，#3 也立即释放
            sandbox.App.stopping = true;
            sandbox.pruneStartingSlotIds([], 10100);
            const remain2 = [...sandbox.App.startingSlotIds.keys()];
            console.log(JSON.stringify({{ remain1, remain2 }}));
            """
            proc = subprocess.run(["node", "-e", harness], capture_output=True, text=True, timeout=15)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            out_p = json.loads(proc.stdout.strip())
            self.assertEqual(out_p["remain1"], [3])
            self.assertEqual(out_p["remain2"], [])
            self.assertIn("window.syncSettingsModalDirty = checkSettingsDirty;", html)


    def test_stale_slot_gpu_tier_blocker_clears_on_config_save_and_readiness_recheck(self):
        """回归：槽位因 H100 403 写入 GPU_TIER_INELIGIBLE 后，改配移除 H100、重检通过或手动停止均必须自动解除阻断，防止账号永久死锁。"""
        m_72b = dict(server.model_catalog.BUILTIN_BY_ID["qwen4-35b-a3b-iq3-xxs-v3"])
        base_cfg = server.normalize_config({
            "targetMachines": 1,
            "machines": [
                {
                    "slot_id": 1,
                    "label": "机器 #1",
                    "accountId": "default",
                    "gpuPool": ["g4", "a100", "h100"],
                    "selectedModel": m_72b,
                    "keepaliveOnly": False,
                }
            ],
        })
        server.save_config(base_cfg)

        slot1_path = self.private_dir / "slot-1.status.json"
        blocked_payload = {
            "slot_id": 1,
            "pid": 0,
            "account_id": "default",
            "state": "blocked",
            "gpu_pool": ["g4", "a100", "h100"],
            "preferred_gpu": "g4",
            "blocker_code": "GPU_TIER_INELIGIBLE",
            "blocker_title": "当前账号套餐无权申请所选高配显卡",
            "blocker_action": "请检查该账号的 Colab 订阅与额度，或改选该账号支持的显卡型号后重试",
            "last_error": "[colab-api] INELIGIBLE_RUNTIME_SPEC (allocating H100, code=403): The caller does not have permission",
        }
        slot1_path.write_text(json.dumps(blocked_payload, ensure_ascii=False), encoding="utf-8")

        usage_ok = {"known": True, "balance": 383.6, "rate": 0.0, "assignments": 0}
        cloud_ok = {"known": True, "items": []}

        # 1) H100 仍在卡池中时，必须继续拦截，绝不静默放行
        rd_still_blocked = server.build_account_readiness("default", usage_ok, cloud_ok, True, cfg=base_cfg)
        self.assertEqual(rd_still_blocked["status"], "blocked")
        self.assertEqual(rd_still_blocked["blocker_code"], "GPU_TIER_INELIGIBLE")
        self.assertFalse(rd_still_blocked["selectable"])

        # 2) 兼容旧版 status.json（无 blocker_gpu，真实产状 preferred_gpu=g4 但 last_error 含 allocating H100）：移除 h100 后必须自愈放行
        cfg_no_h100 = server.normalize_config({
            "targetMachines": 1,
            "machines": [
                {
                    "slot_id": 1,
                    "label": "机器 #1",
                    "accountId": "default",
                    "gpuPool": ["g4", "a100"],
                    "selectedModel": m_72b,
                    "keepaliveOnly": False,
                }
            ],
        })
        rd_self_healed = server.build_account_readiness("default", usage_ok, cloud_ok, True, cfg=cfg_no_h100)
        self.assertEqual(rd_self_healed["status"], "ready")
        self.assertEqual(rd_self_healed["blocker_code"], "")
        self.assertTrue(rd_self_healed["selectable"])

        # 3) 通过 POST /api/config 取消勾选 H100 保存后，立即清理 slot-1.status.json 中的过期 blocked 状态
        self._start_http()
        with mock.patch.object(server, "_get_drive_scan", return_value={"available": True, "files": []}):
            st_save, data_save = self._post_json("/api/config", {
                "targetMachines": 1,
                "machines": [
                    {
                        "slot_id": 1,
                        "label": "机器 #1",
                        "accountId": "default",
                        "gpuPool": ["g4", "a100"],
                        "selectedModel": m_72b,
                        "keepaliveOnly": False,
                    }
                ],
            })
        self.assertEqual(st_save, 200, data_save)
        reloaded_slot1 = json.loads(slot1_path.read_text(encoding="utf-8"))
        self.assertEqual(reloaded_slot1["state"], "stopped")
        self.assertEqual(reloaded_slot1["blocker_code"], "")
        self.assertEqual(reloaded_slot1.get("blocker_gpu", ""), "")

        # 4) 账号级阻断（如 VERIFICATION_REQUIRED）在账号「重检」通过后必须同步清除历史 slot blocked 状态
        verif_payload = dict(blocked_payload, blocker_code="VERIFICATION_REQUIRED", blocker_gpu="", preferred_gpu="g4")
        slot1_path.write_text(json.dumps(verif_payload, ensure_ascii=False), encoding="utf-8")
        server.save_config(base_cfg)
        rd_verif = server.build_account_readiness("default", usage_ok, cloud_ok, True, cfg=base_cfg)
        self.assertEqual(rd_verif["blocker_code"], "VERIFICATION_REQUIRED")

        fake_probe_out = json.dumps({"ok": True, "gcp_project": "proj-1", "api_enabled": True, "detail": "ok"})
        fake_proc = mock.Mock(returncode=0, stdout=fake_probe_out, stderr="")
        with mock.patch.object(server, "_has_local_colab_token", return_value=("/tmp/tok", True)), \
             mock.patch.object(server.subprocess, "run", return_value=fake_proc), \
             mock.patch.object(server, "run_connectivity_diag", return_value={"ok": True, "passed": True, "duration_s": 1.2}):
            probe_res = server.run_account_readiness_probe("default", run_cpu_check=True)
        self.assertTrue(probe_res["ok"], probe_res)
        reloaded_after_probe = json.loads(slot1_path.read_text(encoding="utf-8"))
        self.assertEqual(reloaded_after_probe["state"], "stopped")
        self.assertEqual(reloaded_after_probe["blocker_code"], "")
        rd_after_probe = server.build_account_readiness("default", usage_ok, cloud_ok, True, cfg=base_cfg)
        self.assertEqual(rd_after_probe["status"], "ready")
        self.assertEqual(rd_after_probe["blocker_code"], "")

        # 5) 对已退出的 blocked 槽位调用 stop_independent_slot 也应优雅清除历史阻断
        slot1_path.write_text(json.dumps(blocked_payload, ensure_ascii=False), encoding="utf-8")
        stop_res = server.stop_independent_slot(1)
        self.assertTrue(stop_res["ok"])
        reloaded_after_stop = json.loads(slot1_path.read_text(encoding="utf-8"))
        self.assertEqual(reloaded_after_stop["state"], "stopped")
        self.assertEqual(reloaded_after_stop["blocker_code"], "")

    def test_stale_slot_blocker_legacy_extraction_overrides_and_atomic_cleanup(self):
        """回归与反例：验证旧版 last_error 优先于 preferred_gpu、a100_std 兼容、重检 1B 解锁、slot_override、清登、单机残留、活跃保护与 0600 原子写盘。"""
        m_72b = dict(server.model_catalog.BUILTIN_BY_ID["qwen4-35b-a3b-iq3-xxs-v3"])
        usage_ok = {"known": True, "balance": 200.0, "rate": 0.0, "assignments": 0}
        cloud_ok = {"known": True, "items": []}
        slot1_path = self.private_dir / "slot-1.status.json"
        slot2_path = self.private_dir / "slot-2.status.json"

        # 反例 S3：旧版 status.json 中 preferred_gpu="g4"、last_error 含 allocating H100；
        # 仅移除 g4 但仍保留 h100 时，绝不能因 preferred_gpu 不在卡池而误放行
        legacy_h100_payload = {
            "slot_id": 1,
            "pid": 0,
            "account_id": "default",
            "state": "blocked",
            "gpu_pool": ["g4", "a100", "h100"],
            "preferred_gpu": "g4",
            "blocker_code": "GPU_TIER_INELIGIBLE",
            "last_error": "[colab-api] INELIGIBLE_RUNTIME_SPEC (allocating H100, code=403): denied",
        }
        slot1_path.write_text(json.dumps(legacy_h100_payload, ensure_ascii=False), encoding="utf-8")
        cfg_keep_h100 = server.normalize_config({
            "targetMachines": 1,
            "machines": [{
                "slot_id": 1,
                "label": "机器 #1",
                "accountId": "default",
                "gpuPool": ["a100", "h100"],
                "selectedModel": m_72b,
                "keepaliveOnly": False,
            }],
        })
        rd_keep_h100 = server.build_account_readiness("default", usage_ok, cloud_ok, True, cfg=cfg_keep_h100)
        self.assertEqual(rd_keep_h100["status"], "blocked")
        self.assertEqual(rd_keep_h100["blocker_code"], "GPU_TIER_INELIGIBLE")

        # 反例 S4：旧版卡池含 a100_std，last_error 仅记录 allocating A100；仍保留 a100_std 时必须拦截，移除后放行
        legacy_a100_std_payload = {
            "slot_id": 1,
            "pid": 0,
            "account_id": "default",
            "state": "blocked",
            "gpu_pool": ["g4", "a100_std"],
            "preferred_gpu": "g4",
            "blocker_code": "GPU_TIER_INELIGIBLE",
            "last_error": "[colab-api] INELIGIBLE_RUNTIME_SPEC (allocating A100, code=403): denied",
        }
        slot1_path.write_text(json.dumps(legacy_a100_std_payload, ensure_ascii=False), encoding="utf-8")
        cfg_keep_a100_std = server.normalize_config({
            "targetMachines": 1,
            "machines": [{
                "slot_id": 1,
                "label": "机器 #1",
                "accountId": "default",
                "gpuPool": ["a100_std"],
                "selectedModel": m_72b,
                "keepaliveOnly": False,
            }],
        })
        self.assertEqual(
            server.build_account_readiness("default", usage_ok, cloud_ok, True, cfg=cfg_keep_a100_std)["blocker_code"],
            "GPU_TIER_INELIGIBLE",
        )
        cfg_drop_a100_std = server.normalize_config({
            "targetMachines": 1,
            "machines": [{
                "slot_id": 1,
                "label": "机器 #1",
                "accountId": "default",
                "gpuPool": ["g4"],
                "selectedModel": m_72b,
                "keepaliveOnly": False,
            }],
        })
        self.assertEqual(
            server.build_account_readiness("default", usage_ok, cloud_ok, True, cfg=cfg_drop_a100_std)["status"],
            "ready",
        )

        # S5：无 blocker_gpu 且 last_error 无 allocating 模式：单卡池回退 preferred_gpu，多卡池回退 cur_pool != prev_pool
        single_no_text = {
            "slot_id": 1,
            "pid": 0,
            "account_id": "default",
            "state": "blocked",
            "gpu_pool": ["h100"],
            "preferred_gpu": "h100",
            "blocker_code": "GPU_TIER_INELIGIBLE",
            "last_error": "HTTP 403 tier not eligible",
        }
        slot1_path.write_text(json.dumps(single_no_text, ensure_ascii=False), encoding="utf-8")
        self.assertFalse(server._is_slot_blocker_stale_for_config(1, single_no_text, cfg_keep_h100))
        self.assertTrue(server._is_slot_blocker_stale_for_config(1, single_no_text, cfg_drop_a100_std))

        multi_no_text = {
            "slot_id": 1,
            "pid": 0,
            "account_id": "default",
            "state": "blocked",
            "gpu_pool": ["g4", "h100"],
            "preferred_gpu": "g4",
            "blocker_code": "GPU_TIER_INELIGIBLE",
            "last_error": "HTTP 403 tier not eligible",
        }
        cfg_same_multi = server.normalize_config({
            "targetMachines": 1,
            "machines": [{
                "slot_id": 1,
                "label": "机器 #1",
                "accountId": "default",
                "gpuPool": ["g4", "h100"],
                "selectedModel": m_72b,
                "keepaliveOnly": False,
            }],
        })
        self.assertFalse(server._is_slot_blocker_stale_for_config(1, multi_no_text, cfg_same_multi))
        self.assertTrue(server._is_slot_blocker_stale_for_config(1, multi_no_text, cfg_drop_a100_std))

        # 反例（自审补防）：last_error 含 "allocating runtime" 等自然语言词时，绝不将其误当成显卡 slug 导致误放行；
        # 同时验证 machines 缺省 slot_id 时的 1-based 回退匹配
        natural_lang_err = {
            "slot_id": 1,
            "pid": 0,
            "account_id": "default",
            "state": "blocked",
            "gpu_pool": ["g4", "h100"],
            "preferred_gpu": "g4",
            "blocker_code": "GPU_TIER_INELIGIBLE",
            "last_error": "HTTP 403 error while allocating runtime for tier",
        }
        self.assertEqual(server._extract_slot_blocked_gpus(natural_lang_err), set())
        self.assertFalse(server._is_slot_blocker_stale_for_config(1, natural_lang_err, cfg_same_multi))
        raw_cfg_no_slot_id = {"machines": [{"accountId": "default", "gpuPool": ["g4", "h100"]}]}
        self.assertFalse(server._is_slot_blocker_stale_for_config(1, natural_lang_err, raw_cfg_no_slot_id))

        # 反例（自审补防）：stop_independent_slot 在写盘失败时必须返回 ok=False，绝不吞错报假成功
        slot1_path.write_text(json.dumps(natural_lang_err, ensure_ascii=False), encoding="utf-8")
        with mock.patch.object(server.os, "replace", side_effect=OSError("read-only fs")):
            stop_fail = server.stop_independent_slot(1)
        self.assertFalse(stop_fail["ok"])
        self.assertFalse((self.private_dir / "slot-1.status.json.tmp").exists())

        # S6（已定取舍 1B）：即使卡池仍含 h100，账号重检通过后也一并清除 GPU_TIER_INELIGIBLE（作为套餐升级解锁入口）
        slot1_path.write_text(
            json.dumps(dict(legacy_h100_payload, blocker_gpu="h100"), ensure_ascii=False),
            encoding="utf-8",
        )
        server.save_config(cfg_keep_h100)
        fake_probe_out = json.dumps({"ok": True, "gcp_project": "proj-1", "api_enabled": True, "detail": "ok"})
        fake_proc = mock.Mock(returncode=0, stdout=fake_probe_out, stderr="")
        with mock.patch.object(server, "_has_local_colab_token", return_value=("/tmp/tok", True)), \
             mock.patch.object(server.subprocess, "run", return_value=fake_proc), \
             mock.patch.object(server, "run_connectivity_diag", return_value={"ok": True, "passed": True, "duration_s": 0.8}):
            probe_res = server.run_account_readiness_probe("default", run_cpu_check=True)
        self.assertTrue(probe_res["ok"], probe_res)
        self.assertEqual(json.loads(slot1_path.read_text(encoding="utf-8"))["blocker_code"], "")

        # S8：start_independent_slot 仅通过 slot_override 移除 h100（磁盘 cfg 仍含 h100）时，准入判定必须使用合并后的有效配置
        slot1_path.write_text(
            json.dumps(dict(legacy_h100_payload, blocker_gpu="h100"), ensure_ascii=False),
            encoding="utf-8",
        )
        override_no_h100 = {
            "slot_id": 1,
            "label": "机器 #1",
            "accountId": "default",
            "gpuPool": ["g4"],
            "selectedModel": None,
            "keepaliveOnly": True,
            "autoCacheDrive": False,
        }
        fake_popen = mock.Mock(pid=54321)
        with mock.patch.object(server, "get_external_runtime", return_value={"available": False, "active": False}), \
             mock.patch.object(server.model_catalog, "scan_drive_files", return_value={"available": True, "files": []}), \
             mock.patch.object(server, "get_account_usage", return_value=usage_ok), \
             mock.patch.object(server, "get_account_cloud_sessions", return_value=cloud_ok), \
             mock.patch.object(server, "_has_local_colab_token", return_value=("/tmp/tok", True)), \
             mock.patch.object(server, "ensure_unified_gateway", return_value=(True, "")), \
             mock.patch.object(server.subprocess, "Popen", return_value=fake_popen):
            ok_start, msg_start, code_start = server.start_independent_slot(
                1, cfg_keep_h100, slot_override=override_no_h100
            )
        self.assertTrue(ok_start, f"带 slot_override 移除 H100 后应允许启动，实际: ({code_start}) {msg_start}")
        self.assertEqual(code_start, 200)

        # S9 & S13：清除账号登录态仅清理目标账号的已退出阻断槽位，绝不误清其他账号
        ok_a2, _, a2 = server.account_pool.add_account(self.private_dir, label="副账号二")
        self.assertTrue(ok_a2)
        a2_id = a2["id"]
        slot1_path.write_text(
            json.dumps(dict(legacy_h100_payload, account_id="default", blocker_gpu="h100"), ensure_ascii=False),
            encoding="utf-8",
        )
        slot2_path.write_text(
            json.dumps(dict(legacy_h100_payload, slot_id=2, account_id=a2_id, blocker_gpu="h100"), ensure_ascii=False),
            encoding="utf-8",
        )
        with mock.patch.object(server.account_pool, "clear_account_oauth_token_detailed", return_value=(True, "")), \
             mock.patch.object(server.account_pool, "clear_account_local_caches", return_value=([], [])):
            clr_res = server.setup_colab_logout(account_id=a2_id)
        self.assertTrue(clr_res["ok"], clr_res)
        self.assertEqual(json.loads(slot2_path.read_text(encoding="utf-8"))["state"], "stopped")
        self.assertEqual(json.loads(slot2_path.read_text(encoding="utf-8"))["blocker_code"], "")
        # 主账号的 slot-1 绝不可被误清，且非法 account_id 绝不静默回退 default
        self.assertEqual(server._clear_slot_blocked_status_files(account_id="../bad-id"), [])
        self.assertEqual(json.loads(slot1_path.read_text(encoding="utf-8"))["state"], "blocked")
        self.assertEqual(json.loads(slot1_path.read_text(encoding="utf-8"))["blocker_code"], "GPU_TIER_INELIGIBLE")

        # S10：无 machines 的旧单机配置（仅有顶层 gpuPool）下，slot-2 残留 blocked 必须判过期且不阻塞主账号
        slot1_path.unlink(missing_ok=True)
        slot2_path.write_text(
            json.dumps(dict(legacy_h100_payload, slot_id=2, account_id="default", blocker_gpu="h100"), ensure_ascii=False),
            encoding="utf-8",
        )
        legacy_single_cfg = {"gpuPool": ["g4", "a100", "h100"]}
        self.assertTrue(server._is_slot_blocker_stale_for_config(2, json.loads(slot2_path.read_text(encoding="utf-8")), legacy_single_cfg))
        rd_single = server.build_account_readiness("default", usage_ok, cloud_ok, True, cfg=legacy_single_cfg)
        self.assertEqual(rd_single["status"], "ready")
        self.assertEqual(rd_single["blocker_code"], "")

        # S12：存活工作进程（get_slot_worker_pid > 0）的槽位绝不被清理覆写
        slot1_path.write_text(
            json.dumps(dict(legacy_h100_payload, blocker_gpu="h100"), ensure_ascii=False),
            encoding="utf-8",
        )
        with mock.patch.object(server, "get_slot_worker_pid", side_effect=lambda sid: 99999 if sid == 1 else 0):
            cleared_ids = server._clear_slot_blocked_status_files(account_id="default")
        self.assertNotIn(1, cleared_ids)
        self.assertEqual(json.loads(slot1_path.read_text(encoding="utf-8"))["state"], "blocked")

        # S14：原子写盘权限 0600、不残留 .status.status.json.tmp，且写失败时清理 .tmp 且不损坏原文件
        orig_raw = slot1_path.read_text(encoding="utf-8")
        with mock.patch.object(server.os, "replace", side_effect=OSError("disk full")):
            cleared_fail = server._clear_slot_blocked_status_files(slot_ids=[1])
        self.assertEqual(cleared_fail, [])
        self.assertEqual(slot1_path.read_text(encoding="utf-8"), orig_raw)
        self.assertFalse((self.private_dir / "slot-1.status.json.tmp").exists())
        self.assertFalse((self.private_dir / "slot-1.status.status.json.tmp").exists())

        cleared_ok = server._clear_slot_blocked_status_files(slot_ids=[1])
        self.assertEqual(cleared_ok, [1])
        self.assertEqual(slot1_path.stat().st_mode & 0o777, 0o600)
        self.assertFalse((self.private_dir / "slot-1.status.json.tmp").exists())
        self.assertFalse((self.private_dir / "slot-1.status.status.json.tmp").exists())

        # M1 回归：未规范化 cfg（machines 缺省 slot_id）配合 slot_override 移除 h100 时，也必须准确替换而非被旧项遮蔽
        slot1_path.write_text(
            json.dumps(dict(legacy_h100_payload, blocker_gpu="h100"), ensure_ascii=False),
            encoding="utf-8",
        )
        raw_cfg_missing_sid = {"machines": [{"accountId": "default", "gpuPool": ["g4", "h100"]}]}
        with mock.patch.object(server, "get_external_runtime", return_value={"available": False, "active": False}), \
             mock.patch.object(server.model_catalog, "scan_drive_files", return_value={"available": True, "files": []}), \
             mock.patch.object(server, "get_account_usage", return_value=usage_ok), \
             mock.patch.object(server, "get_account_cloud_sessions", return_value=cloud_ok), \
             mock.patch.object(server, "_has_local_colab_token", return_value=("/tmp/tok", True)), \
             mock.patch.object(server, "ensure_unified_gateway", return_value=(True, "")), \
             mock.patch.object(server.subprocess, "Popen", return_value=fake_popen):
            ok_raw, msg_raw, code_raw = server.start_independent_slot(
                1, raw_cfg_missing_sid, slot_override=override_no_h100
            )
        self.assertTrue(ok_raw, f"无 slot_id 的原始 cfg 配合 slot_override 应放行启动，实际: ({code_raw}) {msg_raw}")
        self.assertEqual(code_raw, 200)

        # L1 回归：_clear_slot_blocked_status_files 锁内重读最新落盘配置防 TOCTOU，且过滤非法越界 slot_ids
        slot1_path.write_text(
            json.dumps(dict(legacy_h100_payload, blocker_gpu="h100"), ensure_ascii=False),
            encoding="utf-8",
        )
        server.save_config(cfg_keep_h100)
        self.assertEqual(server._clear_slot_blocked_status_files(slot_ids=[0, 99, "../1"]), [])
        # 即使调用方传入已过期旧快照 cfg_drop_a100_std（无 h100），但磁盘最新配置仍含 h100，锁内重读后绝不误清
        self.assertEqual(server._clear_slot_blocked_status_files(only_stale_for_cfg=cfg_drop_a100_std), [])
        self.assertEqual(json.loads(slot1_path.read_text(encoding="utf-8"))["state"], "blocked")

        # L2 回归（1）：read_cluster_slots 读视图必须直接净化已过期的 blocked 槽位，不继续展示红框
        cluster_view = server.read_cluster_slots(0, cfg_drop_a100_std, {}, [], {}, {})
        slots_by_id = {int(s["slot_id"]): s for s in (cluster_view.get("slots") or [])}
        if 1 in slots_by_id:
            self.assertNotEqual(slots_by_id[1].get("state"), "blocked")
            self.assertEqual(slots_by_id[1].get("blocker_code", ""), "")
        self.assertEqual(cluster_view.get("blocked_count", 0), 0)

        # L2 回归（2）：直接驱动 IndependentSlotWorker 验证命中 GPU_TIER_INELIGIBLE 时精准写入 blocker_gpu 且 reset/cleanup 清零
        plan_path = self.private_dir / "slot-1.plan.json"
        plan_path.write_text(json.dumps({
            "slot_id": 1,
            "label": "机器 #1",
            "accountId": "default",
            "gpuPool": ["g4", "h100"],
            "keepaliveOnly": True,
            "windowEnd": int(time.time()) + 3600,
        }, ensure_ascii=False), encoding="utf-8")
        with mock.patch.object(slot_worker, "PRIVATE_DIR", self.private_dir), \
             mock.patch.object(slot_worker, "LOG_DIR", self.private_dir / "logs"), \
             mock.patch.object(slot_worker, "WINDOW_LOG", self.private_dir / "logs" / "daily-window.log"), \
             mock.patch.object(slot_worker, "ACQUIRE_LOG", self.private_dir / "logs" / "acquire-gpu.log"), \
             mock.patch.object(slot_worker, "RATE_STATE", self.private_dir / ".colab-api-rate.json"):
            worker = slot_worker.IndependentSlotWorker(1, plan_path)
            worker.gpu_pool = ["h100"]
            worker.state["preferred_gpu"] = "g4"
            with mock.patch.object(slot_worker.signal, "signal"), \
                 mock.patch.object(worker, "probe_session", return_value="OFFLINE"), \
                 mock.patch.object(worker, "wait_rate_slot", return_value=0), \
                 mock.patch.object(worker, "_run_cancellable", return_value=(1, "[colab-api] INELIGIBLE_RUNTIME_SPEC (allocating H100, code=403): denied")):
                worker.run()
            written = json.loads((self.private_dir / "slot-1.status.json").read_text(encoding="utf-8"))
            self.assertEqual(written["state"], "blocked")
            self.assertEqual(written["blocker_code"], "GPU_TIER_INELIGIBLE")
            self.assertEqual(written["blocker_gpu"], "h100")
            worker.reset_for_reacquire()
            self.assertEqual(worker.state["blocker_gpu"], "")
            worker.state["blocker_gpu"] = "h100"
            worker.cleanup_session("test")
            self.assertEqual(worker.state["blocker_gpu"], "")


if __name__ == "__main__":
    unittest.main()
