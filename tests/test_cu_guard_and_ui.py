import http.client
import http.server
import json
import os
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
import server  # noqa: E402


class CuGuardAndStandaloneSlotTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.private_dir = self.root / "private"
        self.log_dir = self.private_dir / "logs"
        self.cred_dir = self.private_dir / "credentials"
        self.log_dir.mkdir(parents=True, exist_ok=True)
        self.cred_dir.mkdir(parents=True, exist_ok=True)

        self.patches = [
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

    def request(self, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        conn.request(method, path, body=body, headers=headers or {})
        resp = conn.getresponse()
        raw = resp.read()
        conn.close()
        return resp.status, dict(resp.getheaders()), raw

    def test_cu_config_normalization_and_http_roundtrip(self):
        """CU 止损配置支持小数规范化、非法值收敛，并通过 /api/config 往返持久化。"""
        cfg = server.normalize_config({
            "maxConsumedCu": "12.345",
            "minRemainingCu": -5,
        })
        self.assertEqual(cfg["maxConsumedCu"], 12.35)
        self.assertEqual(cfg["minRemainingCu"], 0.0)

        cfg_nan = server.normalize_config({
            "maxConsumedCu": "nan",
            "minRemainingCu": "999999",
        })
        self.assertEqual(cfg_nan["maxConsumedCu"], 0.0)
        self.assertEqual(cfg_nan["minRemainingCu"], 10000.0)

        st, _, raw = self.request(
            "POST",
            "/api/config",
            body=json.dumps({"maxConsumedCu": 15.5, "minRemainingCu": 8.25, "stopMode": "forever"}),
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(st, 200)
        data = json.loads(raw.decode("utf-8"))
        self.assertEqual(data["config"]["maxConsumedCu"], 15.5)
        self.assertEqual(data["config"]["minRemainingCu"], 8.25)

    def test_preflight_blocks_when_balance_at_or_below_min_remaining_cu(self):
        """余额低于或等于最低剩余 CU 保护线时，前置门禁必须拦截开抢；高于保护线则放行。"""
        cfg = server.normalize_config({"minRemainingCu": 10.0, "autoCacheDrive": False})
        auth_ok = {"ok": True, "msg": ""}
        drive_ok = {"available": False, "stale": False, "files": [], "quota": {"known": False}, "error": ""}
        vps_ok = {"known": True, "ok": True, "mode": "local_forward"}
        match_ok = {
            "valid": True,
            "gpu_pool": ["g4"],
            "model": {"id": "m1", "name": "demo", "source": "hf", "file": "demo.gguf", "builtin": False},
            "errors": [],
        }
        ep_ok = {"access_mode": "local_forward", "base_url": "http://127.0.0.1:18080", "local_port": 18080, "env_ready": True}

        pf_low = server.evaluate_preflight_gate(
            cfg, auth_ok, {"known": True, "balance": 10.0, "rate": 1.9}, drive_ok, vps_ok, match_ok, ep_ok
        )
        self.assertFalse(pf_low["ready"])
        # 按机器门禁：余额保护线属于机器 #1 的「账号准入」失败（blockers 只承载全局阻断），summary 给出首台待处理机器原因
        self.assertIn("保护线", pf_low["summary"])
        self.assertEqual(pf_low["ready_slot_ids"], [])
        adm_low = next(c for c in pf_low["slot_gates"][0]["checks"] if c["id"] == "admission")
        self.assertEqual(adm_low["state"], "fail")
        self.assertEqual(adm_low["fix"], "balance")
        self.assertIn("保护线", adm_low["detail"])

        pf_high = server.evaluate_preflight_gate(
            cfg, auth_ok, {"known": True, "balance": 25.0, "rate": 1.9}, drive_ok, vps_ok, match_ok, ep_ok
        )
        self.assertTrue(pf_high["ready"])

    def test_cu_guard_recheck_prevents_false_stop_and_triggers_on_confirmed_breach(self):
        """CU 止损守卫：缓存误报被实时复核纠偏时不误杀；二次确认命中保底线时自动释放独立保活机并支持忽略横幅。"""
        server.save_config(server.normalize_config({
            "minRemainingCu": 20.0,
            "maxConsumedCu": 0.0,
            "webhookUrl": "https://open.feishu.cn/open-apis/bot/v2/hook/test-guard",
        }))
        cloud_one = {
            "known": True,
            "items": [{"name": "g4-ninfer", "endpoint": "m-s-demo", "orphaned": False}],
        }

        # 反例 1：首次缓存余额 18 <= 20，但强制实时复查返回 55 > 20 -> 绝不误杀
        with mock.patch.object(server, "get_running_process", return_value=(None, False)), \
             mock.patch.object(server, "list_active_slot_workers", return_value={}), \
             mock.patch.object(server, "get_cloud_sessions", return_value=cloud_one), \
             mock.patch.object(
                 server,
                 "get_colab_usage",
                 side_effect=[
                     {"known": True, "balance": 18.0, "rate": 1.9},
                     {"known": True, "balance": 55.0, "rate": 1.9},
                 ],
             ), \
             mock.patch.object(server, "stop_single_instance") as stop_mock:
            res = server.maybe_enforce_cu_guard()
        self.assertEqual(res["status"], "recheck_ok")
        stop_mock.assert_not_called()

        # 正例：二次强制复查仍为 19.5 <= 20 -> 释放独立保活机 + 落盘告警 + 发 Webhook
        with mock.patch.object(server, "get_running_process", return_value=(None, False)), \
             mock.patch.object(server, "list_active_slot_workers", return_value={}), \
             mock.patch.object(server, "get_cloud_sessions", return_value=cloud_one), \
             mock.patch.object(
                 server,
                 "get_colab_usage",
                 side_effect=[
                     {"known": True, "balance": 19.5, "rate": 1.9},
                     {"known": True, "balance": 19.5, "rate": 1.9},
                 ],
             ), \
             mock.patch.object(server, "stop_session_keepalive") as ka_stop_mock, \
             mock.patch.object(server, "stop_single_instance", return_value={"ok": True}) as inst_stop_mock, \
             mock.patch.object(server, "send_webhook_async") as wh_mock:
            res2 = server.maybe_enforce_cu_guard()

        self.assertEqual(res2["status"], "triggered")
        self.assertEqual(res2["kind"], "min_remaining")
        ka_stop_mock.assert_called_once_with("g4-ninfer")
        inst_stop_mock.assert_called_once_with(session_name="g4-ninfer", endpoint="m-s-demo")
        wh_mock.assert_called_once()

        cu_st = server.get_cu_guard_status(server.load_config(), None, {"known": True, "balance": 19.5})
        self.assertIsNotNone(cu_st["last_trigger"])
        self.assertEqual(cu_st["last_trigger"]["kind"], "min_remaining")

        # HTTP 忽略告警后 last_trigger 消失
        st, _, raw = self.request(
            "POST",
            "/api/action",
            body=json.dumps({"action": "dismiss_cu_guard"}),
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(st, 200)
        self.assertTrue(json.loads(raw.decode("utf-8"))["ok"])
        cu_st_after = server.get_cu_guard_status(server.load_config(), None, {"known": True, "balance": 19.5})
        self.assertIsNone(cu_st_after["last_trigger"])

    def test_cu_guard_max_consumed_triggers_and_recharge_resets_baseline(self):
        """最大消耗 CU 上限命中时触发停机；中途余额增加（充值）自动刷新基线不误判。"""
        server.save_config(server.normalize_config({"maxConsumedCu": 5.0, "minRemainingCu": 0.0}))
        cloud_one = {
            "known": True,
            "items": [{"name": "g4-ninfer", "endpoint": "m-s-demo", "orphaned": False}],
        }

        with mock.patch.object(server, "get_running_process", return_value=(None, False)), \
             mock.patch.object(server, "list_active_slot_workers", return_value={}), \
             mock.patch.object(server, "get_cloud_sessions", return_value=cloud_one), \
             mock.patch.object(server, "stop_session_keepalive"), \
             mock.patch.object(server, "stop_single_instance", return_value={"ok": True}) as stop_mock:
            # 第 1 次：记录起点 100 CU
            with mock.patch.object(server, "get_colab_usage", return_value={"known": True, "balance": 100.0, "rate": 2.0}):
                r1 = server.maybe_enforce_cu_guard()
            self.assertEqual(r1["status"], "ok")
            self.assertEqual(r1["consumed_cu"], 0.0)

            # 第 2 次：中途充值到 150 CU -> 重置基线为 150，不触发
            with mock.patch.object(server, "get_colab_usage", return_value={"known": True, "balance": 150.0, "rate": 2.0}):
                r2 = server.maybe_enforce_cu_guard()
            self.assertEqual(r2["status"], "ok")
            self.assertEqual(r2["consumed_cu"], 0.0)
            stop_mock.assert_not_called()

            # 第 3 次：扩容新增第 2 台机器（活跃槽位集合变化），累计消耗基线不得被清零！
            with mock.patch.object(server, "list_active_slot_workers", return_value={1: 1111, 2: 2222}), \
                 mock.patch.object(server, "get_colab_usage", return_value={"known": True, "balance": 147.0, "rate": 4.0}):
                r_mid = server.maybe_enforce_cu_guard()
            self.assertEqual(r_mid["status"], "ok")
            self.assertEqual(r_mid["consumed_cu"], 3.0)
            stop_mock.assert_not_called()

            # 第 4 次：消耗 5.2 CU 至 144.8 CU -> 二次复查确认触发止损
            with mock.patch.object(
                server,
                "get_colab_usage",
                side_effect=[
                    {"known": True, "balance": 144.8, "rate": 2.0},
                    {"known": True, "balance": 144.8, "rate": 2.0},
                ],
            ):
                r3 = server.maybe_enforce_cu_guard()
            self.assertEqual(r3["status"], "triggered")
            self.assertEqual(r3["kind"], "max_consumed")
            stop_mock.assert_called_once()

    def test_read_cluster_slots_marks_standalone_keepalive_slot_online(self):
        """独立保活态的云端受控机器必须标记 standalone=True 且 state=online，避免前端误渲染「单独申请此台」。"""
        cfg = server.normalize_config({})
        ka = {"process_running": True, "count": 12, "vm_boot_at": 1700000000, "started_at": 1700000100}
        machine_items = [{
            "name": "g4-ninfer",
            "endpoint": "m-s-abc",
            "orphaned": False,
            "hardware": "G4",
            "gpu_slug": "g4",
            "gpu_short": "G4 96G",
            "keepalive": ka,
        }]
        cluster = server.read_cluster_slots(
            pid=None,
            cfg=cfg,
            runtime_meta=None,
            machine_items=machine_items,
            public_health={"known": True, "ok": False, "code": 502},
            keepalive_info=ka,
        )
        self.assertEqual(cluster["online_count"], 1)
        slot1 = cluster["slots"][0]
        self.assertTrue(slot1["standalone"])
        self.assertEqual(slot1["state"], "online")
        self.assertEqual(slot1["session"], "g4-ninfer")
        self.assertEqual(slot1["gpu_short"], "G4 96G")

    def test_read_cluster_slots_filters_deleted_slot_and_cleanup_orphan_files(self):
        """已删机器残留的 slot-2.status.json 不得污染槽位视图与 target_machines，且缩减配置应清理过期文件。"""
        cfg_one = server.normalize_config({
            "machines": [{
                "slot_id": 1,
                "label": "机器 #1",
                "accountId": "default",
                "gpuPool": ["g4", "h100", "a100"],
                "keepaliveOnly": True,
            }],
        })
        (self.private_dir / "slot-1.status.json").write_text(
            json.dumps({"slot_id": 1, "state": "acquiring", "gpu_pool": ["g4", "h100", "a100"], "model_name": "Wan2.2"}),
            encoding="utf-8",
        )
        (self.private_dir / "slot-2.status.json").write_text(
            json.dumps({"slot_id": 2, "state": "stopped", "gpu_pool": ["h100", "a100"], "model_name": "Wan2.2-old"}),
            encoding="utf-8",
        )
        (self.private_dir / "slot-2.plan.json").write_text("{}", encoding="utf-8")
        (self.private_dir / "slot-2.paused").write_text("1", encoding="utf-8")

        with mock.patch.object(server, "list_active_slot_workers", return_value={1: 43210}):
            cluster = server.read_cluster_slots(
                pid=None,
                cfg=cfg_one,
                runtime_meta=None,
                machine_items=[],
                public_health={"known": True, "ok": False, "code": 502},
                keepalive_info={},
            )
            self.assertEqual(cluster["mode"], "independent_slots")
            self.assertEqual(cluster["target_machines"], 1)
            self.assertEqual(cluster["acquiring_count"], 1)
            self.assertEqual([s["slot_id"] for s in cluster["slots"]], [1])

            # 已删槽位残留 quota_cap/circuit_open/blocked 且无存活进程时同样不得污染视图
            (self.private_dir / "slot-2.status.json").write_text(
                json.dumps({"slot_id": 2, "state": "quota_cap", "quota_cap": True, "gpu_pool": ["a100"]}),
                encoding="utf-8",
            )
            cluster_drop_qc = server.read_cluster_slots(
                pid=None,
                cfg=cfg_one,
                runtime_meta=None,
                machine_items=[],
                public_health={"known": True, "ok": False, "code": 502},
                keepalive_info={},
            )
            self.assertEqual(cluster_drop_qc["target_machines"], 1)
            self.assertEqual([s["slot_id"] for s in cluster_drop_qc["slots"]], [1])

            # 配置仍是 2 台时，已停止或 quota_cap 的 slot-2 必须保留且不被误清理
            cfg_two = server.normalize_config({
                "machines": [
                    {"slot_id": 1, "label": "机器 #1", "accountId": "default", "gpuPool": ["g4"], "keepaliveOnly": True},
                    {"slot_id": 2, "label": "机器 #2", "accountId": "acct2", "gpuPool": ["a100"], "keepaliveOnly": True},
                ],
            })
            cluster_two = server.read_cluster_slots(
                pid=None,
                cfg=cfg_two,
                runtime_meta=None,
                machine_items=[],
                public_health={"known": True, "ok": False, "code": 502},
                keepalive_info={},
            )
            self.assertEqual(cluster_two["target_machines"], 2)
            self.assertEqual([s["slot_id"] for s in cluster_two["slots"]], [1, 2])
            self.assertEqual(cluster_two["slots"][1]["state"], "quota_cap")

            # 并发 TOCTOU 保护：若落盘最新配置已扩容为 2 台，即使拿着旧的 1 台快照触发清理也不得误删 slot-2
            server.save_config(cfg_two)
            server._cleanup_orphan_slot_files(cfg_one)
            self.assertTrue((self.private_dir / "slot-2.status.json").is_file())

            # 反例：已移出配置但 worker 进程仍存活的槽位不得被过滤或误删
            server.save_config(cfg_one)
            with mock.patch.object(server, "list_active_slot_workers", return_value={1: 43210, 2: 43212}):
                cluster_alive_unlisted = server.read_cluster_slots(
                    pid=None,
                    cfg=cfg_one,
                    runtime_meta=None,
                    machine_items=[],
                    public_health={"known": True, "ok": False, "code": 502},
                    keepalive_info={},
                )
                self.assertEqual(cluster_alive_unlisted["target_machines"], 2)
                self.assertEqual([s["slot_id"] for s in cluster_alive_unlisted["slots"]], [1, 2])
                server._cleanup_orphan_slot_files(cfg_one)
                self.assertTrue((self.private_dir / "slot-2.status.json").is_file())

            # 跳号单台运行（如仅保留运行中的 slot #2）target_machines 应为 1 而非按 max(slot_id)=2 误判
            cfg_slot2_only = {"machines": [{"slot_id": 2, "label": "机器 #2", "accountId": "acct2", "gpuPool": ["a100"], "keepaliveOnly": True}]}
            with mock.patch.object(server, "list_active_slot_workers", return_value={2: 43211}):
                cluster_s2 = server.read_cluster_slots(
                    pid=None,
                    cfg=cfg_slot2_only,
                    runtime_meta=None,
                    machine_items=[],
                    public_health={"known": True, "ok": False, "code": 502},
                    keepalive_info={},
                )
                self.assertEqual(cluster_s2["target_machines"], 1)
                self.assertEqual([s["slot_id"] for s in cluster_s2["slots"]], [2])

            # 清理已移出配置且无存活进程的 slot-2 残留文件，但绝不误删存活的 slot-1
            server.save_config(cfg_one)
            server._cleanup_orphan_slot_files(cfg_one)
            self.assertTrue((self.private_dir / "slot-1.status.json").is_file())
            self.assertFalse((self.private_dir / "slot-2.status.json").exists())
            self.assertFalse((self.private_dir / "slot-2.plan.json").exists())
            self.assertFalse((self.private_dir / "slot-2.paused").exists())

    def test_http_config_shrink_and_delete_account_cleanup_orphan_slot_files(self):
        """真实接缝：通过 POST /api/config 缩容及 delete_colab_account_safe 删号均可无死锁清理已移除槽位残留文件。"""
        # 1. HTTP POST /api/config 从 2 台缩减为 1 台，自动清理无进程的 slot-2 残留文件
        (self.private_dir / "slot-2.status.json").write_text(json.dumps({"slot_id": 2, "state": "stopped"}), encoding="utf-8")
        (self.private_dir / "slot-2.plan.json").write_text("{}", encoding="utf-8")
        (self.private_dir / "slot-2.paused").write_text("1", encoding="utf-8")
        payload_one = {
            "machines": [{
                "slot_id": 1,
                "label": "机器 #1",
                "accountId": "default",
                "gpuPool": ["g4"],
                "keepaliveOnly": True,
            }],
        }
        with mock.patch.object(server, "list_active_slot_workers", return_value={}):
            st, _, raw = self.request(
                "POST",
                "/api/config",
                body=json.dumps(payload_one),
                headers={"Content-Type": "application/json"},
            )
        self.assertEqual(st, 200)
        data = json.loads(raw.decode("utf-8"))
        self.assertTrue(data["ok"])
        self.assertFalse((self.private_dir / "slot-2.status.json").exists())
        self.assertFalse((self.private_dir / "slot-2.plan.json").exists())
        self.assertFalse((self.private_dir / "slot-2.paused").exists())

        # 2. delete_colab_account_safe 删除绑定机器 #2 的账号时，持 SLOT_OP_LOCK -> _CONFIG_LOCK 无自死锁且同步清理 slot-2 文件
        ok_add, _, acct2 = server.account_pool.add_account(self.private_dir, "第二账号")
        self.assertTrue(ok_add)
        acct2_id = acct2["id"]
        cfg_two = server.normalize_config({
            "machines": [
                {"slot_id": 1, "label": "机器 #1", "accountId": "default", "gpuPool": ["g4"], "keepaliveOnly": True},
                {"slot_id": 2, "label": "机器 #2", "accountId": acct2_id, "gpuPool": ["a100"], "keepaliveOnly": True},
            ],
        })
        server.save_config(cfg_two)
        (self.private_dir / "slot-2.status.json").write_text(json.dumps({"slot_id": 2, "state": "stopped"}), encoding="utf-8")
        with mock.patch.object(server, "list_active_slot_workers", return_value={}), \
             mock.patch.object(server, "get_accounts_overview", return_value=[]):
            del_res = server.delete_colab_account_safe(acct2_id)
        self.assertTrue(del_res["ok"])
        self.assertFalse((self.private_dir / "slot-2.status.json").exists())

    def test_frontend_orb_title_and_nodes_filter_stale_and_idle_slots(self):
        """Node 沙盒实测灵动岛：过滤残留已删槽位，且按实际抢卡数展示标题（不把 1 抢 + 1 待命误报为同时申请 2 台）。"""
        proc = subprocess.run(
            ["node", "-e", _FRONTEND_ORB_SLOTS_JS, str(ROOT / "web" / "index.html")],
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        res = json.loads(proc.stdout.strip().splitlines()[-1])
        # 场景 1：仅配置 1 台，即便后端混入残留 stopped slot #2，也应按单台排队显示且不渲染 0 / 2 在线
        self.assertEqual(res["singleWithStaleOpen"], "正在排队抢占目标显卡…")
        self.assertEqual(res["singleWithStaleCompact"], "排队抢卡中")
        self.assertFalse(res["singleWithStaleShowNodes"])
        self.assertEqual(res["singleWithStaleNodesHtml"], "")
        # 场景 2：配置 2 台但仅启动 1 台（另一台待命），标题应为单台排队而非“正在同时申请 2 台”
        self.assertEqual(res["twoConfiguredOneAcqOpen"], "正在排队抢占目标显卡…")
        self.assertEqual(res["twoConfiguredOneAcqCompact"], "排队抢卡中")
        self.assertTrue(res["twoConfiguredOneAcqShowNodes"])
        self.assertIn("0 / 2 在线", res["twoConfiguredOneAcqNodesHtml"])
        # 场景 3：2 台同时抢卡时才显示并发 2 台文案
        self.assertEqual(res["twoAcqOpen"], "正在同时申请 2 台不同机器…")
        self.assertEqual(res["twoAcqCompact"], "并发抢卡 · 2 台")
        # 场景 4：1 台抢卡 + 1 台已暂停，标题按 1 台排队而非同时申请 2 台，且节点行显示「已暂停」
        self.assertEqual(res["oneAcqOnePausedOpen"], "正在排队抢占目标显卡…")
        self.assertEqual(res["oneAcqOnePausedCompact"], "排队抢卡中")
        self.assertIn("已暂停", res["oneAcqOnePausedNodesHtml"])
        # 场景 5：2 台均已暂停，标题明确提示暂停而非抢卡中
        self.assertEqual(res["twoPausedOpen"], "已暂停 2 台机器排队")
        self.assertEqual(res["twoPausedCompact"], "已暂停 · 2 台")
        # 场景 6：熔断/受阻节点行显示准确状态标签
        self.assertIn("熔断暂停", res["stalledNodesHtml"])
        self.assertIn("前置受阻", res["stalledNodesHtml"])
        self.assertEqual(res["stalledOpen"], "目标机器抢卡受阻或已熔断 · 需排查")
        # 场景 7：刚点击暂停但 worker 尚未切换 state（state="acquiring", paused=true）时立刻排除出抢卡计数并显示「已暂停」
        self.assertEqual(res["pausedFlagTransitionOpen"], "正在排队抢占目标显卡…")
        self.assertEqual(res["pausedFlagTransitionCompact"], "排队抢卡中")
        self.assertIn("已暂停", res["pausedFlagTransitionNodesHtml"])
        # 场景 8：配置 2 台但 #2 从未启动（无 status 文件）时，节点明细自动补齐 #2 待命行与 0 / 2 在线一致
        self.assertIn("0 / 2 在线", res["unstartedPlannedNodesHtml"])
        self.assertIn("#1", res["unstartedPlannedNodesHtml"])
        self.assertIn("#2", res["unstartedPlannedNodesHtml"])
        self.assertIn("Qwen3-32B", res["unstartedPlannedNodesHtml"])
        self.assertIn("待命", res["unstartedPlannedNodesHtml"])

    def test_frontend_standalone_slot_capsule_auto_expand_and_drag_clamp(self):
        """Node 沙盒实测前端逻辑：#1 独立保活占用识别、胶囊倒计时自动展开、拖拽视口夹紧与 CU 策略摘要。"""
        proc = subprocess.run(
            ["node", "-e", _FRONTEND_SANDBOX_JS, str(ROOT / "web" / "index.html")],
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        res = json.loads(proc.stdout.strip().splitlines()[-1])
        self.assertTrue(res["standaloneActive"])
        self.assertFalse(res["idleActive"])
        self.assertTrue(res["armed"])
        self.assertTrue(res["expandedAfterTick"])
        self.assertLessEqual(res["clampedOut"]["x"], 1280 - 320 - 10)
        self.assertGreaterEqual(res["clampedOut"]["y"], 58)
        self.assertIn("120", res["savedPosRaw"])
        self.assertIsNone(res["clearedPosRaw"])
        self.assertIn("限耗 10 CU", res["stopTxt"])
        self.assertIn("保底 5 CU", res["stopTxt"])

    def test_update_modal_uses_valid_tokens_and_dialog_structure(self):
        """防回归守卫：版本更新弹窗必须使用统一 modal-dialog/modal-header 类与项目设计令牌，禁止未定义 --panel。"""
        html = (ROOT / "web" / "index.html").read_text(encoding="utf-8")
        self.assertNotIn('class="modal-panel"', html)
        self.assertNotIn('class="modal-head"', html)
        self.assertNotIn("var(--panel)", html)
        self.assertNotIn("var(--panel-2", html)
        self.assertNotIn("var(--mono)", html)
        self.assertIn('id="updateModal"', html)
        self.assertIn("function formatReleaseNotesHtml", html)

    def test_run_inference_selftest_video_image_and_nginx_401(self):
        """真实 HTTP 接缝实测：视频模型用 multipart/form-data 入队+轮询、生图模型走 /v1/images/generations、Nginx HTML 401 精准识别。"""
        import http.server
        import threading

        mode_state = {"mode": "video", "hits": []}

        class _SelftestBackend(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return

            def do_GET(self):
                mode_state["hits"].append(("GET", self.path, self.headers.get("Content-Type") or ""))
                if mode_state["mode"] == "nginx_401":
                    html_401 = b"<html>\n<head><title>401 Authorization Required</title></head>\n<body>\n<center><h1>401 Authorization Required</h1></center>\n<hr><center>nginx</center>\n</body>\n</html>"
                    self.send_response(401)
                    self.send_header("Content-Type", "text/html")
                    self.send_header("Content-Length", str(len(html_401)))
                    self.end_headers()
                    self.wfile.write(html_401)
                    return
                if self.path == "/v1/models":
                    if mode_state["mode"] == "video":
                        data = [{"id": "wan2-2-ti2v-5b-diffusers", "object": "model", "owned_by": "vllm"}]
                    elif mode_state["mode"] == "image":
                        data = [{"id": "flux-1-schnell", "object": "model", "x_modality": "image", "x_engine": "sd.cpp"}]
                    else:
                        data = [{"id": "qwen3-8b", "object": "model", "x_modality": "text"}]
                    raw = json.dumps({"object": "list", "data": data}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                    return
                if self.path == "/v1/videos/video_gen_selftest_01":
                    raw = json.dumps({"id": "video_gen_selftest_01", "status": "in_progress"}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                    return
                self.send_response(404)
                self.end_headers()

            def do_POST(self):
                cl = int(self.headers.get("Content-Length") or "0")
                raw_body = self.rfile.read(cl) if cl else b""
                ct = self.headers.get("Content-Type") or ""
                mode_state["hits"].append(("POST", self.path, ct, raw_body))
                if self.path == "/v1/videos":
                    # 严格模拟 vLLM-Omni：仅接受 multipart/form-data 且必须含 prompt
                    if "multipart/form-data" not in ct.lower() or b'name="prompt"' not in raw_body:
                        err = json.dumps({"error": {"message": "body.prompt Field required"}}).encode("utf-8")
                        self.send_response(400)
                        self.send_header("Content-Type", "application/json")
                        self.send_header("Content-Length", str(len(err)))
                        self.end_headers()
                        self.wfile.write(err)
                        return
                    raw = json.dumps({"id": "video_gen_selftest_01", "status": "queued"}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                    return
                if self.path == "/v1/images/generations":
                    raw = json.dumps({"created": 1, "data": [{"b64_json": "AAAA"}]}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                    return
                if self.path == "/v1/chat/completions":
                    raw = json.dumps({"choices": [{"message": {"content": "OK"}}]}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                    return
                self.send_response(404)
                self.end_headers()

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _SelftestBackend)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            # 写入隔离环境下的测试 API_TOKEN 与完整合法视频模型配置
            cred_dir = self.private_dir / "credentials"
            cred_dir.mkdir(parents=True, exist_ok=True)
            (cred_dir / "ninfer.env").write_text("API_TOKEN=test-selftest-token\n", encoding="utf-8")
            cfg = server.load_config()
            cfg["selectedModel"] = {
                "source": "huggingface",
                "repo": "Wan-AI/Wan2.2-TI2V-5B-Diffusers",
                "name": "Wan2.2-TI2V-5B-Diffusers",
                "model_id": "wan2-2-ti2v-5b-diffusers",
                "format": "diffusers",
                "modality": "video",
                "engine": "vllm-omni",
                "size_bytes": 12 * (1024 ** 3),
                "assets": [
                    {
                        "role": "diffusers_repo",
                        "name": "wan2-2-ti2v-5b-diffusers.diffusers",
                        "repo": "Wan-AI/Wan2.2-TI2V-5B-Diffusers",
                        "size": 12 * (1024 ** 3),
                    }
                ],
            }
            server.save_config(cfg)

            orig_ep = server.resolve_endpoint_info
            orig_routes = server.build_gateway_routes
            try:
                server.resolve_endpoint_info = lambda *a, **kw: {"base_url": f"http://127.0.0.1:{port}"}
                server.build_gateway_routes = lambda: []

                # 1) 视频模型：/v1/models 不含 x_modality 时自动从 cfg 识别为 video，发 multipart /v1/videos + 轮询 GET /v1/videos/{id}
                mode_state["mode"] = "video"
                res_v = server.run_inference_selftest("wan2-2-ti2v-5b-diffusers")
                self.assertTrue(res_v["ok"], res_v)
                self.assertEqual(res_v["modality"], "video")
                self.assertEqual(res_v["video_id"], "video_gen_selftest_01")
                self.assertIn("in_progress", res_v["reply"])
                post_hits = [h for h in mode_state["hits"] if h[0] == "POST" and h[1] == "/v1/videos"]
                self.assertEqual(len(post_hits), 1)
                self.assertIn("multipart/form-data; boundary=", post_hits[0][2])
                self.assertIn(b'name="num_frames"\r\n\r\n1\r\n', post_hits[0][3])

                # 2) 图片模型：按 /v1/models 元数据识别为 image，走 /v1/images/generations
                mode_state["mode"] = "image"
                res_i = server.run_inference_selftest("flux-1-schnell")
                self.assertTrue(res_i["ok"], res_i)
                self.assertEqual(res_i["modality"], "image")
                self.assertIn("1 张测试图片", res_i["reply"])

                # 3) Nginx 原生 HTML 401：明确指出被上游 Nginx 拦截并给出 reload 排查指引
                mode_state["mode"] = "nginx_401"
                res_401 = server.run_inference_selftest("wan2-2-ti2v-5b-diffusers")
                self.assertFalse(res_401["ok"])
                self.assertIn("Nginx", res_401["msg"])
                self.assertIn("reload", res_401["msg"])
            finally:
                server.resolve_endpoint_info = orig_ep
                server.build_gateway_routes = orig_routes
        finally:
            srv.shutdown()
            srv.server_close()

    def test_frontend_video_selftest_curl_multipart_and_model_select_sync(self):
        """Node 沙盒真执行：视频调用示例必须为 multipart/form-data（含 num_frames），且切换多机下拉框实时联动。"""
        proc = subprocess.run(
            ["node", "-e", _FRONTEND_SELFTEST_CURL_SANDBOX_JS, str(ROOT / "web" / "index.html")],
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        res = json.loads(proc.stdout.strip().splitlines()[-1])
        # 视频模型：必须是 curl -F（multipart/form-data），禁止 Content-Type: application/json，且含帧数示例参数
        self.assertIn('-F "model=wan2-2-ti2v-5b-diffusers"', res["videoCode"])
        self.assertIn('-F "prompt=', res["videoCode"])
        self.assertIn('-F "num_frames=33"', res["videoCode"])
        self.assertIn('-F "fps=16"', res["videoCode"])
        self.assertNotIn("Content-Type: application/json", res["videoCode"])
        self.assertIn("multipart/form-data", res["videoTitle"])
        self.assertIn("视频", res["videoBtn"])
        # 切换下拉框到文本模型后自动联动回 /v1/chat/completions
        self.assertIn("/v1/chat/completions", res["textCode"])
        self.assertIn("Content-Type: application/json", res["textCode"])
        self.assertIn("测试对话", res["textBtn"])
        # 切换下拉框到图片模型后自动联动为 /v1/images/generations
        self.assertIn("/v1/images/generations", res["imageCode"])
        self.assertIn("生图测试", res["imageBtn"])
        # 老格式 slot 缺失 modality 时不得提前短路成 text，应回退命中 draftMachines 中的 video
        self.assertIn('-F "model=wan2-2-fallback"', res["fallbackVideoCode"])
        self.assertNotIn("Content-Type: application/json", res["fallbackVideoCode"])

    def test_independent_slots_status_isolates_stale_runtime_meta_and_fills_session(self):
        """后端真 HTTP 接缝回归：独立单槽部署/上线时严格隔离旧单机 runtime.meta 历史时长与冻结 CU，并回填活跃槽位 session。"""
        now = int(time.time())
        stale_start = now - 86400
        # 构造昨天旧单机遗留的 12小时50分 (46214s) + MAX_USAGE_SECONDS=7200 + 11.80 CU 冻结记录 + 旧熔断状态
        (self.private_dir / "daily-window.meta").write_text(
            f"RUN_STARTED_AT={stale_start}\n"
            f"RUN_STOPPED_AT={stale_start + 46214}\n"
            f"ONLINE_SINCE={stale_start}\n"
            "MAX_USAGE_SECONDS=7200\n"
            "ACCUMULATED_USAGE_SECONDS=0\n"
            "START_BALANCE=1632.50\n"
            "LAST_RATE=2.70\n"
            "FINAL_CONSUMED_CU=11.80\n",
            encoding="utf-8",
        )
        (self.private_dir / "daily-window.status").write_text(
            "STOPPED 2026-12-29 20:00:00 连续抢卡失败触发熔断\n",
            encoding="utf-8",
        )
        # 独立槽位 #1 的冻结计划带限时 5400s（90 分钟）
        (self.private_dir / "slot-1.plan.json").write_text(
            json.dumps({"slot_id": 1, "max_usage_seconds": 5400}),
            encoding="utf-8",
        )
        # 场景 1：独立槽位 #1 刚抢到 L4 正在部署（已载入 700 秒），且 cloud 列表尚未扫出新实例
        slot_path = self.private_dir / "slot-1.status.json"
        slot_path.write_text(
            json.dumps({
                "slot_id": 1,
                "state": "deploying",
                "session": "l4-ninfer",
                "gpu": "l4",
                "gpu_short": "L4 24G",
                "round": 1,
                "acquire_started_at": now - 760,
                "acquired_at": now - 700,
                "online_since": 0,
                "deploy_substage": "正在拉起推理引擎与守护",
            }),
            encoding="utf-8",
        )
        fake_probes = {
            "cloud": {"known": True, "items": [], "names": [], "checked_at": now, "error": ""},
            "usage": {"known": True, "balance": 1620.7, "rate": 2.7, "checked_at": now, "error": ""},
            "public_health": {"known": True, "ok": False, "code": 502, "checked_at": now},
            "vps_tunnel": {"known": True, "ok": True, "latency_ms": 3.2, "checked_at": now},
        }
        with (
            mock.patch.object(server, "get_running_process", return_value=(None, False)),
            mock.patch.object(server, "list_active_slot_workers", return_value={1: 43210}),
            mock.patch.object(server, "fetch_status_probes", return_value=fake_probes),
            mock.patch.object(server, "_get_drive_scan", return_value={"available": True, "files": [], "quota": {"known": False}}),
            mock.patch.object(server, "get_accounts_overview", return_value=[]),
            mock.patch.object(server, "get_external_runtime", return_value={"available": False, "active": False}),
            mock.patch.object(server, "get_gateway_status", return_value={"running": False, "online_slots": 0}),
            mock.patch.object(server, "maybe_dispatch_notifications", return_value=None),
        ):
            st, _, raw = self.request("GET", "/api/status")
            self.assertEqual(st, 200)
            body = json.loads(raw.decode("utf-8"))
            self.assertTrue(body["running"])
            self.assertEqual(body["pos"], 3)
            # 绝不串显旧单机的 46214s（12:50:14）、旧 7200s 上限、旧熔断告警和 11.80 CU，且准确返回槽位计划 5400s 与 session
            self.assertEqual(body["runtime_meta"]["used_seconds"], 0)
            self.assertEqual(body["runtime_meta"]["max_usage_seconds"], 5400)
            self.assertIsNone(body["runtime_meta"]["active_policy"])
            self.assertIsNone(body["runtime_meta"]["final_consumed_cu"])
            self.assertFalse(body["acquire_alert"]["circuit_open"])
            self.assertEqual(body["session"], "l4-ninfer")
            self.assertEqual(body["deploy_substage"], "正在拉起推理引擎与守护")
            self.assertNotEqual(body["round_usage"].get("source"), "frozen")
            self.assertLess(float(body["round_usage"].get("consumed_cu") or 0), 2.0)

            # 场景 2：槽位 #1 正式上线 125 秒后，used_seconds 精准反映当前上线时长而非旧单机 46214s
            slot_path.write_text(
                json.dumps({
                    "slot_id": 1,
                    "state": "online",
                    "session": "l4-ninfer",
                    "gpu": "l4",
                    "gpu_short": "L4 24G",
                    "round": 1,
                    "acquire_started_at": now - 900,
                    "acquired_at": now - 825,
                    "online_since": now - 125,
                }),
                encoding="utf-8",
            )
            st2, _, raw2 = self.request("GET", "/api/status")
            self.assertEqual(st2, 200)
            body2 = json.loads(raw2.decode("utf-8"))
            self.assertEqual(body2["pos"], 5)
            self.assertGreaterEqual(body2["runtime_meta"]["used_seconds"], 124)
            self.assertLessEqual(body2["runtime_meta"]["used_seconds"], 135)
            # 磁盘上旧单机的 FINAL_CONSUMED_CU 保持未被污染
            disk_meta = server.read_env_kv(self.private_dir / "daily-window.meta")
            self.assertEqual(disk_meta.get("FINAL_CONSUMED_CU"), "11.80")

    def test_frontend_capsule_toggle_drift_isolation_and_primary_clock_display(self):
        """Node 沙盒真执行回归：胶囊开关同步、待命关即隐藏、展开缩回防漂移、独立槽位时钟隔离与移动端拖拽样式守卫。"""
        html = (ROOT / "web" / "index.html").read_text(encoding="utf-8")
        # 移动端拖拽 CSS 守卫：禁止未排除 :not(.is-dragged) 的规则覆盖拖拽外层，收起态保持 56px 圆形小圆点
        self.assertIn(".orb-backdrop:not(.open):not(.is-dragged) {", html)
        self.assertIn(".orb-backdrop.open:not(.is-dragged) {", html)
        self.assertRegex(
            html,
            r"\.orb-backdrop\.is-dragged:not\(\.open\)\s+\.status-orb\s*\{[^}]*width:\s*56px;[^}]*min-width:\s*56px;[^}]*max-width:\s*56px;",
        )
        self.assertIn("lostpointercapture", html)

        # 冗余按钮清理与死 CSS 反向守卫：确保已删 DOM ID 与废弃样式零残留
        for stale_token in (
            'id="btnOpenStatusOrb"',
            'id="btnMobileMenuOrb"',
            ".btn-orb-top",
            ".top-icon-btn",
            ".top-icon-label",
            ".hero-actions",
        ):
            self.assertNotIn(stale_token, html, f"web/index.html 仍残留已废弃标识/样式: {stale_token}")
        self.assertIn('id="orbToggleState"', html)
        self.assertRegex(html, r'getElementById\("btnTopStatusOrb"\)\.onclick\s*=\s*\(\)\s*=>\s*\{\s*closeTopMoreMenu\(\);')

        proc = subprocess.run(
            ["node", "-e", _FRONTEND_CAPSULE_AND_CLOCK_JS, str(ROOT / "web" / "index.html")],
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        res = json.loads(proc.stdout.strip().splitlines()[-1])

        # 1) 待命预览态：点开同步「收起灵动岛」，关闭后直接取消 pin 并卸载、不再触发自动展开
        self.assertEqual(res["idleOpenTopTxt"], "收起灵动岛")
        self.assertFalse(res["idleAfterCloseMounted"])
        self.assertFalse(res["idleAfterClosePinned"])
        self.assertEqual(res["idleAfterCloseTopTxt"], "灵动岛")
        self.assertFalse(res["idleAutoReopened"])

        # 2) 有活跃机器态：关闭胶囊立即同步顶栏按钮为「灵动岛 ●」
        self.assertEqual(res["activeAfterCloseTopTxt"], "灵动岛 ●")

        # 3) 防漂移：右下角 (770, 730) 展开后临时夹紧到 y=352，但锚点保留，缩回精准回到 y=730
        self.assertEqual(res["openRenderedTop"], "352px")
        self.assertEqual(res["openAnchorY"], 730)
        self.assertEqual(res["collapsedRestoredTop"], "730px")

        # 4) 独立槽位部署态：旧残留 46214s 不串入；getLiveUsedSeconds()=0，顶部与胶囊显示真实已载入时长 (~11分40秒)
        self.assertEqual(res["indepDeployUsedSec"], 0)
        self.assertIn("已抢到 · 载入 11分", res["indepDeployPill"])
        self.assertTrue(res["indepDeployOrbClock"].startswith("00:11:"))
        self.assertNotIn("12:50", res["indepDeployOrbClock"])

        # 5) 独立槽位上线态：顶部与胶囊切回真实在线时长 (~1分35秒)
        self.assertGreaterEqual(res["indepOnlineUsedSec"], 94)
        self.assertLessEqual(res["indepOnlineUsedSec"], 100)
        self.assertIn("在线 1分", res["indepOnlinePill"])
        self.assertTrue(res["indepOnlineOrbClock"].startswith("00:01:"))

        # 6) 顶部指挥条真实串联 computeFleetReadiness -> computeCommandState 区分「部署中」与「抢卡中」
        self.assertIn("1 台部署中", res["deployingHeadline"])
        self.assertNotIn("1 台抢卡中", res["deployingHeadline"])
        # 7) 活跃态停机结束后 orbPinned 归零，不诈尸弹回待命预览态
        self.assertFalse(res["afterStopMounted"])
        self.assertFalse(res["afterStopPinned"])

        # 8) 灵动岛收纳进更多菜单后：点击自动关菜单并重置 aria-expanded，状态胶囊同步，关闭焦点回退到 #btnTopMore
        self.assertFalse(res["menuOpenAfterOrbClick"])
        self.assertEqual(res["topMoreAriaAfterOrbClick"], "false")
        self.assertEqual(res["orbStateOpen"], "已展开")
        self.assertEqual(res["orbStateIdle"], "待命")
        self.assertEqual(res["orbStateActive"], "活跃")
        self.assertEqual(res["focusAfterCloseMenuClosed"], "btnTopMore")


_FRONTEND_SELFTEST_CURL_SANDBOX_JS = r"""
const fs = require("fs");
const vm = require("vm");
const html = fs.readFileSync(process.argv[1], "utf8");
const scripts = [...html.matchAll(/<script[^>]*>([\s\S]*?)<\/script>/g)].map(m => m[1]);

const elems = new Map();
function makeEl(id) {
  if (elems.has(id)) return elems.get(id);
  const el = {
    id,
    textContent: "",
    innerHTML: "",
    value: "",
    style: {},
    dataset: {},
    onchange: null,
    classList: { add: () => {}, remove: () => {}, toggle: () => {}, contains: () => false },
    setAttribute: () => {},
    getAttribute: () => "",
    addEventListener: () => {},
    querySelectorAll: () => [],
    querySelector: () => null,
  };
  elems.set(id, el);
  return el;
}

const sandbox = {
  console,
  Math,
  Date,
  JSON,
  Set,
  Map,
  Array,
  Object,
  Number,
  String,
  Boolean,
  RegExp,
  Promise,
  setTimeout: () => 1,
  clearTimeout: () => {},
  setInterval: () => 1,
  clearInterval: () => {},
  requestAnimationFrame: fn => fn(),
  localStorage: { getItem: () => null, setItem: () => {}, removeItem: () => {} },
  navigator: { clipboard: { writeText: async () => {} } },
  window: {
    location: { protocol: "https:", hostname: "llm.example.test", origin: "https://llm.example.test" },
    innerWidth: 1280,
    innerHeight: 800,
    addEventListener: () => {},
  },
  document: {
    getElementById: id => makeEl(id),
    querySelector: () => null,
    querySelectorAll: () => [],
    addEventListener: () => {},
    documentElement: { setAttribute: () => {}, dataset: {} },
    body: { classList: { add: () => {}, remove: () => {}, toggle: () => {}, contains: () => false }, dataset: {} },
  },
};
sandbox.globalThis = sandbox;
vm.createContext(sandbox);
for (const code of scripts) vm.runInContext(code, sandbox);

const App = vm.runInContext("App", sandbox);
App.endpoint = { base_url: "https://llm.example.test", local_port: 18080, model_id: "wan2-2-ti2v-5b-diffusers" };
App.draftModel = { model_id: "qwen3-32b", modality: "text" };
App.cluster = {
  slots: [
    { slot_id: 1, state: "online", label: "机器 #1", model_id: "wan2-2-ti2v-5b-diffusers", modality: "video", engine: "vllm-omni" },
    { slot_id: 2, state: "online", label: "机器 #2", model_id: "qwen3-32b", modality: "text", engine: "llama.cpp" },
    { slot_id: 3, state: "online", label: "机器 #3", model_id: "flux-1-schnell", modality: "image", engine: "sd.cpp" },
  ],
};

sandbox.populateSelftestModelSelect();
const sel = makeEl("selftestModelSelect");
sel.value = "wan2-2-ti2v-5b-diffusers";
sel.onchange();
const videoCode = makeEl("selftestCurlCode").textContent;
const videoTitle = makeEl("selftestCurlTitle").textContent;
const videoBtn = makeEl("btnRunSelftest").textContent;

sel.value = "qwen3-32b";
sel.onchange();
const textCode = makeEl("selftestCurlCode").textContent;
const textBtn = makeEl("btnRunSelftest").textContent;

sel.value = "flux-1-schnell";
sel.onchange();
const imageCode = makeEl("selftestCurlCode").textContent;
const imageBtn = makeEl("btnRunSelftest").textContent;

// 兼容老状态：slot 缺失 modality 时自动回退到 draftMachines 中正确的 video 模态
App.cluster.slots.push({ slot_id: 4, state: "online", label: "机器 #4", model_id: "wan2-2-fallback" });
App.draftMachines = [{ slot_id: 4, selectedModel: { model_id: "wan2-2-fallback", modality: "video", engine: "vllm-omni" } }];
sandbox.populateSelftestModelSelect();
sel.value = "wan2-2-fallback";
sel.onchange();
const fallbackVideoCode = makeEl("selftestCurlCode").textContent;

console.log(JSON.stringify({ videoCode, videoTitle, videoBtn, textCode, textBtn, imageCode, imageBtn, fallbackVideoCode }));
"""


_FRONTEND_SANDBOX_JS = r"""
const fs = require("fs");
const vm = require("vm");
const html = fs.readFileSync(process.argv[1], "utf8");
const scripts = [...html.matchAll(/<script[^>]*>([\s\S]*?)<\/script>/g)].map(m => m[1]);

const elems = new Map();
function makeEl(id) {
  if (elems.has(id)) return elems.get(id);
  const classes = new Set();
  const el = {
    id,
    textContent: "",
    innerHTML: "",
    value: "",
    options: [],
    checked: false,
    disabled: false,
    title: "",
    style: {},
    dataset: {},
    classList: {
      add: (...c) => c.forEach(x => classes.add(x)),
      remove: (...c) => c.forEach(x => classes.delete(x)),
      toggle: (c, f) => (f === undefined ? (classes.has(c) ? classes.delete(c) : classes.add(c)) : (f ? classes.add(c) : classes.delete(c))),
      contains: c => classes.has(c),
    },
    setAttribute: () => {},
    getAttribute: () => "",
    addEventListener: () => {},
    querySelectorAll: () => [],
    querySelector: () => null,
    getBoundingClientRect: () => ({ width: 320, height: 50, left: 0, top: 0 }),
    focus: () => {},
    contains: () => false,
  };
  elems.set(id, el);
  return el;
}

const storage = new Map();
const sandbox = {
  console,
  Math,
  Number,
  String,
  Boolean,
  Array,
  Object,
  Date,
  JSON,
  Set,
  Map,
  RegExp,
  Promise,
  URLSearchParams,
  setTimeout: () => 1,
  clearTimeout: () => {},
  setInterval: () => 1,
  clearInterval: () => {},
  requestAnimationFrame: fn => fn(),
  localStorage: {
    getItem: k => (storage.has(k) ? storage.get(k) : null),
    setItem: (k, v) => storage.set(k, String(v)),
    removeItem: k => storage.delete(k),
  },
  sessionStorage: { getItem: () => "", setItem: () => {} },
  window: {
    location: { hostname: "127.0.0.1", protocol: "http:", port: "18888", host: "127.0.0.1:18888" },
    innerWidth: 1280,
    innerHeight: 800,
    matchMedia: () => ({ matches: false, addEventListener: () => {} }),
    addEventListener: () => {},
  },
  document: {
    title: "Colab",
    hidden: false,
    cookie: "",
    activeElement: null,
    documentElement: { setAttribute: () => {}, getAttribute: () => "auto", removeAttribute: () => {}, offsetHeight: 0 },
    body: { classList: makeEl("body").classList },
    getElementById: id => makeEl(id),
    querySelector: () => null,
    querySelectorAll: () => [],
    addEventListener: () => {},
  },
  navigator: {},
};
sandbox.globalThis = sandbox;
vm.createContext(sandbox);
vm.runInContext(scripts[1], sandbox);

// 1. 独立保活占用识别
const App = vm.runInContext("App", sandbox);
App.online = true;
App.running = false;
App.stopping = false;
App.hasMachine = true;
App.managedMachineNames = ["g4-ninfer"];
App.machineItems = [{ name: "g4-ninfer", orphaned: false, gpu_slug: "g4", gpu_short: "G4 96G" }];
App.keepalive = { process_running: true, count: 15, mode_code: "dual" };
App.publicHealth = { known: true, ok: false, code: 502 };
const standaloneSlot = { slot_id: 1, state: "online", standalone: true, session: "g4-ninfer", running: false };
const idleSlot = { slot_id: 1, state: "stopped", standalone: false, session: "", running: false };
const standaloneActive = sandbox.isLiveSlotActive(standaloneSlot);
const idleActive = sandbox.isLiveSlotActive(idleSlot);

// 2. 灵动胶囊在独立保活态下未手动点开也能按时自动展开
App.orbOpen = false;
App.orbReopenSec = 30;
App.orbDismissedAt = 0;
sandbox.syncStatusOrbLifecycle();
const armedAt = App.orbDismissedAt;
// 模拟过去 31 秒，1s tick 触发自动展开
App.orbDismissedAt = Date.now() - 31000;
sandbox.checkOrbAutoExpandTick();
const expandedAfterTick = App.orbOpen;

// 3. 拖拽视口夹紧与复位
const clampedOut = sandbox.clampOrbPositionValues(9999, -50);
sandbox.applyOrbCustomPosition({ x: 120, y: 200 }, true);
const savedPosRaw = storage.get("colab_console_orb_pos");
sandbox.resetOrbCustomPosition(false);
const clearedPosRaw = storage.get("colab_console_orb_pos") || null;

// 4. stopPolicyText 包含 CU 止损摘要
const stopTxt = sandbox.stopPolicyText({
  stopMode: "at", stopDay: "today", stopHour: "22", stopMinute: "30",
  maxConsumedCu: 10, minRemainingCu: 5,
});

console.log(JSON.stringify({
  standaloneActive,
  idleActive,
  armed: armedAt > 0,
  expandedAfterTick,
  clampedOut,
  savedPosRaw,
  clearedPosRaw,
  stopTxt,
}));
"""


_FRONTEND_ORB_SLOTS_JS = r"""
const fs = require("fs");
const vm = require("vm");
const html = fs.readFileSync(process.argv[1], "utf8");
const scripts = [...html.matchAll(/<script[^>]*>([\s\S]*?)<\/script>/g)].map(m => m[1]);

const elems = new Map();
function makeEl(id) {
  if (elems.has(id)) return elems.get(id);
  const classes = new Set();
  const el = {
    id,
    textContent: "",
    innerHTML: "",
    value: "",
    options: [],
    checked: false,
    disabled: false,
    title: "",
    style: {},
    dataset: {},
    classList: {
      add: (...c) => c.forEach(x => classes.add(x)),
      remove: (...c) => c.forEach(x => classes.delete(x)),
      toggle: (c, f) => (f === undefined ? (classes.has(c) ? classes.delete(c) : classes.add(c)) : (f ? classes.add(c) : classes.delete(c))),
      contains: c => classes.has(c),
    },
    setAttribute: () => {},
    getAttribute: () => "",
    addEventListener: () => {},
    querySelectorAll: () => [],
    querySelector: () => null,
    getBoundingClientRect: () => ({ width: 320, height: 50, left: 0, top: 0 }),
    focus: () => {},
    contains: () => false,
  };
  elems.set(id, el);
  return el;
}

const sandbox = {
  console,
  Math,
  Number,
  String,
  Boolean,
  Array,
  Object,
  Date,
  JSON,
  Set,
  Map,
  RegExp,
  Promise,
  URLSearchParams,
  setTimeout: () => 1,
  clearTimeout: () => {},
  setInterval: () => 1,
  clearInterval: () => {},
  requestAnimationFrame: fn => fn(),
  localStorage: { getItem: () => null, setItem: () => {}, removeItem: () => {} },
  sessionStorage: { getItem: () => "", setItem: () => {} },
  window: {
    location: { hostname: "127.0.0.1", protocol: "http:", port: "18888", host: "127.0.0.1:18888" },
    innerWidth: 1280,
    innerHeight: 800,
    matchMedia: () => ({ matches: false, addEventListener: () => {} }),
    addEventListener: () => {},
  },
  document: {
    title: "Colab",
    hidden: false,
    cookie: "",
    activeElement: null,
    documentElement: { setAttribute: () => {}, getAttribute: () => "auto", removeAttribute: () => {}, offsetHeight: 0 },
    body: { classList: makeEl("body").classList },
    getElementById: id => makeEl(id),
    querySelector: () => null,
    querySelectorAll: () => [],
    addEventListener: () => {},
  },
  navigator: {},
};
sandbox.globalThis = sandbox;
vm.createContext(sandbox);
vm.runInContext(scripts[1], sandbox);

const App = vm.runInContext("App", sandbox);
App.online = true;
App.running = true;
App.acquiring = true;
App.stopping = false;
App.hasMachine = false;
App.hasOrphan = false;
App.machineItems = [];
App.activeMachineItems = [];
App.managedMachineNames = [];
App.orphanItems = [];
App.publicHealth = { known: true, ok: false, code: 502 };
App.keepalive = { process_running: false, count: 0 };
App.endpoint = { base_url: "https://llm.example.com", model_id: "wan", access_mode: "vps_frp" };

const titleEl = makeEl("orbMainTitle");
const nodesEl = makeEl("orbNodesRow");

// 场景 1：仅配置 1 台，后端仍残留已删的 stopped slot #2
App.draftMachines = [{ slot_id: 1, label: "机器 #1", accountId: "default", gpuPool: ["g4", "h100", "a100"] }];
App.cluster = {
  mode: "independent_slots",
  target_machines: 2,
  online_count: 0,
  acquiring_count: 1,
  slots: [
    { slot_id: 1, state: "acquiring", running: true, gpu_pool: ["g4", "h100", "a100"], model_name: "Wan2.2", acquire_started_at: Math.floor(Date.now() / 1000) - 53 },
    { slot_id: 2, state: "stopped", running: false, gpu_pool: ["h100", "a100"], model_name: "Wan2.2" },
  ],
};
App.orbOpen = true;
sandbox.updateStatusOrbContent();
const singleWithStaleOpen = titleEl.textContent;
const singleWithStaleShowNodes = nodesEl.classList.contains("show");
const singleWithStaleNodesHtml = nodesEl.innerHTML;
App.orbOpen = false;
sandbox.updateStatusOrbContent();
const singleWithStaleCompact = titleEl.textContent;

// 场景 2：配置 2 台，仅启动 1 台抢卡（第 2 台待命）
App.draftMachines = [
  { slot_id: 1, label: "机器 #1", accountId: "default", gpuPool: ["g4"] },
  { slot_id: 2, label: "机器 #2", accountId: "acct2", gpuPool: ["a100"] },
];
App.cluster = {
  mode: "independent_slots",
  target_machines: 2,
  online_count: 0,
  acquiring_count: 1,
  slots: [
    { slot_id: 1, state: "acquiring", running: true, gpu_pool: ["g4"], model_name: "Wan2.2" },
    { slot_id: 2, state: "stopped", running: false, gpu_pool: ["a100"], model_name: "Wan2.2" },
  ],
};
App.orbOpen = true;
sandbox.updateStatusOrbContent();
const twoConfiguredOneAcqOpen = titleEl.textContent;
const twoConfiguredOneAcqShowNodes = nodesEl.classList.contains("show");
const twoConfiguredOneAcqNodesHtml = nodesEl.innerHTML;
App.orbOpen = false;
sandbox.updateStatusOrbContent();
const twoConfiguredOneAcqCompact = titleEl.textContent;

// 场景 3：2 台同时抢卡
App.cluster = {
  mode: "independent_slots",
  target_machines: 2,
  online_count: 0,
  acquiring_count: 2,
  slots: [
    { slot_id: 1, state: "acquiring", running: true, gpu_pool: ["g4"], model_name: "Wan2.2" },
    { slot_id: 2, state: "acquiring", running: true, gpu_pool: ["a100"], model_name: "Qwen3" },
  ],
};
App.orbOpen = true;
sandbox.updateStatusOrbContent();
const twoAcqOpen = titleEl.textContent;
App.orbOpen = false;
sandbox.updateStatusOrbContent();
const twoAcqCompact = titleEl.textContent;

// 场景 4：1 台抢卡 + 1 台已暂停
App.cluster = {
  mode: "independent_slots",
  target_machines: 2,
  online_count: 0,
  acquiring_count: 2,
  slots: [
    { slot_id: 1, state: "acquiring", running: true, gpu_pool: ["g4"], model_name: "Wan2.2" },
    { slot_id: 2, state: "paused", running: true, paused: true, gpu_pool: ["a100"], model_name: "Qwen3" },
  ],
};
App.orbOpen = true;
sandbox.updateStatusOrbContent();
const oneAcqOnePausedOpen = titleEl.textContent;
const oneAcqOnePausedNodesHtml = nodesEl.innerHTML;
App.orbOpen = false;
sandbox.updateStatusOrbContent();
const oneAcqOnePausedCompact = titleEl.textContent;

// 场景 5：2 台均已暂停
App.cluster = {
  mode: "independent_slots",
  target_machines: 2,
  online_count: 0,
  acquiring_count: 2,
  slots: [
    { slot_id: 1, state: "paused", running: true, paused: true, gpu_pool: ["g4"], model_name: "Wan2.2" },
    { slot_id: 2, state: "paused", running: true, paused: true, gpu_pool: ["a100"], model_name: "Qwen3" },
  ],
};
App.orbOpen = true;
sandbox.updateStatusOrbContent();
const twoPausedOpen = titleEl.textContent;
App.orbOpen = false;
sandbox.updateStatusOrbContent();
const twoPausedCompact = titleEl.textContent;

// 场景 6：熔断与前置受阻节点行渲染
App.cluster = {
  mode: "independent_slots",
  target_machines: 2,
  online_count: 0,
  acquiring_count: 0,
  slots: [
    { slot_id: 1, state: "circuit_open", running: false, gpu_pool: ["g4"], model_name: "Wan2.2" },
    { slot_id: 2, state: "blocked", running: false, gpu_pool: ["a100"], model_name: "Qwen3" },
  ],
};
App.orbOpen = true;
sandbox.updateStatusOrbContent();
const stalledOpen = titleEl.textContent;
const stalledNodesHtml = nodesEl.innerHTML;

// 场景 7：刚点暂停的过渡态（state 仍是 acquiring 但 paused=true）
App.cluster = {
  mode: "independent_slots",
  target_machines: 2,
  online_count: 0,
  acquiring_count: 2,
  slots: [
    { slot_id: 1, state: "acquiring", running: true, paused: false, gpu_pool: ["g4"], model_name: "Wan2.2" },
    { slot_id: 2, state: "acquiring", running: true, paused: true, gpu_pool: ["a100"], model_name: "Qwen3" },
  ],
};
App.orbOpen = true;
sandbox.updateStatusOrbContent();
const pausedFlagTransitionOpen = titleEl.textContent;
const pausedFlagTransitionNodesHtml = nodesEl.innerHTML;
App.orbOpen = false;
sandbox.updateStatusOrbContent();
const pausedFlagTransitionCompact = titleEl.textContent;

// 场景 8：配置 2 台，仅 #1 启动，#2 从未启动过（slots 中无 #2）
App.draftMachines = [
  { slot_id: 1, label: "机器 #1", accountId: "default", gpuPool: ["g4"], selectedModel: { name: "Wan2.2" } },
  { slot_id: 2, label: "机器 #2", accountId: "acct2", gpuPool: ["a100"], selectedModel: { name: "Qwen3-32B" } },
];
App.cluster = {
  mode: "independent_slots",
  target_machines: 2,
  online_count: 0,
  acquiring_count: 1,
  slots: [
    { slot_id: 1, state: "acquiring", running: true, paused: false, gpu_pool: ["g4"], model_name: "Wan2.2" },
  ],
};
App.orbOpen = true;
sandbox.updateStatusOrbContent();
const unstartedPlannedNodesHtml = nodesEl.innerHTML;

console.log(JSON.stringify({
  singleWithStaleOpen,
  singleWithStaleCompact,
  singleWithStaleShowNodes,
  singleWithStaleNodesHtml,
  twoConfiguredOneAcqOpen,
  twoConfiguredOneAcqCompact,
  twoConfiguredOneAcqShowNodes,
  twoConfiguredOneAcqNodesHtml,
  twoAcqOpen,
  twoAcqCompact,
  oneAcqOnePausedOpen,
  oneAcqOnePausedCompact,
  oneAcqOnePausedNodesHtml,
  twoPausedOpen,
  twoPausedCompact,
  stalledOpen,
  stalledNodesHtml,
  pausedFlagTransitionOpen,
  pausedFlagTransitionCompact,
  pausedFlagTransitionNodesHtml,
  unstartedPlannedNodesHtml,
}));
"""


_FRONTEND_CAPSULE_AND_CLOCK_JS = r"""
const fs = require("fs");
const vm = require("vm");
const html = fs.readFileSync(process.argv[1], "utf8");
const scripts = [...html.matchAll(/<script[^>]*>([\s\S]*?)<\/script>/g)].map(m => m[1]);

const elems = new Map();
let cardHeight = 44;
let cardWidth = 500;
let lastFocusedId = "";
function makeEl(id) {
  if (elems.has(id)) return elems.get(id);
  const classes = new Set();
  const attrs = new Map();
  const labelSpan = id === "btnTopStatusOrb" ? { textContent: "灵动岛" } : null;
  const el = {
    id,
    textContent: "",
    innerHTML: "",
    value: "",
    options: [],
    checked: false,
    disabled: false,
    title: "",
    style: {},
    dataset: {},
    classList: {
      add: (...c) => c.forEach(x => classes.add(x)),
      remove: (...c) => c.forEach(x => classes.delete(x)),
      toggle: (c, f) => (f === undefined ? (classes.has(c) ? classes.delete(c) : classes.add(c)) : (f ? classes.add(c) : classes.delete(c))),
      contains: c => classes.has(c),
    },
    setAttribute: (k, v) => attrs.set(k, String(v)),
    getAttribute: k => (attrs.has(k) ? attrs.get(k) : ""),
    addEventListener: () => {},
    querySelectorAll: () => [],
    querySelector: sel => ((sel === ".menu-label" || sel === "span") ? labelSpan : null),
    getBoundingClientRect: () => ({ width: cardWidth, height: cardHeight, left: 0, top: 0 }),
    focus: () => { lastFocusedId = id; },
    contains: () => false,
  };
  elems.set(id, el);
  return el;
}

const storage = new Map();
const sandbox = {
  console, Math, Number, String, Boolean, Array, Object, Date, JSON, Set, Map, RegExp, Promise, URLSearchParams,
  setTimeout: () => 1, clearTimeout: () => {}, setInterval: () => 1, clearInterval: () => {},
  requestAnimationFrame: fn => fn(),
  localStorage: {
    getItem: k => (storage.has(k) ? storage.get(k) : null),
    setItem: (k, v) => storage.set(k, String(v)),
    removeItem: k => storage.delete(k),
  },
  sessionStorage: { getItem: () => "", setItem: () => {} },
  window: {
    location: { hostname: "127.0.0.1", protocol: "http:", port: "18888", host: "127.0.0.1:18888" },
    innerWidth: 1280,
    innerHeight: 800,
    matchMedia: () => ({ matches: false, addEventListener: () => {} }),
    addEventListener: () => {},
  },
  document: {
    title: "Colab",
    hidden: false,
    cookie: "",
    activeElement: null,
    documentElement: { setAttribute: () => {}, getAttribute: () => "auto", removeAttribute: () => {}, offsetHeight: 0 },
    body: { classList: makeEl("body").classList },
    getElementById: id => makeEl(id),
    querySelector: () => null,
    querySelectorAll: () => [],
    addEventListener: () => {},
  },
  navigator: {},
};
sandbox.globalThis = sandbox;
vm.createContext(sandbox);
vm.runInContext(scripts[1], sandbox);

const App = vm.runInContext("App", sandbox);
const modal = makeEl("statusOrbModal");
const card = makeEl("statusOrbCard");
const topBtn = makeEl("btnTopStatusOrb");
const topMoreMenu = makeEl("topMoreMenu");
const btnTopMore = makeEl("btnTopMore");
const orbToggleState = makeEl("orbToggleState");

// 0) 打开任意弹窗（openModal）时自动通过 closeTopMoreMenu() 关闭更多菜单并重置 aria-expanded="false"
topMoreMenu.classList.add("open");
btnTopMore.setAttribute("aria-expanded", "true");
sandbox.openModal("diagModal");
const menuOpenAfterOrbClick = topMoreMenu.classList.contains("open");
const topMoreAriaAfterOrbClick = btnTopMore.getAttribute("aria-expanded");
sandbox.closeModal("diagModal");

// 1) 纯待命预览态：点开同步顶栏与状态胶囊，关闭后直接取消固定并卸载，且焦点回退到可见 #btnTopMore
Object.assign(App, {
  online: true, stopping: false, running: false, acquiring: false,
  hasMachine: false, hasOrphan: false, machineItems: [], activeMachineItems: [],
  machineNames: [], activeMachineNames: [], managedMachineNames: [],
  orbPinned: true, orbReopenSec: 60, orbCustomPos: null,
});
sandbox.openStatusOrb();
const idleOpenTopTxt = topBtn.querySelector(".menu-label").textContent;
const orbStateOpen = orbToggleState.textContent;
topMoreMenu.classList.remove("open");
sandbox.document.activeElement = modal;
modal.contains = el => el === modal;
lastFocusedId = "";
sandbox.closeStatusOrb(true);
const focusAfterCloseMenuClosed = lastFocusedId;
const idleAfterCloseMounted = modal.classList.contains("mounted");
const idleAfterClosePinned = App.orbPinned;
const idleAfterCloseTopTxt = topBtn.querySelector(".menu-label").textContent;
const orbStateIdle = orbToggleState.textContent;
App.orbDismissedAt = Date.now() - 120000;
sandbox.checkOrbAutoExpandTick();
const idleAutoReopened = App.orbOpen;

// 2) 有活跃机器态：关闭胶囊立即同步顶栏为「灵动岛 ●」与「活跃」胶囊，且展开→缩回保留右下角锚点不漂移
Object.assign(App, {
  hasMachine: true,
  managedMachineNames: ["l4-ninfer"],
  machineItems: [{ name: "l4-ninfer", orphaned: false, gpu_slug: "l4", gpu_short: "L4 24G" }],
  activeMachineItems: [{ name: "l4-ninfer", orphaned: false, gpu_slug: "l4", gpu_short: "L4 24G" }],
});
cardWidth = 500;
cardHeight = 44;
sandbox.syncStatusOrbLifecycle();
sandbox.applyOrbCustomPosition({ x: 770, y: 730 }, true);
cardWidth = 492;
cardHeight = 436;
sandbox.openStatusOrb();
const openRenderedTop = card.style.top;
const openAnchorY = App.orbCustomPos.y;
cardWidth = 500;
cardHeight = 44;
sandbox.closeStatusOrb(true);
const activeAfterCloseTopTxt = topBtn.querySelector(".menu-label").textContent;
const orbStateActive = orbToggleState.textContent;
const collapsedRestoredTop = card.style.top;

// 3) 独立槽位部署态与上线态时钟隔离（旧残留 46214s 不串入）
const nowSec = Math.floor(Date.now() / 1000);
Object.assign(App, {
  running: true, paused: false, legacyPid: 0, pos: 3, acquiring: false,
  usedSeconds: 46214, usedSecondsSyncedAt: Date.now(),
  runtimeMeta: { online_since: 0, used_seconds: 46214 },
  publicHealth: { ok: false, code: 502 },
  cluster: {
    mode: "independent_slots",
    online_count: 0,
    deploying_count: 1,
    acquiring_count: 0,
    slots: [{
      slot_id: 1, state: "deploying", running: true, paused: false,
      session: "l4-ninfer", gpu: "l4", acquired_at: nowSec - 700, online_since: 0,
    }],
  },
});
const indepDeployUsedSec = sandbox.getLiveUsedSeconds();
const indepDeployDisp = sandbox.resolvePrimaryClockDisplay();

App.pos = 5;
App.cluster.online_count = 1;
App.cluster.deploying_count = 0;
App.cluster.slots[0].state = "online";
App.cluster.slots[0].online_since = nowSec - 95;
const indepOnlineUsedSec = sandbox.getLiveUsedSeconds();
const indepOnlineDisp = sandbox.resolvePrimaryClockDisplay();

// 4) 真实串联 computeFleetReadiness -> computeCommandState 区分「部署中」与「抢卡中」
App.draftMachines = [{
  slot_id: 1, label: "机器 #1", accountId: "default", gpuPool: ["l4"],
  selectedModel: { name: "MiniMax-H3-Image", model_id: "minimax_h3_image_pruned_w4a8" },
}];
App.accounts = [{ id: "default", label: "主账号", authorized: true, known: true, balance: 1620, gcp_project: "p1" }];
App.cluster.online_count = 0;
App.cluster.deploying_count = 1;
App.cluster.slots[0].state = "deploying";
App.cluster.slots[0].online_since = 0;
const frDeploy = sandbox.computeFleetReadiness();
const cmdState = sandbox.computeCommandState(
  frDeploy,
  { online: true, loading: false, paused: false, legacyPid: 0, schedulerRunning: false, gatewayBase: "https://llm.example.com" }
);

// 5) 活跃态停机结束后 orbPinned 归零，不诈尸弹回待命预览态
App.orbPinned = true;
App.running = false;
App.hasMachine = false;
App.hasOrphan = false;
App.managedMachineNames = [];
App.machineItems = [];
App.activeMachineItems = [];
App.cluster = { mode: "independent_slots", online_count: 0, deploying_count: 0, acquiring_count: 0, slots: [] };
sandbox.resetStatusOrbSessionState();
sandbox.syncStatusOrbLifecycle();
const afterStopMounted = modal.classList.contains("mounted");
const afterStopPinned = App.orbPinned;

console.log(JSON.stringify({
  idleOpenTopTxt,
  idleAfterCloseMounted,
  idleAfterClosePinned,
  idleAfterCloseTopTxt,
  idleAutoReopened,
  activeAfterCloseTopTxt,
  openRenderedTop,
  openAnchorY,
  collapsedRestoredTop,
  indepDeployUsedSec,
  indepDeployPill: indepDeployDisp.pillText,
  indepDeployOrbClock: indepDeployDisp.orbClock,
  indepOnlineUsedSec,
  indepOnlinePill: indepOnlineDisp.pillText,
  indepOnlineOrbClock: indepOnlineDisp.orbClock,
  deployingHeadline: cmdState.headline,
  afterStopMounted,
  afterStopPinned,
  menuOpenAfterOrbClick,
  topMoreAriaAfterOrbClick,
  orbStateOpen,
  orbStateIdle,
  orbStateActive,
  focusAfterCloseMenuClosed,
}));
"""


if __name__ == "__main__":
    unittest.main()
