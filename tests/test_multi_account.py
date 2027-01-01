#!/usr/bin/env python3
"""Colab 多账号池、硬限制 1 账号 1 机器（最多 5 账号 = 5 台机器）及凭据清除全链路测试。"""

import base64
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT / "app") not in sys.path:
    sys.path.insert(0, str(ROOT / "app"))

import account_pool  # noqa: E402
import model_catalog  # noqa: E402
import server  # noqa: E402


class _FakePasswordDeleteError(Exception):
    pass


def _make_fake_keyring_modules():
    """构造隔离的内存 keyring 假模块，确保测试绝不触碰宿主机 Keychain 或凭据文件。"""
    store = {}
    kr_errors = types.ModuleType("keyring.errors")
    kr_errors.PasswordDeleteError = _FakePasswordDeleteError

    kr_mod = types.ModuleType("keyring")
    kr_mod.errors = kr_errors
    kr_mod._store = store

    def _get_password(svc, usr):
        return store.get((svc, usr))

    def _set_password(svc, usr, val):
        store[(svc, usr)] = val

    def _delete_password(svc, usr):
        if (svc, usr) not in store:
            raise _FakePasswordDeleteError("not found")
        del store[(svc, usr)]

    kr_mod.get_password = _get_password
    kr_mod.set_password = _set_password
    kr_mod.delete_password = _delete_password
    return kr_mod, kr_errors, store


class TestAccountPoolIsolation(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="colab-multi-acct-")
        self.addCleanup(self.tmp.cleanup)
        self.priv = Path(self.tmp.name)

    def test_m1_m2_default_inheritance_add_cap_5_and_0700_sandbox(self):
        # M1：初始即存在 default 主账号，且沿用进程既有 HOME
        accts = account_pool.list_accounts(self.priv)
        self.assertEqual(len(accts), 1)
        self.assertEqual(accts[0]["id"], "default")
        self.assertTrue(accts[0]["is_default"])
        self.assertIsNone(account_pool.get_account_home(self.priv, "default"))

        orig_home = os.environ.get("HOME")
        env_def = account_pool.build_account_env(self.priv, "default", base_env={"HOME": "/home/colab", "COLAB_API_PROJECT": "proj-main"})
        self.assertEqual(env_def["HOME"], "/home/colab")
        self.assertEqual(env_def["COLAB_ACCOUNT_ID"], "default")
        self.assertEqual(env_def.get("COLAB_API_PROJECT"), "proj-main")

        # M2：依次新增第 2~5 个账号，校验独立 0700 沙箱与环境变量隔离；第 6 个被硬上限拒绝
        for idx in range(2, 6):
            ok, msg, obj = account_pool.add_account(self.priv, label=f"测试号 {idx}")
            self.assertTrue(ok, msg)
            self.assertEqual(obj["id"], f"acct-{idx}")
            home = account_pool.get_account_home(self.priv, obj["id"])
            self.assertTrue(home.is_dir())
            self.assertEqual(stat.S_IMODE(home.stat().st_mode), 0o700)

        ok6, msg6, obj6 = account_pool.add_account(self.priv, label="超限号")
        self.assertFalse(ok6)
        self.assertIsNone(obj6)
        self.assertIn("最多支持绑定 5", msg6)

        # 非默认账号隔离 env 不污染全局 os.environ 且剥离主账号 COLAB_API_PROJECT
        env2 = account_pool.build_account_env(
            self.priv,
            "acct-2",
            base_env={"HOME": "/home/colab", "COLAB_API_PROJECT": "proj-main"},
        )
        self.assertNotEqual(env2["HOME"], "/home/colab")
        self.assertTrue(env2["HOME"].endswith("/accounts/acct-2/home"))
        self.assertEqual(env2["PYTHON_KEYRING_BACKEND"], "keyrings.alt.file.PlaintextKeyring")
        self.assertNotIn("COLAB_API_PROJECT", env2)
        self.assertTrue(env2["COLAB_API_PROJECT_CACHE"].endswith("/accounts/acct-2/home/colab-api-project.txt"))
        self.assertEqual(os.environ.get("HOME"), orig_home)

        # 路径穿越 ID 拒绝
        with self.assertRaises(ValueError):
            account_pool.get_account_home(self.priv, "../escape")
        self.assertFalse(account_pool.is_valid_account_id("../escape"))

        # accounts.json 权限为 0600
        idx_file = self.priv / "accounts" / "accounts.json"
        self.assertEqual(stat.S_IMODE(idx_file.stat().st_mode), 0o600)

    def test_m2_extract_email_from_jwt_id_token_and_rename_delete(self):
        payload = base64.urlsafe_b64encode(json.dumps({"email": "alice@example.com"}).encode("utf-8")).decode("ascii").rstrip("=")
        fake_creds = mock.Mock(id_token=f"hdr.{payload}.sig", token="")
        self.assertEqual(account_pool.extract_email_from_credentials(fake_creds), "alice@example.com")

        ok, _, obj = account_pool.add_account(self.priv, label="备用号")
        self.assertTrue(ok)
        ok_u, _, upd = account_pool.update_account(self.priv, obj["id"], label="二号机", email="alice@example.com")
        self.assertTrue(ok_u)
        self.assertEqual(upd["label"], "二号机")
        self.assertEqual(upd["email"], "alice@example.com")

        # 默认主账号不可删除
        ok_del_def, msg_del_def = account_pool.delete_account(self.priv, "default")
        self.assertFalse(ok_del_def)
        self.assertIn("主账号不可删除", msg_del_def)

        # 非默认账号删除后目录同步清理
        acct_home = account_pool.get_account_home(self.priv, obj["id"])
        self.assertTrue(acct_home.is_dir())
        ok_del, _ = account_pool.delete_account(self.priv, obj["id"])
        self.assertTrue(ok_del)
        self.assertFalse(acct_home.exists())

    def test_real_clear_account_oauth_token_and_local_caches_isolation(self):
        """零 mock 真实调用 account_pool 清除函数：验证 keyring/token/项目缓存/冷却缓存清理、.ssh 保留与兄弟账号零串扰。"""
        ok2, _, a2 = account_pool.add_account(self.priv, label="二号机")
        ok3, _, a3 = account_pool.add_account(self.priv, label="三号机")
        self.assertTrue(ok2 and ok3)

        home2 = account_pool.ensure_account_sandbox(self.priv, a2["id"])
        home3 = account_pool.ensure_account_sandbox(self.priv, a3["id"])

        # 写入真实 keyring_pass.cfg、遗留 token.json、.ssh 哨兵密钥、项目缓存及冷却缓存
        kr2 = home2 / ".local" / "share" / "python_keyring" / "keyring_pass.cfg"
        kr3 = home3 / ".local" / "share" / "python_keyring" / "keyring_pass.cfg"
        kr2.write_text("[google-colab-cli]\noauth_token = tok-acct-2-secret\n[other-svc]\nkeep = 1\n", encoding="utf-8")
        kr3.write_text("[google-colab-cli]\noauth_token = tok-acct-3-secret\n", encoding="utf-8")

        tok2 = home2 / ".config" / "colab-cli" / "token.json"
        tok3 = home3 / ".config" / "colab-cli" / "token.json"
        tok2.write_text('{"access_token":"legacy-2"}', encoding="utf-8")
        tok3.write_text('{"access_token":"legacy-3"}', encoding="utf-8")

        ssh_sentinel = home2 / ".ssh" / "sentinel_key"
        ssh_sentinel.write_text("PRIVATE-KEY-KEEP", encoding="utf-8")

        proj2 = account_pool.get_account_project_cache_path(self.priv, a2["id"])
        proj3 = account_pool.get_account_project_cache_path(self.priv, a3["id"])
        proj2.write_text("colab-proj-2", encoding="utf-8")
        proj3.write_text("colab-proj-3", encoding="utf-8")

        # 冷却缓存文件位置必须与 acquire-gpu.sh / slot_worker.py 一致（PRIVATE_DIR/.colab-api-rate-{aid}.json）
        rate2 = account_pool.get_account_rate_cache_path(self.priv, a2["id"])
        rate3 = account_pool.get_account_rate_cache_path(self.priv, a3["id"])
        self.assertEqual(rate2, self.priv / ".colab-api-rate-acct-2.json")
        rate2.write_text('{"cooldown_until": 9999999999}', encoding="utf-8")
        rate3.write_text('{"cooldown_until": 9999999999}', encoding="utf-8")

        self.assertTrue(account_pool.has_account_token(self.priv, a2["id"]))
        self.assertTrue(account_pool.has_account_project_cache(self.priv, a2["id"]))
        self.assertTrue(account_pool.has_account_rate_cache(self.priv, a2["id"]))

        # 真实清除 acct-2 OAuth 令牌与本地缓存
        cleared, err = account_pool.clear_account_oauth_token_detailed(self.priv, a2["id"])
        self.assertTrue(cleared, err)
        self.assertEqual(err, "")
        self.assertFalse(account_pool.has_account_token(self.priv, a2["id"]))
        self.assertFalse(tok2.exists())
        # keyring_pass.cfg 内无关 section 应保留，oauth_token 已彻底清除
        self.assertTrue(kr2.is_file())
        self.assertIn("[other-svc]", kr2.read_text(encoding="utf-8"))
        self.assertNotIn("tok-acct-2-secret", kr2.read_text(encoding="utf-8"))

        cache_items, cache_errs = account_pool.clear_account_local_caches(self.priv, a2["id"], clear_project_cache=True)
        self.assertEqual(cache_errs, [])
        self.assertIn("colab-api-project.txt", cache_items)
        self.assertIn("API 退避冷却状态", cache_items)
        self.assertFalse(account_pool.has_account_project_cache(self.priv, a2["id"]))
        self.assertFalse(account_pool.has_account_rate_cache(self.priv, a2["id"]))

        # .ssh 密钥完好无损
        self.assertEqual(ssh_sentinel.read_text(encoding="utf-8"), "PRIVATE-KEY-KEEP")

        # 兄弟账号 acct-3 丝毫未受影响
        self.assertTrue(account_pool.has_account_token(self.priv, a3["id"]))
        self.assertTrue(tok3.is_file())
        self.assertTrue(proj3.is_file())
        self.assertTrue(rate3.is_file())

        # 已删除/不存在的沙箱调用清除绝不重建目录（防止僵尸目录回归）
        ghost_dir = self.priv / "accounts" / "acct-5" / "home"
        self.assertFalse(ghost_dir.exists())
        cleared_ghost, err_ghost = account_pool.clear_account_oauth_token_detailed(self.priv, "acct-5")
        self.assertFalse(cleared_ghost)
        self.assertEqual(err_ghost, "")
        self.assertFalse(ghost_dir.exists())

        # 非法账号 ID 安全返回，不抛未捕获异常
        self.assertFalse(account_pool.has_account_project_cache(self.priv, "../escape"))
        self.assertFalse(account_pool.has_account_rate_cache(self.priv, "../escape"))
        bad_items, bad_errs = account_pool.clear_account_local_caches(self.priv, "../escape")
        self.assertEqual(bad_items, [])
        self.assertTrue(len(bad_errs) > 0)
        bad_cl, bad_err = account_pool.clear_account_oauth_token_detailed(self.priv, "../escape")
        self.assertFalse(bad_cl)
        self.assertIn("非法", bad_err)

    def test_clear_account_oauth_token_fallback_when_subprocess_lacks_keyring(self):
        """当子进程缺少 colab_cli / keyring 包返回非 0 时，纯文件兜底仍能真实清掉 keyring_pass.cfg 令牌。"""
        ok2, _, a2 = account_pool.add_account(self.priv, label="缺包兜底测试")
        self.assertTrue(ok2)
        home2 = account_pool.ensure_account_sandbox(self.priv, a2["id"])
        kr2 = home2 / ".local" / "share" / "python_keyring" / "keyring_pass.cfg"
        kr2.write_text("[google-colab-cli]\noauth_token = fallback-secret-token\n", encoding="utf-8")

        fake_fail = mock.Mock(returncode=1, stdout="", stderr="ModuleNotFoundError: No module named 'keyring'")
        with mock.patch.object(account_pool.subprocess, "run", return_value=fake_fail):
            cleared, err = account_pool.clear_account_oauth_token_detailed(self.priv, a2["id"])
        self.assertTrue(cleared, err)
        self.assertEqual(err, "")
        self.assertFalse(account_pool.has_account_token(self.priv, a2["id"]))
        self.assertFalse(kr2.exists())

    def test_clear_account_oauth_token_surfaces_io_errors_even_if_token_probe_false(self):
        """当清理子账号遗留文件或 keyring 发生真实权限/IO 异常时，必须透出错误，绝不静默返回空错误。"""
        ok2, _, a2 = account_pool.add_account(self.priv, label="权限异常测试号")
        self.assertTrue(ok2)
        home2 = account_pool.ensure_account_sandbox(self.priv, a2["id"])
        tok2 = home2 / ".config" / "colab-cli" / "token.json"
        tok2.write_text('{"access_token":"x"}', encoding="utf-8")

        orig_unlink = Path.unlink

        def _fail_tok_unlink(path_self, *args, **kwargs):
            if path_self.name == "token.json":
                raise PermissionError("read-only fs")
            return orig_unlink(path_self, *args, **kwargs)

        with mock.patch.object(Path, "unlink", _fail_tok_unlink), \
             mock.patch.object(account_pool, "has_account_token", return_value=False):
            _cl, err = account_pool.clear_account_oauth_token_detailed(self.priv, a2["id"])
        self.assertIn("删除 token.json 失败", err)

    def test_sandbox_ssh_keypair_isolated_atomic_and_env_identity_export(self):
        """非默认账号沙箱必须线程安全原子生成独立密钥并导出 COLAB_SSH_IDENTITY，绝不触碰宿主机真实 ~/.ssh。"""
        import shutil as _shutil

        # 1) 模块本身不应依赖 pwd / 读写宿主机真实 ~/.ssh
        self.assertFalse(hasattr(account_pool, "_resolve_real_user_ssh_dir"))

        ok2, _, a2 = account_pool.add_account(self.priv, label="SSH 隔离测试号")
        self.assertTrue(ok2)
        aid2 = a2["id"]
        expected_id = account_pool.get_account_ssh_identity_path(self.priv, aid2)
        self.assertIsNotNone(expected_id)
        self.assertIsNone(account_pool.get_account_ssh_identity_path(self.priv, "default"))

        # 2) 默认主账号绝不注入 COLAB_SSH_IDENTITY，100% 沿用既有行为
        env_def = account_pool.build_account_env(self.priv, "default", base_env={"HOME": "/home/colab"})
        self.assertNotIn("COLAB_SSH_IDENTITY", env_def)
        self.assertEqual(account_pool.resolve_ssh_identity_from_env(env_def), "")
        self.assertEqual(
            account_pool.build_colab_ssh_cmd("g4-ninfer", ["true"], env=env_def),
            ["colab", "ssh", "-s", "g4-ninfer", "--", "true"],
        )

        # 3) 并发首次生成沙箱密钥对：零竞态、权限 0600/0644、无残留临时文件
        ssh_dir = expected_id.parent
        for p in ssh_dir.glob("*"):
            p.unlink(missing_ok=True)
        errs = []

        def _gen_worker():
            try:
                env_w = account_pool.build_account_env(self.priv, aid2, base_env={"HOME": "/home/colab"})
                if _shutil.which("ssh-keygen"):
                    if env_w.get("COLAB_SSH_IDENTITY") != str(expected_id):
                        errs.append(f"unexpected identity: {env_w.get('COLAB_SSH_IDENTITY')}")
            except Exception as exc:
                errs.append(repr(exc))

        threads = [threading.Thread(target=_gen_worker) for _ in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errs, [])
        self.assertEqual(list(ssh_dir.glob(".id_ed25519.tmp.*")), [])

        if _shutil.which("ssh-keygen"):
            self.assertTrue(expected_id.is_file())
            self.assertTrue(Path(f"{expected_id}.pub").is_file())
            self.assertEqual(stat.S_IMODE(expected_id.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(Path(f"{expected_id}.pub").stat().st_mode), 0o644)

            # 已有密钥对必须原样保留不被覆写，仅收敛权限
            orig_priv = expected_id.read_bytes()
            orig_pub = Path(f"{expected_id}.pub").read_bytes()
            os.chmod(expected_id, 0o644)
            account_pool.ensure_account_sandbox(self.priv, aid2)
            self.assertEqual(expected_id.read_bytes(), orig_priv)
            self.assertEqual(Path(f"{expected_id}.pub").read_bytes(), orig_pub)
            self.assertEqual(stat.S_IMODE(expected_id.stat().st_mode), 0o600)

            env2 = account_pool.build_account_env(self.priv, aid2, base_env={"HOME": "/home/colab"})
            self.assertEqual(env2.get("COLAB_SSH_IDENTITY"), str(expected_id))
            self.assertEqual(account_pool.resolve_ssh_identity_from_env(env2), str(expected_id))
            self.assertEqual(
                account_pool.build_colab_ssh_cmd("g4-ninfer", ["bash", "-lc", "id"], env=env2),
                ["colab", "ssh", "--identity", str(expected_id), "-s", "g4-ninfer", "--", "bash", "-lc", "id"],
            )
            self.assertEqual(
                account_pool.build_colab_ssh_cmd("g4-ninfer", env=env2, proxy_mode=True, force=True),
                ["colab", "ssh", "--proxy-mode", "--force", "--identity", str(expected_id), "-s", "g4-ninfer"],
            )

        # 4) 反例：缺少 .pub 或 ssh-keygen 不可用时，不得导出悬空 COLAB_SSH_IDENTITY 且不传入 --identity
        broken_dir = Path(self.tmp.name) / "broken-ssh"
        broken_dir.mkdir(parents=True, exist_ok=True)
        (broken_dir / "id_ed25519").write_text("ONLY-PRIV", encoding="utf-8")
        self.assertEqual(
            account_pool.resolve_ssh_identity_from_env({"COLAB_SSH_IDENTITY": str(broken_dir / "id_ed25519")}),
            "",
        )
        self.assertEqual(
            account_pool.build_colab_ssh_cmd("g4-ninfer", ["true"], identity_path=str(broken_dir / "id_ed25519")),
            ["colab", "ssh", "-s", "g4-ninfer", "--", "true"],
        )

        # 当 ssh-keygen 不可用且沙箱无密钥时，需清除继承的过期 COLAB_SSH_IDENTITY
        for p in ssh_dir.glob("*"):
            p.unlink(missing_ok=True)
        with mock.patch.object(account_pool.shutil, "which", return_value=None):
            env_no_keygen = account_pool.build_account_env(
                self.priv,
                aid2,
                base_env={"HOME": "/home/colab", "COLAB_SSH_IDENTITY": "/stale/id_ed25519"},
            )
        self.assertNotIn("COLAB_SSH_IDENTITY", env_no_keygen)

    def test_shell_scripts_pass_colab_ssh_identity_and_escape_proxy_command(self):
        """实跑 bash 验证 deploy-unified.sh / keepalive.sh / mount-drive.sh 透传 --identity、set -u 空数组安全与 ProxyCommand 特殊字符转义。"""
        base = Path(self.tmp.name) / "sh-ssh-test"
        stub_bin = base / "bin"
        stub_bin.mkdir(parents=True, exist_ok=True)
        call_log = base / "colab-calls.jsonl"

        stub_colab = stub_bin / "colab"
        stub_colab.write_text(
            "#!/usr/bin/env python3\n"
            "import json, os, sys\n"
            "with open(os.environ['STUB_COLAB_LOG'], 'a', encoding='utf-8') as fh:\n"
            "    fh.write(json.dumps(sys.argv[1:], ensure_ascii=False) + '\\n')\n"
            "if os.environ.get('STUB_FIRST_429') == '1' and '--force' not in sys.argv:\n"
            "    sys.stderr.write('HTTP 429 too many ssh connections\\n')\n"
            "    raise SystemExit(1)\n"
            "raise SystemExit(0)\n",
            encoding="utf-8",
        )
        stub_colab.chmod(0o755)

        # 含空格、单引号与 %h 的极端路径，用于验证 shell 单引号与 OpenSSH ProxyCommand %% 转义
        tricky_dir = base / "acct '2' %h" / ".ssh"
        tricky_dir.mkdir(parents=True, exist_ok=True)
        tricky_key = tricky_dir / "id_ed25519"
        tricky_key.write_text("FAKE-PRIV", encoding="utf-8")
        Path(f"{tricky_key}.pub").write_text("ssh-ed25519 AAAA-FAKE test\n", encoding="utf-8")

        deploy_src = (ROOT / "scripts" / "ninfer" / "deploy-unified.sh").read_text(encoding="utf-8")
        # 提取 deploy-unified.sh 中的 resolve_colab_ssh_identity / quote_ssh_proxy_arg / ssh_exec 真实定义
        fn_start = deploy_src.index("resolve_colab_ssh_identity()")
        fn_end = deploy_src.index("# 部署失败、进程异常退出")
        deploy_helpers = deploy_src[fn_start:fn_end]

        test_env = os.environ.copy()
        test_env["PATH"] = f"{stub_bin}:{test_env.get('PATH', '')}"
        test_env["STUB_COLAB_LOG"] = str(call_log)
        test_env["COLAB_SSH_IDENTITY"] = str(tricky_key)
        test_env["COLAB_ACCOUNT_ID"] = "acct-2"
        test_env["SESSION"] = "g4-ninfer-2"

        # 1) 验证 deploy-unified.sh 的 ssh_exec（正常 + 429 --force 降级）与 quote_ssh_proxy_arg 往返
        driver = (
            "set -euo pipefail\n"
            "note() { :; }\n"
            f"{deploy_helpers}\n"
            "ssh_exec echo ok\n"
            "STUB_FIRST_429=1 ssh_exec echo retry\n"
            "q=\"$(quote_ssh_proxy_arg \"$COLAB_SSH_IDENTITY\")\"\n"
            "printf 'QUOTED=%s\\n' \"$q\"\n"
            # 模拟 OpenSSH ProxyCommand 先将 %% 展开回 %，再交由 /bin/sh -c 执行
            "expanded=\"$(python3 -c 'import sys; print(sys.argv[1].replace(\"%%\", \"%\"), end=\"\")' \"$q\")\"\n"
            "/bin/sh -c \"colab ssh --proxy-mode --identity ${expanded} -s ${SESSION}\"\n"
            # 默认主账号且无 COLAB_SSH_IDENTITY 时，在 set -u 下不得报 unbound variable 且不传 --identity
            "unset COLAB_SSH_IDENTITY\n"
            "COLAB_ACCOUNT_ID=default HOME=\"$(dirname \"$tricky_dir\")\" ssh_exec echo def\n"
            # 非默认账号旧 worker 未设置 COLAB_SSH_IDENTITY 时，自动回退 $HOME/.ssh/id_ed25519
            "COLAB_ACCOUNT_ID=acct-2 HOME=\"$(dirname \"$tricky_dir\")\" ssh_exec echo fallback\n"
        )
        test_env["tricky_dir"] = str(tricky_dir)
        res = subprocess.run(["bash", "-c", driver], env=test_env, capture_output=True, text=True, timeout=20)
        self.assertEqual(res.returncode, 0, f"stdout={res.stdout}\nstderr={res.stderr}")
        self.assertIn("%%h", res.stdout)

        calls = [json.loads(line) for line in call_log.read_text(encoding="utf-8").splitlines() if line.strip()]
        # 1: 正常 ssh_exec 透传 --identity
        self.assertEqual(calls[0], ["ssh", "--identity", str(tricky_key), "-s", "g4-ninfer-2", "--", "echo", "ok"])
        # 2 & 3: 429 后 --force 降级同样透传 --identity
        self.assertEqual(calls[1], ["ssh", "--identity", str(tricky_key), "-s", "g4-ninfer-2", "--", "echo", "retry"])
        self.assertEqual(calls[2], ["ssh", "--force", "--identity", str(tricky_key), "-s", "g4-ninfer-2", "--", "echo", "retry"])
        # 4: ProxyCommand 经 %%->% 和 /bin/sh -c 后完整还原含空格/单引号/%h 的路径
        self.assertEqual(calls[3], ["ssh", "--proxy-mode", "--identity", str(tricky_key), "-s", "g4-ninfer-2"])
        # 5: default 账号不传 --identity
        self.assertEqual(calls[4], ["ssh", "-s", "g4-ninfer-2", "--", "echo", "def"])
        # 6: 非默认账号回退 $HOME/.ssh/id_ed25519
        self.assertEqual(calls[5], ["ssh", "--identity", str(tricky_key), "-s", "g4-ninfer-2", "--", "echo", "fallback"])

        # 2) 验证 deploy-unified.sh 本机端口转发包含 -i、IdentitiesOnly=yes 与 quote_ssh_proxy_arg
        self.assertIn("-o IdentitiesOnly=yes", deploy_src)
        self.assertIn("quote_ssh_proxy_arg", deploy_src)

        # 3) 验证 mount-drive.sh 的 drive_ready 实跑透传 --identity 与 default 省略 --identity
        mount_dir = base / "mount-repo" / "scripts" / "ninfer"
        mount_dir.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / "scripts" / "ninfer" / "mount-drive.sh", mount_dir / "mount-drive.sh")
        (mount_dir / "colab_state.py").write_text("print('ONLINE')\n", encoding="utf-8")

        call_log.unlink(missing_ok=True)
        env_m1 = os.environ.copy()
        env_m1["PATH"] = f"{stub_bin}:{env_m1.get('PATH', '')}"
        env_m1["STUB_COLAB_LOG"] = str(call_log)
        env_m1["COLAB_SSH_IDENTITY"] = str(tricky_key)
        env_m1["COLAB_ACCOUNT_ID"] = "acct-2"
        r_m1 = subprocess.run(
            ["bash", str(mount_dir / "mount-drive.sh"), "g4-ninfer-2"],
            env=env_m1,
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(r_m1.returncode, 0, r_m1.stderr)

        env_m2 = os.environ.copy()
        env_m2["PATH"] = f"{stub_bin}:{env_m2.get('PATH', '')}"
        env_m2["STUB_COLAB_LOG"] = str(call_log)
        env_m2.pop("COLAB_SSH_IDENTITY", None)
        env_m2["COLAB_ACCOUNT_ID"] = "default"
        r_m2 = subprocess.run(
            ["bash", str(mount_dir / "mount-drive.sh"), "g4-ninfer"],
            env=env_m2,
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(r_m2.returncode, 0, r_m2.stderr)

        m_calls = [json.loads(line) for line in call_log.read_text(encoding="utf-8").splitlines() if line.strip()]
        self.assertEqual(m_calls[0][:4], ["ssh", "--identity", str(tricky_key), "-s"])
        self.assertEqual(m_calls[1][:2], ["ssh", "-s"])

        # 4) 验证 keepalive.sh 的 run_ssh_heartbeat_fallback 实跑透传 --identity
        ka_src = (ROOT / "scripts" / "ninfer" / "keepalive.sh").read_text(encoding="utf-8")
        ka_start = ka_src.index("run_ssh_heartbeat_fallback()")
        ka_end = ka_src.index("\ncount=0")
        ka_fn = ka_src[ka_start:ka_end]

        call_log.unlink(missing_ok=True)
        ka_driver = (
            "set -uo pipefail\n"
            "LOG=/dev/null\n"
            "SESSION=g4-ninfer-2\n"
            "ACCT_ID=acct-2\n"
            "run_with_hard_timeout() { shift; \"$@\"; }\n"
            f"{ka_fn}\n"
            "run_ssh_heartbeat_fallback\n"
            "unset COLAB_SSH_IDENTITY\n"
            "ACCT_ID=default\n"
            "run_ssh_heartbeat_fallback\n"
        )
        env_ka = os.environ.copy()
        env_ka["PATH"] = f"{stub_bin}:{env_ka.get('PATH', '')}"
        env_ka["STUB_COLAB_LOG"] = str(call_log)
        env_ka["COLAB_SSH_IDENTITY"] = str(tricky_key)
        r_ka = subprocess.run(["bash", "-c", ka_driver], env=env_ka, capture_output=True, text=True, timeout=15)
        self.assertEqual(r_ka.returncode, 0, r_ka.stderr)
        ka_calls = [json.loads(line) for line in call_log.read_text(encoding="utf-8").splitlines() if line.strip()]
        self.assertEqual(ka_calls[0][:5], ["ssh", "--identity", str(tricky_key), "-s", "g4-ninfer-2"])
        self.assertEqual(ka_calls[1][:3], ["ssh", "-s", "g4-ninfer-2"])


class TestHardOneAccountOneMachineEnforcement(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="colab-server-acct-")
        self.addCleanup(self.tmp.cleanup)
        self.priv = Path(self.tmp.name) / "private"
        self.fake_home = Path(self.tmp.name) / "fake-home"
        (self.priv / "logs").mkdir(parents=True, exist_ok=True)
        (self.priv / "credentials").mkdir(parents=True, exist_ok=True)
        (self.fake_home / ".config" / "colab-cli").mkdir(parents=True, exist_ok=True)
        (self.fake_home / ".local" / "share" / "python_keyring").mkdir(parents=True, exist_ok=True)

        # 强制隔离宿主机 HOME、keyring、路径常量与服务端全局内存缓存
        self.fake_kr_mod, self.fake_kr_err_mod, self.fake_kr_store = _make_fake_keyring_modules()
        self._patches = [
            mock.patch.dict(os.environ, {"HOME": str(self.fake_home), "COLAB_CONSOLE_AUTH_TOKEN": ""}),
            mock.patch.dict(sys.modules, {"keyring": self.fake_kr_mod, "keyring.errors": self.fake_kr_err_mod}),
            mock.patch.object(server, "PRIVATE_DIR", self.priv),
            mock.patch.object(server, "LOG_DIR", self.priv / "logs"),
            mock.patch.object(server, "CONFIG_FILE", self.priv / "console_config.json"),
            mock.patch.object(server, "PID_FILE", self.priv / "daily-window.pid"),
            mock.patch.object(server, "SLOTS_FILE", self.priv / "cluster-slots.json"),
            mock.patch.object(server, "HOST_RUNTIME_DIR", self.priv / "_host_runtime_empty"),
            mock.patch.object(server, "CONSOLE_AUTH_TOKEN", ""),
        ]
        # 若宿主机环境已安装 colab_cli，额外把 LEGACY_TOKEN_PATH 重定向到临时目录
        try:
            from colab_cli import auth as _cli_auth
            self._patches.append(
                mock.patch.object(
                    _cli_auth,
                    "LEGACY_TOKEN_PATH",
                    str(self.fake_home / ".config" / "colab-cli" / "token.json"),
                )
            )
        except Exception:
            pass

        for p in self._patches:
            p.start()
            self.addCleanup(p.stop)

        self._reset_server_caches()
        self.addCleanup(self._cleanup_runtime_state)

    def _reset_server_caches(self):
        with server._CONFIG_LOCK:
            server._CONFIG_FILE_CACHE["key"] = None
            server._CONFIG_FILE_CACHE["value"] = None
        server._DRIVE_CACHE_STATUS_CACHE["key"] = None
        server._DRIVE_CACHE_STATUS_CACHE["value"] = None
        with model_catalog.DRIVE_INDEX_LOCK:
            model_catalog.DRIVE_INDEX_CACHE.update({"files": [], "checked_monotonic": 0.0, "available": False, "error": "", "generation": 0})
        with server.SESSION_CACHE_LOCK:
            server.SESSION_CACHE.update({"items": [], "checked_monotonic": 0.0, "known": False, "error": "", "refreshing": False})
        with server.USAGE_CACHE_LOCK:
            server.USAGE_CACHE.update({"known": False, "balance": None, "rate": None, "assignments": None, "checked_monotonic": 0.0, "error": "", "refreshing": False})
        with server._EXTRA_ACCOUNT_PROBE_LOCK:
            server._EXTRA_ACCOUNT_PROBE_CACHE.clear()
            server._EXTRA_ACCOUNT_PROBE_INFLIGHT.clear()
            server._EXTRA_ACCOUNT_PROBE_EPOCH.clear()

    def _cleanup_runtime_state(self):
        with server._OAUTH_FLOWS_LOCK:
            server._COLAB_OAUTH_FLOWS.clear()
            server._DRIVE_OAUTH_FLOWS.clear()
        try:
            server._cancel_active_drive_quick_session()
        except Exception:
            pass
        self._reset_server_caches()

    def _start_test_http(self):
        from http.server import ThreadingHTTPServer

        httpd = ThreadingHTTPServer(("127.0.0.1", 0), server.ConsoleHandler)
        httpd.daemon_threads = True
        t = threading.Thread(target=httpd.serve_forever, daemon=True)
        t.start()

        def _stop_http():
            httpd.shutdown()
            httpd.server_close()
            t.join(timeout=3)

        self.addCleanup(_stop_http)
        port = httpd.server_address[1]

        def req(method, path, payload=None, extra_headers=None, origin=None):
            import urllib.error
            import urllib.request

            url = f"http://127.0.0.1:{port}{path}"
            data = json.dumps(payload).encode("utf-8") if payload is not None else None
            headers = {"Origin": origin if origin is not None else f"http://127.0.0.1:{port}"}
            if data is not None:
                headers["Content-Type"] = "application/json"
            if extra_headers:
                headers.update(extra_headers)
            r = urllib.request.Request(url, data=data, headers=headers, method=method)
            try:
                with urllib.request.urlopen(r, timeout=10) as resp:
                    return resp.status, json.loads(resp.read().decode("utf-8"))
            except urllib.error.HTTPError as exc:
                with exc:
                    raw = exc.read().decode("utf-8", errors="ignore")
                    return exc.code, json.loads(raw) if raw else {}

        return httpd, req

    def test_m3_evaluate_machines_hard_blocks_duplicate_account_and_allows_distinct(self):
        account_pool.add_account(self.priv, label="账号 #2")
        account_pool.add_account(self.priv, label="账号 #3")

        # 反例：2 台机器都绑定 default -> 硬拦截
        m_dup = [
            {"slot_id": 1, "label": "机器 #1", "accountId": "default", "gpuPool": ["g4"], "keepaliveOnly": True},
            {"slot_id": 2, "label": "机器 #2", "accountId": "default", "gpuPool": ["a100"], "keepaliveOnly": True},
        ]
        ok_dup, errs_dup, _ = server.evaluate_machines_config(m_dup, {}, strict=True)
        self.assertFalse(ok_dup)
        self.assertTrue(any("重复绑定了同一 Colab 账号" in e for e in errs_dup))

        # 反例：绑定不存在的账号 -> 硬拦截
        m_bad = [
            {"slot_id": 1, "label": "机器 #1", "accountId": "acct-99", "gpuPool": ["g4"], "keepaliveOnly": True},
        ]
        ok_bad, errs_bad, _ = server.evaluate_machines_config(m_bad, {}, strict=True)
        self.assertFalse(ok_bad)
        self.assertTrue(any("不存在" in e for e in errs_bad))

        # 正例：3 台机器分别绑定 default / acct-2 / acct-3 -> 放行
        m_ok_list = [
            {"slot_id": 1, "label": "机器 #1", "accountId": "default", "gpuPool": ["g4"], "keepaliveOnly": True},
            {"slot_id": 2, "label": "机器 #2", "accountId": "acct-2", "gpuPool": ["a100"], "keepaliveOnly": True},
            {"slot_id": 3, "label": "机器 #3", "accountId": "acct-3", "gpuPool": ["h100"], "keepaliveOnly": True},
        ]
        ok_good, errs_good, norm = server.evaluate_machines_config(m_ok_list, {}, strict=True)
        self.assertTrue(ok_good, errs_good)
        self.assertEqual([n["accountId"] for n in norm], ["default", "acct-2", "acct-3"])

    def test_m3_m5_m8_runtime_slot_conflict_delete_guard_and_per_account_stop_env(self):
        account_pool.add_account(self.priv, label="二号账号")

        # 模拟槽位 1 正在运行并占用 default
        (self.priv / "slot-1.status.json").write_text(
            json.dumps({"slot_id": 1, "account_id": "default", "state": "online"}),
            encoding="utf-8",
        )
        cfg = {
            "gpuPool": ["g4"],
            "machines": [
                {"slot_id": 1, "label": "机器 #1", "accountId": "default", "gpuPool": ["g4"], "keepaliveOnly": True},
                {"slot_id": 2, "label": "机器 #2", "accountId": "default", "gpuPool": ["g4"], "keepaliveOnly": True},
            ],
        }
        with mock.patch.object(server, "get_slot_worker_pid", side_effect=lambda sid: 99999 if sid == 1 else None), \
             mock.patch.object(server, "list_active_slot_workers", return_value={1: 99999}), \
             mock.patch.object(server, "get_running_process", return_value=(None, "")), \
             mock.patch.object(server, "is_stopping", return_value=False), \
             mock.patch.object(server, "get_external_runtime", return_value={"available": False, "active": False}), \
             mock.patch.object(server.model_catalog, "scan_drive_files", return_value={"available": False, "files": []}):
            ok_s2, msg_s2, code_s2 = server.start_independent_slot(2, cfg)
            self.assertFalse(ok_s2)
            self.assertEqual(code_s2, 409)
            self.assertIn("正被运行中的机器 #1 占用", msg_s2)

        # M5：删除正被运行中槽位占用的非默认账号必须被拒绝
        (self.priv / "slot-2.status.json").write_text(
            json.dumps({"slot_id": 2, "account_id": "acct-2", "state": "acquiring"}),
            encoding="utf-8",
        )
        with mock.patch.object(server, "list_active_slot_workers", return_value={2: 88888}):
            res_del = server.delete_colab_account_safe("acct-2")
            self.assertFalse(res_del["ok"])
            self.assertIn("机器 #2", res_del["msg"])

        # M8：stop_orphan_session 对非默认账号必须注入对应账号的隔离 HOME env
        captured_env = {}

        def _fake_run(cmd, **kwargs):
            captured_env.update(kwargs.get("env") or {})
            return mock.Mock(returncode=0, stdout="stopped", stderr="")

        with mock.patch.object(server, "get_account_cloud_sessions", return_value={"known": True, "items": []}), \
             mock.patch.object(server.subprocess, "run", side_effect=_fake_run):
            res_stop = server.stop_orphan_session("gpu-g4-s-ext0001", account_id="acct-2")
        self.assertTrue(res_stop["ok"], res_stop)
        self.assertEqual(captured_env.get("COLAB_ACCOUNT_ID"), "acct-2")
        self.assertTrue((captured_env.get("HOME") or "").endswith("/accounts/acct-2/home"))

    def test_m4_concurrent_build_account_env_thread_safe(self):
        for i in range(2, 6):
            account_pool.add_account(self.priv, label=f"并发号 {i}")
        results = {}
        errors = []

        def _worker(aid):
            try:
                for _ in range(20):
                    env = account_pool.build_account_env(self.priv, aid, base_env={"HOME": "/home/colab"})
                    results[aid] = env["HOME"]
            except Exception as exc:
                errors.append(exc)

        threads = [threading.Thread(target=_worker, args=(aid,)) for aid in ("default", "acct-2", "acct-3", "acct-4", "acct-5")]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errors, [])
        self.assertEqual(results["default"], "/home/colab")
        for i in range(2, 6):
            self.assertTrue(results[f"acct-{i}"].endswith(f"/accounts/acct-{i}/home"))

    def test_strict_ocr_fixes_and_cloud_occupied_account_block(self):
        """覆盖严格审查回归点与云端已有/未认领机器禁开硬约束。"""
        import shutil as _shutil
        import time as _time
        from app import gateway

        # 1. 非默认账号沙箱必须自动生成 0600 SSH 密钥对
        ok_add, _, a2 = account_pool.add_account(self.priv, label="二号机")
        self.assertTrue(ok_add)
        home2 = account_pool.ensure_account_sandbox(self.priv, a2["id"])
        if _shutil.which("ssh-keygen"):
            self.assertTrue((home2 / ".ssh" / "id_ed25519").is_file())
            self.assertTrue((home2 / ".ssh" / "id_ed25519.pub").is_file())
            self.assertEqual(os.stat(home2 / ".ssh" / "id_ed25519").st_mode & 0o777, 0o600)

        # 2. 非法 account_id 绝不能静默回退到 default 主账号
        self.assertEqual(account_pool.parse_account_id("../escape"), ("", False))
        self.assertEqual(account_pool.parse_account_id("acct bad!"), ("", False))
        self.assertEqual(account_pool.parse_account_id(""), ("default", True))
        res_bad_logout = server.setup_colab_logout("../escape")
        self.assertFalse(res_bad_logout["ok"])
        self.assertIn("无效", res_bad_logout["msg"])
        res_bad_stop = server.stop_single_instance(session_name="g4-ninfer", account_id="../escape")
        self.assertFalse(res_bad_stop["ok"])

        # 3. 账号命名空间隔离键
        self.assertEqual(account_pool.account_scoped_key("default", "g4-ninfer"), "g4-ninfer")
        self.assertEqual(account_pool.account_scoped_key("acct-2", "g4-ninfer"), "acct-2--g4-ninfer")

        # 4. 统一网关路由表必须扫描全部 1..5 槽位
        (self.priv / "slot-4.status.json").write_text(
            json.dumps({"slot_id": 4, "state": "online", "internal_port": 18104, "model_id": "m4", "session": "g4-ninfer-4"}),
            encoding="utf-8",
        )
        (self.priv / "slot-5.status.json").write_text(
            json.dumps({"slot_id": 5, "state": "online", "internal_port": 18105, "model_id": "m5", "session": "h100-ninfer-5"}),
            encoding="utf-8",
        )
        with mock.patch.object(server, "list_active_slot_workers", return_value={4: 44444, 5: 55555}):
            routes45 = server.build_gateway_routes()
        self.assertEqual({r["internal_port"] for r in routes45}, {18104, 18105})

        # 5. 云端已有未认领孤儿机器时严禁继续新开机器（409）
        cfg = {
            "machines": [
                {"slot_id": 1, "label": "机器 #1", "accountId": "default", "gpuPool": ["g4"], "keepaliveOnly": True},
                {"slot_id": 2, "label": "机器 #2", "accountId": "acct-2", "gpuPool": ["g4"], "keepaliveOnly": True},
            ]
        }
        orphan_cloud = {
            "known": True,
            "items": [{"name": "?", "orphaned": True, "endpoint": "gpu-g4-s-use5c1-ext999", "hardware": "G4"}],
            "error": "",
        }
        busy_usage = {"known": True, "balance": 2000.0, "rate": 12.35, "assignments": 1, "error": ""}
        with mock.patch.object(server, "list_active_slot_workers", return_value={}), \
             mock.patch.object(server, "get_account_usage", return_value=busy_usage), \
             mock.patch.object(server, "get_account_cloud_sessions", return_value=orphan_cloud):
            ok_occ, msg_occ, code_occ = server.start_independent_slot(1, cfg)
            self.assertFalse(ok_occ)
            self.assertEqual(code_occ, 409)
            self.assertIn("1 账号 1 台机器", msg_occ)
            self.assertIn("gpu-g4-s-use5c1-ext999", msg_occ)

        with mock.patch.object(server, "list_active_slot_workers", return_value={}), \
             mock.patch.object(server, "get_account_usage", return_value=busy_usage), \
             mock.patch.object(server, "get_account_cloud_sessions", return_value={"known": True, "items": [], "error": ""}):
            ok_occ2, msg_occ2, code_occ2 = server.start_independent_slot(2, cfg)
            self.assertFalse(ok_occ2)
            self.assertEqual(code_occ2, 409)
            self.assertIn("1 账号 1 台机器", msg_occ2)

        ov = server.get_accounts_overview(cfg, default_usage=busy_usage, default_cloud=orphan_cloud)
        def_ov = next(x for x in ov if x["id"] == "default")
        self.assertTrue(def_ov["cloud_occupied"])
        self.assertTrue(def_ov["has_orphan"])
        self.assertIn("gpu-g4-s-use5c1-ext999", def_ov["cloud_occupied_reason"])

        # 6. _get_extra_account_snapshot 并发单飞（Singleflight）
        calls = []

        def _slow_probe(aid):
            calls.append(aid)
            _time.sleep(0.08)
            return (
                {"known": True, "balance": 50.0, "rate": 0.0, "assignments": 0, "error": ""},
                {"known": True, "items": [], "error": ""},
            )

        server._invalidate_account_probe_cache("acct-2")
        with mock.patch.object(server, "_probe_extra_account_cli", side_effect=_slow_probe):
            ts = [threading.Thread(target=server._get_extra_account_snapshot, args=("acct-2", False)) for _ in range(5)]
            for t in ts:
                t.start()
            for t in ts:
                t.join()
        self.assertEqual(len(calls), 1, f"Singleflight 失效，实际触发 {len(calls)} 次探测")

        # 7. OAuth 进行中删除账号：一方面删号会立刻清理该账号进行中 flow；另一方面即使在换取 TOCTOU 窗口内删号，setup_colab_finish 也必须拒绝且不得复活沙箱目录
        fid = "flow_deleted_test"
        with server._OAUTH_FLOWS_LOCK:
            server._COLAB_OAUTH_FLOWS[fid] = {"flow": mock.Mock(), "created": _time.monotonic(), "account_id": "acct-2"}
        del_res = server.delete_colab_account_safe("acct-2")
        self.assertTrue(del_res["ok"])
        fin_res = server.setup_colab_finish(fid, "4/0fake_oauth_code_123456")
        self.assertFalse(fin_res["ok"])
        self.assertIn("已过期", fin_res["msg"])
        self.assertFalse((self.priv / "accounts" / "acct-2").exists())

        # 模拟换取瞬间账号刚被删除的 TOCTOU 竞态窗口（flow 尚未被 pop 前被取出）
        fid2 = "flow_deleted_toctou_test"
        with server._OAUTH_FLOWS_LOCK:
            server._COLAB_OAUTH_FLOWS[fid2] = {"flow": mock.Mock(), "created": _time.monotonic(), "account_id": "acct-2"}
        fin_res2 = server.setup_colab_finish(fid2, "4/0fake_oauth_code_123456")
        self.assertFalse(fin_res2["ok"])
        self.assertIn("已被删除", fin_res2["msg"])
        self.assertFalse((self.priv / "accounts" / "acct-2").exists())

        # 8. gateway 双重编码路径穿越拒绝 & model_catalog 明确 404 拒绝伪造小体积
        self.assertTrue(gateway._has_unsafe_path_chars("/v1/%252e%252e/secret"))
        with mock.patch.object(model_catalog, "list_hf_model_files", return_value={"ok": False, "http_status": 404, "msg": "仓库不存在"}):
            with self.assertRaises(ValueError):
                model_catalog.normalize_selected_model(
                    {
                        "name": "fake.gguf",
                        "source": "hf",
                        "hf_repo": "nobody/not-exist-404",
                        "hf_file": "fake.gguf",
                        "size": 1024,
                    },
                    strict=True,
                    verify_remote_hf=True,
                )

    def test_cli_daily_window_stop_releases_extra_accounts(self):
        """验证 CLI `daily-window.sh stop` 遍历非默认账号沙箱释放云端会话，且测试产物全放受管临时目录。"""
        ok_add, _, a2 = account_pool.add_account(self.priv, label="二号机")
        self.assertTrue(ok_add)
        home2 = account_pool.ensure_account_sandbox(self.priv, a2["id"])
        kr2 = home2 / ".local" / "share" / "python_keyring" / "keyring_pass.cfg"
        kr2.write_text("[google-colab-cli]\noauth_token = fake-token-acct2\n", encoding="utf-8")

        bin_tmp = tempfile.TemporaryDirectory(prefix="colab-fake-bin-")
        self.addCleanup(bin_tmp.cleanup)
        fake_bin = Path(bin_tmp.name) / "bin"
        fake_bin.mkdir(parents=True, exist_ok=True)
        call_log = Path(bin_tmp.name) / "colab_calls.log"
        fake_colab = fake_bin / "colab"
        fake_colab.write_text(
            "#!/bin/bash\n"
            f"printf '%s|%s\\n' \"$HOME\" \"$*\" >> {json.dumps(str(call_log))}\n"
            "if [ \"$1\" = \"sessions\" ]; then\n"
            "  if [[ \"$HOME\" == *\"/accounts/acct-2/home\" ]]; then\n"
            "    echo '  [g4-ninfer] G4 (gpu-g4-s-acct2xyz)'\n"
            "  fi\n"
            "  exit 0\n"
            "fi\n"
            "exit 0\n",
            encoding="utf-8",
        )
        os.chmod(fake_colab, 0o755)

        env = os.environ.copy()
        env["COLAB_PRIVATE_DIR"] = str(self.priv)
        env["PATH"] = f"{fake_bin}:{env.get('PATH', '')}"
        proc = subprocess.run(
            ["bash", str(ROOT / "scripts" / "ninfer" / "daily-window.sh"), "stop"],
            env=env,
            capture_output=True,
            text=True,
            timeout=25,
        )
        self.assertEqual(proc.returncode, 0, f"stdout={proc.stdout}\nstderr={proc.stderr}")
        calls = call_log.read_text(encoding="utf-8").splitlines()
        self.assertTrue(
            any("/accounts/acct-2/home|stop -s g4-ninfer" in ln for ln in calls),
            f"未检测到非默认账号 acct-2 隔离沙箱的 colab stop 调用：{calls}",
        )

    def test_default_account_full_logout_and_all_running_blockers(self):
        """验证 default 主账号全路径清除（完全隔离宿主机）及全部运行态防护（含传统调度、独立保活与全局停机硬拦截）。"""
        account_pool.update_account(self.priv, "default", email="main@example.com")
        self.fake_kr_store[("google-colab-cli", "oauth_token")] = '{"token":"kr-main"}'
        kr_plain = self.fake_home / ".local" / "share" / "python_keyring" / "keyring_pass.cfg"
        kr_plain.write_text("[google-colab-cli]\noauth_token = plain-main\n", encoding="utf-8")
        legacy_tok = self.fake_home / ".config" / "colab-cli" / "token.json"
        legacy_tok.write_text('{"access_token":"legacy-main"}', encoding="utf-8")
        proj_def = account_pool.get_account_project_cache_path(self.priv, "default")
        rate_def = account_pool.get_account_rate_cache_path(self.priv, "default")
        proj_def.write_text("proj-main", encoding="utf-8")
        rate_def.write_text('{"cooldown_until": 9999999999}', encoding="utf-8")

        with server._OAUTH_FLOWS_LOCK:
            server._COLAB_OAUTH_FLOWS["flow-default"] = {"account_id": "default", "created": 1e12}

        _, req = self._start_test_http()

        # 1) 全局停机进行中：即使 force=True 也必须硬拒 409 system_stopping
        with mock.patch.object(server, "is_stopping", return_value=True):
            st_stop, body_stop = req("POST", "/api/setup/colab/logout", {"account_id": "default", "force": True})
            self.assertEqual(st_stop, 409, body_stop)
            self.assertEqual(body_stop.get("code"), "system_stopping")
            self.assertNotIn("status", body_stop)

        # 2) 传统单机调度窗口占用：默认拒绝 409
        with mock.patch.object(server, "is_stopping", return_value=False), \
             mock.patch.object(server, "get_running_process", return_value=(54321, "running")):
            st_leg, body_leg = req("POST", "/api/setup/colab/logout", {"account_id": "default"})
            self.assertEqual(st_leg, 409, body_leg)
            self.assertEqual(body_leg.get("code"), "account_running")
            self.assertIn("调度窗口", body_leg.get("msg", ""))

        # 2.5) 宿主机调度窗口占用（get_external_runtime 真实键名 available + active）：默认拒绝 409
        with mock.patch.object(server, "is_stopping", return_value=False), \
             mock.patch.object(server, "get_running_process", return_value=(None, "")), \
             mock.patch.object(server, "get_external_runtime", return_value={"available": True, "active": True}):
            st_ext, body_ext = req("POST", "/api/setup/colab/logout", {"account_id": "default"})
            self.assertEqual(st_ext, 409, body_ext)
            self.assertEqual(body_ext.get("code"), "account_running")
            self.assertIn("宿主机调度窗口", body_ext.get("msg", ""))

        # 3) 真实存活独立保活进程（写入当前进程 PID）：默认拒绝 409
        ka_pid = self.priv / "keepalive-g4-ninfer.pid"
        ka_pid.write_text(str(os.getpid()), encoding="utf-8")
        with mock.patch.object(server, "is_stopping", return_value=False), \
             mock.patch.object(server, "get_running_process", return_value=(None, "")):
            st_ka, body_ka = req("POST", "/api/setup/colab/logout", {"account_id": "default"})
            self.assertEqual(st_ka, 409, body_ka)
            self.assertEqual(body_ka.get("code"), "account_running")
            self.assertIn("独立保活", body_ka.get("msg", ""))
        ka_pid.unlink(missing_ok=True)

        # 4) 空闲时正常清除 default 全部凭据、缓存与 OAuth 会话
        with mock.patch.object(server, "is_stopping", return_value=False), \
             mock.patch.object(server, "get_running_process", return_value=(None, "")), \
             mock.patch.object(server, "get_colab_usage", return_value={"known": False, "balance": None, "rate": None, "assignments": 0, "error": ""}), \
             mock.patch.object(server, "get_cloud_sessions", return_value={"known": True, "items": [], "error": ""}):
            st_ok, body_ok = req("POST", "/api/setup/colab/logout", {"account_id": "default", "clear_project_cache": True})
        self.assertEqual(st_ok, 200, body_ok)
        self.assertTrue(body_ok.get("ok"))
        self.assertNotIn("status", body_ok)
        self.assertEqual(self.fake_kr_store, {})
        self.assertFalse(kr_plain.exists())
        self.assertFalse(legacy_tok.exists())
        self.assertFalse(proj_def.exists())
        self.assertFalse(rate_def.exists())
        self.assertEqual(account_pool.get_account(self.priv, "default")["email"], "")
        self.assertFalse(account_pool.has_account_token(self.priv, "default"))
        with server._OAUTH_FLOWS_LOCK:
            self.assertNotIn("flow-default", server._COLAB_OAUTH_FLOWS)

    def test_colab_logout_clears_project_cache_oauth_flow_and_guards_running_slot(self):
        """单账号清除登录态（真实非 mock 清除）：验证运行中槽位 409 防护、强制清除、项目/冷却缓存清理，且零触碰兄弟账号。"""
        ok2, _, a2 = account_pool.add_account(self.priv, label="副号-B")
        ok3, _, a3 = account_pool.add_account(self.priv, label="副号-C")
        self.assertTrue(ok2 and ok3)
        account_pool.update_account(self.priv, a2["id"], email="b@example.com")
        account_pool.update_account(self.priv, a3["id"], email="c@example.com")

        home2 = account_pool.ensure_account_sandbox(self.priv, a2["id"])
        home3 = account_pool.ensure_account_sandbox(self.priv, a3["id"])
        (home2 / ".local" / "share" / "python_keyring" / "keyring_pass.cfg").write_text(
            "[google-colab-cli]\noauth_token = tok-b\n", encoding="utf-8"
        )
        (home3 / ".local" / "share" / "python_keyring" / "keyring_pass.cfg").write_text(
            "[google-colab-cli]\noauth_token = tok-c\n", encoding="utf-8"
        )
        proj2 = account_pool.get_account_project_cache_path(self.priv, a2["id"])
        proj3 = account_pool.get_account_project_cache_path(self.priv, a3["id"])
        rate2 = account_pool.get_account_rate_cache_path(self.priv, a2["id"])
        rate3 = account_pool.get_account_rate_cache_path(self.priv, a3["id"])
        proj2.write_text("proj-b", encoding="utf-8")
        proj3.write_text("proj-c", encoding="utf-8")
        rate2.write_text('{"cooldown_until": 123}', encoding="utf-8")
        rate3.write_text('{"cooldown_until": 456}', encoding="utf-8")

        with server._OAUTH_FLOWS_LOCK:
            server._COLAB_OAUTH_FLOWS["flow-b"] = {"account_id": a2["id"], "created": 1e12}
            server._COLAB_OAUTH_FLOWS["flow-c"] = {"account_id": a3["id"], "created": 1e12}

        _, req = self._start_test_http()
        with mock.patch.object(server, "list_active_slot_workers", return_value={2: 12345}), \
             mock.patch.object(server, "_get_running_slot_account_id", side_effect=lambda sid: a2["id"] if sid == 2 else "default"), \
             mock.patch.object(server, "get_colab_usage", return_value={"known": False, "balance": None, "rate": None, "assignments": 0, "error": ""}), \
             mock.patch.object(server, "get_cloud_sessions", return_value={"known": True, "items": [], "error": ""}), \
             mock.patch.object(server, "_get_extra_account_snapshot", return_value=({"known": False, "balance": None, "rate": None, "assignments": 0, "error": ""}, {"known": True, "items": [], "error": ""})):
            # 1) 运行中槽位默认 409 拦截，凭据完好且无内部 status 键泄漏
            st409, body409 = req("POST", "/api/setup/colab/logout", {"account_id": a2["id"]})
            self.assertEqual(st409, 409, body409)
            self.assertEqual(body409.get("code"), "account_running")
            self.assertEqual(body409.get("running_slot_ids"), [2])
            self.assertNotIn("status", body409)
            self.assertTrue(proj2.is_file())
            self.assertTrue(rate2.is_file())

            # 2) force=True 强制真实清除 acct-2，绝不触动 acct-3
            st200, body200 = req(
                "POST", "/api/setup/colab/logout",
                {"account_id": a2["id"], "clear_project_cache": True, "force": True},
            )
            self.assertEqual(st200, 200, body200)
            self.assertTrue(body200.get("ok"))
            self.assertFalse(account_pool.has_account_token(self.priv, a2["id"]))
            self.assertFalse(proj2.is_file())
            self.assertFalse(rate2.is_file())
            self.assertTrue(account_pool.has_account_token(self.priv, a3["id"]))
            self.assertTrue(proj3.is_file())
            self.assertTrue(rate3.is_file())
            self.assertEqual(account_pool.get_account(self.priv, a2["id"])["email"], "")
            self.assertEqual(account_pool.get_account(self.priv, a3["id"])["email"], "c@example.com")
            with server._OAUTH_FLOWS_LOCK:
                self.assertNotIn("flow-b", server._COLAB_OAUTH_FLOWS)
                self.assertIn("flow-c", server._COLAB_OAUTH_FLOWS)

    def test_strict_http_param_validation_auth_csrf_and_no_status_leak(self):
        """验证 3 个清除接口的 401 令牌鉴权、403 CSRF 防护、严格布尔/account_id 校验与 null 默认值回退。"""
        ok2, _, a2 = account_pool.add_account(self.priv, label="鉴权与参数边界号")
        self.assertTrue(ok2)
        home2 = account_pool.ensure_account_sandbox(self.priv, a2["id"])
        kr2 = home2 / ".local" / "share" / "python_keyring" / "keyring_pass.cfg"
        kr2.write_text("[google-colab-cli]\noauth_token = must-stay\n", encoding="utf-8")
        rclone_conf = self.priv / "credentials" / "rclone.conf"
        rclone_conf.write_text("[gdrive]\ntype = drive\n", encoding="utf-8")

        _, req = self._start_test_http()

        # 1) 开启 CONSOLE_AUTH_TOKEN 时，未带令牌全部 401 且零副作用
        with mock.patch.object(server, "CONSOLE_AUTH_TOKEN", "secret-console-tok"):
            for ep, body in (
                ("/api/setup/colab/logout", {"account_id": a2["id"]}),
                ("/api/setup/colab/logout-all", {}),
                ("/api/setup/drive/clear", {}),
            ):
                st401, b401 = req("POST", ep, body)
                self.assertEqual(st401, 401, (ep, b401))
        self.assertTrue(account_pool.has_account_token(self.priv, a2["id"]))
        self.assertTrue(rclone_conf.is_file())

        # 2) 跨站 Origin 全部 403 且零副作用
        for ep, body in (
            ("/api/setup/colab/logout", {"account_id": a2["id"]}),
            ("/api/setup/colab/logout-all", {}),
            ("/api/setup/drive/clear", {}),
        ):
            st403, b403 = req("POST", ep, body, origin="https://evil.example")
            self.assertEqual(st403, 403, (ep, b403))
        self.assertTrue(account_pool.has_account_token(self.priv, a2["id"]))
        self.assertTrue(rclone_conf.is_file())

        # 3) 严格参数类型校验：字符串 "false" 绝不转为 True，非法类型直接 400 且无 status 键泄漏
        for ep, bad_body in (
            ("/api/setup/colab/logout", {"account_id": a2["id"], "force": "not-a-bool"}),
            ("/api/setup/colab/logout", {"account_id": a2["id"], "clear_project_cache": []}),
            ("/api/setup/colab/logout", {"account_id": 0}),
            ("/api/setup/colab/logout", {"account_id": False}),
            ("/api/setup/colab/logout", {"account_id": []}),
            ("/api/setup/colab/logout", {"account_id": "../escape"}),
            ("/api/setup/colab/logout", {"account_id": "acct-99"}),
            ("/api/setup/colab/logout-all", {"skip_running": "maybe"}),
            ("/api/setup/colab/logout-all", {"remove_empty_extra": {}}),
            ("/api/setup/drive/clear", {"disable_auto_cache": "invalid"}),
            ("/api/setup/drive/clear", {"reset_drive_dir": 2}),
        ):
            st400, b400 = req("POST", ep, bad_body)
            self.assertEqual(st400, 400, (ep, bad_body, b400))
            self.assertFalse(b400.get("ok"))
            self.assertNotIn("status", b400)

        # 4) "false" 字符串精确解析为 False（不会绕过运行中防护） & null 回退安全默认 True
        with mock.patch.object(server, "list_active_slot_workers", return_value={1: 77777}), \
             mock.patch.object(server, "_get_running_slot_account_id", return_value=a2["id"]), \
             mock.patch.object(server, "get_colab_usage", return_value={"known": False, "balance": None, "rate": None, "assignments": 0, "error": ""}), \
             mock.patch.object(server, "get_cloud_sessions", return_value={"known": True, "items": [], "error": ""}), \
             mock.patch.object(server, "_get_extra_account_snapshot", return_value=({"known": False, "balance": None, "rate": None, "assignments": 0, "error": ""}, {"known": True, "items": [], "error": ""})):
            st_f, b_f = req("POST", "/api/setup/colab/logout", {"account_id": a2["id"], "force": "false"})
            self.assertEqual(st_f, 409, b_f)
            self.assertEqual(b_f.get("code"), "account_running")

            st_null, b_null = req(
                "POST", "/api/setup/colab/logout-all",
                {"skip_running": None, "remove_empty_extra": "false"},
            )
            self.assertEqual(st_null, 200, b_null)
            self.assertEqual([s["id"] for s in b_null.get("skipped_running_accounts") or []], [a2["id"]])
            self.assertTrue(account_pool.has_account_token(self.priv, a2["id"]))

    def test_colab_logout_all_full_branches_and_bound_slot_protection(self):
        """批量清空：验证运行中跳过、已绑定机器槽位保护、未绑定空槽删除、保留项目缓存以及 skip_running=False 分支。"""
        ok2, _, a2 = account_pool.add_account(self.priv, label="运行号")
        ok3, _, a3 = account_pool.add_account(self.priv, label="已绑槽位号")
        ok4, _, a4 = account_pool.add_account(self.priv, label="未绑空闲号")
        self.assertTrue(ok2 and ok3 and ok4)

        for aid, em in ((a2["id"], "run@example.com"), (a3["id"], "bound@example.com"), (a4["id"], "free@example.com")):
            account_pool.update_account(self.priv, aid, email=em)
            h = account_pool.ensure_account_sandbox(self.priv, aid)
            (h / ".local" / "share" / "python_keyring" / "keyring_pass.cfg").write_text(
                f"[google-colab-cli]\noauth_token = tok-{aid}\n", encoding="utf-8"
            )
            account_pool.get_account_project_cache_path(self.priv, aid).write_text(f"p-{aid}", encoding="utf-8")

        # 将 a3 绑定到机器 #2，a4 不绑定
        cfg = server.load_config()
        cfg["machines"] = [
            {"slot_id": 1, "label": "机器 #1", "accountId": a2["id"], "gpuPool": ["g4"], "keepaliveOnly": True},
            {"slot_id": 2, "label": "机器 #2", "accountId": a3["id"], "gpuPool": ["g4"], "keepaliveOnly": True},
        ]
        server.save_config(cfg)

        _, req = self._start_test_http()
        with mock.patch.object(server, "list_active_slot_workers", return_value={1: 23456}), \
             mock.patch.object(server, "_get_running_slot_account_id", return_value=a2["id"]), \
             mock.patch.object(server, "get_colab_usage", return_value={"known": False, "balance": None, "rate": None, "assignments": 0, "error": ""}), \
             mock.patch.object(server, "get_cloud_sessions", return_value={"known": True, "items": [], "error": ""}), \
             mock.patch.object(server, "_get_extra_account_snapshot", return_value=({"known": False, "balance": None, "rate": None, "assignments": 0, "error": ""}, {"known": True, "items": [], "error": ""})):
            # 1) clear_project_cache=False, remove_empty_extra=False：仅清令牌、保留项目缓存与全部子槽位
            st1, b1 = req(
                "POST", "/api/setup/colab/logout-all",
                {"skip_running": True, "clear_project_cache": False, "remove_empty_extra": False},
            )
            self.assertEqual(st1, 200, b1)
            self.assertTrue(b1.get("ok"))
            self.assertEqual([s["id"] for s in b1.get("skipped_running_accounts") or []], [a2["id"]])
            self.assertEqual(b1.get("removed_accounts"), [])
            # a3/a4 令牌已清但项目缓存仍保留，槽位均保留
            self.assertFalse(account_pool.has_account_token(self.priv, a3["id"]))
            self.assertTrue(account_pool.get_account_project_cache_path(self.priv, a3["id"]).is_file())
            self.assertIsNotNone(account_pool.get_account(self.priv, a4["id"]))

            # 2) clear_project_cache=True, remove_empty_extra=True：仅删除未绑定的 a4，保留已绑定槽位 a3 与运行中 a2
            st2, b2 = req(
                "POST", "/api/setup/colab/logout-all",
                {"skip_running": True, "clear_project_cache": True, "remove_empty_extra": True},
            )
            self.assertEqual(st2, 200, b2)
            self.assertTrue(b2.get("ok"))
            self.assertEqual([r["id"] for r in b2.get("removed_accounts") or []], [a4["id"]])
            self.assertIsNotNone(account_pool.get_account(self.priv, a3["id"]))
            self.assertFalse(account_pool.get_account_project_cache_path(self.priv, a3["id"]).is_file())
            self.assertIsNone(account_pool.get_account(self.priv, a4["id"]))
            # 运行中 a2 仍完好无损
            self.assertTrue(account_pool.has_account_token(self.priv, a2["id"]))
            self.assertEqual(account_pool.get_account(self.priv, a2["id"])["email"], "run@example.com")

            # 3) skip_running=False：允许强制清掉运行中 a2 的本地令牌，但绝不删除正在运行的 a2 沙箱槽位
            st3, b3 = req(
                "POST", "/api/setup/colab/logout-all",
                {"skip_running": False, "clear_project_cache": True, "remove_empty_extra": True},
            )
            self.assertEqual(st3, 200, b3)
            self.assertTrue(b3.get("ok"))
            self.assertFalse(account_pool.has_account_token(self.priv, a2["id"]))
            self.assertIsNotNone(account_pool.get_account(self.priv, a2["id"]))

    def test_drive_clear_full_branches_real_rclone_quick_session_and_error_surfacing(self):
        """Drive 清除全分支：真实 rclone.conf、真实活跃快捷授权子进程终止、保留默认参数分支及落盘失败 500 透出。"""
        rclone_conf = self.priv / "credentials" / "rclone.conf"
        snap = model_catalog._drive_snapshot_file(self.priv)
        rclone_conf.write_text("[gdrive]\ntype = drive\ntoken = {\"access_token\":\"x\"}\n", encoding="utf-8")
        snap.write_text('{"models":[]}', encoding="utf-8")

        cfg = server.load_config()
        cfg["autoCacheDrive"] = True
        cfg["driveModelsDir"] = "Custom_Models_Dir"
        cfg["machines"] = [
            {"slot_id": 1, "label": "机器 #1", "accountId": "default", "gpuPool": ["g4"], "autoCacheDrive": True}
        ]
        server.save_config(cfg)

        # 启动真实子进程挂到 _DRIVE_QUICK_AUTH_SESSION，验证清除时被真实终止
        quick_proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
        self.addCleanup(lambda: (quick_proc.kill(), quick_proc.wait()) if quick_proc.poll() is None else None)
        with server._DRIVE_QUICK_AUTH_LOCK:
            server._DRIVE_QUICK_AUTH_SESSION = {"id": "dq-live", "proc": quick_proc, "status": "waiting"}
        with server._OAUTH_FLOWS_LOCK:
            server._DRIVE_OAUTH_FLOWS["st-demo"] = {"created": 1e12}

        _, req = self._start_test_http()

        # 1) 显式 disable_auto_cache=False, reset_drive_dir=False：清 rclone.conf/快照/快捷会话，保留配置
        st_def, b_def = req("POST", "/api/setup/drive/clear", {"disable_auto_cache": False, "reset_drive_dir": False})
        self.assertEqual(st_def, 200, b_def)
        self.assertTrue(b_def.get("ok"))
        self.assertFalse(rclone_conf.is_file())
        self.assertFalse(snap.is_file())
        self.assertIn("进行中的 Drive 一键授权流", b_def.get("cleared_items") or [])
        self.assertIsNotNone(quick_proc.poll())
        with server._OAUTH_FLOWS_LOCK:
            self.assertEqual(len(server._DRIVE_OAUTH_FLOWS), 0)
        cfg_mid = server.load_config()
        self.assertTrue(cfg_mid.get("autoCacheDrive"))
        self.assertEqual(cfg_mid.get("driveModelsDir"), "Custom_Models_Dir")

        # 2) /api/setup/status 仍能识别残留的自定义目录（has_any_local_state=True）
        st_s, status_mid = req("GET", "/api/setup/status")
        self.assertEqual(st_s, 200, status_mid)
        drv_mid = status_mid.get("drive") or {}
        self.assertFalse(drv_mid.get("configured"))
        self.assertTrue(drv_mid.get("has_any_local_state"))
        self.assertTrue(drv_mid.get("custom_dir_set"))

        # 3) save_config 抛出 OSError 时必须真实返回 HTTP 500 + ok=False，绝不假成功
        with mock.patch.object(server, "save_config", side_effect=OSError("disk full")):
            st_err, b_err = req(
                "POST", "/api/setup/drive/clear",
                {"disable_auto_cache": True, "reset_drive_dir": True},
            )
        self.assertEqual(st_err, 500, b_err)
        self.assertFalse(b_err.get("ok"))
        self.assertTrue(len(b_err.get("errors") or []) > 0)
        self.assertNotIn("status", b_err)

        # 4) 恢复正常后执行 disable_auto_cache=True + reset_drive_dir=True -> 彻底归零
        st_c, body_c = req(
            "POST", "/api/setup/drive/clear",
            {"disable_auto_cache": True, "reset_drive_dir": True},
        )
        self.assertEqual(st_c, 200, body_c)
        self.assertTrue(body_c.get("ok"))
        self.assertGreaterEqual(body_c.get("disabled_auto_cache_count", 0), 2)
        self.assertTrue(body_c.get("reset_drive_dir"))

        cfg_after = server.load_config()
        self.assertFalse(cfg_after.get("autoCacheDrive"))
        self.assertFalse(cfg_after["machines"][0].get("autoCacheDrive"))
        self.assertEqual(model_catalog._drive_models_dir(self.priv), "LLM_Models")

        st_s2, status_after = req("GET", "/api/setup/status")
        self.assertEqual(st_s2, 200)
        self.assertFalse((status_after.get("drive") or {}).get("has_any_local_state"))

    def test_accounts_overview_reports_rate_cache_and_local_state_items(self):
        """验证仅残留 .colab-api-rate-{aid}.json 时 get_accounts_overview 仍准确暴露可清除本地状态。"""
        ok2, _, a2 = account_pool.add_account(self.priv, label="仅冷却残留号")
        self.assertTrue(ok2)
        rate2 = account_pool.get_account_rate_cache_path(self.priv, a2["id"])
        rate2.write_text('{"cooldown_until": 9999999999}', encoding="utf-8")

        ov = server.get_accounts_overview(
            server.load_config(),
            default_usage={"known": False, "balance": None, "rate": None, "assignments": 0, "error": ""},
            default_cloud={"known": True, "items": [], "error": ""},
        )
        a2_ov = next(x for x in ov if x["id"] == a2["id"])
        self.assertFalse(a2_ov["token_present"])
        self.assertFalse(a2_ov["has_project_cache"])
        self.assertTrue(a2_ov["has_rate_cache"])
        self.assertTrue(a2_ov["has_any_local_state"])
        self.assertIn("API 退避冷却状态", a2_ov["local_state_items"])

    def test_standalone_keepalive_gone_triggers_auto_reapply_and_manual_stop_disarms(self):
        """回归 VPS 24h 强退：独立保活下线(GONE)按 reapply=true 自动续抢，旧 GONE/人工停机/reapply=false 绝不误抢，409 自动退避重试。"""
        import time as _time

        cfg = server.load_config()
        cfg["reapply"] = True
        cfg["gpuPool"] = ["g4", "h100", "a100"]
        server.save_config(cfg)

        meta_path = server._keepalive_meta_path("g4-ninfer", account_id="default")
        st_path = self.priv / "keepalive-g4-ninfer.status"

        # 1) 启动独立保活自动布防 .meta.json
        with mock.patch.object(server, "is_keepalive_running", return_value=False), \
             mock.patch.object(server.subprocess, "Popen", return_value=mock.Mock()):
            ok_ka, _ = server.start_session_keepalive("g4-ninfer", cfg=cfg, account_id="default")
        self.assertTrue(ok_ka)
        self.assertTrue(meta_path.is_file())

        # 2) 保活进程仍在运行 -> 绝不触发续抢
        with mock.patch.object(server, "is_keepalive_running", return_value=True), \
             mock.patch.object(server, "start_independent_slot") as m_start:
            res_run = server.maybe_reapply_gone_keepalive()
            self.assertEqual(res_run.get("triggered"), [])
            m_start.assert_not_called()

        # 3) 历史残留旧 GONE 文件（mtime 远早于 armed_at）-> 绝不误触发
        st_path.write_text("GONE 2026-12-28 01:00:00 old\n", encoding="utf-8")
        old_ts = _time.time() - 3600
        os.utime(st_path, (old_ts, old_ts))
        with mock.patch.object(server, "is_keepalive_running", return_value=False), \
             mock.patch.object(server, "start_independent_slot") as m_start:
            server.maybe_reapply_gone_keepalive()
            m_start.assert_not_called()

        # 4) 刚下线瞬间遇 409 冲突 -> 保留布防并递增 retries 等待下一轮重试
        st_path.write_text("GONE 2026-12-29 09:31:16 会话不在列表\n", encoding="utf-8")
        with mock.patch.object(server, "is_keepalive_running", return_value=False), \
             mock.patch.object(server, "list_active_slot_workers", return_value={}), \
             mock.patch.object(server, "get_running_process", return_value=(None, "")), \
             mock.patch.object(server, "get_external_runtime", return_value={"available": False, "active": False}), \
             mock.patch.object(server, "get_cloud_sessions", return_value={"known": True, "items": [], "error": ""}), \
             mock.patch.object(server, "get_colab_usage", return_value={"known": True, "balance": 100.0, "rate": 0.0, "assignments": 0, "error": ""}), \
             mock.patch.object(server, "start_independent_slot", return_value=(False, "云端暂未释放", 409)):
            res_409 = server.maybe_reapply_gone_keepalive()
            self.assertEqual(res_409.get("triggered"), [])
            self.assertTrue(meta_path.is_file())
            self.assertEqual(json.loads(meta_path.read_text(encoding="utf-8"))["retries"], 1)

        # 5) 下一轮 200 成功拉起槽位 #1 -> 立即撤防 .meta.json，再次调用绝不重复触发
        with mock.patch.object(server, "is_keepalive_running", return_value=False), \
             mock.patch.object(server, "list_active_slot_workers", return_value={}), \
             mock.patch.object(server, "get_running_process", return_value=(None, "")), \
             mock.patch.object(server, "get_external_runtime", return_value={"available": False, "active": False}), \
             mock.patch.object(server, "get_cloud_sessions", return_value={"known": True, "items": [], "error": ""}), \
             mock.patch.object(server, "get_colab_usage", return_value={"known": True, "balance": 100.0, "rate": 0.0, "assignments": 0, "error": ""}), \
             mock.patch.object(server, "start_independent_slot", return_value=(True, "已启动", 200)) as m_start:
            res_ok = server.maybe_reapply_gone_keepalive()
            self.assertEqual(len(res_ok.get("triggered") or []), 1)
            self.assertEqual(res_ok["triggered"][0]["slot_id"], 1)
            m_start.assert_called_once()
            self.assertFalse(meta_path.exists())
            # 再次轮询无重复触发
            server.maybe_reapply_gone_keepalive()
            self.assertEqual(m_start.call_count, 1)

        # 6) 人工停止保活必须立刻撤防，即使后续出现 GONE 绝不误抢
        server._arm_keepalive_auto_reapply("g4-ninfer", account_id="default")
        self.assertTrue(meta_path.is_file())
        server.stop_session_keepalive("g4-ninfer", account_id="default")
        self.assertFalse(meta_path.exists())
        st_path.write_text("GONE 2026-12-29 10:00:00 manual\n", encoding="utf-8")
        with mock.patch.object(server, "start_independent_slot") as m_start:
            server.maybe_reapply_gone_keepalive()
            m_start.assert_not_called()

        # 7) 跨慢探针 TOCTOU：探针执行期间用户人工撤防 -> 绝不调用 start_independent_slot，也绝不复活已删 meta.json
        server._arm_keepalive_auto_reapply("g4-ninfer", account_id="default")
        st_path.write_text("GONE 2026-12-29 10:02:00 recycle\n", encoding="utf-8")

        def _probe_and_user_disarms(force=False):
            server.stop_session_keepalive("g4-ninfer", account_id="default")
            return {"known": True, "items": [], "error": ""}

        with mock.patch.object(server, "is_keepalive_running", return_value=False), \
             mock.patch.object(server, "list_active_slot_workers", return_value={}), \
             mock.patch.object(server, "get_running_process", return_value=(None, "")), \
             mock.patch.object(server, "get_external_runtime", return_value={"available": False, "active": False}), \
             mock.patch.object(server, "get_cloud_sessions", side_effect=_probe_and_user_disarms), \
             mock.patch.object(server, "get_colab_usage", return_value={"known": True, "balance": 100.0, "rate": 0.0, "assignments": 0, "error": ""}), \
             mock.patch.object(server, "start_independent_slot") as m_start:
            server.maybe_reapply_gone_keepalive()
            m_start.assert_not_called()
            self.assertFalse(meta_path.exists())

        # 8) 配置 reapply=False 时绝不自动续抢
        cfg["reapply"] = False
        server.save_config(cfg)
        server._arm_keepalive_auto_reapply("g4-ninfer", account_id="default")
        st_path.write_text("GONE 2026-12-29 10:05:00 recycle\n", encoding="utf-8")
        with mock.patch.object(server, "start_independent_slot") as m_start:
            res_dis = server.maybe_reapply_gone_keepalive()
            self.assertEqual(res_dis.get("status"), "reapply_disabled")
            m_start.assert_not_called()

    def test_drive_scan_serial_lsjson_then_about_and_transient_retry(self):
        """回归 VPS Google Drive 偶发提示：lsjson 与 about 严格串行杜绝 rclone.conf 并发抢写，偶发瞬时错自动重试，鉴权错快速失败。"""
        conf = self.priv / "credentials" / "rclone.conf"
        conf.write_text("[gdrive]\ntype = drive\n", encoding="utf-8")

        events = []
        lsjson_calls = {"n": 0}

        def _fake_run(cmd, **kwargs):
            if "lsjson" in cmd:
                lsjson_calls["n"] += 1
                events.append(f"lsjson-{lsjson_calls['n']}")
                # 第 1 次模拟偶发 429/刷新抖动失败，第 2 次成功
                if lsjson_calls["n"] == 1:
                    return mock.Mock(returncode=1, stdout="", stderr="429 rateLimitExceeded")
                return mock.Mock(
                    returncode=0,
                    stdout=json.dumps([{"Name": "demo.gguf", "Size": 1024 * 1024 * 100, "IsDir": False}]),
                    stderr="",
                )
            if "about" in cmd:
                events.append("about")
                return mock.Mock(
                    returncode=0,
                    stdout=json.dumps({"total": 1000, "used": 100, "free": 900}),
                    stderr="",
                )
            return mock.Mock(returncode=0, stdout="", stderr="")

        with mock.patch.object(model_catalog.shutil, "which", return_value="/usr/bin/rclone"), \
             mock.patch.object(model_catalog.subprocess, "run", side_effect=_fake_run), \
             mock.patch.object(model_catalog.time, "sleep") as m_sleep:
            res = model_catalog._execute_drive_scan_sync(self.priv, force=True)

        self.assertTrue(res["available"], res)
        self.assertFalse(res["stale"])
        self.assertEqual(res["error"], "")
        self.assertEqual(events, ["lsjson-1", "lsjson-2", "about"])
        m_sleep.assert_called_once_with(2.0)

        # 反例：确定性鉴权失效（invalid_grant）必须立即失败，不浪费重试也不调 about
        auth_events = []

        def _fake_auth_fail(cmd, **kwargs):
            auth_events.append("lsjson" if "lsjson" in cmd else "about")
            return mock.Mock(returncode=1, stdout="", stderr="oauth2: cannot fetch token: invalid_grant")

        with mock.patch.object(model_catalog.shutil, "which", return_value="/usr/bin/rclone"), \
             mock.patch.object(model_catalog.subprocess, "run", side_effect=_fake_auth_fail), \
             mock.patch.object(model_catalog.time, "sleep") as m_sleep2:
            res_auth = model_catalog._execute_drive_scan_sync(self.priv, force=True)

        self.assertEqual(auth_events, ["lsjson"])
        m_sleep2.assert_not_called()
        self.assertIn("invalid_grant", res_auth["error"])

    def test_colab_api_assign_resolves_uv_shebang_and_no_raw_traceback(self):
        """验证宿主机 uv/pipx 安装 colab 时能自动解析 shebang 解释器，缺包时返回清晰 ENV_ERROR 不吐原始 Traceback。"""
        import importlib.util as _ilu

        api_path = ROOT / "scripts" / "ninfer" / "colab_api_assign.py"
        spec = _ilu.spec_from_file_location("colab_api_assign_test_mod", api_path)
        mod = _ilu.module_from_spec(spec)
        assert spec.loader is not None
        spec.loader.exec_module(mod)

        # 1) 模拟 PATH 中存在指向隔离虚拟环境 python 的 colab 脚本
        bin_tmp = tempfile.TemporaryDirectory(prefix="colab-shebang-")
        self.addCleanup(bin_tmp.cleanup)
        fake_py = Path(bin_tmp.name) / "venv-python"
        fake_py.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        os.chmod(fake_py, 0o755)
        fake_colab = Path(bin_tmp.name) / "colab"
        fake_colab.write_text(f"#!{fake_py}\nprint('ok')\n", encoding="utf-8")
        os.chmod(fake_colab, 0o755)

        with mock.patch.object(mod.shutil, "which", side_effect=lambda name: str(fake_colab) if name == "colab" else None):
            self.assertEqual(mod._resolve_colab_cli_python(), str(fake_py))

        # 2) 当真正缺少 colab_cli 且无外部 colab 时，必须输出单行 ENV_ERROR 而非未捕获 Traceback
        env = os.environ.copy()
        env["_COLAB_API_REEXEC"] = "1"
        env["PATH"] = ""
        proc = subprocess.run(
            [sys.executable, "-B", str(api_path), "-s", "g4-ninfer", "--gpu", "G4"],
            env=env,
            capture_output=True,
            text=True,
            timeout=15,
        )
        # 仅在当前测试解释器未全局安装 colab_cli 时会命中 ENV_ERROR；若已安装则不应报 Traceback
        self.assertNotIn("Traceback (most recent call last):", proc.stderr)
        if proc.returncode != 0:
            self.assertIn("[colab-api]", proc.stderr)

    def test_plaintext_keyring_escaped_ini_format_detected_and_stripped(self):
        """回归：keyrings.alt==5.0.1 PlaintextKeyring 转义写入的 [google_2Dcolab_2Dcli]/oauth_5ftoken 必须被识别、纳入 overview 且可精准清理。"""
        ok2, _, a2 = account_pool.add_account(self.priv, label="二号转义测试")
        self.assertTrue(ok2)
        aid2 = a2["id"]
        home2 = account_pool.ensure_account_sandbox(self.priv, aid2)
        kr2 = home2 / ".local" / "share" / "python_keyring" / "keyring_pass.cfg"
        # 模拟 keyrings.alt.file.PlaintextKeyring 真实落盘格式（escape_for_ini + 多行 base64 值）
        kr2.write_text(
            "[google_2Dcolab_2Dcli]\n"
            "oauth_5ftoken = \n"
            "\teyJ0b2tlbiI6InNlY3JldC10b2tlbiJ9\n\n"
            "[other_2Dservice]\n"
            "keep_5fkey = keep-val\n",
            encoding="utf-8",
        )

        # 1) has_account_token 必须准确识别转义格式
        self.assertTrue(account_pool.has_account_token(self.priv, aid2))

        # 2) get_accounts_overview 必须识别出 keyring OAuth 令牌且不误判 NO_AUTH
        fake_usage = {"known": True, "balance": 120.5, "rate": 0.0, "assignments": 0, "error": ""}
        fake_cloud = {"known": True, "items": [], "error": ""}
        with mock.patch.object(server, "_has_local_colab_token", return_value=(True, True)), \
             mock.patch.object(server, "_get_extra_account_snapshot", return_value=(fake_usage, fake_cloud)):
            ov = server.get_accounts_overview(
                {"machines": []},
                default_usage=fake_usage,
                default_cloud=fake_cloud,
            )
        acct2_view = next(x for x in ov if x["id"] == aid2)
        self.assertTrue(acct2_view["token_present"])
        self.assertTrue(acct2_view["authorized"])
        self.assertIn("keyring OAuth 令牌", acct2_view["local_state_items"])
        self.assertEqual(acct2_view["readiness"]["status"], "ready")
        self.assertNotEqual(acct2_view["readiness"]["blocker_code"], "NO_AUTH")

        # 3) _strip_plaintext_keyring_token 必须彻底清理转义键并保留其他无关 section
        stripped, err = account_pool._strip_plaintext_keyring_token(kr2)
        self.assertTrue(stripped, err)
        self.assertEqual(err, "")
        self.assertFalse(account_pool.has_account_token(self.priv, aid2))
        self.assertTrue(kr2.is_file())
        remain = kr2.read_text(encoding="utf-8")
        self.assertIn("[other_2Dservice]", remain)
        self.assertNotIn("oauth_5ftoken", remain)

        # 4) 反例：save_account_oauth_token 子进程返回 0 但沙箱实际无令牌时必须抛错，绝不静默假成功
        with mock.patch.object(
            account_pool.subprocess,
            "run",
            return_value=mock.Mock(returncode=0, stdout="", stderr=""),
        ):
            with self.assertRaises(RuntimeError):
                account_pool.save_account_oauth_token(self.priv, aid2, '{"token":"missing"}')

    def test_readiness_checking_progress_no_stale_blocker_conflict(self):
        """回归：账号处于后台准入检测中时，不应拿历史阻断红框与「检测中…」状态冲突，且透出分步 check_progress。"""
        ok2, _, a2 = account_pool.add_account(self.priv, label="二号检测中")
        self.assertTrue(ok2)
        aid2 = a2["id"]
        # 预先写入一条旧的失败准入记录
        account_pool.save_account_readiness(self.priv, aid2, {
            "blocker_code": "NO_GCP_PROJECT",
            "blocker_detail": "旧的 GCP 阻断记录",
            "gcp_project": "",
            "api_enabled": False,
        })
        usage = {"known": True, "balance": 50.0, "rate": 0.0, "assignments": 0, "error": ""}
        cloud = {"known": True, "items": [], "error": ""}

        with server._ONBOARDING_INFLIGHT_LOCK:
            server._ONBOARDING_INFLIGHT.add(aid2)
        server._set_onboarding_progress(
            aid2, 2, 3, "probe_gcp", "探测 GCP 工作区与 Colab API", "步骤 2/3：正在探测 GCP 工作区…", reset_started=True
        )
        try:
            rd = server.build_account_readiness(aid2, usage, cloud, token_present=True)
            self.assertTrue(rd["checking"])
            self.assertEqual(rd["status"], "checking")
            self.assertEqual(rd["blocker_code"], "")
            self.assertIsInstance(rd.get("check_progress"), dict)
            self.assertEqual(rd["check_progress"]["step"], 2)
            self.assertEqual(rd["check_progress"]["total"], 3)
            self.assertEqual(rd["check_progress"]["stage"], "probe_gcp")
            self.assertIn("步骤 2/3", rd["check_progress"]["msg"])
            # 同账号并发再次触发同步探针时，必须安全返回 checking=True 而不覆盖进度
            dup = server.run_account_readiness_probe(aid2, run_cpu_check=True)
            self.assertFalse(dup["ok"])
            self.assertTrue(dup.get("checking"))
            self.assertEqual(server._get_onboarding_progress(aid2)["step"], 2)
        finally:
            with server._ONBOARDING_INFLIGHT_LOCK:
                server._ONBOARDING_INFLIGHT.discard(aid2)
                server._ONBOARDING_PROGRESS.pop(aid2, None)

        # 检测结束后，历史阻断才恢复呈现且 check_progress 清空
        rd_after = server.build_account_readiness(aid2, usage, cloud, token_present=True)
        self.assertFalse(rd_after["checking"])
        self.assertEqual(rd_after["status"], "blocked")
        self.assertEqual(rd_after["blocker_code"], "NO_GCP_PROJECT")
        self.assertIsNone(rd_after.get("check_progress"))

        # 回归：不存在账号 trigger_account_onboarding_check 必须早退返回 False 且不污染占坑集合
        self.assertFalse(server.trigger_account_onboarding_check("acct-99", run_cpu_check=True))
        with server._ONBOARDING_INFLIGHT_LOCK:
            self.assertNotIn("acct-99", server._ONBOARDING_INFLIGHT)

        # 回归：旧线程的 _release_onboarding_slot 绝不误清后续新线程的占坑与进度
        tok_old = object()
        tok_new = object()
        with server._ONBOARDING_INFLIGHT_LOCK:
            server._ONBOARDING_INFLIGHT.add(aid2)
            server._ONBOARDING_INFLIGHT_TOKENS[aid2] = tok_new
        server._set_onboarding_progress(aid2, 1, 3, "sync_usage", "新线程", "步骤 1/3", reset_started=True)
        try:
            server._release_onboarding_slot(aid2, tok_old)
            with server._ONBOARDING_INFLIGHT_LOCK:
                self.assertIn(aid2, server._ONBOARDING_INFLIGHT)
                self.assertIs(server._ONBOARDING_INFLIGHT_TOKENS.get(aid2), tok_new)
            self.assertIsNotNone(server._get_onboarding_progress(aid2))
        finally:
            server._release_onboarding_slot(aid2, tok_new)
        with server._ONBOARDING_INFLIGHT_LOCK:
            self.assertNotIn(aid2, server._ONBOARDING_INFLIGHT)
            self.assertNotIn(aid2, server._ONBOARDING_INFLIGHT_TOKENS)

    def test_server_ssh_calls_pass_sandbox_identity_for_non_default_accounts(self):
        """fetch_remote_logs 与远端 compat_proxy 探测/热升级对非默认账号必须显式传 --identity，default 保持省略。"""
        ok2, _, a2 = account_pool.add_account(self.priv, label="远端 SSH 透传号")
        self.assertTrue(ok2)
        aid2 = a2["id"]
        id_path = account_pool.get_account_ssh_identity_path(self.priv, aid2)
        id_path.parent.mkdir(parents=True, exist_ok=True)
        id_path.write_text("FAKE-PRIV", encoding="utf-8")
        Path(f"{id_path}.pub").write_text("ssh-ed25519 AAAA-FAKE acct-2\n", encoding="utf-8")

        captured = []

        def _fake_run(cmd, *args, **kwargs):
            captured.append((list(cmd), kwargs.get("env")))
            if any("USAGE_SYNC_STATUS" in str(a) or "b64decode" in str(a) for a in cmd):
                return mock.Mock(returncode=0, stdout="USAGE_SYNC_STATUS=proxy_disabled\n", stderr="")
            return mock.Mock(returncode=0, stdout="ok-log", stderr="")

        with mock.patch.object(server.subprocess, "run", side_effect=_fake_run):
            ok_l2, out_l2, err_l2 = server.fetch_remote_logs("g4-ninfer-2", "serve", account_id=aid2)
            ok_l1, out_l1, err_l1 = server.fetch_remote_logs("g4-ninfer", "serve", account_id="default")
            res_p2 = server._sync_or_upgrade_remote_compat_proxy("g4-ninfer-2", account_id=aid2, force=True, allow_upgrade=False)
            res_p1 = server._sync_or_upgrade_remote_compat_proxy("g4-ninfer", account_id="default", force=True, allow_upgrade=False)

        self.assertTrue(ok_l2, err_l2)
        self.assertEqual(out_l2, "ok-log")
        self.assertTrue(ok_l1, err_l1)
        self.assertTrue(res_p2.get("ok"), res_p2)
        self.assertTrue(res_p1.get("ok"), res_p1)
        self.assertEqual(len(captured), 4)

        # fetch_remote_logs: acct-2 带 --identity，default 不带
        self.assertEqual(captured[0][0][:5], ["colab", "ssh", "--identity", str(id_path), "-s"])
        self.assertEqual(captured[1][0][:3], ["colab", "ssh", "-s"])
        self.assertNotIn("--identity", captured[1][0])

        # _sync_or_upgrade_remote_compat_proxy: acct-2 带 --identity，default 不带
        self.assertEqual(captured[2][0][:5], ["colab", "ssh", "--identity", str(id_path), "-s"])
        self.assertEqual(captured[3][0][:3], ["colab", "ssh", "-s"])
        self.assertNotIn("--identity", captured[3][0])

        # 额外验证热升级分支（probe 返回 404 时，第二次 swap colab ssh 调用同样带 --identity）
        swap_captured = []
        call_idx = {"n": 0}

        def _fake_run_upgrade(cmd, *args, **kwargs):
            swap_captured.append(list(cmd))
            if list(cmd)[:2] == ["colab", "ssh"]:
                call_idx["n"] += 1
                if call_idx["n"] == 1:
                    return mock.Mock(returncode=0, stdout="USAGE_SYNC_STATUS=http404\n", stderr="")
                return mock.Mock(returncode=0, stdout="USAGE_SYNC_STATUS=proxy_disabled\n", stderr="")
            return mock.Mock(returncode=0, stdout="", stderr="")

        with mock.patch.object(server.subprocess, "run", side_effect=_fake_run_upgrade):
            res_upg = server._sync_or_upgrade_remote_compat_proxy("g4-ninfer-upg", account_id=aid2, force=True, allow_upgrade=True)
        self.assertTrue(res_upg.get("ok"), res_upg)
        ssh_upgrade_calls = [c for c in swap_captured if c[:2] == ["colab", "ssh"]]
        self.assertEqual(len(ssh_upgrade_calls), 2)
        self.assertEqual(ssh_upgrade_calls[0][:5], ["colab", "ssh", "--identity", str(id_path), "-s"])
        self.assertEqual(ssh_upgrade_calls[1][:5], ["colab", "ssh", "--identity", str(id_path), "-s"])


if __name__ == "__main__":
    unittest.main()
