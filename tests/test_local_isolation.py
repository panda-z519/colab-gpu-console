#!/usr/bin/env python3
"""本地双模式隔离测试底座回归测试（覆盖 S18–S20 护栏规则）。"""

import os
import re
import shutil
import socket
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEV_SCRIPT = ROOT / "scripts" / "dev-local.sh"
DEV_COMPOSE = ROOT / "docker-compose.dev.yml"
PROD_COMPOSE = ROOT / "docker-compose.yml"
GITIGNORE = ROOT / ".gitignore"
PROD_PRIVATE = ROOT / "private"


def _allocate_free_ports(count=2):
    """临时分配多个互不冲突的本地空闲端口。"""
    sockets = []
    ports = []
    try:
        for _ in range(count):
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.bind(("127.0.0.1", 0))
            ports.append(s.getsockname()[1])
            sockets.append(s)
        return ports
    finally:
        for s in sockets:
            s.close()


def _clean_dev_env(extra=None):
    """构造不带宿主遗留 COLAB_* 端口/目录变量的干净环境变量。"""
    env = os.environ.copy()
    for key in (
        "COLAB_CONSOLE_HOST",
        "COLAB_CONSOLE_PORT",
        "COLAB_LOCAL_LLM_PORT",
        "LOCAL_FORWARD_BIND",
        "COLAB_PRIVATE_DIR",
        "COLAB_DEV_CONSOLE_HOST",
        "COLAB_DEV_CONSOLE_PORT",
        "COLAB_DEV_LLM_PORT",
        "COLAB_DEV_FORWARD_BIND",
        "COLAB_DEV_PRIVATE_DIR",
        "COLAB_DEV_TEST_MODE",
        "COLAB_UPDATE_CHECK_DISABLED",
        "COLAB_AUTO_UPDATE",
    ):
        env.pop(key, None)
    if extra:
        env.update(extra)
    return env


def _parse_top_level_volumes(compose_text):
    """提取 docker-compose 顶层 volumes 键名列表（无第三方 YAML 依赖）。"""
    volumes = set()
    in_volumes = False
    for line in compose_text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if not line.startswith(" "):
            in_volumes = line.strip() == "volumes:"
            continue
        if in_volumes:
            m = re.match(r"^\s{2}([a-zA-Z0-9._-]+)\s*:", line)
            if m:
                volumes.add(m.group(1))
    return volumes


class DevLocalScriptIsolationTests(unittest.TestCase):
    """校验 scripts/dev-local.sh 语法、安全护栏与端口占用阻断（S18–S19）。"""

    def test_script_exists_executable_and_valid_bash_syntax(self):
        self.assertTrue(DEV_SCRIPT.is_file(), "scripts/dev-local.sh 必须存在")
        mode = DEV_SCRIPT.stat().st_mode
        self.assertTrue(bool(mode & stat.S_IXUSR), "scripts/dev-local.sh 必须具备可执行权限")

        proc = subprocess.run(
            ["bash", "-n", str(DEV_SCRIPT)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, f"bash -n 语法检查失败：{proc.stderr}")

    def test_check_mode_passes_with_isolated_ports_and_temp_dir(self):
        p_console, p_llm = _allocate_free_ports(2)
        with tempfile.TemporaryDirectory(prefix="colab-dev-check-") as tmpdir:
            env = _clean_dev_env(
                {
                    "COLAB_DEV_CONSOLE_PORT": str(p_console),
                    "COLAB_DEV_LLM_PORT": str(p_llm),
                    "COLAB_DEV_PRIVATE_DIR": tmpdir,
                }
            )
            proc = subprocess.run(
                ["bash", str(DEV_SCRIPT), "--check"],
                cwd=str(ROOT),
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, f"--check 预检应通过：{proc.stderr}\n{proc.stdout}")
            self.assertIn("COLAB_DEV_TEST_MODE=1", proc.stdout)
            self.assertIn("COLAB_UPDATE_CHECK_DISABLED=1", proc.stdout)
            self.assertIn("COLAB_AUTO_UPDATE=0", proc.stdout)
            self.assertIn(str(p_console), proc.stdout)
            self.assertIn(str(p_llm), proc.stdout)

    def test_rejects_production_ports_and_invalid_ports(self):
        p_free_1, p_free_2 = _allocate_free_ports(2)
        with tempfile.TemporaryDirectory(prefix="colab-dev-port-") as tmpdir:
            cases = [
                ("禁止控制台使用正式端口 18888", {"COLAB_DEV_CONSOLE_PORT": "18888", "COLAB_DEV_LLM_PORT": str(p_free_2)}),
                ("禁止经 COLAB_CONSOLE_PORT 误传 18888", {"COLAB_CONSOLE_PORT": "18888", "COLAB_DEV_LLM_PORT": str(p_free_2)}),
                ("禁止控制台跨占正式网关端口 18080", {"COLAB_DEV_CONSOLE_PORT": "18080", "COLAB_DEV_LLM_PORT": str(p_free_2)}),
                ("禁止网关使用正式端口 18080", {"COLAB_DEV_CONSOLE_PORT": str(p_free_1), "COLAB_DEV_LLM_PORT": "18080"}),
                ("禁止经 COLAB_LOCAL_LLM_PORT 误传 18080", {"COLAB_DEV_CONSOLE_PORT": str(p_free_1), "COLAB_LOCAL_LLM_PORT": "18080"}),
                ("禁止网关跨占正式控制台端口 18888", {"COLAB_DEV_CONSOLE_PORT": str(p_free_1), "COLAB_DEV_LLM_PORT": "18888"}),
                ("禁止控制台与网关端口相同", {"COLAB_DEV_CONSOLE_PORT": str(p_free_1), "COLAB_DEV_LLM_PORT": str(p_free_1)}),
                ("拒绝非法非数字端口", {"COLAB_DEV_CONSOLE_PORT": "not-a-port", "COLAB_DEV_LLM_PORT": str(p_free_2)}),
                ("拒绝越界端口 70000", {"COLAB_DEV_CONSOLE_PORT": "70000", "COLAB_DEV_LLM_PORT": str(p_free_2)}),
            ]
            for desc, overrides in cases:
                with self.subTest(desc=desc):
                    env_map = {"COLAB_DEV_PRIVATE_DIR": tmpdir}
                    env_map.update(overrides)
                    proc = subprocess.run(
                        ["bash", str(DEV_SCRIPT), "--check"],
                        cwd=str(ROOT),
                        env=_clean_dev_env(env_map),
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertNotEqual(proc.returncode, 0, f"{desc} 应报错退出，实际成功：{proc.stdout}")
                    self.assertTrue(proc.stderr.strip(), f"{desc} 应输出明确错误信息")

    def test_rejects_production_private_dir_and_symlinks(self):
        p_console, p_llm = _allocate_free_ports(2)
        with tempfile.TemporaryDirectory(prefix="colab-dev-link-") as tmpdir:
            symlink_to_prod = Path(tmpdir) / "sneaky-link"
            os.symlink(str(PROD_PRIVATE), str(symlink_to_prod))

            cases = [
                ("绝对路径指向正式 private", {"COLAB_DEV_PRIVATE_DIR": str(PROD_PRIVATE)}),
                ("相对路径 ./private", {"COLAB_DEV_PRIVATE_DIR": "./private"}),
                ("含 .. 的规避路径", {"COLAB_DEV_PRIVATE_DIR": str(ROOT / "scripts" / ".." / "private")}),
                ("经 COLAB_PRIVATE_DIR 传入正式目录", {"COLAB_PRIVATE_DIR": str(PROD_PRIVATE)}),
                ("正式目录子目录", {"COLAB_DEV_PRIVATE_DIR": str(PROD_PRIVATE / "logs")}),
                ("符号链接指向正式 private", {"COLAB_DEV_PRIVATE_DIR": str(symlink_to_prod)}),
                ("仓库根目录本身", {"COLAB_DEV_PRIVATE_DIR": str(ROOT)}),
            ]
            for desc, dir_env in cases:
                with self.subTest(desc=desc):
                    env_map = {
                        "COLAB_DEV_CONSOLE_PORT": str(p_console),
                        "COLAB_DEV_LLM_PORT": str(p_llm),
                    }
                    env_map.update(dir_env)
                    proc = subprocess.run(
                        ["bash", str(DEV_SCRIPT), "--check"],
                        cwd=str(ROOT),
                        env=_clean_dev_env(env_map),
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertNotEqual(proc.returncode, 0, f"{desc} 应被拒绝：{proc.stdout}")
                    self.assertTrue(proc.stderr.strip(), f"{desc} 应打印明确错误")

            # clean 子命令面对正式 private 也必须硬拦截且不能破坏正式目录
            clean_proc = subprocess.run(
                ["bash", str(DEV_SCRIPT), "clean"],
                cwd=str(ROOT),
                env=_clean_dev_env(
                    {
                        "COLAB_DEV_CONSOLE_PORT": str(p_console),
                        "COLAB_DEV_LLM_PORT": str(p_llm),
                        "COLAB_DEV_PRIVATE_DIR": str(PROD_PRIVATE),
                    }
                ),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(clean_proc.returncode, 0, "clean 子命令指向正式 private 必须失败")
            self.assertTrue(PROD_PRIVATE.is_dir(), "正式 private 目录绝不能被 clean 删除")

    def test_rejects_occupied_ports_without_disturbing_existing_listener(self):
        with tempfile.TemporaryDirectory(prefix="colab-dev-busy-") as tmpdir:
            # 1) 监听态占用（bind + listen）：控制台端口与网关端口均须阻断，且不消耗对方监听队列
            busy_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            busy_sock.bind(("127.0.0.1", 0))
            busy_sock.listen(1)
            busy_port = busy_sock.getsockname()[1]
            free_port = _allocate_free_ports(1)[0]
            try:
                proc_console = subprocess.run(
                    ["bash", str(DEV_SCRIPT), "--check"],
                    cwd=str(ROOT),
                    env=_clean_dev_env(
                        {
                            "COLAB_DEV_CONSOLE_PORT": str(busy_port),
                            "COLAB_DEV_LLM_PORT": str(free_port),
                            "COLAB_DEV_PRIVATE_DIR": tmpdir,
                        }
                    ),
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertNotEqual(proc_console.returncode, 0, "控制台端口已占用时必须拒绝启动")
                self.assertIn(str(busy_port), proc_console.stderr)

                proc_llm = subprocess.run(
                    ["bash", str(DEV_SCRIPT), "--check"],
                    cwd=str(ROOT),
                    env=_clean_dev_env(
                        {
                            "COLAB_DEV_CONSOLE_PORT": str(free_port),
                            "COLAB_DEV_LLM_PORT": str(busy_port),
                            "COLAB_DEV_PRIVATE_DIR": tmpdir,
                        }
                    ),
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertNotEqual(proc_llm.returncode, 0, "网关端口已占用时必须拒绝启动")
                self.assertIn(str(busy_port), proc_llm.stderr)

                # 确认现有监听套接字未被干扰，连 listen(1) 的队列都完好可用
                probe = socket.create_connection(("127.0.0.1", busy_port), timeout=1.0)
                probe.close()
            finally:
                busy_sock.close()

            # 2) 仅 bind 未 listen 的端口占用同样须被拦截
            bound_only_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            bound_only_sock.bind(("127.0.0.1", 0))
            bound_port = bound_only_sock.getsockname()[1]
            other_free = _allocate_free_ports(1)[0]
            try:
                proc_bound = subprocess.run(
                    ["bash", str(DEV_SCRIPT), "--check"],
                    cwd=str(ROOT),
                    env=_clean_dev_env(
                        {
                            "COLAB_DEV_CONSOLE_PORT": str(bound_port),
                            "COLAB_DEV_LLM_PORT": str(other_free),
                            "COLAB_DEV_PRIVATE_DIR": tmpdir,
                        }
                    ),
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertNotEqual(proc_bound.returncode, 0, "仅 bind 未 listen 的端口占用也必须拒绝启动")
                self.assertIn(str(bound_port), proc_bound.stderr)
            finally:
                bound_only_sock.close()

    def test_clean_removes_only_isolated_dev_dir(self):
        p_console, p_llm = _allocate_free_ports(2)
        with tempfile.TemporaryDirectory(prefix="colab-dev-clean-parent-") as parent:
            dev_dir = Path(parent) / "private-dev"
            (dev_dir / "logs").mkdir(parents=True, exist_ok=True)
            (dev_dir / ".colab-dev-local-marker").write_text(f"colab-dev-local-v1\nroot={ROOT.resolve()}\n", encoding="utf-8")
            (dev_dir / "logs" / "dummy.log").write_text("dev-only", encoding="utf-8")

            proc = subprocess.run(
                ["bash", str(DEV_SCRIPT), "clean"],
                cwd=str(ROOT),
                env=_clean_dev_env(
                    {
                        "COLAB_DEV_CONSOLE_PORT": str(p_console),
                        "COLAB_DEV_LLM_PORT": str(p_llm),
                        "COLAB_DEV_PRIVATE_DIR": str(dev_dir),
                    }
                ),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, f"clean 应成功：{proc.stderr}")
            self.assertFalse(dev_dir.exists(), "隔离测试目录应被 clean 清理")
            self.assertTrue(PROD_PRIVATE.is_dir(), "正式 private 目录必须完好无损")


class DockerComposeAndGitignoreIsolationTests(unittest.TestCase):
    """校验 docker-compose.dev.yml 与生产配置彻底隔离且 .gitignore 生效（S18、S20）。"""

    def test_dev_compose_has_strict_isolation_and_security(self):
        self.assertTrue(DEV_COMPOSE.is_file(), "docker-compose.dev.yml 必须存在")
        dev_text = DEV_COMPOSE.read_text(encoding="utf-8")

        # 独立项目名、镜像名、容器名
        self.assertRegex(dev_text, r"(?m)^name:\s*colab-gpu-console-dev\s*$")
        self.assertIn("image: colab-gpu-console:dev-local", dev_text)
        self.assertIn("container_name: colab-gpu-console-dev", dev_text)

        # 回环隔离端口映射
        self.assertIn('127.0.0.1:${COLAB_DEV_CONSOLE_PORT:-18889}:18888', dev_text)
        self.assertIn('127.0.0.1:${COLAB_DEV_LLM_PORT:-18081}:${COLAB_DEV_LLM_PORT:-18081}', dev_text)
        self.assertIn('COLAB_LOCAL_LLM_PORT: "${COLAB_DEV_LLM_PORT:-18081}"', dev_text)

        # 强制锁死本地测试模式与禁更新环境变量
        self.assertRegex(dev_text, r'COLAB_DEV_TEST_MODE:\s*"1"')
        self.assertRegex(dev_text, r'COLAB_UPDATE_CHECK_DISABLED:\s*"1"')
        self.assertRegex(dev_text, r'COLAB_AUTO_UPDATE:\s*"0"')
        self.assertRegex(dev_text, r'COLAB_PRIVATE_DIR:\s*"/app/private"')

        # 隔离数据卷挂载（严禁挂载正式 ./private）
        self.assertIn("./private-dev:/app/private", dev_text)
        self.assertNotIn("./private:/app/private", dev_text)

        # 独立命名卷
        dev_volumes = _parse_top_level_volumes(dev_text)
        self.assertEqual(
            dev_volumes,
            {"colab-cli-config-dev", "colab-cli-keyring-dev", "colab-ssh-dev"},
        )

        # 最小权限安全基线与生产一致
        self.assertIn("cap_drop:", dev_text)
        self.assertRegex(dev_text, r"(?m)^\s*-\s*ALL\s*$")
        self.assertIn("no-new-privileges:true", dev_text)

        # 如果环境有 docker compose，顺带做官方 schema 校验
        if shutil.which("docker"):
            proc = subprocess.run(
                ["docker", "compose", "-f", str(DEV_COMPOSE), "config", "-q"],
                cwd=str(ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, f"docker compose config 校验失败：{proc.stderr}")

    def test_production_compose_remains_unpolluted_and_disjoint(self):
        prod_text = PROD_COMPOSE.read_text(encoding="utf-8")
        dev_text = DEV_COMPOSE.read_text(encoding="utf-8")

        # 正式配置默认端口、容器名与数据目录未被改动
        self.assertIn("container_name: colab-gpu-console\n", prod_text)
        self.assertIn("127.0.0.1:${COLAB_CONSOLE_PORT:-18888}:18888", prod_text)
        self.assertIn("127.0.0.1:${COLAB_LOCAL_LLM_PORT:-18080}:18080", prod_text)
        self.assertIn("./private:/app/private", prod_text)
        self.assertNotIn("private-dev", prod_text)
        self.assertNotIn("COLAB_DEV_TEST_MODE", prod_text)

        # 正式卷与测试卷完全互斥无交集
        prod_volumes = _parse_top_level_volumes(prod_text)
        dev_volumes = _parse_top_level_volumes(dev_text)
        self.assertEqual(
            prod_volumes,
            {"colab-cli-config", "colab-cli-keyring", "colab-ssh"},
        )
        self.assertTrue(
            prod_volumes.isdisjoint(dev_volumes),
            f"测试卷与正式卷存在重叠：{prod_volumes & dev_volumes}",
        )

    def test_gitignore_ignores_private_dev(self):
        content = GITIGNORE.read_text(encoding="utf-8")
        lines = [line.strip() for line in content.splitlines()]
        self.assertIn("private-dev/", lines, ".gitignore 必须显式忽略 private-dev/")

        if shutil.which("git"):
            proc = subprocess.run(
                ["git", "check-ignore", "-q", "private-dev/test-artifact.log"],
                cwd=str(ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, "git check-ignore 必须确认忽略 private-dev/ 下文件")


class ServerDevModeAndPhase2IntegrationTests(unittest.TestCase):
    """真实拉起隔离版 app/server.py，校验 COLAB_PRIVATE_DIR、COLAB_DEV_TEST_MODE=1、禁更新与可选 HF_TOKEN 脱敏落盘（S4/S5/S17/S18）。"""

    def test_dev_local_daemon_real_server_isolation_and_hf_token(self):
        import json
        import time
        import urllib.error
        import urllib.request

        p_console, p_llm = _allocate_free_ports(2)
        with tempfile.TemporaryDirectory(prefix="colab-dev-live-") as tmpdir:
            env = _clean_dev_env(
                {
                    "COLAB_DEV_CONSOLE_PORT": str(p_console),
                    "COLAB_DEV_LLM_PORT": str(p_llm),
                    "COLAB_DEV_PRIVATE_DIR": tmpdir,
                    "COLAB_GATEWAY_AUTO_START": "0",
                }
            )
            try:
                start_proc = subprocess.run(
                    ["bash", str(DEV_SCRIPT), "--daemon"],
                    cwd=str(ROOT),
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(start_proc.returncode, 0, f"dev-local --daemon 启动失败：{start_proc.stdout}\n{start_proc.stderr}")

                base = f"http://127.0.0.1:{p_console}"
                ready = False
                for _ in range(30):
                    try:
                        with urllib.request.urlopen(f"{base}/api/update/status", timeout=2) as r:
                            if r.status == 200:
                                ready = True
                                break
                    except Exception:
                        time.sleep(0.25)
                self.assertTrue(ready, "本地测试版控制台未在超时内就绪")

                # 1. /api/update/status 应明确禁用更新并标注 dev_test_mode
                with urllib.request.urlopen(f"{base}/api/update/status", timeout=5) as r:
                    upd = json.loads(r.read().decode("utf-8"))
                self.assertFalse(upd["update"]["enabled"])
                self.assertTrue(upd["update"]["dev_test_mode"])

                # 2. /api/update/apply 在本地测试模式下必须硬拒绝（HTTP 403）
                req_upd = urllib.request.Request(
                    f"{base}/api/update/apply",
                    data=b"{}",
                    headers={
                        "Content-Type": "application/json",
                        "Origin": base,
                    },
                    method="POST",
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    urllib.request.urlopen(req_upd, timeout=5)
                self.assertEqual(ctx.exception.code, 403)
                ctx.exception.close()

                # 3. /api/setup/hf-token 写入独立 private-dev/credentials/ninfer.env（0600），绝不回显明文且不污染正式 private/
                secret_tok = "hf_TestSecretToken1234567890XYZ"
                req_hf = urllib.request.Request(
                    f"{base}/api/setup/hf-token",
                    data=json.dumps({"hf_token": secret_tok}).encode("utf-8"),
                    headers={
                        "Content-Type": "application/json",
                        "Origin": base,
                    },
                    method="POST",
                )
                with urllib.request.urlopen(req_hf, timeout=5) as r:
                    hf_raw = r.read().decode("utf-8")
                    hf_res = json.loads(hf_raw)
                self.assertTrue(hf_res["ok"])
                self.assertTrue(hf_res["hf"]["configured"])
                self.assertNotIn(secret_tok, hf_raw, "接口响应严禁回显明文 HF_TOKEN")

                dev_env_file = Path(tmpdir) / "credentials" / "ninfer.env"
                self.assertTrue(dev_env_file.is_file(), "HF_TOKEN 必须落盘在隔离目录的 credentials/ninfer.env")
                self.assertEqual(dev_env_file.stat().st_mode & 0o777, 0o600, "凭据文件权限必须为 0600")
                self.assertIn(f"HF_TOKEN='{secret_tok}'", dev_env_file.read_text(encoding="utf-8"))

                # 4. /api/catalog 必须返回 modality_meta 与 hf_token_configured=True
                with urllib.request.urlopen(f"{base}/api/catalog", timeout=5) as r:
                    cat = json.loads(r.read().decode("utf-8"))
                self.assertIn("modality_meta", cat)
                self.assertIn("video", cat["modality_meta"])
                self.assertTrue(cat["hf_token_configured"])

                # 5. 清空 HF_TOKEN
                req_clr = urllib.request.Request(
                    f"{base}/api/setup/hf-token",
                    data=json.dumps({"clear": True}).encode("utf-8"),
                    headers={"Content-Type": "application/json", "Origin": base},
                    method="POST",
                )
                with urllib.request.urlopen(req_clr, timeout=5) as r:
                    clr_res = json.loads(r.read().decode("utf-8"))
                self.assertTrue(clr_res["ok"])
                self.assertFalse(clr_res["hf"]["configured"])
            finally:
                subprocess.run(
                    ["bash", str(DEV_SCRIPT), "stop"],
                    cwd=str(ROOT),
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                )

    def test_dev_script_blocks_ancestor_and_system_dirs(self):
        p_console, p_llm = _allocate_free_ports(2)
        for dangerous in ("..", str(ROOT.parent), "/tmp"):
            proc = subprocess.run(
                ["bash", str(DEV_SCRIPT), "--check"],
                cwd=str(ROOT),
                env=_clean_dev_env(
                    {
                        "COLAB_DEV_CONSOLE_PORT": str(p_console),
                        "COLAB_DEV_LLM_PORT": str(p_llm),
                        "COLAB_DEV_PRIVATE_DIR": dangerous,
                    }
                ),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(proc.returncode, 0, f"必须拦截祖先或系统目录：{dangerous}")

    def test_pure_hf_model_allowed_without_drive_when_auto_cache_default_true(self):
        """复现用户反馈：未配置 rclone.conf 且未手动关 autoCacheDrive 时，纯 HF 模型（如 Wan2.2）应自动跳过回传并放行。"""
        import sys
        from unittest import mock

        if str(ROOT / "app") not in sys.path:
            sys.path.insert(0, str(ROOT / "app"))
        import server  # noqa: E402

        with tempfile.TemporaryDirectory(prefix="colab-nodrive-") as tmpdir:
            tmp_private = Path(tmpdir)
            (tmp_private / "logs").mkdir(parents=True, exist_ok=True)
            (tmp_private / "credentials").mkdir(parents=True, exist_ok=True)
            hf_video_model = {
                "id": "hf-wan22-ti2v-5b",
                "name": "Wan2.2-TI2V-5B-Diffusers · 默认精度 (Diffusers)",
                "model_id": "wan2",
                "source": "hf",
                "format": "diffusers",
                "engine": "vllm-omni",
                "modality": "video",
                "repo": "Wan-AI/Wan2.2-TI2V-5B-Diffusers",
                "file": "wan2.diffusers",
                "size_bytes": 32 * (1024 ** 3),
                "min_vram_gb": 48,
                "assets": [
                    {
                        "role": "diffusers_repo",
                        "name": "wan2.diffusers",
                        "remote_path": "model_index.json",
                        "size": 32 * (1024 ** 3),
                        "repo": "Wan-AI/Wan2.2-TI2V-5B-Diffusers",
                        "allow_patterns": ["model_index.json", "*.safetensors"],
                    }
                ],
                "builtin": False,
                "drive_status": "miss",
            }
            cfg = {
                "selectedModel": hf_video_model,
                "gpuPool": ["g4", "h100", "a100"],
                "autoCacheDrive": True,
                "machines": [
                    {
                        "slot_id": 1,
                        "label": "机器 #1",
                        "gpuPool": ["g4", "h100", "a100"],
                        "selectedModel": hf_video_model,
                        "keepaliveOnly": False,
                        "autoCacheDrive": True,
                    }
                ],
            }
            drive_unconfigured = {
                "available": False,
                "stale": False,
                "files": [],
                "quota": {"known": False},
                "error": "未找到 private/credentials/rclone.conf",
            }
            with mock.patch.object(server, "PRIVATE_DIR", tmp_private), \
                 mock.patch.object(server, "LOG_DIR", tmp_private / "logs"), \
                 mock.patch.object(server, "CONFIG_FILE", tmp_private / "console_config.json"), \
                 mock.patch.object(server, "ACTIVE_PLAN_FILE", tmp_private / "active-deploy-plan.json"), \
                 mock.patch.object(server, "SLOTS_FILE", tmp_private / "cluster-slots.json"):
                match = server.model_catalog.evaluate_strict_match(hf_video_model, ["g4", "h100", "a100"], {}, strict=False)
                pf = server.evaluate_preflight_gate(
                    cfg,
                    {"ok": True, "msg": ""},
                    {"known": True, "balance": 2080.0, "rate": 0.0, "error": ""},
                    drive_unconfigured,
                    {"ok": True, "mode": "local_forward", "msg": "local"},
                    match,
                    {"access_mode": "local_forward", "base_url": "http://127.0.0.1:18081", "local_port": 18081, "env_ready": True},
                )
                self.assertTrue(pf["ready"], f"未配置 Drive 时纯 HF 模型应自动跳过云盘回传并放行，实际 blockers={pf['blockers']}")
                drive_chk = next(c for c in pf["checks"] if c["id"] == "drive")
                self.assertTrue(drive_chk["ok"])
                self.assertFalse(drive_chk["required"])

                # 同类入口 start_independent_slot 也必须放行且将冻结 spec 的 auto_cache_drive 降级为 False
                class _FakeProc:
                    pid = 99999

                with mock.patch.object(server, "load_config", return_value=cfg), \
                     mock.patch.object(server, "get_slot_worker_pid", return_value=None), \
                     mock.patch.object(server.model_catalog, "scan_drive_files", return_value=drive_unconfigured), \
                     mock.patch.object(server, "get_colab_usage", return_value={"known": True, "balance": 2080.0, "rate": 0.0}), \
                     mock.patch.object(server, "get_cloud_sessions", return_value={"known": True, "items": []}), \
                     mock.patch.object(server, "get_auth_health", return_value={"ok": True, "msg": ""}), \
                     mock.patch.object(server, "ensure_unified_gateway", return_value=(True, "")), \
                     mock.patch.object(server.subprocess, "Popen", return_value=_FakeProc()):
                    ok_slot, msg_slot, code_slot = server.start_independent_slot(1, cfg)
                    self.assertTrue(ok_slot, f"未配置 Drive 时纯 HF 单槽启动应放行，实际：{msg_slot}")
                    self.assertEqual(code_slot, 200)
                    import json as _json
                    plan_saved = _json.loads((tmp_private / "slot-1.plan.json").read_text(encoding="utf-8"))
                    self.assertFalse(plan_saved["autoCacheDrive"])
                    self.assertFalse(plan_saved["specs_by_gpu"]["g4"]["auto_cache_drive"])

                # 反例 1：已配置 rclone.conf 且开启回传但云盘空间不足时，单槽必须严格拦截
                (tmp_private / "credentials" / "rclone.conf").write_text("[gdrive]\ntype = drive\n", encoding="utf-8")
                drive_small_ok = {
                    "available": True,
                    "stale": False,
                    "files": [],
                    "quota": {"known": True, "free": 5 * (1024 ** 3), "free_text": "5.00 GiB"},
                    "error": "",
                }
                with mock.patch.object(server, "load_config", return_value=cfg), \
                     mock.patch.object(server, "get_slot_worker_pid", return_value=None), \
                     mock.patch.object(server.model_catalog, "scan_drive_files", return_value=drive_small_ok), \
                     mock.patch.object(server, "get_colab_usage", return_value={"known": True, "balance": 2080.0, "rate": 0.0}), \
                     mock.patch.object(server, "get_cloud_sessions", return_value={"known": True, "items": []}), \
                     mock.patch.object(server, "get_auth_health", return_value={"ok": True, "msg": ""}):
                    ok_full, msg_full, code_full = server.start_independent_slot(1, cfg)
                    self.assertFalse(ok_full, "已配置云盘但空间不足时单槽必须拦截")
                    self.assertEqual(code_full, 400)
                    self.assertIn("不足", msg_full)

                # 反例 2：未配置 rclone.conf 且选择 Drive 私有模型（非 HF）时仍必须拦截
                (tmp_private / "credentials" / "rclone.conf").unlink()
                drive_only_model = {
                    "id": "drive-private-q4",
                    "name": "private-7b-q4.gguf",
                    "model_id": "private-7b-q4",
                    "source": "drive",
                    "format": "gguf",
                    "engine": "llama.cpp",
                    "repo": "",
                    "file": "private-7b-q4.gguf",
                    "size_bytes": 4 * (1024 ** 3),
                    "min_vram_gb": 8,
                    "assets": [{"role": "model", "name": "private-7b-q4.gguf", "remote_path": "private-7b-q4.gguf", "size": 4 * (1024 ** 3), "repo": ""}],
                    "builtin": False,
                    "drive_status": "miss",
                }
                cfg_drive_only = dict(cfg, selectedModel=drive_only_model, machines=[dict(cfg["machines"][0], selectedModel=drive_only_model)])
                with mock.patch.object(server, "load_config", return_value=cfg_drive_only), \
                     mock.patch.object(server, "get_slot_worker_pid", return_value=None), \
                     mock.patch.object(server.model_catalog, "scan_drive_files", return_value=drive_unconfigured), \
                     mock.patch.object(server, "get_colab_usage", return_value={"known": True, "balance": 2080.0, "rate": 0.0}), \
                     mock.patch.object(server, "get_cloud_sessions", return_value={"known": True, "items": []}), \
                     mock.patch.object(server, "get_auth_health", return_value={"ok": True, "msg": ""}):
                    ok_priv, msg_priv, code_priv = server.start_independent_slot(1, cfg_drive_only)
                    self.assertFalse(ok_priv, "未配置云盘时选择 Drive 私有模型必须拦截")
                    self.assertEqual(code_priv, 400)
                    self.assertIn("需要 Google Drive", msg_priv)

    def test_s21_multi_machine_model_id_conflict_detection(self):
        import sys

        if str(ROOT / "app") not in sys.path:
            sys.path.insert(0, str(ROOT / "app"))
        import server  # noqa: E402

        m_a1 = {
            "label": "机器 #1",
            "keepaliveOnly": False,
            "selectedModel": {
                "name": "FLUX.1-dev FP8",
                "model_id": "flux-1-dev-fp8",
                "repo": "black-forest-labs/FLUX.1-dev",
                "engine": "vllm-omni",
                "assets": [{"name": "flux-1-dev-fp8.diffusers"}],
            },
        }
        m_a2 = {
            "label": "机器 #2",
            "keepaliveOnly": False,
            "selectedModel": {
                "name": "FLUX.1-dev FP8",
                "model_id": "flux-1-dev-fp8",
                "repo": "black-forest-labs/FLUX.1-dev",
                "engine": "vllm-omni",
                "assets": [{"name": "flux-1-dev-fp8.diffusers"}],
            },
        }
        # 同模型多机共享 model_id 允许负载均衡，零告警
        self.assertEqual(server.detect_model_id_conflicts([m_a1, m_a2]), [])

        # 不同模型强行设为相同 model_id，必须返回明确冲突告警
        m_b = {
            "label": "机器 #2",
            "keepaliveOnly": False,
            "selectedModel": {
                "name": "FLUX.1-schnell",
                "model_id": "flux-1-dev-fp8",
                "repo": "black-forest-labs/FLUX.1-schnell",
                "engine": "vllm-omni",
                "assets": [{"name": "flux-1-schnell.diffusers"}],
            },
        }
        warns = server.detect_model_id_conflicts([m_a1, m_b])
        self.assertEqual(len(warns), 1)
        self.assertIn("flux-1-dev-fp8", warns[0])

    def test_s24_dev_local_stop_and_clean_safety_guards(self):
        script = ROOT / "scripts" / "dev-local.sh"
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            # 1) 指向仓库源码/元数据子目录 app 与 .github 必须被拦截
            for bad_sub in ("app", ".github"):
                env_bad = dict(os.environ, COLAB_DEV_PRIVATE_DIR=str(ROOT / bad_sub))
                proc_bad = subprocess.run(
                    ["bash", str(script), "clean"],
                    env=env_bad,
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                self.assertNotEqual(proc_bad.returncode, 0)
                self.assertIn("不安全", proc_bad.stderr)

            # 2) 外部临时目录缺少有效 .colab-dev-local-marker 时，clean 与 start 均必须拒绝
            no_marker = td_path / "user-important-dir"
            no_marker.mkdir()
            sentinel_file = no_marker / "keep.txt"
            sentinel_file.write_text("do-not-delete", encoding="utf-8")
            env_nm = dict(os.environ, COLAB_DEV_PRIVATE_DIR=str(no_marker))
            proc_nm = subprocess.run(
                ["bash", str(script), "clean"],
                env=env_nm,
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertNotEqual(proc_nm.returncode, 0)
            self.assertIn(".colab-dev-local-marker", proc_nm.stderr)
            self.assertTrue(sentinel_file.is_file())

            # 2b) 软链哨兵或伪造 root 的哨兵也必须被 clean 拒绝
            fake_marker_dir = td_path / "fake-marker-dir"
            fake_marker_dir.mkdir()
            (fake_marker_dir / ".colab-dev-local-marker").write_text("colab-dev-local-v1\nroot=/other/repo\n", encoding="utf-8")
            proc_fm = subprocess.run(
                ["bash", str(script), "clean"],
                env=dict(os.environ, COLAB_DEV_PRIVATE_DIR=str(fake_marker_dir)),
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertNotEqual(proc_fm.returncode, 0)
            self.assertTrue(fake_marker_dir.is_dir())

            # 2c) 已存在且非空、无哨兵的自定义目录禁止 start 强写哨兵
            proc_start_nm = subprocess.run(
                ["bash", str(script), "start", "--daemon"],
                env=dict(os.environ, COLAB_DEV_PRIVATE_DIR=str(no_marker), COLAB_DEV_CONSOLE_PORT="19889", COLAB_DEV_LLM_PORT="19081"),
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertNotEqual(proc_start_nm.returncode, 0)
            self.assertIn("缺少有效本地测试哨兵", proc_start_nm.stderr)
            self.assertFalse((no_marker / ".colab-dev-local-marker").exists())

            # 3) stop 遇到 PID=0 或非本仓库进程的 PID 时，不得发送信号误杀
            safe_dir = td_path / "dev-priv"
            safe_dir.mkdir()
            (safe_dir / "dev-console.pid").write_text("0\n", encoding="utf-8")
            env_s = dict(os.environ, COLAB_DEV_PRIVATE_DIR=str(safe_dir))
            proc_s0 = subprocess.run(
                ["bash", str(script), "stop"],
                env=env_s,
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(proc_s0.returncode, 0)
            self.assertFalse((safe_dir / "dev-console.pid").exists())

            # 写当前测试进程 PID（非 app/server.py），stop 不得杀掉本测试进程
            (safe_dir / "dev-console.pid").write_text(f"{os.getpid()}\n", encoding="utf-8")
            proc_sf = subprocess.run(
                ["bash", str(script), "stop"],
                env=env_s,
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(proc_sf.returncode, 0)
            self.assertIn("疑似 PID 复用", proc_sf.stderr)
            self.assertFalse((safe_dir / "dev-console.pid").exists())

    def test_s26_preflight_multi_machine_storage_fit_and_hf_token_env_override(self):
        import sys
        from unittest import mock

        if str(ROOT / "app") not in sys.path:
            sys.path.insert(0, str(ROOT / "app"))
        import server  # noqa: E402

        with tempfile.TemporaryDirectory() as td:
            tmp_private = Path(td) / "priv"
            (tmp_private / "credentials").mkdir(parents=True)
            (tmp_private / "credentials" / "rclone.conf").write_text("[gdrive]\ntype = drive\n", encoding="utf-8")
            with mock.patch.object(server, "PRIVATE_DIR", tmp_private), \
                 mock.patch.object(server, "LOG_DIR", tmp_private / "logs"):
                # 1) 机器 #1 关闭回传，机器 #2 开启回传且云盘空间不足 -> preflight 绝不可提前 break 放行
                m1_mod = {
                    "id": "m1",
                    "name": "m1.gguf",
                    "source": "drive",
                    "assets": [{"role": "model", "name": "m1.gguf", "size": 4 * (1024 ** 3)}],
                    "drive_status": "hit",
                }
                m2_mod = {
                    "id": "m2",
                    "name": "m2-big.diffusers",
                    "source": "hf",
                    "repo": "Wan-AI/Wan2.2-TI2V-5B-Diffusers",
                    "assets": [{"role": "diffusers_repo", "name": "wan2-2-ti2v-5b-diffusers.diffusers", "size": 20 * (1024 ** 3), "repo": "Wan-AI/Wan2.2-TI2V-5B-Diffusers"}],
                    "drive_status": "miss",
                }
                cfg = {
                    "autoCacheDrive": False,
                    "selectedModel": m1_mod,
                    "machines": [
                        {"slot_id": 1, "keepaliveOnly": False, "autoCacheDrive": False, "selectedModel": m1_mod, "gpuPool": ["g4"]},
                        {"slot_id": 2, "keepaliveOnly": False, "autoCacheDrive": True, "selectedModel": m2_mod, "gpuPool": ["g4"]},
                    ],
                }
                drive_scan = {
                    "available": True,
                    "stale": False,
                    "files": [{"name": "m1.gguf", "size": 4 * (1024 ** 3)}],
                    "quota": {"known": True, "free": 5 * (1024 ** 3), "free_text": "5.00 GiB"},
                    "error": "",
                }
                pf = server.evaluate_preflight_gate(
                    cfg,
                    {"ok": True, "msg": ""},
                    {"known": True, "balance": 2000.0},
                    drive_scan,
                    {"ok": True},
                    {"valid": True, "model": m1_mod},
                    {"access_mode": "local_forward", "base_url": "http://127.0.0.1:18081"},
                )
                # 按机器门禁：机器 #2 需回传 20 GiB 而云盘仅剩 5 GiB，必须被单独拦截（模型来源 fail / drive_space），
                # 且绝不可因机器 #1 关闭回传而提前 break 放行；机器 #1 不受影响仍可开抢
                gate2 = next(g for g in pf["slot_gates"] if g["slot_id"] == 2)
                src2 = next(c for c in gate2["checks"] if c["id"] == "source")
                self.assertEqual(gate2["status"], "pending", "机器 #2 需回传 20 GiB 而云盘仅剩 5 GiB 时必须拦截")
                self.assertEqual(src2["state"], "fail")
                self.assertEqual(src2["fix"], "drive_space")
                self.assertIn("不足以存下", src2["detail"])
                self.assertNotIn(2, pf["ready_slot_ids"])
                self.assertEqual(pf["ready_slot_ids"], [1])
                self.assertIn(2, pf["shared"]["drive"]["dependents"])
                drive_old = next(c for c in pf["checks"] if c["id"] == "drive")
                self.assertFalse(drive_old["ok"])

                # 2) 当进程环境变量存在 HF_TOKEN 时，网页清空必须如实标明 env_override=True
                with mock.patch.dict(os.environ, {"HF_TOKEN": "hf_EnvOverrideSecret99999"}):
                    res = server.setup_hf_token_save({"clear": True})
                    self.assertTrue(res["ok"])
                    self.assertTrue(res["hf"]["env_override"])
                    self.assertEqual(res["hf"]["source"], "env")
                    self.assertIn("环境变量", res["msg"])


if __name__ == "__main__":
    unittest.main()
