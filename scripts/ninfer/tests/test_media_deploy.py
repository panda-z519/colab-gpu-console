"""双引擎（sd.cpp + vLLM-Omni）配置渲染、缓存恢复、磁盘水位与守护脱敏单元测试（覆盖 S7–S11）。"""
import json
import os
import stat
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path
from unittest.mock import patch

NINFER_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(NINFER_DIR))

import render_unified_config as render_cfg
import restore_cache as cache
import supervise


class RenderUnifiedConfigMediaTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.base_env = {
            "API_TOKEN": "sk-test-api-token-123456",
            "HF_TOKEN": "hf_SecretTokenShouldNeverBeWritten99999",
        }

    def _run_cli(self, spec: dict, extra_env=None):
        spec_path = self.root / "deploy-spec.json"
        out_dir = self.root / "out"
        spec_path.write_text(json.dumps(spec, ensure_ascii=False), encoding="utf-8")
        env = dict(os.environ)
        env.pop("VPS_HOST", None)
        env.pop("FRP_TOKEN", None)
        env.update(self.base_env)
        if extra_env:
            env.update(extra_env)
        proc = subprocess.run(
            [sys.executable, str(NINFER_DIR / "render_unified_config.py"), str(spec_path), str(out_dir)],
            env=env,
            text=True,
            capture_output=True,
        )
        return proc, out_dir

    def test_s7_render_sd_cpp_multi_role_and_permissions(self):
        spec = {
            "schema_version": 2,
            "engine": "sd.cpp",
            "modality": "image",
            "model_id": "flux1-dev-q4",
            "hf_auth_required": True,
            "engine_args": {
                "quantization": "Q4_K_S",
                "cpu_offload": True,
                "vae_tiling": True,
                "diffusion_fa": True,
                "steps": 20,
            },
            "assets": [
                {"role": "diffusion_model", "name": "flux1-dev-Q4_K_S.gguf", "size": 6800000000},
                {"role": "clip", "name": "clip_l.safetensors", "size": 246000000},
                {"role": "t5", "name": "t5xxl_fp8_e4m3fn.safetensors", "size": 4890000000},
                {"role": "vae", "name": "ae.safetensors", "size": 335000000},
            ],
        }
        proc, out_dir = self._run_cli(spec)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        sd_file = out_dir / "sd-server.json"
        self.assertTrue(sd_file.is_file())
        self.assertEqual(stat.S_IMODE(sd_file.stat().st_mode), 0o600)

        raw_text = sd_file.read_text(encoding="utf-8")
        self.assertNotIn("hf_SecretTokenShouldNeverBeWritten99999", raw_text)
        self.assertNotIn("hf_token", raw_text.lower())

        cfg = json.loads(raw_text)
        self.assertEqual(cfg["diffusion_model_path"], "/content/models/flux1-dev-Q4_K_S.gguf")
        self.assertEqual(cfg["clip_path"], "/content/models/clip_l.safetensors")
        self.assertEqual(cfg["t5_path"], "/content/models/t5xxl_fp8_e4m3fn.safetensors")
        self.assertEqual(cfg["vae_path"], "/content/models/ae.safetensors")
        self.assertEqual(cfg["model_id"], "flux1-dev-q4")
        self.assertEqual(cfg["modality"], "image")
        self.assertEqual(cfg["host"], "127.0.0.1")
        self.assertEqual(cfg["port"], 18080)
        self.assertEqual(cfg["api_key"], "sk-test-api-token-123456")
        self.assertTrue(cfg["engine_args"]["vae_tiling"])
        self.assertTrue(cfg["engine_args"]["cpu_offload"])

    def test_s7_render_sd_cpp_single_safetensors_model(self):
        spec = {
            "schema_version": 2,
            "engine": "sd.cpp",
            "modality": "image",
            "model_id": "sdxl-turbo",
            "assets": [
                {"role": "model", "name": "sd_xl_turbo_1.0_fp16.safetensors", "size": 6900000000},
            ],
        }
        proc, out_dir = self._run_cli(spec)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        cfg = json.loads((out_dir / "sd-server.json").read_text(encoding="utf-8"))
        self.assertEqual(cfg["model_path"], "/content/models/sd_xl_turbo_1.0_fp16.safetensors")
        self.assertEqual(cfg["diffusion_model_path"], "")

    def test_s7_render_vllm_omni_and_permissions(self):
        spec = {
            "schema_version": 2,
            "engine": "vllm-omni",
            "modality": "video",
            "model_id": "wan2-2-t2v-a14b",
            "repo": "Wan-AI/Wan2.2-T2V-A14B-Diffusers",
            "hf_auth_required": True,
            "engine_args": {
                "precision_variant": "fp8",
                "cpu_offload": True,
                "vae_tiling": True,
                "dtype": "bfloat16",
                "gpu_memory_utilization": 0.9,
            },
            "assets": [
                {
                    "role": "diffusers_repo",
                    "name": "wan2-2-t2v-a14b-fp8",
                    "repo": "Wan-AI/Wan2.2-T2V-A14B-Diffusers",
                    "size": 28000000000,
                    "allow_patterns": ["model_index.json", "*.json", "*fp8*.safetensors"],
                }
            ],
        }
        proc, out_dir = self._run_cli(spec)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        omni_file = out_dir / "vllm-omni.json"
        self.assertTrue(omni_file.is_file())
        self.assertEqual(stat.S_IMODE(omni_file.stat().st_mode), 0o600)

        raw_text = omni_file.read_text(encoding="utf-8")
        self.assertNotIn("hf_SecretTokenShouldNeverBeWritten99999", raw_text)
        self.assertNotIn("hf_token", raw_text.lower())

        cfg = json.loads(raw_text)
        self.assertEqual(cfg["model_dir"], "/content/models/wan2-2-t2v-a14b-fp8")
        self.assertEqual(cfg["repo"], "Wan-AI/Wan2.2-T2V-A14B-Diffusers")
        self.assertEqual(cfg["model_id"], "wan2-2-t2v-a14b")
        self.assertEqual(cfg["modality"], "video")
        self.assertEqual(cfg["host"], "127.0.0.1")
        self.assertEqual(cfg["port"], 18080)
        self.assertEqual(cfg["precision_variant"], "fp8")
        self.assertTrue(cfg["cpu_offload"])
        self.assertTrue(cfg["vae_tiling"])
        self.assertEqual(cfg["allow_patterns"], ["model_index.json", "*.json", "*fp8*.safetensors"])

    def test_s7_rejects_path_traversal_newlines_and_unknown_engine_args(self):
        bad_cases = [
            # sd.cpp 路径穿越
            {
                "engine": "sd.cpp",
                "model_id": "bad-path",
                "assets": [{"role": "model", "name": "../etc/passwd.safetensors"}],
            },
            # sd.cpp 非法扩展名
            {
                "engine": "sd.cpp",
                "model_id": "bad-ext",
                "assets": [{"role": "model", "name": "evil.sh"}],
            },
            # sd.cpp 未知 engine_args（含尝试塞入 hf_token）
            {
                "engine": "sd.cpp",
                "model_id": "bad-arg",
                "engine_args": {"hf_token": "hf_abc1234567890"},
                "assets": [{"role": "model", "name": "ok.safetensors"}],
            },
            # sd.cpp 未知参数
            {
                "engine": "sd.cpp",
                "model_id": "unknown-arg",
                "engine_args": {"shell_exec": "id"},
                "assets": [{"role": "model", "name": "ok.gguf"}],
            },
            # 换行注入 model_id
            {
                "engine": "sd.cpp",
                "model_id": "bad\nmodel",
                "assets": [{"role": "model", "name": "ok.gguf"}],
            },
            # 控制字符注入
            {
                "engine": "vllm-omni",
                "model_id": "bad\x07omni",
                "repo": "Wan-AI/Wan2.1",
                "assets": [{"role": "diffusers_repo", "name": "wan21", "repo": "Wan-AI/Wan2.1"}],
            },
            # vllm-omni 路径穿越目录名
            {
                "engine": "vllm-omni",
                "model_id": "bad-dir",
                "assets": [{"role": "diffusers_repo", "name": "../escape", "repo": "Wan-AI/Wan2.1"}],
            },
            # vllm-omni 非法 allow_patterns
            {
                "engine": "vllm-omni",
                "model_id": "bad-pat",
                "assets": [
                    {
                        "role": "diffusers_repo",
                        "name": "wan21",
                        "repo": "Wan-AI/Wan2.1",
                        "allow_patterns": ["../secret*.safetensors"],
                    }
                ],
            },
            # vllm-omni 未知 engine_args
            {
                "engine": "vllm-omni",
                "model_id": "bad-omni-arg",
                "engine_args": {"unknown_knob": True},
                "assets": [{"role": "diffusers_repo", "name": "wan21", "repo": "Wan-AI/Wan2.1"}],
            },
            # 非法 modality
            {
                "engine": "vllm-omni",
                "modality": "audio;rm -rf /",
                "model_id": "bad-mod",
                "assets": [{"role": "diffusers_repo", "name": "wan21", "repo": "Wan-AI/Wan2.1"}],
            },
        ]
        for idx, spec in enumerate(bad_cases):
            with self.subTest(case=idx, spec=spec):
                proc, _ = self._run_cli(spec)
                self.assertNotEqual(proc.returncode, 0, f"应拦截非法配置 case={idx}")

    def test_v1_llm_specs_backward_compatible(self):
        # 1. llama.cpp v1
        llama_spec = {
            "schema_version": 1,
            "engine": "llama.cpp",
            "model_id": "qwen3-14b-q4",
            "max_context": 32768,
            "assets": [{"role": "model", "name": "Qwen3-14B-Q4_K_M.gguf", "size": 9000000000}],
        }
        proc, out_dir = self._run_cli(llama_spec)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        cfg = json.loads((out_dir / "llama-server.json").read_text(encoding="utf-8"))
        self.assertEqual(cfg["model_path"], "/content/models/Qwen3-14B-Q4_K_M.gguf")
        self.assertEqual(cfg["ctx_size"], 32768)
        self.assertEqual(stat.S_IMODE((out_dir / "llama-server.json").stat().st_mode), 0o600)

        # 2. ninfer v1 + frpc
        ninfer_spec = {
            "schema_version": 1,
            "engine": "ninfer",
            "model_id": "qwen4-35b",
            "max_context": 262144,
            "assets": [{"role": "model", "name": "qwen4_allowA4.ninfer", "size": 34000000000}],
        }
        proc, out_dir = self._run_cli(
            ninfer_spec,
            extra_env={"VPS_HOST": "1.2.3.4", "FRP_TOKEN": "frp-secret", "NINFER_SESSION": "g4-ninfer"},
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        toml_text = (out_dir / "ninfer.local.toml").read_text(encoding="utf-8")
        self.assertIn('path = "/content/models/qwen4_allowA4.ninfer"', toml_text)
        self.assertIn('api_key = "sk-test-api-token-123456"', toml_text)
        self.assertTrue((out_dir / "frpc.toml").is_file())

        # 3. ninfer-all v1
        a100_spec = {
            "schema_version": 1,
            "engine": "ninfer-all",
            "model_id": "qwen4-a100",
            "max_context": 131072,
            "assets": [
                {"role": "model", "name": "qwen4_iq3.ninfer", "size": 17000000000},
                {"role": "ngram", "name": "qwen4_ngram.ninfer", "size": 40000000000},
            ],
        }
        proc, out_dir = self._run_cli(a100_spec)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        ini_text = (out_dir / "ninfer-a100.ini").read_text(encoding="utf-8")
        self.assertIn("model = /content/models/qwen4_iq3.ninfer", ini_text)
        self.assertIn("ngram-table = /content/models/qwen4_ngram.ninfer", ini_text)


class DiskCheckAndHfTokenCacheTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def test_s10_check_disk_space_for_spec_fail_fast_and_local_skip(self):
        models_dir = self.root / "models"
        models_dir.mkdir()
        # 已存在于本地的资产不计入 missing_bytes
        existing = models_dir / "ae.safetensors"
        existing.write_bytes(b"12345")

        spec = {
            "schema_version": 2,
            "engine": "sd.cpp",
            "assets": [
                {"role": "diffusion_model", "name": "flux1.gguf", "size": 10 * 1024**3},
                {"role": "vae", "name": "ae.safetensors", "size": 5},
            ],
        }
        # 默认 8 GiB 余量：需 10 + 8 = 18 GiB，给 15 GiB 应判定不足
        res_fail = cache.check_disk_space_for_spec(spec, models_dir, free_bytes_override=15 * 1024**3)
        self.assertFalse(res_fail["ok"])
        self.assertEqual(res_fail["missing_bytes"], 10 * 1024**3)
        self.assertEqual(res_fail["headroom_bytes"], 8 * 1024**3)
        self.assertEqual(res_fail["shortfall_bytes"], 3 * 1024**3)

        # 给 18 GiB 刚好通过
        res_ok = cache.check_disk_space_for_spec(spec, models_dir, free_bytes_override=18 * 1024**3)
        self.assertTrue(res_ok["ok"])
        self.assertEqual(res_ok["shortfall_bytes"], 0)

        # 环境变量 DEPLOY_DISK_HEADROOM_BYTES 覆写余量
        with patch.dict(os.environ, {"DEPLOY_DISK_HEADROOM_BYTES": str(2 * 1024**3)}):
            res_env = cache.check_disk_space_for_spec(spec, models_dir, free_bytes_override=12 * 1024**3)
            self.assertTrue(res_env["ok"])
            self.assertEqual(res_env["headroom_bytes"], 2 * 1024**3)

    def test_s10_remote_script_fail_fast_and_destroys_hf_token(self):
        content_root = self.root / "content"
        hf_dir = self.root / "colab-hf"
        drv_dir = self.root / "colab-drive"
        (content_root / "models").mkdir(parents=True)
        (content_root / "logs").mkdir(parents=True)

        # 放入真实 restore_cache.py 与测试 spec（需 20 GiB + 8 GiB = 28 GiB）
        (content_root / "restore_cache.py").write_text(
            (NINFER_DIR / "restore_cache.py").read_text(encoding="utf-8"),
            encoding="utf-8",
        )
        spec = {
            "schema_version": 2,
            "engine": "vllm-omni",
            "modality": "video",
            "model_id": "wan2-2",
            "hf_auth_required": True,
            "assets": [
                {
                    "role": "diffusers_repo",
                    "name": "wan2-2-fp8",
                    "repo": "Wan-AI/Wan2.2-T2V-A14B-Diffusers",
                    "size": 20 * 1024**3,
                    "allow_patterns": ["model_index.json", "*fp8*.safetensors"],
                }
            ],
        }
        (content_root / "deploy-spec.json").write_text(json.dumps(spec), encoding="utf-8")

        # 模拟传入临时 /content/.hf-token
        hf_tmp = content_root / ".hf-token"
        hf_tmp.write_text("hf_TempSecretTokenForFailFastTest12345\n", encoding="utf-8")
        os.chmod(hf_tmp, 0o600)

        env = dict(os.environ)
        env.update({
            "COLAB_CONTENT_ROOT": str(content_root),
            "COLAB_HF_TOKEN_DIR": str(hf_dir),
            "COLAB_DRIVE_API_DIR": str(drv_dir),
            "NINFER_DEPLOY_ID": "deploy-disk-test-1",
            "DEPLOY_DISK_FREE_BYTES_OVERRIDE": str(10 * 1024**3),  # 仅 10 GiB，远小于 28 GiB
        })
        proc = subprocess.run(
            ["/bin/bash", str(NINFER_DIR / "deploy-unified-remote.sh")],
            env=env,
            text=True,
            capture_output=True,
            timeout=15,
        )
        self.assertNotEqual(proc.returncode, 0)
        state = (content_root / "logs" / "deploy-unified.state").read_text(encoding="utf-8").strip()
        self.assertEqual(state, "FAILED:deploy-disk-test-1:insufficient-disk")

        # on_exit 必须彻底销毁临时 HF_TOKEN，且日志无明文泄露
        self.assertFalse(hf_tmp.exists())
        self.assertFalse((hf_dir / "token").exists())
        log_text = (content_root / "logs" / "deploy-unified.log").read_text(encoding="utf-8")
        self.assertNotIn("hf_TempSecretTokenForFailFastTest12345", log_text)

    def test_hf_token_header_and_curl_zero_cli_leak(self):
        tok_file = self.root / "token"
        tok_file.write_text("hf_ValidSecretToken1234567890\n", encoding="utf-8")
        os.chmod(tok_file, 0o600)

        self.assertEqual(cache.load_hf_token(tok_file), "hf_ValidSecretToken1234567890")
        self.assertEqual(
            cache.build_hf_auth_header(token_path=tok_file),
            {"Authorization": "Bearer hf_ValidSecretToken1234567890"},
        )
        self.assertEqual(cache.build_hf_auth_header(token_path=self.root / "missing"), {})

        # 伪造 curl 检查参数中不出现明文 HF_TOKEN，仅通过 0600 header 文件传递
        bin_dir = self.root / "bin"
        bin_dir.mkdir()
        record_file = self.root / "curl_record.txt"
        fake_curl = bin_dir / "curl"
        fake_curl.write_text(
            textwrap.dedent(
                f"""\
                #!/bin/sh
                printf '%s\\n' "$@" > "{record_file}"
                hdr=""
                out=""
                while [ $# -gt 0 ]; do
                  case "$1" in
                    -H) hdr="$2"; shift 2 ;;
                    -o) out="$2"; shift 2 ;;
                    *) shift ;;
                  esac
                done
                case "$hdr" in
                  @*)
                    hf="${{hdr#@}}"
                    cat "$hf" >> "{record_file}.hdr"
                    ;;
                esac
                printf 'SAFE_WEIGHT' > "$out"
                """
            ),
            encoding="utf-8",
        )
        fake_curl.chmod(0o755)

        asset = cache.Asset(
            name="vae_fp16.safetensors",
            size=len(b"SAFE_WEIGHT"),
            sha256="",
            repo="black-forest-labs/FLUX.1-dev",
            remote_path="ae.safetensors",
            role="vae",
        )
        with patch.dict(os.environ, {"PATH": f"{bin_dir}:/bin:/usr/bin"}):
            target, src = cache.fetch_with_source(
                asset,
                self.root / "models",
                drive=None,
                api_cfg={},
                hf_token_path=tok_file,
            )
        self.assertEqual(src, "hf")
        self.assertEqual(target.read_bytes(), b"SAFE_WEIGHT")
        recorded_args = record_file.read_text(encoding="utf-8")
        self.assertNotIn("hf_ValidSecretToken1234567890", recorded_args)
        self.assertIn("-H\n@", recorded_args)
        hdr_content = (self.root / "curl_record.txt.hdr").read_text(encoding="utf-8")
        self.assertIn("Authorization: Bearer hf_ValidSecretToken1234567890", hdr_content)

    def test_s9_diffusers_repo_fetch_with_allow_patterns_and_env_token(self):
        tok_file = self.root / "hf_tok"
        tok_file.write_text("hf_DiffusersGateToken9876543210\n", encoding="utf-8")
        os.chmod(tok_file, 0o600)

        bin_dir = self.root / "bin"
        bin_dir.mkdir()
        args_log = self.root / "hf_args.txt"
        env_log = self.root / "hf_env.txt"
        fake_hf = bin_dir / "hf"
        fake_hf.write_text(
            textwrap.dedent(
                f"""\
                #!/bin/sh
                printf '%s\\n' "$@" > "{args_log}"
                printf '%s' "$HF_TOKEN" > "{env_log}"
                local_dir=""
                while [ $# -gt 0 ]; do
                  if [ "$1" = "--local-dir" ]; then
                    local_dir="$2"; shift 2
                  else
                    shift
                  fi
                done
                mkdir -p "$local_dir"
                printf '{{"_class_name":"WanPipeline"}}' > "$local_dir/model_index.json"
                printf 'fp8weights' > "$local_dir/transformer_fp8.safetensors"
                """
            ),
            encoding="utf-8",
        )
        fake_hf.chmod(0o755)

        asset = cache.Asset(
            name="wan2-2-t2v-fp8",
            size=1024,
            sha256="",
            repo="Wan-AI/Wan2.2-T2V-A14B-Diffusers",
            role="diffusers_repo",
            allow_patterns=("model_index.json", "*fp8*.safetensors"),
        )
        with patch.dict(os.environ, {"PATH": f"{bin_dir}:/bin:/usr/bin"}):
            target_dir, src = cache.fetch_with_source(
                asset,
                self.root / "models",
                drive=None,
                api_cfg={},
                hf_token_path=tok_file,
            )
        self.assertEqual(src, "hf")
        self.assertTrue((target_dir / "model_index.json").is_file())
        self.assertEqual((target_dir / "transformer_fp8.safetensors").read_bytes(), b"fp8weights")
        recorded = args_log.read_text(encoding="utf-8")
        self.assertNotIn("hf_DiffusersGateToken9876543210", recorded)
        self.assertIn("--include\nmodel_index.json", recorded)
        self.assertIn("--include\n*fp8*.safetensors", recorded)
        self.assertEqual(env_log.read_text(encoding="utf-8"), "hf_DiffusersGateToken9876543210")

        # 二次命中本地缓存
        target_dir2, src2 = cache.fetch_with_source(asset, self.root / "models", drive=None, api_cfg={})
        self.assertEqual(src2, "local")
        self.assertEqual(target_dir2, target_dir)

    def test_unsafe_safetensors_and_patterns_rejected(self):
        with self.assertRaises(ValueError) as ctx1:
            cache.assert_safe_asset(cache.Asset("../evil.safetensors", 10, "", "owner/repo"))
        self.assertIn("unsafe asset name", str(ctx1.exception))
        with self.assertRaises(ValueError) as ctx2:
            cache.assert_safe_asset(
                cache.Asset("ok-dir", 10, "", "owner/repo", role="diffusers_repo", allow_patterns=("../escape*",))
            )
        self.assertIn("unsafe allow_pattern", str(ctx2.exception))
        with self.assertRaises(ValueError) as ctx3:
            cache.assert_safe_asset(
                cache.Asset("ok-dir", 10, "", "owner/repo", role="diffusers_repo", allow_patterns=("-leading-dash*",))
            )
        self.assertIn("unsafe allow_pattern", str(ctx3.exception))


class SuperviseAndDeployScriptTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def test_s8_supervise_resolve_sd_cpp_command(self):
        (self.root / "deploy-spec.json").write_text(json.dumps({"engine": "sd.cpp"}), encoding="utf-8")
        (self.root / "sd-server.json").write_text(
            json.dumps({
                "model_path": "",
                "diffusion_model_path": "/content/models/flux1-dev-Q4_K_S.gguf",
                "clip_l_path": "/content/models/clip_l.safetensors",
                "clip_g_path": "/content/models/clip_g.safetensors",
                "t5_path": "/content/models/t5xxl.safetensors",
                "vae_path": "/content/models/ae.safetensors",
                "model_id": "flux1-dev-q4",
                "modality": "image",
                "host": "127.0.0.1",
                "port": 18080,
                "api_key": "sk-sd-secret",
                "engine_args": {"vae_tiling": True, "cpu_offload": True, "diffusion_fa": True},
            }),
            encoding="utf-8",
        )
        with patch.dict(os.environ, {"HF_TOKEN": "hf_MustBeStrippedFromChildEnv999"}):
            cmd, env = supervise.resolve_serve_command(content_dir=str(self.root))
        self.assertEqual(cmd[0], str(self.root / "sd.cpp" / "sd-server"))
        self.assertIn("--diffusion-model", cmd)
        self.assertIn("/content/models/flux1-dev-Q4_K_S.gguf", cmd)
        self.assertIn("--clip_l", cmd)
        self.assertIn("--clip_g", cmd)
        self.assertIn("/content/models/clip_g.safetensors", cmd)
        self.assertIn("--t5xxl", cmd)
        self.assertIn("--vae", cmd)
        self.assertIn("--listen-ip", cmd)
        self.assertIn("127.0.0.1", cmd)
        self.assertIn("--listen-port", cmd)
        self.assertIn("18080", cmd)
        # S24：严禁在 CLI 明文传 --api-key，必须改走 0600 --api-key-file
        self.assertNotIn("--api-key", cmd)
        self.assertNotIn("sk-sd-secret", cmd)
        self.assertIn("--api-key-file", cmd)
        key_file = self.root / ".sd-api-key"
        self.assertTrue(key_file.is_file())
        self.assertEqual(stat.S_IMODE(key_file.stat().st_mode), 0o600)
        self.assertEqual(key_file.read_text(encoding="utf-8").strip(), "sk-sd-secret")
        self.assertIn("--vae-tiling", cmd)
        self.assertIn("--offload-to-cpu", cmd)
        self.assertIn("--attn-type", cmd)
        self.assertIn("off,diffusion=flash", cmd)
        self.assertNotIn("HF_TOKEN", env)
        self.assertEqual(env.get("SD_API_KEY"), "sk-sd-secret")

        # 单文件 -m 模式
        (self.root / "sd-server.json").write_text(
            json.dumps({
                "model_path": "/content/models/sdxl_turbo.safetensors",
                "diffusion_model_path": "",
                "host": "127.0.0.1",
                "port": 18080,
            }),
            encoding="utf-8",
        )
        cmd2, _ = supervise.resolve_serve_command(content_dir=str(self.root))
        self.assertIn("-m", cmd2)
        self.assertIn("/content/models/sdxl_turbo.safetensors", cmd2)

    def test_s9_supervise_resolve_vllm_omni_command(self):
        model_dir = self.root / "models" / "wan2-2-fp8"
        model_dir.mkdir(parents=True)
        (self.root / "deploy-spec.json").write_text(json.dumps({"engine": "vllm-omni"}), encoding="utf-8")
        (self.root / "vllm-omni.json").write_text(
            json.dumps({
                "model_dir": str(model_dir),
                "repo": "Wan-AI/Wan2.2-T2V-A14B-Diffusers",
                "model_id": "wan2-2-t2v",
                "modality": "video",
                "host": "127.0.0.1",
                "port": 18080,
                "api_key": "sk-omni-secret",
                "cpu_offload": True,
                "vae_tiling": True,
                "engine_args": {"dtype": "bfloat16", "quantization": "fp8"},
            }),
            encoding="utf-8",
        )
        with patch.dict(os.environ, {"HF_TOKEN": "hf_MustBeStrippedFromOmniEnv888"}):
            cmd, env = supervise.resolve_serve_command(content_dir=str(self.root))
        self.assertEqual(cmd[:4], [str(self.root / "vllm-omni-venv" / "bin" / "vllm"), "serve", str(model_dir), "--omni"])
        self.assertIn("--host", cmd)
        self.assertIn("127.0.0.1", cmd)
        self.assertIn("--port", cmd)
        self.assertIn("18080", cmd)
        self.assertIn("--served-model-name", cmd)
        self.assertIn("wan2-2-t2v", cmd)
        # S24：vLLM-Omni 通过 VLLM_API_KEY 环境变量鉴权，绝不在 CLI 明文传 --api-key
        self.assertNotIn("--api-key", cmd)
        self.assertNotIn("sk-omni-secret", cmd)
        self.assertEqual(env.get("VLLM_API_KEY"), "sk-omni-secret")
        self.assertIn("--enable-cpu-offload", cmd)
        self.assertIn("--vae-use-tiling", cmd)
        self.assertIn("--quantization", cmd)
        self.assertNotIn("HF_TOKEN", env)

        # 本地目录不存在时自动回退 repo
        model_dir.rmdir()
        cmd_repo, _ = supervise.resolve_serve_command(content_dir=str(self.root))
        self.assertEqual(cmd_repo[2], "Wan-AI/Wan2.2-T2V-A14B-Diffusers")

    def test_supervise_existing_llm_engines_unchanged(self):
        (self.root / "deploy-spec.json").write_text(json.dumps({"engine": "llama.cpp"}), encoding="utf-8")
        (self.root / "llama-server.json").write_text(
            json.dumps({
                "model_path": "/content/models/qwen.gguf",
                "model_id": "qwen",
                "host": "127.0.0.1",
                "port": 18080,
                "api_key": "sk-llama",
            }),
            encoding="utf-8",
        )
        cmd, env = supervise.resolve_serve_command(content_dir=str(self.root))
        self.assertTrue(cmd[0].endswith("/llama.cpp/llama-server"))
        self.assertEqual(env.get("LLAMA_API_KEY"), "sk-llama")

    def test_s11_redact_secrets_covers_hf_and_api_tokens(self):
        raw = (
            "header Bearer sk-live-999999 "
            "Authorization: sk-auth-888888 "
            "HF_TOKEN=hf_AbCdEfGhIjKlMnOpQrSt1234 "
            "cmd --api-key mysecretkey123 "
            "url=https://hf_ZzYyXxWwVvUuTtSs1122@huggingface.co"
        )
        safe = supervise.redact_secrets(raw)
        self.assertNotIn("sk-live-999999", safe)
        self.assertNotIn("sk-auth-888888", safe)
        self.assertNotIn("hf_AbCdEfGhIjKlMnOpQrSt1234", safe)
        self.assertNotIn("hf_ZzYyXxWwVvUuTtSs1122", safe)
        self.assertNotIn("mysecretkey123", safe)
        self.assertIn("hf_***", safe)
        self.assertIn("Bearer ***", safe)

        # 日志尾巴脱敏摘要
        log_dir = self.root / "logs"
        log_dir.mkdir()
        (log_dir / "serve.log").write_text(
            "booting vllm\nerror downloading with hf_LeakTokenInServeLog999999\nCUDA OOM\n",
            encoding="utf-8",
        )
        tail = supervise.read_log_tail_summary("serve", logdir=str(log_dir))
        self.assertNotIn("hf_LeakTokenInServeLog999999", tail)
        self.assertIn("hf_***", tail)
        self.assertIn("CUDA OOM", tail)

    def test_s11_remote_hf_token_destroyed_right_after_fetch_before_supervise(self):
        content_root = self.root / "content_ok"
        hf_dir = self.root / "colab_hf_ok"
        drv_dir = self.root / "colab_drv_ok"
        (content_root / "models").mkdir(parents=True)
        (content_root / "logs").mkdir(parents=True)
        (content_root / "sd.cpp").mkdir(parents=True)

        # 预置已校验权重与 stub sd-server / supervise.py，验证 HF_TOKEN 在进入 supervise 前已被销毁
        weight_path = content_root / "models" / "sdxl_turbo.safetensors"
        weight_path.write_bytes(b"okweights")
        sd_bin = content_root / "sd.cpp" / "sd-server"
        sd_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        sd_bin.chmod(0o755)
        (content_root / "restore_cache.py").write_text(
            (NINFER_DIR / "restore_cache.py").read_text(encoding="utf-8"),
            encoding="utf-8",
        )
        marker_out = self.root / "supervise_saw_token.txt"
        (content_root / "supervise.py").write_text(
            textwrap.dedent(
                f"""\
                import os
                from pathlib import Path
                Path({str(marker_out)!r}).write_text(
                    "hf_exists=" + str(Path({str(hf_dir / "token")!r}).exists())
                    + ";dot_exists=" + str(Path({str(content_root / ".hf-token")!r}).exists()),
                    encoding="utf-8",
                )
                """
            ),
            encoding="utf-8",
        )
        spec = {
            "schema_version": 2,
            "engine": "sd.cpp",
            "modality": "image",
            "model_id": "sdxl-turbo",
            "auto_cache_drive": False,
            "hf_auth_required": True,
            "assets": [
                {"role": "model", "name": "sdxl_turbo.safetensors", "size": len(b"okweights")},
            ],
        }
        (content_root / "deploy-spec.json").write_text(json.dumps(spec), encoding="utf-8")
        dot_tok = content_root / ".hf-token"
        dot_tok.write_text("hf_BurnAfterFetchToken12345678\n", encoding="utf-8")
        os.chmod(dot_tok, 0o600)

        env = dict(os.environ)
        env.update({
            "COLAB_CONTENT_ROOT": str(content_root),
            "COLAB_HF_TOKEN_DIR": str(hf_dir),
            "COLAB_DRIVE_API_DIR": str(drv_dir),
            "NINFER_DEPLOY_ID": "deploy-burn-test-1",
            "DEPLOY_DISK_HEADROOM_BYTES": "0",
            "DEPLOY_DISK_FREE_BYTES_OVERRIDE": str(10 * 1024**3),
        })
        proc = subprocess.run(
            ["/bin/bash", str(NINFER_DIR / "deploy-unified-remote.sh")],
            env=env,
            text=True,
            capture_output=True,
            timeout=15,
        )
        self.assertEqual(proc.returncode, 0, (content_root / "logs" / "deploy-unified.log").read_text(encoding="utf-8"))
        self.assertEqual(marker_out.read_text(encoding="utf-8"), "hf_exists=False;dot_exists=False")
        self.assertFalse((hf_dir / "token").exists())
        self.assertFalse(dot_tok.exists())

    def test_deploy_scripts_static_contracts(self):
        deploy_sh = (NINFER_DIR / "deploy-unified.sh").read_text(encoding="utf-8")
        remote_sh = (NINFER_DIR / "deploy-unified-remote.sh").read_text(encoding="utf-8")

        # deploy-unified.sh 关键契约
        self.assertIn("sd-server.json", deploy_sh)
        self.assertIn("vllm-omni.json", deploy_sh)
        self.assertIn("hf_auth_required", deploy_sh)
        self.assertIn("/content/.hf-token", deploy_sh)
        self.assertIn("hf_[A-Za-z0-9]{10,}", deploy_sh)
        self.assertIn("pkill -x sd-server", deploy_sh)
        self.assertIn("pkill -x vllm", deploy_sh)

        # deploy-unified-remote.sh 关键契约
        self.assertIn("install_sd_server", remote_sh)
        self.assertIn("sd-server-ubuntu-x64-cuda12.tar.gz", remote_sh)
        self.assertIn("https://api.github.com/repos/leejet/stable-diffusion.cpp/releases/latest", remote_sh)
        self.assertIn("https://github.com/leejet/stable-diffusion.cpp/releases/download/", remote_sh)
        self.assertIn("install_vllm_omni", remote_sh)
        self.assertIn("vllm-omni-runtime-cu12.tar.zst", remote_sh)
        self.assertIn("python3 -m venv", remote_sh)
        self.assertIn("insufficient-disk", remote_sh)
        self.assertIn("/root/.config/colab-hf", remote_sh)

    def test_colab_state_multi_allocate_allows_untracked_external_assignment(self):
        import colab_state

        untracked_sessions = "[?] gpu-g4-s-ext0001 | Hardware: G4 | Shape: STANDARD | Variant: GPU"
        usage_one = "Active assignments: 1\nCurrent balance: 2075.00 compute units"

        def _fake_query(*args):
            if args == ("sessions",):
                return untracked_sessions
            if args == ("usage",):
                return usage_one
            return "UNKNOWN"

        with patch.object(colab_state, "query", side_effect=_fake_query):
            # multi_allocate 允许并存外部 [?] 未纳管实例并返回 OFFLINE 允许新槽位申请
            st_multi = colab_state.session("g4-ninfer", exclusive=False, allocating=True, allow_untracked=True)
            self.assertEqual(st_multi, "OFFLINE")
            # 单机独占 allocate/exclusive 必须仍返回 UNKNOWN 保护不冲突
            st_excl = colab_state.session("g4-ninfer", exclusive=True, allocating=True, allow_untracked=False)
            self.assertEqual(st_excl, "UNKNOWN")
            # Active assignments 总数与会话行数不一致时即使 multi_allocate 也必须返回 UNKNOWN
            with patch.object(
                colab_state,
                "query",
                side_effect=lambda *a: untracked_sessions if a == ("sessions",) else "Active assignments: 0\nCurrent balance: 2075.00 compute units",
            ):
                self.assertEqual(
                    colab_state.session("g4-ninfer", exclusive=False, allocating=True, allow_untracked=True),
                    "UNKNOWN",
                )

    def test_slot_worker_probe_session_captures_stderr_reason(self):
        import slot_worker

        plan_file = self.root / "slot-1.plan.json"
        plan_file.write_text(json.dumps({"gpuPool": ["g4"], "keepaliveOnly": True}), encoding="utf-8")
        worker = slot_worker.IndependentSlotWorker(1, plan_file)
        with patch.object(
            worker,
            "_run_cancellable",
            return_value=(0, "[colab-state] untracked assignment (gpu-g4-s-ext0001)\nUNKNOWN\n"),
        ):
            st = worker.probe_session("g4-ninfer", mode="multi_allocate")
        self.assertEqual(st, "UNKNOWN")
        self.assertIn("untracked assignment", worker._last_probe_reason)

        with patch.object(worker, "_run_cancellable", return_value=(0, "OFFLINE\n")):
            st2 = worker.probe_session("g4-ninfer", mode="multi_allocate")
        self.assertEqual(st2, "OFFLINE")
        self.assertEqual(worker._last_probe_reason, "")

    def test_s24_s26_security_traps_diffusers_validity_and_clip_g_split(self):
        # 1) deploy-unified.sh 与 deploy-unified-remote.sh 必须捕获 TERM/INT 并避免宽通配符清理
        deploy_sh = (NINFER_DIR / "deploy-unified.sh").read_text(encoding="utf-8")
        remote_sh = (NINFER_DIR / "deploy-unified-remote.sh").read_text(encoding="utf-8")
        self.assertIn("trap 'exit 143' TERM", deploy_sh)
        self.assertIn("trap 'exit 143' TERM", remote_sh)
        self.assertIn("--drive-api \"$DRIVE_API_FILE\"", remote_sh)
        self.assertNotIn("/tmp/vllm-omni-backfill-*.tar.zst", remote_sh)
        self.assertIn("mktemp /tmp/vllm-omni-backfill.XXXXXX", remote_sh)

        # 2) render_unified_config 拆分 clip_l 与 clip_g，不互相覆盖
        out_dir = self.root / "sd_split"
        spec = {
            "engine": "sd.cpp",
            "modality": "image",
            "model_id": "sdxl-dual-clip",
            "assets": [
                {"role": "diffusion_model", "name": "sdxl_unet.safetensors"},
                {"role": "clip_l", "name": "clip_l.safetensors"},
                {"role": "clip_g", "name": "clip_g.safetensors"},
                {"role": "vae", "name": "sdxl_vae.safetensors"},
            ],
        }
        render_cfg.render_config(spec, out_dir, env={"API_TOKEN": "sk-split-test"})
        sd_cfg = json.loads((out_dir / "sd-server.json").read_text(encoding="utf-8"))
        self.assertEqual(sd_cfg["clip_l_path"], "/content/models/clip_l.safetensors")
        self.assertEqual(sd_cfg["clip_g_path"], "/content/models/clip_g.safetensors")

        # 3) valid_diffusers_dir 拒绝仅含 model_index.json 或 0 字节权重或缺少 .complete 的半截目录
        half_dir = self.root / "half.diffusers"
        half_dir.mkdir()
        (half_dir / "model_index.json").write_text("{}", encoding="utf-8")
        self.assertFalse(cache.valid_diffusers_dir(half_dir, require_complete=False))
        (half_dir / "empty.safetensors").write_bytes(b"")
        self.assertFalse(cache.valid_diffusers_dir(half_dir, require_complete=False))
        (half_dir / "real.safetensors").write_bytes(b"weights")
        self.assertTrue(cache.valid_diffusers_dir(half_dir, require_complete=False))
        self.assertFalse(cache.valid_diffusers_dir(half_dir, require_complete=True))
        (half_dir / ".complete").write_text("ok\n", encoding="utf-8")
        self.assertTrue(cache.valid_diffusers_dir(half_dir, require_complete=True))

        # 4) slot_orchestrator.probe_session_with_reason 直接返回 (state, reason) 元组无共享属性竞态
        import slot_orchestrator

        orch = slot_orchestrator.ClusterOrchestrator.__new__(slot_orchestrator.ClusterOrchestrator)
        with patch.object(orch, "_run_cancellable", return_value=(0, "[colab-state] diag-a\nUNKNOWN\n")):
            st, reason = orch.probe_session_with_reason("g4-ninfer", mode="multi_allocate")
        self.assertEqual(st, "UNKNOWN")
        self.assertEqual(reason, "[colab-state] diag-a")

        # 5) R2 回归：restore_from_spec 不传 drive_api_path 不得报 NameError(DRIVE_API_FILE)；zstd -f 覆盖 mktemp；ACTIVE_DRV_HDR 纳入 on_exit
        self.assertIn("zstd -f -T0 -3 -q -o \"$BACKFILL_ARC\"", remote_sh)
        self.assertIn("ACTIVE_DRV_HDR", remote_sh)
        fake_root = self.root / "spec_default_api"
        (fake_root / "models").mkdir(parents=True)
        (fake_root / "models" / "ok.safetensors").write_bytes(b"weights-ok")
        sp = fake_root / "deploy-spec.json"
        sp.write_text(json.dumps({
            "engine": "sd.cpp",
            "assets": [{"role": "model", "name": "ok.safetensors", "size": len(b"weights-ok")}],
        }), encoding="utf-8")
        # 确认默认 drive_api_path=None 不会抛出 NameError
        self.assertTrue(cache.restore_from_spec(fake_root, sp, drive=None))

        # 6) 新版 Colab API 的 TOO_MANY_ACTIVE_RUNTIMES / maximum concurrent assignments 必须被识别为 quota_cap
        import slot_worker

        api_cap_msg = (
            "[colab-api] TOO_MANY_ACTIVE_RUNTIMES (allocating A100, code=9): "
            "CreateAssignment: attempted assignment that exceeded maximum concurrent assignments"
        )
        self.assertTrue(slot_worker.is_quota_cap_error(api_cap_msg))
        self.assertTrue(slot_orchestrator.is_quota_cap_error(api_cap_msg))
        self.assertFalse(slot_worker.is_quota_cap_error("[colab-api] NO_RUNTIMES (allocating H100, code=8)"))
        self.assertFalse(slot_orchestrator.is_quota_cap_error("[colab-api] RESOURCE_EXHAUSTED"))

    def _prepare_vllm_omni_remote_fixture(self, name):
        content_root = self.root / f"omni_{name}"
        hf_dir = self.root / f"omni_hf_{name}"
        drv_dir = self.root / f"omni_drv_{name}"
        model_dir = content_root / "models" / "wan2-2-ti2v-5b-diffusers.diffusers"
        model_dir.mkdir(parents=True)
        (content_root / "logs").mkdir(parents=True)
        (model_dir / "model_index.json").write_text("{}", encoding="utf-8")
        (model_dir / "weights.safetensors").write_bytes(b"okweights")
        (model_dir / ".complete").write_text("ok\n", encoding="utf-8")
        (content_root / "restore_cache.py").write_text(
            (NINFER_DIR / "restore_cache.py").read_text(encoding="utf-8"),
            encoding="utf-8",
        )
        marker_out = self.root / f"omni_supervise_{name}.txt"
        (content_root / "supervise.py").write_text(
            f"from pathlib import Path\nPath({str(marker_out)!r}).write_text('started', encoding='utf-8')\n",
            encoding="utf-8",
        )
        spec = {
            "schema_version": 2,
            "engine": "vllm-omni",
            "modality": "video",
            "model_id": "wan2-2-ti2v-5b-diffusers",
            "auto_cache_drive": False,
            "hf_auth_required": False,
            "assets": [
                {
                    "role": "diffusers_repo",
                    "name": "wan2-2-ti2v-5b-diffusers.diffusers",
                    "repo": "Wan-AI/Wan2.2-TI2V-5B-Diffusers",
                    "size": len(b"okweights"),
                },
            ],
        }
        (content_root / "deploy-spec.json").write_text(json.dumps(spec), encoding="utf-8")
        env = dict(os.environ)
        env.update({
            "COLAB_CONTENT_ROOT": str(content_root),
            "COLAB_HF_TOKEN_DIR": str(hf_dir),
            "COLAB_DRIVE_API_DIR": str(drv_dir),
            "NINFER_DEPLOY_ID": f"deploy-omni-{name}",
            "DEPLOY_DISK_HEADROOM_BYTES": "0",
            "DEPLOY_DISK_FREE_BYTES_OVERRIDE": str(10 * 1024**3),
        })
        return content_root, marker_out, env

    def test_vllm_omni_uv_venv_and_matching_versions(self):
        content_root, marker_out, env = self._prepare_vllm_omni_remote_fixture("uv")
        uv_log = self.root / "uv_calls.log"
        fake_uv = self.root / "fake_uv"
        fake_uv.write_text(
            textwrap.dedent(
                f"""\
                #!/bin/bash
                set -euo pipefail
                printf '%s\\n' "$*" >> {str(uv_log)!r}
                if [ "${{1:-}}" = "pip" ] && [ "${{2:-}}" = "install" ] && [ "${{3:-}}" = "--help" ]; then
                  echo "Usage: uv pip install --torch-backend <BACKEND>"
                  exit 0
                fi
                if [ "${{1:-}}" = "venv" ]; then
                  target="${{@: -1}}"
                  mkdir -p "${{target}}/bin"
                  cat > "${{target}}/bin/python" <<'EOF'
                #!/bin/sh
                if [ -f "$(dirname "$0")/.installed" ]; then
                  exit 0
                fi
                exit 1
                EOF
                  chmod +x "${{target}}/bin/python"
                  exit 0
                fi
                if [ "${{1:-}}" = "pip" ] && [ "${{2:-}}" = "install" ]; then
                  py_path=""
                  prev=""
                  for arg in "$@"; do
                    if [ "$prev" = "--python" ]; then
                      py_path="$arg"
                      break
                    fi
                    prev="$arg"
                  done
                  bin_dir="$(dirname "$py_path")"
                  touch "${{bin_dir}}/.installed"
                  printf '#!/bin/sh\\nexit 0\\n' > "${{bin_dir}}/vllm"
                  chmod +x "${{bin_dir}}/vllm"
                  exit 0
                fi
                exit 1
                """
            ),
            encoding="utf-8",
        )
        fake_uv.chmod(0o755)
        env["COLAB_UV_BIN"] = str(fake_uv)

        proc = subprocess.run(
            ["/bin/bash", str(NINFER_DIR / "deploy-unified-remote.sh")],
            env=env,
            text=True,
            capture_output=True,
            timeout=15,
        )
        log_txt = (content_root / "logs" / "deploy-unified.log").read_text(encoding="utf-8")
        self.assertEqual(proc.returncode, 0, log_txt)
        self.assertEqual(marker_out.read_text(encoding="utf-8"), "started")
        calls = uv_log.read_text(encoding="utf-8")
        self.assertIn("venv --seed", calls)
        self.assertIn("--torch-backend=auto", calls)
        self.assertIn("vllm==0.34.0", calls)
        self.assertIn("vllm-omni==0.34.0", calls)
        self.assertNotIn("vllm-omni==0.1.0", calls)

    def test_vllm_omni_ensurepip_failure_recovers_via_apt_and_rebuilds_broken_venv(self):
        content_root, marker_out, env = self._prepare_vllm_omni_remote_fixture("apt_fallback")
        # 预置半残虚拟环境：有 bin/vllm，但 import vllm, vllm_omni 失败，必须自动清理重建
        broken_bin = content_root / "vllm-omni-venv" / "bin"
        broken_bin.mkdir(parents=True)
        (broken_bin / "vllm").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        (broken_bin / "vllm").chmod(0o755)
        (broken_bin / "python").write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
        (broken_bin / "python").chmod(0o755)

        apt_flag = self.root / "apt_venv_installed.flag"
        pip_log = self.root / "pip_apt_calls.log"
        apt_log = self.root / "apt_calls.log"

        fake_apt = self.root / "fake_apt_get"
        fake_apt.write_text(
            textwrap.dedent(
                f"""\
                #!/bin/bash
                printf '%s\\n' "$*" >> {str(apt_log)!r}
                if [[ "$*" == *"install"* && "$*" == *"-venv"* ]]; then
                  touch {str(apt_flag)!r}
                fi
                exit 0
                """
            ),
            encoding="utf-8",
        )
        fake_apt.chmod(0o755)

        fake_py = self.root / "fake_python3"
        fake_py.write_text(
            textwrap.dedent(
                f"""\
                #!/bin/bash
                if [ "${{1:-}}" = "-c" ] && [[ "${{2:-}}" == *"version_info.major"* ]]; then
                  echo "3.12"
                  exit 0
                fi
                if [ "${{1:-}}" = "-m" ] && [ "${{2:-}}" = "venv" ]; then
                  if [ ! -f {str(apt_flag)!r} ]; then
                    echo "Error: Command '['${{3}}/bin/python3', '-m', 'ensurepip', '--upgrade', '--default-pip']' returned non-zero exit status 1." >&2
                    exit 1
                  fi
                  target="${{3}}"
                  mkdir -p "${{target}}/bin"
                  cat > "${{target}}/bin/python" <<'EOF'
                #!/bin/sh
                if [ -f "$(dirname "$0")/.installed" ]; then
                  exit 0
                fi
                exit 1
                EOF
                  chmod +x "${{target}}/bin/python"
                  cat > "${{target}}/bin/pip" <<'EOF'
                #!/bin/bash
                printf '%s\\n' "$*" >> {str(pip_log)!r}
                if [[ "$*" == *"vllm=="* && "$*" == *"vllm-omni=="* ]]; then
                  touch "$(dirname "$0")/.installed"
                  printf '#!/bin/sh\\nexit 0\\n' > "$(dirname "$0")/vllm"
                  chmod +x "$(dirname "$0")/vllm"
                fi
                exit 0
                EOF
                  chmod +x "${{target}}/bin/pip"
                  exit 0
                fi
                exec /usr/bin/env python3 "$@"
                """
            ),
            encoding="utf-8",
        )
        fake_py.chmod(0o755)

        env["COLAB_UV_BIN"] = "none"
        env["COLAB_PYTHON_BIN"] = str(fake_py)
        env["COLAB_APT_GET_BIN"] = str(fake_apt)

        proc = subprocess.run(
            ["/bin/bash", str(NINFER_DIR / "deploy-unified-remote.sh")],
            env=env,
            text=True,
            capture_output=True,
            timeout=15,
        )
        log_txt = (content_root / "logs" / "deploy-unified.log").read_text(encoding="utf-8")
        self.assertEqual(proc.returncode, 0, log_txt)
        self.assertEqual(marker_out.read_text(encoding="utf-8"), "started")
        self.assertIn("python3.12-venv", apt_log.read_text(encoding="utf-8"))
        pip_calls = pip_log.read_text(encoding="utf-8")
        self.assertIn("vllm==0.34.0", pip_calls)
        self.assertIn("vllm-omni==0.34.0", pip_calls)

    def test_vllm_omni_ensurepip_and_apt_fail_recovers_via_without_pip(self):
        content_root, marker_out, env = self._prepare_vllm_omni_remote_fixture("without_pip")
        pip_log = self.root / "pip_without_calls.log"
        get_pip_file = self.root / "fake_get_pip.py"
        get_pip_file.write_text("# stub get-pip.py\n", encoding="utf-8")

        fake_apt = self.root / "fake_apt_fail"
        fake_apt.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
        fake_apt.chmod(0o755)

        fake_py = self.root / "fake_py_without_pip"
        fake_py.write_text(
            textwrap.dedent(
                f"""\
                #!/bin/bash
                if [ "${{1:-}}" = "-c" ] && [[ "${{2:-}}" == *"version_info.major"* ]]; then
                  echo "3.12"
                  exit 0
                fi
                if [ "${{1:-}}" = "-m" ] && [ "${{2:-}}" = "venv" ]; then
                  if [ "${{3:-}}" = "--without-pip" ]; then
                    target="${{4}}"
                    mkdir -p "${{target}}/bin"
                    cat > "${{target}}/bin/python" <<'EOF'
                #!/bin/bash
                if [[ "${{1:-}}" == *get-pip* ]]; then
                  cat > "$(dirname "$0")/pip" <<'PIP'
                #!/bin/bash
                printf '%s\\n' "$*" >> {str(pip_log)!r}
                if [[ "$*" == *"vllm=="* && "$*" == *"vllm-omni=="* ]]; then
                  touch "$(dirname "$0")/.installed"
                  printf '#!/bin/sh\\nexit 0\\n' > "$(dirname "$0")/vllm"
                  chmod +x "$(dirname "$0")/vllm"
                fi
                exit 0
                PIP
                  chmod +x "$(dirname "$0")/pip"
                  exit 0
                fi
                if [ -f "$(dirname "$0")/.installed" ]; then
                  exit 0
                fi
                exit 1
                EOF
                    chmod +x "${{target}}/bin/python"
                    exit 0
                  fi
                  echo "Error: ensurepip failed" >&2
                  exit 1
                fi
                exec /usr/bin/env python3 "$@"
                """
            ),
            encoding="utf-8",
        )
        fake_py.chmod(0o755)

        env["COLAB_UV_BIN"] = "none"
        env["COLAB_PYTHON_BIN"] = str(fake_py)
        env["COLAB_APT_GET_BIN"] = str(fake_apt)
        env["COLAB_GET_PIP_URL"] = get_pip_file.as_uri()

        proc = subprocess.run(
            ["/bin/bash", str(NINFER_DIR / "deploy-unified-remote.sh")],
            env=env,
            text=True,
            capture_output=True,
            timeout=15,
        )
        log_txt = (content_root / "logs" / "deploy-unified.log").read_text(encoding="utf-8")
        self.assertEqual(proc.returncode, 0, log_txt)
        self.assertEqual(marker_out.read_text(encoding="utf-8"), "started")
        pip_calls = pip_log.read_text(encoding="utf-8")
        self.assertIn("vllm==0.34.0", pip_calls)
        self.assertIn("vllm-omni==0.34.0", pip_calls)

    def test_sd_cpp_multicomponent_llm_render_and_supervise_cmd(self):
        """验证 sd.cpp 多组件（diffusion_model + llm + llm_vision + embeddings_connectors + vae）渲染与 compat_proxy 端口切分。"""
        out_dir = self.root / "sd_multi"
        out_dir.mkdir(parents=True, exist_ok=True)
        spec = {
            "schema_version": 2,
            "gpu_id": "l4",
            "engine": "sd.cpp",
            "modality": "image",
            "model_id": "minimax_h3_image_pruned_w4a8",
            "compat_proxy": True,
            "upstream_port": 18081,
            "assets": [
                {"role": "diffusion_model", "name": "minimax_h3_image_pruned_w4a8.safetensors", "size": 1000},
                {"role": "llm", "name": "qwen3vl_32b_minimax_h3_int8_convrot.safetensors", "size": 2000},
                {"role": "llm_vision", "name": "qwen3vl_vision.safetensors", "size": 300},
                {"role": "embeddings_connectors", "name": "mmh3_connector.safetensors", "size": 100},
                {"role": "vae", "name": "minimax_h3_image_vae_fp16.safetensors", "size": 500},
            ],
            "engine_args": {
                "offload_to_cpu": True,
                "clip_on_cpu": True,
                "vae_tiling": True,
                "diffusion_fa": True,
            },
        }
        spec_path = out_dir / "deploy-spec.json"
        spec_path.write_text(json.dumps(spec), encoding="utf-8")
        proc = subprocess.run(
            [sys.executable, str(NINFER_DIR / "render_unified_config.py"), str(spec_path), str(out_dir)],
            env={**os.environ, "API_TOKEN": "tok-sd-123"},
            text=True,
            capture_output=True,
            timeout=10,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        sd_cfg = json.loads((out_dir / "sd-server.json").read_text(encoding="utf-8"))
        self.assertEqual(sd_cfg["port"], 18081)
        self.assertEqual(sd_cfg["diffusion_model_path"], "/content/models/minimax_h3_image_pruned_w4a8.safetensors")
        self.assertEqual(sd_cfg["llm_path"], "/content/models/qwen3vl_32b_minimax_h3_int8_convrot.safetensors")
        self.assertEqual(sd_cfg["llm_vision_path"], "/content/models/qwen3vl_vision.safetensors")
        self.assertEqual(sd_cfg["embeddings_connectors_path"], "/content/models/mmh3_connector.safetensors")
        self.assertEqual(sd_cfg["vae_path"], "/content/models/minimax_h3_image_vae_fp16.safetensors")

        (out_dir / "compat_proxy.py").write_text("# stub\n", encoding="utf-8")
        import supervise as sup_mod

        cmd, _ = sup_mod.resolve_serve_command(str(out_dir))
        self.assertIn("--diffusion-model", cmd)
        self.assertIn("--llm", cmd)
        self.assertIn("/content/models/qwen3vl_32b_minimax_h3_int8_convrot.safetensors", cmd)
        self.assertIn("--llm_vision", cmd)
        self.assertIn("--embeddings-connectors", cmd)
        self.assertIn("--vae", cmd)
        self.assertIn("--listen-port", cmd)
        self.assertIn("18081", cmd)
        self.assertIn("--offload-to-cpu", cmd)
        self.assertIn("--clip-on-cpu", cmd)
        self.assertIn("--vae-tiling", cmd)
        self.assertIn("--attn-type", cmd)
        self.assertIn("off,diffusion=flash", cmd)

        proxy_res = sup_mod.resolve_compat_proxy_command(str(out_dir))
        self.assertIsNotNone(proxy_res)
        proxy_cmd, _ = proxy_res
        self.assertIn("--listen-port", proxy_cmd)
        self.assertIn("18080", proxy_cmd)
        self.assertIn("--upstream-port", proxy_cmd)
        self.assertIn("18081", proxy_cmd)

    def test_deploy_unified_early_abort_on_persistent_health_401(self):
        """验证 deploy-unified.sh 在服务存活（restarts=0）但本地 /health 持续返 401 时快速早停并拉取远端诊断。"""
        fake_bin = self.root / "fake_bin_401"
        fake_bin.mkdir(parents=True, exist_ok=True)
        priv_dir = self.root / "priv_401"
        (priv_dir / "logs").mkdir(parents=True, exist_ok=True)
        (priv_dir / "credentials").mkdir(parents=True, exist_ok=True)
        (priv_dir / "credentials" / "ninfer.env").write_text("API_TOKEN=tok-test-401\n", encoding="utf-8")

        spec_file = priv_dir / "slot-spec.json"
        spec_file.write_text(
            json.dumps({
                "schema_version": 2,
                "gpu_id": "l4",
                "engine": "sd.cpp",
                "modality": "image",
                "model_id": "test-sd",
                "model_name": "Test SD",
                "assets": [{"role": "model", "name": "test_sd.safetensors", "size": 100}],
            }),
            encoding="utf-8",
        )
        deploy_id_file = self.root / "deploy_id.txt"

        fake_colab = fake_bin / "colab"
        fake_colab.write_text(
            textwrap.dedent(
                f"""\
                #!/bin/bash
                sub="${{1:-}}"
                shift || true
                case "$sub" in
                  sessions)
                    echo "[l4-ninfer] m-s-fake | Hardware: L4"
                    exit 0
                    ;;
                  upload)
                    echo "[colab] uploaded $*"
                    exit 0
                    ;;
                  ssh)
                    cmd="$*"
                    if [[ "$cmd" == *"pgrep -f '[p]ython3 /content/supervise"* ]]; then
                      exit 1
                    fi
                    if [[ "$cmd" == *"started deploy-"* ]]; then
                      did="$(printf '%s' "$cmd" | sed -n "s/.*started \\(deploy-[0-9-]*\\).*/\\1/p" | head -n 1)"
                      printf '%s' "$did" > {str(deploy_id_file)!r}
                      echo "started $did"
                      exit 0
                    fi
                    if [[ "$cmd" == *"__HEALTH_CODE__"* ]]; then
                      did="$(cat {str(deploy_id_file)!r} 2>/dev/null || echo deploy-0-0)"
                      printf '__STATE__=SUPERVISING:%s\\n__ALIVE__=1\\n__HEALTH__=0\\n__HEALTH_CODE__=401\\n__SERVE_RESTARTS__=0\\n__PROXY_RESTARTS__=0\\n__TAIL_START__\\n03:00:00 serve True frpc True restarts=0\\n' "$did"
                      exit 0
                    fi
                    if [[ "$cmd" == *"REMOTE /content/logs/serve.log"* ]]; then
                      echo "=== REMOTE /content/logs/serve.log ==="
                      echo "mock sd-server 401 diag"
                      exit 0
                    fi
                    exit 0
                    ;;
                  *)
                    exit 0
                    ;;
                esac
                """
            ),
            encoding="utf-8",
        )
        fake_colab.chmod(0o755)

        log_file = priv_dir / "logs" / "deploy-401.log"
        env = os.environ.copy()
        env["PATH"] = f"{fake_bin}:{env.get('PATH', '')}"
        env["COLAB_PRIVATE_DIR"] = str(priv_dir)
        env["NINFER_SESSION"] = "l4-ninfer"
        env["NINFER_GPU_ID"] = "l4"
        env["NINFER_DEPLOY_SPEC"] = str(spec_file)
        env["NINFER_DEPLOY_LOG"] = str(log_file)
        env["DEPLOY_POLL_INTERVAL"] = "0"
        env["DEPLOY_HEALTH_HTTP_ERROR_STREAK_LIMIT"] = "2"
        env["DEPLOY_TIMEOUT_SECONDS"] = "60"
        env["COLAB_DISABLE_COMPAT_PROXY"] = "1"

        proc = subprocess.run(
            ["/bin/bash", str(NINFER_DIR / "deploy-unified.sh")],
            env=env,
            text=True,
            capture_output=True,
            timeout=20,
        )
        log_txt = log_file.read_text(encoding="utf-8") if log_file.is_file() else ""
        self.assertNotEqual(proc.returncode, 0, log_txt)
        self.assertIn("连续 2 次返回 HTTP 401", log_txt)
        self.assertIn("mock sd-server 401 diag", log_txt)

    def test_render_sd_cpp_rejects_incomplete_diffusion_model(self):
        """验证 render_unified_config.py 拒绝仅有 diffusion_model 缺编码器/VAE 的残缺规格。"""
        out_dir = self.root / "sd_incomplete_render"
        out_dir.mkdir(parents=True, exist_ok=True)
        bad_spec = {
            "schema_version": 2,
            "gpu_id": "l4",
            "engine": "sd.cpp",
            "modality": "image",
            "model_id": "bad-dit",
            "assets": [{"role": "diffusion_model", "name": "dit_only.safetensors", "size": 1000}],
        }
        sp = out_dir / "deploy-spec.json"
        sp.write_text(json.dumps(bad_spec), encoding="utf-8")
        proc = subprocess.run(
            [sys.executable, str(NINFER_DIR / "render_unified_config.py"), str(sp), str(out_dir)],
            env={**os.environ, "API_TOKEN": "tok-1"},
            text=True,
            capture_output=True,
            timeout=10,
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("缺少必需组件", proc.stderr)

    def test_deploy_unified_sd_cpp_smoke_check_blocks_fake_online(self):
        """验证 deploy-unified.sh 对 sd.cpp 在 /health 200 后执行真推理冒烟，冒烟返回 500 必须拦截假上线。"""
        fake_bin = self.root / "fake_bin_smoke"
        fake_bin.mkdir(parents=True, exist_ok=True)
        priv_dir = self.root / "priv_smoke"
        (priv_dir / "logs").mkdir(parents=True, exist_ok=True)
        (priv_dir / "credentials").mkdir(parents=True, exist_ok=True)
        (priv_dir / "credentials" / "ninfer.env").write_text("API_TOKEN=tok-smoke-1\n", encoding="utf-8")

        spec_file = priv_dir / "slot-spec.json"
        spec_file.write_text(
            json.dumps({
                "schema_version": 2,
                "gpu_id": "l4",
                "engine": "sd.cpp",
                "modality": "image",
                "model_id": "test-sd-smoke",
                "model_name": "Test SD Smoke",
                "assets": [{"role": "model", "name": "sdxl_turbo.safetensors", "size": 100}],
            }),
            encoding="utf-8",
        )
        deploy_id_file = self.root / "deploy_id_smoke.txt"

        fake_colab = fake_bin / "colab"
        fake_colab.write_text(
            textwrap.dedent(
                f"""\
                #!/bin/bash
                sub="${{1:-}}"
                shift || true
                case "$sub" in
                  sessions) echo "[l4-ninfer] m-s-fake | Hardware: L4"; exit 0 ;;
                  upload) echo "[colab] uploaded $*"; exit 0 ;;
                  ssh)
                    cmd="$*"
                    if [[ "$cmd" == *"pgrep -f '[p]ython3 /content/supervise"* ]]; then exit 1; fi
                    if [[ "$cmd" == *"started deploy-"* ]]; then
                      did="$(printf '%s' "$cmd" | sed -n "s/.*started \\(deploy-[0-9-]*\\).*/\\1/p" | head -n 1)"
                      printf '%s' "$did" > {str(deploy_id_file)!r}
                      echo "started $did"
                      exit 0
                    fi
                    if [[ "$cmd" == *"__HEALTH_CODE__"* ]]; then
                      did="$(cat {str(deploy_id_file)!r} 2>/dev/null || echo deploy-0-0)"
                      printf '__STATE__=SUPERVISING:%s\\n__ALIVE__=1\\n__HEALTH__=1\\n__HEALTH_CODE__=200\\n__SERVE_RESTARTS__=0\\n__PROXY_RESTARTS__=0\\n__TAIL_START__\\n03:00:00 serve True compat_proxy True restarts=0\\n' "$did"
                      exit 0
                    fi
                    if [[ "$cmd" == *"base64 -d | python3 -"* ]]; then
                      echo "SMOKE_FAIL code=500 detail=missing text encoder"
                      exit 1
                    fi
                    if [[ "$cmd" == *"REMOTE /content/logs/serve.log"* ]]; then
                      echo "=== REMOTE /content/logs/serve.log ==="
                      echo "failed to build model runners: missing text encoder"
                      exit 0
                    fi
                    exit 0
                    ;;
                  *) exit 0 ;;
                esac
                """
            ),
            encoding="utf-8",
        )
        fake_colab.chmod(0o755)

        log_file = priv_dir / "logs" / "deploy-smoke.log"
        env = os.environ.copy()
        env["PATH"] = f"{fake_bin}:{env.get('PATH', '')}"
        env["COLAB_PRIVATE_DIR"] = str(priv_dir)
        env["NINFER_SESSION"] = "l4-ninfer"
        env["NINFER_GPU_ID"] = "l4"
        env["NINFER_DEPLOY_SPEC"] = str(spec_file)
        env["NINFER_DEPLOY_LOG"] = str(log_file)
        env["DEPLOY_POLL_INTERVAL"] = "0"
        env["DEPLOY_TIMEOUT_SECONDS"] = "60"
        env["DEPLOY_SD_SMOKE_CHECK"] = "1"

        proc = subprocess.run(
            ["/bin/bash", str(NINFER_DIR / "deploy-unified.sh")],
            env=env,
            text=True,
            capture_output=True,
            timeout=20,
        )
        log_txt = log_file.read_text(encoding="utf-8") if log_file.is_file() else ""
        self.assertNotEqual(proc.returncode, 0, log_txt)
        self.assertIn("真推理冒烟失败", log_txt)
        self.assertIn("SMOKE_FAIL code=500", log_txt)
        self.assertIn("failed to build model runners", log_txt)

    def test_deploy_unified_sd_cpp_inline_smoke_script_ast_and_live_execution(self):
        """提取 deploy-unified.sh 中真实内联 sd.cpp 冒烟脚本做 AST 语法真检 + 回环 HTTP 真执行与脱敏校验。"""
        import ast
        import http.server
        import re
        import threading

        sh_text = (NINFER_DIR / "deploy-unified.sh").read_text(encoding="utf-8")
        m = re.search(r"smoke_py=\"\$\(cat <<'PY'\n([\s\S]*?)\nPY\n\)\"", sh_text)
        self.assertIsNotNone(m, "未找到 deploy-unified.sh 内联 smoke_py 脚本")
        smoke_src = m.group(1)

        # 1) 必须 100% 通过 Python AST 语法解析（防止单引号转义 SyntaxError 回归）
        ast.parse(smoke_src)

        state = {"responses": [(200, b'{"data":[{"b64_json":"AAAA"}]}')]}

        class FakeSdHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return

            def do_POST(self):
                length = int(self.headers.get("Content-Length") or "0")
                _ = self.rfile.read(length)
                code, body = state["responses"].pop(0)
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), FakeSdHandler)
        port = srv.server_address[1]
        th = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        th.start()
        try:
            patched_src = smoke_src.replace(
                "http://127.0.0.1:18080/v1/images/generations",
                f"http://127.0.0.1:{port}/v1/images/generations",
            ).replace("time.sleep(5)", "time.sleep(0.01)")

            # 2) 首次 503 瞬时忙 + 二次 200 必须自动重试并通过
            state["responses"] = [
                (503, b"service warming up"),
                (200, b'{"data":[{"b64_json":"AAAA"}]}'),
            ]
            p_ok = subprocess.run(
                [sys.executable, "-", "15"],
                input=patched_src,
                text=True,
                capture_output=True,
                timeout=10,
            )
            self.assertEqual(p_ok.returncode, 0, p_ok.stdout + p_ok.stderr)
            self.assertIn("SMOKE_OK code=200", p_ok.stdout)

            # 3) 确定性 500 立即失败且对 Bearer / api_key / hf_token 完整脱敏
            state["responses"] = [
                (500, b'err Bearer secretBearer999 api_key=sk_demo_123456 hf_AbCdEfGhIjKlMnOpQr'),
            ]
            p_fail = subprocess.run(
                [sys.executable, "-", "15"],
                input=patched_src,
                text=True,
                capture_output=True,
                timeout=10,
            )
            self.assertNotEqual(p_fail.returncode, 0)
            self.assertIn("SMOKE_FAIL code=500", p_fail.stdout)
            self.assertNotIn("secretBearer999", p_fail.stdout)
            self.assertNotIn("sk_demo_123456", p_fail.stdout)
            self.assertNotIn("hf_AbCdEfGhIjKlMnOpQr", p_fail.stdout)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_supervise_dynamic_host_cache_capacity_and_ninfer_cli(self):
        """验证 supervise.py 根据 MemAvailable 动态启用大内存宿主机上下文缓存且尊重 TOML 显式配置。"""
        # 1) 160 GiB 可用内存 -> 35% = 56GiB
        mi_160 = self.root / "meminfo_160"
        mi_160.write_text(f"MemTotal:       184549376 kB\nMemAvailable:   {160 * 1024 * 1024} kB\n", encoding="utf-8")
        self.assertEqual(supervise.resolve_dynamic_host_cache_capacity(str(mi_160)), "56GiB")

        # 2) 256 GiB 可用内存 -> 上限封顶 64GiB
        mi_256 = self.root / "meminfo_256"
        mi_256.write_text(f"MemAvailable:   {256 * 1024 * 1024} kB\n", encoding="utf-8")
        self.assertEqual(supervise.resolve_dynamic_host_cache_capacity(str(mi_256)), "64GiB")

        # 3) 反例：16 GiB 低内存机器（<24 GiB 安全阈值）及非 kB 单位行均返回空字符串防 OOM/误算
        mi_16 = self.root / "meminfo_16"
        mi_16.write_text(f"MemAvailable:   {16 * 1024 * 1024} kB\n", encoding="utf-8")
        self.assertEqual(supervise.resolve_dynamic_host_cache_capacity(str(mi_16)), "")

        mi_bad_unit = self.root / "meminfo_bad_unit"
        mi_bad_unit.write_text(f"MemAvailable:   {160 * 1024 * 1024} MB\n", encoding="utf-8")
        self.assertEqual(supervise.resolve_dynamic_host_cache_capacity(str(mi_bad_unit)), "")

        # 4) resolve_serve_command：仅 [context_cache] 节内显式定义 host_capacity 时才跳过动态参数
        cfg_dir = self.root / "ninfer_cfg"
        cfg_dir.mkdir()
        (cfg_dir / "deploy-spec.json").write_text(json.dumps({"engine": "ninfer"}), encoding="utf-8")
        with patch.object(supervise, "resolve_dynamic_host_cache_capacity", return_value="56GiB"):
            # 注释、其他 section 同名键、前缀相近键均不得误判为已显式设置
            for toml_body in (
                "[context_cache]\nprefix_reuse = true\n",
                '[context_cache]\nprefix_reuse = true\n# host_capacity = "8GiB"\n',
                '[engine]\nhost_capacity = "8GiB"\n[context_cache]\nprefix_reuse = true\n',
                '[context_cache]\nprefix_reuse = true\nhost_capacity_limit = "8GiB"\n',
            ):
                (cfg_dir / "ninfer.local.toml").write_text(toml_body, encoding="utf-8")
                cmd, _ = supervise.resolve_serve_command(str(cfg_dir))
                self.assertTrue(cmd[0].endswith("ninfer-serve"))
                self.assertIn("--host-cache-capacity", cmd)
                self.assertEqual(cmd[cmd.index("--host-cache-capacity") + 1], "56GiB")

            # [context_cache] 显式设置数值或 "default" 时必须尊重用户设置
            for explicit_cap in ("32GiB", "default", "0B"):
                (cfg_dir / "ninfer.local.toml").write_text(
                    f'[context_cache]\nprefix_reuse = true\nhost_capacity = "{explicit_cap}"\n',
                    encoding="utf-8",
                )
                cmd_explicit, _ = supervise.resolve_serve_command(str(cfg_dir))
                self.assertNotIn("--host-cache-capacity", cmd_explicit)


if __name__ == "__main__":
    unittest.main()
