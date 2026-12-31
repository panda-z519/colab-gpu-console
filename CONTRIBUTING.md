# 贡献指南（Contributing Guide）

欢迎为 `colab-gpu-console` 提交缺陷修复、文档完善与功能改进！

动手前请先阅读项目开发契约：
- **速查红线与校验清单**：[`AGENTS.md`](AGENTS.md)
- **完整工程契约细则**：[`docs/dev-contracts.md`](docs/dev-contracts.md)
- **系统架构与安全基线**：[`docs/architecture.md`](docs/architecture.md)、[`SECURITY.md`](SECURITY.md)

## 开发环境准备

```bash
git clone https://github.com/panda-z519/colab-gpu-console.git
cd colab-gpu-console
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

本地调试控制台请务必使用隔离环境入口（严禁触碰正式端口 `18888`/`18080` 与正式 `private/`）：

```bash
bash scripts/dev-local.sh start
```

## 提交前必检清单

1. **一键运行全量提交前校验**（包含 Shell `bash -n`、Python `py_compile`、`web/index.html` 内联 JS 语法、开发契约机器守卫与全量隔离单元测试，与 `.github/workflows/ci.yml` 对齐）：
   ```bash
   bash scripts/check.sh
   ```
   开发过程中也可先跑快速自检或单个测试文件：
   ```bash
   bash scripts/check.sh --fast
   python3 -B -m unittest tests/test_dev_contracts.py -v
   ```
2. **安全与隐私底线**：
   - 严禁硬编码个人域名、公网 IP、本地绝对路径、邮箱或真实令牌；
   - 新增外部工具下载必须锁定官方版本与 SHA-256 校验；
   - 新增或修改核心行为必须附带隔离单元测试。

## 分支与 PR 规范

- 从 `main` 切出清晰语义分支（如 `feat/<name>`、`fix/<name>`、`docs/<name>`）；
- 提交信息简明描述改动动机与影响范围；
- PR 描述中说明改动背景、测试命令与验证结果；
- **维护者协同补修与合入门禁**：建议在提交 PR 时保持勾选 GitHub 默认的 `Allow edits by maintainers`。当外部 PR 主体方向正确但存在阻断缺陷或边界遗漏时，维护者可直接向该 PR 分支叠加补修提交（完整保留原作者提交记录），在本地跑通 `bash scripts/check.sh` 并确认 GitHub Actions 全量 CI（`test-and-lint` 与 `docker-build-check`）变绿后再合入 `main`，确保 `main` 随时可发布且无已知回归；若原分支未开启维护者可编辑权限，则保留原作者提交与 `Co-authored-by` 另建分支通过同等门禁后合入。
