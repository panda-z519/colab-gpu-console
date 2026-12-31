# AGENTS.md — `colab-gpu-console` 契约地图

面向 AI 编程助手与开发者的精简速查地图（遵循「地图而非百科全书」原则）。完整协议与反例细则见 **[`docs/dev-contracts.md`](docs/dev-contracts.md)**。

> 相关文档：[`docs/dev-contracts.md`](docs/dev-contracts.md)（详版契约）｜[`docs/architecture.md`](docs/architecture.md)（系统架构）｜[`SECURITY.md`](SECURITY.md)（安全基线）｜[`CONTRIBUTING.md`](CONTRIBUTING.md)（贡献流程）

## 1. 高频开发与校验命令

```bash
# 本地隔离调试（默认 18889/18081 + ./private-dev + 禁热更新；支持 --check/--daemon/status/stop/clean）
bash scripts/dev-local.sh start

# 改码过程快速自检（Shell/Python/内联 JS 语法 + 机器契约守卫，约 <1s）
bash scripts/check.sh --fast

# 单文件精准测试（始终带 -B 避免污染 __pycache__）
python3 -B -m unittest tests/test_dev_contracts.py -v
python3 -B -m unittest tests/test_multi_account.py -v

# 提交前全量校验（对齐 .github/workflows/ci.yml 的 test-and-lint 阶段）
bash scripts/check.sh
```

## 2. 行为与权限三档边界

### Always（无需请示，直接遵守）
- **隔离优先**：本地调试只用 `scripts/dev-local.sh` 或 `docker-compose.dev.yml`；所有读写私有目录代码统一尊重 `COLAB_PRIVATE_DIR`。
- **只改统一主链路**：新特性只落 `slot_orchestrator.py` / `slot_worker.py` / `deploy-unified*.sh` / `keepalive.sh`（早期单机型遗留脚本如 `deploy-g4*.sh`、`deploy-a100*.sh`、`render_config*.py`、`colab-selfheal.sh` 仅维持历史测试兼容）。
- **验证闭环**：改完代码/脚本/前端必跑 `bash scripts/check.sh`；新增能力或修 Bug 必须附带离线隔离单测与反例用例。
- **落盘与脱敏**：凭据/配置一律在锁内按 `0600`（目录 `0700`）原子落盘；面向前端或本地日志输出必须过 `redact_secrets`。

### Ask First（涉及依赖、协议或发布面，先确认再动）
- 修改 `requirements.txt`（当前仅 3 包），或新增外部二进制下载（须锁官方版本与 SHA-256）。
- 修改默认端口（`18888`/`18080`）、`/v1/*` 网关契约、`deploy-spec` 字段格式或 `MAX_ACCOUNTS`/`MAX_MACHINES`（当前 `5`）。
- 调整 `app/updater.py` 托管路径白名单、修改 `Dockerfile`、删除遗留脚本，或执行发版与 Git 写操作。

### Never（绝对禁区，严禁触发）
- 触碰正式端口 `18888`/`18080` 或污染/提交 `private/`；硬编码个人域名、公网 IP、本地绝对路径、邮箱或真实令牌。
- 在 Colab 容器远端脚本安装、上传或运行 `rclone`（仅走本地 `prepare_drive_token.py` + 远端原生 Drive API v3 `restore_cache.py`）。
- 在 `app/` / `scripts/ninfer/*.py` 引入未批准第三方库，或在 `web/index.html` 引入构建链或外部 CDN 脚本/样式。
- `colab_state.py` 由异常/非空 `stderr`/计数不一致推断 `OFFLINE`；保活遇 `UNKNOWN` 误杀；误杀云端外部未认领 `[?]` 机器。
- 自动降级换小模型；跳过 `/content` 8 GiB 磁盘水位前置检查；将 `vLLM-Omni` 装进系统 Python 而非独立 venv。
- 绕过内置登录门禁、`/v1/*` Fail-Closed 鉴权、写接口同源 `Origin`/`Referer` 校验、路径双重解码防穿越或 Webhook 防 SSRF；未登录前泄露默认密码状态；`parse_account_id` 遇非法 ID 静默回退 `default`。
- 在 `web/index.html` 写 CSS 嵌套 `@media` 或未定义令牌（`--panel`/`--mono`）；绕过 CU 止损二次强制实时复核或保活自动续抢 TOCTOU 复核。
- 解析旧版 `slot-*.status.json` 时用多卡池 `preferred_gpu` 覆盖 `last_error` 判定 `GPU_TIER_INELIGIBLE`；清理活跃运行中槽位或破坏 `SLOT_OP_LOCK -> _CONFIG_LOCK` 锁序。

## 3. 黄金样板锚点（新增代码优先照抄既有范式）

| 要实现的能力 | 照抄仓库内现成样板 |
| --- | --- |
| `0600` 原子 JSON 落盘 | `app/account_pool.py::_write_json_0600` |
| 账号 ID 严格校验与跨账号键隔离 | `app/account_pool.py::parse_account_id`、`account_scoped_key` |
| 密钥脱敏与 Webhook 防 SSRF | `app/server.py::redact_secrets`、`validate_webhook_url` |
| SQLite WAL 历史存储与 TTL 清理 | `app/timing_history.py::upsert_run`、`prune_history` |
| 后端隔离单测夹具（不碰正式 `private/`） | `tests/test_cu_guard_and_ui.py::CuGuardAndStandaloneSlotTest.setUp` |
| 前端原生 JS 逻辑真执行单测（Node `vm`） | `tests/test_cu_guard_and_ui.py::test_frontend_standalone_slot_capsule_auto_expand_and_drag_clamp` |
| 契约机器守卫与反例自检 | `tests/test_dev_contracts.py` |

## 4. 按改动领域按需查阅详版契约

仅在涉及对应模块时读取 `docs/dev-contracts.md` 相应章节，避免无谓消耗上下文：

| 改动领域 | 查阅章节 |
| --- | --- |
| 依赖、外部工具 SHA-256 或遗留脚本边界 | [`docs/dev-contracts.md` §2](docs/dev-contracts.md#2-架构与依赖边界契约) |
| 本地隔离调试、`COLAB_PRIVATE_DIR` 或测试夹具 | [`docs/dev-contracts.md` §3](docs/dev-contracts.md#3-本地隔离开发与测试契约) |
| 多账号池、登录态清理或「1 账号 1 机」三层拦截 | [`docs/dev-contracts.md` §4](docs/dev-contracts.md#4-多账号池与1-账号-1-机契约) |
| 抢卡限流、退避、保活、续抢、CU 止损、槽位阻断自愈或 Drive 串行扫描 | [`docs/dev-contracts.md` §5](docs/dev-contracts.md#5-colab-调度保活与止损状态机契约) |
| 远端部署、零 `rclone` 缓存、模型目录或 `/v1` 多模态网关 | [`docs/dev-contracts.md` §6](docs/dev-contracts.md#6-远端部署缓存与多模态网关契约) |
| 控制台鉴权、同端口 `/v1` Fail-Closed、CSRF、SSRF 或脱敏 | [`docs/dev-contracts.md` §7](docs/dev-contracts.md#7-安全鉴权与脱敏契约) |
| `web/index.html` 样式、移动端防溢出、弹窗或渲染指纹 | [`docs/dev-contracts.md` §8](docs/dev-contracts.md#8-前端单文件-ui-与移动端兼容契约webindexhtml) |
| 在线热更新白名单、Docker 镜像或发版版本同步 | [`docs/dev-contracts.md` §9](docs/dev-contracts.md#9-在线热更新容器与发版联动契约) |
| 自动化守卫与全量测试文件映射矩阵 | [`docs/dev-contracts.md` §10](docs/dev-contracts.md#10-变更验证矩阵) |
