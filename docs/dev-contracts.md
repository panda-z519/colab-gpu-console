# `colab-gpu-console` 开发契约（Detailed Development Contracts）

本文档沉淀 `colab-gpu-console` 在架构边界、多账号隔离、Colab 调度与保活状态机、远端部署与多模态网关、安全防护、单文件前端兼容性以及热更新发版上的**硬性工程契约**。所有条款均对应真实代码实现与历史缺陷教训。

> 快速摘要版见仓库根目录 [`AGENTS.md`](../AGENTS.md)。

---

## 1. 契约文档分工与维护规则

| 文档 | 职责 | 维护原则 |
| --- | --- | --- |
| [`AGENTS.md`](../AGENTS.md) | AI 编程助手与开发者的精简速查入口（地图、Top 10 红线、校验命令） | 控制篇幅精炼，仅保留硬红线与索引，不堆砌细节 |
| `docs/dev-contracts.md`（本文） | 全项目权威开发契约细则、关键常量/锁/状态码协议与测试映射 | 任何红线新增或变更**先更新本文，再同步精简摘要到 `AGENTS.md`** |
| [`docs/architecture.md`](architecture.md) | 系统分层、访问模式与整体运行机制说明 | 面向理解系统原理，改动架构时同步 |
| [`SECURITY.md`](../SECURITY.md) | 部署安全策略、信任边界与漏洞披露流程 | 面向运维与外部用户 |
| [`CONTRIBUTING.md`](../CONTRIBUTING.md) | 环境准备、分支规范与外部 PR 协同补修/合入门禁 | 面向外部贡献者与维护者，引用契约文档而不重复全文 |
| `openspec/changes/` | 本地规格规划工作区（已 `.gitignore`，不提交公开仓），存放中大型变更与外部 PR 补修的提案、规格与任务清单 | 变更执行前先对齐提案与规格，完成后将持久规则收敛至 `docs/dev-contracts.md` 等公开文档 |

---

## 2. 架构与依赖边界契约

### 2.1 零框架与最小依赖
- **纯标准库优先**：`app/console_auth.py`、`app/gateway.py`、`app/model_catalog.py`、`app/timing_history.py`、`app/updater.py` 以及除 `colab_api_assign.py` 外的全部 `scripts/ninfer/*.py` 必须 100% 仅使用 Python 3.12 标准库与仓内模块；仅 `app/server.py`、`app/account_pool.py` 与 `scripts/ninfer/colab_api_assign.py` 允许按需导入 `requirements.txt` 批准的 3 包生态（`colab_cli` / `keyring` / `google_auth_oauthlib`），由 `tests/test_dev_contracts.py` AST 守卫强制拦截。
- **固定 `requirements.txt`**：当前仅包含 `google-colab-cli==0.8.1`、`keyring==25.7.0`、`keyrings.alt==5.0.1`。未经明确确认不得新增第三方包；若确需变更 `requirements.txt`，必须同时评估对 `app/updater.py` 依赖变更拦截逻辑与 Docker 镜像构建的影响。
- **前端零构建链**：`web/index.html` 是单一原生 HTML/CSS/JS 文件，严禁引入需要 `npm build` / bundler 的框架或外部运行时 CDN 脚本。
- **宿主机隔离环境兼容**：调用 `colab` CLI 的辅助脚本（如 `colab_api_assign.py`、`account_pool.py`）需兼容 `uv` / `pipx` 等隔离虚拟环境（按 `colab` 首行 shebang 识别对应 Python 解释器），报错时输出清晰单行原因而非截断原始 Traceback。

### 2.2 外部组件完整性校验
- 凡在容器或远端下载第三方二进制（如 `Dockerfile` 中的 `rclone`、`scripts/ninfer/deploy-unified-remote.sh` 中的 `frpc`），必须锁定官方版本号并强制执行 SHA-256 完整性校验，禁止使用无校验的 `latest` 直装脚本。

### 2.3 主链路与遗留脚本边界
- Web 控制台与多机编排主链路已统一收敛至：
  - `scripts/ninfer/slot_orchestrator.py`
  - `scripts/ninfer/slot_worker.py`
  - `scripts/ninfer/deploy-unified.sh` / `deploy-unified-remote.sh`
  - `scripts/ninfer/render_unified_config.py` / `restore_cache.py` / `supervise.py`
  - `scripts/ninfer/keepalive.sh` / `acquire-gpu.sh` / `daily-window.sh` / `colab_state.py` / `rate_limiter.py`
- 早期遗留脚本（`deploy-g4*.sh`、`deploy-a100*.sh`、`probe-a100.sh`、`cache-a100-to-drive.sh`、`render_config*.py`、`colab-selfheal.sh`）仅维持历史兼容与回归测试，新增功能不得再写入遗留脚本。

---

## 3. 本地隔离开发与测试契约

### 3.1 本地调试双保险隔离
- 本地联调控制台必须通过以下两种隔离入口之一启动，**严禁占用正式端口或读写正式 `private/`**：
  - 宿主机模式：`bash scripts/dev-local.sh start`（支持 `--daemon` / `--check` / `status` / `stop` / `clean`）
  - 容器模式：`docker compose -f docker-compose.dev.yml up --build`
- 本地测试模式硬护栏（由 `scripts/dev-local.sh` 与 `app/server.py` 共同强制执行，禁止绕过）：
  - 默认控制台端口 `18889`、网关端口 `18081`；禁止使用正式端口 `18888` / `18080`；
  - 默认隔离目录 `./private-dev`；禁止指向 `private/`、仓库根目录/代码子目录、系统目录或用户主目录；
  - 强制注入 `COLAB_DEV_TEST_MODE=1`、`COLAB_UPDATE_CHECK_DISABLED=1`、`COLAB_AUTO_UPDATE=0`，后端硬禁在线更新与发版热重启；
  - 端口被占时直接中止并报错，绝不静默杀掉陌生进程；`clean` 操作必须核验 `.colab-dev-local-marker` 哨兵文件与仓库归属后才允许删除目录。

### 3.2 `COLAB_PRIVATE_DIR` 全链路透传
- 所有读写状态、日志、锁文件、凭据与槽位配置的 Python 与 Shell 模块，必须统一通过 `COLAB_PRIVATE_DIR` 解析私有目录（未设置时才回退 `<ROOT>/private`），严禁硬编码 `private/` 路径。

### 3.3 单元测试隔离要求
- `tests/` 与 `scripts/ninfer/tests/` 中的全部测试必须完全离线、可重复、无副作用：
  - 使用 `tempfile.TemporaryDirectory()` 配合 `mock.patch` 隔离 `PRIVATE_DIR` 及相关派生路径常量；
  - 严禁触碰真实 `private/`、宿主机 `~/.config/colab-cli`、真实网络或触发真实 Colab GPU 计费；
  - 新增或修复缺陷的测试必须包含明确断言与反例/边界用例，禁止空壳测试或弱化既有断言。

---

## 4. 多账号池与「1 账号 1 机」契约

对应核心模块：`app/account_pool.py`、`app/server.py`、`scripts/ninfer/slot_worker.py`、`scripts/ninfer/colab_state.py`。

### 4.1 账号沙箱布局与权限
- 账号与机器上限硬锁：`MAX_ACCOUNTS = 5`、`MAX_MACHINES = 5`。
- 默认主账号（`id = "default"`）沿用进程既有 `HOME`（如 `/home/colab`），保持老用户登录态与会话 100% 向后兼容。
- 非默认账号（`acct-2`～`acct-5`）必须在 `<PRIVATE_DIR>/accounts/<account_id>/home/`（权限 `0700`）下拥有完全独立的 `colab-cli` 配置、keyring、`.ssh` 与 GCP 项目缓存。
- **沙箱独立 SSH 密钥与 `--identity` 显式透传**：非默认账号在沙箱 `.ssh/` 内以互斥锁 + 临时路径原子替换生成独立无口令 `id_ed25519(.pub)`（`0600`/`0644`），**严禁读取、复制或修改宿主机真实 `~/.ssh/`**；`build_account_env()` 为非默认账号导出 `COLAB_SSH_IDENTITY=<sandbox_home>/.ssh/id_ed25519`，主链路全部 `colab ssh`（`app/server.py`、`deploy-unified.sh`、`keepalive.sh`、`mount-drive.sh`）与本机端口转发 `ssh -N`（`-i` + `-o IdentitiesOnly=yes` + 安全转义 `ProxyCommand`）显式透传 `--identity`，杜绝 Linux OpenSSH 忽略 `$HOME` 导致的 `rc=255`，同时保持默认主账号行为 100% 不变。
- `<PRIVATE_DIR>/accounts/accounts.json` 权限强制 `0600`，且**仅保存非敏感元数据**（`id` / `label` / `email` / `is_default` / `created_at`），严禁写入明文 OAuth 令牌。

### 4.2 严格 `account_id` 解析与跨账号键隔离
- 解析账号 ID 必须遵守 `parse_account_id` 契约：空值归一化为 `default`；**非空但格式非法（不匹配 `^[a-z0-9][a-z0-9_-]{0,31}$`）必须返回失败报错，绝不可静默回退到 `default` 主账号**。
- 涉及按会话追踪的本地资源（保活状态/PID/日志、SSH 本地端口转发、FRP 命名、限流状态文件 `.colab-api-rate-<id>.json`），默认账号保持裸会话名向后兼容，非默认账号一律通过 `account_scoped_key` 生成 `<account_id>--<session>` 隔离键。

### 4.3 硬性「1 账号 1 台机器」三层拦截
为避免撞上 Google Colab 个人账号单号并发运行时上限（`TOO_MANY_ACTIVE_RUNTIMES`），以下三层约束必须同时生效且语义一致：
1. **配置与界面层**：多机编排中不同槽位不得绑定同一账号（互斥禁选 + 保存拦截）；若某账号云端已有运行中或未认领 `[?]` 实例（即使前端点过「暂不处理」），前端锁定开抢按钮并提示「接管/换号」。
2. **后端控制面层**：启动/开抢/分配前核验账号占用，冲突时明确返回 `HTTP 409`。
3. **工作进程与脚本层**：`acquire-gpu.sh` / `slot_worker.py` 独占抢卡前调用 `colab_state.py allocate`，遇到 `OCCUPIED` 或 API 返回配额上限关键词立即优雅停抢，**绝不空转、绝不误杀外部未纳管机器**。

### 4.4 账号删除、登出与清理竞态防护
- 删除非默认账号、单账号清除登录态、批量清理空闲账号登录态、以及清除 Google Drive 状态时：
  - 必须先校验该账号不处于任何运行态（独立槽位、传统调度、宿主机窗口、独立保活 `EPERM` 与僵尸进程过滤、全局停机互斥）；
  - 写配置与清理引用必须持有 `SLOT_OP_LOCK` 与 `_CONFIG_LOCK` 防止 TOCTOU 竞态；
  - 异常必须如实向上透出，严禁吞掉异常返回假成功。

---

## 5. Colab 调度、保活与止损状态机契约

### 5.1 `colab_state.py` 只读判定铁律
- 只读探针返回值集合：`ONLINE`、`OFFLINE`、`UNKNOWN`、`OCCUPIED`（`backend` 检查返回 `HEALTHY` / `UNHEALTHY` / `UNKNOWN`）。
- **永不从异常推断不存在**：CLI 非零退出、超时、出现任意非空 `stderr`、响应格式不可识别、或 `colab sessions` 列表与 `colab usage` 的 `Active assignments` 计数不一致时，必须返回 `UNKNOWN`。
- **区分占坑与未知错误**：`allocate` 模式发现账号云端存在其他会话或 `[?]` 未追踪分配时返回 `OCCUPIED`；原有 `session` / `inventory` 调用契约保持向后兼容，不可静默破坏调用方预期。
- `backend` 探针中，仅当远端容器内 `curl` 明确返回 `5xx` 或连接拒绝（`7:000`）时判 `UNHEALTHY`；SSH 自身失败一律返回 `UNKNOWN`。

### 5.2 抢卡限流与退避策略
- **全局滑动窗口节流**：所有并发抢卡进程必须通过 `scripts/ninfer/rate_limiter.py`（基于 `fcntl.flock` 文件锁，默认 `2 次 / 62 秒`）原子申领请求槽位后再调 Colab API，防止瞬间撞 `429`。
- **错误分类退避**：
  - 纯缺货（`NO_RUNTIMES`）走短退避（不按异常指数暴涨），多机型池内同轮切换下一个机型短间隔推进，**按完整扫完一轮机型池累计连败次数**；
  - 真正 `429` 限流、鉴权失败或网络异常才执行指数退避与熔断；
  - 命中 `OCCUPIED` 或 `TOO_MANY_ACTIVE_RUNTIMES` / `TooManyAssignments` 等配额上限时立刻停抢并写清晰停抢原因。
- **跨轮日志指标隔离**：解析抢卡日志（如 `parse_acquire_log_metrics`）遇到新一轮 `START` 时必须清空上一轮历史 `FAIL` 回执，并支持按 `since_epoch` 过滤旧轮次日志。

### 5.3 SSH 纪律与双保险保活
- **SSH 防误杀**：`deploy-unified.sh` 默认使用普通 `colab ssh`，避免 `--force` 粗暴踢掉页面「远端日志」或本机端口转发隧道；仅在命中 `429` / `too many` / `stale ssh` 僵尸连接时降级 `--force` 重试 1 次。
- **双保险保活（`scripts/ninfer/keepalive.sh`）**：
  - 必须支持 `SIGTERM` / `SIGINT` 秒级中断（长耗时子命令需走可中断封装与硬超时保护）；
  - 控制面遇 `UNKNOWN` 绝不误杀会话，仅 `OFFLINE` 退出；
  - `KEEPALIVE_MODE=dual` 下执行轻量 Torch CUDA 微计算前，须先用零显存占用方式确认空闲显存 `>= KEEPALIVE_TORCH_MIN_FREE_MB`（默认 `1536 MiB`），并在短命子进程内跑完立即退出归还显存；`KEEPALIVE_TORCH_ENABLED=false` 时全程不得 `import torch`。

### 5.4 独立保活 24h 强退自动续抢（`maybe_reapply_gone_keepalive`）
- 接管保活实例在到达 Colab 24h 上限或被回收（`GONE`）后，若已布防自动续抢（`keepalive-*.meta.json` 中 `reapply: true`），后台巡检可按绑定槽位配置自动拉起 `slot_worker.py`（遇刚下线 `409` 配额未释可有限次退避重试）。
- **全路径同步撤防与防 TOCTOU**：所有人工停止/释放单机、全局停止、CU 止损、账号登出/删除与 CLI `daily-window.sh stop` 必须立即撤防；后台巡检跨越慢探针（如拉取云端列表）前后必须再次核验布防标记与显式停机状态，杜绝人工停机后误抢或复活已撤防状态。

### 5.5 CU 算力止损守卫（`maybe_enforce_cu_guard`）
- 支持 `maxConsumedCu`（本轮最大消耗上限）与 `minRemainingCu`（账号最低剩余保底）独立或叠加生效；前置门禁 `evaluate_preflight_gate` 在余额 `<= minRemainingCu` 时直接拦截开抢。
- **二次强制实时复核**：巡检疑似命中止损线时，**严禁仅凭缓存余额停机**，必须触发一次强制实时 `get_colab_usage` 复核确认后方可执行释放（覆盖传统调度、多槽位与独立保活机）。
- **基线规则**：余额增加（充值）自动刷新起点基线；运行期间扩容新增槽位不得把当前轮已消耗 CU 基线清零。

### 5.6 Google Drive `rclone.conf` 防并发抢写
- `rclone` 每次执行可能自动刷新 OAuth `access_token` 并覆写 `rclone.conf`。`app/model_catalog.py` 中对同一份 `rclone.conf` 的 `rclone lsjson` 与 `rclone about` **必须严格串行执行**，严禁并发运行引发文件损坏或偶发扫描告警；对非鉴权失效的瞬时网络抖动允许短退避重试 1 次。

### 5.7 两级阶段耗时追踪、SQLite 持久化与 TTL 防膨胀契约（`app/timing_history.py`）
- **隔离落盘与并发零阻塞**：历史库固定位于 `${COLAB_PRIVATE_DIR}/acquire-history.db`（`WAL`、`busy_timeout=5000`、`0600` 权限），每轮全程单行 `UPSERT`；发生锁超时或 I/O 异常时仅记脱敏告警并降级跳过，严禁阻塞或中断抢卡、部署、保活或 `/api/status` 轮询主链路。
- **跨轮日志防串读与终态保真**：未进入部署阶段（`deploy_started_at <= 0`）或新轮部署尚未写出 `>= threshold` 新行时绝不读取同槽位上一轮旧日志，时间戳优先解析 `STAGE_MARK` Unix epoch 避免跨时区偏差；在线回收必须先保留 `online_since` 完成历史封口再清零，失去活进程的僵尸活跃记录由启动与低频巡检自动封口为 `interrupted`。
- **TTL / 条数清理与活跃保护**：`console_config.json` 的 `historyRetention` 默认 `30` 天 / `1000` 条，自动与手动清理仅删除终态记录并强制保护 `running`/`online` 活跃记录不被误删，手动清理支持 `dry_run` 预演统计；所有 `/api/history/*` 端点统一受控制台鉴权、写接口同源校验、参数白名单与全量脱敏保护。

### 5.8 槽位 Fail-Fast 阻断与过期自愈契约（`slot-*.status.json`）
- **精确阻断卡型归因与旧版兼容优先级**：
  - `scripts/ninfer/slot_worker.py` 在命中 `GPU_TIER_INELIGIBLE` 写入 `state="blocked"` 时，必须持久化记录精确触发卡型 `blocker_gpu`（如 `h100`、`a100_std`），并在重置、停机或清理阻断时同步清零。
  - 控制面解析历史 `slot-*.status.json` 时，**严禁将多卡池首选卡 `preferred_gpu`（即 `gpu_pool[0]`）排在 `last_error` 正则提取之前**；提取优先级必须为：`blocker_gpu` → `last_error` 中 `allocating <accel>`（兼容 `a100` 同时匹配 `a100`/`a100_std`）→ 仅非多卡池（`len(gpu_pool) <= 1`）回退 `preferred_gpu` → 多卡池兜底比较 `cur_pool != prev_pool`。
- **账号重检与全路径生命周期清理**：
  - `run_account_readiness_probe` 仅校验账号级 L1–L6 与纯 CPU 连通性，通过（无 `blocker_code`）后同步清理该账号已退出槽位的全部历史 `blocked` 状态（含 `VERIFICATION_REQUIRED`、`NO_GCP_PROJECT`、`API_NOT_ENABLED`、`BILLING_PENDING`、`AUTH_EXPIRED` 以及 `GPU_TIER_INELIGIBLE`，明确将「重检/验机」作为用户升级订阅套餐后的显式手动解锁入口；代码注释与单测须显式声明该语义）。
  - 所有配置写盘入口（`POST /api/config`、`/api/action` 的 `start`/`save_and_restart`/`start_slot`/`start_slots`/`restart_slot`）在 `save_config` 与 `_cleanup_orphan_slot_files` 后，必须同步清理相对新配置已过期的非运行态 `blocked` 槽位文件；`start_independent_slot` 在携带 `slot_override` 时必须先合并临时配置视图再调用 `build_account_readiness`。
  - 清除登录态（`setup_colab_logout`）、删除账号（`delete_colab_account_safe`）、重新 OAuth 绑定（`setup_colab_finish`）与清空手动 GCP 项目时，须同步清理目标账号下已退出槽位的历史阻断；无 `machines` 的旧单机配置中，`sid >= 2` 的非运行态残留阻断必须判定为过期。
- **并发锁序、跨账号隔离与原子写盘**：
  - 清理逻辑必须跳过存活工作进程（`get_slot_worker_pid(sid) > 0`），严守 `SLOT_OP_LOCK -> _CONFIG_LOCK` 锁序且仅清理目标账号或过期槽位。
  - `stop_independent_slot` 与批量清理共用统一原子重置辅助函数：使用同目录 `st_path.with_name(f"{st_path.name}.tmp")` 以 `0600` 权限写入、`fsync` 后 `os.replace`，写失败时清理残留 `.tmp` 文件。

### 5.9 Token 用量、前缀缓存命中与双源防重契约（`app/token_usage.py` + `app/gateway.py` + `compat_proxy.py`）
- **纯标准库与隐私零原文底线**：`app/token_usage.py` 100% 仅用 Python 3.12 标准库，复用 `${COLAB_PRIVATE_DIR}/acquire-history.db`（`WAL`、`0600`）新增 `usage_events`、`usage_rollups` 与 `usage_remote_sync` 表；严格仅落盘数值统计与路由元数据，**严禁记录任何提示词、回答正文或密钥**，库锁冲突/只读异常降级跳过绝不阻塞推理转发。
- **零缓冲旁路嗅探与透明注入**：`UsageStreamTap` 在流式透传循环内按行增量解析（单行缓冲上限 `1 MiB`，跳过媒体 `b64_json` 行）；OpenAI 流式 `stream_options.include_usage` 默认透明注入并在提取后剥离额外空 `choices` 尾块（可配置关闭）；Anthropic `/v1/messages` 输入总量按 `input_tokens + cache_read_input_tokens + cache_creation_input_tokens` 归一。
- **双源防重与重启防回退**：本地网关转发时附加 `X-Colab-Gateway-Tracked: 1`，远端 `compat_proxy.py` 剥离该头并跳过远端计数；VPS+FRP 公网流量由远端计数并随 `keepalive.sh` 心跳 `usage_b64=` 回传，本地按 `(sync_key, boot_id)` 计算单调差值入账（`boot_id` 变更重置基线为 `0` 防负数）；远端 `/_compat/usage-stats` 仅限回环访问（非回环 `403`）；所有 `/api/usage/*` 端点受控制台鉴权、写接口同源校验与防 CSV 公式注入脱敏保护。

---

## 6. 远端部署、缓存与多模态网关契约

### 6.1 零 `rclone` 入 Colab 与短效凭据即焚
- Colab 容器内严禁安装、上传或运行 `rclone`（会触发平台快速回收），`deploy-unified-remote.sh` 启动时需主动清理任何旧版 `.rclone.conf` 残留。
- 本地由 `prepare_drive_token.py` 从本地 `rclone.conf` 提取短期 `access_token` 与 `DRIVE_MODELS_DIR`（默认 `LLM_Models`，严禁路径穿越字符）文件索引，上传至远端后立即原子移入 `0700` 目录并设 `0600` 权限。
- 远端临时 `HF_TOKEN`（`.hf-token`）与 Drive 清单（`.drive-api.json`）均纳入 `EXIT` trap，无论部署成功或失败必须在退出前彻底销毁。

### 6.2 磁盘水位前置拦截与独立虚拟环境
- **8 GiB 安全余量 Fail-Fast**：远端拉取任何模型权重前，必须执行 `restore_cache.py --check-disk` 核验 `/content` 可用字节数 `>= 缺失资产总大小 + 8 GiB`；空间不足立即标记 `FAILED:<deploy_id>:insufficient-disk` 止损退出。
- **`vLLM-Omni` 独立 venv 契约**：必须安装到独立虚拟环境（优先 `uv venv --seed`，兼容 Colab 容器缺 `ensurepip`/`python3.x-venv` 场景并具备多级回退），复用前必须做 `import vllm, vllm_omni` 自检，发现半残环境自动清理重建，绝不污染系统 Python。
- **守护进程崩溃早停**：`supervise.py` 守护推理服务与 `frpc` 并累加 `/content/logs/serve.restarts`；部署轮询检测到连续重启达到阈值（默认 6 次）时提前止损，自动通过 `dump_remote_diag` 拉回脱敏后的 `serve.log` / `frpc.log` / `deploy-unified.log` 尾巴。

### 6.3 模型目录与显存匹配契约（`app/model_catalog.py`）
- **严格只跑首选模型，绝不静默降级换小模型**；显存不足或引擎不兼容的 GPU 机型必须标注原因并禁止勾选/启动。
- **权威体积核验**：非内置模型的字节大小必须由后端 Drive 索引或 Hugging Face 文件树权威元数据核验，禁止直接信任前端提交的大小绕过显存校验。
- **模态与陷阱仓识别**：统一维护 4 种核心模态（`text` / `vision` / `image` / `video`）与 5 种引擎（`ninfer` / `ninfer-all` / `llama.cpp` / `sd.cpp` / `vllm-omni`）；纯 LoRA 补丁仓、散装缺件仓须识别并置灰提示；保持 `deploy-spec` v1 与 v2 多模态字段向后兼容。

### 6.4 统一多模态路由网关契约（`app/gateway.py`）
- 默认对外单一入口 `:18080`，槽位内部回环端口从 `18100 + slot_id` 分配。
- **硬上限保护**：
  - 文本请求体上限 `16 MiB`（`MAX_REQUEST_BODY_BYTES`），图片/视频媒体请求体上限 `64 MiB`（`MAX_MEDIA_REQUEST_BODY_BYTES`）；
  - 最大并发请求 `64`（`MAX_CONCURRENT_REQUESTS`），文本流式超时 `300s`，媒体生成超时默认 `600s`（支持 `COLAB_GATEWAY_MEDIA_TIMEOUT_SEC` 覆盖）。
- **多模态与异步视频路由**：
  - 同时支持 `application/json` 与 `multipart/form-data`（解析 `model` 字段做槽位路由，支持同名模型轮询负载均衡）；
  - 异步视频接口（`POST /v1/videos`、`GET /v1/videos/{id}`、`GET /v1/videos/{id}/content`、`DELETE /v1/videos/{id}`）维护有状态 TTL/LRU 映射（上限 `2000` 条、TTL `7200s`），且必须严格校验 `video_id` 合法性（`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`、禁 `..`）；
  - 所有代理转发必须剥离 `HOP_BY_HOP_HEADERS` 并对路径执行双重 `unquote` 防路径穿越与 CRLF 注入，且所有媒体端点强制与文本端点一致的 `API_TOKEN` 鉴权。

---

## 7. 安全、鉴权与脱敏契约

### 7.1 控制台内置登录门禁与同端口 `/v1/*` 反代安全
- **默认回环监听与内置登录门禁（`app/console_auth.py` + `web/login.html`）**：`docker-compose.yml` 默认仅映射 `127.0.0.1`；服务端启动默认初始化 `${COLAB_PRIVATE_DIR}/credentials/console_auth.json`（`0600`）开启内置账号密码登录门禁（默认凭据 `admin` / `colab-admin`，支持在配置文件中直接填明文 `password` 自动迁移为 `scrypt` 加盐哈希并清除明文，或通过设置页「安全与密钥」二次验密修改）；未登录前严禁泄露默认密码状态或账号是否存在；连续失败 5 次按客户端 IP 触发 15 分钟锁定（`429 Retry-After`）；会话摘要持久化于 `console_sessions.json`（`0600`），Cookie 强制 `HttpOnly; SameSite=Lax`（HTTPS / 可信反代 TLS 自动附加 `Secure`）；同时兼容脚本 PAT（`cgc_pat_*` 仅存哈希）与既有 `COLAB_CONSOLE_AUTH_TOKEN`。
- **同端口 `/v1/*` Fail-Closed**：当启用了内置登录门禁或 `COLAB_CONSOLE_AUTH_TOKEN` 且未配置任何有效 `API_TOKEN` 时，`app/server.py` 的 `/v1/*` 反代必须 Fail-Closed 返回 `401`，严禁匿名放行；同时受 `_V1_PROXY_SEM`（上限 `32`）并发限流保护。
- **反代头信任边界**：`COLAB_TRUST_PROXY_HEADERS` 默认关闭，仅在确认控制台位于受信任反向代理之后才开启；未开启时严禁信任 `X-Forwarded-For` / `X-Forwarded-Proto`。
- **后台「安全与密钥」API 密钥获取与热轮换**：`GET /api/auth/api-keys` 默认仅返回掩码与来源，按需 `?reveal=1`（`Cache-Control: no-store`）返回明文；前端全部密码框与密钥展示框统一使用框内无边框小眼睛图标（`eye` ↔ `eye-off`）显隐，禁止文字显隐按钮；文件托管 `API_TOKEN` 轮换后 `0600` 原子写回并热同步运行中网关，环境变量托管密钥保持只读拒绝网页轮换。

### 7.2 写接口防跨站、防 SSRF 与原子落盘
- **写接口校验**：所有状态变更 POST 接口校验 `Content-Type: application/json`、请求体大小不超过 `MAX_POST_BYTES`（`65536` 字节），并在携带 `Origin` / `Referer` 时强制同源校验。
- **Webhook 防 SSRF**：`validate_webhook_url` 仅允许 `http://` / `https://`，拒绝回环、私有网段、链路本地、保留与未指定 IP（含 IPv4-mapped IPv6），且请求发送端必须使用 `_NoRedirectHandler` 禁止 3xx 重定向跟随。
- **敏感文件原子写盘**：`console_config.json`、`accounts.json`、凭据文件等一律在锁内（如 `_CONFIG_LOCK` / `_ACCOUNTS_LOCK`）通过同目录临时文件 `os.open(..., 0o600)` + `fsync` + `replace` 原子替换。
- **统一密钥脱敏**：所有面向前端响应或本地落盘的日志/命令输出/远端诊断必须通过 `redact_secrets`（覆盖 `Bearer <token>`、`hf_<token>` 以及 `api_key`/`token`/`authorization`/`secret`/`password` 键值）。

---

## 8. 前端单文件 UI 与移动端兼容契约（`web/index.html`）

### 8.1 CSS 兼容性与设计令牌守卫
- **严禁 CSS 嵌套 `@media` 与花括号失衡**：旧版 iOS Safari 与移动端 WebView 遇到嵌套 `@media` 会丢弃后续整段样式。所有媒体查询必须是顶层规则（已有单测 `tests/test_console_server.py` 强制拦截）。
- **统一弹窗结构与设计令牌**：新增或修改弹窗必须使用项目标准 `.modal-dialog` / `.modal-header` 结构及已定义令牌（如 `--surface`、`--surface-subtle`、`--font-mono`），严禁引入未定义变量（如 `--panel`、`--panel-2`、`--mono`，已有单测 `tests/test_cu_guard_and_ui.py` 守卫）。
- **键盘 `Esc` 层级关闭**：按 `z-index` 仅关闭当前最顶层弹窗，不得一次误关底层弹窗。

### 8.2 移动端与窄屏防溢出纪律
- 在 `320px` / `360px` / `375px` / `390px` 窄屏视口下不得产生水平溢出或操作按钮遮挡：
  - CSS Grid 列定义统一使用 `minmax(0, 1fr)`，搭配 `min-width: 0` 防止长邮箱/长模型名撑爆整页；
  - 弹窗不使用内联 `max-width` 锁死宽度，避免破坏 `681–768px` 及窄屏的全宽底部 Sheet 表现；
  - 悬浮灵动岛在移动端需预留足够底部留白并支持拖拽边界夹紧，不得遮挡末行日志或操作按钮。

### 8.3 状态展示一致与渲染指纹纪律
- 任何通过签名/指纹去重避免高频重绘的列表（如云端实例列表的 `instancesRenderSig`），必须将**所有影响渲染结果的字段**（包括部署阶段 `pos`、保活状态、账号标识、按钮禁用态等）全部纳入签名，防止状态切换后 UI 卡在旧帧。
- 模型处于部署阶段（`pos = 2~4`）且保活尚未就绪时，首页自检、总控条、日志栏、灵动岛与实例列表统一展示蓝色进行态（如「部署中」/「部署护航中」），禁止误报「未保活」红黄告警；真正上线（`pos = 5`）后保活掉线仍须强预警。
- 前端所有 `<script>` 块必须通过 `node --check` 静态语法检查；核心状态推导与交互逻辑鼓励在 `tests/test_cu_guard_and_ui.py` 等单测中以 Node `vm` 沙盒做真执行回归校验。

---

## 9. 在线热更新、容器与发版联动契约

### 9.1 `app/updater.py` 托管路径白名单
- 在线热更新**只允许覆盖白名单内的代码与文档路径**，绝不触碰 `private/` 与容器卷：
  - 受管目录前缀：`MANAGED_DIR_PREFIXES = ("app/", "web/", "scripts/", "docs/")`
  - 受管根目录文件：`MANAGED_ROOT_FILES`（如 `colab.sh`、`README.md`、`CHANGELOG.md`、`SECURITY.md`、`CONTRIBUTING.md`、`CODE_OF_CONDUCT.md`、`LICENSE`、`requirements.txt`、`Dockerfile`、`docker-compose.yml`）
  - 可执行权限清单：`EXECUTABLE_REL_PATHS`（如 `colab.sh`、`scripts/ninfer/colab_api_assign.py`）
- **新增顶层文件/目录或可执行脚本时的联动义务**：须评估是否应加入 `MANAGED_ROOT_FILES` / `MANAGED_DIR_PREFIXES` / `EXECUTABLE_REL_PATHS` 以及 `Dockerfile` 的 `COPY` / `chmod +x` 列表（纯开发期文档如 `AGENTS.md` 无需进入生产镜像运行环境，但若希望热更新同步则需显式评审后再加入）。
- 更新下载仅允许 `ALLOWED_DOWNLOAD_HOSTS`（HTTPS 443），跨主机重定向必须剥离 `Authorization` 头；归档解压强制检查体积（32 MiB 压缩 / 64 MiB 解压）、成员数（600）、拒绝符号链接与路径穿越，并通过 `py_compile` / `bash -n` 预检后才允许备份替换与 `os.execv` 原地热重启（失败自动回滚）。

### 9.2 发版同步清单
发布新版本前必须核对以下位置保持一致：
1. `app/server.py` 中的 `APP_VERSION` 与 `web/index.html` 中的 `v<APP_VERSION>` 版本展示（两者均已有自动化单测守卫）；
2. `CHANGELOG.md` 对应版本条目（含日期、改动分类、破坏性变更与升级说明）；
3. 若涉及架构、安全边界或新增契约，同步更新 `docs/architecture.md`、`SECURITY.md`、`docs/dev-contracts.md` 与 `AGENTS.md`；
4. 确认 `bash scripts/check.sh` 与 `.github/workflows/ci.yml`（含 `docker build`）均可通过。

---

## 10. 变更验证矩阵

项目提供一键校验脚本 [`scripts/check.sh`](../scripts/check.sh)（与 `.github/workflows/ci.yml` 对齐）：
- 改码中快速自检（语法 + 机器契约守卫）：`bash scripts/check.sh --fast`
- 提交前全量校验（语法 + 全量隔离单测）：`bash scripts/check.sh`
- 单独运行某文件测试：`python3 -B -m unittest tests/<test_file>.py -v`

提交前按改动范围执行对应单测，合入前跑全量校验：

| 测试文件 | 覆盖的核心契约范围 |
| --- | --- |
| `tests/test_dev_contracts.py` | 机器契约守卫（AST 标准库导入边界、`requirements.txt` 锁版本、远端零 `rclone`、`COLAB_PRIVATE_DIR`、SHA-256、零外链 CDN、版本号同步、无凭据/路径泄露、契约文档链接与指令预算 + 反例自检） |
| `tests/test_console_auth.py` | 内置安全登录门禁（`0600` 原子凭据与明文自动转 `scrypt`、防枚举、IP 防爆破限流、反代边界、`HttpOnly/Secure` 会话持久化、改账号/改密码、推理 `API_TOKEN` 显隐与热轮换、脚本 PAT、`/v1/*` Fail-Closed、脱敏与 Node `vm` 前端小眼睛校验） |
| `tests/test_console_server.py` | 主控台路由、鉴权、`/v1/*` Fail-Closed 反代、脱敏、日志解析、保活续抢、CSS 嵌套 `@media` 守卫 |
| `tests/test_multi_account.py` | 多账号沙箱隔离、1 账号 1 机拦截、`OCCUPIED` 停抢、账号登出/删除与凭据清理 |
| `tests/test_save_readiness_and_multi_account_ui.py` | 配置保存、账号准入与槽位 Fail-Fast 阻断过期自愈（`blocker_gpu`、旧版 `last_error` 解析、重检/清登/停槽清理）及多账号 UI 回归 |
| `tests/test_hf_modality_catalog.py` | Drive 索引串行防抢写、HF 模态分类、陷阱仓识别、显存匹配与 `deploy-spec` v1/v2 兼容 |
| `tests/test_media_gateway.py` | 多模态路由网关、`multipart/form-data`、异步视频任务路由、路径防穿越与媒体端鉴权 |
| `tests/test_cu_guard_and_ui.py` | CU 止损前置拦截与二次复核、独立保活槽位识别、前端 Node 沙盒逻辑、弹窗设计令牌守卫 |
| `tests/test_timing_history.py` | SQLite WAL 阶段耗时持久化、多进程并发写、跨轮日志防串读、僵尸封口、TTL/条数清理与活跃保护、`/api/history/*` 鉴权/CSRF 与前端沙盒 |
| `tests/test_token_usage.py` | Token 与前缀缓存多协议归一化、OpenAI 流式透明注入与剥离、会话亲和/降载归因、双源去重与 `boot_id` 重启防回退、`/api/usage/*` 鉴权/CSRF/脱敏导出与只读降级 |
| `tests/test_local_isolation.py` | `scripts/dev-local.sh` 端口/目录/哨兵/进程护栏、`COLAB_DEV_TEST_MODE=1` 禁热更新 |
| `tests/test_updater.py` | GitHub Releases 检查、ETag、白名单解压、依赖变更检测、回滚与热重启 |
| `tests/test_github_star.py` | 开源项目极简无弹窗 Star（ETag 计数缓存、`0600` 零令牌落盘、本机 `GITHUB_TOKEN`/`gh` CLI 无感直赞、无凭据直跳、鉴权/CSRF 与 Node 前端沙盒） |
| `scripts/ninfer/tests/test_cache.py` | Drive 原生缓存恢复、磁盘水位与回传逻辑 |
| `scripts/ninfer/tests/test_management.py` | `colab_state.py` 只读探针、`OCCUPIED`/`UNKNOWN` 判定、调度与保活脚本管理 |
| `scripts/ninfer/tests/test_media_deploy.py` | `sd.cpp` / `vLLM-Omni` 配置渲染、独立 venv 创建回退与远端部署脚本 |
| `scripts/ninfer/tests/test_oneclick.py` | 一键启动、限流器与命令行辅助入口 |
