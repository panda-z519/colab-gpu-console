# 更新日志（Changelog）

## [6.10.3] - 2027-01-01

### 手机端悬浮圆点表盘、胶囊日志单行省略与非默认账号 SSH 身份透传修复

- **手机端悬浮灵动岛收起态改为 56×56px 进度环圆点表盘（`web/index.html`）**：
  - `<= 768px` 收起态由全宽水平长条改为右下角 `56×56px` 正圆表盘（`border-radius: 50%`，桌面端 `> 768px` 零污染保持原底部居中胶囊），回收多余底部渐隐幕与容器留白。
  - 新增 `formatOrbDialClock`、`resolveOrbMobileDialState`、`syncOrbMobileDialDisplay` 并接入每秒实时时钟与倒计时刷新，圆内直观展示显卡型号 / 多机计数（`G4`、`2/3`、`A100`）、在线时长 / 部署阶段（`02:18`、`3/5`）、24h 或配额进度环与自动展开倒计时；部署态带旋转弧（尊重 `prefers-reduced-motion`），异常态右上角展示无裁切 `!` 徽章（`overflow: visible`）。
  - 适配手机端收起态拖拽最小宽度下限（`56px`），支持拖拽贴靠屏幕右缘并准确边界夹紧。
- **胶囊内实时保活日志强制单行 + `...` 省略（`web/index.html`）**：
  - 保留最近 2~3 条记录（`<= 520px` 2 条，宽屏/桌面 3 条），为 `.orb-ka-drawer` 补齐 `min-width: 0`，将 `.orb-ka-line` / `.orb-ka-sess` / `.orb-ka-msg` / `.orb-ka-empty` 统一收敛为单行省略（`white-space: nowrap; overflow: hidden; text-overflow: ellipsis;`），渲染时压平内嵌 `\r\n` 换行符并在每行保留完整 `title` 提示。
- **多账号沙箱 SSH 显式透传 `--identity` 修复 `rc=255`（`app/account_pool.py`、`app/server.py`、`scripts/ninfer/deploy-unified.sh`、`scripts/ninfer/keepalive.sh`、`scripts/ninfer/mount-drive.sh`，#14）**：
  - 非默认账号沙箱环境显式透传对应独立 SSH 私钥 `--identity`，消除多账号并发场景下 SSH 连接身份串用导致的 `rc=255` 断连问题。
- **离线契约与单测覆盖（`tests/test_mobile_ios_ui.py`、`tests/test_cu_guard_and_ui.py`、`tests/test_multi_account.py`）**：
  - 补齐手机端圆点表盘静态守卫、Node `vm` 真执行状态映射/倒计时/`56px` 右缘拖拽夹紧/单行日志省略单测与多账号 SSH 透传回归用例。

### 升级说明

- **零依赖变更，支持一键页面在线热更新**：在控制台点击顶栏版本号或「设置 → 检查更新 → 一键在线热更新」即可无感升级至 `v6.10.3`（全程保留在线 GPU 与独立保活）。

## [6.10.2] - 2027-01-01

### 远端用量同步闭环修复与手机端页面排版全面精修

- **消除 VPS + FRP 远端用量同步盲区与并发竞态（`app/server.py`）**：
  - 新增 `_sync_all_keepalive_usage_snapshots()` 扫描 `PRIVATE_DIR/keepalive-*.status` 最新 `ALIVE` 心跳并接入 `/api/usage/summary`、`/api/usage/events`、`/api/usage/export` 与后台 15 秒守护循环，彻底解耦「必须停留在首页轮询 `/api/status` 才入库」的盲区。
  - 引入可重入锁 `_REMOTE_USAGE_APPLY_LOCK` 串行化单笔入账与缓存更新，仅在 `apply_remote_usage_snapshot()` 返回 `ok: True` 后写入去重与文件 `(st_ino, st_mtime_ns, st_size)` 签名缓存，杜绝数据库临时锁繁忙永久吞心跳与并发读未提交；文件签名短接前置至账号解析前避免重复读 `accounts.json`，并跳过已删除非默认账号无活跃 PID 的残留状态文件。
- **修复跨版本升级游标陷阱与反伪造上界加固（`app/token_usage.py`）**：
  - 针对从 `v6.10.0` 及以前版本平滑升级（同 `boot_id` 旧库缺少 `last_event_seq`）的场景，自动以旧库累计 `requests` 作为历史水位下界，仅逐条入账新增 `source="remote_sync"` 明细并支持按模型独立后缀对齐，避免因历史事件混入校验而整批退化为粗粒度 `remote_delta`；首跳突发溢出残余时序权重同步按残余请求规模钳制防放大。
  - 将一致性上界校验扩展至完整 9 项 `_COUNTER_INT_KEYS`（含 `cache_read_tokens`、`cache_creation_tokens`、`reasoning_tokens`、`errors`、`cache_hit_requests`、`fallback_retries`），并将后缀截取严格收窄至旧游标升级路径，常规同版本异常/伪造快照一律整批回退权威计数器。
- **手机端页面 UI 排版与交互层级精修（`web/index.html`）**：
  - 修复 GPU 运行时顶栏 `⋯` 更多菜单被悬浮灵动岛（`z-index: 60`）遮挡导致底部「安全与密钥」「退出登录」不可点问题：菜单展开时将 `.sticky-dock` 提升至 `z-index: 72` 并为手机端菜单增加视口可滚动高度（含 `100vh`/`100dvh` 双回退），同时与灵动岛、配置抽屉、指挥条「更多」互斥关闭。
  - 修复 AI 用量与缓存观测台手机端「请求日志」与「模型对比表」卡片多子节点错裂与空状态行右偏，统一 `.tuw-td-val` 右侧列容器、修正 `total_tokens` 兜底显示、覆盖 `.tuw-select` `190px` 宽限使「全部机器 / 全部协议」等宽两列与排序框 100% 铺满，并收紧手机端顶栏与日志筛选胶囊为单行横滑。
  - 修复首页在线态指挥条「停止全部并释放」与「更多 ▾」上下叠罗汉，改为单行主次并排并兼容 `641–768px` 平板与 `375px` 双主按钮态；修复设置弹窗 5-Tab 栏（含「安全与密钥」）在手机端 3+2 参差折行与激活态圆角边框被 Flex 压缩裁切，改为单行居中横滑；修复日志 Tab 筛选胶囊折行落单。
- **离线回归测试全覆盖（`tests/test_token_usage.py`、`tests/test_mobile_ios_ui.py`）**：
  - 补齐旧游标升级、失败不污染缓存 + 真实 HTTP 端点自动落库、同版本伪造 `cache_read_tokens` 反例、多模型交替截断、已删账号跳过、移动端 CSS 强属性守卫与 Node `vm` 沙盒 `stickyDock.is-menu-open` 全路径清理单测。

### 升级说明

- **零依赖变更，支持一键页面在线热更新**：在控制台点击顶栏版本号或「设置 → 检查更新 → 一键在线热更新」即可无感升级至 `v6.10.2`（全程保留在线 GPU 与独立保活）。

## [6.10.1] - 2027-01-01

### VPS + FRP 公网路径首字延迟、解码吞吐与双峰值全链路补齐

- **远端兼容代理单请求耗时与吞吐精准采样（`scripts/ninfer/compat_proxy.py`）**：
  - `_UsageStreamSniffer` 按与本地统一网关一致的流式首字标记精准记录每笔流式请求的 `ttft_ms`（首字延迟）、`duration_ms`（总耗时）与 `decode_tps`（解码吞吐，优先使用 `timings.predicted_per_second`，否则按有效解码窗口计算）。
  - `RemoteUsageTracker` 新增 64 条有界紧凑环形队列 `recent_events`（带单调序号 `seq` 与纯数值指标，仅通过本机 `127.0.0.1` 回环 `/_compat/usage-stats` 暴露，零 prompt/content 留存、零第三方外发）及按模型/全局的 TTFT 命中/未命中与解码吞吐峰值累计桶。
- **自有心跳通道扩容与预算截断（`scripts/ninfer/keepalive.sh`、`app/server.py`）**：
  - 保活内核心跳与 SSH 降级心跳读取上限同步扩至 `64 KiB`，携带紧凑 `recent_events`（按 `9600 B` JSON 预算从最新事件反向截断，保证 base64 编码永不破坏 JSON），并同步扩展 `server.py` `usage_b64` 正则与解码上限。
- **SQLite 逐条明细入库与突发零双算（`app/token_usage.py`、`tests/test_token_usage.py`）**：
  - `apply_remote_usage_snapshot()` 先算权威累计差值作为一致性上界，再按单调 `seq` 逐条写入 `source="remote_sync"` 的真实单请求明细，完整点亮 VPS + FRP 路径下的首字延迟（均值 / P50 / P95）、缓存命中加速与省时、平均解码吞吐、单请求峰值 tok/s、扫描线集群并发峰值 tok/s 与请求日志耗时瀑布；
  - 超高突发超过队列容量时严格扣除已入账明细的计数与时序累加值后仅写 1 条残余 `remote_delta`（不伪造并发重叠窗口、不跨天串染峰值）；补齐端到端并发 SSE 与突发溢出回归单测。

### 升级说明

- **零依赖变更，支持一键页面在线热更新**：在控制台点击顶栏版本号或「设置 → 检查更新 → 一键在线热更新」即可无感升级至 `v6.10.1`（全程保留在线 GPU 与独立保活；若远端实例已同步最新 `compat_proxy.py`，热更新后重连保活即可自动带回首字延迟与双峰值指标）。

## [6.10.0] - 2027-01-01

### 新功能与安全加固

- **内置管理员登录门禁，可替代外部反代登录认证（`app/console_auth.py`、`app/server.py`、`web/login.html`）**：
  - 新增纯标准库认证模块 `app/console_auth.py` 与零外链独立登录页 `web/login.html`，默认自动初始化 `${COLAB_PRIVATE_DIR}/credentials/console_auth.json`（`0600` 原子落盘，默认账号 `admin`、默认密码 `colab-admin`），并在首次初始化时于启动日志打印安全提醒。
  - 支持在配置文件中直接修改账号或写入临时明文密码（服务自动实时迁移为 `scrypt` 随机盐哈希并清除明文；非法明文不降级为默认密码并自动清盘）；支持环境变量 `COLAB_CONSOLE_AUTH_USER` / `COLAB_CONSOLE_AUTH_PASS` / `COLAB_CONSOLE_AUTH_DISABLED`。
  - 完整安全防护：`HttpOnly; SameSite=Lax`（HTTPS / 可信反代自动加 `Secure`）会话 Cookie、持久化会话表（`0600`）、同源 CSRF 校验、IP 滑动窗口防爆破限流（15 分钟内连续失败 5 次锁定 15 分钟并返回 `429 Retry-After`，反代下按最右可信 `X-Real-IP` / `X-Forwarded-For` 解析防伪造）、防账号枚举提示；登录页提供静态折叠「首次登录 / 忘记密码？」指引，登录前绝不泄露默认密码状态，使用默认密码登录后弹出强化引导卡片提示立即修改。
  - 同端口 `/v1/*` 推理网关在登录门禁启用且未配置 `API_TOKEN` 时强制 Fail-Closed 拦截，并扩展 `redact_secrets` 覆盖 `cgc_pat_*`、`sk-colab-*`、`scrypt$`/`pbkdf2_sha256$` 哈希及引号敏感键值（防 ReDoS）。
- **后台「安全与密钥」设置页与脚本令牌管理（`web/index.html`、`app/server.py`）**：
  - 系统设置弹窗新增第 5 个标签页「安全与密钥」，统一提供管理员账号修改、登录密码修改（需校验当前密码、内置防爆破限流、强密码一键生成与 4 段强度评估、修改后自动撤销其他设备会话）、推理网关 `API_TOKEN` 获取/复制/热轮换（原位保留 `.env` 注释与 `export ` 前缀并热同步运行中网关；环境变量托管时只读保护）、控制台脚本个人访问令牌（`cgc_pat_*`，仅存 SHA-256 哈希、创建时一次性展示与随时吊销）、全部设备下线以及顶栏退出登录按钮。
  - 所有密码与密钥输入框统一采用无边框内联 SVG 眼睛图标切换显隐，全面适配 `320px`/`375px` 移动端窄屏防挤压溢出；新增 `tests/test_console_auth.py` 16 组后端单测、安全反例与前端真执行测试，同步更新 `scripts/check.sh`、`scripts/dev-local.sh`、`docker-compose.yml` 与契约文档。

### 升级说明

- **零依赖变更，支持一键在线热更新**：现有部署可直接通过控制台「检查更新 → 一键在线热更新」升级至 `v6.10.0`（或使用 `bash scripts/deploy-update.sh` 固化镜像，不释放运行中 GPU）。
- **存量用户首次升级登录后务必改密**：升级重启后首次访问控制台将自动跳转至内置登录页 `/login`，请使用默认账号 `admin` 与默认密码 `colab-admin` 登录（登录页内「首次登录 / 忘记密码？」亦有说明），进入后请按提示立即修改密码；亦可先编辑 `private/credentials/console_auth.json` 再重启。
- **使用反代替代 Cloudflare Access 提醒**：若通过 Nginx / Caddy / Cloudflare Tunnel 暴露公网，建议在配置中开启 `COLAB_TRUST_PROXY_HEADERS=1` 并由反代覆写 `X-Real-IP` 与 `X-Forwarded-Proto: https`，确认新登录页工作正常后再移除旧的外部登录认证。

## [6.9.4] - 2027-01-01

### 高并发与低延迟全链路优化（零遥测）

- **代理层 HTTP/1.1 长连接复用与协议安全加固（`scripts/ninfer/compat_proxy.py`）**：
  - 客户端接入支持 HTTP/1.1 Keep-Alive（空闲 60s 静默回收）、双向 `TCP_NODELAY`、监听队列与默认并发上限扩容至 `128`（支持 `COLAB_COMPAT_PROXY_MAX_CONCURRENCY` 覆写 `4..512`），SSE 读取块扩大至 `16 KiB`。
  - 新增线程安全 LIFO 本地**上游连接池** `_UpstreamConnectionPool`（默认容量 `32`、空闲 TTL `55s`）：出池前通过 `select.select` 空闲健康探针驱逐 FIN/RST 死连接，内置 `_closed` 关闭屏障与左端过期清理防泄漏，严格校验 `resp.isclosed()` / `resp.length` / `will_close` 兼容 Python 3.9–3.13；非幂等 `POST` 绝不对 `TimeoutError`/`socket.timeout` 或推理中途断连触发二次重发。
  - 全路由未消费请求体强制 `Connection: close` 防 HTTP Desync，按 RFC 9112 §6.3 拦截 `CL+TE`、双不等 `Content-Length` 与非单值 `chunked` TE；修复 `HEAD` 透传响应 `Content-Length` 原样保留、定长提前 EOF 强制断连且死连接不回池，支持多行 `Connection` 头解析。
- **FRP 预建连接池、`ninfer` 高并发默认配置与宿主机前缀缓存动态扩容（`scripts/ninfer/render_unified_config.py`、`app/model_catalog.py`、`scripts/ninfer/supervise.py`）**：
  - `frpc.toml` 默认保持 `transport.tcpMux = true`（与标准 `frps` 默认握手一致）并开启 `transport.poolCount = 16`（支持 `FRP_POOL_COUNT` / `FRP_TCP_MUX` 环境变量覆写并做控制字符拦截）。
  - `ninfer` 引擎默认配置升级：`max_concurrency = 16`（上限 `32`，`ninfer-all` 保持 `8`）、`max_pending_requests = 64`、`pending_timeout = "90s"`、`swa_kv_dtype = "fp8"`、`prefill_chunk = 2048`、`memory_headroom = "512MiB"`、`kv_dtype` 新增 `nvfp4`/`k8v4`（`ninfer-all` 严格拦截）、`proposal_head = "full"`、`draft_tokens = 7`；`host_cache_capacity` 前后端正则统一为 `auto|default|0B|<size>`，`"default"` 与 `"0B"` 显式写入 `[context_cache]`。
  - `supervise.py` 新增按宿主机 `MemAvailable`（`>= 24 GiB` 且严格校验 `kB` 单位）自动计算并追加 `--host-cache-capacity`（35%，上限 `64 GiB`），仅在 `[context_cache]` 未显式声明 `host_capacity` 时生效。
- **前端高级面板同步与全量回归单测（`web/index.html`、`tests/test_context_compat.py`、`scripts/ninfer/tests/test_media_deploy.py`）**：
  - 模型高级面板补齐 `16/24/32` 与动态自定义并发档位及 `nvfp4`/`k8v4` 选项（`ninfer-all` 自动隐藏禁用并拦截保存），保存时完整保留全部扩展 `engine_args`；补齐 Python 3.9/3.11 双版本与 Node `vm` 真执行回归测试。

### 升级说明

- **零依赖变更，支持一键页面在线热更新**：运行中实例可直接在控制台点击「检查更新 → 一键在线热更新」无感升级至 `v6.9.4`（全程保留在线 GPU 与独立保活）。

## [6.9.3] - 2026-12-31

### 新功能与发布体验升级

- **更新生命周期全链路可视化与独立维护页（`app/updater.py`、`app/server.py`、`web/index.html`、`web/maintenance.html`）**：
  - 新增 `private/.deploying.json`（`0600` 原子落盘，可选同步 `0644` 宿主机反代镜像文件，写/读前统一凭据脱敏）并在 `/healthz` 与 `/api/status` 脱敏暴露 `updating` 与 `maintenance` 状态；瞬时 `OSError` 不误删维护标记，内容损坏或超 TTL 自动清理防永久假更新。
  - 前端指挥条、顶栏与悬浮灵动岛全面支持 `building`（镜像构建中）、`restarting`（服务切换重连中）、`resuming_keepalive`（恢复保活中）及 45s 重启保活宽限态；显式挂载 `window.watchServerRestartAfterUpdate` / `window.probeStaticMaintenanceState` / `window.stopUpdatePolling`，修复同版本 `docker_deploy` 极速切换自动刷新，同时确保无更新标记的真离线准确红灯告警。
  - 新增零外链静态维护页 `web/maintenance.html` 供 Nginx 反代 502/503/504 兜底，就绪跳回完整保留原路径、查询参数与 `#hash`。
- **宿主机 Docker 无损固化发布与重启保活串行自愈（`scripts/deploy-update.sh`、`app/server.py`）**：
  - 新增 `scripts/deploy-update.sh`：构建全程通过后台心跳续期 `.deploying.json` 防冷构建超 TTL；解绑运行中 `slot_worker.py` 前核验容器内活跃 `slot-*.pid` 并将在线槽位以 `0600`（自动对齐容器 `colab` UID 1000 属主，不锁死目录）交接为 `keepalive-<ka_key>.meta.json`，解绑后将对应 `slot-*.status.json` 收敛为 `handed_off` 杜绝跨发布误复活。
  - 后端启动合并为带模块锁的单一守护线程 `_run_startup_keepalive_recovery()`，严格先重载旧保活再补拉独立保活与续接调度，杜绝并发双起 `keepalive.sh`；保活详情与人读日志剥离内部 `usage_b64=` 长串。
- **契约守卫与回归测试加固（`scripts/check.sh`、`tests/test_dev_contracts.py`、`tests/test_updater.py`、`tests/test_token_usage.py`）**：
  - `scripts/check.sh` 纳入 `scripts/deploy-update.sh` 与 `web/maintenance.html` 语法校验；`tests/test_dev_contracts.py` 新增 `symtable` 全作用域未定义名称守卫与反例自检；`tests/test_updater.py` 补齐 10 组全链路与边界回归用例。

### 升级说明

- **零依赖变更，支持一键在线热更新或宿主机固化发布**：运行中实例可通过控制台一键热更新至 `v6.9.3`，或在宿主机执行 `bash scripts/deploy-update.sh` 完成镜像无损固化升级（全程保留运行中云端 GPU 与防回收保活）。

## [6.9.2] - 2026-12-31

### 问题修复与静态防回归守卫

- **修复独立接管态「排队抢卡」耗时误显示数十小时的双向异常（`app/server.py`、`web/index.html`）**：
  - 后端 `read_cluster_slots` 在无活跃 `daily-window` 调度进程（`pid == 0`）的独立接管态下，不再借用历史已收盘 `daily-window.meta` 中陈旧的 `ACQUIRE_STARTED_AT`；同时支持按同会话名 + 同开机轮次窗口（`±3600s`）安全恢复 `slot-1.status.json` 的真实排队抢卡、载入部署、模型 ID 与上线时间戳。
  - 前端 `resolveSlotStageTimings` 修复 `duration_s === 0` 且无 `acquired_at` 时直接回退 `nowSec - acqStart` 持续递增的缺陷：仅当槽位处于真实抢卡态（`acquiring` / `paused` / `starting`）或部署态（`deploying`）时才按 `nowSec` 实时走表，彻底杜绝已在线机器出现数十小时假排队耗时。
- **修复「本轮」AI 用量观测台 `round_cu` 静默失效缺陷（`app/server.py`）**：
  - 修复 `_resolve_usage_round_context` 误调用不存在函数 `parse_meta()`（应为 `read_runtime_meta(running=running_flag)`）导致 `NameError` 被外层 `except` 静默吞掉、本轮算力消耗恒为 `None` 的问题。
- **新增全仓 Python AST 未定义变量契约守卫（`tests/test_dev_contracts.py`）**：
  - 静态扫描 `app/*.py` 与 `scripts/ninfer/*.py` 全量函数作用域中的未定义标识符引用，并附带反例自检与 `tests/test_timing_history.py` 前后端真执行回归用例，从源头拦截 `NameError` 带病上线。

### 升级说明

- **零依赖变更，支持一键在线热更新**：运行中实例可直接通过控制台「检查更新 → 一键在线热更新」无感升级至 `v6.9.2`（保留运行中 GPU 与独立保活）。

## [6.9.1] - 2026-12-31

### 问题修复与热更新加固

- **修复 VPS+FRP 远端 AI 用量无法入账与页面热更新断链（`app/server.py`、`scripts/ninfer/keepalive.sh`、`scripts/ninfer/slot_worker.py`）**：
  - 根治 `v6.9.0` 中 `parse_keepalive_info` 误引用未定义变量 `session_name`（应为 `active_sess`）导致的 `NameError`，恢复 VPS+FRP 模式下心跳 `usage_b64=` 差值增量入账。
  - 取消 `keepalive.sh` 对 `/_compat/usage-stats` 失败的静默吞错，显式输出 `usage_st=http404` / `err` / `wait` / `empty` / `readonly`，并将响应读取上限统一扩至 `32 KiB`。
  - 新增热重启后旧版 `keepalive.sh` 自动无损重载机制：按脚本首位置参数精确匹配 PID、仅按已注册非默认账号拆分 `--` 隔离键（杜绝主账号含 `--` 会话名误创孤儿沙箱）、与 `slot_worker.py` 共享按会话 `fcntl.flock` 跨进程锁防双跑、继承 `slot-<sid>.plan.json` 冻结保活参数、放宽 `SIGTERM` 优雅清理窗口至 `5.5s` 并加入 `is_stopping()` 停机守卫（全程不释放 GPU 且保留自动续抢布防）。
  - 新增远端 `/content/compat_proxy.py` 原子热升级与手动同步端点 `POST /api/usage/sync-remote`（受鉴权与同源 CSRF 保护）：`local_forward` 模式自动早退，`vllm-omni` 等非代理引擎首轮跳过不报降级，替换前强制备份旧版且校验响应 JSON 与 `boot_id` 通过后才删除 `.bak`（超时或异常自动回滚，绝不重启推理引擎）。
- **修复 VPS 反代热更新假成功、502/503/504 轮询中止与缓存残留（`web/index.html`）**：
  - 抽离 `evaluateUpdateRestartProbe`、`isUpdateTransientError` 与 `buildCacheBustedReloadUrl`：将 Nginx/Caddy/Cloudflare 在 `os.execv` 过渡期返回的 `502/503/504` 视作有效重启断连（不再中止进度轮询），消除断连后仍返回旧版本却假报更新成功的误判，追加防缓存 `_upd` 参数刷新并在加载后无损清理且保留 `window.history.state`，为轮询补充 `inFlight` 护栏与 4s `AbortController` 超时。
  - 新增 `App.htmlVersion` 前后端版本失配提醒（热更新 900ms 刷新窗口内不覆写提示）；观测台接入一键「同步远端代理」并按 `TuwState.alertMode` 同步按钮文案与共享互斥锁；移动端「账号与设置」分组补齐「AI 用量与缓存观测台」与「抢占与部署耗时历史」直达入口并居中对齐空态按钮组。

### 升级说明与质量保障

- **零依赖变更，支持一键在线热更新**：运行中 VPS/本机实例可直接通过控制台「检查更新 → 一键在线热更新」升级至 `v6.9.1`（不释放运行中 GPU）；升完后若 VPS+FRP 在线旧机尚未回传 AI 用量，系统将自动重载旧保活并无感热升远端 `compat_proxy.py`，也可在观测台点击「同步远端代理」立即触发。
- 补齐 `tests/test_updater.py`（独立 `UpdaterFrontendSandboxTests` Node `vm` 真执行）、`tests/test_token_usage.py` 与 `tests/test_mobile_ios_ui.py` 全量隔离单测与反例回归用例，通过全量 `scripts/check.sh`（392 项隔离单测）。

## [6.9.0] - 2026-12-31

### 新功能与体验升级

- **全链路 Token 用量、前缀缓存命中与双峰值吞吐观测（`app/token_usage.py`、`app/gateway.py`、`scripts/ninfer/compat_proxy.py`、`scripts/ninfer/keepalive.sh`）**：
  - 新增纯标准库持久化与分析模块 `app/token_usage.py`：归一化解析 Anthropic `/v1/messages`、OpenAI `/v1/chat/completions`、OpenAI `/v1/responses` 与 `llama.cpp` `timings` 指标；复用 `${COLAB_PRIVATE_DIR}/acquire-history.db`（SQLite WAL、`0600`）扩展 `usage_events`、`usage_rollups`（含 `max_decode_tps` 旧库幂等迁移）与 `usage_remote_sync`，严格仅存数值与路由元数据，**零提示词正文与密钥落盘**。
  - 补齐小时/日双粒度趋势、P50/P95 首字延迟分位、缓存累计省时/免重算估算、近 26 周活跃日历热力图、低命中模型提醒，以及**双峰值 `token/s` 统计**（单请求峰值 `peak_decode_tps` + 半开区间扫描线集群并发峰值 `peak_cluster_tps` 与并发路数）。
  - 打通本地统一网关零缓冲旁路嗅探、OpenAI 流式 `stream_options.include_usage` 透明注入与尾块剥离（支持配置开关）、`X-Colab-Gateway-Tracked: 1` 去重头，以及远端公网直连计数与保活心跳 `usage_b64=` 差值增量补录（`/_compat/usage-stats` 仅限回环访问）。
  - 新增受控制台鉴权、同源 CSRF 与防 CSV 注入脱敏保护的 `GET /api/usage/summary`、`GET /api/usage/events`、`GET /api/usage/export` 与 `POST /api/usage/prune` 接口。
- **New API + Helicone 风格独立全屏 3-Tab AI 用量观测台（`web/index.html`）**：
  - 顶栏与手机更多菜单新增「用量」入口唤起全视口 `#tokenUsageWorkbenchModal`（纯原生零外链 SVG 图表，浅/暗双主题与移动端全适配）：**总览看板**（一体式 5 栏 KPI 含双峰值、单调三次样条双轴趋势主图、150px 细环交互 Donut 与 26 周 1:1 热力图）、**模型与机器**（模型对比含单次峰值、槽位卡片、协议分布）、**请求日志**（搜索/筛选/排序、不透明冻结表头、点击行滑出 TTFT vs Decode 瀑布详情抽屉）。
- **主控台顶栏、更多菜单与指挥条精简收口（`web/index.html`）**：
  - 清理重复的「展开灵动岛」孤立按钮，将灵动岛开关与状态胶囊（已展开/活跃/待命）统一收纳进「⋯」更多菜单；提炼 `closeTopMoreMenu()` 统一收口所有弹窗、`Esc` 键与 `aria-expanded` 状态。
  - 补齐 `769px~1080px` 桌面分屏 Star/仓库迁移入菜单防双杀、`769px~880px` 极限分屏图标化收敛与 `<=1040px` 指挥条纵向换行去竖线，并修复待命卸载灵动岛的焦点回退边界缺陷。

### 问题修复（含 PR #2）

- **槽位 Fail-Fast 阻断精确归因与全路径过期自愈（`app/server.py`、`scripts/ninfer/slot_worker.py`）**：
  - 命中 `GPU_TIER_INELIGIBLE` 阻断时持久化精确卡型 `blocker_gpu`，修正旧版 `slot-*.status.json` 解析优先级（优先 `blocker_gpu` → `last_error` 正则 → 非多卡池才回退 `preferred_gpu`）。
  - 在账号重检通过、配置保存更新、清登/删号/重绑 OAuth 与停槽等路径自动原子清理已过期非运行态阻断文件（严格跳过存活工作进程并遵守 `SLOT_OP_LOCK -> _CONFIG_LOCK` 锁序）。

### 升级说明与质量保障

- **零依赖变更，支持一键在线热更新**：运行中实例可直接通过控制台「检查更新 → 一键在线热更新」平滑升至 `v6.9.0`（不释放运行中 GPU）；若使用 VPS+FRP 公网直连不经本地网关，对旧机重部署一次即可同步容器内 `compat_proxy.py` 与 `keepalive.sh` 用量增量回传。
- 新增 `tests/test_token_usage.py` 与 `tests/test_save_readiness_and_multi_account_ui.py` 全量隔离单测与前端反回归守卫，并修复 `tests/test_local_isolation.py` 漏 patch `LOG_DIR` 的单测日志污染。

## [6.8.3] - 2026-12-31

### 协议兼容修复与网关加固

- **双协议严格白名单规约，根治 `tool_result` `document` 400（`scripts/ninfer/compat_proxy.py`）**：
  - **Claude (`/v1/messages*`)**：`tools[]` 仅保留有效自定义工具并同步校正 `tool_choice` 与迁移 `cache_control`；`system[]` 仅放行 `text`；`messages[]` 与 `tool_result.content` 仅放行合法白名单块并规范 base64 图片（仅 `user` 角色允许图片），将 `document`、`search_result`、服务端工具/结果块及未来未知/畸形块安全降级为脱敏 `text` 块，白名单内零复制且严格幂等。
  - **OpenAI (`/v1/chat/completions*`、`/v1/responses*`)**：`tools[]` 仅保留 `function` 工具并按协议校验 `tool_choice`；对 `file` / `input_file`（支持 RFC 2397 非 base64 `data:` URI、纯文本无损解码、图片转标准图像块、PDF 等二进制零复制估长省略）、`input_audio`、`refusal` 及未知块统一规约。
  - **安全与诊断加固**：`redact_sensitive` 改用线性正则消除 ReDoS 回溯；收敛元数据脱敏/截断并净化 `data:` URI MIME；400 非超限透传输出零正文、零密钥、零 base64 的结构骨架诊断日志。
- **本地统一网关单一真相源复用（`app/gateway.py`）**：
  - 复用 `scripts/ninfer/compat_proxy.py` 在 `do_POST` 单次解析并幂等规约（纯净请求原字节零改写透传），通过控制台「一键在线热更新」升级后，经本地统一网关转发的请求即可无感生效（零依赖变更，不释放运行中 GPU；若直连 Colab FRP 不经本地网关，对旧机重部署一次即可同步容器内 `compat_proxy.py`）。
  - 修复 `_estimate_json_text_chars` 区分纯文本附件与二进制 base64，并补齐 `/v1/responses` 会话亲和路由提示。

### 质量与测试

- `tests/test_context_compat.py` 补齐三协议严格白名单校验、幂等与零原地修改验证、ReDoS 线性压测、边界反例回归与本地网关单/双跳真实 HTTP 接缝测试。

## [6.8.2] - 2026-12-30

### UI 精简与防挤压优化

- **桌面顶栏信息密度精简与版本更新提醒防挤压（`web/index.html`）**：
  - **版本更新胶囊防撑爆**：发现新版本时顶栏版本胶囊改为紧凑绿底 `● 新 vX.Y.Z`（不再展开为超长 `v6.8.1 → v6.9.0`），完整升级说明保留在悬停提示与下方更新横幅中，杜绝更新提醒撑爆顶栏。
  - **状态区异常驱动去重**：桌面顶栏常态仅保留单枚紧凑算力胶囊（`1575 CU` / 多账号 `1/2 · 1575 CU`）；与下方卡片重复的健康态 `Drive`、长 `路由` 药丸与静态 `✓ 已同步` 不再占顶栏，仅在异常、保存中或未保存时自动浮现提醒。
  - **操作组层次收敛与分屏适配**：桌面端 `灵动岛` 与 `历史` 收紧为 `30px` 图标按钮（灵动岛活跃角标精准绑定 `hasAutoOrbActivity()` 且辅助技术直读动态文案），右侧以细竖线隔开紧凑 `Star | 计数` 胶囊；桌面端按钮统一 `height: 30px`（严格限定 `@media (min-width: 769px)` 不泄漏手机端），并在 `@media (min-width: 769px) and (max-width: 960px)` 窄分屏下收敛次要元素确保极限叠加态零溢出。

## [6.8.1] - 2026-12-30

### 维护与热更新同步

- **补丁版本号递增至 `v6.8.1`**：确保此前已升级至撤回前旧版 `v6.8.0` 的运行中实例可通过控制台「检查更新 → 立即在线更新」一键原地热更新覆盖至极简无弹窗 Star 正式版（零依赖变更，不释放运行中 GPU）。

## [6.8.0] - 2026-12-30

### 新功能与体验增强

- **开源项目极简无弹窗 Star 入口（实时 Star 计数胶囊 + 本机凭据一键静默点亮 + 零拦截直跳仓库）**：
  - 新增纯 Python 标准库模块 `app/github_star.py`：通过 `GET /repos/{owner}/{repo}` + `ETag` 零配额缓存实时展示公开 Star 总数；后台轻量探测本机 `GITHUB_TOKEN` 或已登录 `gh` CLI（`gh auth status`）。
  - **极简零打扰交互（`web/index.html`）**：桌面顶栏新增双段紧凑胶囊（`☆ Star | 数量`），更多菜单与移动端偏好区同步提供入口，全程**无验证码、无繁琐授权弹窗**——本机已有 GitHub 凭据时点击 1 下直接后台静默调用 `PUT /user/starred/{owner}/{repo}`（带 `Content-Length: 0`）点亮金色 `★ 已赞`；无本机凭据时直接在同步点击栈打开 GitHub 仓库页，点完切回页面自动刷新最新 Star 总数。
  - **安全与零令牌落盘（`app/server.py`）**：接入受控制台鉴权与同源 CSRF 保护的 `GET /api/github/star/status` 与 `POST /api/github/star/instant`，`redact_secrets` 扩展覆盖 `ghp_`/`ghu_`/`gho_`/`github_pat_` 脱敏；本地 `github-star.json` 仅按 `0600` 原子写入非敏感状态，绝不保存任何 Token。

### 质量与测试

- 新增 `tests/test_github_star.py`（10 项离线隔离单测，覆盖 `ETag` 304 缓存与短冷却重试、`0600` 零令牌落盘、`GITHUB_TOKEN` 与 `gh` CLI 极速直赞、只读令牌 403 自动降级、HTTP 错误句柄关闭、鉴权/CSRF 与 Node 前端沙盒无弹窗及拦截兜底验证），并将 `app/github_star.py` 纳入 `tests/test_dev_contracts.py` 纯标准库与 `COLAB_PRIVATE_DIR` 机器契约守卫。

## [6.7.0] - 2026-12-30

### 新功能与架构升级

- **Hugging Face 模型「部署即直接可用」统一准入与引擎能力契约索引**：
  - 新增上游能力同步脚本 `scripts/sync_engine_capabilities.py` 与随仓索引 `app/engine_capabilities.json`（收录 106 个 `vLLM-Omni` Diffusers Pipeline `_class_name` 与 108 份 `stable-diffusion.cpp` 官方 Recipe），替代按单模型逐个手写正则补丁。
  - 新增零整包下载的 HTTP Range 文件头探针 `app/engine_capabilities.py`（纯 Python 标准库）：自动识别陌生 `.safetensors`（支持 `<=512KB` 完整读头防大型 SDXL 截断误杀，跨主机 3xx 重定向强制剥离 `Authorization` 防令牌泄露与私网 SSRF）及 GGUF 二进制头；精准匹配 `sd.cpp` 官方 Recipe 与核心组件槽位。
- **全入口统一守门与历史旧配置一键自动升级**：
  - 搜索页、仓库展开页、`evaluate_strict_match` 与 `render_unified_config.py` 共享同一套完整性守门逻辑，强拦截历史单文件拆分 DiT 或半残 `sd.cpp` 配置绕过部署后在运行期报 `500`。
  - 新增 `POST /api/model/upgrade` 接口与前端「一键自动升级为全套组件」按钮，可将历史单文件拆分 DiT 配置一键补齐为完整多组件条目。
- **不可用模型三态清晰分层与移动端体验精修（`web/index.html`）**：
  - Hugging Face 搜索结果顶部新增三态统计条（`🟢 可一键部署` / `🟡 需补条件` / `🔴 不可部署`），按原因分类标签与操作建议清晰分层，展开仓库展示组件清单（`🧩 DiT + llm + vae`）与文件头校验徽章（`✓ 文件头已验`）。
  - 精修移动端窄屏（`<=640px`）旧配置告警纵向堆叠布局、抽屉顶栏防折行、展开组件行防横向溢出，并将浅色模式「🎨 图片生成」胶囊对比度提升至 WCAG AA 达标。
- **`sd.cpp` 上线前轻量真推理冒烟预热与 `--attn-type` 升级**：
  - `supervise.py` 将已弃用的 `--diffusion-fa` 升级为官方推荐的 `--attn-type off,diffusion=flash`。
  - `deploy-unified.sh` 在 `sd.cpp` `/health` 返回 `200` 后新增 `128x128` 1 步真推理冒烟预热（base64 安全传参、瞬时 `502/503/504` 自动重试与全量脱敏，可由 `DEPLOY_SD_SMOKE_CHECK=0` 关闭），上线前拦截组件缺失导致的假在线并提前预热权重进内存。

### 质量与测试

- 新增 `tests/test_engine_capabilities.py` 与 `scripts/ninfer/tests/test_media_deploy.py` 回归测试，覆盖大型 150KB+/560KB+ SDXL 文件头、跨主机重定向防 Token 泄露与 SSRF、Recipe 防单泛词误杀、半残配置强拦截、内联冒烟脚本 AST 与回环真执行及 Node `vm` 前端三态渲染；将 `app/engine_capabilities.py` 纳入纯标准库契约守卫，全量单测与本地双视口真机视觉验收 7/7 通过。

## [6.6.0] - 2026-12-30

### 新功能与架构增强

- **每台机器当前抢占两级阶段耗时追踪（`slot_worker.py` / `slot_orchestrator.py` / `deploy-unified*.sh` / `server.py`）**：
  - 顶层 3 阶段（`acquire` 排队抢卡、`deploy` 载入部署、`online` 在线服务）在状态跃迁后立即定格前序耗时不丢失；手动暂停期间单独累计 `paused_seconds` 并区分总排队耗时与有效抢卡耗时；`keepalive_only` 模式明确标为跳过部署。
  - 部署脚本在 5 个部署子阶段（`upload_config` 配置与凭据上传、`env_deps` 远端环境与依赖、`model_fetch` 模型权重拉取、`engine_setup` 推理引擎准备、`service_ready` 加载显存与探活）输出轻量标准化 `STAGE_MARK` 埋点并通过 `deploy-stages.log` 无漏行同步；后端双源融合解析（带文件指纹缓存、跨轮防串读、跨时区 Unix 时间戳优先，并平滑兼容旧版无埋点日志与旧状态文件）。
- **零新增依赖 SQLite 历史持久化与统计（`app/timing_history.py` / `app/server.py`）**：
  - 基于 Python 3.12 标准库 `sqlite3` 在 `${COLAB_PRIVATE_DIR}/acquire-history.db`（WAL 模式、`busy_timeout=5000`、`0600` 权限）实现单轮单行 `UPSERT`，跨进程并发写锁冲突自动降级跳过不阻塞抢卡/部署/状态轮询主链路。
  - 启动与低频巡检自动识别无活跃进程的僵尸 `running`/`online` 记录并按 `updated_at` 封口为 `interrupted`；入库与导出前全程经 `redact_secrets` 脱敏（覆盖 `Bearer`、`hf_`、`sk-`、`gh*_`、`ya29.` 等凭据）。
  - 新增受控制台鉴权、同源 CSRF 校验与参数化防注入保护的 `/api/history/runs`、`/api/history/retention`、`/api/history/prune`、`/api/history/export` 四个接口，支持多维筛选分页、按机型汇总平均抢卡/平均部署耗时与上线率（进行中轮次不误计入失败分母），以及脱敏 JSON 导出。
- **可配置持久化保存过期时间（TTL）与防膨胀治理**：
  - `console_config.json` 增量支持 `historyRetention`（默认 `retentionDays: 30`、`maxRecords: 1000`、`autoPrune: true`），支持快捷档位（7 / 30 / 90 天 / 永久 `0`）与自定义天数/条数上限。
  - 写入节流与后台低频巡检自动清理超时或超限终态记录，强制保护 `running`/`online` 活跃记录不被误删；手动清理支持 `dry_run` 预演统计，大批量删除后自动触发 `PRAGMA incremental_vacuum` 回收碎片。
- **前端机器卡片耗时增强与独立「抢占耗时历史」弹窗（`web/index.html`）**：
  - 机器卡片 3 步进度条定格已完成阶段耗时、实时走表当前阶段，并在进度条下方提供可折叠 5 步部署子阶段甘特条与冷启动摘要，全部新字段完整纳入 `renderMachineFleet()` 渲染指纹。
  - 桌面顶栏、手机更多菜单与每台机器卡片均提供「历史」直达入口，打开独立「抢占耗时历史」弹窗/手机底部抽屉，支持按机型均值对比与语义分级着色、四列指标垂直对齐、保留策略编辑、清理预演确认与单条删除焦点衔接。

### 质量与测试

- 新增 `tests/test_timing_history.py`（覆盖 SQLite CRUD、多进程并发写、权限 `0600`、跨轮防串读、僵尸封口、TTL/条数清理与活跃保护、脱敏导出、真实 HTTP 鉴权/CSRF/异常降级，以及 Node `vm` 前端沙盒真执行），并将 `app/timing_history.py` 纳入 `tests/test_dev_contracts.py` 零三方依赖与 `COLAB_PRIVATE_DIR` 机器守卫。

## [6.5.3] - 2026-12-30

### 问题修复与架构增强

- **修复 `sd.cpp`（`sd-server`）无 `/health` 接口导致部署卡死 1 小时与公网 `502` 的问题**：
  - 将 `sd.cpp` 纳入 `compat_proxy.py` 托管（`sd-server` 退居 `18081`，兼容代理监听 `18080`；设 `COLAB_DISABLE_COMPAT_PROXY=1` 可退回直连）。
  - 匿名 `GET /health` 由代理内部使用 `0600` 密钥实时探测 `sd-server` 的 `/v1/models` 且校验 `data` 非空后才返回 `200`，空壳无模型或鉴权异常一律诚实返回 `503`，彻底打通 `deploy-unified.sh`、`frpc`、`keepalive.sh` 与统一多模态网关四处探活。
  - `/v1/models`、`/v1/images/*` 等业务路径严守客户端 API Key 鉴权不绕过，并将上游硬编码 `sd-cpp-local` 映射为控制台配置的真实 `model_id`；`sd.cpp` 代理单请求体上限自动对齐 `64 MiB`；`supervise.py` 写 `.sd-api-key` 改为 `O_EXCL` 独占临时文件原子替换并在异常时强制清理。
- **新增 ComfyUI 多组件生图仓一键自动组装与残缺拆分 DiT 护栏（`app/model_catalog.py` / `render_unified_config.py` / `supervise.py`）**：
  - 结构化收紧 `_is_standalone_sd_checkpoint`，按 `diffusion_models/`、`unet/`、`transformer/` 及辅助目录（`upscale_models/` 等）拦截残缺主干与非主干权重，杜绝误放行单文件裸跑。
  - 对含 `diffusion_models/ + text_encoders/ + vae/` 的 ComfyUI 多组件生图仓（如 `Comfy-Org/MiniMax-H3-Image`、`Comfy-Org/Qwen-Image`）自动组装为 `diffusion_model + llm/clip/t5 + vae` 多资产条目（精准避开 `_pe_` 提示词润色器），按 offload 峰值显存分级并在 `build_deploy_spec` 自动补齐 `offload_to_cpu` / `clip_on_cpu` / `vae_tiling` / `diffusion_fa`；`sd-server` 启动参数补齐 `--llm`、`--llm_vision` 与 `--embeddings-connectors`。
- **部署轮询增加持续 `401/404` 早停与状态码回显（`scripts/ninfer/deploy-unified.sh`）**：
  - 服务存活无新增重启但本地 `/health` 连续返回 `401/404` 达阈值（默认 6 轮）时立即中止等待并拉取远端诊断日志，避免空等 3600 秒白烧 CU。
- **合入灵动胶囊开关拖拽与独立槽位计时修复（`app/server.py`、`web/index.html`）**：
  - 随本版本一并发布主干上已合入的灵动胶囊开关拖拽交互与独立槽位计时显示修复。

### 质量与测试

- 在 `tests/test_context_compat.py`、`tests/test_hf_modality_catalog.py` 与 `scripts/ninfer/tests/test_media_deploy.py` 补齐 `sd-server` 401/404/空 `data` 真实 HTTP 代理、MiniMax-H3-Image 与 Qwen-Image 多组件组装、残缺拆分仓/辅助目录拦截、`--llm` 渲染与 `deploy-unified.sh` 连续 401 早停回归测试。

## [6.5.2] - 2026-12-30

### 问题修复

- **修复视频生成（`POST /v1/videos`）调用示例错误与多帧参数缺失**：
  - 修正控制台「调用示例」中视频模态的 `curl` 命令：将错误的 `Content-Type: application/json` 改为符合 vLLM-Omni / OpenAI Videos API 规范的 `multipart/form-data`（`curl -F`），并补齐 `width=832`、`height=480`、`num_frames=33`、`fps=16` 参数与 `4k+1` 帧约束提示，避免直接复制执行报 `HTTP 400 body.prompt: Field required` 或默认仅生成 1 帧静态视频。
  - 修复多机推理验收弹窗切换模型下拉框时示例命令、提示文案与按钮文字不联动刷新的问题。
- **统一多模态网关兼容 `vLLM-Omni` 视频 JSON 请求自动转表单（`app/gateway.py`）**：
  - 当客户端通过统一网关向 `vllm-omni` 槽位的 `POST /v1/videos` 或 `POST /v1/videos/sync` 发送 `application/json` 时，网关在完成模型别名重写后自动无损转换为标准 `multipart/form-data` 并转发，同时保持原生 `multipart/form-data`（含图生视频二进制底图）字节零损透传；将 `sync` 加入保留视频路径段防止被误判为 `video_id`。
- **修复控制台一键推理验收不支持视频与生图模型的问题（`app/server.py`）**：
  - `run_inference_selftest` 改为按模型模态自动路由验收：视频模型改用 `multipart/form-data` 验证 `POST /v1/videos` 表单入队与 `GET /v1/videos/{id}` 进度轮询，图片模型验证 `POST /v1/images/generations`，文本/视觉模型保持短对话验收。
  - 增强 HTTP 401 诊断识别：上游返回 Nginx 原生 HTML `401 Authorization Required` 时直接提示核对 VPS Nginx 配置中的 `API_TOKEN` 并执行 `reload`，同步补充至 `README.md` 与 `docs/nginx-proxy.conf.example`。

### 质量与测试

- 在 `tests/test_media_gateway.py` 与 `tests/test_cu_guard_and_ui.py` 新增严格模拟 vLLM-Omni 表单校验的网关 JSON→multipart 自动转换回归测试、后端多模态真实 HTTP 验收测试（含 Nginx HTML 401 识别）及前端 Node `vm` 沙盒真执行测试。

## [6.5.1] - 2026-12-30

### 缺陷修复

- **修复已删机器残留旧槽位文件导致灵动岛误报「正在同时申请 2 台不同机器…」与多出 `#2 待命` 槽位的问题**：
  - **后端槽位视图过滤与精准计数**：`read_cluster_slots` 自动忽略已移出当前配置且无存活进程的残留 `slot-*.status.json`，并将 `target_machines` 改为按有效槽位并集数量计算（同步修复删掉前置槽位、仅保留跳号运行槽位时按最大 `slot_id` 误放大总数的问题）。
  - **缩容与删号自动清理过期槽位文件**：在 `/api/config`、`/api/action`（携带配置落盘入口）及 `delete_colab_account_safe` 缩减机器配置时，于 `SLOT_OP_LOCK` 下重读最新配置安全清理已移出且无存活进程的 `slot-*.status.json`/`.plan.json`/`.paused`，杜绝脏文件残留与并发扩缩容 TOCTOU 误删。
  - **灵动岛抢卡计数与状态展示口径统一**：抢卡态标题改为按实际处于 `acquiring`（且未暂停）的槽位数统计，不再将「配置 2 台、仅手开 1 台」或「含暂停槽位」误报为并发申请多台；同步识别 `paused: true` 过渡态、补齐节点行「已暂停 / 熔断暂停 / 前置受阻」标签，并为已配置但尚未启动的槽位补齐待命占位行。

### 测试与契约守卫

- **补齐 `tests/test_cu_guard_and_ui.py` 回归测试**：覆盖已删槽位过滤、并发 TOCTOU 保护、`/api/config` 缩容、删号无死锁清理，以及 Node `vm` 沙盒真执行灵动岛 8 组状态场景。

## [6.5.0] - 2026-12-30

### 新功能与体验重构

- **手机端（`<= 768px`）全面重设计为 Apple HIG（iOS）原生风格，桌面端零改动**：
  - **独立 4-Tab 互斥分舱与悬浮毛玻璃底栏**：以 `body[data-mobile-tab]` 驱动「算力 / 日志 / 网关 / 账号」四分舱独立展示与底部圆角悬浮毛玻璃 Tab Bar，滚动不再篡改当前 Tab，关闭弹窗自动停留在原分舱；新增顶部通透导航栏，向下滚动带滞回防抖平滑收敛为毛玻璃顶栏与左对齐紧凑标题。
  - **浅色 / 深色双主题 iOS 语义令牌与全量对比度达标**：全部新增样式严格隔离在顶层 `@media (max-width: 768px)` 及更窄断点内，成对定义 `--ios-*` 浅/深色令牌（支持 `prefers-reduced-transparency: reduce` 降透明回退与 `viewport-fit=cover` 安全区适配），全部文本与胶囊满足 WCAG 2.1 AA（`>= 4.5:1`），桌面端（`> 768px`）所有新增移动端节点均默认隐藏且零样式侵入。
  - **网关分舱与账号偏好分组体验升级**：网关分舱提供统一入口 Hero 卡片与一键展开/收起 `curl` 脱敏示例；账号分舱新增 iOS 分组列表风格的系统与偏好设置（三段外观切换、提示音开关、连通自检、灵动岛开关、版本检查与在线热更新入口，并自动与顶栏版本号保持同步）。
  - **极窄屏（`320px`）与交互状态机加固**：在 `<= 380px` 极窄屏将顶栏三按钮扩展触控热区收窄为水平零重叠且保持 `44px` 触控高度，本地测试版角标自动折叠为紧凑短标无裁切；修复未保存设置弹窗拦截关闭时误切底层分舱、以及带 `silentScroll: true` 跨分舱跳转可能残留吸顶毛玻璃态的边界问题。

### 质量与自动化门禁

- **新增移动端 iOS 风格 UI 契约单测套件（`tests/test_mobile_ios_ui.py`）**：覆盖零嵌套 `@media`、浅/深 `--ios-*` 令牌成对闭环、24 组 WCAG 对比度实算（含反例自检）、版本号同步与 `<= 380px` 热区零重叠静态守卫，以及 Node `vm` 沙盒真执行 4-Tab 状态机、脏弹窗拦截、吸顶滞回、`390 <-> 1440` 视口还原、窄屏实时活动条夹紧与多层 `Esc` 逐层关闭。

## [6.4.4] - 2026-12-29

### 新功能与体验重构

- **算力（CU）止损保护与每日定时开抢全面升级为「按账号维度独立设置」**：
  - 配置结构新增向后兼容的 `accountPolicies`，每个 Google 账号均可独立选择「跟随全局默认 / 独立设置 / 关闭」，分别设定本轮消耗上限、最低剩余保底线与每日定时开抢时刻，彻底解决大号与小号共享单一阈值导致的误停或漏保问题。
  - 后端定时引擎为不同账号维护独立的触发窗口与当日防重标记（且兼容旧全局 `auto-start.last` 防重复触发），CU 止损守卫与实时预警按账号分别核算，命中阈值仅精准停止对应账号槽位。
- **集群指挥条单行收口 & 独立显眼的「账号算力与策略总览卡」**：
  - 重构集群指挥条操作区，消除右侧 4 排按钮堆叠：仅保留主 CTA、停止全部与「更多 ▾」折叠菜单（收纳暂停调度、重新部署、重启守护、实测对话、灵动岛）。
  - 在指挥条下方新增高对比「账号算力与策略总览卡」，突出展示每个账号的大号等宽余额、消耗速率、带保底红线的水位条与独立止损/定时快捷入口；机器卡片标题同步透出余额胶囊，悬浮灵动岛改为显示多账号合计余额并加大底部防遮挡留白。
- **机器全状态机防误点与单机独立槽位统一**：
  - 网页开抢默认传 `prefer_slots: true` 统一走独立槽位（`slot_worker.py`），单机启动后也可随时并发追加其他机器；同时保留纯顶层单机配置 `strict=True` 模型校验。
  - 若宿主机仍有旧单机调度进程（`legacy_pid`）运行，前后端门禁明确将其余槽位标记为「旧单机调度占用」并禁用申请按钮，杜绝亮绿灯「可开抢」点完报 409 冲突。
  - 排队抢卡中新增实时扫描遥测盒（轮询显卡高亮、轮次/尝试次数、倒计时与最新官方回执），彻底隐藏「单独申请此台」按钮，点击申请后立即进入带超时自动回收的提交锁定态防止连点。

## [6.4.3] - 2026-12-29

### 体验优化

- **刷新页面自动静默检查更新 & 点击版本号胶囊立刻查更**：
  - 页面刷新或首次加载完成首屏同步后，非本地测试模式且未设为「仅手动检查」时，自动后台请求一次 `/api/update/status?force=1`，发现新版本立即点亮右上角版本号红点并展示顶部升级横幅。
  - 点击顶栏版本号胶囊改为直接强制检查远端最新版本（`openUpdateModal(true)`），弹窗内同步展示 `⟳ 正在检查远端版本…` 进行态与按钮防重入锁，无需再多点一次「立即检查更新」。
  - `app/updater.py` 在 `force=True` 强制检查时同样复用 `If-None-Match` ETag 条件请求（无新版本返回 HTTP 304 零 GitHub 配额消耗，刚发新版立即返回 200），兼顾实时性与限流安全。

## [6.4.2] - 2026-12-29

### 问题修复

- **修复 VPS / Docker 多账号粘贴授权码后仍被误判为「未授权登录」的致命缺陷**：
  - `keyrings.alt==5.0.1` 的 `PlaintextKeyring` 写入 `keyring_pass.cfg` 时会对 `-` / `_` 做 INI 转义（`[google_2Dcolab_2Dcli]` / `oauth_5ftoken`），旧版 `app/account_pool.py` 仅匹配未转义节键名导致副账号写入令牌后立刻被误判无令牌、跳过余额同步并直接报 `NO_AUTH`。
  - 统一兼容转义与未转义格式读取和精准清理（保留其他无关 section），并在 `save_account_oauth_token` 增加写后读回自检与 `0600` 权限加固。
- **修复配置向导弹窗检测状态永远卡在「检测中…」且无结果反馈的问题**：
  - 打开配置向导期间随 2.5 秒状态轮询自动同步账号检测状态与结果，检测完成或失败立即更新结果框、弹 Toast 并刷新顶部向导摘要，同时保留正在编辑的 GCP Project ID 草稿与输入框焦点。
  - 修复账号处于 `checking` 检测中时仍沿用旧阻断红框自相矛盾的问题，并在后端槽位启动入口拦截 `checking` 状态（HTTP 409）；按运行令牌精确释放占坑，杜绝并发探针互相覆盖。
  - 修复 `AUTH_EXPIRED` / 未登录主账号时授权表单被误收起、以及关闭自动体检时点「重检/验机」误报假完成的问题。

### 体验优化

- **分步实时检测进度条与交互反馈**：
  - 账号准入检测新增 3 步实时进度展示（`1 同步余额 → 2 GCP / API → 3 纯CPU实测`）与每秒实时读秒；纯 CPU 实测失败时在卡片内直接展开失败原因，通道锁忙时温柔等待并保留原有已通过记录。
  - 粘贴授权码点「完成绑定」、点「重检/验机」与「保存并验证」均立即给出进行态反馈；绑定完成后自动收起授权表单，基础项均就绪时向导第 1 步底栏直接提供「✓ 完成并返回」按钮。

## [6.4.1] - 2026-12-29

### 体验优化

- **按真实拉取速率修正 Google Drive 缓存说明与部署耗时提示**：
  - 修正配置向导第 2 步「配了有什么用？」说明，明确区分 **~1GB 预编译运行环境**（约 30~45 秒恢复，免去几十分钟现场编译）与 **模型权重直连恢复**（在零 `rclone` 原生 Drive API v3 架构下，30GB+ 公开模型约需 7~10 分钟稳定恢复、中小模型约 1~4 分钟，避免 HF 匿名限流与断连），消除「30GB+ 下次开机 30 秒秒启」的失真预期。
  - 同步收口 `web/index.html`、`app/model_catalog.py` 与 `scripts/ninfer/deploy-unified.sh` 中写死的「约 1~3 分钟上线」「秒启 / 秒级复用」提示，改为按模型体积预估耗时与「云盘缓存 / 优先复用」口径。

## [6.4.0] - 2026-12-29

### 行为变化（请留意）

- **批量开抢只启动已就绪的机器**：主按钮「开抢」、定时开抢和「保存并重启」改为按机器判定，只启动状态为「可开抢」的机器；待处理、云端管理中、运行中的机器会自动跳过。响应新增 `started` / `skipped`（含逐台原因）。以前只要有一项前置检测不通过，就会全部拒绝。
- **前置自检不再全局一票否决**：只有本地服务离线和 VPS 模式下的访问通道不可达会阻断全部机器；云盘只影响真正依赖它的机器。`preflight.ready` 的含义调整为「无全局阻断且至少 1 台可开抢」，`preflight.blockers` 只包含全局阻断，单台原因见 `slot_gates[].first_blocker`。

### 新功能

- **按机器门禁**：后端新增单台判定，每台机器固定给出 4 项就绪检查（账号授权、账号准入、模型与显卡、模型来源）和状态（运行中 / 云端管理中 / 可开抢 / 待处理）。门禁输出新增 `counts`、`ready_slot_ids`、`global_blocked`、`shared`（含云盘受影响机器列表），旧字段全部保留。
- **首屏重构**：
  - 集群指挥条取代「红色前置自检横幅 + 总控卡 + 5 步全局轨」；
  - 共享资源区只保留云盘、访问通道、统一网关 3 项，并标明影响哪几台；
  - 机器卡统一尺寸，自带就绪检查和就地修复按钮；
  - 「添加机器」回到标题栏按钮，并附下一台账号的前置提示。
- **多账号体验**：
  - 机器卡显示独立账号身份标签；
  - 云端已有外部实例时，对应机器整卡显示「云端管理中」；
  - 账号准入 L1–L6 检查，支持手填独立的 GCP Project ID；
  - 按账号独立执行 CU 止损和连通自检。
- **配置自动保存**：400ms 防抖落盘，带三态保存徽章；有未保存修改时关闭弹窗会先拦截；外部孤儿机的「暂不处理」状态持久化到本地。

### 修复

- 修复多账号场景下开抢入口没有传入账号池概况、退回去检查主账号余额，导致副账号机器被误拦截的问题。
- 修复按钮重复（7 组）和多处弹窗布局挤压问题。

## [6.3.9] - 2026-12-29

### 问题修复

- **补齐 NInfer / Anthropic `/v1/messages*` 延迟工具（Tool Search）全链路协议兼容**：
  - `scripts/ninfer/compat_proxy.py` 在原有清理 `tools[].defer_loading` 基础上，进一步移除 NInfer 拒绝的 Anthropic 服务端 `tool_search_tool_*` 工具定义（保留客户端自定义 `ToolSearch` 工具），将原工具上的 `cache_control` 断点深拷贝迁移至末尾保留工具，并联动降级/清理指向被删工具或空 `tools` 的 `tool_choice`（兼容省略 `name`、大小写变体与未来子类型，保留 `tool_choice: none`）。
  - 针对 Claude Code 调用工具搜索或跨渠道续聊时出现的 `tool_reference`（含 `tool_result.content` 嵌套）、服务端 `server_tool_use`（`tool_search_tool*`）与 `tool_search_tool_result` 历史块，按需惰性浅复制降级为 `text` 块并保留 `cache_control`；常规不含此类块的请求保持 `messages` 原引用零改动，100% 保护 `prefix_reuse`。
  - 在 `tests/test_context_compat.py` 新增严格 NInfer Mock 400 反例对照及真实 HTTP `/v1/messages?beta=true` SSE 与 `/v1/messages/count_tokens` 200 接缝回归测试。

## [6.3.8] - 2026-12-29

### 紧急热修复

- **修复 v6.3.7 前端 `syncAdvContextPanel()` 漏定义 `isNinferAll` 导致页面误报「后端已离线」的问题**：
  - 补全 `web/index.html` 中 `syncAdvContextPanel()` 的 `isNinferAll` 变量定义与摘要徽章 `fp8 -> bf16` 一致性回退，彻底消除首屏 `ReferenceError`。
  - 隔离 `syncStatus()` 中后端状态请求与前端局部渲染（`renderGpuStage` / `renderCockpit`）的异常捕获，防止任何局部前端渲染异常被误判为「后端已离线」。
  - 补充基于 Node `vm` 的 `syncAdvContextPanel()` 真执行防回归单元测试（覆盖 `ninfer` / `ninfer-all` / `llama.cpp`）。

## [6.3.7] - 2026-12-29

### 关键缺陷修复与防呆优化

- **根治 G4（Blackwell `sm_120`）/ H100（Hopper `sm_90`）部署 `ninfer-all` 错用 A100 `sm_80` 预编译二进制导致推理乱码崩坏的问题**：
  - `scripts/ninfer/restore_cache.py` 新增按实际 `gpu_id` 严格隔离 `ninfer-all` 预编译运行时归档机制与 `.gpu-arch` 本地架构标记：仅 `a100` / `a100_std` 复用既有 `sm80` 预编译包，G4（`sm120`）/ H100（`sm90`）绝不跨架构复用 `sm80`（遇错配残留自动清理重建），改为匹配专属架构缓存包 `ninfer-all-build-ubuntu2404-cuda13.0-<arch>.tar.zst` 或回退本机精准架构源码编译。
  - `scripts/ninfer/deploy-unified-remote.sh` 在 `ninfer-all` 源码编译时按本机 GPU 架构显式传入 `-DCMAKE_CUDA_ARCHITECTURES` 并写入 `.gpu-arch` 标记，上线健康 `200` 后低优先级后台自动打包回传该架构 `.tar.zst` 至 Google Drive，二次部署即享秒级复用。
- **`ninfer-all` KV 缓存精度防呆与 G4 选型提示**：
  - `app/model_catalog.py`、`scripts/ninfer/render_unified_config.py` 与 `web/index.html` 联合禁止 `ninfer-all` 选用 `fp8` KV 精度（仅允许 `bf16` / `int8`），并在内置模型说明中明确提示 G4 96G 优先选择满血 `allowA4`（512K · 原生 Blackwell 运行时）。

## [6.3.6] - 2026-12-29

### 新增特性与关键修复

- **Colab 侧 LLM 上下文与协议兼容代理（`scripts/ninfer/compat_proxy.py`）**：
  - LLM 引擎（`ninfer` / `ninfer-all` / `llama.cpp`）默认启用双进程守护（推理引擎监听 `:18081`，兼容代理监听 `:18080`，媒体引擎保持直连，可通过 `COLAB_DISABLE_COMPAT_PROXY=1` 关闭），同时覆盖 VPS + FRP、免 VPS 本机直连与同端口 `/v1` 三种模式。
  - **常规轮次零改动保前缀缓存**：对 `/v1/messages*` 仅执行无损协议清洗（剥离 `model` 尾部 `[1m]`/`[256k]`、清理 `tools[].defer_loading`、自动解开 `output_config.effort` 与 `thinking` 冲突），绝不改写 `messages` 正文，保障 `prefix_reuse` 命中率。
  - **上下文/视觉超限标准化与安全降载**：将 `ninfer-all` 等非标准超限 400 归一化为标准 Anthropic / OpenAI 错误信封（解除客户端 `/compact` 压缩死锁）；仅在 `/v1/messages` 真实触发超限时执行最多 1 次安全降载重试（优先剥离早期历史截图或早期 `thinking`，保留当前轮最新图），`/v1/messages/count_tokens` 严格直返 400 绝不静默裁剪；补充 `204/304/1xx` 无体守卫、`chunked` 32 MiB/408/64 并发防护、多行 base64 日志脱敏及 `supervise.py`/`deploy-unified.sh` 代理崩溃计入早停止损。
- **统一网关容量感知路由、独立容量别名与长上下文适配（`app/gateway.py` / `app/model_catalog.py` / `app/server.py`）**：
  - 内置 Qwen4 模型保留共享主名 `qwen4-35b-a3b-uncensored` 兼容既有配置，同时新增独立容量别名 `-512k` / `-256k`；`/v1/models` 聚合暴露公共安全上限与各槽位真实上下文。
  - 路由支持会话亲和与估算容量避坑，自动将请求中的 `[1m]` 修饰符或容量别名改写为上游可识别的真实模型名；文本 LLM 请求体上限放宽至 `32 MiB`、流式超时放宽至 `600s`，全链路兼容 `Transfer-Encoding: chunked`、`x-api-key` 与提前 EOF 截断拦截。
  - 新增按引擎隔离的 LLM `engine_args` 白名单校验，支持覆写内置模型上下文与引擎参数。
- **控制台高级上下文面板与异构混跑提示（`web/index.html`）**：
  - 模型抽屉新增默认折叠的「高级上下文与视觉参数」面板（仅对文本/视觉 LLM 展示，GGUF 默认兜底对齐后端 `32768`），支持按机自定义上下文、KV 缓存量化与视觉预算并持久化保存。
  - 多机编排区新增异构上下文混跑提示条，仅列出槽位真实声明的容量别名，帮助用户规避长会话误打到小窗口机器。

## [6.3.5] - 2026-12-29

### 问题修复

- **修复 vLLM-Omni 远端独立虚拟环境创建失败与锁定版本失效导致提前收盘的问题**：
  - 入口复用校验新增 `import vllm, vllm_omni` 导入自检，发现损坏或半残虚拟环境时自动清理重建，防止误跳过。
  - 创建独立虚拟环境改为多级回退策略：优先使用 `uv venv --seed`（彻底绕开 Colab 容器缺失 `python3.x-venv` / `ensurepip` 的问题），无 `uv` 时依次回退原生 `python3 -m venv` → 自动 `apt-get install pythonX.Y-venv python3-venv` 重试 → `virtualenv` → `python3 -m venv --without-pip` + `get-pip.py`，全程不污染系统 Python。
  - 将默认锁定版本从 PyPI 不存在的 `vllm-omni==0.1.0` / `vllm==0.11.0` 更新为实际配套的 `vllm==0.34.0` 与 `vllm-omni==0.34.0`，支持 `uv pip install --torch-backend=auto` 自动匹配云端 CUDA 驱动并在安装后执行导入自检。

## [6.3.4] - 2026-12-29

### 体验优化

- **优化模型部署阶段的保活状态展示（告别误报红黄告警）**：
  - 模型处于部署阶段（`pos = 2~4`）且保活心跳尚未上报或正在切换核对时，首页环境自检「云端卡」、顶部总控条胶囊、运行日志栏胶囊、悬浮灵动岛以及「云端已有实例」列表全部统一展示温和的蓝色进行态（`● 部署中` / `部署护航中`），不再误弹 `● 未保活` / `⚠ 保活未运行` 红黄告警。
  - 将部署阶段纳入「云端已有实例」列表的渲染指纹（`instancesRenderSig`），确保从部署中切换到已上线时即时重绘；真正上线（`pos = 5`）后若保活掉线仍严格保留原有强预警。

## [6.3.3] - 2026-12-29

### 抢占规则升级、同号防重抢停机与交互优化

- **同账号云端已有在线实例时立即优雅停抢（零误杀）**：
  - `scripts/ninfer/colab_state.py` 独占分配检查（`allocate`）新增 `OCCUPIED` 状态码，精准区分「账号云端已有外部未认领 `[?]` 或其他活跃实例」与网络未确认 `UNKNOWN`（保持 `session` 检查旧契约零破坏）。
  - 总控并发模式（`acquire-gpu.sh` + `daily-window.sh`）与独立槽位模式（`slot_worker.py`）检测到 `OCCUPIED` 或服务端 `TOO_MANY_ACTIVE_RUNTIMES` 单号并发上限时立即停止本端抢卡，绝不空转、绝不误杀外部机器，并在控制台首页告警条与机器卡片上清晰展示停抢原因与「接管/换号」指引。
- **抢卡退避提速与按轮次计连败**：
  - 区分纯缺货（`NO_RUNTIMES`）与 `429`/鉴权/网络异常：`NO_RUNTIMES` 走短退避（总控 `55~63s`、独立槽位整轮 `50~58s`），靠全局 `2/min` 滑动窗口节流器兜底不撞 `429`，仅真正限流或异常时指数翻倍。
  - 修正 `slot_worker.py` 多机型池共享连败过快翻倍问题：按完整扫完机型池的轮次计算退避与熔断，同轮纯缺货切换下一个不同机型仅隔 `5s`，大幅提升多机型轮询吞吐。
- **总控与自检默认展开 & 清除跨轮旧回执残留**：
  - 首页「总控与环境自检」面板改为默认展开，打开页面直接可见 5 步自检进度与环境体检指标。
  - 修复 `parse_acquire_log_metrics` 遇新一轮 `START` 未清空上轮历史 `FAIL` 回执、以及独立槽位模式未传 `since_epoch` 导致新开抢误显上一轮旧报错的问题。
- **宿主机 `uv` / `pipx` 隔离环境兼容**：
  - `colab_api_assign.py` 与 `account_pool.py` 自动解析 `colab` 命令首行 shebang 切换至对应虚拟环境 Python，输出单行清晰错误不再截断原始 Traceback；并兼容缺失 `keyrings.alt` 时的空子账号凭据清理兜底。

## [6.3.2] - 2026-12-29

### 新增功能与关键缺陷修复

- **独立保活 24h 强退/被回收自动按配置续抢**：
  - 修复「接管并保活（不重装）」独立保活实例到达 Colab 24 小时物理上限退出（`GONE`）后未按 `reapply: true` 自动重新抢机的缺陷；新增保活自动续抢布防机制（`keepalive-*.meta.json`）与后台守护巡检 `maybe_reapply_gone_keepalive()`，下线后自动刷新云端状态并按该账号绑定的槽位配置拉起 `slot_worker.py` 全生命周期续抢与部署（遇刚下线瞬间 `409` 配额未释自动退避重试最多 4 次）。
  - 所有人工停止/释放、全局停止、CU 止损、账号登出/删除与 CLI `daily-window.sh stop` 均同步立即撤防，并在跨慢探针前后执行 TOCTOU 二次复核，杜绝人工停机后误抢或复活已撤防状态。
- **彻底消除 Google Drive 偶发扫描告警与 `rclone.conf` 并发抢写**：
  - 修复 `app/model_catalog.py` 在健康态下同时并行执行 `rclone lsjson` 与 `rclone about` 抢写同一份 `rclone.conf` 的竞态（每小时 OAuth `access_token` 自动刷新覆写文件时易引发瞬时冲突）；改为 `lsjson -> about` 严格串行，并对非鉴权失效类偶发网络抖动/限流自动短退避重试 1 次（`2s`），消除假告警。
- **多账号 Colab 与 Google Drive 本地凭据/状态安全清除**：
  - 「账号与云盘」新增单账号一键清除登录态、批量清空全部空闲账号登录态（默认跳过运行中账号，支持可选同步清项目缓存与移除未绑定空槽）及 Google Drive 状态一键清除（联动关闭自动回传、可选重置目录并终止进行中授权流）。
  - 后端全链路安全加固：统一运行态防护（独立槽位/传统调度/宿主机窗口/独立保活 `EPERM` 与僵尸过滤/全局停机硬拦截）、`_CONFIG_LOCK` `0600` 原子写盘、OAuth 换票锁内防 TOCTOU、严格布尔与 `account_id` 参数校验、异常透出杜绝假成功、Drive 快照代际与 `rclone.conf` 存在性校验。
- **手机端全量 UI 溢出治理与配置抽屉精简**：
  - 根治 `320px / 360px / 375px` 视口下多机编排 `.fleet-grid` 与 `<select>` 超长邮箱撑爆整页（`+37px ~ +62px`）、向导超长邮箱标题（`+36px`）及 VPS 模式切换条（`+15px`）溢出问题；全仓网格升级 `minmax(0, 1fr)`，移除弹窗内联 `max-width` 锁宽并修复 `#settingsModal` 在 `681–768px` 的全宽底部 Sheet 显示。
  - 移除单机配置抽屉内过时的 v6.0「目标同时运行台数（1~5 台）」控件，多机增删统一收口在主页面「多机任务编排」，手机抽屉首屏直达 3 张显卡卡片。
  - 键盘 `Esc` 改为按 `z-index` 逐层仅关闭最顶层弹窗，弹窗内联成功反馈避免右下角 Toast 遮挡底栏按钮，暗黑模式危险确认按钮采用高对比实底危险红。

## [6.3.1] - 2026-12-28

### 移动端 UI 全面修复与体验优化

- **修复 iOS Safari / 手机 WebView 整页样式失效致命缺陷**：将原嵌套在 `@media (max-width: 768px)` 内的 `@media (max-width: 440px)` 提升为独立顶层媒体查询，并补充自动化单测守卫禁止 CSS 嵌套 `@media` 与括号失衡回归。
- **悬浮灵动岛与底部留白避让**：手机端收起态改为右贴紧凑胶囊，隐藏冗余抓手/倒计时/复制入口，标题完整零截断；页面底部增至 `144px` 留白，彻底消除对实例按钮、多机添加卡与日志末行的遮挡。
- **运行日志区重构**：手机端日志头部改为双行排布彻底消除「保活未运行」红标与操作按钮重叠；筛选胶囊单行横滑、工具按钮改边框芯片与红底警示「清屏」、日志正文全宽折行，终端底沿自然落在灵动胶囊上方。
- **配置抽屉与弹窗全面打磨**：
  - 配置抽屉 Step 1 采用双行 HF 搜索栏与单行横滑预设/模态/热门芯片，底栏「显卡池 X 张」常驻零截断；Step 2 标题与「一键全选兼容」同行、1~5 台 5 列满宽等分、首屏完整露出首张 GPU 卡。
  - 初始化向导 3 步标题（「登录 Colab / Drive 云盘 / 对话入口」）全员零截断，账号池改两行舒适触控卡片并强化退出警示边框。
  - 高级设置弹窗修复标题孤字换行，4-Tab 与 3 列横向 CU 汇总条紧凑省高 `110px`，底栏按钮全宽易点。
- **首屏细节、深色对比度与导航同步**：云端实例标题与「刷新实例状态」真同行，提升禁用态 `🔒 云端已有机器` 与深色模式「暂不处理」按钮边框对比度，去除多机头部重复添加按钮；接入滚动与关闭弹窗自动同步底部 4-Tab 高亮，更多菜单改为原生无框列表风。

## [6.3.0] - 2026-12-28

### 重大特性

- **多账号池编排与硬性「1 账号 1 台机器」约束（上限 5 账号 = 5 台机器）**：
  - 新增 `app/account_pool.py` 账号池隔离引擎：默认主账号零重登无缝继承既有登录态；新增账号（`acct-2`～`acct-5`）在 `private/accounts/<id>/home`（`0700`）独立隔离 `colab-cli` 会话、keyring 凭据、SSH 密钥对与 GCP 项目缓存，全局可选共用 Google Drive 模型缓存。
  - 前端「账号与云盘」支持新增、独立 OAuth 授权（`prompt=select_account`）、改备注、登出与安全删除；多机卡片支持按槽位绑定不同账号并自动互斥禁选，统一 `/v1` 网关自动聚合最多 5 台跨账号机器路由。
  - 新增云端占坑硬拦截：账号云端已有运行中或未认领 `[?]` 实例时（即便在前端点过「暂不处理」），前端自动锁止按钮、后端返回 `HTTP 409`、工作进程同步独占兜底，杜绝触发 Google 单账号并发上限（`TOO_MANY_ACTIVE_RUNTIMES`）。
  - 命令行 `bash colab.sh stop` / `daily-window.sh stop` 同步支持停止独立槽位并遍历释放非默认账号云端会话。
- **生图 + 生视频双引擎部署与统一多模态网关（实验特性，待用户真机 CU 冒烟验证）**：
  - **Hugging Face 模态定位与图标筛选**：`app/model_catalog.py` 新增三层模态分类器（💬 文本 / 👁️ 视觉 / 🎨 图片 / 🎬 视频）与陷阱仓识别（纯 LoRA 补丁仓、散装缺件仓置灰提示），支持可选 `HF_TOKEN`（`0600` 加密存储、远端拉完即焚）解锁受限门控仓库。
  - **双媒体引擎支持**：新增 `stable-diffusion.cpp`（低显存/轻量 GGUF 出图）与 `vLLM-Omni`（A100/H100/G4 官方 Diffusers 生图/生视频）配置渲染、缓存恢复、`/content` 8 GiB 安全磁盘水位校验与守护重启。
  - **统一多模态网关路由**：`app/gateway.py` 与控制台同端口 `/v1/*` 代理全面支持 `multipart/form-data` 解析（64 MiB 媒体上传、600s 流式超时）、`/v1/images/generations`、`/v1/images/edits` 与异步视频任务路由（`POST/GET/DELETE /v1/videos*` 及 `video_id -> slot` TTL/LRU 绑定），并保持与既有接口一致的 `API_TOKEN` Fail-Closed 鉴权。
- **双模式本地隔离测试底座**：新增 `scripts/dev-local.sh` 与 `docker-compose.dev.yml`（默认 `127.0.0.1:18889` / `18081` + `./private-dev` + `COLAB_DEV_TEST_MODE=1` 硬禁热更新与顶栏测试徽章），支持与生产环境并行调试零污染。

### 破坏性变更与升级说明

- **旧版单账号多开配置迁移**：因 Google Colab 个人账号收紧并发运行时配额，v6.3.0 起严格执行「1 个 Colab 账号最多绑定/运行 1 台机器」。若您旧版配置了 2～3 台共用同一主账号的机器，升级后保存或启动会被明确提示拦截；请在网页「账号与云盘」新增并授权额外 Google 账号后，为每台机器分配不同账号即可恢复多机并发。

### 问题修复与安全加固

- 修复排队抢卡静默无日志、多机不同模型手动重名冲突告警、额外账号高并发探针 Singleflight 异步防阻塞、390px 窄屏顶栏测试徽章叠压与卡片渲染边界、跨账号保活/转发/FRP 命名空间隔离及 70 余项严格代码审查发现的可靠性与安全问题。

## [6.2.4] - 2026-12-28

### 新增特性与体验优化

- **定时自动版本检测提速至 30 分钟 + ETag 304 零配额**：将默认后台版本检查周期由 6 小时缩短为 30 分钟，并接入 GitHub `If-None-Match` ETag 条件请求（未更新时返回 304 不消耗 API 限额）；设置页「通知与更新」支持按需切换 15 分钟 / 30 分钟 / 1 小时 / 6 小时 / 仅手动检查。
- **新增顶栏与菜单 GitHub 开源仓库直达入口**：顶栏常驻 GitHub 图标按钮、更多菜单与版本弹窗同步提供一键直达开源仓库主页与 Releases 页面。
- **README 脱敏展示画廊与社区交流**：新增居中排版首页、默认折叠的 6 张全脱敏界面截图（深浅色主控台、灵动状态岛、模型显存配置抽屉、CU 止损设置、热更新弹窗与手机端）及文末 LINUX DO 开源社区交流区。

## [6.2.3] - 2026-12-28

### 问题修复与 UI 精修

- **修复版本检查与在线更新弹窗样式异常**：统一改用项目标准 `.modal-dialog` / `.modal-header` 弹窗结构与 `--surface` / `--surface-subtle` / `--font-mono` 设计令牌，修复外框透明、关闭按钮错位与子卡片悬浮问题，浅色与深色双主题视觉一致。
- **优化发布说明与命令条展示**：将 GitHub Release Markdown 说明安全转义并格式化为标题、列表、粗体与行内代码排版；仅在发现新版本或需重建依赖时才显示 Docker 宿主机升级命令条，并补充静态防回归守卫单测。

## [6.2.2] - 2026-12-28

### 新增特性与体验优化

- **算力（CU）自动止损保护**：新增「本轮最大消耗 CU 上限（`maxConsumedCu`）」与「账号最低剩余 CU 保底（`minRemainingCu`）」双止损保护，支持独立或叠加配置并实时生效；提供前置开抢拦截、后台每 15 秒监测与二次强制实时复查余额防误杀机制，命中后自动停止并释放所有受控算力（覆盖传统调度、多槽与独立保活机），同步记录告警横幅与 Webhook 推送。
- **设置弹窗按功能重构**：重新梳理为「定时与预算 / 保活与胶囊 / 抢卡与容错 / 通知与更新」4 大功能分组，顶部集成实时余额/消耗速率/已耗参考条，配卡片式停止策略与快捷预设按钮，桌面与手机 390px 窄屏自适应零溢出。
- **灵动岛胶囊支持自由拖动并修复按时展开**：修复首次挂载不计时、独立保活态跳过计时及无每秒检查导致未按设定间隔展开的问题；新增鼠标/触屏自由拖动、`localStorage` 位置记忆、展开与缩放自动避边防裁切及一键复位入口。

### 问题修复

- **修复 `#1` 机器卡片与云端独立保活实例状态不同步**：当云端已有受控实例处于独立保活/接管态时，槽位 `#1` 自动绑定该活跃实例并展示实时保活状态与「配置/换模型、GPU/日志、释放此台」，不再误显示「单独申请此台」与「仅保活」复选框；配置抽屉同步切换为免排队复用部署。

## [6.2.1] - 2026-12-28

### 新增特性

- **在线版本提示与安全远程热更新（`app/updater.py`）**：后台定时检查 GitHub Releases 最新版本，在顶栏版本号徽标与顶部横幅主动提示；支持网页一键（或开启「空闲时自动远程热更新」开关）拉取官方归档、执行路径/符号链接/依赖变更校验与 `py_compile` 预检、自动备份旧版并在端口释放后执行不释放 GPU 的原地热重启（失败自动回滚）。

## [6.2.0] - 2026-12-28

### 新增特性

- **多机异构编排与统一模型路由网关（`app/gateway.py` + `scripts/ninfer/slot_worker.py`）**：支持为多台 Colab GPU 分别指定不同模型与机型池，统一通过单一 `/v1` 入口按 `model` 字段动态流式路由，同名模型自动轮询负载均衡。
- **网页账号云盘直配中心与向导式配置**：无需命令行或手改文件，直接在网页完成 Colab 登录授权、Google Drive 一键 OAuth 授权（兼容 Docker / 远程回调链接粘贴）以及访问入口切换。
- **反代控制台同域名 `/v1` 无端口直连**：控制台主端口原生支持透传 `/v1/*` 推理请求，支持单域名 HTTPS 反代同时管理控制台与调用大模型，无需部署 FRP 或额外端口。
- **云端已有实例管理与热发版零释放接管**：支持逐台接管保活、复用部署与释放云端已有实例；控制台热重启可无感接管运行中会话与守护进程，并新增本轮算力消耗双口径计量与全站实时时钟。
- **体验与交互打磨**：同步全站三种路由入口文案与多处一键复制按钮、优化手机端适配、修复首屏并发竞态与独立保活状态展示、默认按当前运行状态智能展开日志。

### 安全与开源加固

- **同端口 `/v1` 反代安全加固**：新增 Fail-Closed 鉴权、并发请求限流与编码路径穿越防护；支持按 `COLAB_TRUST_PROXY_HEADERS` 精细控制反代头信任。
- **脱敏与开源文档完善**：清理测试与注释中残留的私有示例域名与节点 ID；重写 v6.2 保姆级使用教程、双方案 Nginx 反代模板、`docker-compose.yml` 环境变量透传与安全信任边界说明。

## [6.1.0] - 2026-12-27

### 首次开源公开版本

- **核心调度与多机编排**：支持 6 种 Colab GPU 机型池严格显存匹配、1~3 台多机并行 FRP 负载均衡、定时自动启停、重抢归零计时与孤儿实例认领/止损。
- **双引擎与原生 Drive 缓存**：支持 `llama.cpp`（`.gguf`）与 `NInfer`（`.ninfer`）以及 Hugging Face 在线检索；采用本地预解析短效令牌 + 远端原生 HTTPS 直连 Google Drive API v3（零 `rclone` 入 Colab）。
- **全新交互与全链路可观测**：上线底部悬浮灵动状态岛（无全屏黑遮罩）、动态聚合全量保活与部署日志（支持条数切换、原文模式与导出），并在部署持续崩溃时自动脱敏拉回远端诊断日志提前止损。
- **开源安全与工程加固**：移除全部个人硬编码与仓外挂载；新增可选控制台令牌认证（`COLAB_CONSOLE_AUTH_TOKEN`）、Webhook 防内网 SSRF、前后端统一日志脱敏、`frpc` 官方版本与 SHA-256 校验、容器最小权限与 GitHub Actions CI 流水线。
