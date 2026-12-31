# 系统架构与运行机制（v6.6）

本文档说明 `colab-gpu-console` 的分层架构、统一模型路由网关、多机异构编排、原生 Google Drive API v3 缓存机制、两级阶段耗时持久化统计、双保险保活以及安全边界设计。

## 1. 整体分层

1. **Web 控制台、向导 API 与同端口代理层（`app/server.py` + `web/index.html`）**
   - 基于 Python 标准库提供严格白名单路由（无静态目录遍历暴露），负责配置持久化（`0600` 权限）、6 机型显存匹配、状态探针聚合、多文件日志统一脱敏聚合与网页端向导配置（Colab 授权、Drive 一键 OAuth 与访问模式切换）。
   - 主监听端口（默认 `18888`）内置 `/v1/*` 反向代理，支持在单域名 HTTPS 反代场景下无端口直连 OpenAI 兼容接口（带并发限流、编码路径穿越拦截与 Fail-Closed 鉴权）。
   - 支持热重启无感自动接管运行中的 Colab 会话与守护进程，并提供本轮算力消耗双口径计量（官方账单差值 + 机器开机时长估算兜底）。
   - 配套 `app/updater.py` 在线版本检测与安全热更新引擎：定时查询 GitHub Releases，仅允许官方 HTTPS 源归档解压到白名单代码路径（绝不触碰 `private/`），经 `requirements.txt` 变更检测与 `py_compile`/`bash -n` 预检通过后自动备份并原子替换，随后在端口释放后执行 `os.execv` 原地无感热重启。
2. **统一模型路由网关层（`app/gateway.py`）**
   - 对外暴露单一 OpenAI 兼容端口（默认 `18080`）：
     - `GET /health`：聚合探活所有在线内部槽位；
     - `GET /v1/models`：动态聚合所有在线槽位模型并去重合并；
     - `POST /v1/*`：解析请求体中的 `model` 字段，精确/大小写无关匹配目标槽位，同名模型自动轮询负载均衡，以零缓冲分块流式透传 SSE / JSON 响应。
3. **多机异构编排与抢卡限流层（`slot_orchestrator.py` + `slot_worker.py` + `acquire-gpu.sh` + `colab_api_assign.py` + `rate_limiter.py`）**
   - 支持单机窗口模式（`daily-window.sh`）与多机异构独立生命周期模式（`slot_orchestrator.py` 调度多个 `slot_worker.py`），每台机器拥有独立的模型、GPU 池、隧道端口、保活进程、日志与启停控制。
   - 优先使用官方 Colab API 异步分配，内置进程间限流器与指数退避/熔断策略，降低触发 HTTP `429` 频控的风险。
   - 槽位命中不可重试 Fail-Fast 阻断（如 `GPU_TIER_INELIGIBLE`、`VERIFICATION_REQUIRED`）时在 `slot-*.status.json` 持久化阻断码与精确触发卡型 `blocker_gpu`；控制面在改配落盘、带 `slot_override` 启动、账号准入重检、清除/重绑登录态与手动停槽等生命周期节点按契约执行过期阻断自愈与 `0600` 原子清理（兼顾旧版状态文件兼容与运行中槽位保护）。
   - 自动识别云端已有或未纳管 `[?]` 孤儿实例，支持逐台接管保活、复用部署或安全释放。
4. **统一部署与缓存加速层（`deploy-unified.sh` + `prepare_drive_token.py` + `deploy-unified-remote.sh` + `restore_cache.py`）**
   - 本地容器通过 `prepare_drive_token.py` 从本地 `rclone.conf` 解析短期有效的 `access_token` 与目标文件夹（默认 `LLM_Models`，可通过 `DRIVE_MODELS_DIR` 自定义）的文件索引，仅上传 `0600` 权限短效清单，**不在 Colab 侧安装或运行 `rclone`**。
   - 远端通过 `restore_cache.py` 优先走原生挂载或原生 HTTPS 直连 Google Drive API v3 拉取缓存，未命中时回退 Hugging Face 公开下载，并在服务就绪返回 `200` 后低优先级后台原子回传缓存。
   - 远端安装 `frpc` 时锁定官方版本并强制核验 SHA-256；如未配置 VPS/域名，自动跳过 `frpc` 并由本机建立 SSH 端口转发对接统一路由网关。
5. **双保险真保活与守护早停层（`keepalive.sh` + `supervise.py`）**
   - `keepalive.sh` 默认采用 `dual` 模式：定期通过 `colab exec` 刷新内核与代理活跃状态，并按周期以短命子进程执行轻量 Torch CUDA 微计算（退出即释放，不留常驻显存），同时采集剩余显存与远端 `/health` 状态，并支持秒级中断与硬超时保护。
   - `supervise.py` 守护推理引擎与 `frpc`，在进程意外退出时立即脱敏打印退出码与最后 3 行日志摘要，并累计写入 `/content/logs/serve.restarts`。
   - `deploy-unified.sh` 轮询期间若检测到推理进程持续崩溃重启达到阈值（默认 6 次）或本地 `/health` 持续返回 `401/404`，自动拉回远端 `serve.log` / `frpc.log` / `deploy-unified.log`（全量脱敏）并提前止损退出，防止长时间空耗算力点。
6. **两级阶段耗时追踪与 SQLite 历史持久化层（`app/timing_history.py` + `STAGE_MARK`）**
   - `slot_worker.py` 与 `slot_orchestrator.py` 在状态跃迁点记录顶层 3 阶段（`acquire` 排队抢卡、`deploy` 载入部署、`online` 在线服务）起止时间戳与手动暂停扣除秒数；`deploy-unified.sh` 与 `deploy-unified-remote.sh` 在 5 个部署子阶段（`upload_config` / `env_deps` / `model_fetch` / `engine_setup` / `service_ready`）输出轻量 `STAGE_MARK` 埋点并通过 `deploy-stages.log` 无漏行同步到本地，由后端按文件指纹缓存双源融合解析（跨轮防串读，兼容无埋点旧日志与旧状态文件）。
   - 历史记录以纯 Python 标准库 `sqlite3` 落盘于 `${COLAB_PRIVATE_DIR}/acquire-history.db`（`WAL` 模式、`busy_timeout=5000`、`0600` 权限，单轮单行 `UPSERT`），跨进程锁冲突或 I/O 异常降级跳过绝不阻塞主流程；启动与低频巡检自动封口失去活跃进程的僵尸记录，并按 `console_config.json` 中的 `historyRetention`（默认保留 30 天、上限 1000 条）执行节流清理与 `incremental_vacuum` 碎片回收（强制保护运行中活跃记录，支持 `dry_run` 手动预演）。

## 2. 三种访问模式对比

| 模式 | 触发条件 | 入口地址 | 适用场景 |
| --- | --- | --- | --- |
| 免 VPS 本机直连 | 未同时配置 `VPS_HOST`、`FRP_TOKEN`、`LLM_SUBDOMAIN` | `http://127.0.0.1:18080/v1` | 单人本机使用、零运维成本 |
| 反代控制台同域名 `/v1` | 反代控制台 `18888` 并传 `X-Forwarded-*`（配合 `COLAB_TRUST_PROXY_HEADERS=1`） | `https://<控制台域名>/v1` | 有反向代理域名、免装 FRP 与免开额外端口 |
| VPS + FRP 公网 | 三项均已配置 | `https://<LLM_SUBDOMAIN>/v1` | 跨设备固定地址、跨节点 FRP 负载均衡 |

## 3. 安全边界设计

- **数据隔离**：全部日志、状态、凭据集中在 `private/` 目录并被 `.gitignore` 严格忽略；OAuth 钥匙串保存在独立 Docker 命名卷中。
- **鉴权与防跨站**：写接口强制校验 `Content-Type: application/json` 与同源 `Origin` / `Referer`；暴露到非回环网络时开启 `COLAB_CONSOLE_AUTH_TOKEN`，且同端口 `/v1/*` 代理在已启控制台令牌但未配 `API_TOKEN` 时自动 Fail-Closed 拒绝匿名访问。
- **防 SSRF 与脱敏**：Webhook 目标地址禁止回环、私有网段与云元数据地址且禁用 3xx 重定向跟随；所有本地/远端日志输出与 `/api/history/*` 入库及 JSON 导出均经过 `Bearer`、`hf_`、`sk-`、`gh*_`、`ya29.` 及 KV 敏感词统一脱敏，历史查询全程使用参数化 SQL 与白名单边界校验。

## 4. 遗留脚本说明

`scripts/ninfer/` 目录中保留了少量早期单机型脚本（如 `deploy-g4*.sh`、`deploy-a100*.sh`、`probe-a100.sh`、`cache-a100-to-drive.sh`、`render_config*.py`、`colab-selfheal.sh`）以维持历史自动化测试与手动脚本兼容；当前 Web 控制台主链路已统一收敛至 `deploy-unified*.sh`、`slot_orchestrator.py` 与 `slot_worker.py`。
