<div align="center">

# Colab GPU Console

[![Release](https://img.shields.io/github/v/release/panda-z519/colab-gpu-console?style=flat-square&color=2563eb)](https://github.com/panda-z519/colab-gpu-console/releases)
[![CI](https://img.shields.io/github/actions/workflow/status/panda-z519/colab-gpu-console/ci.yml?branch=main&style=flat-square&label=CI)](https://github.com/panda-z519/colab-gpu-console/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/License-MIT-10b981?style=flat-square)](LICENSE)
[![Python](https://img.shields.io/badge/Python-3.11%2B-3776ab?style=flat-square&logo=python&logoColor=white)](requirements.txt)
[![Docker](https://img.shields.io/badge/Docker-Compose_Ready-0db7ed?style=flat-square&logo=docker&logoColor=white)](docker-compose.yml)

**面向 Google Colab GPU 的多账号并发调度、多模态统一推理网关、Token 用量观测、内置安全登录门禁、CU 自动止损与双保险保活控制台（v6.10.3）**

[核心特性](#核心特性) · [界面预览](#界面预览) · [快速开始](#快速开始) · [访问与安全](#访问模式与公网安全) · [环境变量](#常用环境变量) · [常见问题](#常见问题) · [本地开发](#本地开发)

如果对你有帮助，欢迎点一颗 ⭐ **Star** 支持开源！

</div>

> [!WARNING]
> **合规与免责声明**：本项目仅供个人学习、科研测试及在合法合规的计算额度范围内管理自有 Google Colab 实例使用。请严格遵守 [Google Colab 服务条款](https://research.google.com/colaboratory/faq.html)、Google Drive 及 Hugging Face 平台规范，一切账号状态、CU 算力消耗与合规风险均由使用者自行承担。

---

## 核心特性

- **多账号并发与按机器独立自检**：支持最多 **5 账号 = 5 台机器**（独立 `HOME`/SSH 沙箱，硬性 1 账号 1 机防撞配额），每台独立 4 项自检、互不阻塞开抢，支持纳管云端已有或未认领 `[?]` 实例。
- **6 机型显存严检 + 四引擎多模态部署**：覆盖 `G4 (96G)` / `H100 (80G)` / `A100 (80G/40G)` / `L4 (24G)` / `T4 (16G)`；支持 `llama.cpp`、`NInfer`、`stable-diffusion.cpp`、`vLLM-Omni`，内置 HF 模态筛选、文件头探针与部署即用准入，杜绝降级换小模型。
- **统一多模态 `/v1` 网关 + 高并发优化**：单端口聚合全部在线机器，按 `model` 自动路由 `/v1/chat/completions`、`/v1/responses`、`/v1/messages`、`/v1/images/*`、`/v1/videos/*`（同名轮询负载均衡），内置双协议白名单规约与 HTTP/1.1 长连接复用。
- **AI Token 用量观测 & 阶段耗时持久化**：SQLite WAL 零正文落盘，提供全屏 3-Tab 用量观测台（前缀缓存命中、P50/P95 首字延迟 TTFT、单请求 & 集群并发双峰值 `tok/s`、26 周热力图）及 5 步部署子阶段耗时历史。
- **原生 Drive API v3 缓存 + 双保险保活 + CU 止损**：**零 `rclone` 入 Colab** 直连 Drive 极速恢复；内核 + CUDA 微计算双保险保活；按账号独立设置最低保底/本轮限耗 CU 与每日定时启停（二次实时复核余额防误杀）。
- **内置安全门禁 + 无损热更新 + 多端适配**：开箱自带 `scrypt` 管理员登录页、`API_TOKEN` 热轮换与脚本 PAT；支持保留运行中 GPU 的原地热更新与静态维护页；桌面悬浮灵动岛 + 手机端 Apple HIG 4-Tab 与 `56×56px` 进度环圆点表盘。

---

## 界面预览

> 以下均由本地隔离脱敏演示环境基于 `v6.10.3` 采集（3 账号合计 356 CU：2 台在线 + 1 台可开抢，不含任何真实账号、域名、IP 或密钥）。

<div align="center">
  <img src="docs/images/dashboard-dark-island.png" alt="多账号运行态主驾驶舱（深色）与展开灵动状态岛" width="94%" /><br />
  <sub><b>多账号运行态主驾驶舱（深色）+ 展开灵动状态岛</b>：3 账号并发编排、Drive 缓存、统一网关 <code>/v1</code>、实时计时与单行保活心跳</sub>
</div>

<br />

<table>
  <tr>
    <td align="center" width="50%">
      <img src="docs/images/dashboard-light.png" alt="多账号主控驾驶舱（浅色）" /><br />
      <sub><b>多账号驾驶舱（浅色）</b>：3 账号独立余额与策略卡一览</sub>
    </td>
    <td align="center" width="50%">
      <img src="docs/images/token-usage-workbench.png" alt="AI Token 用量与缓存观测台" /><br />
      <sub><b>AI 用量与缓存观测台</b>：缓存命中、TTFT、双峰值 tok/s 与热力图</sub>
    </td>
  </tr>
</table>

<details>
<summary>展开查看全部功能截图（登录门禁 / 安全与密钥 / 耗时历史 / 显存匹配 / CU 止损 / 热更新 / 手机端圆点表盘）</summary>

<br />

<table>
  <tr>
    <td align="center" width="50%">
      <img src="docs/images/login-page.png" alt="内置管理员安全登录门禁" /><br />
      <sub><b>内置安全登录门禁</b>：<code>scrypt</code> 哈希、防爆破限流与 <code>HttpOnly</code> 会话</sub>
    </td>
    <td align="center" width="50%">
      <img src="docs/images/security-keys-panel.png" alt="安全与密钥管理面板" /><br />
      <sub><b>安全与密钥面板</b>：改密加固、<code>API_TOKEN</code> 热轮换与脚本 PAT</sub>
    </td>
  </tr>
  <tr>
    <td align="center" width="50%">
      <img src="docs/images/timing-history-modal.png" alt="抢占耗时历史与 5 步部署子阶段" /><br />
      <sub><b>抢占耗时历史</b>：多机型均值对比与 5 步部署子阶段甘特明细</sub>
    </td>
    <td align="center" width="50%">
      <img src="docs/images/config-drawer.png" alt="模型与 6 机型显存匹配抽屉" /><br />
      <sub><b>模型与显卡配置抽屉</b>：6 机型显存水位严检与自动过滤</sub>
    </td>
  </tr>
  <tr>
    <td align="center" width="50%">
      <img src="docs/images/settings-cu-guard.png" alt="多账号独立 CU 止损与定时设置" /><br />
      <sub><b>多账号 CU 止损与定时</b>：各账号独立保底红线与本轮限耗</sub>
    </td>
    <td align="center" width="50%">
      <img src="docs/images/update-modal.png" alt="在线版本检测与热更新弹窗" /><br />
      <sub><b>在线版本检查与热更新</b>：不释放运行中 GPU 的原地热重启</sub>
    </td>
  </tr>
  <tr>
    <td align="center" colspan="2">
      <img src="docs/images/mobile-dashboard.png" alt="手机端 Apple HIG 与 56x56px 进度环圆点表盘" width="235" /><br />
      <sub><b>手机端（390px · v6.10.3）</b>：双主按钮自适应、右下角 56×56px 进度环圆点表盘与 4-Tab 导航</sub>
    </td>
  </tr>
</table>

</details>

---

## 快速开始

> **前置准备**：需安装 Docker & Docker Compose，以及至少 1 个可用的 Google Colab 账号（G4 / H100 / A100 需付费 CU）；Google Drive 缓存与公网域名/VPS 均为可选。

### 1. 启动控制台

```bash
git clone https://github.com/panda-z519/colab-gpu-console.git
cd colab-gpu-console
# 可选：echo "TZ=Asia/Shanghai" > .env
docker compose up -d --build
```

浏览器打开 `http://127.0.0.1:18888/`，使用初始账号 `admin` / 密码 `colab-admin` 登录，进入 **「设置 → 安全与密钥」** 立即修改密码并确认已生成 `API_TOKEN`。

### 2. 网页向导配置账号、云盘与入口

点击顶栏 **「账号与云盘」** 依次完成：
1. **Colab 账号池（必做）**：点击生成授权链接完成 OAuth 绑定；如需多机并发，点击 **「+ 添加账号」** 绑定第 2～5 个账号（每号 1 机）。
2. **Google Drive 缓存（可选，推荐）**：支持一键官方授权（跳转 `127.0.0.1:53682` 无法访问时，直接复制地址栏整段 URL 贴回输入框即可）或粘贴已有 `rclone.conf`。
3. **访问入口**：默认免 VPS 本机直连（`127.0.0.1:18080/v1`），按需切换 VPS + FRP 模式。

### 3. 选模型开抢并接入 AI 客户端

在 **「多机任务编排」** 选模型（支持 Drive 秒选或 HF 按模态检索）、点 **「开抢就绪机器」**。上线后复制统一入口填入 **Claude Code、Cherry Studio、Open WebUI、Cursor、Chatbox** 等任意 OpenAI / Anthropic 客户端：

```bash
API_KEY="$(cat private/credentials/local-api.token)"

curl -sS http://127.0.0.1:18080/v1/models -H "Authorization: Bearer ${API_KEY}"

curl -sS http://127.0.0.1:18080/v1/chat/completions \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer ${API_KEY}" \
  -d '{"model":"MODEL_ID","messages":[{"role":"user","content":"你好"}],"stream":false}'
```

---

## 访问模式与公网安全

| 模式 | 条件 | 推理入口 | 适用场景 |
| --- | --- | --- | --- |
| **A · 免 VPS 本机直连（默认）** | 零额外依赖 | `http://127.0.0.1:18080/v1` | 本机自用，开箱即用 |
| **B · 同域名反代 `/v1`（推荐）** | 仅反代 `18888` 端口 | `https://<控制台域名>/v1` | 已有 Nginx / Caddy / Tunnel |
| **C · 自建 VPS + FRP** | 自建 `frps` + 域名 | `https://<LLM_SUBDOMAIN>/v1` | 控制台与公网出口分离 |

暴露公网反代时，建议在 `.env` 开启反代头信任并参考 [docs/nginx-proxy.conf.example](docs/nginx-proxy.conf.example)（含 `web/maintenance.html` 维护页兜底）：

```dotenv
TZ=Asia/Shanghai
COLAB_TRUST_PROXY_HEADERS=1
```

> [!IMPORTANT]
> 开启内置登录门禁（或 `COLAB_CONSOLE_AUTH_TOKEN`）后，若未配置 `API_TOKEN`，同端口 `/v1/*` 会强制 **Fail-Closed** 拒绝匿名推理请求。宿主机如需无损重建镜像（保留在线 GPU 与保活），执行 `bash scripts/deploy-update.sh`。

---

## 常用环境变量

可在 `.env` 或 `private/credentials/ninfer.env` 中配置：

| 变量名 | 默认值 | 说明 |
| --- | --- | --- |
| `COLAB_CONSOLE_PORT` / `COLAB_LOCAL_LLM_PORT` | `18888` / `18080` | 控制台 Web 端口与本地统一 `/v1` 网关端口 |
| `COLAB_CONSOLE_AUTH_USER` / `COLAB_CONSOLE_AUTH_PASS` | `admin` / `colab-admin` | 覆写内置管理员账号/密码（默认读取 `console_auth.json`） |
| `COLAB_CONSOLE_AUTH_DISABLED` | 空（开启） | 设为 `1` 关闭内置登录页（仅限本机回环离线调试） |
| `COLAB_CONSOLE_AUTH_TOKEN` | 空 | 可选静态控制台管理令牌（网页亦支持签发可吊销 PAT） |
| `COLAB_TRUST_PROXY_HEADERS` | 空 | 设为 `1` 信任反代 `X-Forwarded-*` / `X-Real-IP` |
| `TZ` / `DRIVE_MODELS_DIR` | `UTC` / `LLM_Models` | 容器时区与 Google Drive 模型缓存目录名 |
| `VPS_HOST` / `LLM_SUBDOMAIN` / `FRP_TOKEN` / `API_TOKEN` | 空 | VPS + FRP 模式参数与统一推理鉴权密钥 |
| `FRP_POOL_COUNT` / `COLAB_COMPAT_PROXY_MAX_CONCURRENCY` | `16` / `128` | FRP 预建连接池与远端兼容代理最大并发（`4..512`） |
| `COLAB_UPDATE_CHECK_DISABLED` / `COLAB_AUTO_UPDATE` | 空 / 空 | 关闭远程更新检查，或空闲时自动热更新 |

---

## 常见问题

<details>
<summary><b>1. 忘记管理员密码怎么办？</b></summary>

编辑 `private/credentials/console_auth.json` 写入临时明文 `"password"` 字段，下次校验时会自动迁移为 `scrypt` 哈希并清除明文；或在 `.env` 临时设置 `COLAB_CONSOLE_AUTH_PASS` 重启后在页面改密。

</details>

<details>
<summary><b>2. Google Drive 一键授权跳转 <code>127.0.0.1:53682</code> 显示无法访问？</b></summary>

容器或远程访问时的正常现象：直接把浏览器地址栏里的完整链接复制粘贴回网页向导第 ② 步输入框点绑定即可。自建 OAuth 凭据报 `403` 时，请将自己的 Gmail 加入 Google Cloud OAuth 同意屏幕的 **测试用户**。

</details>

<details>
<summary><b>3. 抢卡提示 <code>NO_RUNTIMES</code> 或 <code>HTTP 429</code>？</b></summary>

`NO_RUNTIMES` 表示当前区域该卡型暂缺，建议在机型池多勾选兼容卡型；`429` 会自动触发进程间限流与指数退避，无需频繁手工重启。

</details>

<details>
<summary><b>4. 反代后访问 <code>/v1/models</code> 返回 <code>401</code> 或页面仍显示 <code>:18080</code>？</b></summary>

核对请求头 `Authorization: Bearer <API_TOKEN>` 与控制台密钥是否一致；Nginx 侧需传递 `X-Forwarded-Proto` / `X-Forwarded-Host` 并在 `.env` 开启 `COLAB_TRUST_PROXY_HEADERS=1`。

</details>

<details>
<summary><b>5. 调用 <code>POST /v1/videos</code> 报错或视频只有 1 帧？</b></summary>

经本地统一网关 `:18080` 已自动兼容 JSON 转表单，直连单机隧道请使用 `multipart/form-data`（`curl -F`）；Wan2.2 等模型需显式传入 `num_frames`（满足 `4k+1`，如 `33` / `49` / `81`）。

</details>

---

## 本地开发

宿主机开发需 Python `3.11+`、`openssh-client`、`curl`（跑完整单测需 `zstd` 与 `Node.js`）：

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

# 本地完全隔离调试（独立端口 18889/18081 + ./private-dev，绝不碰正式数据）
bash scripts/dev-local.sh start

# 提交前全量校验（语法 + 契约守卫 + 全量隔离单测，对齐 CI；快速自检加 --fast）
bash scripts/check.sh
```

<details>
<summary>查看项目目录结构</summary>

```text
colab-gpu-console/
├── app/       server.py · console_auth.py · account_pool.py · gateway.py · token_usage.py · timing_history.py · model_catalog.py · engine_capabilities.py · updater.py · github_star.py
├── web/       index.html（无构建链零外链控制台） · login.html（内置登录页） · maintenance.html（静态维护页）
├── scripts/   check.sh · dev-local.sh · deploy-update.sh · ninfer/（抢卡、统一部署、原生 Drive 缓存、兼容代理与保活）
├── docs/      images/（v6.10.3 脱敏截图） · architecture.md · dev-contracts.md · nginx-proxy.conf.example
└── tests/     服务端、鉴权、用量、网关、更新、移动端与机器契约守卫离线回归测试
```

</details>

---

## 文档、许可与社区

- **延伸文档**：[系统架构](docs/architecture.md) · [更新日志](CHANGELOG.md) · [贡献指南](CONTRIBUTING.md) · [开发契约](AGENTS.md) · [安全策略](SECURITY.md)
- **开源许可**：源代码基于 [MIT License](LICENSE) 开源；涉及的第三方组件（`google-colab-cli`、`rclone`、`frp`、`llama.cpp`、`stable-diffusion.cpp`、`vLLM-Omni`、`NInfer`）与模型权重均遵循各自原项目协议。

<div align="center">

[![LINUX DO 社区](https://img.shields.io/badge/LINUX_DO-开源分享-1c1c1e?style=for-the-badge&logo=linux&logoColor=ffffff)](https://linux.do)

**真诚 · 友善 · 团结 · 专业** · 欢迎前往 [LINUX DO 社区](https://linux.do) 或 [GitHub Issues](https://github.com/panda-z519/colab-gpu-console/issues) 交流共建

</div>
