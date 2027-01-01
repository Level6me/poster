# Poster Server — 自托管富文本与实时卡片推送服务端

[![PyPI](https://img.shields.io/pypi/v/poster-server.svg)](https://pypi.org/project/poster-server/)
[![TestFlight](https://img.shields.io/badge/iOS_App-TestFlight-0D96F6?logo=apple&logoColor=white)](https://testflight.apple.com/join/c26tdeeX)
[![Sign in with Apple](https://img.shields.io/badge/Auth-Sign_in_with_Apple-000000?logo=apple&logoColor=white)](#客户端接入说明)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

Poster 是一套自托管私有推送与实时数据卡片系统。本仓库为 **Poster 开源服务端引擎**（采用 [Apache License 2.0](LICENSE) 协议开源），旨在全面突破传统推送工具的 4KB 字符与纯文本限制，提供 `poster.push.v1` 结构化协议、原生 APNs / SSE / Web Push 实时触达，以及极简 `/p/<key>/...` URL 推送体验。

> - 在线官网与完整接入文档：<https://poster.level6.me>
> - iOS 客户端下载（TestFlight 临时下载链接）：<https://testflight.apple.com/join/c26tdeeX>

## 界面预览

### 实时数据卡与仪表盘（iPadOS）

<table>
  <tr>
    <td align="center" width="50%">
      <img src="https://raw.githubusercontent.com/Level6me/poster/main/docs/images/ipad-live-overview.jpg" alt="实时运行概览仪表盘" width="100%" /><br />
      <sub><b>实时运行概览</b> · KPI、进度环、CPU 仪表盘与关键事件时间线</sub>
    </td>
    <td align="center" width="50%">
      <img src="https://raw.githubusercontent.com/Level6me/poster/main/docs/images/ipad-server-monitor.jpg" alt="服务器实时硬件监控" width="100%" /><br />
      <sub><b>服务器实时硬件监控</b> · CPU / 内存 / 网络上下行 / 负载趋势折线</sub>
    </td>
  </tr>
  <tr>
    <td align="center" width="50%">
      <img src="https://raw.githubusercontent.com/Level6me/poster/main/docs/images/ipad-sunset-card.jpg" alt="气象与晚霞可视化卡片" width="100%" /><br />
      <sub><b>气象与晚霞可视化卡片</b> · 渐变光谱、多维归因进度条与 7 天指数</sub>
    </td>
    <td align="center" width="50%">
      <img src="https://raw.githubusercontent.com/Level6me/poster/main/docs/images/ipad-inbox-masonry.jpg" alt="iPad 瀑布流收件箱" width="100%" /><br />
      <sub><b>iPad 多列瀑布流收件箱</b> · 富图文资讯流、频道筛选与未读管理</sub>
    </td>
  </tr>
</table>

### 富文本图文阅读、统计图表与 iPhone 移动端

<table>
  <tr>
    <td align="center" colspan="2">
      <img src="https://raw.githubusercontent.com/Level6me/poster/main/docs/images/ipad-rich-article.jpg" alt="富文本图文混排详情" width="760" /><br />
      <sub><b>无字符限制富文本详情</b> · 突破 4KB 推送上限的完整图文排版与稍后继续</sub>
    </td>
  </tr>
  <tr>
    <td align="center" width="35%">
      <img src="https://raw.githubusercontent.com/Level6me/poster/main/docs/images/iphone-live-cards.jpg" alt="iPhone 实时数据卡视图" width="220" /><br />
      <sub><b>iPhone 实时数据卡</b> · 频道筛选与掌上监控</sub>
    </td>
    <td align="center" width="65%">
      <img src="https://raw.githubusercontent.com/Level6me/poster/main/docs/images/card-rich-charts.jpg" alt="富媒体统计图表卡片" width="460" /><br />
      <sub><b>富媒体统计图表详情</b> · 面积趋势图、频道占比环形图与送达率环</sub>
    </td>
  </tr>
</table>

## 核心特性

1. **无字符限制的富文本 Markdown**：完整消息存入 SQLite WAL，通知栏发送标准化轻量摘要（自动适配 APNs 4KB 限制），点开直达 iOS 原生完整排版页面。
2. **标准结构化数据块引擎 (`poster.push.v1` + Blocks v2/v3/v4 · 106 种原生组件)**：内置 **106 种跨行业原生 Block 组件**（7 种基础块 + 21 种 Blocks v2 含 `stack` 纵列容器与可拖动股票 K 线 `candlestick` + 16 种 Blocks v3 + 62 种 Blocks v4 覆盖金融/AI/运维/高阶可视化/电商/IoT/健康/媒体/出行/办公/验证码等 11 大行业）、自由实时卡画布 `card_layout` 以及 3 种 `actions`，严格按发送顺序混排渲染。
3. **原生 iOS 客户端 + 异步 ASGI 引擎 + 端到端加密多通道触达**：服务端基于 **Uvicorn + Starlette 异步 ASGI** 运行，支持 HTTP/2 原生 **APNs**（4 级中断策略 + **RFC 9180 HPKE 端到端密文推送** + 通知服务扩展 NSE 本地离线解密与附件处理 + **每设备 APNs 转发/失败计数**，Web 管理后台 `/admin` → 「设备」页实时查看）、**零线程协程 SSE 实时事件流**（默认单实例上限 512 并发，2 vCPU 实测 1,000 并发长连接线程数零增长、100% 投递，15s 心跳 + 持久化 `sync_events.seq` 断线补偿）、以及基于 RFC 8291/8292 的 Web Push 推送引擎。
4. **原地静默刷新实时数据卡 (Live Cards)**：`PUT / PATCH /api/v1/cards/<key>` 支持常驻监控与过程任务双模式、指标 Deep Merge、**`patch_blocks` 按 `block.id` 1Hz 局部增量刷新**（支持 `chart.append` / `log_tail.append_lines` / `status_strip.append_point` 滑动窗口）、**零裁切 `3U`/`4U` 整块装配预览与过期/已完成自动折叠收纳**，默认 `notify: false` 不打扰锁屏；触发阈值时可传 `notify: true` 弹出告警。
5. **多级分类与全文检索**：`父频道 / 子频道 (Channel，支持自定义图标与独立免打扰时段) -> 话题线程 (Thread) -> 标签 (Tags)`，内置 SQLite FTS5 `trigram` 索引（同时覆盖正文与结构化数据块全文检索）。
6. **极简 URL 推送入口**：除标准 JSON API 外，同时支持 `/p/<key>/标题/内容`、`/p/<key>/标题/副标题/内容` 极简短链与 `channel`/`copy`/`auto_copy`/`icon`/`image`/`url`/`level`/`ttl`/`is_archive`/`card_key`/`delete`/`delay`/`privacy`/`sound` 等标准参数。
7. **协议自描述与轻量化接入**：可通过 `GET /api/v1/schema` 编程查询完整推送规范，并附带零依赖 Python / Node.js 单文件客户端与 iOS App 内置一键测试工具。
8. **零配置 Apple ID 登录（Sign in with Apple）**：服务端内置 Apple 公开公钥（JWKS）拉取与 RS256 验签，任意自建域名无需申请 Apple 开发者账号、无需配置证书或回调域名，iOS 客户端即可直接通过 Apple ID 一键注册与登录。

## 文档导航（`poster.push.v1`）

| 文档 | 内容 |
| --- | --- |
| [服务端完整 Wiki](docs/wiki/Home.md) | 部署运维、全量环境变量、核心架构、API 手册、APNs/SSE 机制、安全规范与排障 |
| [仪表盘与可视化扩展块 v2](docs/wiki/仪表盘与可视化扩展块-v2.md) | 自由画布 `card_layout`、原生股票 K 线与 99 种 Blocks v2/v3/v4 扩展块规范、`patch_blocks` 增量更新与示例 |
| [README §2 标准消息推送内容规范](#2-结构化数据块-blocks7-种基础块--19-种-blocks-v2-仪表盘块) | 顶层字段表、全量块速查、各端能力差异、归一化示例 |
| [内容块开发指南](docs/CONTENT_BLOCKS_GUIDE.md) | 逐块字段规格、渲染说明、PATCH/lite 边界、错误排查、新增块类型 SOP、完整 curl 示例 |
| [机器可读契约](docs/push-schema-v1.json) | 离线可读的 `PUSH_SCHEMA_V1` 快照，含别名、上限、HTML 白名单、端点能力、各端矩阵 |
| [跨仓 106 块黄金契约样例](docs/golden-payloads-v1.json) | 覆盖全部 106 种 Block（7 基础 + 21 v2 + 16 v3 + 62 v4）的标准服务端输出快照（`tools/export_golden_payloads.py --check` 校验，iOS 端同步反序列化断言） |
| [契约导出脚本](tools/export_push_schema.py) | `python tools/export_push_schema.py` 重新导出、`--check` 在 CI 校验一致性 |
| [SSE 并发压测脚本](tools/bench_sse.py) | 本机一键复现 500/1,000 并发 SSE 长连接内存、线程数与广播延迟（见 [架构与性能边界](docs/wiki/核心架构与数据模型.md#5-单实例部署边界并发实测与灾备恢复)） |

## 快速启动

### 使用 `uv` / `uvx` 一行安装与运行（推荐）

已发布至 PyPI（[`poster-server`](https://pypi.org/project/poster-server/)），部署时**仅需填入服务端域名 `POSTER_DOMAIN`**，零配置 Apple ID 登录、反代信任网段、Web Push VAPID 与官方 APNs 中继均自动启用，无需再填任何额外配置：

```bash
# 从 PyPI 永久安装为全局命令（推荐）
uv tool install poster-server
POSTER_DOMAIN=poster.example.com poster   # 只需传入你的域名即可启动

poster --version          # 查看当前版本
poster invite             # 生成一次性注册邀请码

# 升级到最新版本
uv tool upgrade poster-server

# 免安装直接运行（类似 npx）
POSTER_DOMAIN=poster.example.com uvx poster-server

# 或直接从 GitHub 安装最新主分支
uv tool install git+https://github.com/Level6me/poster
```

### 一键部署 / 更新 / 卸载脚本（服务器常驻托管）

基于 [deploy.sh](deploy.sh) 的全流程脚本，安装时**仅需填入你的域名**（可交互选择或通过 `--mode` 指定 `docker` / `systemd` / `uv` / `pm2`），其余全部采用内置最优默认值：

```bash
# 远端服务器一行全新安装（只需传入你的域名）
curl -fsSL https://raw.githubusercontent.com/Level6me/poster/main/deploy.sh | bash -s -- install --domain poster.example.com

# 也可以直接指定无 Docker 部署方式（--mode 可选 docker | systemd | uv | pm2）
./deploy.sh install --mode systemd --domain poster.example.com
./deploy.sh install --mode uv --domain poster.example.com -y
./deploy.sh install --mode pm2 --domain poster.example.com -y

# 已安装后一键更新（自动识别当前部署方式：热备数据库 + 拉取代码 + 重建/重启 + 健康校验）
poster update    # 或在项目目录执行 ./deploy.sh update

# 一键卸载（默认安全保留 ./data 与 .env；加 --purge 彻底清除全部数据）
poster uninstall
# poster uninstall --purge

# 常用运维命令：poster status / logs / restart / backup（直接运行 poster 可进入中文交互菜单）
```

### Docker Compose（手动）

```bash
cd /home/ubuntu/poster
echo "POSTER_DOMAIN=poster.example.com" > .env
docker compose up -d --build
```

默认仅在本机 `127.0.0.1:8095` 发布端口（数据持久化至 `./data/poster.db`），挂好 Nginx / Caddy HTTPS 反向代理到 `127.0.0.1:8095` 即可开箱使用（自动启用零配置 Apple ID 登录、反代信任与官方 APNs 中继）。容器以非 root 用户（uid/gid `1000`）运行且根文件系统只读，宿主机 `./data` 目录需先执行 `sudo chown -R 1000:1000 ./data`。

### 本地源码运行

```bash
pip install -r requirements.txt
python3 -m poster
```

### 环境变量

| 变量名 | 默认值 | 说明 |
| --- | --- | --- |
| `POSTER_DOMAIN` | 空 | **唯一推荐配置项**：服务端访问域名（如 `poster.example.com`）。填写后自动启用常见反代网段信任、并将 Web Push VAPID 设为 `https://<domain>`，搭配官方 iOS 客户端即可直接使用 Apple ID 零配置登录 |
| `POSTER_APNS_RELAY_URL` | 内置默认官方中继（无需手填） | 默认经官方 APNs 密文中继转发至官方 iOS App；配合客户端上报的设备 X25519 公钥自动启用 RFC 9180 HPKE 端到端加密，中继仅盲转发密文。设为 `off` 可关闭，配置自有中继 URL 或本地 `.p8` 时自动切换直连 Apple |
| `POSTER_APNS_E2E_MODE` | `auto` | APNs 端到端加密策略：`auto`（默认，设备上报公钥后自动 HPKE 加密，平滑兼容旧版 App）、`strict`（强制加密，无公钥或失败严禁明文回退）、`off`（关闭） |
| `POSTER_APNS_LIVE_ACTIVITY_ENABLED` | `0` | 默认关闭远程灵动岛/实时活动 APNs 推送（避免 iOS 系统限制下不可加密的载荷过境中继）；App 内实时状态卡片与桌面小组件始终完整保留 |
| `POSTER_APNS_RELAY_ZERO_KNOWLEDGE` | `0` | 仅对未上报公钥的旧版客户端生效：设为 `1` 时按严格白名单脱敏并由客户端回源拉取正文 |
| `POSTER_BACKUP_PASSPHRASE` | 空 | 可选：`deploy.sh` 执行 SQLite 热备与媒体归档时，若配置该口令则自动使用 AES-256-CBC + PBKDF2 加密备份文件（`.enc`）并删除明文副本 |
| `POSTER_APPLE_CLIENT_IDS` | `me.level6.poster.ios` | Apple ID 登录允许校验的客户端 Bundle ID（逗号分隔）。官方 iOS App 零配置开箱即用；仅自编译修改 Bundle ID 时需追加 |
| `POSTER_HOST` | `0.0.0.0` | 监听地址 |
| `POSTER_PORT` | `8095` | 监听端口 |
| `POSTER_DB_PATH` | `./data/poster.db` | SQLite 数据库路径 |
| `POSTER_ADMIN_PASSWORD` | 空 | 监听非本机地址时必填；用于管理员会话与管理接口令牌认证（全量视角），App 默认通过自身密钥访问独立信箱 |
| `POSTER_REQUIRE_PASSWORD_FOR_REGISTER` | `0` | 设为 `1`/`true` 且配置了 `POSTER_ADMIN_PASSWORD` 时，全新设备调用 `POST /api/v1/register` 必须携带管理密码 |
| `POSTER_PUSH_RATE_LIMIT` | `240` | 单个有效密钥每 60 秒允许的最大推送请求数 |
| `POSTER_ALLOW_PUBLIC` | 空 | 设为 `1`/`true` 可显式允许「无管理密码 + 对外监听」，适用于纯推送网关或已由反向代理鉴权的场景；不设置时非本机监听强制要求管理密码 |
| `POSTER_ALLOW_PUBLIC_WRITES` | 空 | **公开模式默认只读**：免密部署下匿名请求只能读默认信箱，所有写操作（标记已读、删除消息、设备/频道管理、Webhook 动作等）都需要有效设备密钥或管理会话。仅当设为 `1`/`true`/`yes`/`on` 时，才额外放行匿名对默认信箱的写操作 |
| `POSTER_TRUSTED_PROXIES` | 空 | **反向代理部署必填**：可信代理地址或网段，逗号分隔；仅这些来源的 `X-Forwarded-For` 与 `X-Forwarded-Proto` 会被信任，例如 `127.0.0.1,10.0.0.0/8`。留空时代理头全部忽略，Cookie 不会标记 `Secure`，登录/推送限流会按代理 IP 共用同一令牌桶，存在越权与拒绝服务风险 |
| `POSTER_ALLOW_PRIVATE_WEBHOOKS` | 空 | **危险开关，默认勿开**：设为 `1`/`true`/`yes` 会跳过 Webhook 代理的 DNS 解析与私网地址拦截，使服务器可被用作访问内网/云元数据的 HTTP 代理。仅可在完全可信的隔离网络临时调试，生产环境严禁开启。注意 `/api/app/actions/webhook` 仍强制拒绝私网字面量 URL，不受此开关影响 |
| `POSTER_ALLOW_LEGACY_SESSION_TOKENS` | 空 | 旧版 `exp.sig` 两段式会话令牌默认一律拒绝；仅当全局 `session_epoch` 仍为 `1` 且设为 `1`/`true`/`yes`/`on` 时才兼容接受。升级后如仍有旧客户端可临时开启，正常情况下保持关闭 |
| `POSTER_DEFAULT_PUSH_KEY` | 自动生成 `pst_...` | 首次初始化时的默认推送密钥 |
| `POSTER_VAPID_SUBJECT` | `mailto:noreply@poster.app` | Web Push VAPID 联系标识 |

## 独立密钥信箱隔离

每台设备添加服务器时都会通过 `POST /api/v1/register` 生成一把独立的 `pst_` 密钥，这把密钥既是**发件凭证**也是**收件边界**：

- 推送到 `/p/<key>/标题/正文` 的消息只写入该密钥的信箱，**新设备永远是空收件箱**；
- 客户端所有读请求与 SSE 通过 `X-Poster-Key: <key>` 声明身份，服务端按 `messages.owner_key_id` 过滤；
- `bootstrap` 对设备只返回自己的密钥，不下发其他密钥、设备列表或敏感系统设置；SSE 事件按信箱定向投递；
- 同名的 `card_key` 可在不同信箱并存（`UNIQUE(owner_key_id, card_key)`），不会互相顶掉；
- 升级旧库时会重建 `messages` 表，并把全部历史消息归属到第一把默认推送密钥；
- **免密公开部署**：未携带密钥的匿名请求只看到默认信箱，且**默认只读**——匿名写操作一律返回 403，只有持有有效设备密钥（App）、已登录管理会话，或显式设置 `POSTER_ALLOW_PUBLIC_WRITES`（见上表）时才允许写。若需要管理全部信箱，请设置 `POSTER_ADMIN_PASSWORD`（管理会话 = 全量视图）。

## 客户端接入说明

- **iOS 客户端下载（TestFlight 临时下载链接）**：<https://testflight.apple.com/join/c26tdeeX>（App Store 正式上架前可通过 TestFlight 抢先体验）

1. 使用 HTTPS 域名部署 Poster 服务端（如 Nginx / Caddy / OpenResty 反向代理至 `8095` 端口，并正确配置 `POSTER_TRUSTED_PROXIES`；确保服务器可访问 `https://appleid.apple.com` 拉取 Apple 公开公钥）。
2. 在 Poster iOS 客户端输入该服务器地址，直接使用 **通过 Apple 登录（Sign in with Apple）** 即可零配置完成注册或登录，并自动获取专属 `pst_` 推送密钥与设备绑定（无需配置任何 Apple 开发者密钥、证书或回调域名）。
3. 服务端默认通过官方 APNs 密文中继推送离线通知（新版 iOS App 自动交换设备公钥启用 **RFC 9180 HPKE 端到端加密**，中继与 Apple 均无法读取通知正文，内网部署亦可本地离线解密；App 内实时卡片与桌面小组件直连自建服务器）；也可配置本地 `.p8` 密钥直连 Apple 或通过 `/api/v1/stream`（SSE）接入自定义客户端。

### 推送通知架构与端到端加密说明（脱敏）

Poster 在推送链路中采用「**服务端逐设备加密 → 中继盲转发 → 手机本地离线解密**」设计：

- **标准加密套件**：采用 **RFC 9180 HPKE Base Mode**（`DHKEM(X25519, HKDF-SHA256) + HKDF-SHA256 + AES-256-GCM`），`AAD` 绑定协议版本与密钥标识 `kid` 防止篡改或降级。
- **私钥永不出手机**：iOS 17+ 客户端首次绑定 APNs 时在本地生成独立 `X25519` 密钥对，私钥仅存入主 App 与通知扩展（NSE）共享钥匙串（`AfterFirstUnlockThisDeviceOnly`，不随云备份迁移），保留最近 2 代密钥以平滑换钥；仅将 32 字节公钥上报给用户自己的服务端。
- **中继与 Apple 不可见的内容（全部进入密文）**：通知标题、副标题、正文、频道名、`thread-id` 分组、消息 ID、卡片键 `card_key`、验证码 `copy`、标签 `tag`、链接与媒体路径。外层仅包含通用占位文案（`Poster` / `收到一条新消息`）与密文封装字段（示例脱敏）：
  ```json
  {
    "aps": { "alert": { "title": "Poster", "body": "收到一条新消息" }, "mutable-content": 1, "badge": 1 },
    "poster": { "v": 2, "e2e": 1, "alg": "hpke-x25519-sha256-aes256gcm", "kid": "k_a1b2c3d4e5f6", "enc": "<base64url-32B>", "ct": "<base64url-ciphertext>" }
  }
  ```
- **外层必然可见的传输元数据（透明披露）**：为完成 Apple 推送路由，中继与 APNs 必然可见目标设备的 APNs 路由令牌（中继不记录明文日志）、推送时间/频率、未读角标数值与密文大小区间（≤ 4096 字节）。
- **纯内网部署亦可用**：手机端 NSE 在本地 `<1ms` 离线解密，即使自建服务端位于家庭 NAS / 局域网且无公网域名，外网也能秒显完整标题与正文（仅内网托管的图片附件受物理网络可达性限制）。
- **为何取消灵动岛 / 远程 Live Activity**：iOS 系统机制不允许 NSE 拦截解密 `liveactivity` 推送。为实现中继 **100% 零业务明文过境**，服务端与客户端均已取消远程灵动岛/实时活动推送；**App 内实时状态卡片（Live Card）**与**桌面/锁屏小组件（Widget）**均直连用户自己的服务器，100% 完整保留。
- **策略可控**：默认 `POSTER_APNS_E2E_MODE=auto` 自动加密并兼容旧版客户端；对隐私要求极高可设为 `strict`（严禁明文回退），或配置自有 `.p8` 直连 Apple，或设 `POSTER_APNS_RELAY_URL=off` 彻底关闭 APNs。

---

## 标准消息推送内容规范 (`poster.push.v1`)

可通过 `GET /api/v1/schema` 获取机器可读 JSON 规范定义。所有推送入口（`POST /api/v1/push`、`GET/POST /p/<key>/...`、`PUT/PATCH /api/v1/cards/<key>`）均经过统一清洗与归一化管道（参见 [schema.py](poster/schema.py)）：

### 1. 顶层标准字段

| 标准字段 | 类型 | 上限 / 枚举 | 常用别名 | 规范化行为 |
| --- | --- | --- | --- | --- |
| `mode` | `string` | `new` / `upsert` / `patch` | `update_mode` | 默认 `new`；`PUT /cards/<key>` 固定为 `upsert` |
| `kind` | `string` | `message` / `live_card` | — | `upsert`/`patch` 默认 `live_card`（不计未读，默认静默） |
| `card_key` | `string` | `<= 80` 安全 slug | `id`, `collapse_key`, `collapseKey` | 同 `card_key` 消息原地更新并递增 `revision`，映射 Web Push `Topic` |
| `channel` | `string` | `<= 48` 小写 slug（支持 `父/子` 两级） | — | 默认 `default`；首次出现自动建频道（全局上限 200） |
| `thread` | `string` | `<= 120` 单行 | `topic` | 自动剥离前导 `#`（`#AI` -> `AI`），避免双井号显示 |
| `tags` | `string[]` | 最多 `16` 个 × `32` 字 | 支持逗号分隔字符串 | 自动剥离前导 `#`、去空白、保序去重 |
| `title` | `string` | `<= 300` 单行 | — | 缺省且 `body` 首行为 `# 标题` 时自动提取标题；锁屏回退频道名称 |
| `subtitle` | `string` | `<= 300` 单行 | — | 锁屏 Web Push 自动组合为 `副标题\n摘要` 双行预览 |
| `summary` | `string` | `<= 280` 单行 | — | 缺省时按 `body -> metrics -> bilingual -> markdown -> progress -> timeline -> [图片]` 自动派生（`<= 140` 字） |
| `body` | `string` | `<= 200,000` 多行 | `content`, `markdown`（字符串时） | 统一 `\n` 换行并剔除 C0 控制字符；忽略非字符串的 `markdown` 布尔值，避免污染正文 |
| `level` | `string` | `passive` / `active` / `timeSensitive` / `critical` | `timesensitive`, `time_sensitive`, `silent` | `silent=1` 强制 `passive` |
| `tone` | `string` | `accent` / `success` / `warning` / `danger` / `indigo` / `purple` / `teal` / `pink` / `neutral` | `color` | 非法值自动回退 `accent` |
| `image` / `images` | `string` / `string[]` | 最多 `16` 张 `http(s)` | `blocks[type=gallery]` | 自动校验 URL、跨字段合并去重，首图自动设为卡片缩略图与锁屏大图 |
| `copy` / `auto_copy` | `string` / `bool` | `<= 2,000` 字 | `copy_text` | 详情页顶部展示复制条，`auto_copy=true` 打开即复制 |
| `privacy` | `bool` | 默认 `false` | — | `true` 时锁屏通知脱敏为「私密消息」，完整内容仅在应用内可见 |
| `ttl` / `delay` | `int` | 秒 | `schedule_at`, `scheduleAt` | `ttl` 到期自动焚毁；`delay` / `schedule_at` 持久化定时投递 |
| `source` / `meta` | `string` / `object` | `<= 4KB` | `sender`, `sound` | 写入标准 `meta`（含 `schema_version: 1`、`source` 及扩展字段） |

### 2. 结构化数据块 (`blocks`：106 种跨行业原生组件，最多 128 块)

`blocks` 是**可任意混排**的富内容与原生可视化组件数组：除 7 种基础内容块外，**v1.3.0–v1.10.0 持续向下兼容扩展至 106 种原生 Block（含自由画布 `card_layout`、`stack`、`candlestick` 交互式股票 K 线、16 种 Blocks v3 与 62 种跨 11 大行业 Blocks v4）**，同时服务于实时卡片与收件箱消息（老版本客户端遇到未识别块将安全忽略）。消息本身只有 `message` / `live_card` **2 种 `kind`**；撤回是布尔字段 `delete: true`。

> **完整规范**：[仪表盘与可视化扩展块 v2](docs/wiki/仪表盘与可视化扩展块-v2.md) · [内容块开发指南](docs/CONTENT_BLOCKS_GUIDE.md) · [机器可读契约](docs/push-schema-v1.json)（`GET /api/v1/schema` 返回同一对象；改 `poster/schema.py` 后运行 `python tools/export_push_schema.py` 重新导出）。

#### 2.1 逐块字段速查

| `type` | 必填 / 二选一 | 可选字段 | 字段与类型别名 | 上限 | 关键行为 |
| --- | --- | --- | --- | --- | --- |
| `metrics` | `items` 或 `data` | — | `type:"kv"`、`items→data`；每项 `key/label/value/unit/delta/tone` | 24 项；key 48、label 64、value 120、unit 24、delta 32 字 | 同 `key` 后写覆盖前写；配顶层 `history` 出趋势火花线；PATCH 可按 key 深度合并 |
| `progress` | `percent`（也可直接传数字 `75`） | `label`、`status`、`tone` | `percent→value` | clamp 0–100；label 80、status 48 字 | 同步进入桌面小组件与 App 内实时卡片展示 |
| `bilingual` | `translation`、`original` 至少一个非空 | `lang` | `translation→zh/target`、`original→en/source` | 各 100,000 字；`lang` 16 字 | 两段皆空则整块丢弃；iOS 可折叠原文并分别复制 |
| `timeline` | `items` | — | `text→message/desc`；字符串项当 `text`；数字时间戳转 `HH:MM:SS`；每项 `time/title/text/tone` | 30 条；time 32、title 120、text 1,000 字 | 顶层 `timeline_append` 增量前插（超 30 截断）；PATCH 整块替换或删除 |
| `markdown` | `text` | — | `text→markdown/content` | 200,000 字 | 标题、GFM 表格、`---`、任务清单、代码块、`![图注](url)`；可在正文任意位置插入多次 |
| `gallery` | `images` / `items` / `urls` 任一 | `layout` | `images→urls`、单条 `url→src`、`caption→alt` | 16 张；caption 160 字 | `layout`：`grid`（默认）/ `hero` / `stack`；URL 仅 http(s) 或本地 `/media/<hash>.<ext>`，非法丢弃并去重 |
| `html` | `html` | `mode` | `html→content` | 200,000 字 | `inline`（默认）白名单标签 + 安全内联 CSS；`sandbox` 空 `sandbox` iframe + CSP，固定高度内部滚动 |

`blocks` 顺序原样保留；**空块与未知 `type` 在后端入库前即被静默丢弃**（不返回 4xx），`tone` 非法值统一回退 `accent`。完整别名表见契约的 `block_field_aliases` / `block_type_aliases` / `top_level_field_aliases`。

#### 2.2 端点与各端能力差异

| 场景 | 支持范围 |
| --- | --- |
| `POST /api/v1/push`、`PUT /cards/<key>` 顶层简写 | 仅 `metrics` / `progress` / `bilingual` / `timeline` / `html`（另有 `format=html` + `body`）；**`gallery`、`markdown` 必须放进 `blocks` 数组** |
| `PATCH /api/v1/cards/<key>` | 支持整体替换 `blocks`、**`patch_blocks` 按 `id` 定向原地补丁**（含 `chart.append` / `log_tail.append_lines` / `status_strip.append_point` / `remove`）；简写覆盖层支持上述 5 种（`metrics` 深度合并、`timeline_append` 前插） |
| `GET /api/app/messages?lite=1` | 保留 `metrics`（前 3 项）、`progress` 及最多 2 个轻量 v2 预览块（`hero_kpi` / `rings` / `stat_grid` / `status_strip` / `gauge` / `bar_stack`，自动跳过 `display:"detail"`），其余标记 `truncated=true` |
| iOS App 详情页 / 实时卡 | 原生 SwiftUI 渲染全部 **106 种原生 Block（含自由画布与交互式股票 K 线）** + 3 动作 + 原生图片灯箱；实时卡列表支持 Bento 混排与 `display:"list"\|"detail"\|"both"` 控制；HTML 统一禁用 JS 与严格 CSP |
| 锁屏通知（Web Push / APNs NSE） | **不渲染任何块**，只有文本、图标、主图附件、`copy` category、thread/badge；载荷 ≤ 4096 B |
| 桌面小组件（Widget） | Surface v2 统一投影（4 模板 + 迷你折线/状态色带）；取 `pinned && !privacy` 的活跃实时卡，直连自建服务器刷新 |

#### 2.3 七种块的最小示例（JSON Lines，每行一个合法块对象）

```jsonl
{"type": "metrics", "items": [{"key": "95", "label": "95#汽油", "value": "7.94", "unit": "元", "delta": "+0.09", "tone": "danger"}]}
{"type": "progress", "label": "镜像同步", "percent": 75, "status": "3/4 层", "tone": "accent"}
{"type": "bilingual", "translation": "中文译文...", "original": "Original text...", "lang": "en"}
{"type": "timeline", "items": [{"time": "16:30:00", "title": "灰度发布", "text": "节点 1/3 已就绪", "tone": "success"}]}
{"type": "markdown", "text": "### 检查结果\n![趋势图](/media/xxx.png)\n| 项目 | 状态 |\n| --- | --- |\n| API | 正常 |"}
{"type": "gallery", "layout": "hero", "items": [{"url": "https://example.com/1.jpg", "caption": "架构示意"}]}
{"type": "html", "mode": "inline", "html": "<section style='display:grid;gap:10px'><h3>日报</h3><p>全量通过</p></section>"}
```

`html.sandbox` 的安全约束：运行于**空 `sandbox` 的 iframe**（无 `allow-scripts` / `allow-popups` / `allow-same-origin`、无 postMessage 桥、无 `<base target="_blank">`），服务端额外剔除 `position`/`inset`/`z-index`/`opacity`/`pointer-events` 等可用于覆盖点击的 CSS 属性，`<a href>` 仅放行公网 https，`<a href>`/`<img src>` 均禁止私网地址。完整标签/CSS 白名单见契约 `html_whitelist`。

#### 2.4 Blocks v2/v3/v4 扩展块与自由画布 / 股票 K 线（共 106 种，含 99 种原生可视化与跨行业块）

所有 v2 块支持公共元数据：`id`（供 `patch_blocks` 定向增量更新）、`display`（`both` / `list` / `detail`）、`surface`（`card` / `plain`）。

| 分类 | 块类型 (`type`) | 典型用途 |
| --- | --- | --- |
| 布局骨架 | `section`、`row`、`callout`、`divider` | 彩色图标分区头、Bento 2 列比例混排、语义提示条、分隔线 |
| 焦点与仪表 | `hero_kpi`、`stat_grid`、`rings`、`gauge`、`bar_stack` | 大号主指标、彩色竖条网格、单/分段/同心三环、210° 刻度仪、堆叠占比条 |
| 图表与趋势 | `chart`、`donut`、`heatmap` | 多系列折线/面积/柱状/阶梯图、分类环形饼图、强度热力格 |
| 表格与状态 | `table`、`status_strip`、`node_grid`、`rank_bars` | 紧凑多列表格、Uptime 心跳条、多节点方阵、比例底条排行榜 |
| 实时运行态 | `steps`、`log_tail`、`countdown` | 阶段流水线、深色终端日志窗、客户端本地每秒自驱动正/倒计时 |

详细字段规格、`patch_blocks` 增量语法与完整推送示例请见 [仪表盘与可视化扩展块 v2](docs/wiki/仪表盘与可视化扩展块-v2.md)。

#### 2.4 非法输入的归一化（不报错，静默清洗）

```jsonc
// 输入
{"blocks": [
  {"type": "kv", "data": {"95": "7.94"}},
  {"type": "progress", "value": 180},
  {"type": "bilingual"},
  {"type": "unknown_block", "text": "x"}
]}
// 入库后的 blocks（节选）
[
  {"type": "metrics", "items": [{"key": "95", "label": "95", "value": "7.94", "unit": "", "delta": "", "tone": "accent"}]},
  {"type": "progress", "label": "", "percent": 100, "tone": "accent"}
]
```

`kv` 归一为 `metrics`、`value` 归一为 `percent` 并 clamp 到 100、空 `bilingual` 与未知块被丢弃。归一化失败不会返回 4xx；只有载荷不是 JSON 对象（`推送载荷必须为 JSON 对象`）、鉴权失败、URL 越权等才会返回错误响应。

### 3. 内置轻量图片上传 (`POST /api/v1/media`)

支持推送密钥（`Authorization: Bearer <PUSH_KEY>`）或已登录管理会话上传 PNG / JPEG / WebP / GIF（单图 `<= 5MB`，按 SHA-256 自动去重，支持二进制流、`multipart/form-data` 与 JSON Base64）：

```bash
curl -X POST "https://your-domain/api/v1/media" \
  -H "Authorization: Bearer <PUSH_KEY>" \
  -F "file=@./screenshot.png"
# 返回: {"ok":true,"id":"<sha256>.png","url":"/media/<sha256>.png","content_type":"image/png","size":12345}
```

返回的 `/media/<id>` 可直接用于 `image`、`gallery`、Markdown `![图注](/media/...)` 或 HTML `<img src="/media/...">`。

> **安全说明**：`/media/<id>` 属于 **capability URL**——SHA-256 哈希本身即访问凭证，读取接口目前**未做完整鉴权**，任何拿到链接的人都能取到图片，请勿用于敏感内容。响应已改为 `Cache-Control: private, no-store`（不再 `public, immutable`），避免被共享缓存 / CDN 长期留存；如需严格的访问控制，请在反向代理层追加签名或鉴权。

### 4. 三种标准交互动作 (`actions`，最多 8 项)

| `type` | 必填 | 可选 | 别名 / 默认值 | URL 策略 |
| --- | --- | --- | --- | --- |
| `open_url` | `label`、`url` | `tone`（默认 `neutral`） | `type:"url"`、`url→value`；缺省 `type` 视为 `open_url` | http(s)，允许私网地址（应用内跳转） |
| `copy` | `label`、`value` | `tone` | `value→text`；`value` ≤ 4,000 字 | — |
| `webhook` | `label`、`url` | `method`、`tone` | `url→value`；`method` 仅 `GET`/`POST`，默认 `POST` | 仅公网 http(s)，严格 SSRF + DNS pinning 校验 |

`label` ≤ 48 字；`label` 为空、URL 非法或 `copy` 内容为空的动作会被静默丢弃；未知 `type` 直接忽略。三种动作在 iOS App 详情页均原生支持。

- **外链跳转**：`{"type": "open_url", "label": "查看原文 ↗", "url": "https://example.com", "tone": "accent"}`
- **一键复制**：`{"type": "copy", "label": "复制验证码", "value": "839201", "tone": "neutral"}`
- **服务端代理回调（含公网 SSRF 校验）**：`{"type": "webhook", "label": "确认重启", "url": "https://ci.example.com/hook", "method": "POST", "tone": "accent"}`

---

## 接口速查

### 1. 极简 URL 推送

```bash
curl "https://your-domain/p/<PUSH_KEY>/系统通知/部署已完成?channel=ops&copy=v2.4.0&level=timeSensitive"
```

### 2. 结构化富文本推送 (`POST /api/v1/push`)

```bash
curl -X POST "https://your-domain/api/v1/push" \
  -H "Authorization: Bearer <PUSH_KEY>" \
  -H "Content-Type: application/json" \
  -d '{
    "channel": "social",
    "thread": "AI动态",
    "title": "新版本发布",
    "subtitle": "X 社媒动态",
    "tags": ["AI", "重要"],
    "bilingual": {
      "translation": "中文译文内容...",
      "original": "Original English content..."
    },
    "actions": [
      {"type": "open_url", "label": "查看原文", "url": "https://example.com", "tone": "accent"}
    ]
  }'
```

> **幂等推送**：携带 `Idempotency-Key: <任意字符串>` 请求头时，若 payload 未提供 `card_key`，服务端会用 `idem-<sha256(header)[:32]>` 作为 `card_key` 写入（原始 header 不进入业务），使重试天然按 `UNIQUE(owner_key_id, card_key)` upsert；同一 key 重放只产生一条消息、不重复投递。详见「轻量化客户端接入」。

### 3. 实时数据卡片原地静默刷新 (`PUT` / `PATCH /api/v1/cards/<key>`)

```bash
# 初始化实时卡
curl -X PUT "https://your-domain/api/v1/cards/oil-beijing" \
  -H "Authorization: Bearer <PUSH_KEY>" \
  -H "Content-Type: application/json" \
  -d '{
    "channel": "market",
    "title": "北京油价看板",
    "metrics": [
      {"key": "95", "label": "95#汽油", "value": "7.94", "unit": "元", "delta": "+0.09", "tone": "danger"}
    ]
  }'

# 原地增量刷新（默认 notify: false，不新增消息、不打扰锁屏，自动记录趋势曲线）
curl -X PATCH "https://your-domain/api/v1/cards/oil-beijing" \
  -H "Authorization: Bearer <PUSH_KEY>" \
  -H "Content-Type: application/json" \
  -d '{
    "metrics": {"95": {"value": "7.88", "delta": "-0.06", "tone": "success"}},
    "timeline_append": {"title": "调价落地", "text": "油价下调至 7.88 元", "tone": "success"}
  }'
```

## 轻量化客户端接入

参见即拷即用、零第三方依赖的单文件客户端：Python 版 [poster_client.py](integrations/poster_client.py) 与 Node.js 版 [poster_client.mjs](integrations/poster_client.mjs)（说明见 [integrations/README.md](integrations/README.md)）。客户端内置有界重试（指数退避 + jitter），仅对网络错误、429 与 5xx 重试，4xx 参数错误会立即失败。

**幂等重试**：客户端对每一次 `POST /api/v1/push` 都基于 `source + 规范化 payload` 的 sha256 生成稳定 `card_key`（`auto-<hex>`），并同时携带 `Idempotency-Key` 请求头；服务端在 payload 未提供 `card_key` 时，用 `idem-<sha256(Idempotency-Key)[:32]>` 作为 `card_key` 写入，使重试天然走 `UNIQUE(owner_key_id, card_key)` 的 upsert，且原始 header 内容不进入业务字段。因此同一逻辑消息重放只产生一条消息、不重复投递；换用不同的 `Idempotency-Key` 才是不同的消息。

## 依赖与更新策略

- `requirements.txt` 中的直接依赖已用 `==` 固定到具体版本（`cryptography==50.0.2`、`httpx[http2]==0.29.0`），与本地 `.venv`（Python 3.13.12）及 `Dockerfile` 基础镜像 `python:3.13-slim` 对齐，避免构建时漂移；README 与文档不再引用旧的 42.x / 0.27.x 版本。
- **建议把镜像固定到 digest**（例如 `FROM python:3.13-slim@sha256:<digest>`）而非仅浮动 tag；部署时再生成包含全部传递依赖与哈希的完整锁文件，例如 `pip-compile --generate-hashes -o requirements.lock.txt requirements.txt`，并用 `pip install --require-hashes -r requirements.lock.txt` 安装。
- **干净环境校验（CI / 本地，需联网，勿在生产服务器执行）**：按 `requirements.txt` 重建干净 venv 并跑全量测试，确认 pin 可复现：
  ```bash
  python3.13 -m venv .verify-venv
  .verify-venv/bin/pip install -r requirements.txt
  .verify-venv/bin/python -m unittest discover -s tests -q
  .verify-venv/bin/python -m compileall -q poster integrations tools tests
  .verify-venv/bin/python tools/export_push_schema.py --check
  # 校验完成后可删除：rm -rf .verify-venv
  ```
  离线或无法重建时不强制联网，直接用仓库内 `.venv` 运行同样的测试命令即可。
- 更新依赖时先在隔离环境解锁版本、跑完整测试（含跨信箱隔离回归），确认无 API/行为变化后再提交新的 pin；不要直接放宽为 `>=`。
- 安全修复可单独提前升级，但需同步复核 `poster/outbound.py` 的 SSRF 校验、`poster/webpush.py` 的 RFC 8291/8292 实现是否仍兼容。

## 开源协议

本服务端代码基于 [Apache License 2.0](LICENSE) 协议开源。

### 实时卡列表预览「零裁切 · 整块容量装箱」与头尾规范（硬规定）

实时卡列表采用 **整块容量槽位装箱（1U ≈ 80pt），绝不拦腰裁切组件**——放得下就完整显示，放不下则整块移至详情页：

- **整卡总容量**：标准模式 **`3U`**（约 `240pt`）；自由画布模式 **`4U`**（约 `320pt`，可通过 `card_layout.max_preview_units` 设为 `1..4`）。
- **四档组件容量（106 种 Block 全覆盖）**：
  - **XL（`4U`，独占 1 个）**：`candlestick`（股票 K 线，列表态自动隐藏工具栏与统计格，发了就只完整展示这 1 个 K 线）
  - **L（`3U`，1 个或配 1 个 S）**：大图 `chart`、`radar`、`treemap`、`scatter`、`sankey`、`eval_matrix`、`training_loss`、`topology`、`gantt`、`calendar_grid`、`order_book`
  - **M（`2U`，最多 2 个）**：`hero_kpi`、`stat_grid`、`rings`、`gauge`、`donut`、`heatmap`、`table`、`node_grid`、`rank_bars`、`log_tail`、`weather`、`flight`、`allocation`、`spark_list`、`waterfall`、`bullet`、`checklist`、`diff`、`code`、`kv_grid`、`row`、`stack` 等
  - **S（`1U`，最多 4 个）**：`ticker_strip`、`badges`、`callout`、`section`、`divider`、`bar_stack`、`status_strip`、`steps`、`countdown`、`progress`、`link_card`、`otp_code`、`quote`、`banner`、`alert_banner` 等
- **头尾与徽章规范**：标题固定 `15.5pt` ≤ 2 行，副标题 `12pt` ≤ 1 行；状态徽章固定唯一 1 枚（`22pt` 高度，文案 ≤ 4 字：`实时`/`进度`/`已过期`/`已暂停`/`已完成`/`失败`）；页头频道胶囊 ≤ 1 枚（最大宽 `112pt`）；页脚单行仅保留相对时间与极简 `+N` 详情角标。
- **自动收纳规则**：`已完成（completed）`、`失败（failed）` 与 **`已过期/超时未更新（stale）`** 实时卡均默认立即自动收起至「已结束」折叠区（仅传 `hide_after: -1` 时常驻活跃列表）。
