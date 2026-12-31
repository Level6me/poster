# Poster 服务端 Wiki

欢迎来到 **Poster** 服务端文档中心。Poster 是一款自托管的**富文本与实时卡片推送服务**，采用 **Uvicorn + Starlette 异步 ASGI** + `cryptography` + `httpx[http2]` + SQLite WAL 架构，原生支持 **iOS APNs（含 RFC 9180 HPKE 端到端加密）**、**零线程协程 SSE 实时流**、**`/p/<key>/...` 极简 URL 推送**与 **Web Push (RFC 8291 / VAPID)**。

---

## 核心能力全景

| 能力模块 | 核心特性 |
| --- | --- |
| **富文本与结构化内容块** | `poster.push.v1` + Blocks v2，支持 **106 种跨行业原生 Block**（7 基础 + 21 v2 含股票 K 线与自由画布 + 16 v3 + 62 v4）（`rings`/`chart`/`table`/`gauge`/`status_strip`/`log_tail` 等）+ 3 种交互动作 |
| **实时数据卡片 (Live Cards)** | `PUT / PATCH /api/v1/cards/<key>` 原地静默刷新，支持指标深度合并、**`patch_blocks` 按块 1Hz 增量更新**、趋势曲线历史与 SSE 局部高亮 |
| **原生多通道推送** | HTTP/2 原生 APNs（4 种中断级别 + RFC 9180 HPKE 端到端密文推送，默认关闭远程灵动岛）、零线程协程 SSE、RFC 8291/8292 Web Push |
| **独立密钥信箱隔离** | 一设备一 `pst_` 密钥，推送即边界、查询按 `owner_key_id` 严格隔离，支持管理员全局视图 |
| **内置媒体托管** | `POST /api/v1/media` SHA-256 去重存储，支持 TTL 自动过期、阅后即焚与总容量上限淘汰 |
| **企业级安全防护** | 反向代理可信列表、Webhook DNS Pinning SSRF 防护、HTML 双层白名单与空 `sandbox` iframe、只读公开模式 |

---

## 服务端系统架构

```mermaid
flowchart LR
    Sender["推送调用方\n(Webhook / CI / 短链 URL / SDK)"] --> ASGI["Uvicorn + Starlette ASGI\nposter/asgi.py + server.py"]
    ASGI --> Schema["归一化与安全清洗\nposter/schema.py + html_sanitizer.py"]
    Schema --> Svc["核心业务引擎\nposter/service.py"]
    Svc --> DB["SQLite WAL + FTS5\nposter/db.py"]
    Svc --> SSE["零线程协程 SSE 总线\nposter/sse.py (/api/app/stream)"]
    Svc --> APNs["原生 APNs HTTP/2 + HPKE\nposter/apns.py + hpke_crypto.py"]
    Svc --> WP["Web Push RFC 8291/8292\nposter/webpush.py"]
    SSE --> Clients["iOS / iPadOS 原生 App"]
    APNs --> iOS["iOS 锁屏通知 (NSE 本地解密)"]
    WP --> WebClients["兼容 Web Push 订阅端"]
```

---

## 文档目录导航

- **部署与配置**
  - [快速部署与运维指南](快速部署与运维指南.md) — Docker Compose、本地 Python、反向代理（Nginx/Caddy/OpenResty）、备份与升级
  - [环境变量全量参考](环境变量全量参考.md) — 全部 20+ 个服务端环境变量、默认值与安全说明
- **架构与接口**
  - [核心架构与数据模型](核心架构与数据模型.md) — 代码模块分层、独立密钥多信箱隔离、SQLite WAL 与 FTS5 全文检索表结构
  - [推送接口与 API 全量手册](推送接口与-API-全量手册.md) — 推送、实时卡、媒体上传、设备注册、鉴权与客户端应用接口完整参考
  - [消息规范与结构化内容块](消息规范与结构化内容块.md) — `poster.push.v1` 字段规范、4 种推送级别、7 种基础内容块与 3 种动作详表
  - [仪表盘与可视化扩展块 (v2)](仪表盘与可视化扩展块-v2.md) — 99 种 Blocks v2/v3/v4（含自由画布与股票 K 线）扩展块字段规范、`patch_blocks` 增量语法与多场景推送示例
- **通道、安全与排障**
  - [实时推送、APNs 与 SSE 机制](实时推送、APNs-与-SSE-机制.md) — APNs `.p8` / 中继配置、HPKE 端到端加密、Web Push VAPID、SSE 断线补同步与免打扰时段
  - [安全架构与最佳实践](安全架构与最佳实践.md) — 权限边界、SSRF 防护、HTML 消毒、媒体安全与设备绑定证明
  - [集成指南与常见问题](集成指南与常见问题.md) — Python / Node.js / Shell / GitHub Actions 轻量化客户端接入示例与高频故障排查

---

## 运行环境要求

- **Python**：3.11+（官方镜像与验证环境为 `python:3.13-slim`）
- **核心依赖**：`cryptography==50.0.2`、`httpx[http2]==0.29.0`、`starlette`、`uvicorn`
- **存储引擎**：SQLite 3（WAL 模式，支持 FTS5 `trigram` 全文检索；**单进程单实例部署**，不支持多副本共享同一 SQLite 文件）
- **网络协议**：对外提供服务需配置 HTTPS 反向代理（iOS / iPadOS 原生 App 正式包与 Web Push 均要求 HTTPS）
