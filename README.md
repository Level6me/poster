# Poster — 自托管富文本与实时卡片推送服务

Poster 是一款以 **PWA 优先 + 原生 Web Push (RFC 8291 / VAPID)** 为核心的自托管推送通知中心，旨在全面突破传统推送工具的 4KB 字符与纯文本限制，同时保持极简的 Bark 风格 URL 兼容体验。

## 核心特性

1. **无字符限制的富文本 Markdown**：完整消息存入 SQLite WAL，通知栏发送轻量摘要（自动适配 APNs 4KB 限制），点击直达完整排版页面，纯 DOM 渲染零 XSS。
2. **结构化数据块引擎**：内置 `metrics`（KV 指标卡 + 涨跌语义色 + 24 点 SVG Sparkline 趋势图）、`bilingual`（双语译文对照）、`gallery`（多图画廊 + 灯箱）、`progress`（进度条）、`timeline`（时间线）以及 `actions`（外链 / 复制 / 服务端代理 Webhook）。
3. **零安装 PWA + iOS 16.4+ 原生锁屏推送**：纯 Python `cryptography` 实现 RFC 8291 (`aes128gcm`) 与 RFC 8292 (`VAPID ES256`)，支持桌面端与 iOS 主屏幕 PWA 锁屏通知、角标同步与深链跳转 (`/#m=<id>`)。
4. **原地静默刷新实时数据卡 (Live Cards)**：`PUT / PATCH /api/v1/cards/<key>` 支持指标 Deep Merge 与 SSE 实时局部刷新（绿色/红色跳动高亮），默认 `notify: false` 不新增记录、不增加未读、不打扰锁屏；触发阈值时可传 `notify: true` 弹出告警。
5. **三级分类与全文检索**：`频道 (Channel，支持独立免打扰时段) -> 话题线程 (Thread) -> 标签 (Tags)`，内置 SQLite FTS5 + 中文子串检索。
6. **兼容 Bark 推送参数与极简 URL**：支持 `/p/<key>/标题/内容`、`/bark/<key>/标题/副标题/内容` 及 `group`/`copy`/`autoCopy`/`icon`/`image`/`url`/`level`/`ttl`/`isArchive`/`id`/`delete`/`delay`/`privacy` 等全套参数（同时兼容 `camelCase` 与 `snake_case`）。
7. **内置可视化 API 生成器与测试台**：在 PWA「设置 › 测试与接入」中可一键套用模板、实时生成 `cURL` / `极简 URL` / `JSON` 并直接在线测试。

## 快速启动

### Docker Compose（推荐）

```bash
cd /home/ubuntu/poster
docker compose up -d --build
```

默认监听 `http://0.0.0.0:8095`，数据持久化至 `./data/poster.db`。

### 本地 Python 运行

```bash
pip install -r requirements.txt
python3 -m poster
```

### 可选环境变量

| 变量名 | 默认值 | 说明 |
| --- | --- | --- |
| `POSTER_HOST` | `0.0.0.0` | 监听地址 |
| `POSTER_PORT` | `8095` | 监听端口 |
| `POSTER_DB_PATH` | `./data/poster.db` | SQLite 数据库路径 |
| `POSTER_ADMIN_PASSWORD` | 空（免登录） | 设置后启用 Cookie 会话登录保护 |
| `POSTER_DEFAULT_PUSH_KEY` | 自动生成 `pst_...` | 首次初始化时的默认推送密钥 |
| `POSTER_VAPID_SUBJECT` | `mailto:noreply@poster.app` | Web Push VAPID 联系标识 |
| `POSTER_CRITICAL_BARK_URL` | 空 | `level=critical` 紧急告警时的 Bark 响铃兜底地址 |

## iPhone (iOS 16.4+) 开启锁屏推送

1. 通过 **HTTPS 域名**（如 Cloudflare Tunnel / Nginx / Caddy 反代至 `8095` 端口）在 Safari 中打开 Poster。
2. 点击底部「分享」→「添加到主屏幕」。
3. 从桌面图标打开 Poster，进入底部「设置 › 设备订阅」，点击「开启本机推送」并允许通知权限。

## 接口速查

### 1. 极简 Bark 兼容 URL

```bash
curl "https://your-domain/p/<PUSH_KEY>/系统通知/部署已完成?group=ops&copy=v2.4.0&level=timeSensitive"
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
    "timeline_append": {"text": "油价下调至 7.88 元"}
  }'
```

## 与 `x-bark-notifier` 集成

参见即插即用的客户端模板 [x_bark_notifier_poster_plugin.py](integrations/x_bark_notifier_poster_plugin.py)。
