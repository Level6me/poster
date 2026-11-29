# Poster — 自托管富文本与实时卡片推送服务

Poster 是一款以 **PWA 优先 + 原生 Web Push (RFC 8291 / VAPID)** 为核心的自托管推送通知中心，旨在全面突破传统推送工具的 4KB 字符与纯文本限制，同时保持极简的 Bark 风格 URL 兼容体验。

## 核心特性

1. **无字符限制的富文本 Markdown**：完整消息存入 SQLite WAL，通知栏发送标准化轻量摘要（自动适配 APNs 4KB 限制），点击直达完整排版页面，纯 DOM 渲染零 XSS。
2. **标准结构化数据块引擎 (`poster.push.v1`)**：内置 `metrics`（KV 指标卡 + 涨跌语义色 + 24 点 SVG Sparkline 趋势图）、`bilingual`（双语译文对照）、`gallery`（多图画廊 + 灯箱）、`progress`（进度条 + 状态注记）、`timeline`（标题/正文/语义色时间线）、`markdown`（独立排版块）以及 `actions`（外链 / 复制 / 服务端代理 Webhook）。
3. **零安装 PWA + iOS 16.4+ 原生锁屏推送**：纯 Python `cryptography` 实现 RFC 8291 (`aes128gcm`) 与 RFC 8292 (`VAPID ES256`)，支持桌面端与 iOS 主屏幕 PWA 锁屏通知、角标同步与深链跳转 (`/#m=<id>`)。
4. **原地静默刷新实时数据卡 (Live Cards)**：`PUT / PATCH /api/v1/cards/<key>` 支持指标 Deep Merge 与 SSE 实时局部刷新（绿色/红色跳动高亮），默认 `notify: false` 不新增记录、不增加未读、不打扰锁屏；触发阈值时可传 `notify: true` 弹出告警。
5. **三级分类与全文检索**：`频道 (Channel，支持独立免打扰时段) -> 话题线程 (Thread) -> 标签 (Tags)`，内置 SQLite FTS5 `trigram` 索引（同时覆盖正文与结构化数据块全文检索）。
6. **兼容 Bark 推送参数与极简 URL**：支持 `/p/<key>/标题/内容`、`/bark/<key>/标题/副标题/内容` 及 `group`/`copy`/`autoCopy`/`icon`/`image`/`url`/`level`/`ttl`/`isArchive`/`id`/`delete`/`delay`/`privacy`/`sound`/`call`/`markdown` 等全套参数（同时兼容 `camelCase` 与 `snake_case`）。
7. **内置可视化 API 生成器与协议自描述**：可通过 `GET /api/v1/schema` 编程查询完整推送规范，或在 PWA「设置 › 测试与接入」中一键套用模板测试。

## 快速启动

### Docker Compose（推荐）

```bash
cd /home/ubuntu/poster
docker compose up -d --build
```

默认仅在本机 `127.0.0.1:8095` 发布端口，数据持久化至 `./data/poster.db`。启动前需在 `.env` 设置 `POSTER_ADMIN_PASSWORD`；需要从局域网直接访问时，可将 `POSTER_BIND_HOST` 设为对应地址，并务必保留管理密码。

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
| `POSTER_ADMIN_PASSWORD` | 空 | 监听非本机地址时必填；用于管理界面登录及管理接口令牌认证 |
| `POSTER_TRUSTED_PROXIES` | 空 | 可信反向代理地址或网段，逗号分隔；仅这些来源的 `X-Forwarded-For` 与 `X-Forwarded-Proto` 会被信任，例如 `127.0.0.1,10.0.0.0/8` |
| `POSTER_DEFAULT_PUSH_KEY` | 自动生成 `pst_...` | 首次初始化时的默认推送密钥 |
| `POSTER_VAPID_SUBJECT` | `mailto:noreply@poster.app` | Web Push VAPID 联系标识 |
| `POSTER_CRITICAL_BARK_URL` | 空 | `level=critical` 紧急告警时的 Bark 响铃兜底地址 |

## iPhone (iOS 16.4+) 开启锁屏推送

1. 通过 **HTTPS 域名**（如 OpenResty / Nginx / Caddy 反代至 `8095` 端口）在 Safari 中打开 Poster。
2. 点击底部「分享」→「添加到主屏幕」。
3. 从桌面图标打开 Poster，进入底部「设置 › 设备订阅」，点击「开启本机推送」并允许通知权限。

---

## 标准消息推送内容规范 (`poster.push.v1`)

可通过 `GET /api/v1/schema` 获取机器可读 JSON 规范定义。所有推送入口（`POST /api/v1/push`、`GET/POST /p/<key>/...`、`/bark/<key>/...`、`PUT/PATCH /api/v1/cards/<key>`）均经过统一清洗与归一化管道（参见 [schema.py](poster/schema.py)）：

### 1. 顶层标准字段与 Bark 兼容别名

| 标准字段 | 类型 | 上限 / 枚举 | Bark / 兼容别名 | 规范化行为 |
| --- | --- | --- | --- | --- |
| `mode` | `string` | `new` / `upsert` / `patch` | `update_mode` | 默认 `new`；`PUT /cards/<key>` 固定为 `upsert` |
| `kind` | `string` | `message` / `live_card` | — | `upsert`/`patch` 默认 `live_card`（不计未读，默认静默） |
| `card_key` | `string` | `<= 80` 安全 slug | `id`, `collapse_key`, `collapseKey` | 同 `card_key` 消息原地更新并递增 `revision`，映射 Web Push `Topic` |
| `channel` | `string` | `<= 48` 小写 slug | `group` | 默认 `default`；首次出现自动建频道 |
| `thread` | `string` | `<= 120` 单行 | `topic` | 自动剥离前导 `#`（`#AI` -> `AI`），避免双井号显示 |
| `tags` | `string[]` | 最多 `16` 个 × `32` 字 | 支持逗号分隔字符串 | 自动剥离前导 `#`、去空白、保序去重 |
| `title` | `string` | `<= 300` 单行 | — | 缺省且 `body` 首行为 `# 标题` 时自动提取标题；锁屏回退频道名称 |
| `subtitle` | `string` | `<= 300` 单行 | — | 锁屏 Web Push 自动组合为 `副标题\n摘要` 双行预览 |
| `summary` | `string` | `<= 280` 单行 | — | 缺省时按 `body -> metrics -> bilingual -> markdown -> progress -> timeline -> [图片]` 自动派生（`<= 140` 字） |
| `body` | `string` | `<= 200,000` 多行 | `content`, `markdown`（字符串时） | 统一 `\n` 换行并剔除 C0 控制字符；自动识别 Bark `markdown=1/true` 布尔开关而不污染正文 |
| `level` | `string` | `passive` / `active` / `timeSensitive` / `critical` | `timesensitive`, `time_sensitive`, `silent`, `call` | `silent=1` 强制 `passive`；Bark `call=1` 且未指定级别时升级为 `critical` |
| `tone` | `string` | `accent` / `success` / `warning` / `danger` / `indigo` / `purple` / `teal` / `pink` / `neutral` | `color` | 非法值自动回退 `accent` |
| `image` / `images` | `string` / `string[]` | 最多 `16` 张 `http(s)` | `blocks[type=gallery]` | 自动校验 URL、跨字段合并去重，首图自动设为卡片缩略图与锁屏大图 |
| `copy` / `auto_copy` | `string` / `bool` | `<= 2,000` 字 | `copy_text`, `autoCopy` | 详情页顶部展示复制条，`auto_copy=true` 打开即复制 |
| `privacy` | `bool` | 默认 `false` | — | `true` 时锁屏通知脱敏为「私密消息」，完整内容仅在应用内可见 |
| `ttl` / `delay` | `int` | 秒 | `schedule_at`, `scheduleAt` | `ttl` 到期自动焚毁；`delay` / `schedule_at` 持久化定时投递 |
| `source` / `meta` | `string` / `object` | `<= 4KB` | `sender`, `sound`, `call` | 写入标准 `meta`（含 `schema_version: 1`、`source` 及扩展字段） |

### 2. 七种标准结构化数据块 (`blocks`)

顶层可直接传简写键（`metrics`、`progress`、`bilingual`、`timeline`、`html`），也可按任意顺序放入 `blocks` 数组实现「文-图-卡」自由混排；空块或未知 `type` 会被自动过滤：

1. **`metrics`（指标卡，兼容 `type: "kv"` 别名，最多 24 项）**：
   ```json
   {"type": "metrics", "items": [{"key": "95", "label": "95#汽油", "value": "7.94", "unit": "元", "delta": "+0.09", "tone": "danger"}]}
   ```
2. **`progress`（进度条）**：
   ```json
   {"type": "progress", "label": "镜像同步", "percent": 75, "status": "3/4 层", "tone": "accent"}
   ```
3. **`bilingual`（双语对照，兼容 `zh`/`en` 别名）**：
   ```json
   {"type": "bilingual", "translation": "中文译文...", "original": "Original text...", "lang": "en"}
   ```
4. **`timeline`（时间线，最多 30 条；支持 `timeline_append` 增量追加）**：
   ```json
   {"type": "timeline", "items": [{"time": "16:30:00", "title": "灰度发布", "text": "节点 1/3 已就绪", "tone": "success"}]}
   ```
5. **`markdown`（独立富文本块，支持 `![图注](url)`、GFM 表格、`---` 分割线、任务清单与代码块）**：
   ```json
   {"type": "markdown", "text": "### 检查结果\n![趋势图](/media/xxx.png)\n| 项目 | 状态 |\n| --- | --- |\n| API | 正常 |"}
   ```
6. **`gallery`（原地混排画廊，最多 16 张，支持 `layout: "grid" | "hero" | "stack"` 与单图 `caption`）**：
   ```json
   {"type": "gallery", "layout": "hero", "items": [{"url": "https://example.com/1.jpg", "caption": "架构示意"}]}
   ```
7. **`html`（双模式安全 HTML 排版块，`mode: "inline" | "sandbox"`，支持顶层 `html` 或 `format: "html"` 简写）**：
   - `inline`（默认）：双端白名单净化 + 安全内联样式（Flex/Grid/卡片配色），原生融合暗黑模式与图片灯箱，自动提取摘要与 FTS5 索引。
   - `sandbox`：支持带 `<style>` 的完整静态 HTML 卡片，运行于无脚本沙箱 `iframe` + 内部严格 CSP，自动撑开高度。
   ```json
   {"type": "html", "mode": "inline", "html": "<section style='display:grid;gap:10px'><h3>日报</h3><p>全量通过</p></section>"}
   ```

### 3. 内置轻量图片上传 (`POST /api/v1/media`)

支持推送密钥（`Authorization: Bearer <PUSH_KEY>`）或已登录 WebUI 会话上传 PNG / JPEG / WebP / GIF（单图 `<= 5MB`，按 SHA-256 自动去重，支持二进制流、`multipart/form-data` 与 JSON Base64）：

```bash
curl -X POST "https://your-domain/api/v1/media" \
  -H "Authorization: Bearer <PUSH_KEY>" \
  -F "file=@./screenshot.png"
# 返回: {"ok":true,"id":"<sha256>.png","url":"/media/<sha256>.png","content_type":"image/png","size":12345}
```

返回的 `/media/<id>` 可直接用于 `image`、`gallery`、Markdown `![图注](/media/...)` 或 HTML `<img src="/media/...">`。

### 4. 三种标准交互动作 (`actions`，最多 8 项)

- **外链跳转**：`{"type": "open_url", "label": "查看原文 ↗", "url": "https://example.com", "tone": "accent"}`
- **一键复制**：`{"type": "copy", "label": "复制验证码", "value": "839201", "tone": "neutral"}`
- **服务端代理回调（含公网 SSRF 校验）**：`{"type": "webhook", "label": "确认重启", "url": "https://ci.example.com/hook", "method": "POST", "tone": "accent"}`

---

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

## 与 `x-bark-notifier` 集成

参见即插即用的客户端模板 [x_bark_notifier_poster_plugin.py](integrations/x_bark_notifier_poster_plugin.py)。
