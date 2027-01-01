# Poster 内容块开发指南（`poster.push.v1`）

> 适用版本：schema v1（2026-11-30）。本指南是 7 种结构化内容块的**开发规范与接入手册**，
> 面向「写推送的第三方接入者」与「维护 Poster 各端实现的开发者」。
> 字段速查见 [README §2](../README.md)，完整示例见本文 §10。

---

## 1. 单一事实来源

| 产物 | 位置 | 用途 |
| --- | --- | --- |
| 契约常量 + 归一化实现 | `poster/schema.py` | **唯一权威**：`VALID_BLOCK_TYPES`、`BLOCK_*`、`ACTIONS_SPEC`、`HTML_WHITELIST_SPEC`、`PUSH_SCHEMA_V1`、`normalize_*` |
| 落盘机器可读契约 | `docs/push-schema-v1.json` | 离线 diff、CI 校验、第三方代码生成；由 `python tools/export_push_schema.py` 从 `PUSH_SCHEMA_V1` 导出 |
| 运行时契约端点 | `GET /api/v1/schema` | 返回与 JSON 完全相同的 `PUSH_SCHEMA_V1` 对象（无需鉴权） |
| 跨端同步守卫 | `tests/web/push_schema_contract.test.js`、`tests/test_push_schema_contract.py` | 断言跨端类型清单一致、全部 **106 种**原生块（7 基础 + 21 v2 + 16 v3 + 62 v4）归一化行为正确 |
| 面向接入者的文档 | `README.md` §2、本指南 | 人读规范、示例、SOP |

**不要把「代码里有实现」当成「有规范」**：新增块类型时，只改渲染代码会立刻被同步守卫拦下。

契约对象顶层关键字段：

```
schema_version / spec / modes / kinds / levels / level_aliases / tones
block_types / block_type_aliases / block_field_aliases / blocks_spec / block_limits
action_types / action_type_aliases / actions_spec / action_limits
top_level_field_aliases / top_level_shorthands / format_html_shorthand
html_modes / html_whitelist / gallery_layouts
limits / endpoint_capabilities / clients / media_upload / versioning
```

---

## 2. 数据模型与分层

```
一条推送 (kind: message | live_card)
├── 顶层标量字段     title / subtitle / summary / body / footer / channel / thread / tags ...
├── 顶层媒体字段     image / images / icon / url / copy / auto_copy
├── 顶层控制字段     mode / card_key / level / tone / privacy / pinned / ttl / delete / schedule_at ...
├── blocks[]         ← 106 种原生结构化块（7 基础块 + 99 Blocks v2/v3/v4，可任意顺序混排）
├── actions[]        ← 3 种交互动作（与 blocks 平级，最多 8 项）
└── history{}        ← metrics 的趋势历史（配合实时卡 patch）
```

三个常见误解：

1. **7 种是「块」，不是「消息类型」**。消息 `kind` 只有 `message` 和 `live_card`；撤回是 `delete: true` 字段。
2. **`text` / `table` 不是块类型**。它们是块内字段名或 Markdown 表格语法；`actions` 是顶层字段，不在 `blocks` 里。
3. **`kv` 不是第 8 种块**，它只是 `metrics` 的兼容别名，归一化后统一写成 `type: "metrics"`。

归一化入口是 `poster.schema.normalize_push_payload`，所有推送入口（`POST /api/v1/push`、`GET|POST /p/<key>/...`、`PUT|PATCH /api/v1/cards/<key>`、测试推送、定时重放）都经过它。契约 `normalization.stages` 列出处理顺序。

---

## 3. 七种块逐块规格

字段、别名、上限均可在契约的 `blocks_spec.<type>` / `block_limits.<type>` 中机器读取。

### 3.1 `metrics` 指标卡

| 项 | 值 |
| --- | --- |
| 必填 | `items`（或别名 `data`） |
| 每项字段 | `key`（去重键）、`label`、`value`、`unit`、`delta`、`tone` |
| 别名 | `type:"kv"`；`items→data` |
| 接受形态 | 对象数组；`{"95": "8.59"}` 形式的 dict；`{"95": {"value": ..., "unit": ...}}` 形式的 dict |
| 上限 | 24 项；key 48 / label 64 / value 120 / unit 24 / delta 32 字 |
| 归一化 | 同 `key` 后写覆盖前写；`label` 缺省回落 `key`；非法 `tone` → `accent` |
| Web 渲染 | `.metrics-grid` 自适应网格，`delta` 语义胶囊；顶层 `history[key]` ≥2 点时画 SVG 火花线 |
| iOS 渲染 | `MetricsBlockView`：`LazyVGrid` + 等宽数字；`history` 用 Swift Charts；`card_patch` 变化值高亮 |
| 实时卡 | `PATCH` 支持按 `key` 深度合并（只更新传入字段），`changed_metrics` 触发 SSE 高亮 |

```json
{"type": "metrics", "items": [
  {"key": "qps", "label": "峰值 QPS", "value": "12,480", "unit": "req/s", "delta": "+8%", "tone": "success"}
]}
```

> `metrics` 与顶层 `image` 无关：图片另行通过 `image` / `images` / `gallery` 提供。

### 3.2 `progress` 进度条

| 项 | 值 |
| --- | --- |
| 必填 | `percent`（也接受纯数字 `75`，或别名 `value`） |
| 可选 | `label`、`status`、`tone` |
| 上限 | `percent` clamp 到 0–100；label 80 / status 48 字 |
| 归一化 | 布尔值 `true/false` 视为无效块；非法 `tone` 回落消息 `tone` |
| Web 渲染 | `.progress-block`：`label` 左、`status · N%` 右、下方填充条 |
| iOS 渲染 | `ProgressBlockView`：弹簧动画过渡 |
| **特殊性** | **Surface v2 Tier 1 原生小组件支持块之一（远程灵动岛已于 v1.6.0 因零明文 HPKE 安全策略取消）**，`content-state` 只取 `percent` / `status` / `summary` |

```json
{"type": "progress", "label": "灰度进度", "percent": 75, "status": "3/4 层", "tone": "accent"}
```

### 3.3 `bilingual` 双语对照

| 项 | 值 |
| --- | --- |
| 必填 | `translation`、`original` 至少一个非空 |
| 可选 | `lang`（16 字） |
| 别名 | `translation→zh/target`；`original→en/source` |
| 上限 | 译文、原文各 100,000 字 |
| 归一化 | 两段都为空 → 整块丢弃；`strip_edges=True` 去首尾空白 |
| Web 渲染 | `.bilingual-block`：译文 `.bilingual-zh` + 原文 `.bilingual-orig` |
| iOS 渲染 | `BilingualBlockView`：可折叠原文、译文/原文分别一键复制 |

```json
{"type": "bilingual", "translation": "部署已完成", "original": "Deployment finished", "lang": "en"}
```

### 3.4 `timeline` 时间线

| 项 | 值 |
| --- | --- |
| 必填 | `items`（数组） |
| 每项字段 | `time`、`title`、`text`、`tone` |
| 别名 | `text→message/desc`；字符串项直接当 `text`；>1e9 的数字时间戳自动转 `HH:MM:SS` |
| 上限 | 30 条；time 32 / title 120 / text 1,000 字 |
| 归一化 | `title` 与 `text` 都空则丢弃该条；`tone` 非法则不写入 |
| Web 渲染 | `.timeline-block`；`compact`（列表 lite）模式只显示前 3 条 |
| iOS 渲染 | `TimelineBlockView`：左侧轴线 + 语义色圆点 |
| 增量能力 | 顶层 `timeline_append` 把新条目**前插**到最前，超 30 截断；`PATCH` 的 `timeline` 是整块替换 |

```json
{"type": "timeline", "items": [
  {"time": 1732953600, "title": "灰度发布", "text": "节点 1/3 已就绪", "tone": "success"}
]}
```

### 3.5 `markdown` 富文本

| 项 | 值 |
| --- | --- |
| 必填 | `text` |
| 别名 | `text→markdown/content` |
| 上限 | 200,000 字（复用 `LIMITS["body"]`） |
| 支持语法 | H1–H3、粗体/斜体/删除线、GFM 表格、`---` 分割线、任务清单、代码块、`![图注](url)` |
| Web 渲染 | `.md-body`，`renderMarkdownInto` 自研渲染器（含灯箱、表格横向滚动） |
| iOS 渲染 | `MarkdownBlockView`：MarkdownUI；未链接该库时降级 `AttributedString` 纯文本 |

与顶层 `body` 的区别：`body` 是固定位置的正文（Web 端同样按 Markdown 渲染）；`markdown` 块可插在任意位置、可出现多次。

```json
{"type": "markdown", "text": "### 检查结果\n| 项目 | 状态 |\n| --- | --- |\n| API | 正常 |\n\n- [x] 灰度完成\n- [ ] 全量发布"}
```

### 3.6 `gallery` 画廊

| 项 | 值 |
| --- | --- |
| 必填 | `images` / `items` / `urls` 任一（也接受逗号分隔字符串） |
| 可选 | `layout` = `grid`（默认）/ `hero` / `stack` |
| 每项字段 | `url`、`caption`；别名 `url→src`、`caption→alt` |
| 上限 | 16 张；caption 160 字 |
| URL 策略 | 仅 http(s) 或本地 `/media/<sha256>.<ext>`；非法 URL 丢弃、跨字段去重 |
| 归一化 | 输出始终带 `images` 数组；只有存在 caption 或显式传 `items` 时才额外输出 `items` |
| Web 渲染 | `.gallery-block.layout-*`，点击进灯箱 |
| iOS 渲染 | `GalleryBlockView`：3 种排版，走 `LocalMediaStore` 离线缓存 |

与顶层 `images` 的区别：顶层图片固定显示在详情页底部；`gallery` 块可插在正文中间并指定排版。

```json
{"type": "gallery", "layout": "hero", "items": [
  {"url": "/media/0a1b...c3.png", "caption": "监控大盘"}
]}
```

> **PATCH 限制**：`gallery` 没有顶层简写覆盖层，更新时须整体替换 `blocks`（见 §6）。

### 3.7 `html` 安全 HTML 排版块

| 项 | 值 |
| --- | --- |
| 必填 | `html`（别名 `content`） |
| 可选 | `mode` = `inline`（默认）/ `sandbox` |
| 上限 | 200,000 字 |
| 顶层简写 | 顶层 `html` 字段可接受对象或纯字符串；或 `format=html` + `body`（`body` 会被清空）；`html_mode` / `htmlMode` 指定 mode。注意 `blocks` 数组内的元素必须是对象，纯字符串元素会被丢弃 |

**双层白名单清洗**（服务端 `_SafeHTMLSanitizer` + Web 客户端 DOM 白名单）：

| 类别 | 契约键 | 说明 |
| --- | --- | --- |
| `inline` 允许标签 | `html_whitelist.inline_allowed_tags` | 61 个：`section/div/h1-h6/p/span/strong/em/a/img/table/.../details/summary` 等 |
| 连内容一起丢弃 | `html_whitelist.drop_content_tags` | `script/noscript/iframe/object/embed/applet/svg/math/template/textarea/title/head` |
| `sandbox` 额外禁标签 | `html_whitelist.sandbox_forbidden_tags` | `script/iframe/frame/form/input/button/select/base/meta/link/...` |
| 安全内联 CSS 属性 | `html_whitelist.safe_css_properties` | Flex/Grid/间距/边框/字号/颜色等，`display` 取值另受 `safe_display_values` 限制 |
| 危险 CSS 片段 | `html_whitelist.dangerous_css_patterns` | `url(`、`expression(`、`javascript:`、`vbscript:`、`@import`、`behavior:`、`-moz-binding` |
| `sandbox` 禁用属性 | `html_whitelist.sandbox_banned_css_properties` | `position/inset/z-index/opacity/pointer-events/top/transform/filter/mask/...`，防点击劫持；连供应商前缀一并剔除 |
| 链接策略 | `html_whitelist.link_policy` | 强制 `noopener noreferrer`；`sandbox` 的 `<a href>` / `<img src>` 仅公网 https |

**两端差异（最容易踩坑）**：

- Web PWA：`inline` 用白名单内联渲染，融入暗黑模式与图片灯箱；`sandbox` 用**空 `sandbox` 的 iframe**（无 `allow-scripts` / `allow-same-origin` / `allow-popups`），固定高度 + 内部滚动，允许自带 `<style>`。
- iOS App：**统一 `SafeHTMLBlockView`（WKWebView，禁用 JavaScript）**，不区分 `inline` / `sandbox`；注入 CSS 变量适配深浅色，通过自定义 `WKURLSchemeHandler` 拦截 `/media/...` 走本地图片，外链仅 https 并拉起 `SFSafariViewController`。

```json
{"type": "html", "mode": "inline", "html": "<section style='display:grid;gap:10px'><h3>日报</h3><p>全量通过</p></section>"}
```

---

## 4. 顶层简写与字段别名

顶层简写键（契约 `top_level_shorthands`）：`metrics` / `progress` / `bilingual` / `timeline` / `html`。它们会在归一化时**追加或合并进 `blocks`**：

- `metrics`：与已有 metrics 块按 key 合并，否则插到数组最前；
- `progress`：替换已有 progress 块（保持视觉位置），否则追加；
- `bilingual`：内容完全相同的块去重后追加；
- `timeline`：替换已有 timeline 块，否则追加；
- `html`：追加一个 html 块；`format=html` + `body` 会转成 html 块并清空 `body`。

**`gallery` 与 `markdown` 没有顶层简写**，必须放进 `blocks` 数组。

块内别名（契约 `block_field_aliases`）：`items→data`、`percent→value`、`translation→zh/target`、`original→en/source`、`text→message/desc`（timeline）或 `→markdown/content`（markdown）、`images→urls`、`url→src`、`caption→alt`、`html→content`；类型别名 `kv→metrics`、`url→open_url`（动作）。

顶层字段别名见契约 `top_level_field_aliases`。

---

## 5. 三种交互动作（`actions`）

与 `blocks` **平级**，最多 8 项，规格见契约 `actions_spec` / `action_limits`：

| `type` | 必填 | 可选 | 别名 / 默认 | 丢弃条件 |
| --- | --- | --- | --- | --- |
| `open_url` | `label`、`url` | `tone` | `type:"url"`、`url→value`；`tone` 默认 `neutral` | `label` 为空、URL 非法 |
| `copy` | `label`、`value` | `tone` | `value→text`；≤ 4,000 字 | `label` 或 `value` 为空 |
| `webhook` | `label`、`url` | `method`、`tone` | `url→value`；`method` ∈ `GET`/`POST`，默认 `POST` | `label` 为空、URL 非公网（SSRF） |

`label` ≤ 48 字，未知 `type` 静默忽略。`webhook` 走服务端代理并做 DNS pinning 的严格 SSRF 校验；`open_url` 允许私网地址（应用内跳转）。

---

## 6. 端点能力差异（已存在的实现边界）

契约 `endpoint_capabilities` 是这部分的机器可读版本，跨端守卫会锁定它。

| 端点 | `blocks` | 顶层简写 | 限制 |
| --- | --- | --- | --- |
| `POST /api/v1/push` | 7 种 | 5 种 | `gallery` / `markdown` 只能走 `blocks` |
| `PUT /api/v1/cards/<key>` | 7 种 | 5 种 | 固定 `mode=upsert` |
| `PATCH /api/v1/cards/<key>` | 可整体替换 | 5 种 + `timeline_append` | 见下 |
| `GET /api/app/messages?lite=1` | 仅 `metrics` + `progress` | — | 见下 |

**PATCH 的具体行为**（`poster/service.py` `patch_card` 约 1580–1651 行）：

1. 若传了 `blocks` 数组，先整体替换；随后叠加简写覆盖层。
2. `metrics`：按 `key` 深度合并（只覆盖显式传入的 `label/value/unit/delta/tone`），记录 `changed_metrics`。
3. `progress` / `bilingual` / `timeline` / `html`：替换或删除整块，保留原视觉槽位。
4. `timeline_append`：新条目前插，超 30 截断。
5. **`gallery` 与 `markdown` 没有简写覆盖层** —— 更新它们必须整体传 `blocks` 数组（或 `markdown` 改走顶层 `body`）。这是当前实现的有意边界，不是 bug；若要扩展，须同步改 §9 的 8 处并重新导出契约。

**lite 列表**（`poster/service.py` `_slim_blocks_for_list` 约 90–111 行）：只保留第一个 metrics 块的前 3 项与第一个 progress 块，其余块全部不下发并置 `truncated=true`。列表页因此不会渲染 HTML / 画廊 / 时间线 / 双语 / Markdown；详情页始终拿完整 `blocks`。

---

## 7. 各端能力递减

契约 `clients` 给出机器可读矩阵：

| 端 | 能显示 | 关键限制 |
| --- | --- | --- |
| Web PWA 详情 | 7 基础块 + 99 Blocks v2/v3/v4（共 106 块）+ 3 动作 + 灯箱 + HTML 双模式 | 未知块 `buildBlockNode` 返回 `null` |
| iOS App 详情 | 全量 106 种原生 SwiftUI 块（含交互式股票 K 线与自由画布）+ 3 动作 | HTML 统一 WKWebView 禁 JS；外链仅 https；未知块 `EmptyView()` |
| Web Push（SW） | `title/body/icon/badge/tag/`**单张** `image`、`copy`、跳转 `url` | 无原生 category 按钮；`media_urls` 只预缓存；≤ 4096 B |
| APNs + NSE | 文本、`icon` 头像、`image` 主图附件、`media_urls`（≤8）、copy category、thread-id、badge | **不渲染任何 block**；`privacy` / `delete` 跳过媒体下载；同源 URL 校验；≤ 4096 B |
| Widget / 灵动岛 / Live Activity | 仅 `progress` + `summary` | 只取 `pinned && !privacy` 前 20 张实时卡 |

APNs / Web Push 载荷超 4096 B 时按 `copy → media_urls → body → subtitle → title` 顺序裁剪。`privacy=true` 全端锁屏脱敏并禁止媒体下载；静默时段把 `active` 降级 `passive` 且不发通知；`is_archive=false` 只发 Web Push 不入库。

---

## 8. 归一化、错误与调试

**核心原则：内容非法不会让推送失败，而是被静默清洗。** 三级防御：

1. 后端 `normalize_blocks` 丢弃非对象块、空 `type`、未知 `type`、空内容块；
2. Web 端 `buildBlockNode` 对未知 `type` 返回 `null`；
3. iOS `PosterBlock.init(from:)` 把未知 `type` 解成 `.unknown`，`BlockRendererView` 渲染 `EmptyView()`。

因此「新增一种块类型必须同时改 4 层」，否则客户端看起来「推送成功但什么都没显示」。

示例：

```jsonc
// 输入
{"blocks": [
  {"type": "kv", "data": {"95": "7.94"}},
  {"type": "progress", "value": 180},
  {"type": "bilingual"},
  {"type": "unknown_block", "text": "x"}
]}
// normalize_push_payload 之后
{"blocks": [
  {"type": "metrics", "items": [{"key": "95", "label": "95", "value": "7.94", "unit": "", "delta": "", "tone": "accent"}]},
  {"type": "progress", "label": "", "percent": 100, "tone": "accent"}
]}
```

真正会返回 4xx/5xx 的是整体层面的错误：载荷不是 JSON 对象（`推送载荷必须为 JSON 对象`）、鉴权失败、跨频道越权更新实时卡、媒体上传超限/格式错误等。**排查「块没显示」时先看 `GET /api/app/messages` 返回的 `blocks` 是否已归一化**，再查客户端渲染。

调试三步：

```bash
# 1. 拿权威契约（含全部别名、上限、端点能力）
curl -s https://your-domain/api/v1/schema | python -m json.tool | head -60

# 2. 推一条测试消息，看归一化结果
curl -s -X POST "https://your-domain/api/v1/push" \
  -H "Authorization: Bearer <PUSH_KEY>" -H "Content-Type: application/json" \
  -d '{"title":"块测试","blocks":[{"type":"kv","data":{"a":"1"}}]}'

# 3. 从详情接口确认入库的 blocks
curl -s "https://your-domain/api/app/messages?limit=1" | python -m json.tool
```

WebUI「推测试」内置 6 个预设（`rich` / `html_card` / `bilingual` / `live_init` / `live_patch` / `otp`），全部走顶层简写键，**没有 `gallery`、没有 `blocks` 混排、没有 `sandbox` / `layout` / `webhook` 示例**，不能当作完整示例库；完整可运行示例见下节。

---

## 9. 新增一种块类型：服务端契约同步清单

服务端契约测试（`tests/test_push_schema_contract.py`）会校验协议常量、归一化逻辑与导出的离线快照完全一致：

| # | 文件 | 要改什么 |
| --- | --- | --- |
| 1 | `poster/schema.py` | `VALID_BLOCK_TYPES` 加类型；`normalize_blocks` 加分派；新增 `normalize_*` 函数；同步 `BLOCK_FIELD_ALIASES` / `BLOCK_LIMITS_SPEC` / `BLOCK_RENDERER_MAP` 与 `PUSH_SCHEMA_V1.blocks_spec` |
| 2 | `poster/service.py` | `_slim_blocks_for_list`（lite 预览是否保留）、`patch_card` 简写覆盖层、`PUSH_SCHEMA_V1.endpoint_capabilities` 对应说明；`derive_summary` 在 `schema.py` 中同步派生顺序 |
| 3 | 文档与契约产物 | `README.md` §2 速查表/能力矩阵、`docs/CONTENT_BLOCKS_GUIDE.md` 本指南；运行 `python tools/export_push_schema.py` 重新导出 `docs/push-schema-v1.json` |
| 4 | 服务端测试 | `tests/test_push_schema_contract.py` 参数化用例与 `tests/test_poster_comprehensive.py` 回归用例 |

**验收清单**

```bash
python3 tools/export_push_schema.py --check
python3 -m unittest discover -s tests -p 'test_*.py'
python3 -m compileall -q poster integrations tools tests
git diff --check
```

**版本演进**（契约 `versioning.policy`）：v1 内只允许向后兼容的追加（新增可选字段、新增块类型并让旧端静默忽略）；删除块类型、改变字段语义或收紧上限属于破坏性变更，必须升 `PUSH_SCHEMA_VERSION`、更换 `spec` 名（如 `poster.push.v2`）并保留旧端点至少一个过渡期。每次契约变更都应在本文件追加变更记录。

### 变更记录

| 日期 | 版本 | 变更 |
| --- | --- | --- |
| 2026-11-30 | v1 | 初版规范化：`PUSH_SCHEMA_V1` 补齐 `actions_spec` / `block_field_aliases` / `top_level_shorthands` / `html_whitelist` / `level_aliases` / `block_limits` / `endpoint_capabilities` / `clients` / `versioning`；落盘 `docs/push-schema-v1.json`；新增跨端同步守卫与七块参数化测试；README §2 升级为逐块字段表。运行时行为不变，PATCH / lite 的既有边界被显式记录。 |

---

## 10. 完整混排示例

```bash
curl -X POST "https://your-domain/api/v1/push" \
  -H "Authorization: Bearer <PUSH_KEY>" \
  -H "Content-Type: application/json" \
  -d '{
    "channel": "release",
    "thread": "发布日报",
    "title": "v2.4.0 灰度日报",
    "body": "所有节点健康检查通过。",
    "tone": "accent",
    "tags": ["发布", "灰度"],
    "blocks": [
      {"type": "markdown", "text": "### 今日发布\n全部节点正常，详见下方指标。"},
      {"type": "metrics", "items": [
        {"key": "qps", "label": "峰值 QPS", "value": "12,480", "delta": "+8%", "tone": "success"},
        {"key": "err", "label": "错误率", "value": "0.02", "unit": "%", "tone": "neutral"}
      ]},
      {"type": "progress", "percent": 75, "label": "灰度进度", "status": "3/4 层"},
      {"type": "timeline", "items": [
        {"time": "16:30:00", "title": "第一批", "text": "节点 1/3 已就绪", "tone": "success"}
      ]},
      {"type": "bilingual", "translation": "发布完成", "original": "Rollout complete", "lang": "en"},
      {"type": "gallery", "layout": "hero", "items": [
        {"url": "https://example.com/dashboard.png", "caption": "监控大盘"}
      ]},
      {"type": "html", "mode": "inline", "html": "<section style=\"display:grid;gap:10px\"><h3>结论</h3><p>可继续放量</p></section>"}
    ],
    "actions": [
      {"type": "open_url", "label": "查看大盘", "url": "https://example.com/dashboard"},
      {"type": "copy", "label": "复制版本号", "value": "v2.4.0"}
    ]
  }'
```

实时卡增量刷新（只更新指标与时间线，复用同一 `card_key`）：

```bash
curl -X PATCH "https://your-domain/api/v1/cards/release-daily" \
  -H "Authorization: Bearer <PUSH_KEY>" \
  -H "Content-Type: application/json" \
  -d '{
    "metrics": {"qps": {"value": "13,102", "delta": "+5%"}},
    "timeline_append": {"title": "第二批", "text": "节点 4/6 已就绪", "tone": "success"},
    "progress": {"percent": 100, "status": "4/4 层"}
  }'
```

> 若这条实时卡需要更新 `gallery` 图片或 `markdown` 正文，请改为传完整 `blocks` 数组整体替换（见 §6）。

---

## 八、自由画布 `card_layout`、股票 K 线与 Blocks v3 / v4（v1.8–v1.10，共 106 种 Block）

自 `v1.8.0` 至 `v1.10.0`，Poster 在原有 7 基础块 + 19 Blocks v2 基础上，新增自由画布、纵列容器 `stack`、原生股票 K 线 `candlestick`、16 种 Blocks v3 与 62 种 Blocks v4，**卡内 Block 总数达到 106 种**，`max_blocks` 上限扩至 **128 块**。

### 8.1 自由实时卡画布 `card_layout`（v1.8.0+）
- `mode`: `"standard" | "free"`（设为 `"free"` 解除列表页强制 `compact` 压缩与 6 块限制）
- `header`: `"standard" | "compact" | "hidden"`（隐藏默认页头后，可用 `banner`、`ticker_strip`、`badges`、`section` 等任意块充当自定义页头）
- `footer`: `"standard" | "hidden"`、`padding`: `"standard" | "compact" | "none"`、`span`: `1 | 2 | "full"`、`spacing`: `0..24`
- 纵列容器 `stack`（别名 `column`/`vstack`）可嵌套进 `row` 实现任意 Bento 拼图；单块支持 `full_preview: true` 与 `height`。

### 8.2 原生交互式股票 K 线 `candlestick`（别名 `kline` / `ohlc`，v1.8.0+）
- 原生 SwiftUI Canvas 渲染 OHLCV 蜡烛、成交量、均线（`MA2–MA200` / `EMA` / `BOLL` / `VWAP`）、副图（`volume` / `macd` / `rsi` / `none`）、美/A股红绿配色（`color_scheme: "us" | "cn"`）、参考线 `reference_lines`、买卖点 `markers` 与辅助统计栏 `stats`。
- 支持手指水平拖动 / 长按十字光标查价与双指缩放；支持 `patch_blocks` 实时推送 `append_candle` / `update_last_candle` Tick。

### 8.3 Blocks v3 专业与生活高阶块（16 种，v1.9.0+）
- **行情交易（3）**：`ticker_strip`、`order_book`、`allocation`
- **高阶图表（4）**：`radar`、`spark_list`、`waterfall`、`bullet`
- **研发与效率（4）**：`checklist`、`diff`、`code`、`kv_grid`
- **生活与富信息（5）**：`weather`、`flight`、`calendar_grid`、`link_card`、`badges`

### 8.4 Blocks v4 跨 11 大行业全覆盖块（62 种，v1.10.0+）
- **金融/量化/理财（7）**：`trade_tape`、`position_card`、`market_breadth`、`funding_rate`、`receipt`、`budget_envelope`、`earnings_event`
- **AI/大模型/Agent/MLOps（6）**：`token_usage`、`agent_trace`、`model_arena`、`eval_matrix`、`training_loss`、`chat_preview`
- **运维/云原生/DevOps（7）**：`topology`、`gantt`、`alert_banner`、`cert_expiry`、`pr_card`、`quota_bars`、`incident_card`
- **高阶通用可视化（7）**：`treemap`、`funnel`、`scatter`、`sankey`、`boxplot`、`year_heatmap`、`mirror_bar`
- **电商/物流/零售（5）**：`package_tracker`、`order_card`、`price_history`、`inventory_grid`、`coupon_pass`
- **智能家居/IoT/能源/车载（6）**：`thermostat`、`energy_flow`、`battery_pack`、`vehicle_status`、`camera_snapshot`、`sensor_strip`
- **医疗/健康/运动（5）**：`vitals_card`、`sleep_stages`、`workout_summary`、`medication_tracker`、`nutrition_macros`
- **体育/媒体/娱乐（5）**：`scoreboard`、`audio_player`、`video_card`、`rating_summary`、`leaderboard`
- **出行/地图/票务（4）**：`map_pin`、`transit_route`、`hotel_booking`、`ticket_qr`（原生二维码）
- **办公/社交/教育（6）**：`approval_card`、`meeting_card`、`poll_results`、`social_post`、`flashcard`（点击翻转）、`kanban_mini`
- **安全/文件/视觉页头（4）**：`otp_code`、`file_attachment`、`quote`、`banner`
