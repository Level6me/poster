# 推送接口与 API 全量手册

Poster 服务端提供三组 HTTP API：
- **推送与开放接口（`/api/v1/*`、`/p/*`）**：使用推送密钥鉴权（`Authorization: Bearer <PUSH_KEY>`、`X-Poster-Key: <PUSH_KEY>` 或 URL 路径携带）。
- **客户端应用接口（`/api/app/*`）**：供 iOS / iPadOS 原生 App 与兼容客户端使用，支持 `X-Poster-Key`（信箱视图）或用户会话 Cookie / Bearer（管理视图）。
- **基础探针与契约接口（`/health`、`/api/v1/schema`）**：免鉴权开放。

---

## 1. 推送写入与实时卡片接口

| 方法与路径 | 说明 |
| --- | --- |
| `POST /api/v1/push` | 标准 JSON 富文本/结构化推送入口，支持幂等头 `Idempotency-Key` |
| `GET / POST /p/<key>/<title>/<body>` | 极简 URL 推送（支持 1~3 段路径：`<body>` / `<title>/<body>` / `<title>/<subtitle>/<body>` + Query/JSON 标准参数：`channel`/`copy`/`auto_copy`/`icon`/`image`/`url`/`level`/`ttl`/`delay`/`silent` 等） |
| `PUT /api/v1/cards/<card_key>` | 创建或覆盖实时数据卡片（固定 `mode=upsert`、`kind=live_card`） |
| `PATCH /api/v1/cards/<card_key>` | 原地增量刷新实时卡片：按 `key` 深度合并 `metrics`、追加趋势曲线与 `timeline_append`，默认 `notify=false` 静默更新 |
| `DELETE /api/v1/cards/<card_key>` | 按 `card_key` 撤回并删除实时卡片（同步推送静默撤回通知清除锁屏横幅） |
| `DELETE /api/v1/messages/<id_or_card_key>` | 按消息 ID 或 `card_key` 撤回并删除普通消息 |

### 幂等推送机制

调用 `POST /api/v1/push` 时可附带请求头 `Idempotency-Key: <任意唯一串>`：
- 若请求体未显式传 `card_key`，服务端自动生成 `idem-<sha256(Idempotency-Key)[:32]>` 作为 `card_key`；
- 网络重试触发相同 `Idempotency-Key` 时自动按 `UNIQUE(owner_key_id, card_key)` 执行幂等 upsert，避免重复消息与重复响铃。

### 常用推送示例

#### 极简 URL 推送

```bash
curl "https://poster.example.com/p/<PUSH_KEY>/部署通知/生产环境发布成功?group=ops&copy=v2.4.0&level=timeSensitive"
```

#### 标准 JSON 结构化推送

```bash
curl -X POST "https://poster.example.com/api/v1/push" \
  -H "Authorization: Bearer <PUSH_KEY>" \
  -H "Idempotency-Key: deploy-20261203-01" \
  -H "Content-Type: application/json" \
  -d '{
    "channel": "ops",
    "thread": "生产发布",
    "title": "API 网关发布完成",
    "subtitle": "us-east-1 集群",
    "level": "timeSensitive",
    "tags": ["发布", "网关"],
    "metrics": [
      {"key": "qps", "label": "当前 QPS", "value": "12480", "unit": "req/s", "delta": "+8%", "tone": "success"},
      {"key": "err", "label": "错误率", "value": "0.02", "unit": "%", "delta": "-0.01%", "tone": "success"}
    ],
    "actions": [
      {"type": "open_url", "label": "查看监控", "url": "https://grafana.example.com", "tone": "accent"},
      {"type": "copy", "label": "复制版本号", "value": "v2.4.0"}
    ]
  }'
```

#### 实时卡片初始化与增量刷新

```bash
# 初始化
curl -X PUT "https://poster.example.com/api/v1/cards/oil-beijing" \
  -H "Authorization: Bearer <PUSH_KEY>" \
  -H "Content-Type: application/json" \
  -d '{
    "channel": "market",
    "title": "北京油价看板",
    "metrics": [{"key": "95", "label": "95#汽油", "value": "7.94", "unit": "元", "tone": "danger"}]
  }'

# 原地静默刷新（自动写入 history 折线）
curl -X PATCH "https://poster.example.com/api/v1/cards/oil-beijing" \
  -H "Authorization: Bearer <PUSH_KEY>" \
  -H "Content-Type: application/json" \
  -d '{
    "metrics": {"95": {"value": "7.88", "delta": "-0.06", "tone": "success"}},
    "timeline_append": {"title": "油价下调", "text": "95# 汽油下调至 7.88 元", "tone": "success"}
  }'
```

---

## 2. 设备注册与媒体上传接口

| 方法与路径 | 说明 |
| --- | --- |
| `POST /api/v1/register` | 零登录设备注册：自动签发/复用 `pst_` 密钥，绑定 APNs Token 并返回一次性 `device_secret` 与设备会话令牌 |
| `POST /api/v1/media` | 上传图片（PNG/JPEG/WebP/GIF，单图 `<= 5MB`），支持 `multipart/form-data`、原始二进制流与 JSON Base64；按 SHA-256 去重返回 `/media/<sha256>.<ext>` |
| `GET /media/<id>` | 读取已上传媒体（Capability URL，响应头 `Cache-Control: private, no-store`，若启用阅后即焚则从首次读取开始计时销毁） |
| `GET /api/v1/schema` | 返回机器可读的 `poster.push.v1` 完整 JSON 契约（免鉴权） |
| `GET /health` | 服务健康检查（免鉴权，供 Docker / 反代探针使用） |

---

## 3. 客户端应用接口（`/api/app/*`）

### 认证与会话

| 方法与路径 | 说明 |
| --- | --- |
| `GET /api/app/auth/status` | 查询当前鉴权模式、是否需要登录、当前会话角色 |
| `POST /api/app/auth/login` | 使用 `POSTER_ADMIN_PASSWORD` 登录获取管理会话（HttpOnly Cookie + Bearer Token） |
| `POST /api/app/auth/refresh` | 续期当前有效会话令牌 |
| `POST /api/app/auth/logout` | 登出并吊销当前令牌 |
| `POST /api/app/auth/revoke-all` | 递增全局 `session_epoch`，一键令所有历史管理会话失效 |

### 数据读取与实时流

| 方法与路径 | 说明 |
| --- | --- |
| `GET /api/app/bootstrap` | 首屏聚合接口（参数 `include_feed=1&limit=30`），一次性返回 `channels`、`devices`、`keys`、`unread`、`apns`、`settings`、`vapid_public_key`、`mailbox` 及首批消息/实时卡 |
| `GET /api/app/stream` | SSE 实时事件流（支持 `Last-Event-ID` 断线重连检测） |
| `GET /api/app/messages` | 分页查询消息列表，支持 `channel`（传父分类 ID 自动包含全部子分类）、`thread`、`tag`、`kind`、`unread=1`、`starred=1`、`include_hidden=1`、`q`（FTS5 全文检索）、`limit`、`offset`、`lite=1` |
| `GET /api/app/threads` | 按话题线程聚合查询消息流（传父分类 `channel` 自动包含子分类；返回 `is_thread`、`count`、`unread`、`latest`） |
| `GET /api/app/messages/<id>` | 获取单条完整消息（含全部未裁剪的 `blocks`、`body`、`history`） |
| `GET /api/app/cards` | 获取全部实时数据卡片列表 |
| `GET /api/app/channels` | 获取频道列表及父子层级统计（含 `parent_id`、`icon_locked`、聚合 `unread`/`total`/`live_cards` 与直属 `direct_unread` 等） |
| `GET /api/app/devices` | 获取当前可见设备订阅列表（含 `e2e_enabled`、`last_push_ok_at`、`last_push_status`、`push_sent_count`、`push_failed_count`、`apns_sent_count`、`apns_failed_count`） |
| `GET /api/admin/devices` | 管理员查看全站设备订阅与每台设备的累计 **`APNs 转发`** 成功/失败计数（Web 后台 `/admin` → 「设备」页实时展示） |
| `GET /api/app/keys` | 获取推送密钥列表（设备视角仅返回自身密钥） |

### 写操作与管理接口

| 方法与路径 | 说明 |
| --- | --- |
| `POST /api/app/messages/<id>/(read\|unread\|star\|pin)` | 单条消息已读/未读/收藏/置顶变更，返回权威 `unread` 与 `channels` |
| `POST /api/app/messages/read-all` | 一键全部已读（可选按 `channel` 限定；传父分类时同步将全部子分类消息标为已读） |
| `DELETE /api/app/messages/<id_or_key>` | 删除消息或实时卡 |
| `POST /api/app/channels` / `DELETE /api/app/channels/<id>` | 创建/更新频道（支持 `parent_id` 指定父分类，最多三级、Emoji 或图片 URL `icon`、`icon_locked` 锁定图标防推送覆写、免打扰 `quiet_start`/`quiet_end`、保留天数、收件箱可见性）或级联删除频道（同步删除该频道下所有多级子频道与全部消息、实时卡和卡片历史，不再转入 `default`） |
| `POST /api/app/channels/<id>/clear` | 按 `scope`（`all` 全部 / `inbox` 仅普通消息 / `live_cards` 仅实时卡，默认兼容 `include_live_cards`）清空指定频道及其下所有多级子分类在当前信箱内的对应内容并清理 FTS 与卡片历史，返回 `{ok, channel, scope, deleted, unread, channels}` |
| `POST /api/app/devices` / `PUT / DELETE /api/app/devices/<id>` | 注册/修改/删除 Web Push 或 APNs 设备订阅 |
| `POST /api/app/devices/unsubscribe` / `apns/unsubscribe` | 注销 Web Push 或 APNs 设备订阅 |
| `POST /api/app/devices/live-activity` / `live-activity/unregister` | （兼容保留，默认关闭）绑定或注销远程 Live Activity 令牌；仅在显式设置 `POSTER_APNS_LIVE_ACTIVITY_ENABLED=1` 时启用 |
| `POST /api/app/devices/<id>/test` | 向指定设备发送诊断测试推送 |
| `POST /api/app/keys` / `DELETE /api/app/keys/<id>` | 创建（可选 `channel_scope`）或删除推送密钥 |
| `PUT /api/app/settings` | 更新系统级配置（`vapid_subject`，仅管理员） |
| `POST /api/app/actions/webhook` | 服务端代发消息内 `webhook` 交互动作（带严格公网 SSRF 校验） |
| `POST /api/app/push-test` | 从应用内发送测试富文本推送 |
