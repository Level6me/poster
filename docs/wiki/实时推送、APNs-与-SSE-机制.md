# 实时推送、APNs 与 SSE 机制

Poster 服务端同时维护三条实时触达通道：**原生 iOS APNs（HTTP/2）**、**Web Push（RFC 8291 / VAPID）**与 **SSE 实时事件流**，并在紧急告警时支持 **Bark 兜底响铃**。

---

## 1. 原生 iOS APNs（`poster/apns.py`）

### 认证与连接复用
- 使用 Apple **Token-Based Authentication (ES256 JWT)**，免证书每年续期。
- `.p8` 私钥（EC P-256）解析后在内存缓存；签发的 JWT 每 **45 分钟**自动轮换（低于 Apple 60 分钟硬上限）。
- 通过 `httpx[http2]` 维护持久化 HTTP/2 连接池，自动按每台设备上报的 `apns_env` 路由至：
  - 生产环境：`https://api.push.apple.com`
  - 开发/沙盒环境：`https://api.sandbox.push.apple.com`

### 4KB 载荷保障与多媒体富通知
- 构造载荷时自动设置 `"mutable-content": 1`，唤醒 iOS 端 `NotificationServiceExtension (NSE)` 下载并缓存来源头像（`INSendMessageIntent`）与首图附件。
- 若序列化后 JSON 超过 APNs 4096 字节上限，自动按 UTF-8 安全截断预览摘要，确保推送绝不因超长被 Apple 拒收。
- 收到 Apple 返回 `Unregistered` / `BadDeviceToken` / `DeviceTokenNotForTopic` / `TopicDisallowed` 时，服务端自动将对应设备标记失效，避免无效重试。

### iOS 灵动岛（Live Activity）后台更新
- 客户端开启灵动岛后调用 `POST /api/app/devices/live-activity` 上报 ActivityKit Push Token 及绑定的 `card_key`。
- 服务端在收到该 `card_key` 的 `PUT` / `PATCH` 更新时，自动向 `apns-topic: <bundle_id>.push-type.liveactivity` 发送 `apns-push-type: liveactivity` 推送，携带 `progress.percent`、`progress.status`、`summary`，实现 App 挂起状态下的锁屏实时进度刷新。
- 若实时卡被删除或置为 `privacy: true`，自动下发结束信号并注销令牌。

### 静默撤回与角标同步
- 删除消息（`DELETE /api/v1/messages/<id>` 或推送 `delete: true`）时，服务端发送 `apns-push-type: background`（`content-available: 1`，优先级 `5`）静默推送，通知 iOS 端自动撤回锁屏栏旧通知并同步最新未读角标。

---

## 2. Web Push（`poster/webpush.py`）

- 纯 Python `cryptography` 实现 **RFC 8291 (`aes128gcm`)** 端到端载荷加密与 **RFC 8292 (`VAPID ES256`)** 签名，无需安装 `pywebpush` 或额外 C 扩展。
- 首次启动自动生成并持久化 VAPID P-256 密钥对，通过 `GET /api/app/bootstrap` 向 PWA 下发 `vapid_public_key`。
- `card_key` 自动映射为 Web Push `Topic` 请求头，实现同一任务更新时在浏览器/iOS PWA 通知栏中自动覆盖折叠。
- 遇到推送网关返回 `404` / `410` 时自动清理失效订阅。

---

## 3. SSE 实时事件流（`GET /api/app/stream`）

客户端连接 `GET /api/app/stream`（携带 `X-Poster-Key` 或管理会话）即可获得毫秒级实时更新：

- **按信箱定向投递**：事件总线为每个在线连接维护独立队列，按 `owner_key_id` 精准投递，杜绝跨信箱串话。
- **断线重连补同步 (`resync`)**：支持标准 HTTP `Last-Event-ID` 头；服务端检测到断线重连或队列溢出时，会在首帧 `connected` 事件下发 `{"unread": N, "resync": true}`，客户端收到后自动执行全量补偿同步。
- **标准 SSE 事件类型**：
  - `connected`：建连确认、当前权威未读数、`resync` 标记
  - `message_new`：新消息入库
  - `message_update`：消息状态变更（已读/收藏/置顶/更新）
  - `message_delete`：消息或实时卡删除撤回
  - `card_patch`：实时卡局部刷新（附带 `changed_metrics` 字段驱动指标跳动高亮）
  - `channel_update`：频道列表与未读汇总变更
  - `badge_sync`：跨端已读后全局角标同步

---

## 4. 免打扰时段与 Bark 紧急兜底

- **频道级免打扰（Quiet Hours）**：每个频道支持独立配置 `quiet_start` / `quiet_end`（`HH:MM`，支持跨午夜如 `23:00 - 08:00`，按容器 `TZ` 时区判定）。窗口内 `level=active` 的普通消息自动降级为 `passive`，而 `timeSensitive` 与 `critical` 正常穿透提醒。
- **Bark 紧急兜底**：配置 `POSTER_CRITICAL_BARK_URL`（或在管理员系统设置填写）后，收到 `level=critical` 紧急告警时，即使 Web Push / APNs 超时，服务端也会经 `poster/outbound.py` 并发触发 Bark 响铃兜底。
