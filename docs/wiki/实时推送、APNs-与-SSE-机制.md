# 实时推送、APNs 端到端加密与 SSE 机制

Poster 服务端同时维护三条实时触达通道：**原生 iOS APNs（HTTP/2 + RFC 9180 HPKE 端到端加密）**、**Web Push（RFC 8291 / VAPID）**与 **SSE 实时事件流**。

---

## 1. 原生 iOS APNs 与端到端加密（`poster/apns.py` & `poster/hpke_crypto.py`）

### 1.1 端到端加密通知架构（RFC 9180 HPKE）
当客户端通过默认官方 APNs 中继接收离线推送时，Poster 采用**逐设备非对称加密**确保中继与 Apple 均无法读取通知内容：

- **加密算法套件**：标准 **RFC 9180 HPKE Base Mode**（`DHKEM(X25519, HKDF-SHA256) + HKDF-SHA256 + AES-256-GCM`），`info = poster-apns-e2e-v1`，`AAD = poster-e2e-v1|{kid}|alert`（防篡改与协议降级）。
- **密钥管理与隔离**：
  - iOS 17+ 客户端首次接入时在本地生成独立 `X25519` 密钥对；
  - 私钥仅写入主 App 与 `NotificationServiceExtension (NSE)` 共享钥匙串分组（`kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`），禁止云备份迁移出本机，且本地保留最近 2 代历史密钥以平滑过渡换钥窗口；
  - 仅 32 字节原始公钥与 `kid` 随设备注册接口上传至用户自己的服务端数据库（`devices.enc_pub_key` / `enc_key_id`）。
- **逐设备独立加密与 4KB 预算裁剪**：
  - 发送 `alert` 推送时，服务端为每台已上报公钥的设备单独执行 HPKE 加密（多台设备收到的密文互不相同，互不可解）；
  - 加密前自动将内部明文 JSON 裁剪至 `<= 2700` 字节，确保 Base64url 封装后的整包 APNs 载荷严格 `<= 4096` 字节，绝不触发 Apple `PayloadTooLarge`。
- **脱敏外层载荷结构示例**：
  ```json
  {
    "aps": {
      "alert": { "title": "Poster", "body": "收到一条新消息" },
      "mutable-content": 1,
      "badge": 3,
      "sound": "default"
    },
    "poster": {
      "v": 2,
      "e2e": 1,
      "alg": "hpke-x25519-sha256-aes256gcm",
      "kid": "k_a1b2c3d4e5f6",
      "enc": "<base64url-32B-ephemeral-key>",
      "ct": "<base64url-aes256gcm-ciphertext>"
    }
  }
  ```
- **隐私边界透明说明**：
  - **严格加密隐藏**：标题、副标题、正文、频道名称、`thread-id` 分组、消息 ID、卡片键 `card_key`、`copy` 验证码、标签 `tag`、链接与媒体路径均在密文内，中继与 Apple 无法读取；
  - **协议层必然可见元数据**：目标设备的 APNs 路由令牌（中继仅转发不落明文日志）、推送时间/频率、未读角标数值、声音/中断级别与密文体积区间（≤ 4KB）。
- **本地离线秒级解密（支持纯内网部署）**：
  - iOS NSE 收到密文推送后使用原生 `CryptoKit.HPKE` 在本地 `<1ms` 完成解密，恢复完整标题/正文/频道分组与一键复制，并增量刷新未读桌面小组件；
  - 即使服务端部署在家庭 NAS 或纯内网且无公网域名，外网同样可离线解密显示完整通知文本；
  - 若消息标记 `privacy: true` 或用户开启了本地「锁屏隐藏预览」，解密后仍严格维持锁屏占位，不绕过隐私防偷窥保护。

### 1.2 加密策略与三种推送接入模式
| 配置项 | 可选值 / 默认值 | 说明 |
| --- | --- | --- |
| `POSTER_APNS_E2E_MODE` | `auto`（默认） / `strict` / `off` | `auto`：设备已上报公钥则自动 HPKE 加密，未上报时兼容旧版 App；`strict`：强制端到端加密，无公钥或加密失败绝不回退明文；`off`：关闭 |
| `POSTER_APNS_RELAY_URL` | 内置官方中继 / 自定义 URL / `off` | 默认免配置开箱可用；设为 `off` 关闭 APNs；填写本地 `.p8` 凭据时自动直连 Apple HTTP/2 |
| `POSTER_APNS_LIVE_ACTIVITY_ENABLED` | `0`（默认关闭） | 默认关闭远程灵动岛/实时活动 APNs 推送 |

- **自建 `.p8` 直连**：配置 `POSTER_APNS_KEY_PATH` / `POSTER_APNS_KEY_P8` 后自动切换直连 Apple HTTP/2，采用 ES256 JWT（每 45 分钟自动轮换），自动按设备 `apns_env` 路由生产/沙盒环境。
- **失效令牌自动清理**：收到 Apple 返回 `Unregistered` / `BadDeviceToken` / `DeviceTokenNotForTopic` / `TopicDisallowed` 时自动停用对应设备。

### 1.3 为何取消灵动岛 / 远程 Live Activity
- iOS 系统不允许 `NotificationServiceExtension` 拦截或解密 `apns-push-type: liveactivity` 推送，导致远程灵动岛载荷无法端到端加密；
- 为保证推送中继 **100% 零业务明文过境**，服务端默认关闭远程 Live Activity 推送，中继默认拒绝 `liveactivity` 请求，iOS 客户端同步移除灵动岛与实时活动入口；
- **App 内实时状态卡片（Live Card）**与**桌面/锁屏小组件（Widget）**均直连用户自建服务器（不经中继明文传输），100% 完整保留。

### 1.4 静默撤回与角标同步
- 删除消息（`DELETE /api/v1/messages/<id>` 或推送 `delete: true`）时，服务端发送 `apns-push-type: background`（`content-available: 1`，优先级 `5`）静默推送，通知 iOS 端自动撤回锁屏栏旧通知并同步未读角标（自动排除 `passive` 级别消息）。

### 1.5 离线投递持久化 Outbox、每设备转发计数与语义边界（`v1.7.2`–`v1.10.3`）
- **轻量持久化 Outbox（`delivery_outbox`）**：每条离线提醒在投递前记录 `msg_id + device_id`（**不重复落盘消息明文或密文**），首轮送达后立即清理，常态零膨胀；遇到网络超时、`429`/`5xx` 等瞬时故障时按 **`5s → 30s → 120s`** 最多退避重试 3 次，并在进程意外重启时自动恢复未完成任务。
- **TTL 防延迟打扰**：单条提醒默认投递有效窗口为 `600s`（可通过 `POSTER_OUTBOX_TTL_SECONDS` 调整）；超窗后自动标为 `expired` 放弃弹窗，避免数小时后突然补炸（完整消息始终保留在服务端，打开 App 自动同步）。
- **每设备 APNs 转发计数（`v1.10.3`）**：`devices` 表持久化记录每台设备的 `push_sent_count`（累计送达次数）与 `push_failed_count`（最终失败次数，瞬时重试不重复计失败），并在 Web 管理后台 `/admin` → 「设备」页的 **`APNs 转发`** 列实时展示，便于排查单台设备的推送触达情况。
- **端到端加密通知点击跳转**：iOS 客户端在点击 HPKE 密文通知时，于主 App 内直接调用本机共享钥匙串私钥 `<1ms` 本地离线解包还原 `id / card_key / kind` 并精准跳转对应消息或实时卡（全程不经服务端解密、不降级加密强度）。
- **投递语义区分**：设备诊断中的「已提交 APNs（`last_push_ok_at`）」表示 Apple 推送网关已受理请求，最终是否亮屏弹窗仍受设备专注模式、系统通知权限、网络与 NSE 超时限制；`critical` 紧急告警依赖 Apple Critical Alerts 权限，未授权时自动降级为普通/时效通知。

---

## 2. Web Push（`poster/webpush.py`）

- 纯 Python `cryptography` 实现 **RFC 8291 (`aes128gcm`)** 端到端载荷加密与 **RFC 8292 (`VAPID ES256`)** 签名，无需额外第三方依赖。
- 首次启动自动生成并持久化 VAPID P-256 密钥对，通过 `GET /api/app/bootstrap` 下发公钥。
- 遇到推送网关返回 `404` / `410` 时自动清理失效订阅。

---

## 3. SSE 实时事件流（`GET /api/app/stream`）

客户端直连自建服务器 `GET /api/app/stream` 获取毫秒级实时状态同步：

- **按信箱定向投递**：事件总线按 `owner_key_id` 隔离队列，杜绝跨信箱串话。
- **断线重连补同步 (`resync`)**：支持标准 HTTP `Last-Event-ID` 头与 15s 心跳保活，超出增量窗口自动触发全量补偿同步。
- **标准 SSE 事件类型**：`connected`、`message_new`、`message_update`、`message_delete`、`card_patch`、`channel_update`、`badge_sync`。

---

## 4. 免打扰时段（Quiet Hours）

- **频道级免打扰**：每个频道支持独立配置 `quiet_start` / `quiet_end`（`HH:MM`，支持跨午夜，按服务端 `TZ` 时区判定）。窗口内 `level=active` 自动降级为 `passive`，`timeSensitive` 与 `critical` 正常穿透提醒。
