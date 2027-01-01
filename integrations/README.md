# Poster 轻量化推送客户端（`integrations/`）

本目录提供**单文件、零第三方依赖**的 Poster 推送客户端，直接拷贝对应文件到你的项目中即可接入 `poster.push.v1` 协议：

| 文件 | 运行环境 | 依赖 | 特性 |
| --- | --- | --- | --- |
| `poster_client.py` | Python 3.10+ | 仅标准库 `urllib` | 指数退避重试、确定性幂等 `card_key`、`Idempotency-Key`、内网自动绕过代理、实时卡与图片上传 |
| `poster_client.mjs` | Node.js 18+ (ESM) | 仅内置 `fetch` / `node:crypto` | 指数退避重试、确定性幂等 `card_key`、`Idempotency-Key`、实时卡与图片上传 |

---

## Python 快速示例

```python
from poster_client import PosterClient

client = PosterClient("https://poster.example.com", "pst_your_push_key", source="my-service")

# 1. 极简文本推送
client.push_text("构建完成", "v1.10.3 已部署至生产环境", channel="ci", tone="success")

# 2. 结构化富文本推送（支持全量 106 种原生 Block）
client.push({
    "channel": "ops",
    "title": "节点告警",
    "level": "timeSensitive",
    "blocks": [
        {"type": "stat_grid", "columns": 2, "items": [
            {"label": "CPU", "value": "92", "unit": "%", "tone": "danger"},
            {"label": "内存", "value": "68", "unit": "%", "tone": "warning"},
        ]},
    ],
})

# 3. 实时卡片创建与静默增量刷新（支持自由画布 card_layout）
client.upsert_live_card("job-42", {
    "channel": "ci",
    "title": "发布任务 #42",
    "card_mode": "process",
    "card_state": "live",
    "card_layout": {"mode": "free", "max_preview_units": 4},
})
client.patch_live_card("job-42", progress=100, state_label="发布完成", notify=True)

# 4. 上传图片并附带推送
media = client.upload_media("./report.png")
client.push_text("巡检报告", channel="ops", image=media["url"])
```

## Node.js 快速示例

```js
import { PosterClient } from "./poster_client.mjs";

const client = new PosterClient("https://poster.example.com", "pst_your_push_key", {
  source: "my-service",
});

await client.pushText("构建完成", "v1.10.3 已部署至生产环境", { channel: "ci", tone: "success" });
await client.upsertLiveCard("job-42", { channel: "ci", title: "发布任务 #42", card_mode: "process", card_state: "live" });
await client.patchLiveCard("job-42", { progress: 100, state_label: "发布完成", notify: true });
```
