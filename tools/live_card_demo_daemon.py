#!/usr/bin/env python3
"""Poster 实时卡（2 种模式 × 5 种状态）本地持续推送 Demo 服务。

用法示例：
  # 1. 启动持续实时刷新（默认每 5 秒 PATCH 一次，Ctrl+C 退出）
  POSTER_URL=https://poster.example.com POSTER_KEY=pst_xxx \
    python3 tools/live_card_demo_daemon.py --interval 5

  # 2. 仅初始化/重推全部 10 张复合测试卡后退出
  POSTER_URL=https://poster.example.com POSTER_KEY=pst_xxx \
    python3 tools/live_card_demo_daemon.py --once

  # 3. 一键清理全部 demo-* 测试实时卡
  POSTER_URL=https://poster.example.com POSTER_KEY=pst_xxx \
    python3 tools/live_card_demo_daemon.py --cleanup
"""
from __future__ import annotations

import argparse
from datetime import datetime
import os
from pathlib import Path
import random
import signal
import sys
import time
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from integrations.poster_client import PosterClient, PosterPushError


DEMO_CARD_KEYS: tuple[str, ...] = (
    "demo-p-live-cluster",
    "demo-p-paused-market",
    "demo-p-stale-edge",
    "demo-p-completed-event",
    "demo-p-failed-db",
    "demo-t-live-deploy",
    "demo-t-paused-migration",
    "demo-t-completed-express",
    "demo-t-failed-e2e",
    "demo-t-stale-train",
)

_STOP = False


def _handle_signal(signum: int, _frame: Any) -> None:
    global _STOP
    _STOP = True
    print(f"[{_now_str()}] 收到停止信号 ({signum})，正在退出...", flush=True)


def _now_str() -> str:
    return datetime.now().strftime("%H:%M:%S")


def _upload_demo_images(client: PosterClient) -> tuple[str, str, str]:
    candidates = [
        REPO_ROOT / "outputs" / "pwa_01_livecards.png",
        REPO_ROOT / "outputs" / "inbox_layout_01_full.png",
        REPO_ROOT / "outputs" / "pwa_04_settings_builder.png",
    ]
    urls: list[str] = []
    for path in candidates:
        if path.exists():
            try:
                res = client.upload_media(path)
                if res.get("url"):
                    urls.append(str(res["url"]))
            except PosterPushError as exc:
                print(f"[{_now_str()}] 上传示例图片失败 ({path.name}): {exc}", flush=True)
    img1 = urls[0] if len(urls) > 0 else ""
    img2 = urls[1] if len(urls) > 1 else img1
    img3 = urls[2] if len(urls) > 2 else img1
    return img1, img2, img3


def init_all_cards(client: PosterClient, base_url: str, *, release_no: int = 2048) -> tuple[str, str, str]:
    """初始化/重置 2 种模式 × 5 种状态共 10 张复合内容块实时卡。"""
    img1, img2, img3 = _upload_demo_images(client)

    # 1) persistent × live（常驻实时监控，后续每轮持续刷新折线与时间线）
    client.upsert_live_card("demo-p-live-cluster", {
        "channel": "live-demo/persistent",
        "channel_name": "常驻监控",
        "channel_icon": "📡",
        "channel_color": "accent",
        "card_mode": "persistent",
        "card_state": "live",
        "stale_after": 60,
        "pinned": True,
        "notify": False,
        "level": "active",
        "tone": "success",
        "title": "全球多活网关核心看板",
        "subtitle": "新加坡 / 法兰克福 / 硅谷三区域实时遥测",
        "summary": "QPS 17,200 · P99 36ms · 错误率 0.01% · 持续实时刷新中",
        "tags": ["persistent", "live", "网关", "多活"],
        "copy": "kubectl -n prod get pods -l app=edge-gateway",
        "url": base_url,
        "footer": "常驻监控 · 实时态（live）· 每轮自动刷新指标折线与时间线",
        "blocks": [
            {
                "type": "metrics",
                "title": "核心吞吐与稳定性指标",
                "items": [
                    {"key": "qps", "label": "实时 QPS", "value": "17200", "unit": "req/s", "delta": "+3.2%", "tone": "success"},
                    {"key": "p99", "label": "P99 延迟", "value": "36", "unit": "ms", "delta": "-2ms", "tone": "accent"},
                    {"key": "err", "label": "5xx 错误率", "value": "0.01", "unit": "%", "delta": "平稳", "tone": "success"},
                    {"key": "cpu", "label": "集群负载", "value": "64", "unit": "%", "delta": "+1%", "tone": "warning"},
                ],
            },
            {"type": "progress", "label": "全网弹性配额水位", "percent": 64, "status": "32 / 50 实例在线", "tone": "accent"},
            {
                "type": "html",
                "html": (
                    "<section style=\"padding:10px 12px;border-radius:10px;background:rgba(16,185,129,0.12)\">"
                    "<p style=\"margin:0 0 4px 0\"><strong>SLA 实时承诺达成：99.994%</strong></p>"
                    "<p style=\"margin:0;opacity:0.85\">当前已切换至 HTTP/3 QUIC 优先路由，边缘命中率 <strong>94.8%</strong>。</p>"
                    "</section>"
                ),
            },
            {
                "type": "markdown",
                "text": (
                    "### 区域分流概览\n"
                    "| 区域 | 活跃实例 | 平均 RTT | 健康状态 |\n"
                    "| --- | --- | --- | --- |\n"
                    "| `ap-southeast-1` | 14 | 18 ms | 正常 |\n"
                    "| `eu-central-1` | 10 | 26 ms | 正常 |\n"
                    "| `us-west-2` | 8 | 31 ms | 正常 |"
                ),
            },
            {
                "type": "timeline",
                "title": "近期弹性事件",
                "items": [
                    {"time": _now_str(), "title": "实时遥测流已建立", "text": "本地 Demo 推送器已连接，持续采样中", "tone": "success"},
                ],
            },
            *(
                [{"type": "gallery", "items": [{"url": img1, "caption": "实时监控面板快照"}, {"url": img2, "caption": "流量分布与事件流"}]}]
                if img1 else []
            ),
        ],
        "actions": [
            {"type": "open_url", "label": "打开 Poster 面板", "url": base_url, "tone": "accent"},
            {"type": "copy", "label": "复制排查命令", "value": "kubectl -n prod get pods -l app=edge-gateway"},
        ],
    })

    # 2) persistent × paused（已暂停 / 已休市）
    client.upsert_live_card("demo-p-paused-market", {
        "channel": "live-demo/persistent",
        "card_mode": "persistent",
        "card_state": "paused",
        "state_label": "已休市",
        "tone": "indigo",
        "title": "全球宏观看盘 · 黄金与原油",
        "subtitle": "COMEX 黄金 / 布伦特原油 / 纳指期货",
        "summary": "美股盘后已休市 · COMEX 黄金 $2,684.5 (+0.82%) · 布伦特 $73.40",
        "tags": ["persistent", "paused", "休市", "行情"],
        "footer": "常驻监控 · 暂停态（paused / 自定义文案：已休市）",
        "blocks": [
            {
                "type": "metrics",
                "title": "收盘快照（含盘中走势）",
                "items": [
                    {"key": "gold", "label": "COMEX 黄金", "value": "2684.5", "unit": "USD", "delta": "+0.82%", "tone": "success"},
                    {"key": "brent", "label": "布伦特原油", "value": "73.40", "unit": "USD", "delta": "-0.94%", "tone": "danger"},
                    {"key": "ndx", "label": "纳指 100", "value": "21310", "unit": "pt", "delta": "+0.61%", "tone": "success"},
                    {"key": "dxy", "label": "美元指数", "value": "106.2", "unit": "", "delta": "-0.15%", "tone": "muted"},
                ],
            },
            {
                "type": "bilingual",
                "translation": "美联储最新纪要显示，官员们普遍倾向于采取更渐进的利率调整节奏，避险资产尾盘温和走强。",
                "original": "Latest FOMC minutes indicate officials broadly favor a more gradual pace of rate adjustments, lifting safe-haven assets into the close.",
            },
            {
                "type": "markdown",
                "text": (
                    "### 盘后关键价位备忘\n"
                    "- **黄金支撑 / 阻力**：`$2,650` / `$2,710`\n"
                    "- **原油观察区间**：`$71.80 ~ $75.50`\n"
                    "- **下次自动恢复拉取**：北京时间 `21:30` 美盘开盘"
                ),
            },
            {
                "type": "html",
                "html": (
                    "<div style=\"padding:10px 12px;border-radius:10px;background:rgba(99,102,241,0.12)\">"
                    "<strong>⏸ 休市静默模式</strong>：已自动暂停高频轮询，保留收盘最终折线与盘口快照。"
                    "</div>"
                ),
            },
            {
                "type": "timeline",
                "title": "盘中关键节点",
                "items": [
                    {"time": _now_str(), "title": "收盘锁定快照", "text": "自动切换 card_state=paused（已休市）", "tone": "indigo"},
                    {"time": "02:00", "title": "FOMC 纪要公布", "text": "黄金短线拉升 $18，美元指数小幅回落", "tone": "warning"},
                ],
            },
        ],
        "actions": [
            {"type": "copy", "label": "复制收盘摘要", "value": "黄金 2684.5 (+0.82%) | 布伦特 73.40 (-0.94%) | 纳指 21310 (+0.61%)"},
        ],
    })

    # 3) persistent × stale（stale_after=15s，演示 15 秒无心跳自动跌入已过期态，每 60 秒恢复一次再断联）
    client.upsert_live_card("demo-p-stale-edge", {
        "channel": "live-demo/persistent",
        "card_mode": "persistent",
        "card_state": "live",
        "stale_after": 15,
        "tone": "warning",
        "title": "东京边缘采集节点心跳",
        "subtitle": "ap-northeast-1-collector-03 · stale_after=15s",
        "summary": "停止上报 15 秒后自动标记「已过期」，每 60 秒模拟恢复心跳循环演示",
        "tags": ["persistent", "stale", "心跳", "边缘节点"],
        "footer": "常驻监控 · 超时派生陈旧态（stale，stale_after=15s）",
        "blocks": [
            {
                "type": "metrics",
                "title": "断联前最后遥测",
                "items": [
                    {"key": "rtt", "label": "心跳 RTT", "value": "388", "unit": "ms", "delta": "+240ms", "tone": "danger"},
                    {"key": "loss", "label": "丢包率", "value": "4.2", "unit": "%", "delta": "+3.8%", "tone": "danger"},
                    {"key": "buf", "label": "本地缓冲", "value": "84", "unit": "%", "delta": "偏高", "tone": "warning"},
                ],
            },
            {"type": "progress", "label": "环形日志缓冲占用", "percent": 84, "status": "等待节点重新连回", "tone": "warning"},
            {
                "type": "markdown",
                "text": (
                    "### 最后一次 Agent 日志\n"
                    "```text\n"
                    "WARN  upstream handshake timeout (attempt=3/3, peer=10.24.8.19:443)\n"
                    "WARN  local ring buffer reached 84%, pausing non-critical metrics\n"
                    "```"
                ),
            },
            {
                "type": "html",
                "html": (
                    "<div style=\"padding:10px 12px;border-radius:10px;background:rgba(245,158,11,0.14)\">"
                    "<strong>⏱ 超时监测演示</strong>：设置 <code>stale_after=15</code>，15 秒无新数据自动切换「已过期」徽标。"
                    "</div>"
                ),
            },
            {
                "type": "timeline",
                "title": "心跳状态演变",
                "items": [
                    {"time": _now_str(), "title": "心跳延迟飙升至 388ms", "text": "随后停止上报以触发 stale 派生态", "tone": "warning"},
                ],
            },
        ],
        "actions": [
            {"type": "copy", "label": "复制 SSH 排查命令", "value": "ssh ops@ap-northeast-1-collector-03 'systemctl status poster-agent'"},
        ],
    })

    # 4) persistent × completed
    client.upsert_live_card("demo-p-completed-event", {
        "channel": "live-demo/persistent",
        "card_mode": "persistent",
        "card_state": "completed",
        "state_label": "保障收官",
        "tone": "success",
        "title": "大促零点峰值保障看板",
        "subtitle": "全链路压测与 24h 值守已圆满收官",
        "summary": "峰值 96,400 QPS 零降级 · 支付成功率 99.98% · 全程无 P1/P2 事故",
        "tags": ["persistent", "completed", "大促保障", "复盘"],
        "footer": "常驻监控 · 已完成态（completed / 自定义文案：保障收官）",
        "blocks": [
            {
                "type": "metrics",
                "title": "保障最终战报",
                "items": [
                    {"key": "peak", "label": "零点峰值 QPS", "value": "96.4k", "unit": "req/s", "delta": "+31%", "tone": "success"},
                    {"key": "pay", "label": "支付成功率", "value": "99.98", "unit": "%", "delta": "达标", "tone": "success"},
                    {"key": "inc", "label": "P1/P2 故障", "value": "0", "unit": "起", "delta": "零事故", "tone": "accent"},
                ],
            },
            {"type": "progress", "label": "大促值守全周期", "percent": 100, "status": "6 / 6 保障阶段全部收官", "tone": "success"},
            {
                "type": "markdown",
                "text": (
                    "### 核心亮点复盘\n"
                    "1. **热点缓存预热**提前 2 小时完成，Redis 命中率保持在 **99.4%** 以上。\n"
                    "2. **异步削峰队列**峰值积压 12 秒内全部消化完毕。\n"
                    "3. **自动缩容**按阶梯释放 60% 临时算力。"
                ),
            },
            *(
                [{"type": "gallery", "items": [{"url": img2, "caption": "高峰通知实况"}, {"url": img3, "caption": "策略配置面板"}]}]
                if img2 else []
            ),
            {
                "type": "timeline",
                "title": "保障里程碑",
                "items": [
                    {"time": _now_str(), "title": "值守收官并切回常规水位", "text": "看板标记为 completed（保障收官）", "tone": "success"},
                    {"time": "00:05", "title": "平稳度过 96.4k QPS 峰值", "text": "所有核心链路 P99 < 48ms", "tone": "success"},
                ],
            },
        ],
        "actions": [
            {"type": "copy", "label": "复制战报摘要", "value": "大促保障收官：峰值 96.4k QPS，支付成功率 99.98%，零事故。"},
        ],
    })

    # 5) persistent × failed
    client.upsert_live_card("demo-p-failed-db", {
        "channel": "live-demo/persistent",
        "card_mode": "persistent",
        "card_state": "failed",
        "state_label": "主从中断",
        "tone": "danger",
        "level": "timeSensitive",
        "title": "核心订单库只读副本监控",
        "subtitle": "pg-order-ro-02 · WAL 流复制异常中断",
        "summary": "复制延迟飙升至 210s 后断开，已自动摘除只读流量，需检查 WAL 归档空间",
        "tags": ["persistent", "failed", "数据库", "P1告警"],
        "footer": "常驻监控 · 故障态（failed / 自定义文案：主从中断）",
        "blocks": [
            {
                "type": "metrics",
                "title": "异常时刻关键指标",
                "items": [
                    {"key": "lag", "label": "复制延迟", "value": "210", "unit": "s", "delta": "已断开", "tone": "danger"},
                    {"key": "disk", "label": "WAL 分区余量", "value": "2.1", "unit": "%", "delta": "告急", "tone": "danger"},
                    {"key": "conn", "label": "活跃连接", "value": "0", "unit": "个", "delta": "已摘流", "tone": "warning"},
                ],
            },
            {
                "type": "html",
                "html": (
                    "<section style=\"padding:10px 12px;border-radius:10px;background:rgba(239,68,68,0.14)\">"
                    "<p style=\"margin:0 0 4px 0\"><strong>🚨 自动止损已生效</strong></p>"
                    "<p style=\"margin:0\">读流量已 100% 切至 <code>pg-order-ro-01</code>，主库写入未受影响。</p>"
                    "</section>"
                ),
            },
            {
                "type": "bilingual",
                "translation": "云存储底层检测到该可用区 NVMe 卷吞吐受限，正在调度热迁移，预计 15 分钟内恢复。",
                "original": "Cloud block storage detected NVMe throughput throttling in this AZ; live migration is underway with an ETA of 15 minutes.",
            },
            {
                "type": "markdown",
                "text": (
                    "### 应急处置步骤\n"
                    "1. 检查 `pg_stat_replication` 确认槽位积压大小\n"
                    "2. 清理过期 WAL 归档或扩容 `/var/lib/postgresql/wal`\n"
                    "3. 使用 `pg_basebackup` 重建副本并重新挂载读流量"
                ),
            },
            {
                "type": "timeline",
                "title": "故障时间线",
                "items": [
                    {"time": _now_str(), "title": "流复制断开，进入 failed 态", "text": "requested WAL segment has already been removed", "tone": "danger"},
                    {"time": "07:35", "title": "自动摘除只读副本权重", "text": "健康检查连续 3 次失败触发摘流", "tone": "warning"},
                ],
            },
        ],
        "actions": [
            {"type": "copy", "label": "复制诊断 SQL", "value": "SELECT slot_name, active, pg_wal_lsn_diff(pg_current_wal_lsn(), restart_lsn) FROM pg_replication_slots;"},
        ],
    })

    # 6) process × live（过程任务实时推进，到 100% 自动流转 completed，停留后循环开启新 Release）
    _upsert_deploy_card(client, base_url, img1, release_no=release_no, pct=15)

    # 7) process × paused
    client.upsert_live_card("demo-t-paused-migration", {
        "channel": "live-demo/process",
        "channel_name": "过程任务",
        "channel_icon": "🚀",
        "channel_color": "cyan",
        "card_mode": "process",
        "card_state": "paused",
        "state_label": "待人工审批",
        "tone": "warning",
        "title": "账务核心库在线分片迁移",
        "subtitle": "Migration #884 · 双写一致性校验已通过，等待切换主写",
        "summary": "进度 52% 已暂停 · 差异记录 0 条 · 等待 DBA 点击放行切流",
        "tags": ["process", "paused", "数据库迁移", "人工卡点"],
        "footer": "过程任务 · 暂停态（paused / 自定义文案：待人工审批）",
        "blocks": [
            {"type": "progress", "label": "迁移总进度（暂停卡点）", "percent": 52, "status": "全量+增量追平完毕，等待审批切流", "tone": "warning"},
            {
                "type": "metrics",
                "title": "校验与追平数据",
                "items": [
                    {"key": "rows", "label": "已迁移行数", "value": "48.6M", "unit": "行", "delta": "100%对齐", "tone": "success"},
                    {"key": "diff", "label": "校验差异", "value": "0", "unit": "条", "delta": "零误差", "tone": "success"},
                    {"key": "speed", "label": "当前速率", "value": "0", "unit": "行/s", "delta": "已暂停", "tone": "warning"},
                ],
            },
            {
                "type": "html",
                "html": (
                    "<div style=\"padding:10px 12px;border-radius:10px;background:rgba(245,158,11,0.14)\">"
                    "<strong>⏸ 人工卡点待确认</strong>：请核验下方 3 项清单后批准进入只读切换窗口（预计耗时 8 秒）。"
                    "</div>"
                ),
            },
            {
                "type": "markdown",
                "text": (
                    "### 切流前核验清单\n"
                    "- [x] 源库与目标分片 CRC32 抽样比对 100% 一致\n"
                    "- [x] 回滚反向同步通道已预热\n"
                    "- [ ] 业务方与 DBA 联合签字放行"
                ),
            },
            {
                "type": "timeline",
                "title": "迁移阶段记录",
                "items": [
                    {"time": _now_str(), "title": "自动暂停于切流卡点", "text": "等待工单 CHG-20261205-09 审批", "tone": "warning"},
                    {"time": "07:10", "title": "增量 Binlog 追平延迟 < 50ms", "text": "进入零差异稳态", "tone": "success"},
                ],
            },
        ],
        "actions": [
            {"type": "copy", "label": "复制审批单号", "value": "CHG-20261205-09"},
        ],
    })

    # 8) process × completed（通过 PATCH progress=100 触发自动流转 completed）
    client.upsert_live_card("demo-t-completed-express", {
        "channel": "live-demo/process",
        "card_mode": "process",
        "card_state": "live",
        "auto_unpin_after": 86400,
        "tone": "success",
        "title": "跨境冷链生物样本专递",
        "subtitle": "运单 SF-INT-992081 · 苏黎世 → 上海张江",
        "summary": "全程恒温 3.8°C · 清关放行并完成签收（progress=100 自动流转 completed）",
        "tags": ["process", "completed", "冷链物流", "已签收"],
        "footer": "过程任务 · 完成态（progress=100 自动流转 completed，记录耗时）",
        "blocks": [
            {"type": "progress", "label": "运输履约进度", "percent": 85, "status": "派送员距目的地 1.2 km", "tone": "accent"},
            {
                "type": "metrics",
                "title": "冷链温控与时效",
                "items": [
                    {"key": "temp", "label": "箱内温度", "value": "3.9", "unit": "°C", "delta": "恒温", "tone": "success"},
                    {"key": "hum", "label": "相对湿度", "value": "46", "unit": "%", "delta": "正常", "tone": "accent"},
                    {"key": "dist", "label": "累计里程", "value": "9140", "unit": "km", "delta": "直达", "tone": "muted"},
                ],
            },
            {
                "type": "bilingual",
                "translation": "海关查验与温控记录核对无误，包裹已放行并由张江冷链中心专车完成最终签收。",
                "original": "Customs inspection and temperature log verification passed; shipment cleared and signed by Zhangjiang Cold-Chain Center.",
            },
            {
                "type": "markdown",
                "text": (
                    "### 签收货品清单\n"
                    "| 编号 | 名称 | 温区要求 | 外观检查 |\n"
                    "| --- | --- | --- | --- |\n"
                    "| `BOX-01` | 试剂冷链箱 A | 2~8 °C | 封条完好 |\n"
                    "| `BOX-02` | 温度记录仪套件 | 常温 | 电量 92% |"
                ),
            },
            *(
                [{"type": "gallery", "items": [{"url": img2, "caption": "电子签收回执快照"}, {"url": img3, "caption": "全程温控曲线导出"}]}]
                if img2 else []
            ),
            {
                "type": "timeline",
                "title": "全程物流轨迹",
                "items": [
                    {"time": "07:10", "title": "浦东机场清关放行", "text": "冷链绿色通道 22 分钟完成核验", "tone": "success"},
                    {"time": "昨日 16:40", "title": "苏黎世起飞 LX188", "text": "航空干线恒温舱持续回传", "tone": "accent"},
                ],
            },
        ],
        "actions": [
            {"type": "copy", "label": "复制运单号", "value": "SF-INT-992081"},
        ],
    })
    time.sleep(1.0)
    client.patch_live_card(
        "demo-t-completed-express",
        progress={"label": "运输履约进度", "percent": 100, "status": "本人已签收 · 全程恒温达标", "tone": "success"},
        metrics={"temp": {"value": "3.8", "delta": "均值3.8°C", "tone": "success"}},
        state_label="已签收",
        timeline_append={"title": "收件人已签收", "text": "张江实验室前台验收完毕，温度封条完整", "tone": "success"},
    )

    # 9) process × failed
    client.upsert_live_card("demo-t-failed-e2e", {
        "channel": "live-demo/process",
        "card_mode": "process",
        "card_state": "failed",
        "state_label": "签名失败",
        "tone": "danger",
        "level": "timeSensitive",
        "title": "iOS App Store 归档与回归流水线",
        "subtitle": "Workflow #912 · Poster iOS v1.0.19 (Build 20)",
        "summary": "进度停在 78% · 单元测试 30/30 通过，但 NotificationService 扩展描述文件已过期",
        "tags": ["process", "failed", "iOS构建", "Xcode"],
        "footer": "过程任务 · 失败态（failed / 自定义文案：签名失败）",
        "blocks": [
            {"type": "progress", "label": "构建与发布流水线", "percent": 78, "status": "Archive 签名阶段中止（Exit 65）", "tone": "danger"},
            {
                "type": "metrics",
                "title": "本次构建统计",
                "items": [
                    {"key": "pass", "label": "通过用例", "value": "30/30", "unit": "项", "delta": "100%", "tone": "success"},
                    {"key": "fail", "label": "签名错误", "value": "1", "unit": "处", "delta": "阻塞", "tone": "danger"},
                    {"key": "dur", "label": "已耗时", "value": "4m 18s", "unit": "", "delta": "中断", "tone": "muted"},
                ],
            },
            {
                "type": "html",
                "html": (
                    "<section style=\"padding:10px 12px;border-radius:10px;background:rgba(239,68,68,0.14)\">"
                    "<strong>❌ 失败定位</strong>：目标 <code>NotificationServiceExtension</code> 缺少匹配的 App Store 分发 Profile。"
                    "</section>"
                ),
            },
            {
                "type": "markdown",
                "text": (
                    "### 错误日志摘录\n"
                    "```text\n"
                    "error: Provisioning profile \"Poster_NSE_Dist\" expired on 2026-12-01.\n"
                    "** ARCHIVE FAILED ** (exit code 65)\n"
                    "```"
                ),
            },
            {
                "type": "timeline",
                "title": "阶段执行轨迹",
                "items": [
                    {"time": _now_str(), "title": "xcodebuild archive 失败", "text": "Exit Code 65: Provisioning profile expired", "tone": "danger"},
                    {"time": "07:35", "title": "PosterSharedKit 单元测试全过", "text": "30 passed in 2.4s", "tone": "success"},
                ],
            },
        ],
        "actions": [
            {"type": "copy", "label": "复制重跑命令", "value": "xcodebuild -project ios/Poster.xcodeproj -scheme PosterApp archive"},
        ],
    })

    # 10) process × stale
    client.upsert_live_card("demo-t-stale-train", {
        "channel": "live-demo/process",
        "card_mode": "process",
        "card_state": "live",
        "stale_after": 15,
        "tone": "purple",
        "title": "多模态向量微调训练任务",
        "subtitle": "Run #tr-042 · 8×H100 LoRA SFT · stale_after=15s",
        "summary": "Epoch 4/10 (41%) 后停止上报心跳，15 秒后自动标记「已过期」",
        "tags": ["process", "stale", "模型训练", "GPU"],
        "footer": "过程任务 · 超时派生陈旧态（stale，stale_after=15s）",
        "blocks": [
            {"type": "progress", "label": "训练总步数进度", "percent": 41, "status": "Step 4,100 / 10,000（等待心跳）", "tone": "purple"},
            {
                "type": "metrics",
                "title": "最近一次上报指标",
                "items": [
                    {"key": "loss", "label": "Train Loss", "value": "1.735", "unit": "", "delta": "-0.11", "tone": "success"},
                    {"key": "vram", "label": "显存占用", "value": "71.4", "unit": "GB", "delta": "89%", "tone": "warning"},
                    {"key": "tps", "label": "吞吐速率", "value": "14.2k", "unit": "tok/s", "delta": "稳定", "tone": "accent"},
                ],
            },
            {
                "type": "bilingual",
                "translation": "分布式通信层检测到 Rank 6 梯度同步超过 120 秒未响应，任务心跳上报随之停滞。",
                "original": "NCCL watchdog detected Rank 6 all-reduce timeout exceeding 120s; metric heartbeat reporting has stalled.",
            },
            {
                "type": "markdown",
                "text": (
                    "### 最近保存检查点\n"
                    "- **路径**：`s3://ml-ckpt/poster-embed/step-4000`\n"
                    "- **验证集 MRR@10**：`0.874`（历史最佳）"
                ),
            },
            {
                "type": "timeline",
                "title": "训练关键记录",
                "items": [
                    {"time": _now_str(), "title": "Rank 6 出现 All-Reduce 阻塞", "text": "心跳停止上报，15 秒后自动进入 stale 态", "tone": "warning"},
                    {"time": "07:28", "title": "保存 Checkpoint step-4000", "text": "验证集 MRR@10 提升至 0.874", "tone": "success"},
                ],
            },
        ],
        "actions": [
            {"type": "copy", "label": "复制续训路径", "value": "s3://ml-ckpt/poster-embed/step-4000"},
        ],
    })

    return img1, img2, img3


def _upsert_deploy_card(client: PosterClient, base_url: str, img1: str, *, release_no: int, pct: int) -> None:
    client.upsert_live_card("demo-t-live-deploy", {
        "channel": "live-demo/process",
        "channel_name": "过程任务",
        "channel_icon": "🚀",
        "channel_color": "cyan",
        "card_mode": "process",
        "card_state": "live",
        "state_label": f"灰度 {pct}%",
        "pinned": True,
        "notify": False,
        "level": "active",
        "tone": "accent",
        "title": "Poster v2.0 生产灰度发布",
        "subtitle": f"Release #{release_no} · 蓝绿渐进切流（目标 100%）",
        "summary": f"当前进度 {pct}% · 金丝雀零报错 · 自动推进至 100% 后流转 completed",
        "tags": ["process", "live", "灰度发布", "CI/CD"],
        "footer": "过程任务 · 动态演示（进度 15%→100% 自动完成并循环下一轮）",
        "blocks": [
            {"type": "progress", "label": "灰度流量切分进度", "percent": pct, "status": f"阶段：已放量至 {pct}%", "tone": "accent"},
            {
                "type": "metrics",
                "title": "金丝雀健康度采样",
                "items": [
                    {"key": "canary_err", "label": "金丝雀错误率", "value": "0.00", "unit": "%", "delta": "完美", "tone": "success"},
                    {"key": "canary_rt", "label": "平均响应", "value": "24", "unit": "ms", "delta": "-2ms", "tone": "success"},
                    {"key": "pods", "label": "新版副本", "value": "3/20", "unit": "Pod", "delta": "滚动中", "tone": "accent"},
                ],
            },
            {
                "type": "html",
                "html": (
                    "<div style=\"padding:10px 12px;border-radius:10px;background:rgba(14,165,233,0.12)\">"
                    f"<strong>🚦 流量策略（Release #{release_no}）</strong>：自动灰度放量中，5xx &gt; 0.5% 触发秒级回滚。"
                    "</div>"
                ),
            },
            {
                "type": "markdown",
                "text": (
                    "### 本次发布核心变更\n"
                    "- **实时卡生命周期**：支持 `persistent` / `process` 双模式与 5 态可视化\n"
                    "- **轻量化集成**：单文件零依赖 Python / Node.js 客户端\n"
                    "- **性能提升**：首屏 Bootstrap 响应体积下降 `28%`"
                ),
            },
            {
                "type": "timeline",
                "title": "流水线执行轨",
                "items": [
                    {"time": _now_str(), "title": f"启动 Release #{release_no}", "text": f"初始灰度放量 {pct}%，开始实时监控", "tone": "accent"},
                ],
            },
            *([{"type": "gallery", "items": [{"url": img1, "caption": "新版本实时卡视觉验收"}]}] if img1 else []),
        ],
        "actions": [
            {"type": "open_url", "label": "查看发布流水线", "url": base_url, "tone": "accent"},
            {"type": "copy", "label": "复制版本 Tag", "value": f"v2.0.{release_no}"},
        ],
    })


def cleanup_cards(client: PosterClient) -> None:
    deleted = 0
    for key in DEMO_CARD_KEYS:
        try:
            client.delete_card(key)
            deleted += 1
            print(f"[{_now_str()}] 已删除测试卡: {key}", flush=True)
        except PosterPushError as exc:
            if exc.status == 404:
                continue
            print(f"[{_now_str()}] 删除失败 ({key}): {exc}", flush=True)
    print(f"[{_now_str()}] 清理完成，共删除 {deleted} 张测试卡。", flush=True)


def run_daemon(client: PosterClient, base_url: str, *, interval: float, once: bool) -> None:
    release_no = 2048
    img1, _, _ = init_all_cards(client, base_url, release_no=release_no)
    print(f"[{_now_str()}] 已初始化全部 10 张实时卡（2 模式 × 5 状态）", flush=True)
    if once:
        return

    qps = 17200
    p99 = 36
    cpu = 64
    deploy_pct = 15
    deploy_hold = 0
    tick = 0

    while not _STOP:
        for _ in range(int(max(1, interval * 5))):
            if _STOP:
                return
            time.sleep(0.2)

        tick += 1
        try:
            # 1) 常驻实时卡：持续刷新指标、水位与时间线
            qps = max(12000, min(24000, qps + random.randint(-650, 750)))
            p99 = max(18, min(68, p99 + random.randint(-4, 4)))
            cpu = max(38, min(88, cpu + random.randint(-4, 5)))
            err = round(random.uniform(0.00, 0.04), 3)
            pods_online = max(20, min(48, int(cpu * 0.52)))
            delta_qps = f"{(qps - 17200) / 172.0:+.1f}%"
            patch_kwargs: dict[str, Any] = {
                "metrics": {
                    "qps": {"value": str(qps), "delta": delta_qps, "tone": "success" if qps >= 17000 else "accent"},
                    "p99": {"value": str(p99), "delta": f"{p99 - 36:+d}ms", "tone": "success" if p99 <= 40 else "warning"},
                    "err": {"value": f"{err:.3f}", "tone": "success" if err <= 0.02 else "warning"},
                    "cpu": {"value": str(cpu), "tone": "warning" if cpu >= 75 else "accent"},
                },
                "progress": {"label": "全网弹性配额水位", "percent": cpu, "status": f"{pods_online} / 50 实例在线", "tone": "warning" if cpu >= 75 else "accent"},
            }
            if tick % 3 == 0:
                patch_kwargs["timeline_append"] = {
                    "title": f"采样刷新 QPS {qps}",
                    "text": f"P99 {p99}ms · 5xx {err:.3f}% · 集群负载 {cpu}%",
                    "tone": "success" if p99 <= 42 else "warning",
                }
            r_live = client.patch_live_card("demo-p-live-cluster", **patch_kwargs)

            # 2) 过程实时卡：15% → 100% 逐步推进，到达 100% 自动流转 completed，停留 3 轮后开启新 Release
            if deploy_pct < 100:
                deploy_pct = min(100, deploy_pct + 15)
                new_pods = max(3, min(20, int(deploy_pct / 5)))
                rt = max(16, 26 - deploy_pct // 12)
                if deploy_pct >= 100:
                    r_dep = client.patch_live_card(
                        "demo-t-live-deploy",
                        progress={"label": "灰度流量切分进度", "percent": 100, "status": f"Release #{release_no} 全量发布完成", "tone": "success"},
                        metrics={"canary_rt": {"value": str(rt), "delta": "达标", "tone": "success"}, "pods": {"value": "20/20", "delta": "全量", "tone": "success"}},
                        state_label="发布完成",
                        tone="success",
                        timeline_append={"title": f"Release #{release_no} 全量完成", "text": "进度达 100%，自动流转 completed 并记录耗时", "tone": "success"},
                    )
                    deploy_hold = 3
                else:
                    r_dep = client.patch_live_card(
                        "demo-t-live-deploy",
                        progress={"label": "灰度流量切分进度", "percent": deploy_pct, "status": f"阶段：已放量至 {deploy_pct}%", "tone": "accent"},
                        metrics={"canary_rt": {"value": str(rt), "delta": f"{rt - 24:+d}ms", "tone": "success"}, "pods": {"value": f"{new_pods}/20", "delta": "滚动中", "tone": "accent"}},
                        state_label=f"灰度 {deploy_pct}%",
                        timeline_append={"title": f"灰度放量推进至 {deploy_pct}%", "text": f"新版已就绪 {new_pods}/20 Pod，响应 {rt}ms", "tone": "accent"},
                    )
            else:
                deploy_hold -= 1
                if deploy_hold <= 0:
                    release_no += 1
                    deploy_pct = 15
                    _upsert_deploy_card(client, base_url, img1, release_no=release_no, pct=deploy_pct)
                    r_dep = {"revision": "reset"}
                else:
                    r_dep = {"revision": "hold"}

            # 3) 每 12 轮模拟 stale 节点短暂恢复心跳（15s 后再次自然过期），方便反复观察 live <-> stale
            if tick % 12 == 0:
                rtt = random.randint(42, 95)
                client.patch_live_card(
                    "demo-p-stale-edge",
                    metrics={"rtt": {"value": str(rtt), "delta": "恢复", "tone": "success"}, "loss": {"value": "0.1", "tone": "success"}},
                    timeline_append={"title": "心跳短暂恢复", "text": f"RTT {rtt}ms，15 秒后将再次触发 stale 演示", "tone": "success"},
                )
                loss_val = round(random.uniform(1.45, 1.72), 3)
                client.patch_live_card(
                    "demo-t-stale-train",
                    metrics={"loss": {"value": f"{loss_val:.3f}", "delta": "-0.04", "tone": "success"}},
                    timeline_append={"title": "训练心跳短暂恢复", "text": f"Loss {loss_val:.3f}，15 秒后再次演示 stale", "tone": "accent"},
                )

            print(
                f"[{_now_str()}] tick={tick} cluster(rev={r_live.get('revision')}, qps={qps}, p99={p99}ms) "
                f"deploy(#{release_no}, {deploy_pct}%, rev={r_dep.get('revision')})",
                flush=True,
            )
        except PosterPushError as exc:
            print(f"[{_now_str()}] tick={tick} 推送失败: {exc}", flush=True)


def main() -> None:
    parser = argparse.ArgumentParser(description="Poster 实时卡（2 模式 × 5 状态）持续推送 Demo 服务")
    parser.add_argument("--url", default=os.environ.get("POSTER_URL", ""), help="Poster 服务地址（或设置环境变量 POSTER_URL）")
    parser.add_argument("--key", default=os.environ.get("POSTER_KEY", ""), help="推送密钥（或设置环境变量 POSTER_KEY）")
    parser.add_argument("--interval", type=float, default=5.0, help="实时刷新间隔秒数（默认 5.0）")
    parser.add_argument("--once", action="store_true", help="仅初始化全部 10 张测试卡后退出")
    parser.add_argument("--cleanup", action="store_true", help="一键删除全部 demo-* 测试卡")
    args = parser.parse_args()

    base_url = args.url.strip().rstrip("/")
    push_key = args.key.strip()
    if not base_url or not push_key:
        parser.error("请通过 --url/--key 或环境变量 POSTER_URL/POSTER_KEY 提供服务地址与推送密钥。")

    signal.signal(signal.SIGINT, _handle_signal)
    signal.signal(signal.SIGTERM, _handle_signal)

    client = PosterClient(base_url, push_key, source="live-demo-daemon", timeout=15.0, max_retries=2)
    if args.cleanup:
        cleanup_cards(client)
        return

    run_daemon(client, base_url, interval=max(1.0, args.interval), once=args.once)


if __name__ == "__main__":
    main()
