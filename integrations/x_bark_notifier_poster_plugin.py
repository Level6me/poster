"""x-bark-notifier -> Poster 富文本与实时卡片推送适配插件。

可直接放入 x-bark-notifier 或任何 Python 自动化脚本中使用，零额外第三方依赖（仅用标准库 urllib）。
"""
from __future__ import annotations

import ipaddress
import json
from typing import Any
import urllib.parse
import urllib.request


def _is_local_target(base_url: str) -> bool:
    host = (urllib.parse.urlsplit(base_url).hostname or "").strip().lower()
    if host in {"localhost", "127.0.0.1", "::1"}:
        return True
    try:
        ip_obj = ipaddress.ip_address(host)
        return ip_obj.is_loopback or ip_obj.is_private
    except ValueError:
        return False


class PosterClient:
    """轻量级 Poster API 客户端，支持富文本推送、双语推文卡与实时数据卡原地刷新。"""

    def __init__(self, base_url: str, push_key: str, *, timeout: float = 10.0, bypass_proxy: bool | None = None):
        self.base_url = base_url.rstrip("/")
        self.push_key = push_key.strip()
        self.timeout = timeout
        use_direct = _is_local_target(self.base_url) if bypass_proxy is None else bypass_proxy
        self._opener = (
            urllib.request.build_opener(urllib.request.ProxyHandler({}))
            if use_direct
            else urllib.request.build_opener()
        )

    def _request(self, method: str, path: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        url = f"{self.base_url}{path}"
        data = None if payload is None else json.dumps(payload, ensure_ascii=False).encode("utf-8")
        req = urllib.request.Request(url, data=data, method=method)
        req.add_header("Authorization", f"Bearer {self.push_key}")
        req.add_header("Content-Type", "application/json; charset=utf-8")
        req.add_header("User-Agent", "PosterClient/1.0")
        with self._opener.open(req, timeout=self.timeout) as resp:
            raw = resp.read().decode("utf-8")
            return json.loads(raw) if raw else {"ok": True}

    def push(self, payload: dict[str, Any]) -> dict[str, Any]:
        """发送标准富文本/结构化消息。"""
        return self._request("POST", "/api/v1/push", payload)

    def push_bilingual_tweet(
        self,
        *,
        author_name: str,
        author_handle: str,
        translation: str,
        original: str,
        tweet_url: str = "",
        avatar_url: str = "",
        images: list[str] | None = None,
        channel: str = "social",
        thread: str = "",
        tags: list[str] | None = None,
        level: str = "active",
    ) -> dict[str, Any]:
        """推送双语对照推文卡（无 4KB 字符限制，支持多图画廊与一键跳原文）。"""
        blocks: list[dict[str, Any]] = [
            {
                "type": "bilingual",
                "translation": translation.strip(),
                "original": original.strip(),
            }
        ]
        imgs = [u for u in (images or []) if u]
        if imgs:
            blocks.append({"type": "gallery", "images": imgs})

        actions: list[dict[str, Any]] = []
        if tweet_url:
            actions.append({"type": "open_url", "label": "查看原推 ↗", "url": tweet_url, "tone": "accent"})
        if translation:
            actions.append({"type": "copy", "label": "复制译文", "value": translation.strip()})

        return self.push(
            {
                "channel": channel,
                "thread": thread or f"@{author_handle.lstrip('@')}",
                "title": f"{author_name} (@{author_handle.lstrip('@')})",
                "subtitle": "X 社媒动态",
                "summary": translation.strip()[:140] or original.strip()[:140],
                "icon": avatar_url,
                "image": imgs[0] if imgs else "",
                "images": imgs,
                "url": tweet_url,
                "tags": tags or ["X", author_handle.lstrip("@")],
                "blocks": blocks,
                "actions": actions,
                "level": level,
            }
        )

    def upsert_live_card(self, card_key: str, payload: dict[str, Any]) -> dict[str, Any]:
        """创建或全量更新实时数据卡片（默认静默不弹打扰通知）。"""
        body = dict(payload)
        body.setdefault("notify", False)
        return self._request("PUT", f"/api/v1/cards/{urllib.parse.quote(card_key, safe='')}", body)

    def patch_live_card(
        self,
        card_key: str,
        *,
        metrics: dict[str, Any] | list[dict[str, Any]] | None = None,
        progress: dict[str, Any] | int | None = None,
        timeline_append: dict[str, Any] | None = None,
        title: str | None = None,
        footer: str | None = None,
        notify: bool = False,
        level: str = "active",
    ) -> dict[str, Any]:
        """原地静默增量刷新实时卡片（仅 Deep Merge 变化指标，记录趋势曲线，不新增历史记录）。"""
        patch: dict[str, Any] = {"notify": notify, "level": level}
        if metrics is not None:
            patch["metrics"] = metrics
        if progress is not None:
            patch["progress"] = progress
        if timeline_append is not None:
            patch["timeline_append"] = timeline_append
        if title is not None:
            patch["title"] = title
        if footer is not None:
            patch["footer"] = footer
        return self._request("PATCH", f"/api/v1/cards/{urllib.parse.quote(card_key, safe='')}", patch)

    def delete_card(self, card_key: str) -> dict[str, Any]:
        """撤回/删除指定卡片或消息。"""
        return self._request("DELETE", f"/api/v1/cards/{urllib.parse.quote(card_key, safe='')}")
