"""Poster 轻量级 Python 推送客户端（poster.push.v1）。

单文件、零第三方依赖（仅使用 Python 标准库），可直接拷贝到任意 Python 项目中使用。
内置功能：
- 指数退避 + jitter 有界重试（仅重试 408/425/429/5xx 与网络异常，遵循 Retry-After）
- 自动生成确定性幂等 card_key 与 Idempotency-Key，避免网络重试产生重复消息
- 本机/私有网段自动绕过系统代理
- 支持标准推送、极简文本推送、实时数据卡片（含 live_status/live_mode）、撤回与图片上传
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import mimetypes
from pathlib import Path
import random
import re
import socket
import time
from typing import Any
import urllib.error
import urllib.parse
import urllib.request


# 仅对瞬时故障重试；其余 4xx 属于参数/鉴权错误，应立即失败。
_RETRYABLE_STATUS = frozenset({408, 425, 429, 500, 502, 503, 504})
_CARD_PATH_RE = re.compile(r"/api/v1/cards/([^/?]+)")


class PosterPushError(RuntimeError):
    """推送请求失败异常，携带 HTTP 状态码与是否可重试语义。"""

    def __init__(self, message: str, *, status: int | None = None, retryable: bool = False):
        super().__init__(message)
        self.status = status
        self.retryable = retryable


def _is_local_target(base_url: str) -> bool:
    host = (urllib.parse.urlsplit(base_url).hostname or "").strip().lower()
    if host in {"localhost", "127.0.0.1", "::1"}:
        return True
    try:
        ip_obj = ipaddress.ip_address(host)
        return ip_obj.is_loopback or ip_obj.is_private
    except ValueError:
        return False


def _detect_image_content_type(data: bytes, filename: str = "") -> str:
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if data.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if data.startswith((b"GIF87a", b"GIF89a")):
        return "image/gif"
    if len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "image/webp"
    if filename:
        guessed, _ = mimetypes.guess_type(filename)
        if guessed:
            return guessed
    return "application/octet-stream"


class PosterClient:
    """轻量级 Poster 标准 v1 HTTP 客户端。"""

    def __init__(
        self,
        base_url: str,
        push_key: str,
        *,
        source: str = "poster-client",
        timeout: float = 10.0,
        bypass_proxy: bool | None = None,
        max_retries: int = 3,
        backoff_base: float = 0.5,
        backoff_max: float = 8.0,
    ):
        self.base_url = base_url.rstrip("/")
        self.push_key = push_key.strip()
        self.source = source.strip() or "poster-client"
        self.timeout = timeout
        self.max_retries = max(0, int(max_retries))
        self.backoff_base = max(0.0, float(backoff_base))
        self.backoff_max = max(self.backoff_base, float(backoff_max))
        use_direct = _is_local_target(self.base_url) if bypass_proxy is None else bypass_proxy
        self._opener = (
            urllib.request.build_opener(urllib.request.ProxyHandler({}))
            if use_direct
            else urllib.request.build_opener()
        )

    @staticmethod
    def _card_key_for(path: str, payload: dict[str, Any] | None) -> str:
        """优先提取业务 card_key 作为幂等键，保证同一卡片的重试可去重。"""
        if payload:
            for key in ("card_key", "collapse_key", "collapseKey", "id"):
                value = payload.get(key)
                if value:
                    return str(value)
        match = _CARD_PATH_RE.search(path)
        return urllib.parse.unquote(match.group(1)) if match else ""

    def _stable_card_key(self, payload: dict[str, Any]) -> str:
        """基于 source + 规范化 payload 生成确定性幂等 card_key（auto-<sha256[:32]>）。"""
        canonical = json.dumps(
            payload, sort_keys=True, ensure_ascii=False, separators=(",", ":"), default=str
        )
        digest = hashlib.sha256((self.source + "\n" + canonical).encode("utf-8")).hexdigest()
        return f"auto-{digest[:32]}"

    def _retry_delay(self, attempt: int, retry_after: str | None = None) -> float:
        delay = min(self.backoff_max, self.backoff_base * (2 ** attempt))
        delay *= random.uniform(0.5, 1.0)
        if retry_after:
            try:
                delay = max(delay, min(float(retry_after), self.backoff_max * 2))
            except (TypeError, ValueError):
                pass
        return delay

    def _send_raw(
        self,
        method: str,
        path: str,
        *,
        data: bytes | None = None,
        content_type: str = "application/json; charset=utf-8",
        idempotency_key: str = "",
    ) -> dict[str, Any]:
        url = f"{self.base_url}{path}"
        attempts = self.max_retries + 1
        last_error: PosterPushError | None = None

        for attempt in range(attempts):
            req = urllib.request.Request(url, data=data, method=method)
            req.add_header("Authorization", f"Bearer {self.push_key}")
            if data is not None and content_type:
                req.add_header("Content-Type", content_type)
            req.add_header("User-Agent", "PosterClient/1.1")
            if idempotency_key:
                req.add_header("Idempotency-Key", idempotency_key)
            try:
                with self._opener.open(req, timeout=self.timeout) as resp:
                    raw = resp.read().decode("utf-8")
                    return json.loads(raw) if raw else {"ok": True}
            except urllib.error.HTTPError as exc:
                detail = exc.read().decode("utf-8", "replace")[:300]
                retryable = exc.code in _RETRYABLE_STATUS
                last_error = PosterPushError(
                    f"HTTP {exc.code}: {detail}", status=exc.code, retryable=retryable
                )
                if not retryable or attempt == attempts - 1:
                    raise last_error from None
                time.sleep(self._retry_delay(attempt, exc.headers.get("Retry-After")))
            except (urllib.error.URLError, TimeoutError, socket.timeout, OSError) as exc:
                last_error = PosterPushError(f"网络错误: {exc}", retryable=True)
                if attempt == attempts - 1:
                    raise last_error from None
                time.sleep(self._retry_delay(attempt))
            except (ValueError, UnicodeDecodeError) as exc:
                raise PosterPushError(f"响应解析失败: {exc}") from None

        raise last_error or PosterPushError("请求失败")

    def _request(self, method: str, path: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        data = None if payload is None else json.dumps(payload, ensure_ascii=False).encode("utf-8")
        card_key = self._card_key_for(path, payload)
        idem = f"{self.source}:{card_key}" if card_key else ""
        return self._send_raw(method, path, data=data, idempotency_key=idem)

    def push(self, payload: dict[str, Any]) -> dict[str, Any]:
        """发送符合 Poster v1 规范的富文本/结构化消息（自动注入幂等 card_key）。"""
        body = dict(payload)
        if not any(str(body.get(k) or "").strip() for k in ("card_key", "id", "collapse_key", "collapseKey")):
            body["card_key"] = self._stable_card_key(body)
        body.setdefault("source", self.source)
        return self._request("POST", "/api/v1/push", body)

    def push_text(
        self,
        title: str,
        body: str = "",
        *,
        channel: str = "",
        subtitle: str = "",
        url: str = "",
        level: str = "active",
        tone: str = "",
        tags: list[str] | None = None,
        card_key: str = "",
        **extra: Any,
    ) -> dict[str, Any]:
        """极简文本推送快捷方法。"""
        payload: dict[str, Any] = {"title": title, "level": level}
        if body:
            payload["body"] = body
        if channel:
            payload["channel"] = channel
        if subtitle:
            payload["subtitle"] = subtitle
        if url:
            payload["url"] = url
        if tone:
            payload["tone"] = tone
        if tags:
            payload["tags"] = list(tags)
        if card_key:
            payload["card_key"] = card_key
        payload.update(extra)
        return self.push(payload)

    def upsert_live_card(self, card_key: str, payload: dict[str, Any]) -> dict[str, Any]:
        """创建或全量更新实时数据卡片（默认静默不弹打扰通知）。"""
        body = dict(payload)
        body.setdefault("notify", False)
        body.setdefault("source", self.source)
        return self._request("PUT", f"/api/v1/cards/{urllib.parse.quote(card_key, safe='')}", body)

    def patch_live_card(
        self,
        card_key: str,
        *,
        metrics: dict[str, Any] | list[dict[str, Any]] | None = None,
        progress: dict[str, Any] | int | None = None,
        timeline_append: dict[str, Any] | str | None = None,
        title: str | None = None,
        subtitle: str | None = None,
        footer: str | None = None,
        tone: str | None = None,
        card_mode: str | None = None,
        card_state: str | None = None,
        state_label: str | None = None,
        stale_after: int | None = None,
        ends_at: float | int | str | None = None,
        hide_after: int | None = None,
        auto_unpin_after: int | None = None,
        complete_ttl: int | None = None,
        notify: bool = False,
        level: str = "active",
        **extra: Any,
    ) -> dict[str, Any]:
        """原地增量刷新实时卡片（Deep Merge 变化指标，记录趋势曲线，不新增历史记录）。"""
        patch: dict[str, Any] = {"notify": notify, "level": level, "source": self.source}
        if metrics is not None:
            patch["metrics"] = metrics
        if progress is not None:
            patch["progress"] = progress
        if timeline_append is not None:
            patch["timeline_append"] = timeline_append
        if title is not None:
            patch["title"] = title
        if subtitle is not None:
            patch["subtitle"] = subtitle
        if footer is not None:
            patch["footer"] = footer
        if tone is not None:
            patch["tone"] = tone
        if card_mode is not None:
            patch["card_mode"] = card_mode
        if card_state is not None:
            patch["card_state"] = card_state
        if state_label is not None:
            patch["state_label"] = state_label
        if stale_after is not None:
            patch["stale_after"] = stale_after
        if ends_at is not None:
            patch["ends_at"] = ends_at
        if hide_after is not None:
            patch["hide_after"] = hide_after
        if auto_unpin_after is not None:
            patch["auto_unpin_after"] = auto_unpin_after
        if complete_ttl is not None:
            patch["complete_ttl"] = complete_ttl
        patch.update(extra)
        return self._request("PATCH", f"/api/v1/cards/{urllib.parse.quote(card_key, safe='')}", patch)

    def delete_card(self, card_key: str) -> dict[str, Any]:
        """撤回并删除指定实时卡片。"""
        return self._request("DELETE", f"/api/v1/cards/{urllib.parse.quote(card_key, safe='')}")

    def delete_message(self, message_id_or_card_key: str | int) -> dict[str, Any]:
        """按消息 ID 或 card_key 撤回并删除普通消息。"""
        return self._request(
            "DELETE", f"/api/v1/messages/{urllib.parse.quote(str(message_id_or_card_key), safe='')}"
        )

    def upload_media(
        self,
        data_or_path: bytes | str | Path,
        *,
        content_type: str = "",
    ) -> dict[str, Any]:
        """上传图片（PNG/JPEG/WebP/GIF，<= 5MB）到 /api/v1/media，返回包含 url 的字典。"""
        filename = ""
        if isinstance(data_or_path, (str, Path)):
            path = Path(data_or_path)
            filename = path.name
            raw = path.read_bytes()
        else:
            raw = bytes(data_or_path)
        mime = content_type.strip() or _detect_image_content_type(raw, filename)
        return self._send_raw("POST", "/api/v1/media", data=raw, content_type=mime)
