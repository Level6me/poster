"""Dual-mode SSE event hub (native asyncio zero-thread + sync fallback) and bounded thread pool."""
from __future__ import annotations

import asyncio
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass
import json
import logging
import queue
import threading
from typing import Any

logger = logging.getLogger("poster.service")

# 队列满时这些事件必须保留（删除/关闭/会话吊销关系到客户端状态一致性）。
_CRITICAL_SSE_EVENTS = frozenset({"close", "message_delete", "session_revoked"})


class _EncodedSSEPayload(dict):
    """dict 子类：携带一次性预编码的 SSE wire bytes，多设备扇出零重复 json.dumps 且完全兼容 dict 读取。"""

    __slots__ = ("_wire_bytes",)

    def __init__(self, data: dict[str, Any], wire_bytes: bytes):
        super().__init__(data)
        self._wire_bytes = wire_bytes


def _encode_sse_frame(event: str, payload: dict[str, Any]) -> bytes:
    wire = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    if event == "sync_delta" and payload.get("seq"):
        event_id = int(payload["seq"])
        return f"id: {event_id}\nevent: {event}\ndata: {wire}\n\n".encode("utf-8")
    return f"event: {event}\ndata: {wire}\n\n".encode("utf-8")


@dataclass(frozen=True)
class _AsyncSub:
    loop: asyncio.AbstractEventLoop
    queue: asyncio.Queue[tuple[str, dict[str, Any]]]


class SSEHub:
    """Thread-safe SSE pub/sub hub supporting both zero-thread asyncio subscribers (Starlette ASGI)
    and legacy synchronous `queue.Queue` subscribers.
    """

    # 满队列淘汰必须串行化：多个生产者同时淘汰会互相覆盖队列内容。
    _evict_lock = threading.Lock()

    def __init__(self, max_subscribers: int = 512, queue_size: int = 64):
        self._lock = threading.Lock()
        self._subs: list[queue.Queue[tuple[str, dict[str, Any]]] | _AsyncSub] = []
        self._owners: dict[int, int | None] = {}
        self._users: dict[int, int | None] = {}
        self._sessions: dict[int, str] = {}
        self._max = max(1, int(max_subscribers))
        self._queue_size = max(1, int(queue_size))
        self._seq = 0

    def next_event_id(self) -> int:
        """Return a process-wide monotonic SSE event id (used by Last-Event-ID resync)."""
        with self._lock:
            self._seq += 1
            return self._seq

    def _register_locked(
        self,
        sub: queue.Queue[tuple[str, dict[str, Any]]] | _AsyncSub,
        owner_key_id: int | None,
        user_id: int | None,
        session_id: str,
    ) -> list[queue.Queue[tuple[str, dict[str, Any]]] | _AsyncSub]:
        evicted: list[queue.Queue[tuple[str, dict[str, Any]]] | _AsyncSub] = []
        while len(self._subs) >= self._max:
            old = self._subs.pop(0)
            self._owners.pop(id(old), None)
            self._users.pop(id(old), None)
            self._sessions.pop(id(old), None)
            evicted.append(old)
        self._subs.append(sub)
        self._owners[id(sub)] = owner_key_id
        self._users[id(sub)] = int(user_id) if user_id and int(user_id) > 0 else None
        if session_id:
            self._sessions[id(sub)] = str(session_id)
        return evicted

    def subscribe(
        self,
        owner_key_id: int | None = None,
        *,
        user_id: int | None = None,
        session_id: str = "",
    ) -> queue.Queue[tuple[str, dict[str, Any]]]:
        q: queue.Queue[tuple[str, dict[str, Any]]] = queue.Queue(maxsize=self._queue_size)
        with self._lock:
            evicted = self._register_locked(q, owner_key_id, user_id, session_id)
        for old in evicted:
            self._deliver(old, "close", {})
        return q

    def subscribe_async(
        self,
        owner_key_id: int | None = None,
        *,
        user_id: int | None = None,
        session_id: str = "",
        loop: asyncio.AbstractEventLoop | None = None,
    ) -> _AsyncSub:
        """Register an asyncio.Queue subscriber (zero OS thread per SSE connection)."""
        eff_loop = loop if loop is not None else asyncio.get_running_loop()
        q: asyncio.Queue[tuple[str, dict[str, Any]]] = asyncio.Queue(maxsize=self._queue_size)
        sub = _AsyncSub(loop=eff_loop, queue=q)
        with self._lock:
            evicted = self._register_locked(sub, owner_key_id, user_id, session_id)
        for old in evicted:
            self._deliver(old, "close", {})
        return sub

    def unsubscribe(self, sub: queue.Queue[tuple[str, dict[str, Any]]] | _AsyncSub) -> None:
        with self._lock:
            if sub in self._subs:
                self._subs.remove(sub)
            self._owners.pop(id(sub), None)
            self._users.pop(id(sub), None)
            self._sessions.pop(id(sub), None)

    def owner_ids(self) -> list[int]:
        """当前订阅者涉及的所有信箱 owner（管理端订阅者不计入）。"""
        with self._lock:
            return sorted({int(o) for o in self._owners.values() if o is not None})

    @staticmethod
    def _put(q: queue.Queue[tuple[str, dict[str, Any]]], event: str, data: dict[str, Any]) -> bool:
        item = (event, data)
        try:
            q.put_nowait(item)
            return True
        except queue.Full:
            pass
        with SSEHub._evict_lock:
            try:
                q.put_nowait(item)
                return True
            except queue.Full:
                pass
            drained: list[tuple[str, dict[str, Any]]] = []
            while True:
                try:
                    it = q.get_nowait()
                except queue.Empty:
                    break
                q.task_done()
                drained.append(it)
            if not drained:
                try:
                    q.put_nowait(item)
                    return True
                except queue.Full:
                    return False
            drop_idx: int | None = None
            for i, (ev, _) in enumerate(drained):
                if ev not in _CRITICAL_SSE_EVENTS:
                    drop_idx = i
                    break
            if drop_idx is None:
                if event not in _CRITICAL_SSE_EVENTS:
                    for it in drained:
                        try:
                            q.put_nowait(it)
                        except queue.Full:
                            break
                    return False
                logger.warning(
                    "SSE subscriber queue full of critical events; dropping oldest critical event to admit %s",
                    event,
                )
                drop_idx = 0
            del drained[drop_idx]
            for it in drained:
                try:
                    q.put_nowait(it)
                except queue.Full:
                    break
            try:
                q.put_nowait(item)
                return True
            except queue.Full:
                return False

    @staticmethod
    def _put_async_on_loop(q: asyncio.Queue[tuple[str, dict[str, Any]]], event: str, data: dict[str, Any]) -> None:
        item = (event, data)
        try:
            q.put_nowait(item)
            return
        except asyncio.QueueFull:
            pass
        drained: list[tuple[str, dict[str, Any]]] = []
        while True:
            try:
                drained.append(q.get_nowait())
            except asyncio.QueueEmpty:
                break
        if not drained:
            try:
                q.put_nowait(item)
            except asyncio.QueueFull:
                pass
            return
        drop_idx: int | None = None
        for i, (ev, _) in enumerate(drained):
            if ev not in _CRITICAL_SSE_EVENTS:
                drop_idx = i
                break
        if drop_idx is None:
            if event not in _CRITICAL_SSE_EVENTS:
                for it in drained:
                    try:
                        q.put_nowait(it)
                    except asyncio.QueueFull:
                        break
                return
            drop_idx = 0
        del drained[drop_idx]
        for it in drained:
            try:
                q.put_nowait(it)
            except asyncio.QueueFull:
                break
        try:
            q.put_nowait(item)
        except asyncio.QueueFull:
            pass

    @classmethod
    def _deliver(
        cls,
        sub: queue.Queue[tuple[str, dict[str, Any]]] | _AsyncSub,
        event: str,
        data: dict[str, Any],
    ) -> bool:
        if isinstance(sub, _AsyncSub):
            if sub.loop.is_closed():
                return False
            try:
                sub.loop.call_soon_threadsafe(cls._put_async_on_loop, sub.queue, event, data)
                return True
            except RuntimeError:
                return False
        return cls._put(sub, event, data)

    def publish(
        self,
        event: str,
        data: dict[str, Any],
        owner_key_id: int | None = None,
        *,
        user_id: int | None = None,
        session_id: str = "",
        admin_only: bool = False,
        broadcast: bool = False,
    ) -> None:
        """支持按 session_id、user_id、owner_key_id 与全量广播定向推送。"""
        with self._lock:
            if session_id:
                targets = [q for q in self._subs if self._sessions.get(id(q)) == session_id]
            elif broadcast:
                targets = list(self._subs)
            elif user_id is not None and int(user_id) > 0:
                uid = int(user_id)
                targets = [
                    q for q in self._subs
                    if self._users.get(id(q)) == uid
                    or (owner_key_id is not None and self._owners.get(id(q)) == int(owner_key_id))
                    or (self._owners.get(id(q)) is None and self._users.get(id(q)) is None)
                ]
            elif admin_only or owner_key_id is None:
                targets = [q for q in self._subs if self._owners.get(id(q)) is None]
            else:
                skip_v2_dup = event in ("message_new", "message_update", "message_delete")
                targets = [
                    q for q in self._subs
                    if self._owners.get(id(q)) in (None, int(owner_key_id))
                    and not (skip_v2_dup and self._sessions.get(id(q)))
                ]
        if not targets:
            return
        if isinstance(data, dict) and not isinstance(data, _EncodedSSEPayload):
            data = _EncodedSSEPayload(data, _encode_sse_frame(event, data))
        for sub in targets:
            self._deliver(sub, event, data)

    def close_all(self) -> None:
        with self._lock:
            targets = list(self._subs)
        for sub in targets:
            self._deliver(sub, "close", {})

    def active_count(self) -> int:
        with self._lock:
            return len(self._subs)


class _BoundedThreadPool:
    """Bounded wrapper around ThreadPoolExecutor that caps total in-flight + queued tasks."""

    def __init__(self, *, max_workers: int, max_pending: int, thread_name_prefix: str):
        self.max_workers = max(1, int(max_workers))
        self.max_pending = max(self.max_workers, int(max_pending))
        self._executor = ThreadPoolExecutor(
            max_workers=self.max_workers,
            thread_name_prefix=thread_name_prefix,
        )
        self._sem = threading.BoundedSemaphore(self.max_pending)
        self._lock = threading.Lock()
        self._in_flight = 0
        self._dropped = 0
        self._prefix = thread_name_prefix

    def submit(self, fn, /, *args, **kwargs) -> Future:
        if not self._sem.acquire(blocking=False):
            with self._lock:
                self._dropped += 1
                dropped_cnt = self._dropped
            logger.warning(
                "Thread pool %s overloaded (limit=%d, dropped=%d); rejecting background task",
                self._prefix,
                self.max_pending,
                dropped_cnt,
            )
            fut: Future = Future()
            fut.set_exception(RuntimeError(f"Thread pool {self._prefix} overloaded"))
            return fut

        with self._lock:
            self._in_flight += 1

        def _wrapped():
            try:
                return fn(*args, **kwargs)
            finally:
                with self._lock:
                    self._in_flight = max(0, self._in_flight - 1)
                self._sem.release()

        try:
            return self._executor.submit(_wrapped)
        except Exception:
            with self._lock:
                self._in_flight = max(0, self._in_flight - 1)
            self._sem.release()
            raise

    def stats(self) -> dict[str, int]:
        with self._lock:
            return {
                "max_workers": self.max_workers,
                "max_pending": self.max_pending,
                "in_flight": self._in_flight,
                "dropped": self._dropped,
            }

    def shutdown(self, wait: bool = True, *, cancel_futures: bool = False) -> None:
        self._executor.shutdown(wait=wait, cancel_futures=cancel_futures)
