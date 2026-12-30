"""Starlette + Uvicorn ASGI application engine with native zero-thread asyncio SSE."""
from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
from email.message import Message
import io
import json
import logging
import re
import socket
import threading
from typing import Any, AsyncIterator

import anyio
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import Response, StreamingResponse
from starlette.routing import Route
import uvicorn

logger = logging.getLogger("poster.asgi")

_HOP_BY_HOP_HEADERS = frozenset({
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailers",
    "transfer-encoding",
    "upgrade",
    "date",
    "server",
})

# Upper bound on buffered request body before passing to PosterHandler (Poster's own limits are <= 10MB).
_MAX_ASGI_BODY_BYTES = 16 * 1024 * 1024


class _ASGIHandlerAdapter:
    """Zero-socket in-memory adapter executing PosterHandler logic inside Starlette/Uvicorn."""

    @staticmethod
    def _build_message_headers(raw_headers: list[tuple[bytes, bytes]]) -> Message:
        msg = Message()
        for k_b, v_b in raw_headers:
            msg.add_header(k_b.decode("latin-1"), v_b.decode("latin-1"))
        return msg

    @classmethod
    def make_handler(
        cls,
        handler_cls: type,
        server_ctx: Any,
        *,
        method: str,
        raw_path_with_query: str,
        raw_headers: list[tuple[bytes, bytes]],
        client: tuple[str, int],
        body: bytes,
    ) -> Any:
        # Allocate PosterHandler without invoking BaseHTTPRequestHandler.__init__ (no raw socket I/O)
        class _InMemoryHandler(handler_cls):  # type: ignore[valid-type, misc]
            def __init__(self) -> None:
                self.server = server_ctx
                self.client_address = client
                self.command = method
                self.path = raw_path_with_query
                self.request_version = "HTTP/1.1"
                self.headers = cls._build_message_headers(raw_headers)
                self.rfile = io.BytesIO(body)
                self.wfile = io.BytesIO()
                self.close_connection = False
                self._response_started = False
                self._captured_status = 200
                self._captured_headers: list[tuple[str, str]] = []

            def send_response(self, code: int, message: str | None = None) -> None:
                self._response_started = True
                self._captured_status = int(code)

            def send_header(self, keyword: str, value: str) -> None:
                if keyword.lower() not in _HOP_BY_HOP_HEADERS:
                    self._captured_headers.append((keyword, str(value)))

            def end_headers(self) -> None:
                pass

            def send_error(self, code: int, message: str | None = None, explain: str | None = None) -> None:
                self._response_started = True
                self._captured_status = int(code)
                payload = json.dumps(
                    {"error": "http_error", "status": int(code), "message": message or ""},
                    ensure_ascii=False,
                ).encode("utf-8")
                self._captured_headers.append(("Content-Type", "application/json; charset=utf-8"))
                self._captured_headers.append(("Content-Length", str(len(payload))))
                self.wfile.write(payload)

            def log_message(self, fmt: str, *args: Any) -> None:
                # Keep sanitized logging behavior consistent with PosterHandler
                super().log_message(fmt, *args)

        return _InMemoryHandler()

    @classmethod
    def run_sync_request(
        cls,
        handler_cls: type,
        server_ctx: Any,
        *,
        method: str,
        raw_path_with_query: str,
        raw_headers: list[tuple[bytes, bytes]],
        client: tuple[str, int],
        body: bytes,
    ) -> tuple[int, list[tuple[str, str]], bytes]:
        handler = cls.make_handler(
            handler_cls,
            server_ctx,
            method=method,
            raw_path_with_query=raw_path_with_query,
            raw_headers=raw_headers,
            client=client,
            body=body,
        )
        m_fn = getattr(handler, f"do_{method}", None)
        if m_fn is None:
            handler._respond_json(405, {"error": "method_not_allowed", "message": f"Unsupported method {method}"})
        else:
            m_fn()
        resp_body = b"" if method == "HEAD" else handler.wfile.getvalue()
        return handler._captured_status, handler._captured_headers, resp_body

    @classmethod
    def prepare_sse_sync(
        cls,
        handler_cls: type,
        server_ctx: Any,
        *,
        raw_path_with_query: str,
        raw_headers: list[tuple[bytes, bytes]],
        client: tuple[str, int],
    ) -> dict[str, Any]:
        """Run synchronous auth, mailbox scope & Last-Event-ID delta lookup off the event loop."""
        handler = cls.make_handler(
            handler_cls,
            server_ctx,
            method="GET",
            raw_path_with_query=raw_path_with_query,
            raw_headers=raw_headers,
            client=client,
            body=b"",
        )
        scope = handler._mailbox_scope()
        if scope is None:
            return {
                "ok": False,
                "status": handler._captured_status,
                "headers": handler._captured_headers,
                "body": handler.wfile.getvalue(),
            }
        owner = scope[0]
        principal = handler._session_principal()
        uid = principal.user_id if principal is not None else None
        sid = principal.session_id if principal is not None else ""

        last_event_id = handler.headers.get("Last-Event-ID", "").strip()
        last_seq = int(last_event_id) if (last_event_id and re.fullmatch(r"[0-9]{1,20}", last_event_id)) else 0
        replay_events: list[dict[str, Any]] = []
        resync = False
        if last_seq > 0:
            delta = server_ctx.service.auth.get_sync_delta(
                since_seq=last_seq, user_id=uid, owner_key_id=owner, limit=200
            )
            if delta["reset_required"] or delta["has_more"] or last_seq > delta["latest_seq"]:
                resync = True
            else:
                replay_events = delta["events"]
        latest_seq = server_ctx.service.auth.latest_sync_seq(user_id=uid, owner_key_id=owner)
        unread = server_ctx.service.unread_count(owner_key_id=owner)
        return {
            "ok": True,
            "owner": owner,
            "uid": uid,
            "sid": sid,
            "latest_seq": latest_seq,
            "unread": unread,
            "resync": resync,
            "replay_events": replay_events,
        }


def _build_starlette_response(status: int, headers: list[tuple[str, str]], body: bytes) -> Response:
    # Preserve original header casing and multi-value headers (e.g. multiple Set-Cookie headers)
    resp = Response(content=body, status_code=status)
    resp.raw_headers = []
    has_cl = False
    for k, v in headers:
        if k.lower() == "content-length":
            has_cl = True
        resp.raw_headers.append((k.encode("latin-1"), v.encode("latin-1")))
    if not has_cl:
        resp.raw_headers.append((b"Content-Length", str(len(body)).encode("latin-1")))
    return resp


def _raw_path_with_query(request: Request) -> str:
    raw_path = request.scope.get("raw_path")
    if isinstance(raw_path, (bytes, bytearray)) and raw_path:
        path_str = raw_path.decode("latin-1")
    else:
        path_str = request.url.path
    qs = request.scope.get("query_string") or b""
    if qs:
        return f"{path_str}?{qs.decode('latin-1')}"
    return path_str


def create_asgi_app(server_ctx: Any, handler_cls: type) -> Starlette:
    """Create the Starlette ASGI application powering Poster Server.

    - `/api/app/stream`: pure native asyncio SSE StreamingResponse (0 OS threads per connection).
    - All other endpoints: parsed by Uvicorn (h11/httptools) and dispatched via AnyIO worker threads.
    - Lifespan hook cleanly closes all active SSE streams on SIGTERM/shutdown.
    """

    @asynccontextmanager
    async def lifespan(_app: Starlette) -> AsyncIterator[None]:
        try:
            yield
        finally:
            try:
                server_ctx.service.hub.close_all()
            except Exception:
                pass

    async def sse_endpoint(request: Request) -> Response:
        client_pair = request.client
        client = (client_pair.host, client_pair.port) if client_pair else ("127.0.0.1", 0)
        raw_headers = list(request.scope.get("headers") or [])
        raw_target = _raw_path_with_query(request)

        prep = await anyio.to_thread.run_sync(
            lambda: _ASGIHandlerAdapter.prepare_sse_sync(
                handler_cls,
                server_ctx,
                raw_path_with_query=raw_target,
                raw_headers=raw_headers,
                client=client,
            )
        )
        if not prep.get("ok"):
            return _build_starlette_response(prep["status"], prep["headers"], prep["body"])

        loop = asyncio.get_running_loop()
        sub = server_ctx.service.hub.subscribe_async(
            prep["owner"],
            user_id=prep["uid"],
            session_id=prep["sid"],
            loop=loop,
        )

        async def event_stream() -> AsyncIterator[bytes]:
            try:
                init_id = int(prep["latest_seq"]) if prep["latest_seq"] > 0 else 0
                init_data = json.dumps(
                    {
                        "unread": prep["unread"],
                        "resync": prep["resync"],
                        "latest_seq": prep["latest_seq"],
                    },
                    ensure_ascii=False,
                    separators=(",", ":"),
                )
                yield f"id: {init_id}\nevent: connected\ndata: {init_data}\n\n".encode("utf-8")
                for ev_obj in prep["replay_events"]:
                    wire = json.dumps(ev_obj, ensure_ascii=False, separators=(",", ":"))
                    yield f"id: {ev_obj['seq']}\nevent: sync_delta\ndata: {wire}\n\n".encode("utf-8")

                while True:
                    if await request.is_disconnected():
                        break
                    try:
                        ev, payload = await asyncio.wait_for(sub.queue.get(), timeout=15.0)
                    except asyncio.TimeoutError:
                        yield b": ping\n\n"
                        continue

                    wire_bytes = getattr(payload, "_wire_bytes", None)
                    if isinstance(wire_bytes, bytes):
                        yield wire_bytes
                    else:
                        wire = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
                        if ev == "sync_delta" and isinstance(payload, dict) and payload.get("seq"):
                            event_id = int(payload["seq"])
                            frame = f"id: {event_id}\nevent: {ev}\ndata: {wire}\n\n"
                        else:
                            frame = f"event: {ev}\ndata: {wire}\n\n"
                        yield frame.encode("utf-8")
                    if ev in ("close", "session_revoked"):
                        break
            except (asyncio.CancelledError, ConnectionResetError, BrokenPipeError):
                pass
            finally:
                server_ctx.service.hub.unsubscribe(sub)

        return StreamingResponse(
            event_stream(),
            status_code=200,
            media_type="text/event-stream; charset=utf-8",
            headers={
                "Cache-Control": "no-store",
                "X-Accel-Buffering": "no",
                "X-Content-Type-Options": "nosniff",
            },
        )

    async def fallback_endpoint(request: Request) -> Response:
        # Enforce hard streaming body ceiling before buffering in memory
        chunks: list[bytes] = []
        total = 0
        async for chunk in request.stream():
            if not chunk:
                continue
            total += len(chunk)
            if total > _MAX_ASGI_BODY_BYTES:
                return _build_starlette_response(
                    413,
                    [("Content-Type", "application/json; charset=utf-8")],
                    json.dumps(
                        {"error": "payload_too_large", "message": "请求体超过最大允许限制"},
                        ensure_ascii=False,
                    ).encode("utf-8"),
                )
            chunks.append(chunk)
        body = b"".join(chunks)

        client_pair = request.client
        client = (client_pair.host, client_pair.port) if client_pair else ("127.0.0.1", 0)
        raw_headers = list(request.scope.get("headers") or [])
        raw_target = _raw_path_with_query(request)
        method = request.method.upper()

        status, headers, resp_body = await anyio.to_thread.run_sync(
            lambda: _ASGIHandlerAdapter.run_sync_request(
                handler_cls,
                server_ctx,
                method=method,
                raw_path_with_query=raw_target,
                raw_headers=raw_headers,
                client=client,
                body=body,
            )
        )
        return _build_starlette_response(status, headers, resp_body)

    routes = [
        Route("/api/app/stream", sse_endpoint, methods=["GET"]),
        Route(
            "/{path:path}",
            fallback_endpoint,
            methods=["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"],
        ),
        Route(
            "/",
            fallback_endpoint,
            methods=["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"],
        ),
    ]
    return Starlette(debug=False, routes=routes, lifespan=lifespan)


def bind_listen_socket(host: str, port: int, backlog: int = 128) -> socket.socket:
    """Bind a TCP listen socket with SO_REUSEADDR & TCP_NODELAY (supports port=0 dynamic binding)."""
    infos = socket.getaddrinfo(host or "0.0.0.0", int(port), type=socket.SOCK_STREAM)
    last_exc: OSError | None = None
    for family, socktype, proto, _, sockaddr in infos:
        sock = socket.socket(family, socktype, proto)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except OSError:
                pass
            sock.bind(sockaddr)
            sock.listen(backlog)
            sock.setblocking(False)
            return sock
        except OSError as exc:
            last_exc = exc
            sock.close()
    raise last_exc or OSError(f"Failed to bind {host}:{port}")


class UvicornServerRunner:
    """Lifecycle wrapper running a Starlette ASGI app on Uvicorn with sync serve_forever/shutdown API."""

    def __init__(
        self,
        asgi_app: Starlette,
        host: str,
        port: int,
        *,
        on_shutdown: Any = None,
        timeout_keep_alive: int = 15,
        timeout_graceful_shutdown: int = 3,
    ) -> None:
        self._asgi_app = asgi_app
        self._on_shutdown = on_shutdown
        self._sock = bind_listen_socket(host, port)
        addr = self._sock.getsockname()
        self.server_address: tuple[str, int] = (str(addr[0]), int(addr[1]))
        self._config = uvicorn.Config(
            app=asgi_app,
            host=self.server_address[0],
            port=self.server_address[1],
            log_level="warning",
            access_log=False,
            timeout_keep_alive=timeout_keep_alive,
            timeout_graceful_shutdown=timeout_graceful_shutdown,
            lifespan="on",
            server_header=False,
            date_header=True,
        )
        self._uv_server = uvicorn.Server(self._config)
        # Disable uvicorn's own signal handlers so caller/tests manage signals cleanly
        self._uv_server.install_signal_handlers = lambda: None  # type: ignore[method-assign]
        self._loop: asyncio.AbstractEventLoop | None = None
        self._started_evt = threading.Event()
        self._stopped_evt = threading.Event()
        self._lock = threading.Lock()
        self._serving = False
        self._closed = False

    def serve_forever(self) -> None:
        with self._lock:
            if self._closed or self._uv_server.should_exit:
                self._stopped_evt.set()
                return
            loop = asyncio.new_event_loop()
            self._loop = loop
            self._serving = True
        asyncio.set_event_loop(loop)

        async def _run() -> None:
            self._started_evt.set()
            await self._uv_server.serve(sockets=[self._sock])

        try:
            loop.run_until_complete(_run())
        except OSError:
            if not self._closed and not self._uv_server.should_exit:
                raise
        finally:
            try:
                pending = [t for t in asyncio.all_tasks(loop) if not t.done()]
                for t in pending:
                    t.cancel()
                if pending:
                    loop.run_until_complete(asyncio.gather(*pending, return_exceptions=True))
                loop.run_until_complete(loop.shutdown_asyncgens())
            except Exception:
                pass
            loop.close()
            with self._lock:
                self._serving = False
                self._loop = None
            self._stopped_evt.set()

    def shutdown(self) -> None:
        if callable(self._on_shutdown):
            try:
                self._on_shutdown()
            except Exception:
                pass
        with self._lock:
            self._closed = True
            loop = self._loop
            serving = self._serving
        self._uv_server.should_exit = True
        if loop is not None and not loop.is_closed():
            try:
                loop.call_soon_threadsafe(setattr, self._uv_server, "should_exit", True)
            except RuntimeError:
                pass
        if serving:
            self._stopped_evt.wait(timeout=5.0)

    def server_close(self) -> None:
        with self._lock:
            self._closed = True
            serving = self._serving
        if serving:
            self.shutdown()
        try:
            self._sock.close()
        except OSError:
            pass
