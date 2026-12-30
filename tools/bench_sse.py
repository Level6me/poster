#!/usr/bin/env python3
"""Reproducible local benchmark for Poster's Uvicorn+Starlette async SSE stack.

Measures:
  - Peak / delta RSS memory across N concurrent live SSE connections
  - Thread count before vs during N concurrent SSE connections (proving zero-thread SSE)
  - Connection handshake time for N concurrent clients
  - End-to-end broadcast latency (P50 / P95 / P99) & delivery rate across N clients

Usage:
  python3 tools/bench_sse.py --clients 1000 --rounds 5
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
from pathlib import Path
import platform
import resource
import socket
import sys
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from poster.db import PosterDB
from poster.server import PosterHTTPServer
from poster.service import PosterService


def _rss_mb() -> float:
    """Return current process RSS in MiB (Linux /proc/self/status fallback to ru_maxrss)."""
    try:
        for line in Path("/proc/self/status").read_text(encoding="utf-8").splitlines():
            if line.startswith("VmRSS:"):
                return int(line.split()[1]) / 1024.0
    except OSError:
        pass
    usage = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return usage / (1024.0 * 1024.0) if sys.platform == "darwin" else usage / 1024.0


async def _run_benchmark(clients: int, rounds: int, batch_size: int, max_subscribers: int) -> dict[str, object]:
    tmp = tempfile.TemporaryDirectory()
    db = PosterDB(Path(tmp.name) / "bench.db")
    svc = PosterService(db, start_background=False)
    if max_subscribers > 0:
        svc.hub._max = max_subscribers
    key = svc.list_push_keys()[0]["token"]
    server = PosterHTTPServer(("127.0.0.1", 0), svc)
    port = server.server_address[1]
    srv_thread = threading.Thread(target=server.serve_forever, daemon=True)
    srv_thread.start()

    # Wait for Uvicorn listener
    for _ in range(100):
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                break
        except OSError:
            await asyncio.sleep(0.05)

    rss_before = _rss_mb()
    threads_before = threading.active_count()

    readers: list[asyncio.StreamReader] = []
    writers: list[asyncio.StreamWriter] = []
    req_bytes = (
        f"GET /api/app/stream?key={key} HTTP/1.1\r\n"
        f"Host: 127.0.0.1:{port}\r\n"
        f"Accept: text/event-stream\r\n"
        f"Connection: keep-alive\r\n\r\n"
    ).encode("ascii")

    async def open_one() -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        r, w = await asyncio.open_connection("127.0.0.1", port)
        w.write(req_bytes)
        await w.drain()
        # Consume HTTP response headers + initial `connected` SSE frame
        while True:
            line = await asyncio.wait_for(r.readline(), timeout=15.0)
            if not line:
                raise RuntimeError("EOF while waiting for SSE connected event")
            if line.startswith(b"data:"):
                break
        return r, w

    t_conn0 = time.perf_counter()
    for start in range(0, clients, batch_size):
        chunk = min(batch_size, clients - start)
        pairs = await asyncio.gather(*(open_one() for _ in range(chunk)))
        for r, w in pairs:
            readers.append(r)
            writers.append(w)
    conn_elapsed = time.perf_counter() - t_conn0

    rss_connected = _rss_mb()
    threads_connected = threading.active_count()
    hub_active = len(getattr(svc.hub, "_subs", ()))

    # Drain any blank separator lines left from initial handshake before measuring
    async def wait_for_event(r: asyncio.StreamReader, marker: bytes) -> float:
        while True:
            line = await asyncio.wait_for(r.readline(), timeout=15.0)
            if not line:
                raise RuntimeError("EOF during broadcast")
            if marker in line:
                return time.perf_counter()

    latencies_ms: list[float] = []
    delivered = 0
    expected = clients * rounds

    for rnd in range(1, rounds + 1):
        marker = f"bench-round-{rnd}".encode("ascii")
        waiters = [asyncio.create_task(wait_for_event(r, marker)) for r in readers]
        await asyncio.sleep(0.01)
        t_pub = time.perf_counter()
        svc.hub.publish(
            "message.new",
            {"bench": f"bench-round-{rnd}", "seq": rnd},
            owner_key_id=1,
        )
        done_times = await asyncio.gather(*waiters)
        for t_recv in done_times:
            latencies_ms.append((t_recv - t_pub) * 1000.0)
            delivered += 1

    rss_peak = _rss_mb()

    for w in writers:
        try:
            w.close()
        except Exception:
            pass
    await asyncio.sleep(0.2)

    server.shutdown()
    server.server_close()
    svc.shutdown()
    db.close()
    tmp.cleanup()

    latencies_ms.sort()

    def pct(p: float) -> float:
        if not latencies_ms:
            return 0.0
        idx = min(len(latencies_ms) - 1, int(round((p / 100.0) * (len(latencies_ms) - 1))))
        return round(latencies_ms[idx], 2)

    return {
        "python": platform.python_version(),
        "platform": platform.platform(),
        "cpu_count": os.cpu_count(),
        "clients": clients,
        "rounds": rounds,
        "hub_active_connections": hub_active,
        "connect_total_s": round(conn_elapsed, 3),
        "connect_per_client_ms": round((conn_elapsed * 1000.0) / max(1, clients), 2),
        "threads_before": threads_before,
        "threads_during": threads_connected,
        "threads_delta": threads_connected - threads_before,
        "rss_before_mb": round(rss_before, 2),
        "rss_connected_mb": round(rss_connected, 2),
        "rss_peak_mb": round(rss_peak, 2),
        "rss_delta_mb": round(max(0.0, rss_peak - rss_before), 2),
        "rss_per_conn_kb": round(max(0.0, rss_peak - rss_before) * 1024.0 / max(1, clients), 1),
        "delivered": delivered,
        "expected": expected,
        "delivery_rate_pct": round(100.0 * delivered / max(1, expected), 2),
        "latency_p50_ms": pct(50),
        "latency_p95_ms": pct(95),
        "latency_p99_ms": pct(99),
        "latency_max_ms": round(latencies_ms[-1], 2) if latencies_ms else 0.0,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Benchmark Poster async SSE concurrency")
    parser.add_argument("--clients", type=int, default=500, help="Concurrent SSE connections (default: 500)")
    parser.add_argument("--rounds", type=int, default=5, help="Broadcast rounds (default: 5)")
    parser.add_argument("--batch-size", type=int, default=100, help="Connection ramp batch size (default: 100)")
    parser.add_argument(
        "--max-subscribers",
        type=int,
        default=0,
        help="Override SSEHub._max (0 = keep default 512)",
    )
    args = parser.parse_args()
    result = asyncio.run(_run_benchmark(args.clients, args.rounds, args.batch_size, args.max_subscribers))
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
