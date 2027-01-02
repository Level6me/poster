"""v1.4.8 tests: bootstrap returns full non-lite live cards and lite metrics preserves 4 items."""
from __future__ import annotations

import json
import tempfile
import threading
import unittest
from pathlib import Path
from urllib.request import ProxyHandler, Request, build_opener

_NO_PROXY_OPENER = build_opener(ProxyHandler({}))

from poster.db import PosterDB
from poster.server import PosterHTTPServer
from poster.service import PosterService


class TestV148BootstrapFullLiveCards(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.db = PosterDB(Path(self._tmp.name) / "poster.db")
        self.svc = PosterService(self.db)
        self.server = PosterHTTPServer(("127.0.0.1", 0), self.svc, admin_password="secret")
        self.port = self.server.server_address[1]
        self._th = threading.Thread(target=self.server.serve_forever, daemon=True)
        self._th.start()
        self.base = f"http://127.0.0.1:{self.port}"
        req = Request(
            self.base + "/api/app/auth/login",
            data=json.dumps({"password": "secret"}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with _NO_PROXY_OPENER.open(req, timeout=5) as r:
            self.token = json.loads(r.read().decode())["token"]

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.svc.shutdown()
        self._tmp.cleanup()

    def test_bootstrap_cards_are_not_lite_truncated(self) -> None:
        blocks = [
            {
                "id": "m",
                "type": "metrics",
                "items": [
                    {"key": "a", "label": "A", "value": "1"},
                    {"key": "b", "label": "B", "value": "2"},
                    {"key": "c", "label": "C", "value": "3"},
                    {"key": "d", "label": "D", "value": "4"},
                ],
            },
            {"id": "detail_only", "type": "callout", "display": "detail", "text": "full detail"},
            {"id": "ch", "type": "chart", "title": "Trend", "series": [{"name": "s", "values": [1, 2, 3]}]},
        ]
        self.svc.push({
            "kind": "live_card",
            "card_key": "relay-live-test",
            "title": "Relay Live",
            "blocks": blocks,
        })

        req = Request(
            self.base + "/api/app/bootstrap?include_feed=1&limit=20",
            headers={"Authorization": f"Bearer {self.token}"},
            method="GET",
        )
        with _NO_PROXY_OPENER.open(req, timeout=5) as r:
            boot = json.loads(r.read().decode())
        cards = boot["cards"]["items"]
        self.assertEqual(len(cards), 1)
        card = cards[0]
        self.assertFalse(card.get("lite", False))
        self.assertEqual(len(card["blocks"]), 3)
        self.assertEqual(len(card["blocks"][0]["items"]), 4)
        self.assertEqual(card["blocks"][1]["id"], "detail_only")


if __name__ == "__main__":
    unittest.main()
