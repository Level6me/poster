"""poster.push.v1 契约测试：代码/JSON 同源 + 全量 106 种块逐块参数化归一化与边界校验。

与跨仓黄金样例（`docs/golden-payloads-v1.json` + iOS `PosterSharedKitTests`）互补：
- 本文件验证服务端契约对象与落盘 `docs/push-schema-v1.json` 字节同源及归一化边界行为；
- 黄金样例与 iOS 单测共同验证两端全部 106 种块解码一致、零未知回退。
"""
from __future__ import annotations

import json
import re
import subprocess
import sys
import unittest
from pathlib import Path

from poster import schema
from poster.service import _slim_blocks_for_list

ROOT = Path(__file__).resolve().parents[1]
CONTRACT_PATH = ROOT / "docs" / "push-schema-v1.json"
MEDIA = "/media/" + "a" * 32 + ".png"


def render_contract() -> str:
    return json.dumps(schema.PUSH_SCHEMA_V1, ensure_ascii=False, indent=2, sort_keys=True) + "\n"


class PushSchemaContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.contract = json.loads(CONTRACT_PATH.read_text(encoding="utf-8"))

    # ---------- 契约同源 ----------

    def test_json_artifact_matches_code_object_and_bytes(self) -> None:
        self.assertEqual(self.contract, schema.PUSH_SCHEMA_V1)
        self.assertEqual(CONTRACT_PATH.read_text(encoding="utf-8"), render_contract())

    def test_export_script_check_passes(self) -> None:
        proc = subprocess.run(
            [sys.executable, "tools/export_push_schema.py", "--check"],
            cwd=ROOT, capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_runtime_endpoint_returns_same_object(self) -> None:
        server_src = (
            (ROOT / "poster" / "server.py").read_text(encoding="utf-8")
            + "\n"
            + (ROOT / "poster" / "handler_routes.py").read_text(encoding="utf-8")
        )
        self.assertIn("if path == \"/api/v1/schema\":", server_src)
        self.assertIn("self._respond_json(200, PUSH_SCHEMA_V1)", server_src)
        self.assertIn("from .schema import PUSH_SCHEMA_V1", server_src)

    def test_contract_completeness(self) -> None:
        c = self.contract
        self.assertEqual(c["schema_version"], schema.PUSH_SCHEMA_VERSION)
        self.assertEqual(c["spec"], "poster.push.v1")
        self.assertEqual(list(schema.VALID_BLOCK_TYPES), c["block_types"])
        self.assertEqual(len(c["block_types"]), 106)
        self.assertEqual(set(c["blocks_spec"]), set(c["block_types"]))
        self.assertEqual(set(c["block_limits"]), set(c["block_types"]))
        self.assertEqual(set(c["block_field_aliases"]), set(c["block_types"]))
        for btype, spec in c["blocks_spec"].items():
            with self.subTest(block=btype):
                self.assertTrue(spec["renderers"]["web_css_class"])
                self.assertTrue(spec["renderers"]["ios_view"])
                self.assertTrue(spec["limits"])
                self.assertIn("field_aliases", spec)

        self.assertEqual(set(c["actions_spec"]), set(schema.VALID_ACTION_TYPES))
        for atype, spec in c["actions_spec"].items():
            with self.subTest(action=atype):
                self.assertIn("type", spec["required"])
                self.assertIn("label", spec["required"])
                self.assertTrue(spec["tone_default"])
        self.assertEqual(c["action_limits"]["max_actions"], schema.LIMITS["max_actions"])

        # 枚举白名单与契约顺序常量同源（避免手写副本漂移）。
        self.assertEqual(c["tones"], list(schema.TONE_ORDER))
        self.assertEqual(c["levels"], list(schema.LEVEL_ORDER))
        self.assertEqual(c["modes"], list(schema.MODE_ORDER))
        self.assertEqual(c["kinds"], list(schema.KIND_ORDER))
        self.assertEqual(c["html_modes"], list(schema.HTML_MODE_ORDER))
        self.assertEqual(c["gallery_layouts"], list(schema.GALLERY_LAYOUT_ORDER))
        self.assertEqual(c["level_aliases"], dict(sorted(schema._LEVEL_ALIASES.items())))
        self.assertEqual(c["block_type_aliases"], schema.BLOCK_TYPE_ALIASES)
        self.assertEqual(c["action_type_aliases"], schema.ACTION_TYPE_ALIASES)
        self.assertEqual(c["top_level_shorthands"], list(schema.TOP_LEVEL_SHORTHANDS))

    def test_html_whitelist_matches_runtime_sanitizer(self) -> None:
        wl = self.contract["html_whitelist"]
        self.assertEqual(wl["inline_allowed_tags"], sorted(schema._HTML_INLINE_ALLOWED_TAGS))
        self.assertEqual(wl["drop_content_tags"], sorted(schema._HTML_DROP_CONTENT_TAGS))
        self.assertEqual(wl["sandbox_forbidden_tags"], sorted(schema._HTML_SANDBOX_FORBIDDEN_TAGS))
        self.assertEqual(wl["safe_css_properties"], sorted(schema._SAFE_CSS_PROPS))
        self.assertEqual(wl["safe_display_values"], sorted(schema._SAFE_DISPLAY_VALUES))
        self.assertEqual(wl["dangerous_css_patterns"], list(schema._DANGEROUS_CSS_PATTERNS))
        self.assertEqual(
            wl["sandbox_banned_css_properties"], list(schema._SANDBOX_CSS_BANNED_PROPS)
        )
        for pattern in schema._DANGEROUS_CSS_PATTERNS:
            self.assertIn(pattern, schema._DANGEROUS_CSS_RE.pattern)
        for prop in schema._SANDBOX_CSS_BANNED_PROPS:
            self.assertIn(re.escape(prop), schema._SANDBOX_CSS_BANNED_PROP_RE.pattern)

    def test_endpoint_capabilities_are_declared(self) -> None:
        caps = self.contract["endpoint_capabilities"]
        self.assertEqual(
            set(caps),
            {
                "POST /api/v1/push",
                "PUT /api/v1/cards/<key>",
                "PATCH /api/v1/cards/<key>",
                "GET /api/app/messages?lite=1",
            },
        )
        self.assertEqual(caps["PATCH /api/v1/cards/<key>"]["shorthand_overlays"], list(schema.PATCH_SHORTHAND_BLOCKS))
        self.assertEqual(caps["GET /api/app/messages?lite=1"]["kept_blocks"], list(schema.LIST_LITE_BLOCKS))
        self.assertIn("progress", self.contract["clients"]["widget_live_activity"]["blocks"])
        self.assertIn("countdown", self.contract["clients"]["widget_live_activity"]["blocks"])
        self.assertEqual(self.contract["clients"]["widget_live_activity"]["surface_version"], 2)
        self.assertEqual(self.contract["clients"]["web_push"]["blocks"], [])

    # ---------- 七种块：逐块参数化 ----------

    def test_each_block_normalizes_to_canonical_form(self) -> None:
        cases = [
            (
                "metrics",
                {"type": "metrics", "items": [{"key": "qps", "label": "QPS", "value": "120", "unit": "r/s", "delta": "+5%", "tone": "success"}]},
                lambda b: b["items"][0]["value"] == "120" and b["items"][0]["tone"] == "success",
            ),
            (
                "progress",
                {"type": "progress", "label": "灰度", "percent": 75, "status": "3/4 层"},
                lambda b: b["percent"] == 75 and b["status"] == "3/4 层",
            ),
            (
                "bilingual",
                {"type": "bilingual", "translation": "译文", "original": "Original", "lang": "en"},
                lambda b: b["translation"] == "译文" and b["lang"] == "en",
            ),
            (
                "timeline",
                {"type": "timeline", "items": [{"time": "16:30:00", "title": "发布", "text": "已完成"}]},
                lambda b: b["items"][0]["title"] == "发布",
            ),
            (
                "markdown",
                {"type": "markdown", "text": "### 标题\n| a | b |"},
                lambda b: b["text"].startswith("### 标题"),
            ),
            (
                "gallery",
                {"type": "gallery", "layout": "hero", "items": [{"url": MEDIA, "caption": "大盘"}]},
                lambda b: b["images"] == [MEDIA] and b["layout"] == "hero" and b["items"][0]["caption"] == "大盘",
            ),
            (
                "html",
                {"type": "html", "mode": "inline", "html": "<p>ok</p>"},
                lambda b: "ok" in b["html"] and b["mode"] == "inline",
            ),
            (
                "section",
                {"type": "section", "title": "CPU", "icon": "cpu", "tone": "accent"},
                lambda b: b["title"] == "CPU" and b["icon"] == "cpu",
            ),
            (
                "row",
                {"type": "row", "items": [{"type": "hero_kpi", "label": "A", "value": "1"}, {"type": "hero_kpi", "label": "B", "value": "2"}]},
                lambda b: len(b["items"]) == 2,
            ),
            (
                "callout",
                {"type": "callout", "text": "磁盘空间偏低", "tone": "warning"},
                lambda b: b["text"] == "磁盘空间偏低" and b["tone"] == "warning",
            ),
            (
                "divider",
                {"type": "divider", "label": "详情"},
                lambda b: b["label"] == "详情",
            ),
            (
                "hero_kpi",
                {"type": "hero_kpi", "label": "QPS", "value": "120", "unit": "r/s"},
                lambda b: b["value"] == "120" and b["unit"] == "r/s",
            ),
            (
                "stat_grid",
                {"type": "stat_grid", "items": [{"label": "系统", "value": "7.4%"}]},
                lambda b: b["items"][0]["label"] == "系统",
            ),
            (
                "rings",
                {"type": "rings", "rings": [{"label": "CPU", "value": 52, "max": 100, "tone": "success"}]},
                lambda b: b["rings"][0]["value"] == 52,
            ),
            (
                "gauge",
                {"type": "gauge", "label": "温度", "value": 45, "max": 100},
                lambda b: b["value"] == 45 and b["max"] == 100,
            ),
            (
                "bar_stack",
                {"type": "bar_stack", "segments": [{"label": "已用", "value": 60}]},
                lambda b: b["segments"][0]["value"] == 60,
            ),
            (
                "chart",
                {"type": "chart", "series": [{"name": "上行", "values": [1, 2, 3]}]},
                lambda b: b["series"][0]["values"] == [1.0, 2.0, 3.0],
            ),
            (
                "donut",
                {"type": "donut", "items": [{"label": "A", "value": 10}]},
                lambda b: b["items"][0]["label"] == "A",
            ),
            (
                "heatmap",
                {"type": "heatmap", "levels": [0, 1, 2]},
                lambda b: len(b["levels"]) == 3,
            ),
            (
                "table",
                {"type": "table", "columns": [{"label": "名称"}], "rows": [["/dev/sda1"]]},
                lambda b: b["columns"][0]["label"] == "名称" and len(b["rows"]) == 1,
            ),
            (
                "status_strip",
                {"type": "status_strip", "points": ["ok", "ok", "warn"]},
                lambda b: b["points"] == ["ok", "ok", "warn"],
            ),
            (
                "node_grid",
                {"type": "node_grid", "items": [{"name": "eth0", "status": "ok"}]},
                lambda b: b["items"][0]["name"] == "eth0",
            ),
            (
                "rank_bars",
                {"type": "rank_bars", "items": [{"label": "nginx", "value": 40}]},
                lambda b: b["items"][0]["label"] == "nginx",
            ),
            (
                "steps",
                {"type": "steps", "items": [{"label": "构建", "status": "done"}]},
                lambda b: b["items"][0]["status"] == "done",
            ),
            (
                "log_tail",
                {"type": "log_tail", "lines": [{"text": "started"}]},
                lambda b: b["lines"][0]["text"] == "started",
            ),
            (
                "countdown",
                {"type": "countdown", "target_ts": 1900000000},
                lambda b: b["target_ts"] == 1900000000,
            ),
            (
                "stack",
                {"type": "stack", "items": [{"type": "callout", "text": "stacked"}]},
                lambda b: len(b["items"]) == 1 and b["items"][0]["type"] == "callout",
            ),
            (
                "candlestick",
                {
                    "type": "candlestick",
                    "symbol": "AAPL",
                    "candles": [{"t": "10:00", "o": 100, "h": 105, "l": 99, "c": 103, "v": 1000}],
                },
                lambda b: b["symbol"] == "AAPL" and len(b["candles"]) == 1,
            ),
            (
                "ticker_strip",
                {"type": "ticker_strip", "items": [{"symbol": "NVDA", "price": "139.0", "change_pct": 2.5}]},
                lambda b: b["items"][0]["symbol"] == "NVDA",
            ),
            (
                "order_book",
                {"type": "order_book", "bids": [[100.0, 2.5]], "asks": [[100.5, 1.8]]},
                lambda b: len(b["bids"]) == 1 and len(b["asks"]) == 1,
            ),
            (
                "allocation",
                {"type": "allocation", "items": [{"symbol": "NVDA", "weight": 50, "value": "$50k"}]},
                lambda b: b["items"][0]["weight"] == 50.0,
            ),
            (
                "radar",
                {"type": "radar", "axes": ["A", "B", "C"], "series": [{"name": "S1", "values": [80, 90, 70]}]},
                lambda b: len(b["axes"]) == 3 and len(b["series"]) == 1,
            ),
            (
                "spark_list",
                {"type": "spark_list", "items": [{"label": "API", "value": "18ms", "values": [20, 18]}]},
                lambda b: b["items"][0]["value"] == "18ms",
            ),
            (
                "waterfall",
                {"type": "waterfall", "items": [{"label": "收入", "value": 100}, {"label": "成本", "value": -40}]},
                lambda b: len(b["items"]) == 2,
            ),
            (
                "bullet",
                {"type": "bullet", "items": [{"label": "SLA", "value": 99.9, "target": 99.5, "max": 100}]},
                lambda b: b["items"][0]["target"] == 99.5,
            ),
            (
                "checklist",
                {"type": "checklist", "items": [{"label": "CI", "status": "done"}]},
                lambda b: b["items"][0]["status"] == "done",
            ),
            (
                "diff",
                {"type": "diff", "filename": "a.py", "text": "+new\n-old"},
                lambda b: b["additions"] == 1 and b["deletions"] == 1,
            ),
            (
                "code",
                {"type": "code", "language": "python", "code": "print(1)"},
                lambda b: b["code"] == "print(1)" and b["language"] == "python",
            ),
            (
                "kv_grid",
                {"type": "kv_grid", "items": [{"label": "版本", "value": "1.9.0"}]},
                lambda b: b["items"][0]["value"] == "1.9.0",
            ),
            (
                "weather",
                {"type": "weather", "location": "上海", "temp": "18"},
                lambda b: b["temp"] == "18" and b["location"] == "上海",
            ),
            (
                "flight",
                {"type": "flight", "from_code": "SHA", "to_code": "PEK"},
                lambda b: b["from_code"] == "SHA" and b["to_code"] == "PEK",
            ),
            (
                "calendar_grid",
                {"type": "calendar_grid", "days": [{"label": "1", "active": True}]},
                lambda b: b["days"][0]["active"] is True,
            ),
            (
                "link_card",
                {"type": "link_card", "title": "Poster", "url": "https://poster.level6.me"},
                lambda b: b["title"] == "Poster",
            ),
            (
                "badges",
                {"type": "badges", "items": [{"label": "OK", "tone": "success"}]},
                lambda b: b["items"][0]["label"] == "OK",
            ),
            *[
                (
                    v4_t,
                    {"type": v4_t, "title": f"Sample {v4_t}", "value": "42"},
                    lambda b, _t=v4_t: b["title"] == f"Sample {_t}" and b["value"] == "42",
                )
                for v4_t in schema.BLOCKS_V4_TYPES
            ],
        ]
        self.assertEqual([name for name, _, _ in cases], list(self.contract["block_types"]))
        for btype, raw, check in cases:
            with self.subTest(block=btype):
                out = schema.normalize_blocks([raw])
                self.assertEqual(len(out), 1, f"{btype} 应生成 1 个块")
                self.assertEqual(out[0]["type"], btype)
                self.assertTrue(check(out[0]), f"{btype} 字段归一化结果不符：{out[0]}")

    def test_each_block_field_alias_is_accepted(self) -> None:
        cases = [
            ("metrics", {"type": "kv", "data": {"95": "7.94"}}, lambda b: b["items"][0]["value"] == "7.94"),
            ("progress", {"type": "progress", "value": 180}, lambda b: b["percent"] == 100),
            ("bilingual", {"type": "bilingual", "zh": "中", "en": "En"}, lambda b: b["translation"] == "中" and b["original"] == "En"),
            ("timeline", {"type": "timeline", "items": [{"time": "16:00", "message": "事件"}]}, lambda b: b["items"][0]["text"] == "事件"),
            ("markdown", {"type": "markdown", "content": "# H"}, lambda b: b["text"] == "# H"),
            ("gallery", {"type": "gallery", "items": [{"src": MEDIA, "alt": "说明"}]}, lambda b: b["items"][0]["caption"] == "说明"),
            ("html", {"type": "html", "content": "<p>ok</p>"}, lambda b: "ok" in b["html"]),
        ]
        for btype, raw, check in cases:
            with self.subTest(block=btype):
                out = schema.normalize_blocks([raw])
                self.assertEqual(len(out), 1, f"{btype} 别名应被接受")
                self.assertEqual(out[0]["type"], btype, "别名应归一化为规范 type")
                self.assertTrue(check(out[0]), f"{btype} 别名归一化结果不符：{out[0]}")
                # 别名表必须与契约声明一致。
                self.assertEqual(
                    self.contract["blocks_spec"][btype]["field_aliases"],
                    schema.BLOCK_FIELD_ALIASES[btype],
                )

    def test_each_empty_or_invalid_block_is_dropped(self) -> None:
        cases = [
            ("metrics 空 items", {"type": "metrics", "items": []}),
            ("bilingual 两段皆空", {"type": "bilingual"}),
            ("timeline 空 items", {"type": "timeline", "items": []}),
            ("markdown 空 text", {"type": "markdown", "text": ""}),
            ("gallery 非法 URL", {"type": "gallery", "images": ["javascript:alert(1)"]}),
            ("html 空内容", {"type": "html", "html": ""}),
            ("未知 type", {"type": "unknown_block", "text": "x"}),
            ("非对象元素", "just a string"),
            ("无 type", {"text": "x"}),
        ]
        for label, raw in cases:
            with self.subTest(case=label):
                self.assertEqual(schema.normalize_blocks([raw]), [])
        self.assertIn("drop", self.contract["unknown_block_policy"])

    def test_each_block_limit_is_enforced(self) -> None:
        limits = schema.LIMITS
        with self.subTest("metrics 24 项"):
            raw = {"type": "metrics", "items": [{"key": f"k{i}", "value": str(i)} for i in range(25)]}
            self.assertEqual(len(schema.normalize_blocks([raw])[0]["items"]), limits["max_metrics"])
        with self.subTest("timeline 30 条"):
            raw = {"type": "timeline", "items": [{"time": "16:00", "text": f"e{i}"} for i in range(31)]}
            self.assertEqual(len(schema.normalize_blocks([raw])[0]["items"]), limits["max_timeline"])
        with self.subTest("gallery 16 张"):
            urls = [f"/media/{i:032d}.png" for i in range(17)]
            self.assertEqual(len(schema.normalize_blocks([{"type": "gallery", "images": urls}])[0]["images"]), limits["max_images"])
        with self.subTest("progress clamp 0-100"):
            self.assertEqual(schema.normalize_blocks([{"type": "progress", "percent": 180}])[0]["percent"], 100)
            self.assertEqual(schema.normalize_blocks([{"type": "progress", "percent": -5}])[0]["percent"], 0)
        with self.subTest("markdown 200000 字"):
            self.assertEqual(len(schema.normalize_blocks([{"type": "markdown", "text": "x" * 200_001}])[0]["text"]), limits["body"])
        with self.subTest("bilingual 100000 字"):
            out = schema.normalize_blocks([{"type": "bilingual", "translation": "x" * 100_001}])
            self.assertEqual(len(out[0]["translation"]), limits["bilingual_text"])
        with self.subTest("html 200000 字"):
            self.assertEqual(len(schema.normalize_blocks([{"type": "html", "html": "x" * 200_001}])[0]["html"]), limits["html"])

    def test_top_level_shorthands_and_documented_limitations(self) -> None:
        cases = {
            "metrics": {"metrics": {"qps": "120"}},
            "progress": {"progress": 75},
            "bilingual": {"bilingual": {"zh": "中"}},
            "timeline": {"timeline": ["事件 A", "事件 B"]},
            "html": {"html": "<p>ok</p>"},
        }
        for btype, payload in cases.items():
            with self.subTest(shorthand=btype):
                out = schema.normalize_push_payload({"title": "t", **payload})
                self.assertIn(btype, [b["type"] for b in out["blocks"]])

        with self.subTest("format=html 简写"):
            out = schema.normalize_push_payload({"title": "t", "format": "html", "body": "<p>ok</p>", "html_mode": "sandbox"})
            self.assertEqual(out["body"], "")
            self.assertEqual(out["blocks"][0]["type"], "html")
            self.assertEqual(out["blocks"][0]["mode"], "sandbox")

        with self.subTest("gallery / markdown 无顶层简写"):
            out = schema.normalize_push_payload(
                {"title": "t", "gallery": {"images": [MEDIA]}, "markdown": "# heading"}
            )
            self.assertEqual(out["blocks"], [])
            self.assertIn("heading", out["body"], "顶层 markdown 是 body 别名，不是块")

    def test_three_actions_parameterized(self) -> None:
        cases = [
            ({"type": "open_url", "label": "打开", "url": "https://example.com"}, "open_url"),
            ({"type": "copy", "label": "复制", "value": "839201"}, "copy"),
            ({"type": "webhook", "label": "回调", "url": "https://example.com/hook"}, "webhook"),
            ({"type": "url", "label": "别名", "value": "https://example.com"}, "open_url"),
        ]
        for raw, expected in cases:
            with self.subTest(action=expected, raw_type=raw["type"]):
                out = schema.normalize_actions([raw])
                self.assertEqual(len(out), 1)
                self.assertEqual(out[0]["type"], expected)
                self.assertEqual(out[0]["tone"], "neutral")

        self.assertEqual(schema.normalize_actions([{"type": "unknown", "label": "x", "url": "https://example.com"}]), [])
        self.assertEqual(schema.normalize_actions([{"type": "copy", "label": "", "value": "x"}]), [])
        many = [{"type": "copy", "label": f"c{i}", "value": str(i)} for i in range(10)]
        self.assertEqual(len(schema.normalize_actions(many)), schema.LIMITS["max_actions"])

    # ---------- 端点能力与实现一致 ----------

    def test_lite_projection_matches_contract(self) -> None:
        kept = self.contract["endpoint_capabilities"]["GET /api/app/messages?lite=1"]["kept_blocks"]
        blocks = [
            {"type": "metrics", "items": [{"key": f"k{i}", "value": str(i)} for i in range(4)]},
            {"type": "progress", "percent": 40},
            {"type": "markdown", "text": "会被裁掉"},
        ]
        slim, truncated = _slim_blocks_for_list(blocks)
        self.assertTrue(truncated)
        self.assertEqual([b["type"] for b in slim], ["metrics", "progress"])
        self.assertTrue(set(b["type"] for b in slim).issubset(set(kept)))
        self.assertEqual(len(slim[0]["items"]), 3)
        self.assertEqual(
            self.contract["endpoint_capabilities"]["GET /api/app/messages?lite=1"]["metrics_preview_items"], 3
        )

    def test_patch_shorthand_set_matches_contract(self) -> None:
        src = (ROOT / "poster" / "service.py").read_text(encoding="utf-8")
        start = src.index("def patch_card(")
        match = re.search(r"\n    def ", src[start:])
        end = start + match.start() if match else len(src)
        keys = set(re.findall(r'if "([a-z_]+)" in raw_patch', src[start:end])) & set(schema.VALID_BLOCK_TYPES)
        declared = set(self.contract["endpoint_capabilities"]["PATCH /api/v1/cards/<key>"]["shorthand_overlays"])
        self.assertEqual(keys, declared)
        self.assertNotIn("gallery", keys)
        self.assertNotIn("markdown", keys)

    def test_normalization_entrypoint_rejects_only_non_object_payloads(self) -> None:
        with self.assertRaises(ValueError):
            schema.normalize_push_payload([])  # type: ignore[arg-type]
        # 单个非法块不会抛错，只会被静默清洗。
        out = schema.normalize_push_payload({"title": "t", "blocks": [{"type": "nope"}]})
        self.assertEqual(out["blocks"], [])


if __name__ == "__main__":
    unittest.main()
