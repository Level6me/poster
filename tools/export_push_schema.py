#!/usr/bin/env python3
"""把 poster.push.v1 契约导出为 docs/push-schema-v1.json。

单一事实来源是 `poster.schema.PUSH_SCHEMA_V1`：运行时 `GET /api/v1/schema`
返回同一对象，本脚本只负责把它序列化落盘，便于离线 diff / 代码生成 / CI 校验。

用法：
    python tools/export_push_schema.py            # 重新生成 JSON
    python tools/export_push_schema.py --check   # 仅校验 JSON 是否与代码一致（CI）
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from poster.schema import PUSH_SCHEMA_V1  # noqa: E402

DEST = ROOT / "docs" / "push-schema-v1.json"


def render() -> str:
    # sort_keys 保证输出与 dict 插入顺序、进程哈希随机化无关。
    return json.dumps(PUSH_SCHEMA_V1, ensure_ascii=False, indent=2, sort_keys=True) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="只校验不写入")
    args = parser.parse_args()

    expected = render()
    if args.check:
        if not DEST.exists():
            print(f"MISSING: {DEST.relative_to(ROOT)}（请运行 python tools/export_push_schema.py）", file=sys.stderr)
            return 1
        actual = DEST.read_text(encoding="utf-8")
        if actual != expected:
            print(
                "OUT OF SYNC: docs/push-schema-v1.json 与 poster.schema.PUSH_SCHEMA_V1 不一致，"
                "请运行 python tools/export_push_schema.py 重新生成",
                file=sys.stderr,
            )
            return 1
        print(f"OK: {DEST.relative_to(ROOT)} 与代码一致")
        return 0

    DEST.parent.mkdir(parents=True, exist_ok=True)
    DEST.write_text(expected, encoding="utf-8")
    print(f"WROTE: {DEST.relative_to(ROOT)} ({len(expected.encode('utf-8'))} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
