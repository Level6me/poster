"""Poster entrypoint: server + passwordless Passkey invite/recovery CLI."""
from __future__ import annotations

import argparse
import sys

from . import __version__
from .db import PosterDB
from .server import run_server
from .service import PosterService


def _run_cli(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="poster", description="Poster 服务端与通行密钥管理工具")
    parser.add_argument("-V", "--version", action="version", version=f"poster-server {__version__}")
    sub = parser.add_subparsers(dest="cmd")

    p_inv = sub.add_parser("invite", help="生成一次性 Passkey 注册/初始化邀请码")
    p_inv.add_argument("--role", choices=("admin", "member"), default="admin")
    p_inv.add_argument("--ttl", type=int, default=900, help="有效期（秒，默认 900）")
    p_inv.add_argument("--note", default="", help="备注")

    p_rec = sub.add_parser("recover", help="为已有用户生成一次性 Passkey 恢复重绑码")
    p_rec.add_argument("username", help="目标用户名")
    p_rec.add_argument("--ttl", type=int, default=600, help="有效期（秒，默认 600）")

    args = parser.parse_args(argv)
    db = PosterDB()
    svc = PosterService(db, start_background=False)
    try:
        if args.cmd == "invite":
            purpose = "bootstrap_admin" if (svc.auth.user_count() == 0 and args.role == "admin") else "invite_member"
            inv = svc.auth.create_invite(purpose=purpose, role=args.role, ttl_seconds=args.ttl, note=args.note)
            print(f"邀请码（{inv['purpose']} / {inv['role']}，{args.ttl}秒内一次有效）:")
            print(inv["code"])
            return 0
        if args.cmd == "recover":
            user = svc.auth.get_user_by_username(args.username)
            if not user:
                print(f"未找到用户: {args.username}", file=sys.stderr)
                return 1
            inv = svc.auth.create_invite(
                purpose="recover_user",
                role=user["role"],
                target_user_id=user["id"],
                ttl_seconds=args.ttl,
                note=f"CLI recover {user['username']}",
            )
            print(f"恢复码（目标用户: {user['username']}，{args.ttl}秒内一次有效）:")
            print(inv["code"])
            return 0
    finally:
        svc.shutdown()
    return 1


def main(argv: list[str] | None = None) -> None:
    args = sys.argv[1:] if argv is None else argv
    if args and args[0] in ("invite", "recover", "-h", "--help", "-V", "--version"):
        raise SystemExit(_run_cli(args))
    run_server()


if __name__ == "__main__":
    main()
