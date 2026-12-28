"""Operator CLI. Talks to the database directly, so the kill-switch works even
if the API process is hung.

    python -m app.cli serve
    python -m app.cli tasks
    python -m app.cli approvals
    python -m app.cli approve <intent_id> [--reason ...]
    python -m app.cli reject  <intent_id> [--reason ...]
    python -m app.cli kill [<task_id> | --all] [--reason ...]
    python -m app.cli verify-audit
"""

from __future__ import annotations

import argparse
import asyncio
import getpass
import json

from sqlalchemy import select

from app.config import get_settings
from app.db.audit import verify_chain
from app.db.models import Intent, IntentStatus, Task
from app.db.session import Database
from app.killswitch import engage
from app.policy.approvals import decide


def _runner_or_none(settings):
    if settings.sandbox.mode != "docker":
        return None
    try:
        from app.sandbox.runner import DockerSandboxRunner

        return DockerSandboxRunner(settings.sandbox)
    except Exception as e:  # daemon unreachable: DB-side kill still applies
        print(f"[warn] docker unavailable ({e}); egress already revoked via DB")
        return None


async def _main(args) -> int:
    settings = get_settings()
    db = Database(settings.db_url)
    await db.create_all()
    op = f"cli:{getpass.getuser()}"
    try:
        if args.cmd == "tasks":
            async with db.session() as s:
                for t in (await s.execute(select(Task).order_by(Task.created_at.desc()))).scalars():
                    print(f"{t.id}  {t.status:<14} tokens={t.tokens_used:<7} ${t.cost_usd:.4f}  {t.objective[:60]}")
        elif args.cmd == "approvals":
            async with db.session() as s:
                for i in (await s.execute(select(Intent).where(Intent.status == IntentStatus.AWAITING_APPROVAL))).scalars():
                    print(f"{i.id}  {i.risk_tier:<16} {i.tool:<16} {json.dumps(i.params)}  task={i.task_id}")
        elif args.cmd in ("approve", "reject"):
            async with db.session() as s:
                i = await decide(s, args.intent_id, approve=args.cmd == "approve", operator=op, reason=args.reason)
            print(f"{i.id} → {i.status}")
        elif args.cmd == "kill":
            if not args.task_id and not args.all:
                print("specify a task id or --all")
                return 2
            res = await engage(db, task_id=None if args.all else args.task_id, reason=args.reason, actor=op, runner=_runner_or_none(settings))
            print(json.dumps(res, indent=2))
        elif args.cmd == "verify-audit":
            async with db.session() as s:
                ok, bad, head = await verify_chain(s)
            print(json.dumps({"ok": ok, "first_bad_seq": bad, "head": head}))
            return 0 if ok else 1
    finally:
        await db.dispose()
    return 0


def main() -> int:
    p = argparse.ArgumentParser(prog="aegis")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("serve")
    sub.add_parser("tasks")
    sub.add_parser("approvals")
    sub.add_parser("verify-audit")
    for name in ("approve", "reject"):
        sp = sub.add_parser(name)
        sp.add_argument("intent_id")
        sp.add_argument("--reason", default="")
    k = sub.add_parser("kill")
    k.add_argument("task_id", nargs="?")
    k.add_argument("--all", action="store_true")
    k.add_argument("--reason", default="operator kill-switch (CLI)")
    args = p.parse_args()
    if args.cmd == "serve":
        from app.main import run

        run()
        return 0
    return asyncio.run(_main(args))


if __name__ == "__main__":
    raise SystemExit(main())
