"""Tamper-evident audit log (hash chain).

``entry_hash = sha256(prev_hash + canonical_json(entry))``. Rewriting or
deleting any row breaks every later link; ``verify_chain`` detects it. The
chain head is embedded in each report so a report can be checked against the
database it came from.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import AuditLog, utcnow

GENESIS = "0" * 64


def _canonical(entry: dict[str, Any]) -> str:
    return json.dumps(entry, sort_keys=True, separators=(",", ":"), default=str)


def _entry_dict(row: AuditLog) -> dict[str, Any]:
    return {
        "ts": row.ts.isoformat(),
        "task_id": row.task_id,
        "agent_id": row.agent_id,
        "event": row.event,
        "model": row.model,
        "tokens_in": row.tokens_in,
        "tokens_out": row.tokens_out,
        "cost_usd": round(row.cost_usd, 8),
        "artifact_sha256": row.artifact_sha256,
        "details": row.details,
    }


def _hash(prev: str, entry: dict[str, Any]) -> str:
    return hashlib.sha256((prev + _canonical(entry)).encode()).hexdigest()


async def audit(
    session: AsyncSession,
    *,
    agent_id: str,
    event: str,
    task_id: str | None = None,
    model: str | None = None,
    tokens_in: int = 0,
    tokens_out: int = 0,
    cost_usd: float = 0.0,
    artifact_sha256: str | None = None,
    details: dict[str, Any] | None = None,
) -> AuditLog:
    """Append one entry inside the caller's transaction.

    SQLite transactions are BEGIN IMMEDIATE (see session.py), so reading the
    chain head and inserting are atomic across processes. On PostgreSQL an
    advisory transaction lock serializes appenders.
    """
    if session.bind.dialect.name == "postgresql":  # pragma: no cover - needs PG
        await session.execute(text("SELECT pg_advisory_xact_lock(424242)"))
    head = (
        await session.execute(select(AuditLog.entry_hash).order_by(AuditLog.seq.desc()).limit(1))
    ).scalar_one_or_none()
    prev = head or GENESIS
    row = AuditLog(
        ts=utcnow(),
        task_id=task_id,
        agent_id=agent_id,
        event=event,
        model=model,
        tokens_in=tokens_in,
        tokens_out=tokens_out,
        cost_usd=cost_usd,
        artifact_sha256=artifact_sha256,
        details=json.loads(_canonical(details or {})),
        prev_hash=prev,
        entry_hash="",
    )
    row.entry_hash = _hash(prev, _entry_dict(row))
    session.add(row)
    await session.flush()
    return row


async def verify_chain(session: AsyncSession) -> tuple[bool, int | None, str]:
    """Return (ok, first_bad_seq, head_hash)."""
    prev = GENESIS
    rows = (await session.execute(select(AuditLog).order_by(AuditLog.seq))).scalars()
    for row in rows:
        if row.prev_hash != prev or row.entry_hash != _hash(prev, _entry_dict(row)):
            return False, row.seq, prev
        prev = row.entry_hash
    return True, None, prev
