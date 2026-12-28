"""Blackboard operations shared by agents. All writes funnel through here so the
scope gate, risk classification, dedupe and audit can't be bypassed."""

from __future__ import annotations

import hashlib
import json
from typing import Any

from pydantic import ValidationError
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.agents.base import Runtime
from app.db.audit import audit
from app.db.models import (
    Asset,
    AssetEdge,
    Fact,
    Finding,
    FindingStatus,
    Goal,
    Intent,
    IntentStatus,
    RiskTier,
    Task,
    utcnow,
)
from app.policy.approvals import classify, initial_status
from app.tools.registry import dedupe_key


async def enqueue_intent(
    rt: Runtime,
    s: AsyncSession,
    task: Task,
    *,
    tool: str,
    params: dict[str, Any],
    agent_id: str,
    goal_id: str | None = None,
    parent_fact_id: str | None = None,
    rationale: str = "",
    priority: int = 50,
    dedupe_salt: str = "",
    inherit_approval: bool = False,
) -> Intent | None:
    """Validate → dedupe → classify risk → deterministic scope gate → insert.

    Returns the Intent (possibly BLOCKED), or None if it duplicates an existing
    one (dead-end / repeat work is never re-run)."""
    reason = None
    risk = RiskTier.PASSIVE_READ
    targets: list[str] = []
    norm_params = params
    if tool not in rt.registry:
        reason = f"unknown tool {tool!r}"
    else:
        spec = rt.registry.get(tool)
        try:
            norm_params = spec.validate_params(params).model_dump(mode="json")
        except ValidationError as e:
            reason = f"invalid params: {e.errors(include_url=False)[:3]}"
        else:
            risk = classify(spec, norm_params)
            targets = spec.targets(norm_params)

    key = dedupe_key(tool + dedupe_salt, norm_params)
    existing = (await s.execute(select(Intent.id).where(Intent.task_id == task.id, Intent.dedupe_key == key))).scalar_one_or_none()
    if existing:
        await audit(s, agent_id=agent_id, event="intent.duplicate_skipped", task_id=task.id, details={"tool": tool, "existing": existing})
        return None

    if goal_id and (await s.get(Goal, goal_id)) is None:
        goal_id = None
    if parent_fact_id and (await s.get(Fact, parent_fact_id)) is None:
        parent_fact_id = None

    if reason is None:
        decision = rt.gate_for(task.scope_policy).check_intent(tool, risk, targets)
        if not decision.allowed:
            reason = f"scope gate: {decision.reason}"

    if reason is not None:
        status = IntentStatus.BLOCKED
    else:
        status = initial_status(risk, tool, rt.settings.approvals)
        if status == IntentStatus.AWAITING_APPROVAL and inherit_approval:
            # Verifier re-probe of a request an operator already approved in this task.
            prior = (
                await s.execute(
                    select(Intent.id).where(
                        Intent.task_id == task.id,
                        Intent.dedupe_key == dedupe_key(tool, norm_params),  # identical, unsalted
                        Intent.status == IntentStatus.COMPLETED,
                    )
                )
            ).first()
            if prior:
                status = IntentStatus.PENDING

    intent = Intent(
        task_id=task.id,
        goal_id=goal_id,
        parent_fact_id=parent_fact_id,
        tool=tool,
        params=norm_params,
        targets=targets,
        risk_tier=risk,
        status=status,
        priority=max(0, min(100, priority)),
        dedupe_key=key,
        rationale=rationale[:2000],
        created_by=agent_id.split(":")[0],
        error=reason,
    )
    s.add(intent)
    await s.flush()
    await audit(
        s,
        agent_id=agent_id,
        event="scope.blocked" if status == IntentStatus.BLOCKED else "intent.created",
        task_id=task.id,
        details={"intent_id": intent.id, "tool": tool, "targets": targets, "risk_tier": risk.value, "status": status.value, "reason": reason},
    )
    rt.events.publish("intent", task.id, intent_id=intent.id, status=status.value, tool=tool)
    return intent


def finding_key(kind: str, target: str, params: dict[str, Any]) -> str:
    return hashlib.sha256(json.dumps([kind, target, params], sort_keys=True).encode()).hexdigest()


async def add_candidate_finding(
    rt: Runtime,
    s: AsyncSession,
    task: Task,
    *,
    kind: str,
    title: str,
    target: str,
    severity: str = "info",
    description: str = "",
    params: dict[str, Any] | None = None,
    evidence_fact_ids: list[str],
    mitre: list[str] | None = None,
    proposed_by: str,
) -> Finding | None:
    params = params or {}
    # Hallucination guard: evidence must be real facts from *this* task.
    real = (
        (await s.execute(select(Fact.id).where(Fact.task_id == task.id, Fact.id.in_(evidence_fact_ids or ["-"])))).scalars().all()
    )
    if not real:
        await audit(s, agent_id=proposed_by, event="finding.dropped_no_evidence", task_id=task.id, details={"kind": kind, "target": target, "claimed": evidence_fact_ids})
        return None
    key = finding_key(kind, target, params)
    if (await s.execute(select(Finding.id).where(Finding.task_id == task.id, Finding.dedupe_key == key))).first():
        return None
    f = Finding(
        task_id=task.id,
        kind=kind,
        title=title[:256],
        severity=severity if severity in {"info", "low", "medium", "high", "critical"} else "info",
        target=target,
        description=description,
        params=params,
        evidence_fact_ids=list(real),
        mitre=[m for m in (mitre or []) if _valid_mitre(m)],
        status=FindingStatus.CANDIDATE,
        proposed_by=proposed_by,
        dedupe_key=key,
    )
    s.add(f)
    await s.flush()
    await audit(s, agent_id=proposed_by, event="finding.candidate", task_id=task.id, details={"finding_id": f.id, "kind": kind, "target": target})
    rt.events.publish("finding", task.id, finding_id=f.id, status=f.status)
    return f


def _valid_mitre(tid: str) -> bool:
    import re

    return bool(re.fullmatch(r"T\d{4}(\.\d{3})?", tid))


def normalize_asset(kind: str, value: str) -> str:
    v = value.strip()
    if kind in {"domain", "email", "sha256", "sha1", "md5", "eth_wallet"}:
        v = v.lower().rstrip(".")
    return v[:512]


async def upsert_asset(s: AsyncSession, kind: str, value: str, task_id: str) -> Asset:
    value = normalize_asset(kind, value)
    a = (await s.execute(select(Asset).where(Asset.kind == kind, Asset.value == value))).scalar_one_or_none()
    if a is None:
        a = Asset(kind=kind, value=value, first_task_id=task_id)
        s.add(a)
        await s.flush()
    else:
        a.last_seen = utcnow()
    return a


async def link_assets(s: AsyncSession, src: Asset, dst: Asset, relation: str, task_id: str, fact_id: str) -> None:
    exists = (
        await s.execute(select(AssetEdge.id).where(AssetEdge.src_id == src.id, AssetEdge.dst_id == dst.id, AssetEdge.relation == relation))
    ).first()
    if not exists:
        s.add(AssetEdge(src_id=src.id, dst_id=dst.id, relation=relation, task_id=task_id, provenance_fact_id=fact_id))


async def count_intents(s: AsyncSession, task_id: str, *statuses: IntentStatus) -> int:
    return (await s.execute(select(func.count()).select_from(Intent).where(Intent.task_id == task_id, Intent.status.in_(statuses)))).scalar_one()
