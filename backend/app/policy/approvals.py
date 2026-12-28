"""Risk-tier classification and the Human-in-the-Loop approval state machine.

Intent lifecycle (every arrow is a guarded, atomic UPDATE ... WHERE status=<from>):

    AWAITING_APPROVAL ──approve──▶ PENDING ──claim──▶ RUNNING ──▶ COMPLETED | FAILED
            │                        │                   │
            └─reject─▶ REJECTED      └──kill──▶ CANCELLED ◀┘  (lease expiry: RUNNING ─▶ PENDING)

    (enqueue) ──scope gate refuses──▶ BLOCKED
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from sqlalchemy import update
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import ApprovalConfig
from app.db.audit import audit
from app.db.models import Approval, Intent, IntentStatus, RiskTier, utcnow

if TYPE_CHECKING:
    from app.tools.registry import ToolSpec

S = IntentStatus
TRANSITIONS: dict[IntentStatus, set[IntentStatus]] = {
    S.AWAITING_APPROVAL: {S.PENDING, S.REJECTED, S.CANCELLED},
    S.PENDING: {S.RUNNING, S.CANCELLED},
    S.RUNNING: {S.COMPLETED, S.FAILED, S.PENDING, S.CANCELLED, S.BLOCKED},
    S.COMPLETED: set(),
    S.FAILED: set(),
    S.BLOCKED: set(),
    S.REJECTED: set(),
    S.CANCELLED: set(),
}


class InvalidTransition(RuntimeError):
    pass


class ApprovalError(RuntimeError):
    pass


def assert_transition(src: IntentStatus | str, dst: IntentStatus | str) -> None:
    if IntentStatus(dst) not in TRANSITIONS[IntentStatus(src)]:
        raise InvalidTransition(f"{src} → {dst} is not a legal intent transition")


def classify(spec: ToolSpec, params: dict[str, Any]) -> RiskTier:
    """Deterministic: the tool's declared base tier, escalated by its param classifier.
    Never lower than the base tier; the LLM's own risk claim is ignored."""
    tier = spec.risk_tier
    if spec.classify is not None:
        escalated = spec.classify(params)
        if escalated.rank > tier.rank:
            tier = escalated
    return tier


def initial_status(tier: RiskTier, tool: str, cfg: ApprovalConfig) -> IntentStatus:
    if tool in cfg.always_require_approval:
        return IntentStatus.AWAITING_APPROVAL
    if tier.rank > RiskTier(cfg.auto_approve_max_tier).rank:
        return IntentStatus.AWAITING_APPROVAL
    return IntentStatus.PENDING


async def decide(
    session: AsyncSession,
    intent_id: str,
    *,
    approve: bool,
    operator: str,
    reason: str = "",
) -> Intent:
    """Approve or reject an intent awaiting approval. Atomic and idempotent-safe:
    a second decision on the same intent fails instead of flipping it."""
    target = IntentStatus.PENDING if approve else IntentStatus.REJECTED
    assert_transition(IntentStatus.AWAITING_APPROVAL, target)
    res = await session.execute(
        update(Intent)
        .where(Intent.id == intent_id, Intent.status == IntentStatus.AWAITING_APPROVAL)
        .values(status=target, updated_at=utcnow(), error=None if approve else f"rejected: {reason}")
        .returning(Intent.id)
    )
    if res.scalar_one_or_none() is None:
        raise ApprovalError(f"intent {intent_id} is not awaiting approval")
    intent = await session.get(Intent, intent_id, populate_existing=True)
    assert intent is not None
    session.add(Approval(intent_id=intent_id, decision="approved" if approve else "rejected", operator=operator, reason=reason))
    await audit(
        session,
        agent_id=f"operator:{operator}",
        event="intent.approved" if approve else "intent.rejected",
        task_id=intent.task_id,
        details={"intent_id": intent_id, "tool": intent.tool, "risk_tier": intent.risk_tier, "reason": reason},
    )
    return intent
