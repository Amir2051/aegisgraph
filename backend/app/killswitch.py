"""Hard kill-switch & circuit-breaker action. No LLM involvement.

Order matters:
  1. one DB transaction: task → KILLED/HALTED_BUDGET, all live intents →
     CANCELLED, every egress credential for the task revoked. From this
     commit on, the gateway rejects all traffic for the task (it checks the
     credential *and* the task status on every request).
  2. kill sandbox containers by label (works even if the orchestrator process
     that started them is wedged or gone).
Usable from the API, the budget breaker, and ``python -m app.cli kill`` directly
against the database (no running API needed).
"""

from __future__ import annotations

from sqlalchemy import select, update

from app.db.audit import audit
from app.db.models import Intent, IntentStatus, Task, TaskStatus, utcnow
from app.db.session import Database
from app.sandbox.proxy import revoke_credentials

LIVE = (IntentStatus.PENDING, IntentStatus.AWAITING_APPROVAL, IntentStatus.RUNNING)


async def engage(
    db: Database,
    *,
    task_id: str | None,
    reason: str,
    actor: str,
    status: TaskStatus = TaskStatus.KILLED,
    runner=None,
    events=None,
) -> dict:
    async with db.session() as s:
        q = select(Task.id).where(Task.status.notin_([TaskStatus.COMPLETED, TaskStatus.FAILED, TaskStatus.KILLED, TaskStatus.HALTED_BUDGET]))
        if task_id:
            q = q.where(Task.id == task_id)
        ids = list((await s.execute(q)).scalars())
        if ids:
            await s.execute(update(Task).where(Task.id.in_(ids)).values(status=status, halt_reason=reason, updated_at=utcnow()))
            cancelled = (
                await s.execute(
                    update(Intent)
                    .where(Intent.task_id.in_(ids), Intent.status.in_(LIVE))
                    .values(status=IntentStatus.CANCELLED, error=f"{status}: {reason}", lease_owner=None, lease_expires_at=None)
                    .returning(Intent.id)
                )
            ).all()
        else:
            cancelled = []
        revoked = 0
        for tid in ids or ([task_id] if task_id else []):
            revoked += await revoke_credentials(s, task_id=tid)
        if not task_id:
            revoked += await revoke_credentials(s)
        for tid in ids:
            await audit(s, agent_id=actor, event="killswitch.engaged" if status == TaskStatus.KILLED else "budget.breaker_tripped", task_id=tid, details={"reason": reason, "status": status})
    killed = 0
    if runner is not None:
        killed = await runner.kill_task(task_id)
    if events is not None:
        for tid in ids:
            events.publish("task", tid, status=status, reason=reason)
    return {"tasks": ids, "intents_cancelled": len(cancelled), "credentials_revoked": revoked, "sandboxes_killed": killed}
