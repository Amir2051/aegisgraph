"""Intake & Scope Agent.

Turns the operator's free-text objective into a machine-verifiable
``ScopePolicy`` plus root Goals. The LLM's scope is a *proposal*:

* operator supplied a scope → final = ``narrow(operator, proposed)``; the
  model can tighten but never widen. Task starts RUNNING.
* no operator scope → task waits in SCOPE_REVIEW until an operator
  confirms (optionally edits) the proposal. Nothing executes before that.
"""

from __future__ import annotations

from pydantic import BaseModel, Field

from app.agents.base import BudgetExceeded, Runtime
from app.db.audit import audit
from app.db.models import Goal, Task, TaskStatus
from app.policy.scope_gate import ScopePolicy, narrow

SYSTEM = """You are the Intake & Scope agent of a security investigation orchestrator.
Extract the investigation scope from the operator's objective. Be conservative:
include only assets the operator explicitly authorizes; put anything they exclude
in deny lists; prefer the lowest risk tier that achieves the objective.
Break the objective into 1-6 concrete, verifiable investigation goals."""


class IntakeOutput(BaseModel):
    summary: str
    proposed_scope: ScopePolicy
    goals: list[str] = Field(min_length=1, max_length=10)


async def run_intake(rt: Runtime, objective: str, operator_scope: ScopePolicy | None) -> Task:
    async with rt.db.session() as s:
        task = Task(objective=objective, status=TaskStatus.SCOPE_REVIEW, operator_scope=operator_scope.model_dump(mode="json") if operator_scope else None)
        s.add(task)
        await s.flush()
        await audit(s, agent_id="operator", event="task.created", task_id=task.id, details={"objective": objective[:2000], "operator_scope": task.operator_scope})
        task_id = task.id

    try:
        out = await rt.caller.call(
            task_id=task_id,
            agent_id="intake",
            role="intake",
            system=SYSTEM,
            user=f"Operator objective:\n{objective}\n\nOperator-declared scope (authoritative, may be empty):\n"
            + (operator_scope.model_dump_json(indent=1) if operator_scope else "none"),
            output=IntakeOutput,
        )
    except BudgetExceeded:  # breaker already halted the task
        async with rt.db.session() as s:
            return await s.get(Task, task_id)

    async with rt.db.session() as s:
        task = await s.get(Task, task_id)
        assert task is not None
        task.proposed_scope = out.proposed_scope.model_dump(mode="json")
        for g in out.goals:
            s.add(Goal(task_id=task_id, description=g[:1000]))
        if operator_scope is not None:
            final = narrow(operator_scope, out.proposed_scope)
            task.scope_policy = final.model_dump(mode="json")
            task.status = TaskStatus.RUNNING
        await audit(
            s,
            agent_id="intake",
            event="scope.proposed" if operator_scope is None else "scope.finalized",
            task_id=task_id,
            details={"proposed": task.proposed_scope, "final": task.scope_policy or None, "goals": out.goals},
        )
    rt.events.publish("task", task_id, status=task.status)
    return task


async def confirm_scope(rt: Runtime, task_id: str, scope: ScopePolicy | None, operator: str) -> Task:
    """Operator confirms the proposed scope (or supplies an edited one)."""
    async with rt.db.session() as s:
        task = await s.get(Task, task_id)
        if task is None or task.status != TaskStatus.SCOPE_REVIEW:
            raise ValueError("task is not awaiting scope review")
        final = scope or ScopePolicy.model_validate(task.proposed_scope or {})
        if not final.allow_domains and not final.allow_cidrs:
            raise ValueError("refusing an empty scope: nothing would be in scope")
        task.scope_policy = final.model_dump(mode="json")
        task.status = TaskStatus.RUNNING
        await audit(s, agent_id=f"operator:{operator}", event="scope.confirmed", task_id=task_id, details={"final": task.scope_policy})
    rt.events.publish("task", task_id, status=TaskStatus.RUNNING)
    return task
