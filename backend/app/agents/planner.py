"""Planner Agent (heavy tier).

Woken by blackboard transitions. Reads a compact snapshot of the task DAG
(goals, intents incl. blocked/failed dead ends, recent facts, findings) and
emits atomic Intents. It has *no* authority: every intent goes through
``enqueue_intent`` (validation, dedupe, risk classification, scope gate).
"""

from __future__ import annotations

import json
from typing import Any

from pydantic import BaseModel, Field
from sqlalchemy import select

from app.agents.base import Runtime
from app.agents.blackboard import add_candidate_finding, enqueue_intent
from app.db.audit import audit
from app.db.models import Fact, Finding, Goal, GoalStatus, Intent, Task, TaskStatus

SYSTEM = """You are the Planner of a security investigation orchestrator.
You receive the current exploration graph. Emit the next ATOMIC steps: each intent
is one tool call with concrete params. Rules:
- Only use the listed tools, with params matching their JSON schema.
- Never repeat an intent that already exists (any status). BLOCKED means out of scope: do not retry variants of it.
- Prefer passive tools before active ones.
- Mark goals EXHAUSTED when no useful step remains (dead end), ACHIEVED when facts satisfy them.
- Only propose candidate findings that cite existing fact ids as evidence.
- Set done=true when all goals are achieved or exhausted."""


class PlannedIntent(BaseModel):
    tool: str
    params: dict[str, Any]
    rationale: str = ""
    goal_id: str | None = None
    parent_fact_id: str | None = None
    priority: int = Field(default=50, ge=0, le=100)


class PlannedFinding(BaseModel):
    kind: str
    title: str
    target: str
    severity: str = "info"
    description: str = ""
    params: dict[str, Any] = Field(default_factory=dict)
    evidence_fact_ids: list[str] = Field(default_factory=list)
    mitre: list[str] = Field(default_factory=list)


class PlannerOutput(BaseModel):
    intents: list[PlannedIntent] = Field(default_factory=list, max_length=20)
    new_goals: list[str] = Field(default_factory=list, max_length=5)
    achieved_goal_ids: list[str] = Field(default_factory=list)
    exhausted_goal_ids: list[str] = Field(default_factory=list)
    candidate_findings: list[PlannedFinding] = Field(default_factory=list)
    done: bool = False


async def snapshot(rt: Runtime, task_id: str, max_facts: int = 150) -> dict[str, Any]:
    async with rt.db.session() as s:
        task = await s.get(Task, task_id)
        assert task is not None
        goals = (await s.execute(select(Goal).where(Goal.task_id == task_id))).scalars().all()
        intents = (await s.execute(select(Intent).where(Intent.task_id == task_id).order_by(Intent.created_at))).scalars().all()
        facts = (await s.execute(select(Fact).where(Fact.task_id == task_id).order_by(Fact.created_at.desc()).limit(max_facts))).scalars().all()
        findings = (await s.execute(select(Finding).where(Finding.task_id == task_id))).scalars().all()
    return {
        "objective": task.objective,
        "scope": task.scope_policy,
        "goals": [{"id": g.id, "description": g.description, "status": g.status} for g in goals],
        "intents": [
            {"id": i.id, "tool": i.tool, "params": i.params, "status": i.status, "risk_tier": i.risk_tier, "error": i.error, "by": i.created_by}
            for i in intents
        ],
        "facts": [{"id": f.id, "subject": f.subject, "predicate": f.predicate, "object": f.object[:300]} for f in reversed(facts)],
        "findings": [{"id": f.id, "kind": f.kind, "target": f.target, "status": f.status} for f in findings],
        "tools": rt.registry.schemas(),
    }


async def run_planner(rt: Runtime, task_id: str) -> PlannerOutput:
    snap = await snapshot(rt, task_id)
    out = await rt.caller.call(
        task_id=task_id,
        agent_id="planner",
        role="planner",
        system=SYSTEM,
        user="Exploration graph:\n" + json.dumps(snap, default=str),
        output=PlannerOutput,
    )
    created = blocked = 0
    async with rt.db.session() as s:
        task = await s.get(Task, task_id)
        assert task is not None
        if task.status != TaskStatus.RUNNING:
            return out
        task.planner_rounds += 1
        for g in out.new_goals:
            s.add(Goal(task_id=task_id, description=g[:1000]))
        for gid, status in [(g, GoalStatus.ACHIEVED) for g in out.achieved_goal_ids] + [(g, GoalStatus.EXHAUSTED) for g in out.exhausted_goal_ids]:
            goal = await s.get(Goal, gid)
            if goal and goal.task_id == task_id:
                goal.status = status
        for pi in out.intents:
            intent = await enqueue_intent(
                rt, s, task, tool=pi.tool, params=pi.params, agent_id="planner", goal_id=pi.goal_id,
                parent_fact_id=pi.parent_fact_id, rationale=pi.rationale, priority=pi.priority,
            )
            if intent is not None:
                created += 1
                blocked += intent.status == "BLOCKED"
        for pf in out.candidate_findings:
            await add_candidate_finding(
                rt, s, task, kind=pf.kind, title=pf.title, target=pf.target, severity=pf.severity,
                description=pf.description, params=pf.params, evidence_fact_ids=pf.evidence_fact_ids,
                mitre=pf.mitre, proposed_by="planner",
            )
        if out.done:
            task.planner_done = True
        await audit(
            s, agent_id="planner", event="planner.round", task_id=task_id,
            details={"round": task.planner_rounds, "intents_new": created, "blocked": blocked, "done": out.done},
        )
    rt.extras.setdefault("planner_new_intents", {})[task_id] = created
    return out
