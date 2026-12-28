"""Orchestrator: wires agents to the blackboard and drives tasks.

* A **global worker pool** (``worker_concurrency``) claims intents from any
  RUNNING task.
* One **driver loop per task** wakes on blackboard events (or a short
  timeout), runs the Planner when state changed, runs the Verifier, and
  decides completion → Reporter.
* The budget breaker and kill-switch share ``app.killswitch.engage``.
"""

from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass

from sqlalchemy import func, select

from app.agents.base import BudgetExceeded, BudgetGuard, LLMProvider, OpenAICompatibleProvider, Runtime, StructuredCaller, StructuredOutputError
from app.agents.blackboard import count_intents
from app.agents.intake import confirm_scope, run_intake
from app.agents.planner import run_planner
from app.agents.reporter import run_reporter
from app.agents.verifier import run_verifier
from app.agents.worker import Worker
from app.config import Settings, Tier
from app.db.audit import audit
from app.db.models import Finding, FindingStatus, IntentStatus, Task, TaskStatus
from app.db.session import Database
from app.events import EventBus
from app.killswitch import engage
from app.policy.approvals import decide
from app.policy.scope_gate import ScopePolicy
from app.sandbox.proxy import EgressGateway, EvidenceStore
from app.sandbox.runner import build_runner
from app.tools.registry import build_default_registry

log = logging.getLogger("aegis.orchestrator")


def build_runtime(
    settings: Settings,
    *,
    providers: dict[Tier, LLMProvider] | None = None,
    gateway_transport=None,
    gateway_resolver=None,
    db: Database | None = None,
) -> Runtime:
    settings.data_dir.mkdir(parents=True, exist_ok=True)
    db = db or Database(settings.db_url)
    events = EventBus()
    evidence = EvidenceStore(settings.artifacts_dir)
    budget = BudgetGuard(db, settings, events)
    if providers is None:
        p = OpenAICompatibleProvider()
        providers = {Tier.HEAVY: p, Tier.FAST: p}
    caller = StructuredCaller(settings, providers, db, budget)
    gateway = None
    if settings.sandbox.mode == "inprocess":
        gateway = EgressGateway(db, evidence, settings.gateway, transport=gateway_transport, resolver=gateway_resolver)
    runner = build_runner(settings.sandbox, gateway)
    registry = build_default_registry(settings.mcp_servers)
    return Runtime(settings=settings, db=db, registry=registry, caller=caller, budget=budget, events=events, evidence=evidence, runner=runner, gateway=gateway)


@dataclass
class DriveResult:
    task_id: str
    status: str
    report: dict | None = None


class Orchestrator:
    def __init__(self, rt: Runtime):
        self.rt = rt
        self._workers: list[asyncio.Task] = []
        self._drivers: dict[str, asyncio.Task] = {}
        self._stopping = asyncio.Event()
        rt.budget.on_trip = self._on_budget_trip

    # -- lifecycle ------------------------------------------------------

    async def startup(self) -> None:
        await self.rt.db.create_all()

    def start_workers(self) -> None:
        if self._workers:
            return
        self._stopping.clear()
        for i in range(self.rt.settings.worker_concurrency):
            self._workers.append(asyncio.create_task(self._worker_loop(Worker(self.rt, f"worker-{i}")), name=f"worker-{i}"))

    async def shutdown(self) -> None:
        self._stopping.set()
        for t in [*self._workers, *self._drivers.values()]:
            t.cancel()
        await asyncio.gather(*self._workers, *self._drivers.values(), return_exceptions=True)
        self._workers.clear()
        self._drivers.clear()

    async def _worker_loop(self, worker: Worker) -> None:
        while not self._stopping.is_set():
            try:
                did = await worker.run_once()
            except asyncio.CancelledError:
                raise
            except Exception:
                log.exception("%s crashed on an intent; lease recovery will requeue it", worker.id)
                did = False
            if not did:
                await asyncio.sleep(0.05)

    # -- operator actions -----------------------------------------------

    async def create_task(self, objective: str, scope: ScopePolicy | None, autostart: bool = True) -> Task:
        task = await run_intake(self.rt, objective, scope)
        if autostart and task.status == TaskStatus.RUNNING:
            self.start(task.id)
        return task

    async def confirm_scope(self, task_id: str, scope: ScopePolicy | None, operator: str, autostart: bool = True) -> Task:
        task = await confirm_scope(self.rt, task_id, scope, operator)
        if autostart:
            self.start(task_id)
        return task

    async def decide(self, intent_id: str, approve: bool, operator: str, reason: str = ""):
        async with self.rt.db.session() as s:
            intent = await decide(s, intent_id, approve=approve, operator=operator, reason=reason)
        self.rt.events.publish("approval", intent.task_id, intent_id=intent_id, approved=approve)
        return intent

    async def kill(self, task_id: str | None, reason: str, operator: str) -> dict:
        res = await engage(self.rt.db, task_id=task_id, reason=reason, actor=f"operator:{operator}", runner=self.rt.runner, events=self.rt.events)
        for tid in res["tasks"]:
            if (d := self._drivers.get(tid)) and d is not asyncio.current_task():
                d.cancel()
        return res

    async def _on_budget_trip(self, task_id: str, reason: str) -> None:
        await engage(self.rt.db, task_id=task_id, reason=reason, actor="budget_breaker", status=TaskStatus.HALTED_BUDGET, runner=self.rt.runner, events=self.rt.events)

    # -- driving --------------------------------------------------------

    def start(self, task_id: str) -> asyncio.Task:
        self.start_workers()
        if task_id not in self._drivers or self._drivers[task_id].done():
            self._drivers[task_id] = asyncio.create_task(self.drive(task_id), name=f"driver-{task_id}")
        return self._drivers[task_id]

    async def _status(self, task_id: str) -> TaskStatus:
        async with self.rt.db.session() as s:
            t = await s.get(Task, task_id)
            return TaskStatus(t.status)

    async def drive(self, task_id: str, poll_s: float = 0.25) -> DriveResult:
        rt = self.rt
        need_plan = True
        idle_rounds = 0
        try:
            while True:
                status = await self._status(task_id)
                if status.terminal:
                    return DriveResult(task_id, status)
                if status != TaskStatus.RUNNING:
                    await rt.events.wait(task_id, poll_s)
                    continue

                async with rt.db.session() as s:
                    task = await s.get(Task, task_id)
                    planner_done, rounds = task.planner_done, task.planner_rounds
                if need_plan and not planner_done:
                    if rounds >= rt.settings.budget.max_planner_rounds:
                        async with rt.db.session() as s:
                            (await s.get(Task, task_id)).planner_done = True
                            await audit(s, agent_id="orchestrator", event="planner.round_limit", task_id=task_id)
                    else:
                        try:
                            await run_planner(rt, task_id)
                        except BudgetExceeded:
                            continue  # breaker already tripped → status terminal next loop
                        except StructuredOutputError as e:
                            log.warning("planner failed: %s", e)
                    need_plan = False

                await run_verifier(rt, task_id)

                async with rt.db.session() as s:
                    task = await s.get(Task, task_id)
                    active = await count_intents(s, task_id, IntentStatus.PENDING, IntentStatus.RUNNING)
                    awaiting = await count_intents(s, task_id, IntentStatus.AWAITING_APPROVAL)
                    candidates = (await s.execute(select(func.count()).select_from(Finding).where(Finding.task_id == task_id, Finding.status == FindingStatus.CANDIDATE))).scalar_one()
                    planner_done = task.planner_done

                if active == 0 and awaiting == 0 and candidates == 0:
                    if planner_done:
                        return await self._finish(task_id)
                    new = rt.extras.get("planner_new_intents", {}).get(task_id, 0)
                    idle_rounds = idle_rounds + 1 if new == 0 else 0
                    if idle_rounds >= 2:  # planner stalled: nothing new twice in a row
                        return await self._finish(task_id)
                    need_plan = True
                    continue
                idle_rounds = 0

                if await rt.events.wait(task_id, poll_s):
                    # Re-plan only when intents reached terminal states (new facts / dead ends).
                    need_plan = need_plan or await self._has_new_terminal(task_id)
        except asyncio.CancelledError:
            return DriveResult(task_id, await self._status(task_id))

    async def _has_new_terminal(self, task_id: str) -> bool:
        key = "terminal_seen"
        async with self.rt.db.session() as s:
            n = await count_intents(s, task_id, IntentStatus.COMPLETED, IntentStatus.FAILED, IntentStatus.BLOCKED, IntentStatus.REJECTED)
        seen = self.rt.extras.setdefault(key, {})
        changed = seen.get(task_id) != n
        seen[task_id] = n
        return changed

    async def _finish(self, task_id: str) -> DriveResult:
        async with self.rt.db.session() as s:
            task = await s.get(Task, task_id)
            if task.status != TaskStatus.RUNNING:
                return DriveResult(task_id, task.status)
            task.status = TaskStatus.REPORTING
        self.rt.events.publish("task", task_id, status=TaskStatus.REPORTING)
        try:
            out = await run_reporter(self.rt, task_id)
            final = TaskStatus.COMPLETED
        except Exception as e:
            log.exception("reporter failed")
            out, final = {"error": str(e)}, TaskStatus.FAILED
        async with self.rt.db.session() as s:
            task = await s.get(Task, task_id)
            if task.status == TaskStatus.REPORTING:
                task.status = final
            await audit(s, agent_id="orchestrator", event="task.finished", task_id=task_id, details={"status": final})
        self.rt.events.publish("task", task_id, status=final)
        return DriveResult(task_id, final, out)

    async def run_to_completion(self, task_id: str, timeout: float = 60) -> DriveResult:
        return await asyncio.wait_for(self.start(task_id), timeout)
