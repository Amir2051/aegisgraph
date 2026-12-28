"""Worker: claim one Intent, execute it in the sandbox, write Facts, exit.

Crash-safety protocol
---------------------
* **Claim** is a single ``UPDATE … WHERE id=(SELECT … PENDING …) AND status='PENDING'
  RETURNING id`` setting ``RUNNING``, ``lease_owner`` and ``lease_expires_at``.
  Two workers can never both win (SQLite: IMMEDIATE txn; Postgres: SKIP LOCKED +
  status guard).
* **Heartbeat** extends the lease while the sandbox runs.
* **Recovery**: any RUNNING intent whose lease expired goes back to PENDING
  (or FAILED after ``max_intent_attempts``). Recovery bumps nothing else, so
  a slow-but-alive worker is detected by:
* **Fencing**: results are committed only if ``status='RUNNING' AND
  lease_owner=<me>`` still holds; otherwise the whole result transaction is
  rolled back, so a zombie worker can never write facts for an intent that
  was re-assigned.
"""

from __future__ import annotations

import asyncio
import logging
from datetime import timedelta
from typing import Literal

from pydantic import BaseModel, Field
from sqlalchemy import select, update

from app.agents.base import BudgetExceeded, Runtime, StructuredOutputError
from app.agents.blackboard import add_candidate_finding, link_assets, upsert_asset
from app.db.audit import audit
from app.db.models import Fact, Intent, IntentStatus, RiskTier, Task, TaskStatus, ToolExecution, utcnow
from app.policy.approvals import assert_transition
from app.sandbox.proxy import issue_credential, revoke_credentials
from app.tools.registry import ToolResult

log = logging.getLogger("aegis.worker")


class LeaseLost(RuntimeError):
    pass


class ExtractedEntity(BaseModel):
    kind: Literal["domain", "ip", "url", "email", "sha256", "sha1", "md5", "cve", "btc_wallet", "eth_wallet", "username", "service"]
    value: str
    context: str = ""


class ExtractionOutput(BaseModel):
    entities: list[ExtractedEntity] = Field(default_factory=list, max_length=200)
    triage_summary: str = ""
    severity: Literal["info", "low", "medium", "high", "critical"] = "info"


EXTRACT_SYSTEM = """You are a fast entity-extraction model for security logs. Extract only
entities that literally appear in the text. Never infer or invent values."""


async def recover_expired_leases(rt: Runtime) -> int:
    now = utcnow()
    max_attempts = rt.settings.max_intent_attempts
    async with rt.db.session() as s:
        failed = await s.execute(
            update(Intent)
            .where(Intent.status == IntentStatus.RUNNING, Intent.lease_expires_at < now, Intent.attempts >= max_attempts)
            .values(status=IntentStatus.FAILED, error="lease expired; max attempts reached", lease_owner=None, lease_expires_at=None)
            .returning(Intent.id, Intent.task_id)
        )
        failed_rows = failed.all()
        requeued = await s.execute(
            update(Intent)
            .where(Intent.status == IntentStatus.RUNNING, Intent.lease_expires_at < now)
            .values(status=IntentStatus.PENDING, lease_owner=None, lease_expires_at=None, error="lease expired; requeued")
            .returning(Intent.id, Intent.task_id)
        )
        requeued_rows = requeued.all()
        for iid, tid in failed_rows:
            await audit(s, agent_id="recovery", event="intent.lease_failed", task_id=tid, details={"intent_id": iid})
        for iid, tid in requeued_rows:
            await audit(s, agent_id="recovery", event="intent.lease_requeued", task_id=tid, details={"intent_id": iid})
    for _, tid in failed_rows + requeued_rows:
        rt.events.publish("intent", tid)
    return len(failed_rows) + len(requeued_rows)


class Worker:
    def __init__(self, rt: Runtime, worker_id: str):
        self.rt, self.id = rt, worker_id

    # -- claim -------------------------------------------------------------

    async def claim(self, task_id: str | None = None) -> Intent | None:
        rt = self.rt
        sub = (
            select(Intent.id)
            .join(Task, Task.id == Intent.task_id)
            .where(Intent.status == IntentStatus.PENDING, Task.status == TaskStatus.RUNNING)
            .order_by(Intent.priority.desc(), Intent.created_at)
            .limit(1)
        )
        if task_id:
            sub = sub.where(Intent.task_id == task_id)
        if not rt.db.is_sqlite:  # pragma: no cover - needs PG
            sub = sub.with_for_update(skip_locked=True, of=Intent)
        now = utcnow()
        async with rt.db.session() as s:
            res = await s.execute(
                update(Intent)
                .where(Intent.id == sub.scalar_subquery(), Intent.status == IntentStatus.PENDING)
                .values(
                    status=IntentStatus.RUNNING,
                    lease_owner=self.id,
                    lease_expires_at=now + timedelta(seconds=rt.settings.lease_seconds),
                    attempts=Intent.attempts + 1,
                    updated_at=now,
                )
                .returning(Intent.id)
                .execution_options(synchronize_session=False)
            )
            iid = res.scalar_one_or_none()
            if iid is None:
                return None
            intent = await s.get(Intent, iid, populate_existing=True)
            await audit(s, agent_id=self.id, event="intent.claimed", task_id=intent.task_id, details={"intent_id": iid, "attempt": intent.attempts})
        rt.events.publish("intent", intent.task_id, intent_id=iid, status="RUNNING")
        return intent

    async def _heartbeat(self, intent_id: str) -> None:
        interval = max(1.0, self.rt.settings.lease_seconds / 3)
        while True:
            await asyncio.sleep(interval)
            async with self.rt.db.session() as s:
                await s.execute(
                    update(Intent)
                    .where(Intent.id == intent_id, Intent.lease_owner == self.id, Intent.status == IntentStatus.RUNNING)
                    .values(lease_expires_at=utcnow() + timedelta(seconds=self.rt.settings.lease_seconds))
                )

    async def _finish(self, s, intent_id: str, status: IntentStatus, error: str | None = None) -> None:
        assert_transition(IntentStatus.RUNNING, status)
        res = await s.execute(
            update(Intent)
            .where(Intent.id == intent_id, Intent.status == IntentStatus.RUNNING, Intent.lease_owner == self.id)
            .values(status=status, error=error, lease_owner=None, lease_expires_at=None, updated_at=utcnow())
            .returning(Intent.id)
        )
        if res.scalar_one_or_none() is None:
            raise LeaseLost(intent_id)

    # -- run ---------------------------------------------------------------

    async def run_once(self, task_id: str | None = None) -> bool:
        await recover_expired_leases(self.rt)
        intent = await self.claim(task_id)
        if intent is None:
            return False
        try:
            await self.execute(intent)
        except LeaseLost:
            log.warning("%s lost lease on %s; results discarded", self.id, intent.id)
            async with self.rt.db.session() as s:
                await audit(s, agent_id=self.id, event="intent.lease_lost", task_id=intent.task_id, details={"intent_id": intent.id})
        return True

    async def execute(self, intent: Intent) -> None:
        rt = self.rt
        spec = rt.registry.get(intent.tool) if intent.tool in rt.registry else None

        # Defence in depth: re-check scope, task state and budget at claim time.
        async with rt.db.session() as s:
            task = await s.get(Task, intent.task_id)
            assert task is not None
            reason = None
            if task.status != TaskStatus.RUNNING:
                await self._finish(s, intent.id, IntentStatus.CANCELLED, f"task {task.status}")
                return
            if spec is None:
                reason = f"unknown tool {intent.tool}"
            else:
                d = rt.gate_for(task.scope_policy).check_intent(intent.tool, RiskTier(intent.risk_tier), intent.targets)
                if not d.allowed:
                    reason = f"scope gate (claim-time): {d.reason}"
            if reason:
                await self._finish(s, intent.id, IntentStatus.BLOCKED, reason)
                await audit(s, agent_id=self.id, event="scope.blocked", task_id=task.id, details={"intent_id": intent.id, "reason": reason, "stage": "claim"})
                rt.events.publish("intent", task.id, intent_id=intent.id, status="BLOCKED")
                return
            try:
                await rt.budget.charge_tool_call(s, task.id)
            except BudgetExceeded as e:
                budget_err = e
            else:
                budget_err = None
                execution = ToolExecution(intent_id=intent.id, task_id=task.id, worker_id=self.id, sandbox=rt.runner.name)
                s.add(execution)
                await s.flush()
                token = await issue_credential(s, task_id=task.id, intent_id=intent.id, execution_id=execution.id, ttl_s=rt.settings.egress_token_ttl_s)
                exec_id = execution.id
        if budget_err is not None:
            await rt.budget.trip(budget_err.task_id, budget_err.reason)
            return

        inputs: dict[str, bytes] = {}
        result: ToolResult | None = None
        if sha := intent.params.get("artifact_sha256"):
            try:
                inputs["artifact"] = rt.evidence.get(sha)  # integrity re-verified on read
            except Exception as e:
                result = ToolResult(ok=False, error=f"artifact unavailable: {e}")
        if result is None:
            hb = asyncio.create_task(self._heartbeat(intent.id))
            try:
                result = await rt.runner.run(spec, intent.params, token=token, task_id=intent.task_id, execution_id=exec_id, inputs=inputs)
            finally:
                hb.cancel()

        extraction = None
        if result.ok and result.extraction_text:
            try:
                extraction = await rt.caller.call(
                    task_id=intent.task_id, agent_id=f"extractor:{self.id}", role="extractor",
                    system=EXTRACT_SYSTEM, user=result.extraction_text[:20000], output=ExtractionOutput,
                )
            except (StructuredOutputError, BudgetExceeded) as e:
                log.warning("extraction skipped: %s", e)

        await self._commit_result(intent, exec_id, result, extraction)

    async def _commit_result(self, intent: Intent, exec_id: str, result: ToolResult, extraction: ExtractionOutput | None) -> None:
        rt = self.rt
        artifact_sha = rt.evidence.put(result.raw) if result.raw else None
        async with rt.db.session() as s:
            task = await s.get(Task, intent.task_id)
            execution = await s.get(ToolExecution, exec_id)
            assert task is not None and execution is not None
            execution.finished_at = utcnow()
            execution.ok = result.ok
            execution.error = result.error
            execution.artifact_sha256 = artifact_sha
            execution.artifact_path = str(rt.evidence.path_for(artifact_sha)) if artifact_sha else None
            execution.egress_flows = result.egress_flows

            fact_ids: list[str] = []
            if result.ok:
                for fd in result.facts:
                    fact = Fact(task_id=task.id, execution_id=exec_id, subject=fd.subject[:512], predicate=fd.predicate[:64], object=fd.object, data=fd.data)
                    s.add(fact)
                    await s.flush()
                    fact_ids.append(fact.id)
                    src = await upsert_asset(s, fd.subject_kind, fd.subject, task.id) if fd.subject_kind else None
                    dst = await upsert_asset(s, fd.object_kind, fd.object, task.id) if fd.object_kind else None
                    if src and dst:
                        await link_assets(s, src, dst, fd.predicate, task.id, fact.id)
                if extraction is not None:
                    text = (result.extraction_text or "").lower()
                    for ent in extraction.entities:
                        if ent.value and ent.value.lower() in text:  # grounding check
                            fact = Fact(task_id=task.id, execution_id=exec_id, subject=f"execution:{exec_id}", predicate="llm_extracted", object=ent.value, data={"kind": ent.kind, "context": ent.context[:200]}, provenance="llm_extracted_grounded")
                            s.add(fact)
                            await s.flush()
                            await upsert_asset(s, ent.kind, ent.value, task.id)
                        else:
                            await audit(s, agent_id=f"extractor:{self.id}", event="extraction.ungrounded_dropped", task_id=task.id, details={"value": ent.value[:200]})
                # Verifier re-probes confirm existing findings; they never spawn new ones.
                for fd in result.candidate_findings if intent.created_by != "verifier" else []:
                    ev = [fact_ids[i] for i in fd.evidence_fact_indexes if 0 <= i < len(fact_ids)]
                    await add_candidate_finding(
                        rt, s, task, kind=fd.kind, title=fd.title, target=fd.target, severity=fd.severity,
                        description=fd.description, params=fd.params, evidence_fact_ids=ev, mitre=fd.mitre,
                        proposed_by=f"tool:{intent.tool}",
                    )

            await self._finish(s, intent.id, IntentStatus.COMPLETED if result.ok else IntentStatus.FAILED, result.error)
            await revoke_credentials(s, execution_id=exec_id)
            await audit(
                s, agent_id=self.id, event="tool.executed", task_id=task.id, artifact_sha256=artifact_sha,
                details={"intent_id": intent.id, "execution_id": exec_id, "tool": intent.tool, "ok": result.ok, "error": result.error, "facts": len(fact_ids), "egress_flows": result.egress_flows, "sandbox": rt.runner.name},
            )
        rt.events.publish("intent", intent.task_id, intent_id=intent.id, status="COMPLETED" if result.ok else "FAILED")
