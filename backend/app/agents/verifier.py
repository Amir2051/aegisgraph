"""Verifier / Retester Agent (deterministic, no LLM).

For every CANDIDATE finding it looks up a ``VerifierRule`` by ``finding.kind``:

1. re-check the finding's target against the *current* scope,
2. enqueue an independent secondary probe (a fresh Intent, executed by the
   normal worker pool inside the sandbox, with its own evidence + audit),
3. when that probe completes, evaluate a pure predicate over the probe's
   *new* facts. VERIFIED only if the predicate holds.

Kinds without a rule become UNVERIFIABLE and are never reported as verified.
An LLM can propose findings but can never promote one.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from sqlalchemy import select

from app.agents.base import Runtime
from app.agents.blackboard import enqueue_intent
from app.db.audit import audit
from app.db.models import Fact, Finding, FindingStatus, Intent, IntentStatus, Task, TaskStatus, ToolExecution
from app.tools.builtin.http_inspect import VERSION_RE

FactPredicate = Callable[[list[Fact], Finding], tuple[bool, str]]


@dataclass(frozen=True)
class VerifierRule:
    tool: str
    params: Callable[[Finding], dict[str, Any]]
    predicate: FactPredicate
    scope_target: Callable[[Finding], str | None]


def _fact(facts: list[Fact], predicate: str, subject: str | None = None) -> Fact | None:
    return next((f for f in facts if f.predicate == predicate and (subject is None or f.subject == subject)), None)


def _bool_fact_is(pred: str, expect: str) -> FactPredicate:
    def check(facts: list[Fact], f: Finding) -> tuple[bool, str]:
        fact = _fact(facts, pred)
        if fact is None:
            return False, f"re-probe produced no {pred} fact"
        return fact.object == expect, f"re-probe {pred}={fact.object}"

    return check


def _header_missing(facts: list[Fact], f: Finding) -> tuple[bool, str]:
    h = f.params.get("header", "")
    fact = _fact(facts, f"header_present:{h}", f.params.get("url"))
    if fact is None:
        return False, f"re-probe did not observe header state for {h}"
    return fact.object == "false", f"re-probe header_present:{h}={fact.object}"


def _version_disclosed(facts: list[Fact], f: Finding) -> tuple[bool, str]:
    fact = _fact(facts, "server_header", f.params.get("url"))
    if fact is None:
        return False, "re-probe saw no Server header"
    return bool(VERSION_RE.search(fact.object)), f"re-probe Server: {fact.object!r}"


def _indicator_present(facts: list[Fact], f: Finding) -> tuple[bool, str]:
    want = str(f.params.get("indicator", "")).lower()
    hit = any(x.predicate == "contains_indicator" and x.object.lower() == want for x in facts)
    return hit, f"re-parse {'found' if hit else 'did not find'} {want}"


def _ioc_params(f: Finding) -> dict[str, Any]:
    src = str(f.params.get("source", ""))
    if src.startswith("artifact:"):
        return {"artifact_sha256": src.split(":", 1)[1], "watchlist": [f.params["indicator"]]}
    # inline text: re-parse the artifact the original execution stored (hash-verified)
    return {"artifact_sha256": f.params.get("_artifact_sha256", ""), "watchlist": [f.params["indicator"]]}


RULES: dict[str, VerifierRule] = {
    "dns.missing_spf": VerifierRule(
        "dns_lookup", lambda f: {"domain": f.params["domain"], "record_types": ["TXT"], "check_email_auth": True},
        _bool_fact_is("spf_present", "false"), lambda f: f.params.get("domain"),
    ),
    "dns.missing_dmarc": VerifierRule(
        "dns_lookup", lambda f: {"domain": f.params["domain"], "record_types": ["TXT"], "check_email_auth": True},
        _bool_fact_is("dmarc_present", "false"), lambda f: f.params.get("domain"),
    ),
    "http.missing_security_header": VerifierRule(
        "http_inspect", lambda f: {"url": f.params["url"], "method": "GET"}, _header_missing, lambda f: f.params.get("url"),
    ),
    "http.server_version_disclosure": VerifierRule(
        "http_inspect", lambda f: {"url": f.params["url"], "method": "GET"}, _version_disclosed, lambda f: f.params.get("url"),
    ),
    "ioc.watchlist_match": VerifierRule("indicator_parser", _ioc_params, _indicator_present, lambda f: None),
}

_SHA = re.compile(r"^[0-9a-f]{64}$")


async def _source_artifact(s, f: Finding) -> str | None:
    """sha256 of the artifact behind the finding's first evidence fact."""
    if not f.evidence_fact_ids:
        return None
    fact = await s.get(Fact, f.evidence_fact_ids[0])
    if fact is None or fact.execution_id is None:
        return None
    exe = await s.get(ToolExecution, fact.execution_id)
    return exe.artifact_sha256 if exe else None


async def run_verifier(rt: Runtime, task_id: str) -> dict[str, int]:
    stats = {"enqueued": 0, "verified": 0, "rejected": 0, "unverifiable": 0, "pending": 0}
    async with rt.db.session() as s:
        task = await s.get(Task, task_id)
        if task is None or task.status != TaskStatus.RUNNING:
            return stats
        gate = rt.gate_for(task.scope_policy)
        candidates = (await s.execute(select(Finding).where(Finding.task_id == task_id, Finding.status == FindingStatus.CANDIDATE))).scalars().all()
        for f in candidates:
            rule = RULES.get(f.kind)
            v = dict(f.verification or {})
            if rule is None:
                f.status, f.verification = FindingStatus.UNVERIFIABLE, {"reason": f"no deterministic verifier for kind {f.kind!r}"}
                stats["unverifiable"] += 1
                await audit(s, agent_id="verifier", event="finding.unverifiable", task_id=task_id, details={"finding_id": f.id, "kind": f.kind})
                continue

            if "intent_id" not in v:
                tgt = rule.scope_target(f)
                if tgt is not None and not gate.check_target(tgt).allowed:
                    f.status, f.verification = FindingStatus.REJECTED, {"reason": f"target out of scope: {tgt}"}
                    stats["rejected"] += 1
                    continue
                try:
                    params = rule.params(f)
                except KeyError as e:
                    f.status, f.verification = FindingStatus.REJECTED, {"reason": f"finding missing param {e}"}
                    stats["rejected"] += 1
                    continue
                if rule.tool == "indicator_parser" and not _SHA.match(params.get("artifact_sha256") or ""):
                    params["artifact_sha256"] = await _source_artifact(s, f) or ""
                intent = await enqueue_intent(
                    rt, s, task, tool=rule.tool, params=params, agent_id="verifier",
                    rationale=f"independent re-probe of finding {f.id}", priority=90,
                    dedupe_salt=f"#verify:{f.id}", inherit_approval=True,
                )
                if intent is None:
                    continue
                f.verification = {"intent_id": intent.id, "rule": f.kind}
                stats["enqueued"] += 1
                if intent.status != IntentStatus.BLOCKED:
                    continue
                v = f.verification

            intent = await s.get(Intent, v["intent_id"])
            if intent is None:
                continue
            if intent.status in {IntentStatus.PENDING, IntentStatus.RUNNING, IntentStatus.AWAITING_APPROVAL}:
                stats["pending"] += 1
                continue
            if intent.status != IntentStatus.COMPLETED:
                f.status = FindingStatus.REJECTED
                f.verification = {**v, "reason": f"re-probe {intent.status}: {intent.error}"}
                stats["rejected"] += 1
            else:
                exec_ids = (await s.execute(select(ToolExecution.id).where(ToolExecution.intent_id == intent.id, ToolExecution.ok.is_(True)))).scalars().all()
                facts = list((await s.execute(select(Fact).where(Fact.execution_id.in_(exec_ids or ["-"])))).scalars().all())
                ok, why = rule.predicate(facts, f)
                f.status = FindingStatus.VERIFIED if ok else FindingStatus.REJECTED
                f.verification = {**v, "reason": why, "probe_facts": [x.id for x in facts][:50], "probe_executions": list(exec_ids)}
                stats["verified" if ok else "rejected"] += 1
            await audit(s, agent_id="verifier", event=f"finding.{f.status.lower()}", task_id=task_id, details={"finding_id": f.id, "kind": f.kind, "verification": f.verification})
            rt.events.publish("finding", task_id, finding_id=f.id, status=f.status)
    return stats
