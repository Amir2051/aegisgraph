"""(b) High-risk intents pause at AWAITING_APPROVAL until an operator approves."""

from __future__ import annotations

import pytest
from sqlalchemy import select

from app.agents.blackboard import enqueue_intent
from app.agents.worker import Worker
from app.db.models import Approval, Intent, IntentStatus, RiskTier, Task, ToolExecution
from app.policy.approvals import ApprovalError, InvalidTransition, assert_transition, decide
from app.policy.scope_gate import ScopePolicy
from tests.conftest import SCOPE, make_running_task


async def _enqueue(rt, task, tool, params):
    async with rt.db.session() as s:
        t = await s.get(Task, task.id)
        return await enqueue_intent(rt, s, t, tool=tool, params=params, agent_id="planner")


async def test_passive_intent_is_auto_approved(rt):
    task = await make_running_task(rt)
    i = await _enqueue(rt, task, "dns_lookup", {"domain": "example.com"})
    assert i.status == IntentStatus.PENDING and i.risk_tier == RiskTier.PASSIVE_READ


async def test_active_probe_waits_for_approval_then_runs(rt, internet):
    task = await make_running_task(rt)
    i = await _enqueue(rt, task, "http_inspect", {"url": "https://www.example.com/"})
    assert i.status == IntentStatus.AWAITING_APPROVAL
    assert i.risk_tier == RiskTier.ACTIVE_PROBE

    worker = Worker(rt, "w-test")
    for _ in range(3):  # paused: no worker can claim it, nothing leaves the box
        assert await worker.run_once() is False
    assert internet.requests == []

    async with rt.db.session() as s:
        await decide(s, i.id, approve=True, operator="alice", reason="authorized in RoE §2")
    assert await worker.run_once() is True

    async with rt.db.session() as s:
        intent = await s.get(Intent, i.id)
        assert intent.status == IntentStatus.COMPLETED
        assert (await s.execute(select(Approval).where(Approval.intent_id == i.id))).scalar_one().operator == "alice"
        assert (await s.execute(select(ToolExecution).where(ToolExecution.intent_id == i.id))).scalar_one().ok
    assert "www.example.com" in internet.hosts_contacted()


async def test_rejected_intent_never_runs(rt, internet):
    task = await make_running_task(rt)
    i = await _enqueue(rt, task, "http_inspect", {"url": "https://www.example.com/"})
    async with rt.db.session() as s:
        await decide(s, i.id, approve=False, operator="bob", reason="too noisy")
    assert await Worker(rt, "w").run_once() is False
    async with rt.db.session() as s:
        assert (await s.get(Intent, i.id)).status == IntentStatus.REJECTED
    assert internet.requests == []


async def test_double_decision_and_non_awaiting_refused(rt):
    task = await make_running_task(rt)
    i = await _enqueue(rt, task, "http_inspect", {"url": "https://www.example.com/"})
    async with rt.db.session() as s:
        await decide(s, i.id, approve=True, operator="a")
    with pytest.raises(ApprovalError):
        async with rt.db.session() as s:
            await decide(s, i.id, approve=False, operator="b")
    p = await _enqueue(rt, task, "dns_lookup", {"domain": "example.com"})
    with pytest.raises(ApprovalError):
        async with rt.db.session() as s:
            await decide(s, p.id, approve=True, operator="a")


async def test_state_machine_rejects_illegal_transitions():
    assert_transition(IntentStatus.AWAITING_APPROVAL, IntentStatus.PENDING)
    for src, dst in [
        (IntentStatus.AWAITING_APPROVAL, IntentStatus.RUNNING),  # skip approval
        (IntentStatus.BLOCKED, IntentStatus.PENDING),  # un-block
        (IntentStatus.REJECTED, IntentStatus.PENDING),
        (IntentStatus.COMPLETED, IntentStatus.RUNNING),
    ]:
        with pytest.raises(InvalidTransition):
            assert_transition(src, dst)


async def test_intrusive_method_escalates_and_scope_cap_blocks_even_with_approval(rt):
    task = await make_running_task(rt)  # scope max = ACTIVE_PROBE
    i = await _enqueue(rt, task, "http_inspect", {"url": "https://www.example.com/", "method": "DELETE"})
    assert i.risk_tier == RiskTier.INTRUSIVE_ACTION
    assert i.status == IntentStatus.BLOCKED  # never reaches the approval queue
    assert "exceeds scope max" in i.error

    wide = await make_running_task(rt, SCOPE.model_copy(update={"max_risk_tier": RiskTier.INTRUSIVE_ACTION}))
    j = await _enqueue(rt, wide, "http_inspect", {"url": "https://www.example.com/", "method": "POST"})
    assert j.status == IntentStatus.AWAITING_APPROVAL


async def test_configurable_thresholds(tmp_path, internet):
    import httpx

    from app.orchestrator import build_runtime
    from tests.conftest import make_settings, mock_providers

    s = make_settings(tmp_path, approvals={"auto_approve_max_tier": "ACTIVE_PROBE", "always_require_approval": ["rdap_lookup"]})
    rt = build_runtime(s, providers=mock_providers(), gateway_transport=httpx.MockTransport(internet.handler), gateway_resolver=internet.resolve)
    await rt.db.create_all()
    task = await make_running_task(rt)
    assert (await _enqueue(rt, task, "http_inspect", {"url": "https://www.example.com/"})).status == IntentStatus.PENDING
    assert (await _enqueue(rt, task, "rdap_lookup", {"query": "example.com"})).status == IntentStatus.AWAITING_APPROVAL
    await rt.db.dispose()


async def test_llm_cannot_downgrade_risk_by_claiming(rt):
    """Risk comes from the tool spec + params, never from planner text."""
    task = await make_running_task(rt)
    i = await _enqueue(rt, task, "http_inspect", {"url": "https://www.example.com/", "method": "GET"})
    assert i.risk_tier == RiskTier.ACTIVE_PROBE


async def test_worker_rechecks_scope_at_claim_time(rt, internet):
    """Scope narrowed after enqueue → the queued intent is blocked, not run."""
    task = await make_running_task(rt)
    i = await _enqueue(rt, task, "dns_lookup", {"domain": "www.example.com"})
    async with rt.db.session() as s:
        t = await s.get(Task, task.id)
        t.scope_policy = ScopePolicy(allow_domains=["example.com"]).model_dump(mode="json")
    assert await Worker(rt, "w").run_once() is True
    async with rt.db.session() as s:
        intent = await s.get(Intent, i.id)
    assert intent.status == IntentStatus.BLOCKED and "claim-time" in intent.error
    assert internet.requests == []
