"""Graph locking: atomic claims, lease recovery, fencing of zombie workers."""

from __future__ import annotations

import asyncio
from datetime import timedelta

import pytest
from sqlalchemy import select, update

from app.agents.blackboard import enqueue_intent
from app.agents.worker import LeaseLost, Worker, recover_expired_leases
from app.db.models import Fact, Intent, IntentStatus, Task, utcnow
from app.tools.registry import ToolResult
from tests.conftest import make_running_task


async def _seed(rt, n: int):
    task = await make_running_task(rt)
    async with rt.db.session() as s:
        t = await s.get(Task, task.id)
        for k in range(n):
            await enqueue_intent(rt, s, t, tool="indicator_parser", params={"text": f"seen 203.0.113.{k} in log"}, agent_id="planner")
    return task


async def test_concurrent_claims_are_exclusive(rt):
    await _seed(rt, 25)
    workers = [Worker(rt, f"w{i}") for i in range(8)]
    claimed: list[str] = []

    async def drain(w):
        while (i := await w.claim()) is not None:
            claimed.append(i.id)
            await asyncio.sleep(0)

    await asyncio.gather(*(drain(w) for w in workers))
    assert len(claimed) == 25
    assert len(set(claimed)) == 25  # no intent claimed twice
    async with rt.db.session() as s:
        owners = (await s.execute(select(Intent.lease_owner).where(Intent.status == IntentStatus.RUNNING))).scalars().all()
    assert len(owners) == 25 and all(owners)


async def test_full_pool_processes_each_intent_exactly_once(rt):
    await _seed(rt, 12)
    workers = [Worker(rt, f"w{i}") for i in range(4)]

    async def loop(w):
        while await w.run_once():
            pass

    await asyncio.gather(*(loop(w) for w in workers))
    async with rt.db.session() as s:
        statuses = (await s.execute(select(Intent.status))).scalars().all()
        facts = (await s.execute(select(Fact))).scalars().all()
    assert statuses.count(IntentStatus.COMPLETED) == 12
    assert len(facts) == 12  # one IOC per intent, written once


async def test_expired_lease_is_requeued_then_failed_after_max_attempts(rt):
    await _seed(rt, 1)
    rt.settings.max_intent_attempts = 2
    for attempt in (1, 2):
        intent = await Worker(rt, f"crashy{attempt}").claim()  # "crash": never finishes
        assert intent is not None and intent.attempts == attempt
        async with rt.db.session() as s:
            await s.execute(update(Intent).values(lease_expires_at=utcnow() - timedelta(seconds=1)))
        await recover_expired_leases(rt)
        async with rt.db.session() as s:
            status = (await s.execute(select(Intent.status))).scalar_one()
        assert status == (IntentStatus.PENDING if attempt == 1 else IntentStatus.FAILED)


async def test_zombie_worker_results_are_fenced(rt):
    await _seed(rt, 1)
    zombie = Worker(rt, "zombie")
    intent = await zombie.claim()
    # zombie stalls past its lease; recovery hands the intent to a new worker
    async with rt.db.session() as s:
        await s.execute(update(Intent).values(lease_expires_at=utcnow() - timedelta(seconds=1)))
    await recover_expired_leases(rt)
    fresh = Worker(rt, "fresh")
    again = await fresh.claim()
    assert again.id == intent.id and again.lease_owner == "fresh"

    from app.db.models import ToolExecution

    async with rt.db.session() as s:
        exe = ToolExecution(intent_id=intent.id, task_id=intent.task_id, worker_id="zombie", sandbox="inprocess")
        s.add(exe)
        await s.flush()
        exe_id = exe.id
    from app.tools.registry import FactDraft

    with pytest.raises(LeaseLost):
        await zombie._commit_result(intent, exe_id, ToolResult(facts=[FactDraft(subject="x", predicate="p", object="zombie-fact")]), None)
    async with rt.db.session() as s:
        assert (await s.execute(select(Fact).where(Fact.object == "zombie-fact"))).first() is None  # rolled back
        assert (await s.get(Intent, intent.id)).lease_owner == "fresh"


async def test_dedupe_prevents_repeating_dead_ends(rt):
    task = await make_running_task(rt)
    async with rt.db.session() as s:
        t = await s.get(Task, task.id)
        a = await enqueue_intent(rt, s, t, tool="dns_lookup", params={"domain": "evil.com"}, agent_id="planner")
        b = await enqueue_intent(rt, s, t, tool="dns_lookup", params={"domain": "evil.com"}, agent_id="planner")
        c = await enqueue_intent(rt, s, t, tool="dns_lookup", params={"domain": "example.com", "record_types": ["A", "AAAA", "MX", "NS", "TXT"]}, agent_id="planner")
        d = await enqueue_intent(rt, s, t, tool="dns_lookup", params={"domain": "example.com"}, agent_id="planner")  # same after defaults
    assert a.status == IntentStatus.BLOCKED and b is None
    assert c is not None and d is None
