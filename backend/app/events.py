"""In-process pub/sub used for SSE streaming and for waking the Planner on
blackboard transitions. The DB remains the source of truth; events only
carry "something changed" signals and are safe to drop."""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncIterator
from typing import Any

from app.db.models import utcnow


class EventBus:
    def __init__(self, max_queue: int = 1000):
        self._subs: set[asyncio.Queue[dict[str, Any]]] = set()
        self._max = max_queue
        self._task_signals: dict[str, asyncio.Event] = {}

    def publish(self, type_: str, task_id: str | None = None, **data: Any) -> None:
        evt = {"type": type_, "task_id": task_id, "ts": utcnow().isoformat(), **data}
        for q in list(self._subs):
            try:
                q.put_nowait(evt)
            except asyncio.QueueFull:  # slow consumer: drop rather than block agents
                pass
        if task_id:
            self.signal(task_id).set()

    def signal(self, task_id: str) -> asyncio.Event:
        return self._task_signals.setdefault(task_id, asyncio.Event())

    async def wait(self, task_id: str, timeout: float) -> bool:
        ev = self.signal(task_id)
        try:
            await asyncio.wait_for(ev.wait(), timeout)
            return True
        except TimeoutError:
            return False
        finally:
            ev.clear()

    async def subscribe(self, task_id: str | None = None) -> AsyncIterator[dict[str, Any]]:
        q: asyncio.Queue[dict[str, Any]] = asyncio.Queue(self._max)
        self._subs.add(q)
        try:
            while True:
                evt = await q.get()
                if task_id is None or evt.get("task_id") == task_id:
                    yield evt
        finally:
            self._subs.discard(q)

    @staticmethod
    def sse(evt: dict[str, Any]) -> str:
        return f"event: {evt['type']}\ndata: {json.dumps(evt, default=str)}\n\n"
