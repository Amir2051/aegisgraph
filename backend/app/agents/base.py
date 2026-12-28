"""Shared agent plumbing: LLM providers, structured-output caller with
validation-feedback retries, token/cost accounting and the budget circuit breaker.

Every LLM call:
  1. pre-checks the task budget (refuses if already exhausted),
  2. requests strict JSON-schema output from the tier's endpoint,
  3. atomically charges tokens/cost to the task (``UPDATE … RETURNING``),
  4. writes an AuditLog entry (agent, model, tokens, cost),
  5. validates with Pydantic; on failure, retries with the validation error
     fed back to the model (bounded by ``max_retries``),
  6. trips the breaker (task → HALTED_BUDGET) if the charge crossed a limit.
"""

from __future__ import annotations

import json
import re
import time
from collections import defaultdict, deque
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Protocol, TypeVar

import httpx
from pydantic import BaseModel, ValidationError
from sqlalchemy import update

from app.config import LLMTierConfig, Settings, Tier
from app.db.audit import audit
from app.db.models import Task
from app.db.session import Database
from app.events import EventBus

T = TypeVar("T", bound=BaseModel)


class BudgetExceeded(RuntimeError):
    def __init__(self, task_id: str, reason: str):
        super().__init__(reason)
        self.task_id, self.reason = task_id, reason


class StructuredOutputError(RuntimeError):
    pass


# ───────────────────────────── providers ──────────────────────────────


class LLMResponse(BaseModel):
    text: str
    tokens_in: int
    tokens_out: int
    model: str


class LLMProvider(Protocol):
    async def complete(
        self, *, role: str, messages: list[dict[str, str]], schema: dict[str, Any], schema_name: str, cfg: LLMTierConfig
    ) -> LLMResponse: ...


class OpenAICompatibleProvider:
    """Works with LiteLLM proxy, vLLM, Ollama (/v1), and OpenAI-compatible hosted APIs."""

    def __init__(self, client: httpx.AsyncClient | None = None):
        self._client = client or httpx.AsyncClient(timeout=180)

    async def complete(self, *, role, messages, schema, schema_name, cfg) -> LLMResponse:
        import os

        headers = {"content-type": "application/json"}
        if cfg.api_key_env and (key := os.environ.get(cfg.api_key_env)):
            headers["authorization"] = f"Bearer {key}"
        response_format: dict[str, Any] = (
            {"type": "json_schema", "json_schema": {"name": schema_name, "schema": schema, "strict": True}}
            if cfg.strict_json_schema
            else {"type": "json_object"}
        )
        body = {
            "model": cfg.model,
            "messages": messages,
            "temperature": cfg.temperature,
            "max_tokens": cfg.max_output_tokens,
            "response_format": response_format,
        }
        r = await self._client.post(f"{cfg.base_url.rstrip('/')}/chat/completions", json=body, headers=headers, timeout=cfg.timeout_s)
        r.raise_for_status()
        d = r.json()
        usage = d.get("usage") or {}
        return LLMResponse(
            text=d["choices"][0]["message"].get("content") or "",
            tokens_in=int(usage.get("prompt_tokens", 0)),
            tokens_out=int(usage.get("completion_tokens", 0)),
            model=d.get("model", cfg.model),
        )


MockHandler = Callable[[list[dict[str, str]]], "dict[str, Any] | str | BaseModel"]


class MockLLMProvider:
    """Deterministic provider for tests and offline demos. ``handlers[role]``
    receives the message list and returns a dict/model/str response."""

    def __init__(self, handlers: dict[str, MockHandler]):
        self.handlers = handlers
        self.calls: list[tuple[str, list[dict[str, str]]]] = []

    async def complete(self, *, role, messages, schema, schema_name, cfg) -> LLMResponse:
        self.calls.append((role, messages))
        if role not in self.handlers:
            raise KeyError(f"MockLLMProvider has no handler for role {role!r}")
        out = self.handlers[role](messages)
        if isinstance(out, BaseModel):
            text = out.model_dump_json()
        elif isinstance(out, str):
            text = out
        else:
            text = json.dumps(out)
        prompt_chars = sum(len(m["content"]) for m in messages)
        return LLMResponse(text=text, tokens_in=max(1, prompt_chars // 4), tokens_out=max(1, len(text) // 4), model=f"mock/{cfg.model}")


# ───────────────────────────── budget ─────────────────────────────────


class BudgetGuard:
    def __init__(self, db: Database, settings: Settings, events: EventBus | None = None):
        self.db, self.cfg, self.events = db, settings.budget, events
        self._tool_windows: dict[str, deque[float]] = defaultdict(deque)
        self.on_trip: Callable[[str, str], Any] | None = None  # set by orchestrator

    async def precheck(self, task_id: str) -> None:
        async with self.db.session() as s:
            t = await s.get(Task, task_id)
            if t is None:
                raise BudgetExceeded(task_id, "task missing")
            self._check(t.id, t.tokens_used, t.cost_usd, t.tool_calls)

    def _check(self, task_id: str, tokens: int, cost: float, tool_calls: int) -> None:
        if tokens > self.cfg.max_tokens_per_task:
            raise BudgetExceeded(task_id, f"token budget exceeded ({tokens} > {self.cfg.max_tokens_per_task})")
        if cost > self.cfg.max_cost_usd_per_task:
            raise BudgetExceeded(task_id, f"cost budget exceeded (${cost:.4f} > ${self.cfg.max_cost_usd_per_task})")
        if tool_calls > self.cfg.max_tool_calls_per_task:
            raise BudgetExceeded(task_id, f"tool-call budget exceeded ({tool_calls})")

    async def charge_llm(self, session, task_id: str, tokens: int, cost: float) -> None:
        row = (
            await session.execute(
                update(Task)
                .where(Task.id == task_id)
                .values(tokens_used=Task.tokens_used + tokens, cost_usd=Task.cost_usd + cost)
                .returning(Task.tokens_used, Task.cost_usd, Task.tool_calls)
            )
        ).one()
        self._check(task_id, row[0], row[1], row[2])

    async def charge_tool_call(self, session, task_id: str, now: float | None = None) -> None:
        now = time.monotonic() if now is None else now
        q = self._tool_windows[task_id]
        while q and q[0] <= now - 60:
            q.popleft()
        if len(q) >= self.cfg.max_tool_calls_per_minute:
            raise BudgetExceeded(task_id, f"tool-call rate exceeded ({self.cfg.max_tool_calls_per_minute}/min)")
        q.append(now)
        row = (
            await session.execute(
                update(Task).where(Task.id == task_id).values(tool_calls=Task.tool_calls + 1).returning(Task.tokens_used, Task.cost_usd, Task.tool_calls)
            )
        ).one()
        self._check(task_id, row[0], row[1], row[2])

    async def trip(self, task_id: str, reason: str) -> None:
        if self.on_trip is not None:
            await self.on_trip(task_id, reason)


# ───────────────────────────── caller ─────────────────────────────────

_FENCE = re.compile(r"^```(?:json)?\s*|\s*```$", re.S)


def _strip_fences(text: str) -> str:
    t = text.strip()
    if t.startswith("```"):
        t = _FENCE.sub("", t)
    return t


class StructuredCaller:
    def __init__(self, settings: Settings, providers: dict[Tier, LLMProvider], db: Database, budget: BudgetGuard):
        self.settings, self.providers, self.db, self.budget = settings, providers, db, budget

    async def call(self, *, task_id: str, agent_id: str, role: str, system: str, user: str, output: type[T]) -> T:
        tier = self.settings.agent_tiers.get(role, Tier.HEAVY)
        cfg = self.settings.tiers[tier]
        provider = self.providers[tier]
        schema = output.model_json_schema()
        messages = [
            {"role": "system", "content": system + "\n\nRespond with a single JSON object matching this schema:\n" + json.dumps(schema)},
            {"role": "user", "content": user},
        ]
        last_err = ""
        for attempt in range(1, cfg.max_retries + 1):
            await self.budget.precheck(task_id)
            resp = await provider.complete(role=role, messages=messages, schema=schema, schema_name=output.__name__, cfg=cfg)
            cost = resp.tokens_in / 1000 * cfg.usd_per_1k_input + resp.tokens_out / 1000 * cfg.usd_per_1k_output
            try:
                parsed: T | None = output.model_validate_json(_strip_fences(resp.text))
                last_err = ""
            except ValidationError as e:
                parsed, last_err = None, str(e)[:2000]
            async with self.db.session() as s:
                await audit(
                    s,
                    agent_id=agent_id,
                    event="llm.call",
                    task_id=task_id,
                    model=resp.model,
                    tokens_in=resp.tokens_in,
                    tokens_out=resp.tokens_out,
                    cost_usd=cost,
                    details={"role": role, "tier": tier.value, "attempt": attempt, "schema": output.__name__, "valid": parsed is not None},
                )
                try:
                    await self.budget.charge_llm(s, task_id, resp.tokens_in + resp.tokens_out, cost)
                    budget_err = None
                except BudgetExceeded as e:
                    budget_err = e  # commit the charge + audit, then trip
            if budget_err is not None:
                await self.budget.trip(task_id, budget_err.reason)
                raise budget_err
            if parsed is not None:
                return parsed
            messages = messages + [
                {"role": "assistant", "content": resp.text[:4000]},
                {"role": "user", "content": f"Your output failed validation:\n{last_err}\nReturn corrected JSON only."},
            ]
        raise StructuredOutputError(f"{role}: no valid {output.__name__} after {cfg.max_retries} attempts: {last_err}")


# ───────────────────────────── runtime ────────────────────────────────


@dataclass
class Runtime:
    """Everything an agent needs; agents share state only via the DB (blackboard)."""

    settings: Settings
    db: Database
    registry: Any  # ToolRegistry
    caller: StructuredCaller
    budget: BudgetGuard
    events: EventBus
    evidence: Any  # EvidenceStore
    runner: Any  # SandboxRunner
    gateway: Any = None  # EgressGateway (in-process mode only)
    extras: dict[str, Any] = field(default_factory=dict)

    def gate_for(self, scope_policy: dict):
        from app.policy.scope_gate import ScopeGate, ScopePolicy
        from app.sandbox.proxy import DEFAULT_INFRASTRUCTURE_HOSTS

        return ScopeGate(ScopePolicy.model_validate(scope_policy), DEFAULT_INFRASTRUCTURE_HOSTS)
