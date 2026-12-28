# AGENTS.md: AegisGraph architecture rules

Read this before changing anything. These rules are **invariants**: a change
that weakens one is a security regression even if the tests still pass.

## Map

| Path | Responsibility |
|---|---|
| `backend/app/config.py` | Settings, tier routing (`agent_tiers`), budgets, sandbox mode guards |
| `backend/app/db/models.py` | Dual graph: `Asset`/`AssetEdge` (global) + `Task→Goal→Intent→ToolExecution→Fact→Finding` (per-task DAG) |
| `backend/app/db/session.py` | Async engine; SQLite = WAL + `BEGIN IMMEDIATE` for every txn |
| `backend/app/db/audit.py` | Hash-chained `AuditLog` (`audit()`, `verify_chain()`) |
| `backend/app/policy/scope_gate.py` | Deterministic scope checks, `narrow()` |
| `backend/app/policy/approvals.py` | Risk classification, intent state machine, HITL `decide()` |
| `backend/app/agents/blackboard.py` | **The only** way to create intents/findings/assets |
| `backend/app/agents/{intake,planner,worker,verifier,reporter}.py` | Agents |
| `backend/app/sandbox/proxy.py` | Egress gateway, evidence store, egress credentials |
| `backend/app/sandbox/runner.py` | Docker (prod) / in-process (tests) runners |
| `backend/app/sandbox/entry.py` | In-container entrypoint (`python -I -m app.sandbox.entry`) |
| `backend/app/killswitch.py` | Kill-switch / budget breaker action |
| `backend/app/orchestrator.py` | Worker pool + per-task driver loop |
| `backend/app/main.py`, `cli.py` | API (bearer auth on all routes, SSE) and operator CLI |

## Invariants

1. **Agents talk only through the blackboard (DB).** No agent calls another
   agent's functions to pass state. Events (`app/events.py`) are wake-up hints
   only; correctness never depends on receiving one.
2. **Every intent goes through `blackboard.enqueue_intent`.** It does param
   validation, dedupe, deterministic risk classification and the scope gate.
   Never `session.add(Intent(...))` anywhere else.
3. **Scope is enforced three times, without an LLM:** at enqueue, at claim
   (`Worker.execute`) and per request in the gateway. Do not remove any of them
   because "another layer already checks".
4. **The LLM never decides scope, risk or truth.**
   * Intake output is narrowed against the operator scope (`narrow`) or held in `SCOPE_REVIEW`.
   * Risk tier = tool spec + `classify(params)`, never model text.
   * Only `verifier.RULES` (deterministic re-probes and predicates) may set
     `VERIFIED`. Kinds without a rule become `UNVERIFIABLE`.
   * LLM-extracted entities are kept only if they appear verbatim in the source (grounding).
5. **Tools have no ambient authority.** Builtin tools import no `socket`,
   `subprocess`, `httpx`, `os`, `ctypes` (enforced by
   `tests/test_audit_tools.py`). All I/O goes through `ToolContext.fetch/dns`.
6. **The sandbox has exactly one network peer: the gateway.** Containers run as
   nobody, read-only, `cap_drop=ALL`, `no-new-privileges`, with pids/mem/cpu caps
   and a hard timeout, and carry `aegis.task` labels for the kill-switch. The
   `inprocess` runner is for tests only and refuses to start without
   `AEGIS_ALLOW_UNSAFE_INPROCESS=1`.
7. **State transitions are guarded `UPDATE … WHERE status=<from>`.** Respect
   `approvals.TRANSITIONS`. Worker writes are fenced on
   `lease_owner = me AND status = RUNNING`; on `LeaseLost` the whole result
   transaction rolls back.
8. **Evidence is content-addressed and write-once.** Store bytes with
   `EvidenceStore.put` and read with `.get`, which re-verifies SHA-256. Every
   tool execution, egress flow, LLM call and report file gets an `audit()` entry
   (agent, model, tokens, cost, artifact hash).
9. **Kill-switch needs nobody's cooperation.** `killswitch.engage` revokes
   credentials and flips state in one DB transaction *before* killing
   containers. It must keep working from the CLI with the API down.
10. **No unauthenticated surface.** The API binds 127.0.0.1 unless
    `allow_remote_bind` is set. Every route depends on `require_auth`. Docs and
    OpenAPI stay disabled. Never put tokens in URLs (SSE uses fetch with headers).

## Adding things

* **A tool:** add a module under `app/tools/builtin/` with `Params` (pydantic,
  `extra="forbid"`), an async `run(params, ctx) -> ToolResult` and a `SPEC`
  declaring `risk_tier`, `target_params` (every param that names a target!) and an
  optional `classify`. Register it in `builtin/__init__.py`. If it emits findings,
  add a `VerifierRule` or accept that they will be `UNVERIFIABLE`.
* **An MCP server:** declare it in config `mcp_servers` with its tools'
  `input_schema` and `target_params`, and bake the server binary into
  `Dockerfile.worker` (`AEGIS_MCP_SERVERS`). The host never launches MCP servers.
* **A finding kind:** add a `VerifierRule` (tool, params builder, pure predicate
  over the re-probe's facts, scope target) and a MITRE mapping in `reporter.MITRE_NAMES`.
* **A model/endpoint:** edit `tiers` and `agent_tiers` in config. Agents ask for
  a *role*, never a model.

## Coding standards

* Python 3.12+, async everywhere, SQLAlchemy 2.0 typed ORM, Pydantic v2.
* Each DB unit of work is one `async with rt.db.session()`. Never hold a write
  transaction across an LLM call or a sandbox run.
* Deterministic tests only: `MockLLMProvider` + `tests/conftest.FakeInternet`.
  No real network in tests.
* Before finishing any change: `cd backend && .venv/bin/pytest -q` must be 100% green,
  and `cd frontend && npm run build` must succeed.
