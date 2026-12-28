# AegisGraph

[![CI](https://github.com/Amir2051/aegisgraph/actions/workflows/ci.yml/badge.svg)](https://github.com/Amir2051/aegisgraph/actions/workflows/ci.yml)

A self-hosted multi-agent security & investigation orchestrator. It uses a
dual-graph blackboard, a deterministic scope gate, sandboxed egress, HITL
approval gates and evidence-grade reporting.

```
operator ─▶ Intake ─▶ ScopePolicy (narrowed / operator-confirmed)
                         │
           ┌─────────────▼──────────── Blackboard (SQLite WAL | Postgres) ───────────────┐
           │  Global asset graph            Per-task DAG                                 │
           │  Asset ─edge(provenance)─▶     Goal → Intent → ToolExecution → Fact → Finding│
           └──▲──────────▲──────────────▲────────────────▲──────────────▲────────────────┘
              │          │              │                │              │
           Planner    Workers ×N     Verifier         Reporter      Operator (API/CLI/UI)
          (heavy LLM) (claim/lease)  (deterministic)  (JSON/MD/SARIF) approvals · kill-switch
                         │
              ephemeral container ──only route──▶ Egress Gateway ──scope/DNS-pin/rate/record──▶ target
```

## What it improves over ARTEX-style harnesses

| Problem | AegisGraph |
|---|---|
| Workers run shell on the host | One throwaway container per tool call: nobody user, read-only, `cap_drop=ALL`, no route except the gateway |
| Scope enforced by prompt | Non-LLM `ScopeGate` at enqueue, claim, and every egress request. Hard-denies metadata and loopback. DNS-rebinding guard with IP pinning |
| LLM can widen scope | `narrow(operator, proposed)`. With no operator scope, the task waits in `SCOPE_REVIEW` |
| LLM false positives | Only deterministic re-probes can mark a finding `VERIFIED`. Fabricated evidence is dropped |
| Runaway cost | Atomic token/$ accounting per call, tool-call rate limit, breaker sets `HALTED_BUDGET` |
| No stop button | Kill-switch revokes egress tokens and cancels work in one transaction, then kills containers by label. Also works from the CLI with the API down |
| Unverifiable evidence | SHA-256 content-addressed artifacts and recorded plaintext flows, hash-chained AuditLog, report embeds chain head |
| Single model | Tiered routing: heavy (planner/intake/synthesizer) vs fast (extraction), any OpenAI-compatible endpoint |

## Quick start (development)

```bash
cd backend
uv venv .venv && uv pip install --python .venv/bin/python -r pyproject.toml --extra dev --extra mcp
AEGIS_ALLOW_UNSAFE_INPROCESS=1 .venv/bin/pytest -q   # 103 tests, deterministic, no network

cd ../frontend && npm ci && npm run build
```

## Run with Docker

```bash
export AEGIS_API_KEY=$(python3 -c "import secrets;print(secrets.token_urlsafe(32))")
docker compose --profile build build worker-image     # sandbox image
docker compose up -d --build
# API     → http://127.0.0.1:8700  (Authorization: Bearer $AEGIS_API_KEY)
# Console → http://127.0.0.1:3000
```

Point `config/aegis.json` → `tiers` at your endpoints: e.g. a LiteLLM proxy
for Claude/DeepSeek on the heavy tier, Ollama/vLLM for the fast tier.

## Operator CLI

```bash
python -m app.cli tasks
python -m app.cli approvals
python -m app.cli approve <intent_id> --reason "RoE §2"
python -m app.cli kill <task_id>        # or: kill --all
python -m app.cli verify-audit
```

## API

All routes require `Authorization: Bearer $AEGIS_API_KEY`.

| Method | Path | |
|---|---|---|
| POST | `/api/tasks` | `{objective, scope?}` |
| GET | `/api/tasks`, `/api/tasks/{id}` | task + full DAG |
| POST | `/api/tasks/{id}/scope/confirm` | confirm/edit LLM-proposed scope |
| GET | `/api/approvals` | intents in `AWAITING_APPROVAL` |
| POST | `/api/intents/{id}/approve` · `/reject` | HITL decision |
| POST | `/api/kill` | `{task_id?: null = all, reason}` |
| GET | `/api/tasks/{id}/report?fmt=json\|md\|sarif` | integrity-verified download |
| GET | `/api/audit`, `/api/audit/verify`, `/api/assets` | audit log, chain check, global graph |
| GET | `/api/events` | SSE stream |

See `AGENTS.md` for the invariants every change must preserve.
