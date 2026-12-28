"""Dual-graph blackboard schema.

Global Asset & Intelligence Graph (persists across tasks):
    Asset ──AssetEdge(relation, provenance_fact_id)──▶ Asset

Per-Task Exploration DAG (edges always point at rows created earlier, so the
graph is acyclic by construction):
    Task ─▶ Goal ─▶ Intent ─▶ ToolExecution ─▶ Fact ─▶ (Intent.parent_fact_id | Finding.evidence)

Control plane: Approval, EgressCredential, AuditLog (hash-chained).
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from enum import StrEnum

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


def utcnow() -> datetime:
    return datetime.now(UTC).replace(tzinfo=None)  # stored naive-UTC (SQLite-portable)


def new_id(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex[:16]}"


class Base(DeclarativeBase):
    type_annotation_map = {dict: JSON, list: JSON}


# ─────────────────────────────── enums ────────────────────────────────


class TaskStatus(StrEnum):
    SCOPE_REVIEW = "SCOPE_REVIEW"  # intake proposed a scope; operator must confirm
    RUNNING = "RUNNING"
    REPORTING = "REPORTING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    KILLED = "KILLED"  # operator kill-switch
    HALTED_BUDGET = "HALTED_BUDGET"  # circuit breaker tripped

    @property
    def terminal(self) -> bool:
        return self in {TaskStatus.COMPLETED, TaskStatus.FAILED, TaskStatus.KILLED, TaskStatus.HALTED_BUDGET}


class GoalStatus(StrEnum):
    OPEN = "OPEN"
    ACHIEVED = "ACHIEVED"
    EXHAUSTED = "EXHAUSTED"  # dead end: no further useful intents


class IntentStatus(StrEnum):
    PENDING = "PENDING"
    AWAITING_APPROVAL = "AWAITING_APPROVAL"
    RUNNING = "RUNNING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    BLOCKED = "BLOCKED"  # deterministic scope gate refused it
    REJECTED = "REJECTED"  # operator rejected
    CANCELLED = "CANCELLED"  # kill-switch / budget breaker

    @property
    def terminal(self) -> bool:
        return self in {
            IntentStatus.COMPLETED,
            IntentStatus.FAILED,
            IntentStatus.BLOCKED,
            IntentStatus.REJECTED,
            IntentStatus.CANCELLED,
        }


class RiskTier(StrEnum):
    PASSIVE_READ = "PASSIVE_READ"
    ACTIVE_PROBE = "ACTIVE_PROBE"
    INTRUSIVE_ACTION = "INTRUSIVE_ACTION"

    @property
    def rank(self) -> int:
        return {"PASSIVE_READ": 0, "ACTIVE_PROBE": 1, "INTRUSIVE_ACTION": 2}[self.value]


class FindingStatus(StrEnum):
    CANDIDATE = "CANDIDATE"
    VERIFIED = "VERIFIED"
    REJECTED = "REJECTED"  # verifier could not reproduce
    UNVERIFIABLE = "UNVERIFIABLE"  # no deterministic verifier exists → never reported as verified


# ─────────────────────────── global graph ─────────────────────────────


class Asset(Base):
    __tablename__ = "assets"
    __table_args__ = (UniqueConstraint("kind", "value", name="uq_asset_kind_value"),)

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=lambda: new_id("ast"))
    kind: Mapped[str] = mapped_column(String(32), index=True)  # domain, ip, url, hash, wallet, email, cve, service
    value: Mapped[str] = mapped_column(String(512))
    attrs: Mapped[dict] = mapped_column(JSON, default=dict)
    first_seen: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(DateTime, default=utcnow, onupdate=utcnow)
    first_task_id: Mapped[str | None] = mapped_column(String(32), nullable=True)


class AssetEdge(Base):
    __tablename__ = "asset_edges"
    __table_args__ = (UniqueConstraint("src_id", "dst_id", "relation", name="uq_asset_edge"),)

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=lambda: new_id("edg"))
    src_id: Mapped[str] = mapped_column(ForeignKey("assets.id"), index=True)
    dst_id: Mapped[str] = mapped_column(ForeignKey("assets.id"), index=True)
    relation: Mapped[str] = mapped_column(String(64))
    task_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    provenance_fact_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


# ─────────────────────────── per-task DAG ─────────────────────────────


class Task(Base):
    __tablename__ = "tasks"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=lambda: new_id("tsk"))
    objective: Mapped[str] = mapped_column(Text)
    status: Mapped[str] = mapped_column(String(24), default=TaskStatus.SCOPE_REVIEW, index=True)
    scope_policy: Mapped[dict] = mapped_column(JSON, default=dict)
    operator_scope: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    proposed_scope: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    tokens_used: Mapped[int] = mapped_column(Integer, default=0)
    cost_usd: Mapped[float] = mapped_column(Float, default=0.0)
    tool_calls: Mapped[int] = mapped_column(Integer, default=0)
    planner_rounds: Mapped[int] = mapped_column(Integer, default=0)
    planner_done: Mapped[bool] = mapped_column(Boolean, default=False)
    halt_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    report: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, onupdate=utcnow)


class Goal(Base):
    __tablename__ = "goals"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=lambda: new_id("gol"))
    task_id: Mapped[str] = mapped_column(ForeignKey("tasks.id"), index=True)
    parent_goal_id: Mapped[str | None] = mapped_column(ForeignKey("goals.id"), nullable=True)
    description: Mapped[str] = mapped_column(Text)
    status: Mapped[str] = mapped_column(String(16), default=GoalStatus.OPEN)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class Intent(Base):
    __tablename__ = "intents"
    __table_args__ = (
        UniqueConstraint("task_id", "dedupe_key", name="uq_intent_dedupe"),
        Index("ix_intent_claim", "status", "priority", "created_at"),
    )

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=lambda: new_id("int"))
    task_id: Mapped[str] = mapped_column(ForeignKey("tasks.id"), index=True)
    goal_id: Mapped[str | None] = mapped_column(ForeignKey("goals.id"), nullable=True)
    parent_fact_id: Mapped[str | None] = mapped_column(ForeignKey("facts.id"), nullable=True)
    tool: Mapped[str] = mapped_column(String(64))
    params: Mapped[dict] = mapped_column(JSON, default=dict)
    targets: Mapped[list] = mapped_column(JSON, default=list)
    risk_tier: Mapped[str] = mapped_column(String(24), default=RiskTier.PASSIVE_READ)
    status: Mapped[str] = mapped_column(String(24), default=IntentStatus.PENDING, index=True)
    priority: Mapped[int] = mapped_column(Integer, default=50)
    dedupe_key: Mapped[str] = mapped_column(String(64))
    rationale: Mapped[str] = mapped_column(Text, default="")
    created_by: Mapped[str] = mapped_column(String(32), default="planner")
    lease_owner: Mapped[str | None] = mapped_column(String(64), nullable=True)
    lease_expires_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, onupdate=utcnow)


class ToolExecution(Base):
    __tablename__ = "tool_executions"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=lambda: new_id("exe"))
    intent_id: Mapped[str] = mapped_column(ForeignKey("intents.id"), index=True)
    task_id: Mapped[str] = mapped_column(ForeignKey("tasks.id"), index=True)
    worker_id: Mapped[str] = mapped_column(String(64))
    sandbox: Mapped[str] = mapped_column(String(16))
    container_id: Mapped[str | None] = mapped_column(String(80), nullable=True)
    started_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    ok: Mapped[bool] = mapped_column(Boolean, default=False)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    artifact_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    artifact_path: Mapped[str | None] = mapped_column(Text, nullable=True)
    egress_flows: Mapped[list] = mapped_column(JSON, default=list)  # sha256 of recorded gateway flows


class Fact(Base):
    __tablename__ = "facts"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=lambda: new_id("fct"))
    task_id: Mapped[str] = mapped_column(ForeignKey("tasks.id"), index=True)
    execution_id: Mapped[str | None] = mapped_column(ForeignKey("tool_executions.id"), nullable=True)
    subject: Mapped[str] = mapped_column(String(512))
    predicate: Mapped[str] = mapped_column(String(64))
    object: Mapped[str] = mapped_column(Text)
    data: Mapped[dict] = mapped_column(JSON, default=dict)
    provenance: Mapped[str] = mapped_column(String(24), default="tool")  # tool | llm_extracted_grounded
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class Finding(Base):
    __tablename__ = "findings"
    __table_args__ = (UniqueConstraint("task_id", "dedupe_key", name="uq_finding_dedupe"),)

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=lambda: new_id("fnd"))
    task_id: Mapped[str] = mapped_column(ForeignKey("tasks.id"), index=True)
    kind: Mapped[str] = mapped_column(String(64))  # verifier dispatch key
    title: Mapped[str] = mapped_column(String(256))
    severity: Mapped[str] = mapped_column(String(16), default="info")
    target: Mapped[str] = mapped_column(String(512))
    description: Mapped[str] = mapped_column(Text, default="")
    params: Mapped[dict] = mapped_column(JSON, default=dict)  # what the verifier must re-check
    evidence_fact_ids: Mapped[list] = mapped_column(JSON, default=list)
    mitre: Mapped[list] = mapped_column(JSON, default=list)
    status: Mapped[str] = mapped_column(String(16), default=FindingStatus.CANDIDATE, index=True)
    verification: Mapped[dict] = mapped_column(JSON, default=dict)
    proposed_by: Mapped[str] = mapped_column(String(32), default="planner")
    dedupe_key: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


# ─────────────────────────── control plane ────────────────────────────


class Approval(Base):
    __tablename__ = "approvals"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=lambda: new_id("apr"))
    intent_id: Mapped[str] = mapped_column(ForeignKey("intents.id"), index=True)
    decision: Mapped[str] = mapped_column(String(16))  # approved | rejected
    operator: Mapped[str] = mapped_column(String(64))
    reason: Mapped[str] = mapped_column(Text, default="")
    decided_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class EgressCredential(Base):
    """Ephemeral per-execution token presented by a sandbox to the egress gateway."""

    __tablename__ = "egress_credentials"

    token_sha256: Mapped[str] = mapped_column(String(64), primary_key=True)
    task_id: Mapped[str] = mapped_column(ForeignKey("tasks.id"), index=True)
    intent_id: Mapped[str] = mapped_column(String(32))
    execution_id: Mapped[str] = mapped_column(String(32))
    expires_at: Mapped[datetime] = mapped_column(DateTime)
    revoked: Mapped[bool] = mapped_column(Boolean, default=False)


class AuditLog(Base):
    """Append-only, hash-chained: entry_hash = sha256(prev_hash || canonical(entry))."""

    __tablename__ = "audit_log"

    seq: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    ts: Mapped[datetime] = mapped_column(DateTime, default=utcnow, index=True)
    task_id: Mapped[str | None] = mapped_column(String(32), index=True, nullable=True)
    agent_id: Mapped[str] = mapped_column(String(64))
    event: Mapped[str] = mapped_column(String(64))
    model: Mapped[str | None] = mapped_column(String(128), nullable=True)
    tokens_in: Mapped[int] = mapped_column(Integer, default=0)
    tokens_out: Mapped[int] = mapped_column(Integer, default=0)
    cost_usd: Mapped[float] = mapped_column(Float, default=0.0)
    artifact_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    details: Mapped[dict] = mapped_column(JSON, default=dict)
    prev_hash: Mapped[str] = mapped_column(String(64))
    entry_hash: Mapped[str] = mapped_column(String(64), unique=True)
