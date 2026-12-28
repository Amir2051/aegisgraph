"""Pluggable tool & MCP server registry.

A tool is pure code with no ambient authority: everything it can do to the
outside world goes through ``ToolContext`` (``fetch`` / ``dns``), which in
production is an authenticated client for the egress gateway and in tests is
the gateway's policy code called in-process. Tools never import ``socket``,
``subprocess`` or ``httpx`` directly (enforced by tests/test_tools.py).
"""

from __future__ import annotations

import abc
import hashlib
import json
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError, create_model

from app.db.models import RiskTier

# ───────────────────────────── contracts ──────────────────────────────


class FetchResponse(BaseModel):
    status: int
    headers: dict[str, str]
    body: bytes = b""
    url: str
    flow_sha256: str | None = None


class FactDraft(BaseModel):
    subject: str
    predicate: str
    object: str
    subject_kind: str | None = None  # → upsert into global asset graph
    object_kind: str | None = None
    data: dict[str, Any] = Field(default_factory=dict)


class FindingDraft(BaseModel):
    kind: str  # verifier dispatch key
    title: str
    severity: str = "info"
    target: str
    description: str = ""
    params: dict[str, Any] = Field(default_factory=dict)
    mitre: list[str] = Field(default_factory=list)
    evidence_fact_indexes: list[int] = Field(default_factory=list)  # indexes into ToolResult.facts


class ToolResult(BaseModel):
    # bytes cross the sandbox boundary as JSON; base64 keeps binary artifacts intact
    model_config = ConfigDict(ser_json_bytes="base64", val_json_bytes="base64")

    ok: bool = True
    error: str | None = None
    raw: bytes = b""  # saved verbatim as the execution artifact (hashed)
    raw_media_type: str = "application/json"
    facts: list[FactDraft] = Field(default_factory=list)
    candidate_findings: list[FindingDraft] = Field(default_factory=list)
    # Unstructured text the worker should run through the FAST-tier extractor.
    extraction_text: str | None = None
    egress_flows: list[str] = Field(default_factory=list)


class ToolContext(abc.ABC):
    inputs: dict[str, bytes]

    @abc.abstractmethod
    async def fetch(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        body: bytes = b"",
        subject: str | None = None,
    ) -> FetchResponse: ...

    @abc.abstractmethod
    async def dns(self, name: str, rtype: str) -> list[str]: ...

    @property
    @abc.abstractmethod
    def flows(self) -> list[str]: ...


ToolFn = Callable[[BaseModel, ToolContext], Awaitable[ToolResult]]


@dataclass
class ToolSpec:
    name: str
    description: str
    params_model: type[BaseModel]
    risk_tier: RiskTier
    run: ToolFn | None
    target_params: list[str] = field(default_factory=list)
    classify: Callable[[dict[str, Any]], RiskTier] | None = None
    kind: str = "builtin"  # builtin | mcp
    mcp_server: str | None = None

    def validate_params(self, params: dict[str, Any]) -> BaseModel:
        return self.params_model.model_validate(params)

    def targets(self, params: dict[str, Any]) -> list[str]:
        out: list[str] = []
        for p in self.target_params:
            v = params.get(p)
            if isinstance(v, str):
                out.append(v)
            elif isinstance(v, list):
                out.extend(x for x in v if isinstance(x, str))
        return out

    def schema(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "risk_tier": self.risk_tier.value,
            "parameters": self.params_model.model_json_schema(),
        }


def dedupe_key(tool: str, params: dict[str, Any]) -> str:
    canon = json.dumps({"tool": tool, "params": params}, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canon.encode()).hexdigest()


class ToolRegistry:
    def __init__(self) -> None:
        self._tools: dict[str, ToolSpec] = {}

    def register(self, spec: ToolSpec) -> ToolSpec:
        if spec.name in self._tools:
            raise ValueError(f"tool {spec.name!r} already registered")
        if spec.target_params:
            missing = [p for p in spec.target_params if p not in spec.params_model.model_fields]
            if missing:
                raise ValueError(f"tool {spec.name!r}: target_params {missing} not in params model")
        self._tools[spec.name] = spec
        return spec

    def get(self, name: str) -> ToolSpec:
        try:
            return self._tools[name]
        except KeyError:
            raise KeyError(f"unknown tool {name!r}") from None

    def __contains__(self, name: str) -> bool:
        return name in self._tools

    def names(self) -> list[str]:
        return sorted(self._tools)

    def schemas(self) -> list[dict[str, Any]]:
        return [self._tools[n].schema() for n in self.names()]

    def load_mcp_servers(self, servers: list) -> None:
        """Register tools declared for MCP servers. They execute inside the sandbox
        (``app.sandbox.entry`` spawns the server over stdio there); the host never
        launches MCP server processes."""
        for srv in servers:
            for tool_name, decl in srv.tools.items():
                model = _model_from_json_schema(f"{srv.name}__{tool_name}", decl.get("input_schema", {}))
                self.register(
                    ToolSpec(
                        name=f"mcp.{srv.name}.{tool_name}",
                        description=decl.get("description", ""),
                        params_model=model,
                        risk_tier=RiskTier(decl.get("risk_tier", srv.risk_tier)),
                        run=None,
                        target_params=list(decl.get("target_params", [])),
                        kind="mcp",
                        mcp_server=srv.name,
                    )
                )


_JSON_TYPES: dict[str, Any] = {
    "string": str,
    "integer": int,
    "number": float,
    "boolean": bool,
    "array": list,
    "object": dict,
}


def _model_from_json_schema(name: str, schema: dict[str, Any]) -> type[BaseModel]:
    props = schema.get("properties", {})
    required = set(schema.get("required", []))
    fields: dict[str, Any] = {}
    for key, prop in props.items():
        typ = _JSON_TYPES.get(prop.get("type", "string"), Any)
        fields[key] = (typ, ...) if key in required else (typ | None, None)
    return create_model(name, __config__=ConfigDict(extra="forbid"), **fields)


def build_default_registry(mcp_servers: list | None = None) -> ToolRegistry:
    from app.tools.builtin import register_builtins

    reg = ToolRegistry()
    register_builtins(reg)
    if mcp_servers:
        reg.load_mcp_servers(mcp_servers)
    return reg


__all__ = [
    "FactDraft",
    "FetchResponse",
    "FindingDraft",
    "ToolContext",
    "ToolRegistry",
    "ToolResult",
    "ToolSpec",
    "ValidationError",
    "build_default_registry",
    "dedupe_key",
]
