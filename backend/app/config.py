"""AegisGraph configuration: tiered LLM routing, budgets, sandbox enforcement.

Settings load from (lowest → highest precedence):
  1. defaults in this file
  2. a JSON file pointed to by ``AEGIS_CONFIG`` (optional)
  3. ``AEGIS_*`` environment variables for the most common knobs

Secrets (LLM API keys, the operator API key) are never stored in the config
file: tiers reference an *environment variable name* via ``api_key_env``.
"""

from __future__ import annotations

import ipaddress
import json
import os
import secrets
import stat
from enum import StrEnum
from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field, field_validator, model_validator


class Tier(StrEnum):
    HEAVY = "heavy"  # Planner, Synthesizer, Intake
    FAST = "fast"  # Entity extraction, triage, log parsing


class LLMTierConfig(BaseModel):
    """One OpenAI-compatible endpoint (LiteLLM proxy, vLLM, Ollama, hosted API)."""

    provider: Literal["openai_compatible", "mock"] = "openai_compatible"
    base_url: str = "http://127.0.0.1:4000/v1"
    model: str = "claude-opus-5-5"
    api_key_env: str | None = "AEGIS_HEAVY_API_KEY"
    temperature: float = 0.0
    max_output_tokens: int = 4096
    timeout_s: float = 120.0
    # Strict JSON-schema decoding (response_format=json_schema). Most vLLM /
    # Ollama / LiteLLM builds support it; set False to fall back to json_object.
    strict_json_schema: bool = True
    usd_per_1k_input: float = 0.0
    usd_per_1k_output: float = 0.0
    max_retries: int = 3


class BudgetConfig(BaseModel):
    max_tokens_per_task: int = 500_000
    max_cost_usd_per_task: float = 10.0
    max_tool_calls_per_minute: int = 30
    max_tool_calls_per_task: int = 500
    max_planner_rounds: int = 50


class SandboxConfig(BaseModel):
    # "docker" is the only mode allowed in production. "inprocess" runs tool
    # code in the orchestrator process (still through the egress gateway's
    # policy code) and exists only for tests / offline development.
    mode: Literal["docker", "inprocess"] = "docker"
    image: str = "aegisgraph-worker:latest"
    # Docker network with `internal: true`: the only reachable host is the gateway.
    network: str = "aegis_sandbox"
    gateway_url: str = "http://aegis-gateway:8899"
    cpu_limit: float = 0.5
    memory_limit: str = "256m"
    pids_limit: int = 64
    timeout_s: int = 60
    runtime: str | None = None  # e.g. "runsc" for gVisor
    user: str = "65534:65534"  # nobody

    @model_validator(mode="after")
    def _guard_inprocess(self) -> SandboxConfig:
        if self.mode == "inprocess" and os.environ.get("AEGIS_ALLOW_UNSAFE_INPROCESS") != "1":
            raise ValueError(
                "sandbox.mode=inprocess executes tools on the host. "
                "Set AEGIS_ALLOW_UNSAFE_INPROCESS=1 to acknowledge (tests/dev only)."
            )
        return self


class GatewayConfig(BaseModel):
    bind_host: str = "0.0.0.0"  # inside its own container; only on internal networks
    port: int = 8899
    # DNS-over-HTTPS resolver used for dns_lookup (passive). Infrastructure
    # host: allowed as an egress *destination*, never as an investigation target.
    doh_url: str = "https://cloudflare-dns.com/dns-query"
    max_response_bytes: int = 5 * 1024 * 1024
    upstream_timeout_s: float = 20.0
    verify_tls: bool = True


class ApprovalConfig(BaseModel):
    # Intents strictly above this tier pause in AWAITING_APPROVAL.
    auto_approve_max_tier: Literal["PASSIVE_READ", "ACTIVE_PROBE", "INTRUSIVE_ACTION"] = "PASSIVE_READ"
    # Per-tool override: always require approval regardless of tier.
    always_require_approval: list[str] = Field(default_factory=list)


class McpServerConfig(BaseModel):
    """An MCP server whose tools are exposed to agents. Runs *inside* the sandbox."""

    name: str
    command: list[str]
    risk_tier: Literal["PASSIVE_READ", "ACTIVE_PROBE", "INTRUSIVE_ACTION"] = "ACTIVE_PROBE"
    # Declared tools: {tool_name: {"description":..., "input_schema": {...}, "target_params": [...]}}
    tools: dict[str, dict] = Field(default_factory=dict)


class Settings(BaseModel):
    env: Literal["dev", "test", "prod"] = "dev"
    bind_host: str = "127.0.0.1"
    port: int = 8700
    allow_remote_bind: bool = False
    api_key: str | None = None
    data_dir: Path = Path("./data")
    database_url: str | None = None  # default: sqlite+aiosqlite:///<data_dir>/aegis.db

    tiers: dict[Tier, LLMTierConfig] = Field(
        default_factory=lambda: {
            Tier.HEAVY: LLMTierConfig(),
            Tier.FAST: LLMTierConfig(
                base_url="http://127.0.0.1:11434/v1",
                model="qwen2.5:7b-instruct",
                api_key_env=None,
                max_output_tokens=1024,
            ),
        }
    )
    # agent role → tier. Change routing without touching agent code.
    agent_tiers: dict[str, Tier] = Field(
        default_factory=lambda: {
            "intake": Tier.HEAVY,
            "planner": Tier.HEAVY,
            "synthesizer": Tier.HEAVY,
            "reporter": Tier.HEAVY,
            "extractor": Tier.FAST,
            "triage": Tier.FAST,
            "log_parser": Tier.FAST,
        }
    )

    budget: BudgetConfig = Field(default_factory=BudgetConfig)
    sandbox: SandboxConfig = Field(default_factory=SandboxConfig)
    gateway: GatewayConfig = Field(default_factory=GatewayConfig)
    approvals: ApprovalConfig = Field(default_factory=ApprovalConfig)
    mcp_servers: list[McpServerConfig] = Field(default_factory=list)

    worker_concurrency: int = 3
    lease_seconds: int = 120
    max_intent_attempts: int = 3
    egress_token_ttl_s: int = 300

    @field_validator("bind_host")
    @classmethod
    def _check_bind(cls, v: str) -> str:
        return v.strip()

    @model_validator(mode="after")
    def _guard_bind(self) -> Settings:
        if not self.allow_remote_bind and not _is_loopback(self.bind_host):
            raise ValueError(
                f"bind_host={self.bind_host!r} is not loopback. Set allow_remote_bind=true "
                "(AEGIS_ALLOW_REMOTE_BIND=1) and put an authenticating TLS proxy in front."
            )
        return self

    @property
    def db_url(self) -> str:
        if self.database_url:
            return self.database_url
        return f"sqlite+aiosqlite:///{(self.data_dir / 'aegis.db').resolve()}"

    @property
    def artifacts_dir(self) -> Path:
        return self.data_dir / "artifacts"

    @property
    def reports_dir(self) -> Path:
        return self.data_dir / "reports"

    def tier_for(self, agent_role: str) -> LLMTierConfig:
        return self.tiers[self.agent_tiers.get(agent_role, Tier.HEAVY)]


def _is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def ensure_api_key(settings: Settings) -> str:
    """Return the operator bearer token, generating and persisting one (0600) if unset."""
    if settings.api_key:
        return settings.api_key
    settings.data_dir.mkdir(parents=True, exist_ok=True)
    key_file = settings.data_dir / "api_key"
    if key_file.exists():
        key = key_file.read_text().strip()
    else:
        key = secrets.token_urlsafe(32)
        fd = os.open(key_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, stat.S_IRUSR | stat.S_IWUSR)
        with os.fdopen(fd, "w") as fh:
            fh.write(key + "\n")
        print(f"[aegis] generated API key → {key_file} (chmod 600)")
    settings.api_key = key
    return key


def load_settings(**overrides) -> Settings:
    data: dict = {}
    cfg_path = os.environ.get("AEGIS_CONFIG")
    if cfg_path:
        data.update(json.loads(Path(cfg_path).read_text()))
    env_map = {
        "AEGIS_ENV": "env",
        "AEGIS_BIND_HOST": "bind_host",
        "AEGIS_PORT": "port",
        "AEGIS_API_KEY": "api_key",
        "AEGIS_DATA_DIR": "data_dir",
        "AEGIS_DATABASE_URL": "database_url",
        "AEGIS_WORKER_CONCURRENCY": "worker_concurrency",
    }
    for env, key in env_map.items():
        if env in os.environ:
            data[key] = os.environ[env]
    if os.environ.get("AEGIS_ALLOW_REMOTE_BIND") == "1":
        data["allow_remote_bind"] = True
    if "AEGIS_SANDBOX_MODE" in os.environ:
        data.setdefault("sandbox", {})["mode"] = os.environ["AEGIS_SANDBOX_MODE"]
    data.update(overrides)
    return Settings.model_validate(data)


@lru_cache
def get_settings() -> Settings:
    return load_settings()
