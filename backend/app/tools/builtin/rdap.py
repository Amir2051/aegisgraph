"""rdap_lookup: registration data (RDAP, the JSON successor to WHOIS) via rdap.org."""

from __future__ import annotations

import ipaddress
import json

from pydantic import BaseModel, ConfigDict, Field

from app.db.models import RiskTier
from app.tools.registry import FactDraft, ToolContext, ToolResult, ToolSpec

RDAP_BASE = "https://rdap.org"


class Params(BaseModel):
    model_config = ConfigDict(extra="forbid")
    query: str = Field(description="In-scope domain or IP address")


def _is_ip(s: str) -> bool:
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


async def run(p: Params, ctx: ToolContext) -> ToolResult:
    kind = "ip" if _is_ip(p.query) else "domain"
    resp = await ctx.fetch("GET", f"{RDAP_BASE}/{kind}/{p.query}", headers={"accept": "application/rdap+json"}, subject=p.query)
    if resp.status != 200:
        return ToolResult(ok=False, error=f"RDAP HTTP {resp.status}", raw=resp.body, egress_flows=ctx.flows)
    try:
        doc = json.loads(resp.body)
    except json.JSONDecodeError:
        return ToolResult(ok=False, error="RDAP response not JSON", raw=resp.body, egress_flows=ctx.flows)

    facts: list[FactDraft] = []
    for ev in doc.get("events", []):
        if ev.get("eventAction") in {"registration", "expiration", "last changed"} and ev.get("eventDate"):
            facts.append(FactDraft(subject=p.query, predicate=f"rdap_{ev['eventAction'].replace(' ', '_')}", object=ev["eventDate"], subject_kind=kind))
    for ns in doc.get("nameservers", []):
        if name := ns.get("ldhName"):
            facts.append(FactDraft(subject=p.query, predicate="has_ns", object=name.lower().rstrip("."), subject_kind=kind, object_kind="domain"))
    for ent in doc.get("entities", []):
        if "registrar" in ent.get("roles", []):
            vcard = ent.get("vcardArray", [None, []])[1]
            fn = next((v[3] for v in vcard if v and v[0] == "fn"), None)
            if fn:
                facts.append(FactDraft(subject=p.query, predicate="registrar", object=str(fn), subject_kind=kind))
    for st in doc.get("status", []):
        facts.append(FactDraft(subject=p.query, predicate="rdap_status", object=st, subject_kind=kind))
    if kind == "ip":
        if handle := doc.get("handle"):
            facts.append(FactDraft(subject=p.query, predicate="network_handle", object=handle, subject_kind="ip"))
        if name := doc.get("name"):
            facts.append(FactDraft(subject=p.query, predicate="network_name", object=name, subject_kind="ip"))

    return ToolResult(raw=resp.body, raw_media_type="application/rdap+json", facts=facts, egress_flows=ctx.flows)


SPEC = ToolSpec(
    name="rdap_lookup",
    description="Fetch RDAP registration data (registrar, dates, nameservers) for an in-scope domain or IP.",
    params_model=Params,
    risk_tier=RiskTier.PASSIVE_READ,
    run=run,  # type: ignore[arg-type]
    target_params=["query"],
)
