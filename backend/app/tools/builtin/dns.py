"""dns_lookup: passive DNS resolution via the gateway's DoH resolver."""

from __future__ import annotations

import json
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from app.db.models import RiskTier
from app.tools.registry import FactDraft, FindingDraft, ToolContext, ToolResult, ToolSpec

RType = Literal["A", "AAAA", "MX", "NS", "TXT", "CNAME"]


class Params(BaseModel):
    model_config = ConfigDict(extra="forbid")
    domain: str = Field(description="Domain to resolve (must be in scope)")
    record_types: list[RType] = Field(default_factory=lambda: ["A", "AAAA", "MX", "NS", "TXT"])
    check_email_auth: bool = Field(default=True, description="Also check SPF and _dmarc TXT records")


_OBJ_KIND = {"A": "ip", "AAAA": "ip", "MX": "domain", "NS": "domain", "CNAME": "domain"}
_PRED = {"A": "resolves_to", "AAAA": "resolves_to", "MX": "has_mx", "NS": "has_ns", "TXT": "has_txt", "CNAME": "cname_to"}


def _clean(rtype: str, value: str) -> str:
    v = value.strip()
    if rtype == "MX" and " " in v:
        v = v.split()[-1]
    if rtype in ("MX", "NS", "CNAME"):
        v = v.rstrip(".").lower()
    if rtype == "TXT":
        v = v.strip('"')
    return v


async def run(p: Params, ctx: ToolContext) -> ToolResult:
    answers: dict[str, list[str]] = {}
    facts: list[FactDraft] = []
    for rt in p.record_types:
        recs = [_clean(rt, r) for r in await ctx.dns(p.domain, rt)]
        answers[rt] = recs
        for r in recs:
            facts.append(
                FactDraft(
                    subject=p.domain,
                    predicate=_PRED[rt],
                    object=r,
                    subject_kind="domain",
                    object_kind=_OBJ_KIND.get(rt),
                    data={"rtype": rt},
                )
            )

    findings: list[FindingDraft] = []
    if p.check_email_auth:
        txt = answers.get("TXT") or [_clean("TXT", r) for r in await ctx.dns(p.domain, "TXT")]
        dmarc = [_clean("TXT", r) for r in await ctx.dns(f"_dmarc.{p.domain}", "TXT")]
        answers["_dmarc.TXT"] = dmarc
        has_spf = any(t.lower().startswith("v=spf1") for t in txt)
        has_dmarc = any(t.lower().startswith("v=dmarc1") for t in dmarc)
        facts.append(FactDraft(subject=p.domain, predicate="spf_present", object=str(has_spf).lower(), subject_kind="domain"))
        facts.append(FactDraft(subject=p.domain, predicate="dmarc_present", object=str(has_dmarc).lower(), subject_kind="domain"))
        if not has_spf:
            findings.append(
                FindingDraft(
                    kind="dns.missing_spf",
                    title=f"No SPF record published for {p.domain}",
                    severity="low",
                    target=p.domain,
                    description="Without SPF, receivers cannot reject mail spoofing this domain's envelope sender.",
                    params={"domain": p.domain},
                    mitre=["T1566", "T1656"],
                    evidence_fact_indexes=[len(facts) - 2],
                )
            )
        if not has_dmarc:
            findings.append(
                FindingDraft(
                    kind="dns.missing_dmarc",
                    title=f"No DMARC policy published for {p.domain}",
                    severity="medium",
                    target=p.domain,
                    description="No _dmarc TXT record: header-From spoofing of this domain is not policy-enforced.",
                    params={"domain": p.domain},
                    mitre=["T1566", "T1656"],
                    evidence_fact_indexes=[len(facts) - 1],
                )
            )

    raw = json.dumps({"domain": p.domain, "answers": answers}, sort_keys=True, indent=2).encode()
    return ToolResult(raw=raw, facts=facts, candidate_findings=findings, egress_flows=ctx.flows)


SPEC = ToolSpec(
    name="dns_lookup",
    description="Resolve DNS records (A/AAAA/MX/NS/TXT/CNAME) for an in-scope domain and check SPF/DMARC.",
    params_model=Params,
    risk_tier=RiskTier.PASSIVE_READ,
    run=run,  # type: ignore[arg-type]
    target_params=["domain"],
)
