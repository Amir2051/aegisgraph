"""http_inspect: single HTTP request to an in-scope URL; reports headers/title/security posture.

GET/HEAD are ACTIVE_PROBE (they touch the target). Any state-changing
method escalates to INTRUSIVE_ACTION via ``classify``.
"""

from __future__ import annotations

import json
import re
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from app.db.models import RiskTier
from app.tools.registry import FactDraft, FindingDraft, ToolContext, ToolResult, ToolSpec

SECURITY_HEADERS = {
    "strict-transport-security": ("CWE-319", "https_only"),
    "content-security-policy": ("CWE-693", None),
    "x-content-type-options": ("CWE-693", None),
}
VERSION_RE = re.compile(r"[A-Za-z][\w.-]*/\d+(\.\d+)+")
TITLE_RE = re.compile(rb"<title[^>]*>(.*?)</title>", re.I | re.S)


class Params(BaseModel):
    model_config = ConfigDict(extra="forbid")
    url: str = Field(description="Absolute http(s) URL within scope")
    method: Literal["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"] = "GET"
    body: str = ""


def classify(params: dict[str, Any]) -> RiskTier:
    m = str(params.get("method", "GET")).upper()
    if m in {"GET", "HEAD", "OPTIONS"}:
        return RiskTier.ACTIVE_PROBE
    return RiskTier.INTRUSIVE_ACTION


async def run(p: Params, ctx: ToolContext) -> ToolResult:
    resp = await ctx.fetch(p.method, p.url, body=p.body.encode(), headers={"user-agent": "AegisGraph-Inspector/1.0"})
    headers = {k.lower(): v for k, v in resp.headers.items()}
    facts = [
        FactDraft(subject=p.url, predicate="http_status", object=str(resp.status), subject_kind="url"),
    ]
    if server := headers.get("server"):
        facts.append(FactDraft(subject=p.url, predicate="server_header", object=server, subject_kind="url"))
    if m := TITLE_RE.search(resp.body[:65536]):
        facts.append(FactDraft(subject=p.url, predicate="html_title", object=m.group(1).decode(errors="replace").strip()[:200], subject_kind="url"))
    if loc := headers.get("location"):
        facts.append(FactDraft(subject=p.url, predicate="redirects_to", object=loc, subject_kind="url"))

    findings: list[FindingDraft] = []
    is_https = p.url.lower().startswith("https://")
    for h, (cwe, cond) in SECURITY_HEADERS.items():
        if cond == "https_only" and not is_https:
            continue
        present = h in headers
        facts.append(FactDraft(subject=p.url, predicate=f"header_present:{h}", object=str(present).lower(), subject_kind="url"))
        if not present and 200 <= resp.status < 400:
            findings.append(
                FindingDraft(
                    kind="http.missing_security_header",
                    title=f"{h} header missing on {p.url}",
                    severity="low",
                    target=p.url,
                    description=f"Response lacks the {h} header ({cwe}).",
                    params={"url": p.url, "header": h, "cwe": cwe},
                    evidence_fact_indexes=[len(facts) - 1],
                )
            )
    if server and VERSION_RE.search(server):
        findings.append(
            FindingDraft(
                kind="http.server_version_disclosure",
                title=f"Server version disclosed on {p.url}",
                severity="info",
                target=p.url,
                description=f"Server header reveals product/version: {server!r}",
                params={"url": p.url, "header": "server"},
                mitre=["T1592.002"],
                evidence_fact_indexes=[1],
            )
        )

    raw = json.dumps(
        {"url": p.url, "method": p.method, "status": resp.status, "headers": headers, "body_preview": resp.body[:2048].decode(errors="replace")},
        indent=2,
        sort_keys=True,
    ).encode()
    return ToolResult(raw=raw, facts=facts, candidate_findings=findings, egress_flows=ctx.flows)


SPEC = ToolSpec(
    name="http_inspect",
    description="Send one HTTP request to an in-scope URL and record status, server, title and security headers.",
    params_model=Params,
    risk_tier=RiskTier.ACTIVE_PROBE,
    run=run,  # type: ignore[arg-type]
    target_params=["url"],
    classify=classify,
)
