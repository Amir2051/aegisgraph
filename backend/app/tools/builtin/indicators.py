"""indicator_parser: offline, deterministic IOC extraction from logs or prior artifacts.

No network access. Optionally hands the text to the FAST-tier LLM extractor
(``use_llm_extraction``); LLM-extracted entities are kept only if they appear
verbatim in the source text (grounding check in the worker).
"""

from __future__ import annotations

import json
import re

from pydantic import BaseModel, ConfigDict, Field, model_validator

from app.db.models import RiskTier
from app.tools.registry import FactDraft, FindingDraft, ToolContext, ToolResult, ToolSpec

PATTERNS: dict[str, re.Pattern[str]] = {
    "url": re.compile(r"\bhttps?://[^\s\"'<>]+", re.I),
    "email": re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    "ip": re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"),
    "sha256": re.compile(r"\b[a-fA-F0-9]{64}\b"),
    "sha1": re.compile(r"\b[a-fA-F0-9]{40}\b"),
    "md5": re.compile(r"\b[a-fA-F0-9]{32}\b"),
    "cve": re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I),
    "btc_wallet": re.compile(r"\b(?:bc1[a-z0-9]{25,59}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b"),
    "eth_wallet": re.compile(r"\b0x[a-fA-F0-9]{40}\b"),
    "domain": re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,24})\b", re.I),
}
_FILE_EXT = {"log", "txt", "json", "exe", "dll", "png", "jpg", "zip", "php", "html", "js", "py", "sh"}


class Params(BaseModel):
    model_config = ConfigDict(extra="forbid")
    text: str | None = Field(default=None, description="Raw log / text to parse")
    artifact_sha256: str | None = Field(default=None, description="Parse a previously recorded artifact instead")
    watchlist: list[str] = Field(default_factory=list, description="Indicators to flag if present")
    use_llm_extraction: bool = False

    @model_validator(mode="after")
    def _one_source(self) -> Params:
        if bool(self.text) == bool(self.artifact_sha256):
            raise ValueError("provide exactly one of text or artifact_sha256")
        return self


def extract(text: str) -> dict[str, list[str]]:
    found: dict[str, set[str]] = {}
    consumed: set[str] = set()
    for kind in ("url", "email", "sha256", "eth_wallet", "sha1", "md5", "cve", "ip", "btc_wallet", "domain"):
        for m in PATTERNS[kind].findall(text):
            v = m.rstrip(".,;)]")
            if kind == "domain":
                low = v.lower()
                if low.rsplit(".", 1)[-1] in _FILE_EXT or any(low in c for c in consumed):
                    continue
                v = low
            if kind in ("md5", "sha1") and any(v in c for c in consumed):
                continue
            found.setdefault(kind, set()).add(v)
            consumed.add(v)
    return {k: sorted(v) for k, v in found.items()}


def source_text(p: Params, ctx: ToolContext) -> tuple[str, str]:
    if p.text:
        return p.text, "inline"
    data = ctx.inputs.get("artifact")
    if data is None:
        raise ValueError("artifact input not provided by worker")
    return data.decode(errors="replace"), f"artifact:{p.artifact_sha256}"


async def run(p: Params, ctx: ToolContext) -> ToolResult:
    text, src = source_text(p, ctx)
    iocs = extract(text)
    facts: list[FactDraft] = []
    for kind, values in iocs.items():
        for v in values:
            facts.append(FactDraft(subject=src, predicate="contains_indicator", object=v, object_kind=kind, data={"ioc_type": kind}))

    findings: list[FindingDraft] = []
    flat = {v.lower() for vs in iocs.values() for v in vs}
    for w in p.watchlist:
        if w.lower() in flat:
            idx = next(i for i, f in enumerate(facts) if f.object.lower() == w.lower())
            findings.append(
                FindingDraft(
                    kind="ioc.watchlist_match",
                    title=f"Watchlisted indicator {w} observed",
                    severity="high",
                    target=w,
                    description=f"Indicator {w!r} from the operator watchlist appears in {src}.",
                    params={"indicator": w, "source": src},
                    mitre=["T1071"],
                    evidence_fact_indexes=[idx],
                )
            )

    raw = json.dumps({"source": src, "indicators": iocs}, indent=2, sort_keys=True).encode()
    return ToolResult(
        raw=raw,
        facts=facts,
        candidate_findings=findings,
        extraction_text=text if p.use_llm_extraction else None,
    )


SPEC = ToolSpec(
    name="indicator_parser",
    description="Offline: extract IOCs (IPs, domains, URLs, hashes, wallets, CVEs, emails) from text or a recorded artifact; flag watchlist hits.",
    params_model=Params,
    risk_tier=RiskTier.PASSIVE_READ,
    run=run,  # type: ignore[arg-type]
    target_params=[],
)
