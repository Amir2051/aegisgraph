"""Reporter Agent.

Compiles **only VERIFIED findings** into reproducible JSON, Markdown and SARIF
2.1.0. Each finding carries its full evidence chain:

    finding → evidence facts → tool executions → artifact SHA-256
            → recorded egress flows (SHA-256) → verifier re-probe executions

The report also embeds the audit-chain head hash and the chain verification
result, and every report file is itself hashed and recorded in the AuditLog.
The heavy-tier "synthesizer" writes the executive summary from verified data
only; if it fails, a deterministic summary is used (report generation never
depends on LLM availability).
"""

from __future__ import annotations

import json
from typing import Any

from pydantic import BaseModel
from sqlalchemy import select

from app.agents.base import Runtime
from app.db.audit import audit, verify_chain
from app.db.models import Fact, Finding, FindingStatus, Intent, Task, ToolExecution, utcnow

MITRE_NAMES = {
    "T1566": "Phishing",
    "T1656": "Impersonation",
    "T1592": "Gather Victim Host Information",
    "T1592.002": "Gather Victim Host Information: Software",
    "T1071": "Application Layer Protocol",
    "T1595": "Active Scanning",
    "T1590": "Gather Victim Network Information",
}
SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}


class ExecutiveSummary(BaseModel):
    summary: str
    key_risks: list[str] = []


async def _evidence_chain(s, f: Finding) -> list[dict[str, Any]]:
    chain = []
    for fid in f.evidence_fact_ids:
        fact = await s.get(Fact, fid)
        if fact is None:
            continue
        exe = await s.get(ToolExecution, fact.execution_id) if fact.execution_id else None
        intent = await s.get(Intent, exe.intent_id) if exe else None
        chain.append(
            {
                "fact": {"id": fact.id, "subject": fact.subject, "predicate": fact.predicate, "object": fact.object, "provenance": fact.provenance},
                "execution": {
                    "id": exe.id, "tool": intent.tool if intent else None, "params": intent.params if intent else None,
                    "artifact_sha256": exe.artifact_sha256, "egress_flow_sha256": exe.egress_flows, "sandbox": exe.sandbox,
                    "started_at": exe.started_at.isoformat(), "worker": exe.worker_id,
                } if exe else None,
            }
        )
    return chain


def _sarif(task_id: str, findings: list[dict[str, Any]]) -> dict[str, Any]:
    rules: dict[str, dict] = {}
    results = []
    for f in findings:
        rules.setdefault(f["kind"], {"id": f["kind"], "shortDescription": {"text": f["kind"]}, "properties": {"tags": f["mitre"]}})
        results.append(
            {
                "ruleId": f["kind"],
                "level": SARIF_LEVEL.get(f["severity"], "note"),
                "message": {"text": f"{f['title']}: {f['description']}"},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": f["target"]}}}],
                "partialFingerprints": {"aegisFinding/v1": f["id"]},
                "properties": {
                    "mitre": f["mitre"],
                    "verification": f["verification"],
                    "evidence_sha256": sorted({e["execution"]["artifact_sha256"] for e in f["evidence"] if e["execution"] and e["execution"]["artifact_sha256"]}),
                },
            }
        )
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "AegisGraph", "version": "0.1.0", "informationUri": "https://example.invalid/aegisgraph", "rules": list(rules.values())}},
                "automationDetails": {"id": f"aegisgraph/{task_id}"},
                "results": results,
            }
        ],
    }


def _markdown(rep: dict[str, Any]) -> str:
    lines = [
        f"# AegisGraph Report: {rep['task']['id']}",
        "",
        f"**Objective:** {rep['task']['objective']}",
        f"**Generated:** {rep['generated_at']} · **Audit chain:** {'intact' if rep['integrity']['audit_chain_ok'] else 'BROKEN'} (head `{rep['integrity']['audit_chain_head'][:16]}…`)",
        "",
        "## Executive summary",
        "",
        rep["summary"]["summary"],
        "",
        "## Scope",
        "",
        "```json",
        json.dumps(rep["task"]["scope"], indent=2),
        "```",
        "",
        f"## Verified findings ({len(rep['findings'])})",
        "",
    ]
    if not rep["findings"]:
        lines.append("_No findings were independently verified._")
    for f in rep["findings"]:
        mitre = ", ".join(f"{m} ({MITRE_NAMES.get(m, '?')})" for m in f["mitre"]) or "n/a"
        lines += [
            f"### [{f['severity'].upper()}] {f['title']}",
            "",
            f"- **Target:** `{f['target']}`  ",
            f"- **Kind:** `{f['kind']}` · **MITRE ATT&CK:** {mitre}",
            f"- **Verification:** {f['verification'].get('reason', '')}",
            "",
            f["description"],
            "",
            "| Fact | Tool | Artifact SHA-256 |",
            "|---|---|---|",
        ]
        for e in f["evidence"]:
            exe = e["execution"] or {}
            lines.append(f"| `{e['fact']['subject']}` {e['fact']['predicate']} `{e['fact']['object'][:60]}` | {exe.get('tool')} | `{(exe.get('artifact_sha256') or '')[:16]}…` |")
        lines.append("")
    lines += ["## Statistics", "", "```json", json.dumps(rep["stats"], indent=2), "```", ""]
    return "\n".join(lines)


async def run_reporter(rt: Runtime, task_id: str) -> dict[str, Any]:
    async with rt.db.session() as s:
        task = await s.get(Task, task_id)
        assert task is not None
        all_findings = (await s.execute(select(Finding).where(Finding.task_id == task_id))).scalars().all()
        verified = [f for f in all_findings if f.status == FindingStatus.VERIFIED]
        findings = []
        for f in sorted(verified, key=lambda x: ["critical", "high", "medium", "low", "info"].index(x.severity)):
            findings.append(
                {
                    "id": f.id, "kind": f.kind, "title": f.title, "severity": f.severity, "target": f.target,
                    "description": f.description, "mitre": f.mitre, "verification": f.verification,
                    "evidence": await _evidence_chain(s, f),
                }
            )
        intents = (await s.execute(select(Intent).where(Intent.task_id == task_id))).scalars().all()
        stats = {
            "findings_total": len(all_findings),
            "findings_by_status": {st: sum(1 for f in all_findings if f.status == st) for st in FindingStatus},
            "intents_by_status": {st: n for st in {i.status for i in intents} if (n := sum(1 for i in intents if i.status == st))},
            "tokens_used": task.tokens_used,
            "cost_usd": round(task.cost_usd, 6),
            "tool_calls": task.tool_calls,
        }
        objective, scope = task.objective, task.scope_policy

    summary = ExecutiveSummary(summary=f"{len(findings)} verified finding(s) out of {len(all_findings)} candidate(s).", key_risks=[f["title"] for f in findings[:5]])
    try:
        summary = await rt.caller.call(
            task_id=task_id, agent_id="reporter", role="synthesizer",
            system="Write a concise executive summary using ONLY the verified findings provided. Do not add findings.",
            user=json.dumps({"objective": objective, "verified_findings": [{k: f[k] for k in ("title", "severity", "target", "mitre")} for f in findings]}),
            output=ExecutiveSummary,
        )
    except Exception as e:  # deterministic fallback; never block the report on an LLM
        summary.summary += f" (synthesizer unavailable: {type(e).__name__})"

    async with rt.db.session() as s:
        ok, bad_seq, head = await verify_chain(s)
    report = {
        "schema": "aegisgraph.report/v1",
        "generated_at": utcnow().isoformat() + "Z",
        "task": {"id": task_id, "objective": objective, "scope": scope},
        "summary": summary.model_dump(),
        "findings": findings,
        "stats": stats,
        "integrity": {"audit_chain_ok": ok, "audit_chain_first_bad_seq": bad_seq, "audit_chain_head": head},
    }
    md = _markdown(report)
    sarif = _sarif(task_id, findings)

    out_dir = rt.settings.reports_dir / task_id
    out_dir.mkdir(parents=True, exist_ok=True)
    hashes = {}
    for name, data in (
        ("report.json", json.dumps(report, indent=2, default=str).encode()),
        ("report.md", md.encode()),
        ("report.sarif", json.dumps(sarif, indent=2).encode()),
    ):
        (out_dir / name).write_bytes(data)
        hashes[name] = rt.evidence.put(data)
    async with rt.db.session() as s:
        task = await s.get(Task, task_id)
        task.report = {"files": {k: str(out_dir / k) for k in hashes}, "sha256": hashes, "verified_findings": len(findings)}
        for name, digest in hashes.items():
            await audit(s, agent_id="reporter", event="report.generated", task_id=task_id, artifact_sha256=digest, details={"file": name})
    return {"report": report, "markdown": md, "sarif": sarif, "sha256": hashes, "dir": str(out_dir)}
