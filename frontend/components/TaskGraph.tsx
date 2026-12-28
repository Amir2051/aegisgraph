"use client";
// Layered DAG view of the per-task exploration graph:
//   Goals → Intents → Facts → Findings
// Edges: intent.goal_id, execution(intent)→fact, fact→intent (parent_fact_id), fact→finding (evidence).
import { useMemo, useState } from "react";
import type { TaskDetail } from "@/lib/api";
import { Badge, Risk } from "./ui";

const COL_W = 250;
const GAP = 70;
const ROW_H = 46;
const NODE_H = 36;
const MAX_FACTS = 60;

type Node = { id: string; col: number; row: number; label: string; sub?: string; status?: string; risk?: string; detail: unknown };

export default function TaskGraph({ data }: { data: TaskDetail }) {
  const [sel, setSel] = useState<Node | null>(null);

  const { nodes, edges, height } = useMemo(() => {
    const nodes: Node[] = [];
    data.goals.forEach((g, i) => nodes.push({ id: g.id, col: 0, row: i, label: g.description, status: g.status, detail: g }));
    data.intents.forEach((it, i) =>
      nodes.push({ id: it.id, col: 1, row: i, label: `${it.tool}`, sub: it.targets.join(", ") || JSON.stringify(it.params).slice(0, 40), status: it.status, risk: it.risk_tier, detail: it }),
    );
    const evidence = new Set(data.findings.flatMap((f) => f.evidence_fact_ids));
    const facts = [...data.facts.filter((f) => evidence.has(f.id)), ...data.facts.filter((f) => !evidence.has(f.id))].slice(0, MAX_FACTS);
    facts.forEach((f, i) => nodes.push({ id: f.id, col: 2, row: i, label: `${f.predicate}`, sub: `${f.subject} → ${f.object}`, detail: f }));
    data.findings.forEach((f, i) => nodes.push({ id: f.id, col: 3, row: i, label: f.title, sub: f.kind, status: f.status, detail: f }));

    const byId = new Map(nodes.map((n) => [n.id, n]));
    const execToIntent = new Map(data.executions.map((e) => [e.id, e.intent_id]));
    const edges: [Node, Node, string][] = [];
    const add = (a?: string | null, b?: string | null, kind = "") => {
      const na = a ? byId.get(a) : undefined, nb = b ? byId.get(b) : undefined;
      if (na && nb) edges.push([na, nb, kind]);
    };
    data.intents.forEach((it) => { add(it.goal_id, it.id); add(it.parent_fact_id, it.id, "back"); });
    facts.forEach((f) => add(f.execution_id ? execToIntent.get(f.execution_id) : null, f.id));
    data.findings.forEach((fd) => fd.evidence_fact_ids.forEach((fid) => add(fid, fd.id)));
    const rows = Math.max(1, ...[0, 1, 2, 3].map((c) => nodes.filter((n) => n.col === c).length));
    return { nodes, edges, height: rows * ROW_H + 40 };
  }, [data]);

  const x = (c: number) => c * (COL_W + GAP);
  const y = (r: number) => 30 + r * ROW_H;
  const width = 4 * COL_W + 3 * GAP;

  return (
    <div className="relative flex h-full min-h-0">
      <div className="min-h-0 flex-1 overflow-auto p-4">
        <svg width={width} height={height} className="block">
          {["Goals", "Intents", "Facts", "Findings"].map((h, c) => (
            <text key={h} x={x(c)} y={14} className="fill-ink-500 text-[10px] font-semibold uppercase tracking-widest">{h}</text>
          ))}
          {edges.map(([a, b, kind], i) => {
            const x1 = a.col < b.col ? x(a.col) + COL_W : x(a.col);
            const x2 = a.col < b.col ? x(b.col) : x(b.col) + COL_W;
            const y1 = y(a.row) + NODE_H / 2, y2 = y(b.row) + NODE_H / 2;
            const mx = (x1 + x2) / 2;
            const hot = sel && (sel.id === a.id || sel.id === b.id);
            return <path key={i} d={`M${x1},${y1} C${mx},${y1} ${mx},${y2} ${x2},${y2}`} fill="none" strokeDasharray={kind === "back" ? "3 3" : undefined} className={hot ? "stroke-accent" : "stroke-ink-700"} strokeWidth={hot ? 1.6 : 1} />;
          })}
          {nodes.map((n) => (
            <foreignObject key={n.id} x={x(n.col)} y={y(n.row)} width={COL_W} height={NODE_H}>
              <button
                onClick={() => setSel(n)}
                className={`flex h-full w-full items-center gap-2 overflow-hidden rounded-md border px-2 text-left transition-colors ${sel?.id === n.id ? "border-accent bg-ink-800" : "border-ink-700 bg-ink-850 hover:border-ink-500"}`}
              >
                <div className="min-w-0 flex-1">
                  <div className="truncate text-[11px] font-medium text-ink-100">{n.label}</div>
                  {n.sub && <div className="truncate font-mono text-[10px] text-ink-500">{n.sub}</div>}
                </div>
                {n.risk && n.risk !== "PASSIVE_READ" && <Risk tier={n.risk} />}
                {n.status && <Badge value={n.status} />}
              </button>
            </foreignObject>
          ))}
        </svg>
        {data.facts.length > MAX_FACTS && <p className="mt-2 text-[11px] text-ink-500">Showing {MAX_FACTS} of {data.facts.length} facts (evidence facts first).</p>}
      </div>
      {sel && (
        <aside className="w-80 shrink-0 overflow-auto border-l border-ink-700 bg-ink-850 p-3">
          <div className="mb-2 flex items-center justify-between">
            <span className="font-mono text-[11px] text-ink-300">{sel.id}</span>
            <button onClick={() => setSel(null)} className="text-ink-500 hover:text-ink-100" aria-label="Close">✕</button>
          </div>
          <pre className="whitespace-pre-wrap break-all font-mono text-[10.5px] leading-relaxed text-ink-300">{JSON.stringify(sel.detail, null, 2)}</pre>
        </aside>
      )}
    </div>
  );
}
