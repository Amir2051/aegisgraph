"use client";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import TaskGraph from "@/components/TaskGraph";
import { Badge, Button, Panel, Risk, short } from "@/components/ui";
import { ApiError, makeClient, type AuditEntry, type Client, type Intent, type Task, type TaskDetail } from "@/lib/api";

const DEFAULT_SCOPE = JSON.stringify(
  { allow_domains: ["example.com", "*.example.com"], deny_domains: [], allow_cidrs: [], max_risk_tier: "ACTIVE_PROBE" },
  null,
  2,
);

export default function ConsolePage() {
  const [token, setToken] = useState<string | null>(null);
  const [operator, setOperator] = useState("console");
  useEffect(() => {
    // sessionStorage: cleared when the tab closes; never put in a URL or cookie
    setToken(sessionStorage.getItem("aegis.token"));
    setOperator(sessionStorage.getItem("aegis.operator") ?? "console");
  }, []);
  if (!token) return <Login onLogin={(t, op) => { sessionStorage.setItem("aegis.token", t); sessionStorage.setItem("aegis.operator", op); setToken(t); setOperator(op); }} />;
  return <Console client={makeClient(token, operator)} operator={operator} onLogout={() => { sessionStorage.clear(); setToken(null); }} />;
}

function Login({ onLogin }: { onLogin: (token: string, operator: string) => void }) {
  const [t, setT] = useState("");
  const [op, setOp] = useState("");
  const [err, setErr] = useState("");
  return (
    <main className="grid min-h-screen place-items-center p-6">
      <form
        className="w-full max-w-sm space-y-4 rounded-lg border border-ink-700 bg-ink-900 p-6"
        onSubmit={async (e) => {
          e.preventDefault();
          try { await makeClient(t, op).health(); onLogin(t, op || "console"); } catch (e) { setErr(e instanceof ApiError && e.status === 401 ? "Invalid API key" : "Backend unreachable"); }
        }}
      >
        <div>
          <h1 className="text-lg font-semibold">AegisGraph</h1>
          <p className="text-xs text-ink-500">Operator console · localhost only</p>
        </div>
        <label className="block space-y-1">
          <span className="text-[11px] text-ink-300">AEGIS_API_KEY</span>
          <input type="password" autoComplete="off" value={t} onChange={(e) => setT(e.target.value)} className="w-full rounded-md border border-ink-700 bg-ink-950 px-3 py-2 font-mono text-xs outline-none focus:border-accent" />
        </label>
        <label className="block space-y-1">
          <span className="text-[11px] text-ink-300">Operator name (for the audit log)</span>
          <input value={op} onChange={(e) => setOp(e.target.value.replace(/[^A-Za-z0-9_.@-]/g, ""))} className="w-full rounded-md border border-ink-700 bg-ink-950 px-3 py-2 text-xs outline-none focus:border-accent" />
        </label>
        {err && <p className="text-xs text-rose-300">{err}</p>}
        <Button type="submit" variant="primary" disabled={!t}>Connect</Button>
      </form>
    </main>
  );
}

function Console({ client, operator, onLogout }: { client: Client; operator: string; onLogout: () => void }) {
  const [tasks, setTasks] = useState<Task[]>([]);
  const [selected, setSelected] = useState<string | null>(null);
  const [detail, setDetail] = useState<TaskDetail | null>(null);
  const [approvals, setApprovals] = useState<Intent[]>([]);
  const [audit, setAudit] = useState<AuditEntry[]>([]);
  const [chain, setChain] = useState<{ ok: boolean; head: string } | null>(null);
  const [live, setLive] = useState(false);
  const [error, setError] = useState("");
  const [showNew, setShowNew] = useState(false);
  const pending = useRef<number | null>(null);

  const refresh = useCallback(async () => {
    try {
      const [t, a, au, v] = await Promise.all([client.tasks(), client.approvals(), client.audit(selected ?? undefined), client.verifyAudit()]);
      setTasks(t); setApprovals(a); setAudit(au); setChain(v);
      if (selected) setDetail(await client.task(selected));
      setError("");
    } catch (e) {
      if (e instanceof ApiError && e.status === 401) onLogout();
      else setError(String((e as Error).message));
    }
  }, [client, selected, onLogout]);

  useEffect(() => { refresh(); }, [refresh]);

  // Live updates: debounce bursts of blackboard events into one refresh.
  useEffect(() => {
    const ctl = new AbortController();
    let stopped = false;
    const connect = async () => {
      while (!stopped) {
        try {
          setLive(true);
          await client.streamEvents(() => {
            if (pending.current) window.clearTimeout(pending.current);
            pending.current = window.setTimeout(refresh, 250);
          }, ctl.signal);
        } catch { /* reconnect below */ }
        setLive(false);
        if (!stopped) await new Promise((r) => setTimeout(r, 2000));
      }
    };
    connect();
    return () => { stopped = true; ctl.abort(); };
  }, [client, refresh]);

  const act = async (fn: () => Promise<unknown>) => { try { await fn(); await refresh(); } catch (e) { setError(String((e as Error).message)); } };
  const task = detail?.task;
  const activeCount = tasks.filter((t) => t.status === "RUNNING").length;

  return (
    <div className="flex h-screen flex-col">
      <header className="flex items-center gap-4 border-b border-ink-700 bg-ink-900 px-5 py-2.5">
        <div className="flex items-baseline gap-2">
          <span className="text-sm font-semibold tracking-tight">AegisGraph</span>
          <span className="text-[11px] text-ink-500">orchestrator console</span>
        </div>
        <span className={`flex items-center gap-1.5 text-[11px] ${live ? "text-emerald-300" : "text-ink-500"}`}>
          <span className={`h-1.5 w-1.5 rounded-full ${live ? "bg-emerald-400" : "bg-ink-500"}`} /> {live ? "live" : "reconnecting"}
        </span>
        <span className={`font-mono text-[11px] ${chain?.ok === false ? "text-rose-300" : "text-ink-500"}`} title={chain?.head}>
          audit chain {chain ? (chain.ok ? `intact · ${chain.head.slice(0, 10)}` : "BROKEN") : "…"}
        </span>
        <div className="ml-auto flex items-center gap-2">
          <span className="text-[11px] text-ink-500">{operator}</span>
          <Button variant="ghost" onClick={onLogout}>Sign out</Button>
          <Button variant="danger" disabled={activeCount === 0} onClick={() => { if (confirm(`KILL ALL ${activeCount} running task(s)? Sandboxes are terminated and egress credentials revoked.`)) act(() => client.kill(null, `kill-all from console by ${operator}`)); }}>
            ■ Kill all ({activeCount})
          </Button>
        </div>
      </header>
      {error && <div className="border-b border-rose-500/30 bg-rose-500/10 px-5 py-1.5 text-xs text-rose-200">{error}</div>}

      <div className="grid min-h-0 flex-1 grid-cols-[280px_1fr_360px] gap-3 p-3">
        {/* Tasks */}
        <Panel title="Tasks" right={<Button variant="ghost" onClick={() => setShowNew((v) => !v)}>{showNew ? "Cancel" : "+ New"}</Button>}>
          {showNew && <NewTask onCreate={(o, s) => act(async () => { const t = await client.createTask(o, s); setSelected(t.id); setShowNew(false); })} />}
          <ul>
            {tasks.map((t) => (
              <li key={t.id}>
                <button onClick={() => setSelected(t.id)} className={`w-full border-b border-ink-800 px-4 py-2.5 text-left hover:bg-ink-850 ${selected === t.id ? "bg-ink-850" : ""}`}>
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono text-[10px] text-ink-500">{t.id}</span>
                    <Badge value={t.status} />
                  </div>
                  <p className="mt-1 line-clamp-2 text-xs text-ink-100">{t.objective}</p>
                </button>
              </li>
            ))}
            {tasks.length === 0 && !showNew && <p className="p-4 text-xs text-ink-500">No tasks yet.</p>}
          </ul>
        </Panel>

        {/* Graph */}
        <div className="flex min-h-0 flex-col gap-3">
          {task ? (
            <>
              <div className="flex flex-wrap items-center gap-x-6 gap-y-2 rounded-lg border border-ink-700 bg-ink-900 px-4 py-3">
                <div className="min-w-0 flex-1">
                  <div className="flex items-center gap-2"><Badge value={task.status} /><span className="font-mono text-[11px] text-ink-500">{task.id}</span></div>
                  <p className="mt-1 truncate text-sm">{task.objective}</p>
                  {task.halt_reason && <p className="mt-0.5 text-[11px] text-rose-300">{task.halt_reason}</p>}
                </div>
                <Stat label="tokens" value={task.tokens_used.toLocaleString()} />
                <Stat label="cost" value={`$${task.cost_usd.toFixed(4)}`} />
                <Stat label="tool calls" value={String(task.tool_calls)} />
                <Stat label="planner rounds" value={String(task.planner_rounds)} />
                {task.status === "SCOPE_REVIEW" && <Button variant="primary" onClick={() => act(() => client.confirmScope(task.id))}>Confirm proposed scope</Button>}
                {task.report && <ReportLinks client={client} id={task.id} />}
                {["RUNNING", "SCOPE_REVIEW"].includes(task.status) && (
                  <Button variant="danger" onClick={() => { if (confirm("Kill this task now?")) act(() => client.kill(task.id, `console kill by ${operator}`)); }}>■ Kill</Button>
                )}
              </div>
              <Panel title="Exploration graph" className="flex-1" right={<span className="text-[11px] text-ink-500">{detail!.intents.length} intents · {detail!.facts.length} facts · {detail!.findings.filter((f) => f.status === "VERIFIED").length} verified</span>}>
                <TaskGraph data={detail!} />
              </Panel>
              {task.status === "SCOPE_REVIEW" && (
                <Panel title="Proposed scope (LLM, requires confirmation)"><pre className="p-4 font-mono text-[11px] text-ink-300">{JSON.stringify(task.proposed_scope, null, 2)}</pre></Panel>
              )}
            </>
          ) : (
            <div className="grid flex-1 place-items-center rounded-lg border border-dashed border-ink-700 text-xs text-ink-500">Select or create a task</div>
          )}
        </div>

        {/* Approvals + audit */}
        <div className="flex min-h-0 flex-col gap-3">
          <Panel title={`Approval queue (${approvals.length})`} className="max-h-[45%]">
            {approvals.length === 0 && <p className="p-4 text-xs text-ink-500">Nothing awaiting approval.</p>}
            {approvals.map((i) => (
              <div key={i.id} className="space-y-2 border-b border-ink-800 px-4 py-3">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-medium">{i.tool}</span>
                  <Risk tier={i.risk_tier} />
                </div>
                <pre className="overflow-x-auto rounded bg-ink-950 p-2 font-mono text-[10.5px] text-ink-300">{JSON.stringify(i.params, null, 1)}</pre>
                {i.rationale && <p className="text-[11px] text-ink-500">“{i.rationale}”</p>}
                <div className="flex items-center gap-2">
                  <Button variant="primary" onClick={() => act(() => client.approve(i.id, `approved in console by ${operator}`))}>Approve</Button>
                  <Button onClick={() => { const r = prompt("Reason for rejection?") ?? ""; act(() => client.reject(i.id, r)); }}>Reject</Button>
                  <span className="ml-auto font-mono text-[10px] text-ink-500">{short(i.task_id, 12)}</span>
                </div>
              </div>
            ))}
          </Panel>
          <Panel title={`Audit log${selected ? " (task)" : ""}`} className="flex-1">
            <ol className="font-mono text-[10.5px]">
              {audit.map((a) => (
                <li key={a.seq} className="border-b border-ink-800 px-3 py-1.5" title={a.entry_hash}>
                  <div className="flex gap-2">
                    <span className="text-ink-500">{a.ts.slice(11, 19)}</span>
                    <span className={eventColor(a.event)}>{a.event}</span>
                    <span className="ml-auto truncate text-ink-500">{a.agent_id}</span>
                  </div>
                  {Boolean(a.model || a.artifact_sha256 || a.details?.reason) && (
                    <div className="truncate pl-14 text-ink-500">
                      {a.model && <>{a.model} · {a.tokens_in + a.tokens_out} tok · </>}
                      {a.artifact_sha256 && <>sha256:{a.artifact_sha256.slice(0, 12)} </>}
                      {typeof a.details?.reason === "string" && <span className="text-rose-300/80">{a.details.reason}</span>}
                    </div>
                  )}
                </li>
              ))}
            </ol>
          </Panel>
        </div>
      </div>
    </div>
  );
}

function eventColor(e: string) {
  if (e.includes("blocked") || e.includes("kill") || e.includes("breaker") || e.includes("rejected") || e.includes("dropped")) return "text-rose-300";
  if (e.includes("approved") || e.includes("verified") || e.includes("report")) return "text-emerald-300";
  if (e.startsWith("llm")) return "text-violet-300";
  if (e.startsWith("egress")) return "text-sky-300";
  return "text-ink-100";
}

function Stat({ label, value }: { label: string; value: string }) {
  return (
    <div className="text-right">
      <div className="font-mono text-sm tabular-nums">{value}</div>
      <div className="text-[10px] uppercase tracking-wider text-ink-500">{label}</div>
    </div>
  );
}

function NewTask({ onCreate }: { onCreate: (objective: string, scope: unknown) => void }) {
  const [objective, setObjective] = useState("");
  const [scope, setScope] = useState(DEFAULT_SCOPE);
  const [useScope, setUseScope] = useState(true);
  const parsed = useMemo(() => { try { return JSON.parse(scope); } catch { return undefined; } }, [scope]);
  return (
    <form className="space-y-2 border-b border-ink-700 bg-ink-850 p-3" onSubmit={(e) => { e.preventDefault(); onCreate(objective, useScope ? parsed : null); }}>
      <textarea required minLength={3} value={objective} onChange={(e) => setObjective(e.target.value)} placeholder="Objective, e.g. Assess mail & web posture of example.com" rows={3} className="w-full resize-none rounded-md border border-ink-700 bg-ink-950 p-2 text-xs outline-none focus:border-accent" />
      <label className="flex items-center gap-2 text-[11px] text-ink-300">
        <input type="checkbox" checked={useScope} onChange={(e) => setUseScope(e.target.checked)} /> Operator scope (authoritative; LLM may only narrow it)
      </label>
      {useScope && <textarea value={scope} onChange={(e) => setScope(e.target.value)} rows={7} spellCheck={false} className={`w-full rounded-md border bg-ink-950 p-2 font-mono text-[10.5px] outline-none ${parsed ? "border-ink-700 focus:border-accent" : "border-rose-500"}`} />}
      {!useScope && <p className="text-[11px] text-amber-300">Without a scope, the task waits in SCOPE_REVIEW until you confirm the LLM’s proposal.</p>}
      <Button type="submit" variant="primary" disabled={useScope && !parsed}>Create task</Button>
    </form>
  );
}

function ReportLinks({ client, id }: { client: Client; id: string }) {
  const download = async (fmt: "json" | "md" | "sarif") => {
    const body = await client.report(id, fmt);
    const blob = new Blob([typeof body === "string" ? body : JSON.stringify(body, null, 2)], { type: "text/plain" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = `${id}.${fmt === "md" ? "md" : fmt === "sarif" ? "sarif" : "json"}`;
    a.click();
    URL.revokeObjectURL(a.href);
  };
  return (
    <div className="flex gap-1">
      {(["md", "json", "sarif"] as const).map((f) => <Button key={f} onClick={() => download(f)}>{f.toUpperCase()}</Button>)}
    </div>
  );
}
