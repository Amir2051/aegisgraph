// Typed client for the orchestrator API (via the same-origin /api proxy).

export type TaskStatus = "SCOPE_REVIEW" | "RUNNING" | "REPORTING" | "COMPLETED" | "FAILED" | "KILLED" | "HALTED_BUDGET";
export type IntentStatus = "PENDING" | "AWAITING_APPROVAL" | "RUNNING" | "COMPLETED" | "FAILED" | "BLOCKED" | "REJECTED" | "CANCELLED";

export interface Task {
  id: string;
  objective: string;
  status: TaskStatus;
  scope_policy: Record<string, unknown>;
  proposed_scope: Record<string, unknown> | null;
  tokens_used: number;
  cost_usd: number;
  tool_calls: number;
  planner_rounds: number;
  halt_reason: string | null;
  report: { sha256: Record<string, string>; verified_findings: number } | null;
  created_at: string;
}
export interface Goal { id: string; description: string; status: string }
export interface Intent {
  id: string; task_id: string; goal_id: string | null; parent_fact_id: string | null; tool: string;
  params: Record<string, unknown>; targets: string[]; risk_tier: string; status: IntentStatus;
  rationale: string; created_by: string; error: string | null; attempts: number; created_at: string;
}
export interface Execution { id: string; intent_id: string; ok: boolean; artifact_sha256: string | null; egress_flows: string[] }
export interface Fact { id: string; execution_id: string | null; subject: string; predicate: string; object: string; provenance: string }
export interface Finding {
  id: string; kind: string; title: string; severity: string; target: string; status: string;
  evidence_fact_ids: string[]; mitre: string[]; verification: Record<string, unknown>; proposed_by: string;
}
export interface TaskDetail { task: Task; goals: Goal[]; intents: Intent[]; executions: Execution[]; facts: Fact[]; findings: Finding[] }
export interface AuditEntry {
  seq: number; ts: string; task_id: string | null; agent_id: string; event: string; model: string | null;
  tokens_in: number; tokens_out: number; cost_usd: number; artifact_sha256: string | null; details: Record<string, unknown>; entry_hash: string;
}

export class ApiError extends Error {
  constructor(public status: number, message: string) { super(message); }
}

export function makeClient(token: string, operator: string) {
  const headers = (json = false): HeadersInit => ({
    Authorization: `Bearer ${token}`,
    "X-Aegis-Operator": operator || "console",
    ...(json ? { "Content-Type": "application/json" } : {}),
  });
  async function req<T>(method: string, path: string, body?: unknown): Promise<T> {
    const r = await fetch(`/api/${path}`, { method, headers: headers(body !== undefined), body: body === undefined ? undefined : JSON.stringify(body), cache: "no-store" });
    if (!r.ok) {
      let msg = r.statusText;
      try { msg = (await r.json()).detail ?? msg; } catch { /* non-JSON */ }
      throw new ApiError(r.status, String(msg));
    }
    const ct = r.headers.get("content-type") ?? "";
    return (ct.includes("json") ? r.json() : r.text()) as Promise<T>;
  }
  return {
    health: () => req<{ ok: boolean; sandbox: string; workers: number }>("GET", "health"),
    tasks: () => req<Task[]>("GET", "tasks"),
    task: (id: string) => req<TaskDetail>("GET", `tasks/${id}`),
    createTask: (objective: string, scope: unknown) => req<Task>("POST", "tasks", { objective, scope }),
    confirmScope: (id: string, scope?: unknown) => req<Task>("POST", `tasks/${id}/scope/confirm`, { scope: scope ?? null }),
    approvals: () => req<Intent[]>("GET", "approvals"),
    approve: (id: string, reason: string) => req<Intent>("POST", `intents/${id}/approve`, { reason }),
    reject: (id: string, reason: string) => req<Intent>("POST", `intents/${id}/reject`, { reason }),
    kill: (task_id: string | null, reason: string) => req<Record<string, unknown>>("POST", "kill", { task_id, reason }),
    audit: (task_id?: string) => req<AuditEntry[]>("GET", `audit?limit=300${task_id ? `&task_id=${encodeURIComponent(task_id)}` : ""}`),
    verifyAudit: () => req<{ ok: boolean; head: string; first_bad_seq: number | null }>("GET", "audit/verify"),
    report: (id: string, fmt: "json" | "md" | "sarif") => req<string | object>("GET", `tasks/${id}/report?fmt=${fmt}`),
    /** SSE over fetch so the bearer token goes in a header, never in the URL. */
    async streamEvents(onEvent: (e: { type: string; task_id: string | null }) => void, signal: AbortSignal) {
      const r = await fetch("/api/events", { headers: headers(), signal, cache: "no-store" });
      if (!r.ok || !r.body) throw new ApiError(r.status, "event stream failed");
      const reader = r.body.pipeThrough(new TextDecoderStream()).getReader();
      let buf = "";
      for (;;) {
        const { value, done } = await reader.read();
        if (done) return;
        buf += value;
        let idx;
        while ((idx = buf.indexOf("\n\n")) >= 0) {
          const chunk = buf.slice(0, idx);
          buf = buf.slice(idx + 2);
          const data = chunk.split("\n").find((l) => l.startsWith("data:"));
          if (data) {
            try { onEvent(JSON.parse(data.slice(5))); } catch { /* ignore malformed */ }
          }
        }
      }
    },
  };
}
export type Client = ReturnType<typeof makeClient>;
