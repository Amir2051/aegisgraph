import type { ReactNode } from "react";

export function Panel({ title, right, children, className = "" }: { title: string; right?: ReactNode; children: ReactNode; className?: string }) {
  return (
    <section className={`flex min-h-0 flex-col rounded-lg border border-ink-700 bg-ink-900 ${className}`}>
      <header className="flex items-center justify-between border-b border-ink-700 px-4 py-2.5">
        <h2 className="text-[11px] font-semibold uppercase tracking-[0.12em] text-ink-300">{title}</h2>
        {right}
      </header>
      <div className="min-h-0 flex-1 overflow-auto">{children}</div>
    </section>
  );
}

const STATUS_STYLE: Record<string, string> = {
  RUNNING: "bg-sky-500/15 text-sky-300 ring-sky-500/30",
  PENDING: "bg-ink-700/60 text-ink-300 ring-ink-500/30",
  AWAITING_APPROVAL: "bg-amber-500/15 text-amber-300 ring-amber-500/40",
  SCOPE_REVIEW: "bg-amber-500/15 text-amber-300 ring-amber-500/40",
  COMPLETED: "bg-emerald-500/15 text-emerald-300 ring-emerald-500/30",
  VERIFIED: "bg-emerald-500/15 text-emerald-300 ring-emerald-500/30",
  REPORTING: "bg-violet-500/15 text-violet-300 ring-violet-500/30",
  CANDIDATE: "bg-violet-500/15 text-violet-300 ring-violet-500/30",
  BLOCKED: "bg-rose-500/15 text-rose-300 ring-rose-500/40",
  KILLED: "bg-rose-500/20 text-rose-200 ring-rose-500/50",
  HALTED_BUDGET: "bg-rose-500/20 text-rose-200 ring-rose-500/50",
  FAILED: "bg-rose-500/10 text-rose-300 ring-rose-500/25",
  REJECTED: "bg-ink-700/60 text-ink-500 ring-ink-500/30 line-through",
  CANCELLED: "bg-ink-700/60 text-ink-500 ring-ink-500/30",
  UNVERIFIABLE: "bg-ink-700/60 text-ink-300 ring-ink-500/30",
};

export function Badge({ value }: { value: string }) {
  return (
    <span className={`inline-flex shrink-0 items-center rounded px-1.5 py-0.5 font-mono text-[10px] font-medium ring-1 ring-inset ${STATUS_STYLE[value] ?? "bg-ink-700 text-ink-300 ring-ink-500/30"}`}>
      {value.replaceAll("_", " ")}
    </span>
  );
}

const RISK_STYLE: Record<string, string> = {
  PASSIVE_READ: "text-emerald-300",
  ACTIVE_PROBE: "text-amber-300",
  INTRUSIVE_ACTION: "text-rose-300",
};
export function Risk({ tier }: { tier: string }) {
  return <span className={`font-mono text-[10px] ${RISK_STYLE[tier] ?? "text-ink-300"}`}>{tier}</span>;
}

export function Button({ children, onClick, variant = "default", disabled, type = "button" }: { children: ReactNode; onClick?: () => void; variant?: "default" | "primary" | "danger" | "ghost"; disabled?: boolean; type?: "button" | "submit" }) {
  const styles = {
    default: "bg-ink-800 text-ink-100 ring-ink-700 hover:bg-ink-700",
    primary: "bg-accent/90 text-ink-950 ring-accent hover:bg-accent",
    danger: "bg-rose-600 text-white ring-rose-500 hover:bg-rose-500",
    ghost: "bg-transparent text-ink-300 ring-transparent hover:text-ink-100 hover:bg-ink-800",
  }[variant];
  return (
    <button type={type} disabled={disabled} onClick={onClick} className={`rounded-md px-3 py-1.5 text-xs font-medium ring-1 ring-inset transition-colors disabled:cursor-not-allowed disabled:opacity-40 ${styles}`}>
      {children}
    </button>
  );
}

export const short = (id: string | null | undefined, n = 8) => (id ? `${id.slice(0, n)}…` : "—");
