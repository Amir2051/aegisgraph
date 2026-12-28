// Same-origin proxy to the orchestrator. The browser never talks to the
// backend directly (no CORS surface), and the bearer token is forwarded
// verbatim from the operator's request, never stored server-side.
import type { NextRequest } from "next/server";

export const dynamic = "force-dynamic";
const BACKEND = process.env.AEGIS_BACKEND_URL ?? "http://127.0.0.1:8700";
const SAFE_SEGMENT = /^[A-Za-z0-9_.-]+$/;

async function forward(req: NextRequest, ctx: { params: Promise<{ path: string[] }> }) {
  const { path } = await ctx.params;
  if (!path.every((p) => SAFE_SEGMENT.test(p))) return new Response("bad path", { status: 400 });
  const url = `${BACKEND}/api/${path.join("/")}${req.nextUrl.search}`;
  const headers = new Headers();
  for (const h of ["authorization", "content-type", "x-aegis-operator", "accept"]) {
    const v = req.headers.get(h);
    if (v) headers.set(h, v);
  }
  const upstream = await fetch(url, {
    method: req.method,
    headers,
    body: req.method === "GET" || req.method === "HEAD" ? undefined : await req.text(),
    cache: "no-store",
    signal: req.signal,
  });
  const out = new Headers();
  for (const h of ["content-type", "cache-control", "x-content-sha256"]) {
    const v = upstream.headers.get(h);
    if (v) out.set(h, v);
  }
  return new Response(upstream.body, { status: upstream.status, headers: out });
}

export { forward as GET, forward as POST };
