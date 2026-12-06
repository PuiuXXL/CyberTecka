// Puntea de dezvoltare intre consola si laborator, pe serverul Vite
// (numai 127.0.0.1). Vorbeste cu socket-urile Unix ale Security Nodes si ale
// agentilor (0600, verificarea UID-ului: merge doar pentru acelasi utilizator).
//
//   GET  /api/live/session            token-ul sesiunii + topologia laboratorului
//   GET  /api/live/status             starea dispozitivelor, nodurilor si agentilor
//   GET  /api/live/detail?device=a1   conexiune, baseline, incidente, restaurare, manifest observat,
//                                     urmele scanarilor agentului (rationamentul redat pas cu pas),
//                                     inventarul hardware si tabelul proceselor de laborator
//   GET  /api/live/commands?device=a1 comenzile persistate
//   GET  /api/live/stream             SSE: jurnalul de audit si telemetria reala, cu cursoare
//   POST /api/live/action             o actiune de laborator din lista inchisa (`actions.ts`)
//
// Citirile cer aceeasi origine. Actiunile cer in plus token-ul sesiunii
// (generat la pornire, livrat numai aceleiasi origini), JSON si o tinta din
// `lab.json`. Nu exista executie de comenzi arbitrare.

import crypto from "node:crypto";
import type { IncomingMessage, ServerResponse } from "node:http";
import type { Plugin } from "vite";
import { parseAction, runAction } from "./actions.ts";
import { call, loadLab, nodeCall, type Lab } from "./lab.ts";

const DEVICE_RE = /^[A-Za-z0-9-]{1,64}$/;
const MAX_BODY = 4 * 1024;
const STREAM_POLL_MS = 400;
const BACKLOG = 300;

function send(res: ServerResponse, status: number, body: unknown): void {
  res.statusCode = status;
  res.setHeader("Content-Type", "application/json");
  res.setHeader("Cache-Control", "no-store");
  res.end(JSON.stringify(body));
}

/** Cereri numai de la aceeasi origine, pe un nume de gazda local (fara DNS rebinding). */
export function sameOrigin(headers: IncomingMessage["headers"]): boolean {
  const host = String(headers.host ?? "");
  if (!/^(127\.0\.0\.1|localhost|\[::1\])(:\d+)?$/.test(host)) return false;
  const site = headers["sec-fetch-site"];
  if (site !== undefined && site !== "same-origin") return false;
  const origin = headers.origin;
  if (origin !== undefined) {
    try {
      if (new URL(String(origin)).host !== host) return false;
    } catch {
      return false;
    }
  }
  return true;
}

export function tokenMatches(expected: string, given: unknown): boolean {
  if (typeof given !== "string") return false;
  const a = Buffer.from(expected);
  const b = Buffer.from(given);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

async function status(lab: Lab) {
  const [nodes, agents] = await Promise.all([
    Promise.all(
      lab.nodes.map(async (n) => {
        try {
          return { name: n.name, listen: n.listen, reply: await call(n.socket, { op: "status" }, 2_000) };
        } catch (e) {
          return { name: n.name, listen: n.listen, error: (e as Error).message };
        }
      }),
    ),
    Promise.all(
      lab.agents.map(async (a) => {
        try {
          const r = await call(a.socket, { op: "status" }, 1_500);
          return r.result === "status" ? { name: a.name, reachable: true, ...r, result: undefined } : { name: a.name, reachable: false };
        } catch {
          return { name: a.name, reachable: false };
        }
      }),
    ),
  ]);
  const devicesFrom = nodes.find((r) => r.reply?.result === "status")?.reply;
  const refused = nodes.find((r) => r.reply?.result === "refused")?.reply;
  return {
    at: new Date().toISOString(),
    nodes: nodes.map((r) => ({ name: r.name, listen: r.listen, reachable: !!r.reply, error: r.error })),
    agents,
    devices: devicesFrom ? devicesFrom.devices : null,
    database: devicesFrom ? "online" : refused ? "offline" : "unknown",
    detail: refused?.message,
  };
}

async function detail(lab: Lab, device: string) {
  const agent = lab.agents.find((a) => a.name === device);
  const [node, manifest, traces, hardware, processes] = await Promise.all([
    nodeCall(lab, { op: "detail", device }).then(
      (r) => r.reply,
      (e: Error): Record<string, unknown> => ({ result: "refused", message: e.message }),
    ),
    agent
      ? call(agent.socket, { op: "manifest" }, 2_000).then(
          (r) => (r.result === "manifest" ? { root: r.root ?? null, entries: r.entries } : null),
          () => null,
        )
      : Promise.resolve(null),
    // Rationamentul agentului (manifeste si verificari), redat pas cu pas de consola.
    agent
      ? call(agent.socket, { op: "scan_traces" }, 2_000).then(
          (r) => (r.result === "scan_traces" && Array.isArray(r.traces) ? r.traces : null),
          () => null,
        )
      : Promise.resolve(null),
    // Inventarul hardware (stick-urile simulate conectate) si arborele lui.
    agent
      ? call(agent.socket, { op: "hardware" }, 2_000).then(
          (r) =>
            r.result === "hardware"
              ? { root: r.root, entries: r.entries, devices: r.devices, lockdown: r.lockdown ?? null, known: r.known ?? [] }
              : null,
          () => null,
        )
      : Promise.resolve(null),
    // Procesele de laborator ale endpoint-ului (numai cele marcate cu numele lui), cu detectiile si oprirea lor.
    agent
      ? call(agent.socket, { op: "processes" }, 2_000).then(
          (r) => (r.result === "processes" && r.table && typeof r.table === "object" ? r.table : null),
          () => null,
        )
      : Promise.resolve(null),
  ]);
  if (node.result !== "detail") return { detail: null, error: String(node.message ?? "unavailable"), observed: manifest, traces, hardware, processes };
  return { detail: node.detail, observed: manifest, traces, hardware, processes };
}

function readBody(req: IncomingMessage): Promise<unknown> {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => {
      size += c.length;
      if (size > MAX_BODY) {
        reject(new Error("body too large"));
        req.destroy();
      } else chunks.push(c);
    });
    req.on("end", () => {
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString("utf8")));
      } catch {
        reject(new Error("body is not JSON"));
      }
    });
    req.on("error", reject);
  });
}

const cursor = (v: string | null | undefined): number | null => (v && /^\d{1,18}$/.test(v) ? Number(v) : null);

/** SSE: intai istoricul recent (`backlog`), apoi intrarile noi (`feed`). `id` = cursoarele, pentru reluare. */
function stream(lab: Lab, req: IncomingMessage, res: ServerResponse, url: URL): void {
  res.writeHead(200, {
    "Content-Type": "text/event-stream",
    "Cache-Control": "no-store",
    Connection: "keep-alive",
    "X-Accel-Buffering": "no",
  });
  const [la, lt] = String(req.headers["last-event-id"] ?? "").split(":");
  let afterAudit = cursor(la) ?? cursor(url.searchParams.get("after_audit"));
  let afterTelemetry = cursor(lt) ?? cursor(url.searchParams.get("after_telemetry"));
  let first = afterAudit === null && afterTelemetry === null;
  let closed = false;
  let reachable: boolean | null = null;
  let lastWrite = Date.now();
  const write = (event: string, data: unknown, id?: string) => {
    res.write(`${id ? `id: ${id}\n` : ""}event: ${event}\ndata: ${JSON.stringify(data)}\n\n`);
    lastWrite = Date.now();
  };
  const tick = async () => {
    if (closed) return;
    try {
      const { node, reply } = await nodeCall(
        lab,
        { op: "feed", after_audit: afterAudit, after_telemetry: afterTelemetry, limit: first ? BACKLOG : 500 },
        2_000,
      );
      if (reply.result !== "feed") throw new Error(String(reply.message ?? "feed refused"));
      const audit = reply.audit as { id: number }[];
      const telemetry = reply.telemetry as { id: number }[];
      // Dupa prima citire cursoarele nu mai sunt nule (0 = "de la inceput").
      afterAudit = audit.length ? audit[audit.length - 1].id : (afterAudit ?? 0);
      afterTelemetry = telemetry.length ? telemetry[telemetry.length - 1].id : (afterTelemetry ?? 0);
      if (reachable !== true) write("state", { reachable: true, node });
      reachable = true;
      if (first || audit.length || telemetry.length)
        write(first ? "backlog" : "feed", { node, audit, telemetry }, `${afterAudit}:${afterTelemetry}`);
      first = false;
    } catch (e) {
      if (reachable !== false) write("state", { reachable: false, error: (e as Error).message });
      reachable = false;
    }
    if (Date.now() - lastWrite > 15_000) {
      res.write(": keep-alive\n\n");
      lastWrite = Date.now();
    }
    if (!closed) setTimeout(() => void tick(), STREAM_POLL_MS);
  };
  req.on("close", () => {
    closed = true;
  });
  void tick();
}

export function adminBridge(): Plugin {
  const token = crypto.randomBytes(32).toString("hex");

  const handler = async (req: IncomingMessage, res: ServerResponse, next: () => void) => {
    if (!req.url?.startsWith("/api/live/")) return next();
    if (!sameOrigin(req.headers)) return send(res, 403, { error: "same-origin requests only" });
    const url = new URL(req.url, "http://127.0.0.1");
    const lab = loadLab();
    if (lab.nodes.length === 0) return send(res, 503, { error: "no node admin sockets configured (backend/config/demo/lab.json)" });

    if (req.method === "POST" && url.pathname === "/api/live/action") {
      if (!tokenMatches(token, req.headers["x-lab-token"])) return send(res, 401, { error: "missing or invalid session token" });
      if (!String(req.headers["content-type"] ?? "").startsWith("application/json")) return send(res, 415, { error: "application/json required" });
      let body: unknown;
      try {
        body = await readBody(req);
      } catch (e) {
        return send(res, 400, { error: (e as Error).message });
      }
      const parsed = parseAction(body, lab);
      if (!parsed.ok) return send(res, 400, { error: parsed.error });
      return send(res, 200, await runAction(lab, parsed.value));
    }
    if (req.method !== "GET") return send(res, 405, { error: "method not allowed" });

    switch (url.pathname) {
      case "/api/live/session":
        return send(res, 200, {
          token,
          lab: {
            nodes: lab.nodes.map((n) => ({ name: n.name, listen: n.listen })),
            agents: lab.agents.map((a) => a.name),
            resource: lab.resource,
          },
        });
      case "/api/live/status":
        return send(res, 200, await status(lab));
      case "/api/live/stream":
        return stream(lab, req, res, url);
      case "/api/live/detail":
      case "/api/live/commands": {
        const device = url.searchParams.get("device") ?? "";
        if (!DEVICE_RE.test(device)) return send(res, 400, { error: "invalid device" });
        if (url.pathname === "/api/live/detail") return send(res, 200, await detail(lab, device));
        try {
          const { reply } = await nodeCall(lab, { op: "commands", device });
          return send(res, 200, reply.result === "commands" ? { commands: reply.commands } : { commands: null, detail: reply.message });
        } catch (e) {
          return send(res, 200, { commands: null, detail: (e as Error).message });
        }
      }
      default:
        return send(res, 404, { error: "not found" });
    }
  };
  const use = (req: IncomingMessage, res: ServerResponse, next: () => void) =>
    void handler(req, res, next).catch((e: Error) => {
      if (!res.headersSent) send(res, 500, { error: e.message });
    });
  return {
    name: "ahpq-admin-bridge",
    configureServer(server) {
      server.middlewares.use(use);
    },
    configurePreviewServer(server) {
      server.middlewares.use(use);
    },
  };
}
