// Topologia laboratorului, citita din `backend/config/demo/lab.json`, si
// clientul socket-urilor Unix (JSON pe o linie; 0600, acelasi utilizator OS).
// Singurele tinte posibile sunt nodurile si agentii din aceste configuratii.

import fs from "node:fs";
import net from "node:net";
import path from "node:path";

export interface LabNode {
  name: string;
  listen: string;
  socket: string;
}

export interface LabAgent {
  name: string;
  socket: string;
}

export interface Lab {
  backend: string;
  nodes: LabNode[];
  agents: LabAgent[];
  resource: { name: string; listen: string } | null;
}

const CALL_TIMEOUT_MS = 4_000;
const MAX_RESPONSE = 4 * 1024 * 1024;

function readJson(file: string): Record<string, unknown> | null {
  try {
    return JSON.parse(fs.readFileSync(file, "utf8")) as Record<string, unknown>;
  } catch {
    return null;
  }
}

const str = (v: unknown): string | undefined => (typeof v === "string" ? v : undefined);

export function backendDir(): string {
  return path.resolve(process.env.AHPQ_BACKEND_DIR ?? path.join(process.cwd(), "../backend"));
}

/** Incarca laboratorul; listele sunt goale daca fisierele lipsesc. */
export function loadLab(backend = backendDir()): Lab {
  const lab = readJson(path.join(backend, "config/demo/lab.json"));
  const files = (key: string) => (Array.isArray(lab?.[key]) ? (lab[key] as unknown[]).filter((x) => typeof x === "string") : []) as string[];
  const nodes: LabNode[] = [];
  for (const f of files("nodes")) {
    const c = readJson(path.join(backend, f));
    const name = str(c?.name);
    const socket = str(c?.admin_socket);
    if (name && socket) nodes.push({ name, listen: str(c?.listen) ?? "", socket: path.resolve(backend, socket) });
  }
  const agents: LabAgent[] = [];
  for (const f of files("agents")) {
    const c = readJson(path.join(backend, f));
    const name = str(c?.name);
    const state = str(c?.state_dir);
    // `AgentConfig::local_socket`: `<state_dir>/agent.sock`.
    if (name && state) agents.push({ name, socket: path.resolve(backend, state, "agent.sock") });
  }
  const r = str(lab?.resource) ? readJson(path.join(backend, str(lab?.resource)!)) : null;
  const resource = str(r?.name) ? { name: str(r?.name)!, listen: str(r?.listen) ?? "" } : null;
  return { backend, nodes, agents, resource };
}

/** O cerere, un raspuns. */
export function call(socketPath: string, request: object, timeoutMs = CALL_TIMEOUT_MS): Promise<Record<string, unknown>> {
  return new Promise((resolve, reject) => {
    const sock = net.createConnection({ path: socketPath });
    let buf = "";
    let settled = false;
    const finish = (err: Error | null, value?: Record<string, unknown>) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      sock.destroy();
      if (err) reject(err);
      else resolve(value!);
    };
    const timer = setTimeout(() => finish(new Error("timeout")), timeoutMs);
    sock.setEncoding("utf8");
    sock.on("connect", () => sock.write(`${JSON.stringify(request)}\n`));
    sock.on("data", (chunk: string) => {
      buf += chunk;
      if (buf.length > MAX_RESPONSE) return finish(new Error("response too large"));
      const nl = buf.indexOf("\n");
      if (nl < 0) return;
      try {
        finish(null, JSON.parse(buf.slice(0, nl)) as Record<string, unknown>);
      } catch {
        finish(new Error("malformed response"));
      }
    });
    sock.on("error", (e: NodeJS.ErrnoException) => finish(new Error(e.code ?? "socket error")));
    sock.on("end", () => finish(new Error("closed without a response")));
  });
}

/** Primul nod care raspunde (ambele vad aceeasi baza de date). */
export async function nodeCall(lab: Lab, request: object, timeoutMs?: number): Promise<{ node: string; reply: Record<string, unknown> }> {
  let last = "no node configured";
  for (const n of lab.nodes) {
    try {
      return { node: n.name, reply: await call(n.socket, request, timeoutMs) };
    } catch (e) {
      last = `${n.name}: ${(e as Error).message}`;
    }
  }
  throw new Error(`no Security Node answered (${last})`);
}
