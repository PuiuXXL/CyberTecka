// Punte de dezvoltare, numai citire, intre consola si socket-urile de
// administrare ale Security Nodes (JSON pe o linie, Unix socket 0600 cu
// verificarea UID-ului: functioneaza doar pentru acelasi utilizator).
//
// Expune pe serverul Vite (127.0.0.1):
//   GET /api/live/status              -> {"op":"status"} catre fiecare nod
//   GET /api/live/commands?device=a1  -> {"op":"commands","device":"a1"}
// Nicio alta operatie de administrare nu este accesibila din browser.

import fs from "node:fs";
import net from "node:net";
import path from "node:path";
import type { IncomingMessage, ServerResponse } from "node:http";
import type { Plugin } from "vite";

interface NodeSocket {
  name: string;
  socket: string;
}

const CALL_TIMEOUT_MS = 2_000;
const MAX_RESPONSE = 4 * 1024 * 1024;
const DEVICE_RE = /^[A-Za-z0-9-]{1,64}$/;

function readJson(file: string): Record<string, unknown> | null {
  try {
    return JSON.parse(fs.readFileSync(file, "utf8")) as Record<string, unknown>;
  } catch {
    return null;
  }
}

/** Socket-urile din `backend/config/demo/lab.json` (sau `AHPQ_ADMIN_SOCKETS=nume=cale,...`). */
function nodeSockets(): NodeSocket[] {
  const env = process.env.AHPQ_ADMIN_SOCKETS;
  if (env) {
    return env
      .split(",")
      .map((p) => p.split("="))
      .filter((p) => p.length === 2)
      .map(([name, socket]) => ({ name: name.trim(), socket: path.resolve(socket.trim()) }));
  }
  const backend = path.resolve(process.env.AHPQ_BACKEND_DIR ?? path.join(process.cwd(), "../backend"));
  const lab = readJson(path.join(backend, "config/demo/lab.json"));
  const nodes = Array.isArray(lab?.nodes) ? (lab.nodes as string[]) : [];
  return nodes
    .map((cfg) => readJson(path.join(backend, cfg)))
    .filter((c): c is Record<string, unknown> => !!c && typeof c.name === "string" && typeof c.admin_socket === "string")
    .map((c) => ({ name: c.name as string, socket: path.resolve(backend, c.admin_socket as string) }));
}

function call(socketPath: string, request: object): Promise<Record<string, unknown>> {
  return new Promise((resolve, reject) => {
    const sock = net.createConnection({ path: socketPath });
    let buf = "";
    const fail = (e: Error) => {
      clearTimeout(timer);
      sock.destroy();
      reject(e);
    };
    const timer = setTimeout(() => fail(new Error("timeout")), CALL_TIMEOUT_MS);
    sock.setEncoding("utf8");
    sock.on("connect", () => sock.write(`${JSON.stringify(request)}\n`));
    sock.on("data", (chunk: string) => {
      buf += chunk;
      if (buf.length > MAX_RESPONSE) return fail(new Error("response too large"));
      const nl = buf.indexOf("\n");
      if (nl < 0) return;
      clearTimeout(timer);
      sock.end();
      try {
        resolve(JSON.parse(buf.slice(0, nl)) as Record<string, unknown>);
      } catch {
        reject(new Error("malformed response"));
      }
    });
    sock.on("error", (e: NodeJS.ErrnoException) => fail(new Error(e.code ?? "socket error")));
    sock.on("end", () => fail(new Error("closed without a response")));
  });
}

function send(res: ServerResponse, status: number, body: unknown): void {
  res.statusCode = status;
  res.setHeader("Content-Type", "application/json");
  res.setHeader("Cache-Control", "no-store");
  res.end(JSON.stringify(body));
}

async function status(sockets: NodeSocket[]) {
  const results = await Promise.all(
    sockets.map(async (n) => {
      try {
        return { name: n.name, reply: await call(n.socket, { op: "status" }) };
      } catch (e) {
        return { name: n.name, error: (e as Error).message };
      }
    }),
  );
  const devicesFrom = results.find((r) => r.reply?.result === "status")?.reply;
  const refused = results.find((r) => r.reply?.result === "refused")?.reply;
  return {
    at: new Date().toISOString(),
    nodes: results.map((r) => ({ name: r.name, reachable: !!r.reply, error: r.error })),
    devices: devicesFrom ? devicesFrom.devices : null,
    database: devicesFrom ? "online" : refused ? "offline" : "unknown",
    detail: refused?.message,
  };
}

async function commands(sockets: NodeSocket[], device: string) {
  for (const n of sockets) {
    try {
      const reply = await call(n.socket, { op: "commands", device });
      if (reply.result === "commands") return { commands: reply.commands };
      if (reply.result === "refused") return { commands: [], detail: reply.message };
    } catch {
      // incearca nodul urmator
    }
  }
  return { commands: [], detail: "no node reachable" };
}

export function adminBridge(): Plugin {
  const handler = async (req: IncomingMessage, res: ServerResponse, next: () => void) => {
    if (!req.url?.startsWith("/api/live/")) return next();
    if (req.method !== "GET") return send(res, 405, { error: "read-only bridge" });
    if (req.headers["sec-fetch-site"] === "cross-site") return send(res, 403, { error: "cross-site request" });
    const url = new URL(req.url, "http://127.0.0.1");
    const sockets = nodeSockets();
    if (sockets.length === 0) return send(res, 503, { error: "no node admin sockets configured" });
    if (url.pathname === "/api/live/status") return send(res, 200, await status(sockets));
    if (url.pathname === "/api/live/commands") {
      const device = url.searchParams.get("device") ?? "";
      if (!DEVICE_RE.test(device)) return send(res, 400, { error: "invalid device" });
      return send(res, 200, await commands(sockets, device));
    }
    return send(res, 404, { error: "not found" });
  };
  return {
    name: "ahpq-admin-bridge",
    configureServer(server) {
      server.middlewares.use((req, res, next) => void handler(req, res, next));
    },
    configurePreviewServer(server) {
      server.middlewares.use((req, res, next) => void handler(req, res, next));
    },
  };
}
