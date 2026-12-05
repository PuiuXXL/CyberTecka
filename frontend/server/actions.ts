// Actiunile de laborator permise din consola. Lista este inchisa: fiecare
// actiune are o tinta validata fata de `lab.json` si se traduce intr-o
// operatie administrativa existenta (socket-ul nodului sau al agentului) ori
// intr-o etapa fixa a `securityctl` / `scripts/lab-proc.sh`. Nu exista
// executie de comenzi arbitrare si nu se accepta cai de fisiere.

import { execFile } from "node:child_process";
import path from "node:path";
import { call, nodeCall, type Lab } from "./lab.ts";

export const DEVICE_ACTIONS = [
  "connect",
  "disconnect",
  "reconnect",
  "rekey",
  "snapshot",
  "restore",
  "resolve",
  "reintegrate",
  "tamper",
  "add_file",
  "inject_file",
  "usb_insert",
  "usb_eject",
  "repair",
  "usb",
  "url",
  "access",
  "arm_restore_fault",
  "restart_agent",
] as const;
export const NODE_ACTIONS = ["stop_node", "start_node"] as const;
/** Actiuni pe tot laboratorul, fara tinta: lista lor este fixa. */
export const LAB_ACTIONS = ["disconnect_all", "reset_all"] as const;

export type DeviceAction = (typeof DEVICE_ACTIONS)[number];
export type NodeAction = (typeof NODE_ACTIONS)[number];
export type LabWideAction = (typeof LAB_ACTIONS)[number];

/** Probele inerte din `securityctl` (`crates/securityctl/src/samples.rs`): lista inchisa. */
export const FILE_SAMPLES = ["report", "notes", "eicar", "invoice_script", "masqueraded_binary"] as const;
export type FileSample = (typeof FILE_SAMPLES)[number];
/** Stick-urile simulate din `securityctl` (`crates/securityctl/src/sticks.rs`): lista inchisa. */
export const STICKS = ["company_stick", "unknown_stick", "infected_stick", "badusb"] as const;
export type StickId = (typeof STICKS)[number];

export type LabAction =
  | { action: Exclude<DeviceAction, "usb" | "url" | "inject_file" | "usb_insert" | "usb_eject">; device: string }
  | { action: "inject_file"; device: string; sample: FileSample }
  | { action: "usb_insert" | "usb_eject"; device: string; stick: StickId }
  | { action: "usb"; device: string; fixture: "unknown" | "allowed" }
  | { action: "url"; device: string; url: string }
  | { action: NodeAction; node: string }
  // Un membru per actiune: altfel TypeScript nu restrange uniunea dupa `action`.
  | { action: "disconnect_all" }
  | { action: "reset_all" };

export const MAX_URL = 2048;
const USB_FIXTURES = ["unknown", "allowed"] as const;

const isOneOf = <T extends string>(list: readonly T[], v: unknown): v is T => typeof v === "string" && (list as readonly string[]).includes(v);

/** Valideaza corpul cererii. Orice camp necunoscut sau tinta din afara laboratorului este refuzata. */
export function parseAction(body: unknown, lab: Pick<Lab, "agents" | "nodes">): { ok: true; value: LabAction } | { ok: false; error: string } {
  if (typeof body !== "object" || body === null || Array.isArray(body)) return { ok: false, error: "body must be a JSON object" };
  const b = body as Record<string, unknown>;
  const allowed = new Set(["action", "device", "node", "fixture", "url", "sample", "stick"]);
  for (const k of Object.keys(b)) if (!allowed.has(k)) return { ok: false, error: `unknown field '${k}'` };

  if (isOneOf(LAB_ACTIONS, b.action)) {
    if (Object.keys(b).length !== 1) return { ok: false, error: "this action takes no target" };
    return { ok: true, value: { action: b.action } };
  }
  if (isOneOf(NODE_ACTIONS, b.action)) {
    if (!lab.nodes.some((n) => n.name === b.node)) return { ok: false, error: "unknown node" };
    if (b.device !== undefined || b.fixture !== undefined || b.url !== undefined || b.sample !== undefined || b.stick !== undefined)
      return { ok: false, error: "unexpected field for a node action" };
    return { ok: true, value: { action: b.action, node: b.node as string } };
  }
  if (!isOneOf(DEVICE_ACTIONS, b.action)) return { ok: false, error: "unknown action" };
  if (!lab.agents.some((a) => a.name === b.device)) return { ok: false, error: "unknown device" };
  if (b.node !== undefined) return { ok: false, error: "unexpected field for a device action" };
  const device = b.device as string;

  if (b.action === "inject_file") {
    if (!isOneOf(FILE_SAMPLES, b.sample)) return { ok: false, error: "unknown sample" };
    if (b.fixture !== undefined || b.url !== undefined) return { ok: false, error: "unexpected field for this action" };
    return { ok: true, value: { action: "inject_file", device, sample: b.sample } };
  }
  if (b.sample !== undefined) return { ok: false, error: "unexpected field 'sample'" };
  if (b.action === "usb_insert" || b.action === "usb_eject") {
    if (!isOneOf(STICKS, b.stick)) return { ok: false, error: "unknown stick" };
    if (b.fixture !== undefined || b.url !== undefined) return { ok: false, error: "unexpected field for this action" };
    return { ok: true, value: { action: b.action, device, stick: b.stick } };
  }
  if (b.stick !== undefined) return { ok: false, error: "unexpected field 'stick'" };
  if (b.action === "usb") {
    if (!isOneOf(USB_FIXTURES, b.fixture)) return { ok: false, error: "fixture must be 'unknown' or 'allowed'" };
    if (b.url !== undefined) return { ok: false, error: "unexpected field 'url'" };
    return { ok: true, value: { action: "usb", device, fixture: b.fixture } };
  }
  if (b.action === "url") {
    // Agentul normalizeaza si clasifica orice text (inclusiv `malformed`);
    // aici se limiteaza doar dimensiunea si caracterele de control.
    if (typeof b.url !== "string" || b.url.length === 0 || b.url.length > MAX_URL) return { ok: false, error: "url must be 1..2048 characters" };
    if (/[\u0000-\u001f\u007f]/.test(b.url)) return { ok: false, error: "url contains control characters" };
    if (b.fixture !== undefined) return { ok: false, error: "unexpected field 'fixture'" };
    return { ok: true, value: { action: "url", device, url: b.url } };
  }
  if (b.fixture !== undefined || b.url !== undefined) return { ok: false, error: "unexpected field for this action" };
  return { ok: true, value: { action: b.action, device } };
}

export interface ActionResult {
  ok: boolean;
  action: string;
  target: string;
  message: string;
  data?: unknown;
  at: string;
}

function run(file: string, args: string[], cwd: string, timeoutMs: number): Promise<{ code: number; stdout: string; stderr: string }> {
  return new Promise((resolve) => {
    // `execFile` nu foloseste shell; argumentele sunt o lista fixa, cu tinta deja validata.
    execFile(file, args, { cwd, timeout: timeoutMs, maxBuffer: 1024 * 1024, env: process.env }, (err, stdout, stderr) => {
      const code = err ? (typeof (err as NodeJS.ErrnoException).code === "number" ? ((err as unknown as { code: number }).code) : 1) : 0;
      resolve({ code, stdout: String(stdout), stderr: String(stderr) });
    });
  });
}

const lastLine = (s: string) => s.trim().split("\n").filter(Boolean).pop() ?? "";

async function securityctl(lab: Lab, args: string[], timeoutMs = 30_000): Promise<{ ok: boolean; message: string; data?: unknown }> {
  const bin = path.join(process.env.CARGO_TARGET_DIR ?? path.join(lab.backend, "target"), "debug", "securityctl");
  const r = await run(bin, args, lab.backend, timeoutMs);
  if (r.code !== 0) return { ok: false, message: lastLine(r.stderr).replace(/^error: /, "") || `securityctl exited with ${r.code}` };
  try {
    return { ok: true, message: "done", data: JSON.parse(lastLine(r.stdout)) };
  } catch {
    return { ok: true, message: lastLine(r.stdout) };
  }
}

async function labProc(lab: Lab, args: string[], timeoutMs = 120_000): Promise<{ ok: boolean; message: string }> {
  const r = await run("bash", [path.join(lab.backend, "scripts", "lab-proc.sh"), ...args], lab.backend, timeoutMs);
  const text = lastLine(r.code === 0 ? r.stdout : `${r.stdout}\n${r.stderr}`).replace(/^\[\d\d:\d\d:\d\d\] /, "");
  return { ok: r.code === 0, message: text || (r.code === 0 ? "done" : `lab-proc exited with ${r.code}`) };
}

const NODE_OPS: Partial<Record<DeviceAction, string>> = {
  reconnect: "reconnect",
  rekey: "rekey",
  snapshot: "request_snapshot",
  restore: "restore",
  resolve: "resolve_incidents",
  reintegrate: "reintegrate",
};

/** Executa o actiune deja validata. */
export async function runAction(lab: Lab, a: LabAction): Promise<ActionResult> {
  const at = new Date().toISOString();
  const target = "node" in a ? a.node : "device" in a ? a.device : "lab";
  const done = (r: { ok: boolean; message: string; data?: unknown }): ActionResult => ({ action: a.action, target, at, ...r });
  try {
    if (a.action === "disconnect_all") {
      // Fiecare agent primeste `disconnect` pe socket-ul lui local; unul oprit nu le blocheaza pe celelalte.
      const replies = await Promise.all(
        lab.agents.map(async (x) => {
          try {
            const r = await call(x.socket, { op: "disconnect" });
            return { agent: x.name, ok: r.result === "link", message: r.result === "link" ? "standby" : String(r.message ?? r.result) };
          } catch (e) {
            return { agent: x.name, ok: false, message: (e as Error).message };
          }
        }),
      );
      const failed = replies.filter((r) => !r.ok);
      return done({
        ok: failed.length === 0,
        message: failed.length ? failed.map((r) => `${r.agent}: ${r.message}`).join("; ") : `${replies.length} agents in standby`,
        data: replies,
      });
    }
    if (a.action === "reset_all") {
      // Etapa fixa: procesele lipsa pornesc, apoi `securityctl lab reset` (agenti in standby,
      // fisiere curate, cozi goale, incidente inchise, dispozitive `pending` pana la connect).
      return done(await labProc(lab, ["reset"], 180_000));
    }
    if ("node" in a) {
      if (a.action === "stop_node") return done(await securityctl(lab, ["lab", "stop-node", "--node", a.node]));
      return done(await labProc(lab, ["start-node", a.node]));
    }
    const nodeOp = NODE_OPS[a.action];
    if (nodeOp) {
      const { reply } = await nodeCall(lab, { op: nodeOp, device: a.device });
      const ok = reply.result === "done";
      return done({ ok, message: String(reply.message ?? reply.result), data: reply.command_id ? { command_id: reply.command_id } : undefined });
    }
    const agent = lab.agents.find((x) => x.name === a.device)!;
    switch (a.action) {
      case "connect":
      case "disconnect": {
        // Agentul decide nodul (primul din configuratia lui care raspunde) si ruleaza handshake-ul real.
        const reply = await call(agent.socket, { op: a.action });
        if (reply.result !== "link") return done({ ok: false, message: String(reply.message ?? reply.result) });
        return done({
          ok: true,
          message: a.action === "connect" ? "connecting: mTLS 1.3, allowlist, AHPQ handshake" : "session closed; agent in standby",
          data: { mode: reply.mode, node: reply.node ?? null },
        });
      }
      case "usb":
      case "url": {
        const req = a.action === "usb" ? { op: "usb_simulate", fixture: a.fixture } : { op: "url_check", url: a.url };
        const reply = await call(agent.socket, req);
        if (reply.result === "error") return done({ ok: false, message: String(reply.message) });
        const { result: _result, ...data } = reply;
        return done({ ok: true, message: `verdict ${String(reply.verdict)}`, data });
      }
      case "tamper":
        return done(await securityctl(lab, ["lab", "tamper", "--agent", a.device]));
      case "add_file":
        return done(await securityctl(lab, ["lab", "add-file", "--agent", a.device]));
      case "inject_file":
        return done(await securityctl(lab, ["lab", "inject-file", "--agent", a.device, "--sample", a.sample]));
      case "usb_insert":
      case "usb_eject":
        return done(await securityctl(lab, ["lab", a.action === "usb_insert" ? "usb-insert" : "usb-eject", "--agent", a.device, "--stick", a.stick]));
      case "repair":
        // Restaurare, sesiune noua, remediere, reintegrare: fiecare pas poate astepta agentul.
        return done(await securityctl(lab, ["lab", "repair", "--agent", a.device], 180_000));
      case "access":
        return done(await securityctl(lab, ["lab", "access", "--agent", a.device]));
      case "arm_restore_fault":
        return done(await labProc(lab, ["restart-agent", a.device, "--fault"]));
      case "restart_agent":
        return done(await labProc(lab, ["restart-agent", a.device]));
      default:
        return done({ ok: false, message: "unsupported action" });
    }
  } catch (e) {
    return done({ ok: false, message: (e as Error).message });
  }
}
