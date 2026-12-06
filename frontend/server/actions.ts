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
  "behavior",
  "usb_insert",
  "usb_eject",
  "usb_trust",
  "usb_unlock",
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
/**
 * Probele comportamentale (EDR-lite) din `securityctl` (`crates/securityctl/src/behavior.rs`):
 * lista inchisa. Fiecare ruleaza ca proces copil separat, numai in directorul de laborator al agentului.
 */
export const BEHAVIOR_SAMPLES = ["ransomware", "dropper", "doc_macro", "persistence", "c2_beacon", "beaconing"] as const;
export type BehaviorSample = (typeof BEHAVIOR_SAMPLES)[number];
/** Stick-urile simulate din `securityctl` (`crates/securityctl/src/sticks.rs`): lista inchisa. */
export const STICKS = ["company_stick", "unknown_stick", "partner_stick", "infected_stick", "badusb"] as const;
export type StickId = (typeof STICKS)[number];
/**
 * Continutul unui dispozitiv cunoscut la reconectare (`sticks::Content`). Prezenta lui
 * face din `usb_insert` o reconectare: `securityctl` verifica atunci ca stick-ul este in
 * stocul de incredere al agentului si refuza altfel.
 */
export const USB_CONTENTS = ["same", "changed", "infected"] as const;
export type UsbContent = (typeof USB_CONTENTS)[number];

export type LabAction =
  | { action: Exclude<DeviceAction, "usb" | "url" | "inject_file" | "behavior" | "usb_insert" | "usb_eject" | "usb_trust">; device: string }
  | { action: "inject_file"; device: string; sample: FileSample }
  | { action: "behavior"; device: string; sample: BehaviorSample }
  | { action: "usb_insert"; device: string; stick: StickId; content?: UsbContent }
  | { action: "usb_eject" | "usb_trust"; device: string; stick: StickId }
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
  const allowed = new Set(["action", "device", "node", "fixture", "url", "sample", "stick", "content"]);
  for (const k of Object.keys(b)) if (!allowed.has(k)) return { ok: false, error: `unknown field '${k}'` };

  if (isOneOf(LAB_ACTIONS, b.action)) {
    if (Object.keys(b).length !== 1) return { ok: false, error: "this action takes no target" };
    return { ok: true, value: { action: b.action } };
  }
  if (isOneOf(NODE_ACTIONS, b.action)) {
    if (!lab.nodes.some((n) => n.name === b.node)) return { ok: false, error: "unknown node" };
    if (b.device !== undefined || b.fixture !== undefined || b.url !== undefined || b.sample !== undefined || b.stick !== undefined || b.content !== undefined)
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
  if (b.action === "behavior") {
    if (!isOneOf(BEHAVIOR_SAMPLES, b.sample)) return { ok: false, error: "unknown behavior sample" };
    if (b.fixture !== undefined || b.url !== undefined || b.stick !== undefined || b.content !== undefined)
      return { ok: false, error: "unexpected field for this action" };
    return { ok: true, value: { action: "behavior", device, sample: b.sample } };
  }
  if (b.sample !== undefined) return { ok: false, error: "unexpected field 'sample'" };
  if (b.action === "usb_insert" || b.action === "usb_eject" || b.action === "usb_trust") {
    if (!isOneOf(STICKS, b.stick)) return { ok: false, error: "unknown stick" };
    if (b.fixture !== undefined || b.url !== undefined) return { ok: false, error: "unexpected field for this action" };
    if (b.content !== undefined) {
      if (b.action !== "usb_insert") return { ok: false, error: "unexpected field 'content'" };
      if (!isOneOf(USB_CONTENTS, b.content)) return { ok: false, error: "content must be 'same', 'changed' or 'infected'" };
      return { ok: true, value: { action: "usb_insert", device, stick: b.stick, content: b.content } };
    }
    return { ok: true, value: { action: b.action, device, stick: b.stick } };
  }
  if (b.stick !== undefined) return { ok: false, error: "unexpected field 'stick'" };
  if (b.content !== undefined) return { ok: false, error: "unexpected field 'content'" };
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

type StepResult = { ok: boolean; message: string; data?: unknown };

/** Raspunsul `securityctl lab usb-insert|usb-reconnect`, intr-o fraza pentru consola. */
export function usbMessage(device: string, data: unknown): string | undefined {
  const d = data as { label?: string; result?: { verdict?: string | null; outcome?: string; known?: boolean; fast_path?: boolean } } | undefined;
  const r = d?.result;
  if (!r?.outcome) return undefined;
  const label = d?.label ?? "Stick";
  if (r.outcome === "refused") return `${label} refused: USB is blocked on ${device}; the device was only identified, never mounted or read`;
  if (r.outcome === "ejected") return `${label} is malicious: ejected automatically and USB blocked on ${device} until the incident is repaired`;
  const who = r.known ? "known device" : "new device";
  const how = r.fast_path ? "same content as the verified copy, files not analysed again" : "every file analysed";
  return `${label}: ${r.verdict ?? "not analysed"} · ${who} · ${how}${!r.known && r.verdict === "clean" ? " · not trusted yet" : ""}`;
}

/** Raspunsul `securityctl lab behavior`, intr-o fraza pentru consola. */
export function behaviorMessage(data: unknown): string | undefined {
  const d = data as
    | {
        sample?: string;
        pid?: number;
        process?: string;
        exit?: number | null;
        signal?: number | null;
        killed_by_agent?: boolean;
        result?: {
          // Proba terminata: lista fisierelor criptate si nota.
          encrypted?: unknown[];
          note?: string | null;
          // Proba oprita de agent (SIGKILL): numai randurile de progres scrise pana atunci.
          progress?: unknown[];
          stopped?: string;
          beacon?: { destination?: string; outcome?: string } | null;
        } | null;
      }
    | undefined;
  if (!d?.sample || typeof d.pid !== "number") return undefined;
  const head = `${d.sample} sample ran as process ${d.pid} (${d.process ?? "lab sample"})`;
  const end = d.killed_by_agent
    ? "killed by the agent (SIGKILL) while it ran"
    : typeof d.signal === "number"
      ? `ended by signal ${d.signal}`
      : `exit ${d.exit ?? "?"}`;
  if (d.sample === "ransomware") {
    const files = (n: number) => `${n} file${n === 1 ? "" : "s"}`;
    if (Array.isArray(d.result?.encrypted)) {
      const note = d.result.note ? `, ${d.result.note} written` : "";
      return `${head}: ${files(d.result.encrypted.length)} encrypted${note}; ${end}. The agent judges the burst.`;
    }
    // Oprita la jumatate: securityctl intoarce numai progresul (`{ progress, stopped }`).
    const done = Array.isArray(d.result?.progress)
      ? d.result.progress.filter((p) => !!p && typeof p === "object" && "encrypted" in p).length
      : 0;
    if (d.killed_by_agent) return `${head}: killed by the agent (SIGKILL) after ${files(done)} encrypted, before the ransom note. The agent judges the burst.`;
    return `${head}: ${files(done)} encrypted; ${end}. The agent judges the burst.`;
  }
  const beacon = d.result?.beacon;
  if ((d.sample === "c2_beacon" || d.sample === "beaconing") && beacon?.destination) {
    // Probele de retea: proba iese dupa ce porneste beacon-ul; rezultatul lui spune ce a facut agentul.
    return `${head}: beacon to ${beacon.destination} (loopback, inert) ${beacon.outcome ?? "started"}. The agent judges the connections.`;
  }
  return `${head}; ${end}. The agent judges what the process does.`;
}

/** Operatiile folosite de `repair`, injectate pentru teste. */
export interface RepairIo {
  /** Socket-ul local al agentului raspunde la `status`. */
  agentUp: (timeoutMs: number) => Promise<boolean>;
  /** Etapa fixa `lab-proc.sh restart-agent`. */
  restartAgent: () => Promise<StepResult>;
  /** `securityctl lab repair`. */
  repair: () => Promise<StepResult>;
  sleep: (ms: number) => Promise<void>;
}

export const AGENT_READY_MS = 20_000;
const AGENT_POLL_MS = 500;

/**
 * Repair problem: `lab repair` vorbeste cu socket-ul local al agentului (conectare,
 * stick-uri, radacina curenta). Un agent care nu raspunde (oprit, de exemplu in
 * mijlocul unei restaurari) este repornit intai; restaurarea se reia din jurnalul
 * lui, iar repararea continua cu ceilalti pasi. Nodul poate refuza oricare pas.
 */
export async function repairDevice(io: RepairIo, readyMs = AGENT_READY_MS): Promise<StepResult> {
  if (await io.agentUp(4_000)) return io.repair();
  const restarted = await io.restartAgent();
  if (!restarted.ok) return { ok: false, message: `agent restart failed: ${restarted.message}` };
  let up = false;
  for (let waited = 0; !up && waited < readyMs; waited += AGENT_POLL_MS) {
    await io.sleep(AGENT_POLL_MS);
    up = await io.agentUp(1_500);
  }
  if (!up) return { ok: false, message: `agent restarted but its local socket did not answer within ${readyMs / 1000} s` };
  const r = await io.repair();
  return { ...r, message: `agent was not running and was restarted first; ${r.message}` };
}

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
      case "behavior": {
        // Proba ruleaza ca proces separat, pornit de `securityctl`, numai in directorul agentului.
        const r = await securityctl(lab, ["lab", "behavior", "--agent", a.device, "--sample", a.sample], 60_000);
        return done({ ...r, message: (r.ok && behaviorMessage(r.data)) || r.message });
      }
      case "usb_insert": {
        // Fara `content`: un dispozitiv nou. Cu `content`: un dispozitiv cunoscut (verificat de `securityctl`).
        const args = a.content
          ? ["lab", "usb-reconnect", "--agent", a.device, "--stick", a.stick, "--content", a.content]
          : ["lab", "usb-insert", "--agent", a.device, "--stick", a.stick];
        const r = await securityctl(lab, args);
        return done({ ...r, message: (r.ok && usbMessage(a.device, r.data)) || r.message });
      }
      case "usb_eject":
        return done(await securityctl(lab, ["lab", "usb-eject", "--agent", a.device, "--stick", a.stick]));
      case "usb_trust":
      case "usb_unlock": {
        // Decizii ale nodului (auditate in PostgreSQL), livrate agentului prin AHPQ; nodul poate refuza.
        const args = a.action === "usb_trust" ? ["lab", "usb-trust", "--agent", a.device, "--stick", a.stick] : ["lab", "usb-unlock", "--agent", a.device];
        const r = await securityctl(lab, args, 60_000);
        const message = (r.data as { message?: string } | undefined)?.message;
        return done({ ...r, message: message ?? r.message });
      }
      case "repair":
        return done(
          await repairDevice({
            agentUp: (ms) => call(agent.socket, { op: "status" }, ms).then((r) => r.result === "status", () => false),
            restartAgent: () => labProc(lab, ["restart-agent", a.device]),
            // Restaurare, sesiune noua, remediere, reintegrare: fiecare pas poate astepta agentul.
            repair: () => securityctl(lab, ["lab", "repair", "--agent", a.device], 180_000),
            sleep: (ms) => new Promise((resolve) => setTimeout(resolve, ms)),
          }),
        );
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
