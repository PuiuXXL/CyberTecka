// Catalogul actiunilor de laborator pe care consola le poate cere puntii
// (`server/actions.ts`). Fiecare este o singura etapa reala: nu exista
// scenarii care se deruleaza singure si nimic nu aproba reintegrarea automat.

export type DeviceActionId =
  | "connect"
  | "disconnect"
  | "reconnect"
  | "rekey"
  | "snapshot"
  | "restore"
  | "resolve"
  | "reintegrate"
  | "tamper"
  | "add_file"
  | "usb"
  | "url"
  | "access"
  | "arm_restore_fault"
  | "restart_agent";

export type NodeActionId = "stop_node" | "start_node";
export type LabActionId = "disconnect_all";

export type ActionRequest =
  | { action: Exclude<DeviceActionId, "usb" | "url">; device: string }
  | { action: "usb"; device: string; fixture: "unknown" | "allowed" }
  | { action: "url"; device: string; url: string }
  | { action: NodeActionId; node: string }
  | { action: LabActionId };

/** Tinta afisata a unei cereri: dispozitivul, nodul sau laboratorul intreg. */
export const requestTarget = (r: ActionRequest) => ("node" in r ? r.node : "device" in r ? r.device : "lab");

export interface ActionResult {
  ok: boolean;
  action: string;
  target: string;
  message: string;
  data?: unknown;
  at: string;
}

export interface ActionInfo {
  label: string;
  /** Ce face cu adevarat, in laborator. */
  does: string;
  /** Operatia echivalenta din linia de comanda. */
  cli: string;
  group: "channel" | "inject" | "respond" | "process";
}

export const ACTIONS: Record<DeviceActionId | NodeActionId | LabActionId, ActionInfo> = {
  connect: {
    label: "Connect",
    does: "The agent opens mutual TLS 1.3 to the first Security Node that answers; the node checks its allowlist, then the six-message AHPQ handshake runs.",
    cli: "securityctl lab connect --agent {t}",
    group: "channel",
  },
  disconnect: {
    label: "Disconnect",
    does: "The agent closes its session with an AHPQ CLOSE and stays in standby. Monitoring continues; events wait in its local queue.",
    cli: "securityctl lab disconnect --agent {t}",
    group: "channel",
  },
  disconnect_all: {
    label: "Disconnect all",
    does: "Every agent closes its session and stays in standby, ready for a new connection.",
    cli: "securityctl lab disconnect --agent all",
    group: "channel",
  },
  reconnect: {
    label: "Start a fresh session",
    does: "The node asks the agent to close the session and open a new mTLS connection with a new AHPQ handshake.",
    cli: "securityctl admin reconnect --device {t}",
    group: "channel",
  },
  rekey: {
    label: "Request Full Hybrid Rekey",
    does: "The node asks; the agent (Alice) initiates the six-message rekey on the existing connection.",
    cli: "securityctl admin rekey --device {t}",
    group: "channel",
  },
  access: {
    label: "Probe protected resource",
    does: "GET /protected over mTLS with this device's certificate. The resource decides from PostgreSQL on every request.",
    cli: "securityctl access --agent {t}",
    group: "channel",
  },
  tamper: {
    label: "Tamper with a file",
    does: "Appends one harmless line to config/app.conf in this agent's demo directory.",
    cli: "securityctl lab tamper --agent {t}",
    group: "inject",
  },
  add_file: {
    label: "Add an unexpected file",
    does: "Creates the inert file dropper.sh in this agent's demo directory.",
    cli: "securityctl lab add-file --agent {t}",
    group: "inject",
  },
  usb: {
    label: "Submit USB fixture",
    does: "Feeds a recorded udev event through the agent's normal USB parsing and allowlist.",
    cli: "securityctl demo usb --agent {t} --fixture unknown|allowed",
    group: "inject",
  },
  url: {
    label: "Submit URL for checking",
    does: "The agent classifies the URL against its local list. No DNS lookup, no download, no browser.",
    cli: "securityctl demo url-check --agent {t} --url URL",
    group: "inject",
  },
  snapshot: {
    label: "Request snapshot",
    does: "The agent uploads a snapshot of its demo directory; the node recomputes and verifies the Merkle root.",
    cli: "securityctl admin snapshot --device {t}",
    group: "respond",
  },
  restore: {
    label: "Request restore",
    does: "Restores the last approved baseline. The device stays blocked afterwards.",
    cli: "securityctl admin restore --device {t}",
    group: "respond",
  },
  resolve: {
    label: "Mark incidents remediated",
    does: "Records that an administrator remediated the open incidents.",
    cli: "securityctl admin resolve --device {t}",
    group: "respond",
  },
  reintegrate: {
    label: "Approve reintegration",
    does: "The node checks every precondition and only then returns the device to trusted.",
    cli: "securityctl admin reintegrate --device {t}",
    group: "respond",
  },
  arm_restore_fault: {
    label: "Arm crash during restore",
    does: "Restarts this agent with AHPQ_FAULT_INJECT=restore-after-first-file: it stops abruptly after the first restored file.",
    cli: "scripts/lab-proc.sh restart-agent {t} --fault",
    group: "process",
  },
  restart_agent: {
    label: "Restart agent",
    does: "Restarts the agent process normally. An interrupted restore resumes from the agent's local journal.",
    cli: "scripts/lab-proc.sh restart-agent {t}",
    group: "process",
  },
  stop_node: {
    label: "Stop node (SIGKILL)",
    does: "Kills this lab's Security Node process to simulate a crash. Its leases expire in PostgreSQL after 15 s.",
    cli: "securityctl lab stop-node --node {t}",
    group: "process",
  },
  start_node: {
    label: "Start node",
    does: "Starts the Security Node process again. It does not take sessions back from the current owner.",
    cli: "scripts/lab-proc.sh start-node {t}",
    group: "process",
  },
};

export const URL_PRESETS = [
  { label: "Blocklisted", url: "https://login-demo.invalid/session" },
  { label: "Allowlisted", url: "https://example.com/docs" },
  { label: "Unknown", url: "https://unlisted.example.org/" },
] as const;
