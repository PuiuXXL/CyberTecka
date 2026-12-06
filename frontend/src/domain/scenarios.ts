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
  | "inject_file"
  | "usb_insert"
  | "usb_eject"
  | "repair"
  | "usb"
  | "url"
  | "access"
  | "arm_restore_fault"
  | "restart_agent";

export type NodeActionId = "stop_node" | "start_node";
export type LabActionId = "disconnect_all" | "reset_all";

export type FileSampleId = "report" | "notes" | "eicar" | "invoice_script" | "masqueraded_binary";

export interface FileSampleInfo {
  id: FileSampleId;
  label: string;
  path: string;
  /** Ce ar trebui sa decida analiza agentului. */
  expected: "clean" | "suspicious" | "malicious";
  /** Ce contine proba si ce ar trebui sa prinda analiza. */
  about: string;
}

/** Probele inerte din `securityctl` (`samples.rs`); aceleasi id-uri ca in punte. */
export const FILE_SAMPLES: FileSampleInfo[] = [
  {
    id: "report",
    label: "Quarterly report",
    path: "data/q4-report.csv",
    expected: "clean",
    about: "A plain CSV export in the data folder. Every check should pass: the device stays trusted.",
  },
  {
    id: "notes",
    label: "Meeting notes",
    path: "data/meeting-notes.txt",
    expected: "clean",
    about: "A short text file in the data folder. Every check should pass: the device stays trusted.",
  },
  {
    id: "eicar",
    label: "EICAR test file",
    path: "data/eicar-test.txt",
    expected: "malicious",
    about: "The industry-standard, harmless anti-malware test file. Its hash is on the local reputation list and a YARA rule matches it.",
  },
  {
    id: "invoice_script",
    label: "Disguised script",
    path: "data/invoice-2026.pdf.sh",
    expected: "malicious",
    about: "A shell script named like a PDF, with a download-and-execute line and a reverse shell to a .invalid host. Inert text, never executed.",
  },
  {
    id: "masqueraded_binary",
    label: "Masqueraded binary",
    path: "data/records-backup.csv",
    expected: "suspicious",
    about: "An ELF header with a UPX marker saved as .csv. The signature and packing checks mark it suspicious. The agent isolates it preventively; the verdict stays suspicious.",
  },
];

export type StickId = "company_stick" | "unknown_stick" | "infected_stick" | "badusb";

export interface StickInfo {
  id: StickId;
  label: string;
  expected: "clean" | "suspicious" | "malicious";
  about: string;
}

/** Stick-urile simulate din `securityctl` (`sticks.rs`); aceleasi id-uri ca in punte. */
export const STICKS: StickInfo[] = [
  {
    id: "company_stick",
    label: "Company stick",
    expected: "clean",
    about: "An allowlisted storage stick (1209:0001) with a few documents. Every check should pass.",
  },
  {
    id: "unknown_stick",
    label: "Unknown stick",
    expected: "suspicious",
    about: "A storage stick that is not on the allowlist (1209:0002). Its files are clean, but an unknown device is suspicious until someone reviews it.",
  },
  {
    id: "infected_stick",
    label: "Infected stick",
    expected: "malicious",
    about: "Clones the allowlisted identifiers (1209:0001) but carries autorun.inf, a disguised launcher, a dropper script, EICAR and a hidden persistence script. All inert.",
  },
  {
    id: "badusb",
    label: "BadUSB stick",
    expected: "malicious",
    about: "Declares a keyboard next to its storage: it could type commands by itself (keystroke injection). Its only file is a harmless README.",
  },
];

export type ActionRequest =
  | { action: Exclude<DeviceActionId, "usb" | "url" | "inject_file" | "usb_insert" | "usb_eject">; device: string }
  | { action: "inject_file"; device: string; sample: FileSampleId }
  | { action: "usb_insert" | "usb_eject"; device: string; stick: StickId }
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
  reset_all: {
    label: "Reset lab",
    does: "Brings every endpoint back to its starting point: sessions closed, clean demo files, local queues emptied, incidents closed, pending commands expired. Each device is pending until its next Connect, when the node checks the approved baseline again and marks it trusted.",
    cli: "./scripts/lab-proc.sh reset",
    group: "process",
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
  inject_file: {
    label: "Drop a file",
    does: "Writes one inert lab sample into this agent's demo directory. The agent analyses it (OWASP checks, hash reputation, YARA rules) and the node decides from the verdict.",
    cli: "securityctl lab inject-file --agent {t} --sample <id>",
    group: "inject",
  },
  usb_insert: {
    label: "Insert a stick",
    does: "Simulates plugging in a USB stick: the agent reads its descriptor and mounted files without running anything, updates its hardware inventory tree and analyses the device and every file.",
    cli: "securityctl lab usb-insert --agent {t} --stick <id>",
    group: "inject",
  },
  usb_eject: {
    label: "Eject",
    does: "Removes the simulated stick: the agent drops it from its hardware inventory and the inventory root changes back.",
    cli: "securityctl lab usb-eject --agent {t} --stick <id>",
    group: "respond",
  },
  repair: {
    label: "Repair problem",
    does: "Runs the whole response in order: ejects flagged sticks, restores the last approved baseline if needed, opens a fresh mutual TLS + AHPQ session, marks the incident remediated and asks the node to reintegrate. The node checks every step and can refuse; the repair stops there and says why.",
    cli: "securityctl lab repair --agent {t}",
    group: "respond",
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
