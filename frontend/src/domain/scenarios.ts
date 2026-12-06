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
  | "behavior"
  | "usb_insert"
  | "usb_eject"
  | "usb_trust"
  | "usb_unlock"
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

export type BehaviorSampleId = "ransomware" | "dropper" | "doc_macro" | "persistence" | "c2_beacon" | "beaconing";

export interface BehaviorSampleInfo {
  id: BehaviorSampleId;
  label: string;
  mitre: string;
  expected: "suspicious" | "malicious";
  about: string;
  /** Proba de retea (faza 3): numai loopback, fara trafic in afara masinii. */
  network?: boolean;
}

/** Probele comportamentale (EDR-lite) din `securityctl` (`behavior.rs`); aceleasi id-uri ca in punte. */
export const BEHAVIOR_SAMPLES: BehaviorSampleInfo[] = [
  {
    id: "ransomware",
    label: "Ransomware",
    mitre: "T1486",
    expected: "malicious",
    about:
      "Runs as a separate process inside this endpoint's lab folder only, slowly (one file at a time). It writes AES-256 encrypted copies of the monitored files as .locked (random key, thrown away), deletes the originals and leaves a ransom note with a .invalid contact. No network, nothing executable, nothing outside the folder. The agent's ransomware rule (T1486) should see the burst, attribute it to the process that holds the folder open and kill it before it finishes; Repair problem restores the approved baseline.",
  },
  {
    id: "dropper",
    label: "Dropper",
    mitre: "T1204.002",
    expected: "malicious",
    about:
      "A separate process writes a harmless shell script into the monitored folder and runs it with /bin/sh; the script only sleeps. The agent sees a process executing a file that arrived seconds ago in a writable data folder (exec_from_writable, T1204.002), kills it (SIGKILL) and reports. Nothing is downloaded, no network, nothing outside the lab folder.",
  },
  {
    id: "doc_macro",
    label: "Document macro",
    mitre: "T1059.004",
    expected: "malicious",
    about:
      "A process named invoice-viewer (a stand-in for a document viewer) starts a shell, sh -c 'sleep …', as a macro would. The agent sees a document viewer spawning a shell (shell_from_document, T1059.004) and kills the shell subtree. The viewer keeps running, flagged as the parent; Repair problem asks the node to stop it. Nothing else runs.",
  },
  {
    id: "persistence",
    label: "Persistence",
    mitre: "T1547.013",
    expected: "suspicious",
    about:
      "Writes inert text entries to this endpoint's lab home (.demo/agents/<agent>/home, never your real home): a .bashrc line, an autostart .desktop file, a systemd user unit and a crontab line, each running /bin/true. Nothing is installed or enabled. Installers write these too, so the verdict is suspicious: no kill. Repair problem has the node stop the writer and move the entries to the agent's quarantine vault.",
  },
  {
    id: "c2_beacon",
    label: "C2 beacon",
    mitre: "T1071.001",
    expected: "malicious",
    network: true,
    about:
      "Starts a stand-in C2 server on 127.0.0.66:47444 (loopback only, listed in the lab threat-intel file) and a beacon process that connects every second with a fixed harmless HTTP POST (Host c2.lab.invalid, never resolved). Nothing leaves this machine. The agent sees the connection to a known C2 address (c2_connection, T1071.001 + T1571 non-standard port), kills the beacon and isolates the host: only the Security Nodes stay reachable. Everything exits by itself within 30 s.",
  },
  {
    id: "beaconing",
    label: "Beaconing",
    mitre: "T1071",
    expected: "suspicious",
    network: true,
    about:
      "Same shape against 127.0.0.67:47445, an address that is not in the threat-intel list: a beacon checks in every second. After four connections with low jitter the agent reports beaconing (T1071), suspicious: no kill, no isolation; Repair problem has the node stop it. Loopback only, exits by itself within 30 s.",
  },
];

export type StickId = "company_stick" | "unknown_stick" | "partner_stick" | "infected_stick" | "badusb";

/** Continutul unui dispozitiv cunoscut la reconectare (`sticks::Content`). */
export type UsbContent = "same" | "changed" | "infected";

export interface StickInfo {
  id: StickId;
  label: string;
  /** Verdictul asteptat ca dispozitiv nou, cu continutul de la livrare. */
  expected: "clean" | "suspicious" | "malicious";
  about: string;
}

/** Stick-urile simulate din `securityctl` (`sticks.rs`); aceleasi id-uri ca in punte. */
export const STICKS: StickInfo[] = [
  {
    id: "company_stick",
    label: "Company stick",
    expected: "clean",
    about: "A managed storage stick (1209:0001, serial CTK-0001-A1) declared in the endpoint's configuration, with a few documents. It starts as a known device.",
  },
  {
    id: "unknown_stick",
    label: "Unknown stick",
    expected: "clean",
    about: "A stick never seen on this endpoint (1209:0002) with a list of holiday photos. Clean: no incident, and you can add it as a known device.",
  },
  {
    id: "partner_stick",
    label: "Partner stick",
    expected: "clean",
    about: "A partner's drive (1209:0003) with a contract summary and a contacts list. Clean: no incident, and you can add it as a known device.",
  },
  {
    id: "infected_stick",
    label: "Infected stick",
    expected: "malicious",
    about: "Clones the company stick's model (1209:0001) with another serial and carries autorun.inf, a disguised launcher, a dropper script, EICAR and a hidden persistence script. All inert. The agent ejects it and blocks USB.",
  },
  {
    id: "badusb",
    label: "BadUSB stick",
    expected: "malicious",
    about: "Declares a keyboard next to its storage: it could type commands by itself (keystroke injection). Its only file is a harmless README. The agent ejects it and blocks USB.",
  },
];

/** Cum se reconecteaza un dispozitiv cunoscut. */
export const USB_CONTENTS: { value: UsbContent; label: string; about: string }[] = [
  { value: "same", label: "As last seen", about: "Same files as when it was last verified: the agent recomputes the content tree, finds the same root and does not analyse the files again." },
  { value: "changed", label: "Changed elsewhere", about: "Someone added a clean document on another computer: the content root differs, so every file is analysed again, as for a new device." },
  { value: "infected", label: "Infected elsewhere", about: "The infected stick's payload was copied onto it on another computer: same trusted identity, malicious content. It is treated as malicious: ejected, USB blocked." },
];

export type ActionRequest =
  | { action: Exclude<DeviceActionId, "usb" | "url" | "inject_file" | "behavior" | "usb_insert" | "usb_eject" | "usb_trust">; device: string }
  | { action: "inject_file"; device: string; sample: FileSampleId }
  | { action: "behavior"; device: string; sample: BehaviorSampleId }
  // Cu `content`: reconectarea unui dispozitiv cunoscut (`securityctl lab usb-reconnect`).
  | { action: "usb_insert"; device: string; stick: StickId; content?: UsbContent }
  | { action: "usb_eject" | "usb_trust"; device: string; stick: StickId }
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
  behavior: {
    label: "Run a behavior sample",
    does: "Starts one inert lab sample as a separate process, marked with this endpoint's name and running inside its lab folder only. The agent's behavior rules (EDR-lite, MITRE ATT&CK-mapped) judge what it does; the node decides from the verdict.",
    cli: "securityctl lab behavior --agent {t} --sample <id>",
    group: "inject",
  },
  usb_insert: {
    label: "Insert a stick",
    does: "Simulates plugging in a USB stick: the agent reads its descriptor and mounted files without running anything, builds the content Merkle tree, updates its hardware inventory tree and analyses the device and every file. A malicious stick is ejected at once and USB is blocked; while USB is blocked, a stick is only identified and refused.",
    cli: "securityctl lab usb-insert --agent {t} --stick <id>",
    group: "inject",
  },
  usb_eject: {
    label: "Eject",
    does: "Removes the simulated stick: the agent drops it from its hardware inventory and the inventory root changes back.",
    cli: "securityctl lab usb-eject --agent {t} --stick <id>",
    group: "respond",
  },
  usb_trust: {
    label: "Add device",
    does: "An administrator decision on the node: the stick's identity (vendor, product, serial) and its content root, taken from the agent's clean analysis already recorded by the node, become a known device of this endpoint. Audited in PostgreSQL and sent to the agent over AHPQ. The node refuses a device that was not analysed clean.",
    cli: "securityctl lab usb-trust --agent {t} --stick <id>",
    group: "respond",
  },
  usb_unlock: {
    label: "Unblock USB",
    does: "Asks the node to lift the USB lockdown. Only the node can lift it, and it refuses while the malicious USB incident is open. The agent applies the decision over AHPQ.",
    cli: "securityctl lab usb-unlock --agent {t}",
    group: "respond",
  },
  repair: {
    label: "Repair problem",
    does: "Runs the whole response in order: restarts the agent first if it is not running, has the node stop flagged lab processes still running, has the agent move persistence entries to its quarantine vault, ejects flagged sticks, restores the last approved baseline if needed, opens a fresh mutual TLS + AHPQ session, marks the incident remediated, asks the node to lift a USB lockdown, then asks the node to reintegrate. The node checks every step and can refuse; the repair stops there and says why.",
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
