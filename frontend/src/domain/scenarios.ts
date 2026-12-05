// Catalogul scenariilor demonstrative si progresul afisat prezentatorului.

export type ScenarioId =
  | "tamper"
  | "usb"
  | "phishing"
  | "failover"
  | "restore-interrupted"
  | "rekey"
  | "reintegrate";

export interface ScenarioInfo {
  id: ScenarioId;
  title: string;
  /** O propozitie: ce demonstreaza. */
  summary: string;
  /** Comanda echivalenta pe laboratorul real. */
  cli: string;
  /** Vederea in care se intelege cel mai bine. */
  view?: "overview" | "crypto";
  /** Nu apare in bara de scenarii (porneste din panoul dispozitivului). */
  hidden?: boolean;
}

export const SCENARIOS: ScenarioInfo[] = [
  {
    id: "tamper",
    title: "File tampering",
    summary: "Unapproved change → quarantine → verified restore → new session → reintegration.",
    cli: "securityctl demo integrity --agent a1",
  },
  {
    id: "usb",
    title: "Malicious USB",
    summary: "An unknown USB device (dead:beef) is reported by udev and the endpoint becomes suspicious.",
    cli: "securityctl demo usb --agent a2 --fixture unknown",
  },
  {
    id: "phishing",
    title: "Phishing URL",
    summary: "A blocklisted link is checked locally (no DNS, no download) and the endpoint becomes suspicious.",
    cli: "securityctl demo url-check --agent a3 --url https://login-demo.invalid/",
  },
  {
    id: "failover",
    title: "Node failure",
    summary: "A Security Node stops; its leases expire in PostgreSQL and the other node takes over.",
    cli: "securityctl demo failover --stop-node node-a",
  },
  {
    id: "restore-interrupted",
    title: "Restore interruption",
    summary: "The agent crashes mid-restore and resumes from its local journal after restart.",
    cli: "securityctl demo restore-interrupted --agent a2 --phase crash|resume",
  },
  {
    id: "rekey",
    title: "Rekey",
    summary: "Full Hybrid Rekey: six messages, a new epoch, the old epoch retired.",
    cli: "securityctl demo rekey --agent a1",
    view: "crypto",
  },
  {
    id: "reintegrate",
    title: "Remediate & reintegrate",
    summary: "Resolve incidents, open a fresh secure session, then reintegrate administratively.",
    cli: "securityctl admin resolve --device a2 && securityctl admin reintegrate --device a2",
    hidden: true,
  },
];

export const scenarioInfo = (id: ScenarioId): ScenarioInfo => SCENARIOS.find((s) => s.id === id)!;

export interface ScenarioProgress {
  id: ScenarioId;
  title: string;
  target?: string;
  step: number;
  total: number;
  stepTitle: string;
  caption: string;
  paused: boolean;
  done: boolean;
}

export interface ScenarioAvailability {
  ok: boolean;
  /** Dispozitivul ales automat (sau nodul, pentru failover). */
  target?: string;
  reason?: string;
}

/** Controlul scenariilor; exista doar cand adaptorul le poate rula. */
export interface ScenarioControl {
  availability(id: ScenarioId, deviceId?: string): ScenarioAvailability;
  run(id: ScenarioId, deviceId?: string): void;
  togglePause(): void;
  next(): void;
  finish(): void;
  reset(): void;
}
