// Modelul de date al consolei. Oglindeste ce expune backend-ul
// (`security_common::admin::DeviceStatus`, tabelele din `migrations/`).

/** Starea de securitate (coloana `devices.security_state`). */
export type SecurityState = "pending" | "trusted" | "suspicious" | "quarantined" | "recovering";

/** Conectivitatea vazuta de consola. */
export type Connectivity = "online" | "reconnecting" | "offline";

/** Paleta semantica: fiecare culoare din UI inseamna ceva. */
export type Tone =
  | "neutral"
  | "trusted"
  | "suspicious"
  | "quarantined"
  | "recovering"
  | "crypto"
  | "offline";

export interface SecurityNode {
  id: string;
  address: string;
  status: "online" | "offline";
}

export interface StateStore {
  id: "postgres";
  status: "online" | "offline";
}

/** Faza canalului de management (mTLS 1.3 + sesiune AHPQ in interior). */
export type SessionPhase = "none" | "mtls" | "handshake" | "active" | "rekeying";

/** Rezumat sigur al sesiunii: fara chei, fara secrete. */
export interface CryptoSessionSummary {
  phase: SessionPhase;
  /** Suita si grupul TLS negociate, cand sunt cunoscute. */
  cipherSuite?: string;
  keyExchange?: string;
  profile: "AHPQ2-LAB-2";
  epoch: number;
  startedAt?: number;
  lastRekeyAt?: number;
  rekeys: number;
  /** Pasul 1..6 al tranzactiei in curs (handshake sau Full Hybrid Rekey). */
  step?: number;
}

export interface Baseline {
  version: number;
  root: string;
  files: number;
  approvedAt: number;
}

export interface RestoreJob {
  commandId: string;
  baselineVersion: number;
  status: "running" | "interrupted" | "verified" | "failed";
  filesTotal: number;
  filesDone: number;
  removed: string[];
  resumed: boolean;
  startedAt: number;
  verifiedAt?: number;
}

export interface EndpointDevice {
  id: string;
  name: string;
  enrollment: "active" | "revoked";
  state: SecurityState;
  connectivity: Connectivity;
  /** Nodul care detine lease-ul (`device_leases.owner_node`). */
  nodeId?: string;
  /** Generatia lease-ului; creste la fiecare sesiune noua. */
  generation?: number;
  peerAddr?: string;
  lastHeartbeatAt?: number;
  queueDepth?: number;
  session: CryptoSessionSummary;
  baseline?: Baseline;
  observedRoot?: string;
  openIncidents: number;
  restore?: RestoreJob;
  reintegratedAt?: number;
  stateChangedAt?: number;
}

export type IncidentKind = "file_integrity" | "usb_unknown" | "url_blocked";

export interface Incident {
  id: string;
  deviceId: string;
  kind: IncidentKind;
  summary: string;
  openedAt: number;
  resolvedAt?: number;
}

export interface CommandRecord {
  id: string;
  deviceId: string;
  action: string;
  status: "pending" | "sent" | "acked" | "failed" | "expired";
  createdAt: number;
  detail?: string;
}

export interface AccessDecision {
  deviceId: string;
  granted: boolean;
  reasons: string[];
  at: number;
}

export interface ProtectedResourceState {
  path: string;
  status: "online" | "offline" | "unknown";
  last?: AccessDecision;
}

/** Preluarea lease-ului dupa caderea unui nod (TTL in timpul bazei de date). */
export interface FailoverState {
  from: string;
  to: string;
  startedAt: number;
  leaseExpiresAt: number;
  status: "waiting" | "done";
}

export interface SystemSnapshot {
  at: number;
  nodes: SecurityNode[];
  devices: EndpointDevice[];
  store: StateStore;
  resource: ProtectedResourceState;
  incidents: Incident[];
  commands: CommandRecord[];
  failover?: FailoverState;
  /** Ce campuri sunt reale; in modul live unele nu sunt expuse de API. */
  coverage: { incidents: boolean; commands: boolean; restore: boolean; tls: boolean; access: boolean };
}

export type EventKind =
  | "lab"
  | "enrolled"
  | "baseline_approved"
  | "heartbeat"
  | "session_established"
  | "session_lost"
  | "rekey_started"
  | "rekey_completed"
  | "file_modified"
  | "usb_unknown"
  | "usb_allowed"
  | "url_checked"
  | "url_blocked"
  | "incident_opened"
  | "incident_resolved"
  | "state_changed"
  | "quarantined"
  | "suspicious"
  | "restore_started"
  | "restore_interrupted"
  | "restore_resumed"
  | "restore_verified"
  | "reintegrated"
  | "access_granted"
  | "access_denied"
  | "node_down"
  | "node_up"
  | "failover"
  | "queue_drained";

export interface SystemEvent {
  id: string;
  at: number;
  kind: EventKind;
  tone: Tone;
  title: string;
  detail?: string;
  deviceId?: string;
  nodeId?: string;
}

/** Identificatorii elementelor din topologie (pentru animatii). */
export const STORE_ID = "postgres";
export const RESOURCE_ID = "resource";

/** Efecte vizuale trecatoare: nu modifica starea. */
export type Signal =
  | { kind: "pulse"; from: string; to: string; tone: Tone; count?: number }
  | { kind: "access"; deviceId: string; granted: boolean };

export type ConnectionStatus =
  | { state: "connecting" }
  | { state: "ok"; detail: string }
  | { state: "error"; detail: string };
