// Modelul de date al consolei. Oglindeste ce expune backend-ul
// (`security_common::admin`, tabelele din `migrations/`). Un camp optional
// lipsa inseamna "neraportat": UI-ul il afiseaza ca atare, niciodata ca zero.

/** Starea de securitate (coloana `devices.security_state`). */
export type SecurityState = "pending" | "trusted" | "suspicious" | "quarantined" | "recovering";

/** Conectivitatea vazuta de consola. */
export type Connectivity = "online" | "reconnecting" | "offline";

/** Paleta semantica: fiecare culoare din UI inseamna ceva. */
export type Tone = "neutral" | "trusted" | "suspicious" | "quarantined" | "recovering" | "crypto" | "offline";

export interface SecurityNode {
  id: string;
  address: string;
  status: "online" | "offline";
}

/**
 * Canalul de management. Trei contoare distincte, care nu se confunda:
 * generatia lease-ului (o sesiune noua), epoca AHPQ (un Full Hybrid Rekey)
 * si generatia ratchet-ului simetric, separata pe directii.
 */
export interface SessionSummary {
  online: boolean;
  connectionId?: string;
  startedAt?: number;
  /** `connections.ahpq_epoch`, raportata de agent in heartbeat. */
  epoch?: number;
  /** Ratchet agent -> nod, in epoca curenta (observat de nod). */
  genAgentToNode?: number;
  /** Ratchet nod -> agent, in epoca curenta (observat de nod). */
  genNodeToAgent?: number;
}

export interface EndpointDevice {
  id: string;
  name: string;
  enrollment: "active" | "revoked";
  state: SecurityState;
  stateChangedAt?: number;
  connectivity: Connectivity;
  /** Nodul care detine lease-ul (`device_leases.owner_node`). */
  nodeId?: string;
  /** Generatia lease-ului; creste la fiecare sesiune noua. */
  leaseGeneration?: number;
  peerAddr?: string;
  lastHeartbeatAt?: number;
  queueDepth?: number;
  session: SessionSummary;
  baseline?: { version: number; root: string };
  observedRoot?: string;
  openIncidents: number;
  restoreVerifiedAt?: number;
  /** Procesul agentului raspunde pe socket-ul local? */
  agentProcess: "running" | "stopped" | "unknown";
  /** Ce raporteaza agentul despre legatura; lipsa = agentul nu a raspuns. */
  link?: AgentLink;
}

/** Legatura ceruta agentului (`connect` / `standby`) si ce face acum. */
export interface AgentLink {
  mode: "connect" | "standby";
  /** Nodul la care incearca acum sa se conecteze (inainte de lease). */
  connectingTo?: string;
  /** Ultima eroare de conectare, pana la urmatoarea sesiune. */
  lastError?: string;
}

export interface SystemSnapshot {
  at: number;
  nodes: SecurityNode[];
  devices: EndpointDevice[];
  database: "online" | "offline" | "unknown";
  databaseDetail?: string;
}

/** Identificatorii elementelor fixe din topologie. */
export const STORE_ID = "postgres";
export const RESOURCE_ID = "resource";

// --- Detalii la cerere (`GET /api/live/detail`) ---

export interface ManifestEntry {
  path: string;
  size: number;
  file_hash: string;
}

export interface FileChange {
  path: string;
  change: "added" | "modified" | "removed";
}

export interface IncidentView {
  id: string;
  kind: string;
  /** Evenimentul care l-a deschis. */
  eventId: string;
  openedAt: number;
  resolvedAt?: number;
  resolvedBy?: string;
  occurredAt: number;
  /** `EventKind` asa cum l-a trimis agentul. */
  event: Record<string, unknown>;
}

export interface RestoreView {
  commandId: string;
  status: "pending" | "sent" | "acked" | "failed" | "expired";
  detail?: string;
  version: number;
  fileCount: number;
  totalSize: number;
  createdAt: number;
  sentAt?: number;
  completedAt?: number;
  removed: string[];
}

export type FileVerdict = "clean" | "suspicious" | "malicious";
export type ScanStage = "owasp" | "hash" | "yara" | "device";

/** O verificare din analiza unui fisier (`ScanCheck`). */
export interface ScanCheck {
  stage: ScanStage;
  id: string;
  title: string;
  passed: boolean;
  /** Severitatea daca verificarea esueaza. */
  severity: FileVerdict;
  reference: string;
  mitre?: string;
  detail?: string;
}

/** Analiza unui fisier nou sau modificat, raportata de agent (`EventKind::FileScan`). */
export interface FileScanView {
  eventId: string;
  occurredAt: number;
  receivedAt: number;
  path: string;
  change: "added" | "modified";
  size: number;
  sha256: string;
  verdict: FileVerdict;
  checks: ScanCheck[];
  /** Mutat de agent in seiful lui de carantina. */
  contained: boolean;
  ruleset: string;
}

/** Un manifest si radacina lui, cum le-a calculat agentul. */
export interface ManifestView {
  root: string;
  entries: ManifestEntry[];
}

/** Analiza unui fisier, din urma agentului. */
export interface TraceAnalysis {
  eventId: string;
  path: string;
  change: "added" | "modified";
  size: number;
  sha256: string;
  verdict: FileVerdict;
  checks: ScanCheck[];
  contained: boolean;
  durationUs: number;
}

/** Un dispozitiv din inventarul hardware al agentului. */
export interface HardwareDeviceView {
  id: string;
  label: string;
  vendorId: string;
  productId: string;
  serial?: string;
  manufacturer: string;
  product: string;
  interfaces: string[];
  /** Calea frunzei in inventar (`usb/<vid>-<pid>/<serie>`). */
  leafPath: string;
  contentRoot: string;
  files: number;
  verdict: FileVerdict;
  attachedAt: number;
  /** Identitatea (vendor, product, serie) este in stocul de incredere al endpoint-ului. */
  known?: boolean;
}

/**
 * Lockdown-ul USB ("comunicarea USB taiata"): simulat, o stare persistata a
 * agentului. Pe o gazda reala: porturi dezautorizate sau o regula USBGuard `block`.
 */
export interface UsbLockdownView {
  since: number;
  /** Evenimentul `UsbScan` care l-a declansat. */
  eventId: string;
  /** Dispozitivul malitios (eticheta). */
  device: string;
  /** Verificarile esuate. */
  reason: string;
}

/** Un dispozitiv USB de incredere pe endpoint (configuratia agentului sau decizia unui administrator pe nod). */
export interface KnownUsbView {
  /** Identificatorul stick-ului simulat (din lista inchisa). */
  stick: string;
  label: string;
  vendorId: string;
  productId: string;
  serial: string;
  /** Radacina continutului analizat `clean` la adaugare; lipsa pentru cele din configuratie. */
  contentRoot?: string;
  approvedBy: string;
  approvedAt?: number;
}

/** Inventarul hardware: frunzele arborelui si dispozitivele. */
export interface HardwareView {
  root: string;
  entries: ManifestEntry[];
  devices: HardwareDeviceView[];
  /** Lockdown-ul USB aplicat acum de agent. */
  lockdown?: UsbLockdownView;
  /** Dispozitivele cunoscute de agent. */
  known?: KnownUsbView[];
}

/** Partea USB a unei urme: dispozitivul, continutul si verificarile lui. */
export interface MediaTraceView {
  device: HardwareDeviceView;
  content: ManifestView;
  deviceChecks: ScanCheck[];
  seenBefore?: { at: number; root: string };
  eventId: string;
  /** Identitatea era in stocul de incredere. */
  known?: boolean;
  /** Ultima radacina a continutului analizata `clean` (dispozitive cunoscute). */
  verified?: { at: number; root: string };
  /** Continut egal cu cel verificat: fisierele nu au mai fost analizate. */
  fastPath?: boolean;
  /** Scos automat de agent (malitios); `afterContainment` este inventarul de dupa. */
  ejected?: boolean;
  /** Lockdown-ul declansat de acest dispozitiv sau care l-a refuzat. */
  lockdown?: UsbLockdownView;
}

/** O scanare care a schimbat directorul: tot rationamentul agentului, redat pas cu pas. */
export interface ScanTraceView {
  id: string;
  at: number;
  /** Manifestul scanarii anterioare; lipsa = inventarul initial. */
  previous?: ManifestView;
  /** Manifestul observat, inainte de izolare. */
  observed: ManifestView;
  /** Manifestul dupa izolare, daca agentul a mutat fisiere in seif. */
  afterContainment?: ManifestView;
  changes: { path: string; change: "added" | "modified" | "removed" }[];
  analyses: TraceAnalysis[];
  integrityEvent?: string;
  manifestUs: number;
  /** Ce a produs urma: o schimbare, o restaurare sau un dispozitiv USB (conectat, scos, refuzat in lockdown). */
  cause: "change" | "restore" | "usb_attached" | "usb_detached" | "usb_refused";
  /** Pentru USB: manifestele urmei sunt inventarul hardware; aici, stick-ul. */
  media?: MediaTraceView;
}

/** O versiune aprobata a baseline-ului. */
export interface BaselineVersion {
  version: number;
  root: string;
  approvedAt: number;
  /** Administratorul sau politica (`policy v3 ...`). */
  approvedBy: string;
  paths: string[];
}

export interface DeviceDetail {
  deviceId: string;
  fetchedAt: number;
  connection?: {
    connectionId: string;
    node: string;
    generation: number;
    startedAt: number;
    peerAddr?: string;
    epoch: number;
    ahpqSession?: string;
    tlsSuite?: string;
    tlsGroup?: string;
    genAgentToNode?: number;
    genNodeToAgent?: number;
  };
  baseline?: {
    version: number;
    root: string;
    approvedAt: number;
    approvedBy: string;
    totalSize: number;
    entries: ManifestEntry[];
  };
  /** Manifestul ultimei scanari reusite a agentului; lipsa = agentul nu a raspuns. */
  observed?: { root?: string; entries: ManifestEntry[] };
  incidents: IncidentView[];
  restore?: RestoreView;
  /** Preconditiile de reintegrare neindeplinite; lipsa = dispozitivul nu este blocat. */
  reintegrationBlockers?: string[];
  /** Ultimele analize de fisiere, cele mai recente intai (de la ultima resetare). */
  fileScans: FileScanView[];
  /** Urmele scanarilor agentului, cele mai recente intai; goale daca agentul nu raspunde. */
  traces: ScanTraceView[];
  /** Versiunile baseline-ului, cele mai recente intai. */
  baselineHistory: BaselineVersion[];
  /** Inventarul hardware; lipsa = agentul nu raspunde. */
  hardware?: HardwareView;
  /** Lockdown-ul USB inregistrat de nod (autoritatea care il ridica). */
  usbLockdown?: { since: number; eventId: string; reportedByAgent?: boolean; unlockPending: boolean };
  /** Stocul de incredere USB decis pe nod. */
  usbTrusted?: KnownUsbView[];
}

// --- Fluxul de evenimente ---

/**
 * De unde stim: `observed` = inregistrat de un proces al laboratorului
 * (audit sau telemetrie); `inferred` = dedus de consola din doua citiri de
 * stare; `action` = cererea prezentatorului si raspunsul primit.
 */
export type Provenance = "observed" | "inferred" | "action";

export interface FeedItem {
  key: string;
  at: number;
  /** Pozitia in cronologie: `at`, dar niciodata in viitorul ceasului consolei. */
  rank?: number;
  provenance: Provenance;
  /** Procesul sau actorul care a inregistrat intrarea. */
  source: string;
  deviceId?: string;
  nodeId?: string;
  kind: string;
  tone: Tone;
  title: string;
  detail?: string;
  /** Activitate periodica (rekey automat): grupata, nu fura atentia. */
  background?: boolean;
  /** Identificator de corelare (tranzactie AHPQ, comanda, incident). */
  correlation?: string;
}

export interface ExchangeMessage {
  step: number;
  name: string;
  direction: "agent_to_node" | "node_to_agent";
  at: number;
  frameLen: number;
  accepted: boolean;
}

/** O tranzactie AHPQ in sase mesaje, asa cum a observat-o nodul (Bob). */
export interface Exchange {
  transaction: string;
  deviceId: string;
  node: string;
  connectionId?: string;
  session: string;
  op: "init" | "rekey";
  baseEpoch: number;
  targetEpoch: number;
  /** Indexat dupa `step - 1`; `undefined` = neobservat. */
  messages: (ExchangeMessage | undefined)[];
  /** Momentul `EpochActivated` observat de nod pentru epoca tinta. */
  activatedAt?: number;
  /** A fost ceruta explicit (comanda `rekey` sau sesiune noua)? */
  requested: boolean;
  firstAt: number;
}

export interface AccessObservation {
  at: number;
  granted: boolean;
  reasons: string[];
  /** Codul HTTP, cand proba a fost facuta din consola. */
  httpCode?: number;
}

/** Efecte vizuale trecatoare: nu modifica starea. */
export interface Pulse {
  id: number;
  from: string;
  to: string;
  tone: Tone;
  label?: string;
}

export type ConnectionStatus =
  | { state: "connecting" }
  | { state: "ok"; detail: string; stream: "live" | "reconnecting" }
  | { state: "error"; detail: string };

export type Selection = { type: "device" | "node"; id: string } | { type: "store" | "resource" } | null;

export type InspectorTab = "channel" | "integrity" | "response" | "actions";
