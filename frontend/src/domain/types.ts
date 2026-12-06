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
  /** Procese semnalate care inca ruleaza, din ultimul heartbeat (EDR-lite); lipsa = neraportat. */
  flaggedProcesses?: number;
  /** Artefacte de persistenta neeliminate inca, din ultimul heartbeat; lipsa = neraportat. */
  persistencePending?: number;
  /** Izolarea de retea inregistrata de nod (EDR-lite, faza 3), de cand; lipsa = neizolat sau nod mai vechi. */
  netIsolatedSince?: number;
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
export type ScanStage = "owasp" | "hash" | "yara" | "device" | "content";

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

/** Verdictul unei detectii comportamentale (EDR-lite): o regula care nu a gasit nimic nu raporteaza. */
export type BehaviorVerdict = "suspicious" | "malicious";

/**
 * Procesul atribuit unui comportament (`security_common::msg::ProcessRef`).
 * `(pid, startTime)` il identifica si dupa reutilizarea PID-ului. Faza 1 nu atribuie.
 */
export interface ProcessRefView {
  pid: number;
  /** `starttime` din `/proc/<pid>/stat` (tick-uri de la boot). */
  startTime: number;
  exe?: string;
  exeSha256?: string;
  cmdline?: string;
  ppid?: number;
}

/** Un fisier vazut de regula de tip val (ransomware). */
export interface BurstFileView {
  path: string;
  change: "added" | "modified" | "removed";
  at: number;
  size?: number;
  /** Biti pe octet. */
  entropy?: number;
  /** Peste prag, destul de mare, fara semnatura de format comprimat. */
  encrypted: boolean;
  /** Semnatura care l-a scutit de judecata entropiei. */
  container?: string;
  renamedFrom?: string;
  ransomExtension: boolean;
  ransomNote: boolean;
  /** Verdictul analizei fisierului, daca a fost analizat. */
  verdict?: FileVerdict;
  contained: boolean;
}

/** Fereastra glisanta a unei reguli de tip val, cu pragurile ei. */
export interface BurstView {
  windowMs: number;
  minFiles: number;
  minEvidence: number;
  entropyThreshold: number;
  entropyMinBytes: number;
  firstAt: number;
  lastAt: number;
  /** Fisiere existente rescrise, redenumite sau sterse. */
  affected: number;
  /** Fisiere scrise cu dovezi de criptare (entropie sau extensie). */
  evidenceFiles: number;
  files: BurstFileView[];
}

// --- Procese (EDR-lite, faza 2) ---

/** Rolul unui proces intr-o detectie: cel pe care a declansat regula, un stramos al lui, sau cel care a scris fisierele. */
export type ProcessRole = "actor" | "parent" | "writer";

/** O detectie care priveste procesul. */
export interface ProcessFlagView {
  ruleId: string;
  verdict: BehaviorVerdict;
  mitre: string[];
  eventId?: string;
  /** Rol necunoscut (agent mai nou) ramane textul brut. */
  role: ProcessRole | string;
  at?: number;
}

/** Oprirea unui proces: de agent (prevenire locala) sau la ordinul nodului. */
export interface KillRecordView {
  at?: number;
  by: "agent" | "node" | string;
  ruleId?: string;
  signal: string;
  detail: string;
}

/** Un proces din tabelul de laborator al endpoint-ului (numai procesele marcate cu numele lui si descendentii lor). */
export interface ProcessInfoView {
  pid: number;
  ppid: number;
  /** `starttime` din `/proc/<pid>/stat`: impreuna cu PID-ul identifica procesul si dupa reutilizarea PID-ului. */
  startTime: number;
  startedAt?: number;
  uid?: number;
  /** `argv[0]` (sau `comm`). */
  name: string;
  exe?: string;
  exeSha256?: string;
  cmdline?: string;
  cwd?: string;
  /** Poarta el insusi marcajul endpoint-ului (altfel: in tabel doar ca descendent). */
  marked: boolean;
  state: "running" | "exited" | "killed";
  endedAt?: number;
  flags: ProcessFlagView[];
  kill?: KillRecordView;
  /** Faza 3: conexiunile procesului (deschise intai); lipsa = agent mai vechi. */
  connections?: NetConnectionView[];
  /** Faza 3: destinatiile conexiunilor iesite, cu numaratoarea in timp. */
  destinations?: NetDestinationView[];
}

// --- Retea (EDR-lite, faza 3) ---

/** O conexiune a unui proces din scop, din `/proc/net/*`, atribuita dupa inode-ul socket-ului. */
export interface NetConnectionView {
  /** `tcp`, `tcp6`, `udp`, `udp6`. */
  proto: string;
  local: string;
  remote: string;
  /** `established`, `syn_sent`, `listen`... */
  state: string;
  direction: "outbound" | "inbound" | "listen" | string;
  inode?: number;
  firstSeen?: number;
  lastSeen?: number;
  /** Inca deschisa la ultima esantionare. */
  open: boolean;
  /** Eticheta intrarii de threat intel potrivite. */
  ioc?: string;
  /** Destinatia este un Security Node (permis si in izolare). */
  node: boolean;
  /** Deschisa in timpul izolarii: procesul a fost oprit. */
  refused: boolean;
}

/** O destinatie a conexiunilor iesite, cu numaratoarea si intervalul mediu. */
export interface NetDestinationView {
  remote: string;
  connections: number;
  firstSeen?: number;
  lastSeen?: number;
  ioc?: string;
  meanIntervalMs?: number;
  jitter?: number;
}

/** Intrarea de threat intel care s-a potrivit. */
export interface IocMatchView {
  indicator: string;
  label: string;
  mitre: string[];
  note?: string;
  source: string;
  entries?: number;
}

/** Intervalele dintre conexiuni (regula `beaconing`), cu pragurile ei. */
export interface BeaconStatsView {
  connections: number;
  minConnections: number;
  windowMs: number;
  intervalsMs: number[];
  meanMs: number;
  stddevMs: number;
  /** Abaterea standard / media. */
  jitter: number;
  maxJitter: number;
  minIntervalMs: number;
  maxIntervalMs: number;
  /** Rezolutia (intervalul de esantionare al senzorului). */
  resolutionMs?: number;
  regular: boolean;
}

/**
 * Izolarea de retea simulata a gazdei: agentul opreste procesele din scop care deschid
 * conexiuni catre altceva decat Security Nodes. Pe o gazda reala: reguli de firewall
 * (nftables, WFP) care permit numai nodurile; aici firewall-ul sistemului nu se atinge.
 */
export interface NetIsolationView {
  since: number;
  /** Evenimentul `Behavior` care a declansat-o. */
  eventId: string;
  ruleId: string;
  reason: string;
  /** Destinatiile permise (Security Nodes). */
  allowed: string[];
}

/** Partea de retea a unei detectii (`c2_connection`, `beaconing`). */
export interface NetActivityView {
  destination: string;
  connections: NetConnectionView[];
  ioc?: IocMatchView;
  /** Lista verificata: sursa, versiunea, intrarile. */
  intel?: string;
  beacon?: BeaconStatsView;
  isolation?: NetIsolationView;
}

/** Senzorul de retea: esantionarea si lista de threat intel. */
export interface NetSensorView {
  pollMs?: number;
  intel?: string;
  entries: string[];
  scope?: string;
}

/** O conexiune refuzata in timpul izolarii: procesul a fost oprit. */
export interface NetRefusedTraceView {
  eventId: string;
  connection: NetConnectionView;
  lineage: ProcessInfoView[];
  isolation?: NetIsolationView;
  kill?: KillOutcomeView;
}

/** Un artefact de persistenta semnalat (in casa de laborator a endpoint-ului, niciodata in cea reala). */
export interface PersistenceItemView {
  /** Relativ la `.demo/agents/<agent>/home`. */
  path: string;
  mechanism: string;
  mitre: string;
  change: "added" | "modified";
  sha256?: string;
  size?: number;
  excerpt?: string;
  seenAt?: number;
  eventId?: string;
  state: "present" | "removed";
  removedAt?: number;
}

/** Tabelul proceselor de laborator (`op: processes` pe socket-ul agentului). */
export interface ProcessTableView {
  endpoint: string;
  sampledAt?: number;
  pollMs?: number;
  /** Explicatia scopului de laborator si limitele lui, in engleza. */
  scope?: string;
  processes: ProcessInfoView[];
  persistence: PersistenceItemView[];
  /** Faza 3: izolarea de retea aplicata acum de agent. */
  isolation?: NetIsolationView;
  /** Faza 3: senzorul de retea. */
  network?: NetSensorView;
  /** Senzorul oprit (fail-closed), cu motivul (de exemplu directorul de laborator neconfirmat). */
  error?: string;
}

/** Ce a executat procesul si unde se afla (regula `exec_from_writable`). */
export interface ExecTargetView {
  path: string;
  location: "monitored" | "media" | "other";
  relative?: string;
  via?: "executable" | "interpreter argument" | string;
  interpreter?: string;
  sha256?: string;
  size?: number;
  /** Secunde de la sosirea (schimbarea) fisierului. */
  ageS?: number;
  analysis?: FileVerdict;
  contained: boolean;
  stick?: string;
  stickVerdict?: string;
}

/** O verificare a regulii, in ordine. */
export interface RuleCheckView {
  id: string;
  title: string;
  matched: boolean;
  detail: string;
  mitre: string[];
}

export interface KillTargetView {
  pid: number;
  startTime: number;
  name: string;
  outcome: "killed" | "refused" | "gone" | string;
  detail: string;
}

/** Raspunsul local cu oprirea procesului (si a subarborelui marcat). */
export interface KillOutcomeView {
  at?: number;
  by: "agent" | "node" | string;
  signal: string;
  targets: KillTargetView[];
  summary: string;
}

/** Partea de proces a unei detectii comportamentale. */
export interface ProcessActivityView {
  /** Cel mai vechi stramos din scop primul, procesul detectiei ultimul (poate fi gol: neatribuit). */
  lineage: ProcessInfoView[];
  target?: ExecTargetView;
  checks: RuleCheckView[];
  attribution?: string;
  kill?: KillOutcomeView;
  persistence: PersistenceItemView[];
  /** Faza 3: conexiunile, threat intel, intervalele si izolarea. */
  network?: NetActivityView;
}

/** Rationamentul unei detectii comportamentale (`security_common::admin::BehaviorTrace`). */
export interface BehaviorTraceView {
  eventId: string;
  ruleId: string;
  title: string;
  mitre: string[];
  verdict: BehaviorVerdict;
  evidence: string[];
  /** Ce a facut agentul local. */
  response: string[];
  process?: ProcessRefView;
  burst?: BurstView;
  /** Faza 2: procesul vazut, linia lui, verificarile regulii si oprirea. */
  activity?: ProcessActivityView;
}

/** O detectie comportamentala inregistrata de nod (`EventKind::Behavior`). */
export interface BehaviorEventView {
  eventId: string;
  occurredAt: number;
  receivedAt: number;
  ruleId: string;
  title: string;
  mitre: string[];
  verdict: BehaviorVerdict;
  evidence: string[];
  paths: string[];
  response: string[];
  process?: ProcessRefView;
  /** Stramosii din scop ai procesului, cel mai vechi primul. */
  lineage: ProcessRefView[];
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
  /**
   * Ce a produs urma: o schimbare, o restaurare, un dispozitiv USB (conectat, scos,
   * refuzat in lockdown) sau o schimbare dupa care o regula comportamentala a raportat.
   */
  cause: "change" | "restore" | "usb_attached" | "usb_detached" | "usb_refused" | "behavior" | "net_refused";
  /** Pentru USB: manifestele urmei sunt inventarul hardware; aici, stick-ul. */
  media?: MediaTraceView;
  /** Pentru o detectie comportamentala: regula, dovezile, raspunsul local. */
  behavior?: BehaviorTraceView;
  /** Pentru o conexiune refuzata in izolarea de retea. */
  refused?: NetRefusedTraceView;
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
  /** Ultimele detectii comportamentale inregistrate de nod, cele mai recente intai. */
  behaviors: BehaviorEventView[];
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
  /** Procesele de laborator ale endpoint-ului; lipsa = agentul nu raspunde. */
  processes?: ProcessTableView;
  /** Izolarea de retea inregistrata de nod (autoritatea care o ridica). */
  netIsolation?: { since: number; eventId: string; ruleId?: string; reportedByAgent?: boolean; releasePending: boolean };
  /** Conexiunile refuzate in izolare, inregistrate de nod (cele mai recente intai). */
  netRefused?: NetRefusedEventView[];
}

/** O conexiune refuzata in izolare, asa cum a inregistrat-o nodul (`EventKind::NetRefused`). */
export interface NetRefusedEventView {
  eventId: string;
  occurredAt: number;
  receivedAt: number;
  process?: ProcessRefView;
  remote: string;
  outcome: string;
  detail: string;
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
