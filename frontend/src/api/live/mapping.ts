// Raspunsurile puntii (`server/adminBridge.ts`) → modelul consolei.
// Regula: o valoare pe care backend-ul nu a raportat-o ramane `undefined`.

import type {
  BehaviorEventView,
  BehaviorTraceView,
  BehaviorVerdict,
  BurstView,
  DeviceDetail,
  EndpointDevice,
  FileScanView,
  HardwareDeviceView,
  ExecTargetView,
  KillOutcomeView,
  KillRecordView,
  KnownUsbView,
  ManifestEntry,
  NetActivityView,
  NetConnectionView,
  NetDestinationView,
  NetIsolationView,
  NetRefusedEventView,
  NetRefusedTraceView,
  NetSensorView,
  PersistenceItemView,
  ProcessActivityView,
  ProcessFlagView,
  ProcessInfoView,
  ProcessRefView,
  ProcessTableView,
  RuleCheckView,
  RestoreView,
  ScanCheck,
  ScanTraceView,
  SecurityState,
  SystemSnapshot,
  UsbLockdownView,
} from "@/domain/types";

/** Forma exacta a `security_common::admin::DeviceStatus`. */
export interface DeviceStatusDto {
  device_id: string;
  name: string;
  enrollment: string;
  security_state: string;
  connectivity: string;
  owner_node: string | null;
  generation: number | null;
  session_started_at: string | null;
  peer_addr: string | null;
  last_heartbeat_at: string | null;
  observed_root: string | null;
  baseline_version: number | null;
  baseline_root: string | null;
  open_incidents: number;
  restore_verified_at: string | null;
  queue_depth: number | null;
  ahpq_epoch: number | null;
  state_changed_at: string;
  connection_id: string | null;
  gen_agent_to_node: number | null;
  gen_node_to_agent: number | null;
  /** EDR-lite faza 2; lipseste la un nod mai vechi. */
  flagged_processes?: number | null;
  persistence_pending?: number | null;
  /** EDR-lite faza 3; lipseste la un nod mai vechi. */
  net_isolated_since?: string | null;
}

export interface BridgeStatusDto {
  at: string;
  nodes: { name: string; listen: string; reachable: boolean; error?: string }[];
  agents: {
    name: string;
    reachable: boolean;
    link_mode?: "connect" | "standby";
    connecting_to?: string | null;
    last_error?: string | null;
  }[];
  devices: DeviceStatusDto[] | null;
  database: "online" | "offline" | "unknown";
  detail?: string;
}

const STATES: SecurityState[] = ["pending", "trusted", "suspicious", "quarantined", "recovering"];
const ts = (v: string | null | undefined) => (v ? Date.parse(v) : undefined);
const opt = <T>(v: T | null | undefined): T | undefined => (v === null ? undefined : v);
// Citiri defensive pentru campurile noi (faza 2): o valoare de alt tip devine "neraportata".
const num = (v: unknown): number | undefined => (typeof v === "number" && Number.isFinite(v) ? v : undefined);
const text = (v: unknown): string | undefined => (typeof v === "string" ? v : undefined);
const list = (v: unknown): unknown[] => (Array.isArray(v) ? v : []);
const obj = (v: unknown): Record<string, unknown> | undefined => (v && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : undefined);
const time = (v: unknown): number | undefined => {
  const t = typeof v === "string" ? Date.parse(v) : NaN;
  return Number.isNaN(t) ? undefined : t;
};
const strings = (v: unknown): string[] => list(v).filter((x): x is string => typeof x === "string");
const VERDICT = (v: unknown): BehaviorVerdict | undefined => (v === "malicious" || v === "suspicious" ? v : undefined);
const FILE_VERDICT = (v: unknown): FileScanView["verdict"] | undefined => (v === "clean" || v === "suspicious" || v === "malicious" ? v : undefined);

function mapDevice(d: DeviceStatusDto, dto: BridgeStatusDto): EndpointDevice {
  const online = d.connectivity === "online";
  const owner = opt(d.owner_node);
  const ownerUp = owner ? dto.nodes.some((n) => n.name === owner && n.reachable) : false;
  const proc = dto.agents.find((a) => a.name === d.name);
  return {
    id: d.device_id,
    name: d.name,
    enrollment: d.enrollment === "revoked" ? "revoked" : "active",
    state: STATES.includes(d.security_state as SecurityState) ? (d.security_state as SecurityState) : "pending",
    stateChangedAt: ts(d.state_changed_at),
    connectivity: online ? "online" : owner && !ownerUp ? "reconnecting" : "offline",
    nodeId: owner,
    leaseGeneration: opt(d.generation),
    peerAddr: opt(d.peer_addr),
    lastHeartbeatAt: ts(d.last_heartbeat_at),
    queueDepth: opt(d.queue_depth),
    session: {
      online,
      connectionId: opt(d.connection_id),
      startedAt: ts(d.session_started_at),
      epoch: owner ? opt(d.ahpq_epoch) : undefined,
      genAgentToNode: opt(d.gen_agent_to_node),
      genNodeToAgent: opt(d.gen_node_to_agent),
    },
    baseline: d.baseline_version !== null && d.baseline_root ? { version: d.baseline_version, root: d.baseline_root } : undefined,
    observedRoot: opt(d.observed_root),
    openIncidents: d.open_incidents,
    restoreVerifiedAt: ts(d.restore_verified_at),
    agentProcess: proc ? (proc.reachable ? "running" : "stopped") : "unknown",
    link:
      proc?.reachable && (proc.link_mode === "connect" || proc.link_mode === "standby")
        ? { mode: proc.link_mode, connectingTo: opt(proc.connecting_to), lastError: opt(proc.last_error) }
        : undefined,
    flaggedProcesses: num(d.flagged_processes),
    persistencePending: num(d.persistence_pending),
    netIsolatedSince: ts(d.net_isolated_since),
  };
}

/** `previous` pastreaza ultima lista de dispozitive cand baza de date nu raspunde. */
export function mapStatus(dto: BridgeStatusDto, previous?: SystemSnapshot): SystemSnapshot {
  return {
    at: Date.parse(dto.at),
    nodes: dto.nodes.map((n) => ({ id: n.name, address: n.listen, status: n.reachable ? "online" : "offline" })),
    devices: dto.devices ? dto.devices.map((d) => mapDevice(d, dto)) : (previous?.devices ?? []),
    database: dto.database,
    databaseDetail: dto.detail,
  };
}

interface DetailDto {
  device_id: string;
  connection: null | {
    connection_id: string;
    node: string;
    generation: number;
    started_at: string;
    peer_addr: string | null;
    ahpq_epoch: number;
    ahpq_session: string | null;
    tls_suite: string | null;
    tls_group: string | null;
    gen_agent_to_node: number | null;
    gen_node_to_agent: number | null;
  };
  baseline: null | {
    version: number;
    root: string;
    approved_at: string;
    approved_by: string;
    total_size: number;
    entries: ManifestEntry[];
  };
  incidents: {
    incident_id: string;
    kind: string;
    event_id: string;
    created_at: string;
    resolved_at: string | null;
    resolved_by: string | null;
    occurred_at: string;
    event: Record<string, unknown>;
  }[];
  restore: null | {
    command_id: string;
    status: RestoreView["status"];
    detail: string | null;
    version: number;
    file_count: number;
    total_size: number;
    created_at: string;
    sent_at: string | null;
    completed_at: string | null;
    removed: string[];
  };
  reintegration_blockers: string[] | null;
  baseline_history?: { version: number; root: string; approved_at: string; approved_by: string; paths: string[] }[];
  usb_lockdown?: { since: string; event_id: string; reported_by_agent: boolean | null; unlock_pending: boolean } | null;
  usb_trusted?: TrustedUsbDto[];
  /** Detectiile comportamentale (`EventKind::Behavior`); lipseste la un nod mai vechi. */
  behaviors?: { event_id: string; occurred_at: string; received_at: string; event: BehaviorEventDto }[];
  /** Faza 3: izolarea de retea inregistrata de nod; lipseste la un nod mai vechi. */
  net_isolation?: { since: string; event_id: string; rule_id: string | null; reported_by_agent: boolean | null; release_pending: boolean } | null;
  /** Faza 3: conexiunile refuzate in izolare (`EventKind::NetRefused`). */
  net_refused?: { event_id: string; occurred_at: string; received_at: string; event: unknown }[];
  /** Lipseste la un nod mai vechi. */
  file_scans?: {
    event_id: string;
    occurred_at: string;
    received_at: string;
    event: {
      path: string;
      change: FileScanView["change"];
      size: number;
      sha256: string;
      verdict: FileScanView["verdict"];
      checks: CheckDto[];
      contained: boolean;
      ruleset: string;
    };
  }[];
}

type CheckDto = Omit<ScanCheck, "mitre" | "detail"> & { mitre: string | null; detail: string | null };

interface HardwareDeviceDto {
  id: string;
  label: string;
  vendor_id: string;
  product_id: string;
  serial: string | null;
  manufacturer: string;
  product: string;
  interfaces: string[];
  leaf_path: string;
  content_root: string;
  files: number;
  verdict: FileScanView["verdict"];
  attached_at: string;
  known?: boolean;
}

/** `security_common::msg::TrustedUsb`. */
interface TrustedUsbDto {
  stick: string;
  label: string;
  vendor_id: string;
  product_id: string;
  serial: string;
  content_root: string | null;
  approved_by: string;
  approved_at: string | null;
}

/** `security_common::admin::UsbLockdown`. */
interface UsbLockdownDto {
  since: string;
  event_id: string;
  device: string;
  reason: string;
}

const mapKnownUsb = (t: TrustedUsbDto): KnownUsbView => ({
  stick: t.stick,
  label: t.label,
  vendorId: t.vendor_id,
  productId: t.product_id,
  serial: t.serial,
  contentRoot: opt(t.content_root),
  approvedBy: t.approved_by,
  approvedAt: ts(t.approved_at),
});

const mapLockdown = (l: UsbLockdownDto | null | undefined): UsbLockdownView | undefined =>
  l ? { since: Date.parse(l.since), eventId: l.event_id, device: l.device, reason: l.reason } : undefined;

const mapHardwareDevice = (d: HardwareDeviceDto): HardwareDeviceView => ({
  id: d.id,
  label: d.label,
  vendorId: d.vendor_id,
  productId: d.product_id,
  serial: opt(d.serial),
  manufacturer: d.manufacturer,
  product: d.product,
  interfaces: d.interfaces,
  leafPath: d.leaf_path,
  contentRoot: d.content_root,
  files: d.files,
  verdict: d.verdict,
  attachedAt: Date.parse(d.attached_at),
  known: d.known ?? false,
});

/** `security_common::msg::ProcessRef`. */
interface ProcessRefDto {
  pid: number;
  start_time: number;
  exe: string | null;
  exe_sha256: string | null;
  cmdline: string | null;
  ppid: number | null;
}

/** `EventKind::Behavior`, asa cum l-a inregistrat nodul. */
interface BehaviorEventDto {
  rule_id: string;
  title: string;
  mitre: string[];
  verdict: BehaviorVerdict;
  evidence: string[];
  paths?: string[];
  process?: ProcessRefDto | null;
  response?: string[];
  /** Faza 2: stramosii din scop ai procesului. */
  lineage?: unknown;
}

/** `security_common::admin::BehaviorTrace`. */
interface BehaviorTraceDto {
  event_id: string;
  rule_id: string;
  title: string;
  mitre: string[];
  verdict: BehaviorVerdict;
  evidence: string[];
  response: string[];
  process?: ProcessRefDto | null;
  /** Faza 2 (forma in `ProcessActivity`). */
  activity?: unknown;
  burst?: {
    window_ms: number;
    min_files: number;
    min_evidence: number;
    entropy_threshold: number;
    entropy_min_bytes: number;
    first_at: string;
    last_at: string;
    affected: number;
    evidence_files: number;
    files: {
      path: string;
      change: "added" | "modified" | "removed";
      at: string;
      size: number | null;
      entropy: number | null;
      encrypted: boolean;
      container: string | null;
      renamed_from: string | null;
      ransom_extension: boolean;
      ransom_note: boolean;
      verdict: FileScanView["verdict"] | null;
      contained: boolean;
    }[];
  } | null;
}

const mapProcess = (p: ProcessRefDto | null | undefined): ProcessRefView | undefined =>
  p
    ? { pid: p.pid, startTime: p.start_time, exe: opt(p.exe), exeSha256: opt(p.exe_sha256), cmdline: opt(p.cmdline), ppid: opt(p.ppid) }
    : undefined;

/** `ProcessRef` dintr-o valoare oarecare (linia unui eveniment `Behavior`). */
const mapProcessRefLoose = (v: unknown): ProcessRefView | undefined => {
  const p = obj(v);
  const pid = num(p?.pid);
  if (!p || pid === undefined) return undefined;
  return { pid, startTime: num(p.start_time) ?? 0, exe: text(p.exe), exeSha256: text(p.exe_sha256), cmdline: text(p.cmdline), ppid: num(p.ppid) };
};

const mapFlag = (v: unknown): ProcessFlagView | undefined => {
  const f = obj(v);
  const verdict = VERDICT(f?.verdict);
  if (!f || !verdict) return undefined;
  return { ruleId: text(f.rule_id) ?? "?", verdict, mitre: strings(f.mitre), eventId: text(f.event_id), role: text(f.role) ?? "actor", at: time(f.at) };
};

const mapKillRecord = (v: unknown): KillRecordView | undefined => {
  const k = obj(v);
  if (!k) return undefined;
  return { at: time(k.at), by: text(k.by) ?? "agent", ruleId: text(k.rule_id), signal: text(k.signal) ?? "SIGKILL", detail: text(k.detail) ?? "" };
};

/** `ProcessInfo` din tabelul agentului sau din linia unei urme. Fara PID: ignorat. */
export const mapProcessInfo = (v: unknown): ProcessInfoView | undefined => {
  const p = obj(v);
  const pid = num(p?.pid);
  if (!p || pid === undefined) return undefined;
  const state = p.state === "running" || p.state === "exited" || p.state === "killed" ? p.state : p.kill ? "killed" : "running";
  return {
    pid,
    ppid: num(p.ppid) ?? 0,
    startTime: num(p.start_time) ?? 0,
    startedAt: time(p.started_at),
    uid: num(p.uid),
    name: text(p.name) || (text(p.exe)?.split("/").pop() ?? `pid ${pid}`),
    exe: text(p.exe),
    exeSha256: text(p.exe_sha256),
    cmdline: text(p.cmdline),
    cwd: text(p.cwd),
    marked: p.marked === true,
    state,
    endedAt: time(p.ended_at),
    flags: list(p.flags).map(mapFlag).filter((x): x is ProcessFlagView => !!x),
    kill: mapKillRecord(p.kill),
    connections: items(p.connections, mapConnection),
    destinations: items(p.destinations, mapDestination),
  };
};

/** `security_common::admin::NetConnection`. Fara destinatie: ignorata. */
export const mapConnection = (v: unknown): NetConnectionView | undefined => {
  const c = obj(v);
  const remote = text(c?.remote);
  if (!c || !remote) return undefined;
  return {
    proto: text(c.proto) ?? "tcp",
    local: text(c.local) ?? "",
    remote,
    state: text(c.state) ?? "unknown",
    direction: text(c.direction) ?? "outbound",
    inode: num(c.inode),
    firstSeen: time(c.first_seen),
    lastSeen: time(c.last_seen),
    open: c.open === true,
    ioc: text(c.ioc),
    node: c.node === true,
    refused: c.refused === true,
  };
};

const mapDestination = (v: unknown): NetDestinationView | undefined => {
  const d = obj(v);
  const remote = text(d?.remote);
  if (!d || !remote) return undefined;
  return {
    remote,
    connections: num(d.connections) ?? 0,
    firstSeen: time(d.first_seen),
    lastSeen: time(d.last_seen),
    ioc: text(d.ioc),
    meanIntervalMs: num(d.mean_interval_ms),
    jitter: num(d.jitter),
  };
};

/** `security_common::admin::NetIsolation` (starea agentului). */
export const mapIsolation = (v: unknown): NetIsolationView | undefined => {
  const i = obj(v);
  const since = time(i?.since);
  const eventId = text(i?.event_id);
  if (!i || since === undefined || !eventId) return undefined;
  return { since, eventId, ruleId: text(i.rule_id) ?? "", reason: text(i.reason) ?? "", allowed: strings(i.allowed) };
};

const mapNetActivity = (v: unknown): NetActivityView | undefined => {
  const n = obj(v);
  const destination = text(n?.destination);
  if (!n || !destination) return undefined;
  const ioc = obj(n.ioc);
  const b = obj(n.beacon);
  return {
    destination,
    connections: items(n.connections, mapConnection),
    ioc:
      ioc && text(ioc.label)
        ? { indicator: text(ioc.indicator) ?? destination, label: text(ioc.label)!, mitre: strings(ioc.mitre), note: text(ioc.note), source: text(ioc.source) ?? "", entries: num(ioc.entries) }
        : undefined,
    intel: text(n.intel),
    beacon: b
      ? {
          connections: num(b.connections) ?? 0,
          minConnections: num(b.min_connections) ?? 0,
          windowMs: num(b.window_ms) ?? 0,
          intervalsMs: list(b.intervals_ms).map(num).filter((x): x is number => x !== undefined),
          meanMs: num(b.mean_ms) ?? 0,
          stddevMs: num(b.stddev_ms) ?? 0,
          jitter: num(b.jitter) ?? 0,
          maxJitter: num(b.max_jitter) ?? 0,
          minIntervalMs: num(b.min_interval_ms) ?? 0,
          maxIntervalMs: num(b.max_interval_ms) ?? 0,
          resolutionMs: num(b.resolution_ms),
          regular: b.regular === true,
        }
      : undefined,
    isolation: mapIsolation(n.isolation),
  };
};

const mapNetSensor = (v: unknown): NetSensorView | undefined => {
  const n = obj(v);
  if (!n) return undefined;
  return { pollMs: num(n.poll_ms), intel: text(n.intel), entries: strings(n.entries), scope: text(n.scope) };
};

/** Partea `refused` a unei urme `net_refused`. */
export const mapRefused = (v: unknown): NetRefusedTraceView | undefined => {
  const r = obj(v);
  const eventId = text(r?.event_id);
  const connection = mapConnection(r?.connection);
  if (!r || !eventId || !connection) return undefined;
  return { eventId, connection, lineage: items(r.lineage, mapProcessInfo), isolation: mapIsolation(r.isolation), kill: mapKill(r.kill) };
};

/** `EventKind::NetRefused`, asa cum l-a inregistrat nodul. */
export const mapNetRefusedEvent = (v: { event_id: string; occurred_at: string; received_at: string; event: unknown }): NetRefusedEventView => {
  const e = obj(v.event) ?? {};
  return {
    eventId: v.event_id,
    occurredAt: Date.parse(v.occurred_at),
    receivedAt: Date.parse(v.received_at),
    process: mapProcessRefLoose(e.process),
    remote: text(e.remote) ?? "?",
    outcome: text(e.outcome) ?? "killed",
    detail: text(e.detail) ?? "",
  };
};

export const mapPersistenceItem = (v: unknown): PersistenceItemView | undefined => {
  const i = obj(v);
  const path = text(i?.path);
  if (!i || !path) return undefined;
  return {
    path,
    mechanism: text(i.mechanism) ?? "Startup file",
    mitre: text(i.mitre) ?? "",
    change: i.change === "modified" ? "modified" : "added",
    sha256: text(i.sha256),
    size: num(i.size),
    excerpt: text(i.excerpt),
    seenAt: time(i.seen_at),
    eventId: text(i.event_id),
    state: i.state === "removed" ? "removed" : "present",
    removedAt: time(i.removed_at),
  };
};

const items = <T>(v: unknown, f: (x: unknown) => T | undefined): T[] => list(v).map(f).filter((x): x is T => x !== undefined);

/** Tabelul proceselor (`op: processes`); `null`/altceva = neraportat. */
export const mapProcessTable = (v: unknown): ProcessTableView | undefined => {
  const t = obj(v);
  if (!t) return undefined;
  return {
    endpoint: text(t.endpoint) ?? "",
    sampledAt: time(t.sampled_at),
    pollMs: num(t.poll_ms),
    scope: text(t.scope),
    processes: items(t.processes, mapProcessInfo),
    persistence: items(t.persistence, mapPersistenceItem),
    isolation: mapIsolation(t.isolation),
    network: mapNetSensor(t.network),
    error: text(t.error),
  };
};

const mapTarget = (v: unknown): ExecTargetView | undefined => {
  const t = obj(v);
  const path = text(t?.path);
  if (!t || !path) return undefined;
  return {
    path,
    location: t.location === "monitored" || t.location === "media" ? t.location : "other",
    relative: text(t.relative),
    via: text(t.via),
    interpreter: text(t.interpreter),
    sha256: text(t.sha256),
    size: num(t.size),
    ageS: num(t.age_s),
    analysis: FILE_VERDICT(t.analysis),
    contained: t.contained === true,
    stick: text(t.stick),
    stickVerdict: text(t.stick_verdict),
  };
};

const mapCheck = (v: unknown): RuleCheckView | undefined => {
  const c = obj(v);
  if (!c) return undefined;
  return { id: text(c.id) ?? "", title: text(c.title) ?? text(c.id) ?? "check", matched: c.matched === true, detail: text(c.detail) ?? "", mitre: strings(c.mitre) };
};

const mapKill = (v: unknown): KillOutcomeView | undefined => {
  const k = obj(v);
  if (!k) return undefined;
  return {
    at: time(k.at),
    by: text(k.by) ?? "agent",
    signal: text(k.signal) ?? "SIGKILL",
    targets: list(k.targets)
      .map(obj)
      .filter((x): x is Record<string, unknown> => !!x && num(x.pid) !== undefined)
      .map((x) => ({ pid: num(x.pid)!, startTime: num(x.start_time) ?? 0, name: text(x.name) ?? `pid ${num(x.pid)}`, outcome: text(x.outcome) ?? "killed", detail: text(x.detail) ?? "" })),
    summary: text(k.summary) ?? "",
  };
};

/** Partea de proces a urmei unei detectii (`activity`); lipsa = faza 1 sau neatribuit. */
export const mapActivity = (v: unknown): ProcessActivityView | undefined => {
  const a = obj(v);
  if (!a) return undefined;
  return {
    lineage: items(a.lineage, mapProcessInfo),
    target: mapTarget(a.target),
    checks: items(a.checks, mapCheck),
    attribution: text(a.attribution),
    kill: mapKill(a.kill),
    persistence: items(a.persistence, mapPersistenceItem),
    network: mapNetActivity(a.network),
  };
};

const mapBurst = (b: NonNullable<BehaviorTraceDto["burst"]>): BurstView => ({
  windowMs: b.window_ms,
  minFiles: b.min_files,
  minEvidence: b.min_evidence,
  entropyThreshold: b.entropy_threshold,
  entropyMinBytes: b.entropy_min_bytes,
  firstAt: Date.parse(b.first_at),
  lastAt: Date.parse(b.last_at),
  affected: b.affected,
  evidenceFiles: b.evidence_files,
  files: b.files.map((f) => ({
    path: f.path,
    change: f.change,
    at: Date.parse(f.at),
    size: opt(f.size),
    entropy: opt(f.entropy),
    encrypted: f.encrypted,
    container: opt(f.container),
    renamedFrom: opt(f.renamed_from),
    ransomExtension: f.ransom_extension,
    ransomNote: f.ransom_note,
    verdict: opt(f.verdict),
    contained: f.contained,
  })),
});

export const mapBehaviorTrace = (b: BehaviorTraceDto): BehaviorTraceView => ({
  eventId: b.event_id,
  ruleId: b.rule_id,
  title: b.title,
  mitre: b.mitre,
  verdict: b.verdict,
  evidence: b.evidence,
  response: b.response,
  process: mapProcess(b.process),
  burst: b.burst ? mapBurst(b.burst) : undefined,
  activity: mapActivity(b.activity),
});

interface TraceDto {
  id: string;
  at: string;
  previous: { root: string; entries: ManifestEntry[] } | null;
  observed: { root: string; entries: ManifestEntry[] };
  after_containment: { root: string; entries: ManifestEntry[] } | null;
  changes: ScanTraceView["changes"];
  analyses: {
    event_id: string;
    path: string;
    change: "added" | "modified";
    size: number;
    sha256: string;
    verdict: FileScanView["verdict"];
    checks: CheckDto[];
    contained: boolean;
    duration_us: number;
  }[];
  integrity_event: string | null;
  manifest_us: number;
  cause?: ScanTraceView["cause"];
  media?: {
    device: HardwareDeviceDto;
    content: { root: string; entries: ManifestEntry[] };
    device_checks: CheckDto[];
    seen_before: [string, string] | null;
    event_id: string;
    known?: boolean;
    verified?: [string, string] | null;
    fast_path?: boolean;
    ejected?: boolean;
    lockdown?: UsbLockdownDto | null;
  } | null;
  behavior?: BehaviorTraceDto | null;
  /** Faza 3: conexiunea refuzata in izolare (forma in `NetRefusedTrace`). */
  refused?: unknown;
}

export interface BridgeDetailDto {
  detail: DetailDto | null;
  error?: string;
  observed: { root: string | null; entries: ManifestEntry[] } | null;
  /** Lipsa sau `null` daca agentul nu raspunde. */
  traces?: TraceDto[] | null;
  hardware?: {
    root: string;
    entries: ManifestEntry[];
    devices: HardwareDeviceDto[];
    lockdown?: UsbLockdownDto | null;
    known?: TrustedUsbDto[];
  } | null;
  /** Tabelul proceselor de laborator (`ProcessTable`); lipsa sau `null` = agentul nu raspunde. */
  processes?: unknown;
}

const check = (c: CheckDto): ScanCheck => ({ ...c, mitre: opt(c.mitre), detail: opt(c.detail) });

export function mapTrace(t: TraceDto): ScanTraceView {
  return {
    id: t.id,
    at: Date.parse(t.at),
    previous: t.previous ?? undefined,
    observed: t.observed,
    afterContainment: t.after_containment ?? undefined,
    changes: t.changes,
    analyses: t.analyses.map((a) => ({
      eventId: a.event_id,
      path: a.path,
      change: a.change,
      size: a.size,
      sha256: a.sha256,
      verdict: a.verdict,
      checks: a.checks.map(check),
      contained: a.contained,
      durationUs: a.duration_us,
    })),
    integrityEvent: opt(t.integrity_event),
    manifestUs: t.manifest_us,
    cause: t.cause ?? "change",
    media: t.media
      ? {
          device: mapHardwareDevice(t.media.device),
          content: t.media.content,
          deviceChecks: t.media.device_checks.map(check),
          seenBefore: t.media.seen_before ? { at: Date.parse(t.media.seen_before[0]), root: t.media.seen_before[1] } : undefined,
          eventId: t.media.event_id,
          known: t.media.known ?? false,
          verified: t.media.verified ? { at: Date.parse(t.media.verified[0]), root: t.media.verified[1] } : undefined,
          fastPath: t.media.fast_path ?? false,
          ejected: t.media.ejected ?? false,
          lockdown: mapLockdown(t.media.lockdown),
        }
      : undefined,
    behavior: t.behavior ? mapBehaviorTrace(t.behavior) : undefined,
    refused: mapRefused(t.refused),
  };
}

export const mapBehaviorEvent = (b: { event_id: string; occurred_at: string; received_at: string; event: BehaviorEventDto }): BehaviorEventView => ({
  eventId: b.event_id,
  occurredAt: Date.parse(b.occurred_at),
  receivedAt: Date.parse(b.received_at),
  ruleId: b.event.rule_id,
  title: b.event.title,
  mitre: b.event.mitre,
  verdict: b.event.verdict,
  evidence: b.event.evidence,
  paths: b.event.paths ?? [],
  response: b.event.response ?? [],
  process: mapProcess(b.event.process),
  lineage: items(b.event.lineage, mapProcessRefLoose),
});

export function mapDetail(dto: BridgeDetailDto, deviceId: string, now: number): DeviceDetail | { error: string } {
  const d = dto.detail;
  if (!d) return { error: dto.error ?? "detail unavailable" };
  const c = d.connection;
  const r = d.restore;
  return {
    deviceId,
    fetchedAt: now,
    connection: c
      ? {
          connectionId: c.connection_id,
          node: c.node,
          generation: c.generation,
          startedAt: Date.parse(c.started_at),
          peerAddr: opt(c.peer_addr),
          epoch: c.ahpq_epoch,
          ahpqSession: opt(c.ahpq_session),
          tlsSuite: opt(c.tls_suite),
          tlsGroup: opt(c.tls_group),
          genAgentToNode: opt(c.gen_agent_to_node),
          genNodeToAgent: opt(c.gen_node_to_agent),
        }
      : undefined,
    baseline: d.baseline
      ? {
          version: d.baseline.version,
          root: d.baseline.root,
          approvedAt: Date.parse(d.baseline.approved_at),
          approvedBy: d.baseline.approved_by,
          totalSize: d.baseline.total_size,
          entries: d.baseline.entries,
        }
      : undefined,
    observed: dto.observed ? { root: opt(dto.observed.root), entries: dto.observed.entries } : undefined,
    incidents: d.incidents.map((i) => ({
      id: i.incident_id,
      kind: i.kind,
      eventId: i.event_id,
      openedAt: Date.parse(i.created_at),
      resolvedAt: ts(i.resolved_at),
      resolvedBy: opt(i.resolved_by),
      occurredAt: Date.parse(i.occurred_at),
      event: i.event,
    })),
    restore: r
      ? {
          commandId: r.command_id,
          status: r.status,
          detail: opt(r.detail),
          version: r.version,
          fileCount: r.file_count,
          totalSize: r.total_size,
          createdAt: Date.parse(r.created_at),
          sentAt: ts(r.sent_at),
          completedAt: ts(r.completed_at),
          removed: r.removed,
        }
      : undefined,
    reintegrationBlockers: opt(d.reintegration_blockers),
    fileScans: (d.file_scans ?? []).map((f) => ({
      eventId: f.event_id,
      occurredAt: Date.parse(f.occurred_at),
      receivedAt: Date.parse(f.received_at),
      path: f.event.path,
      change: f.event.change,
      size: f.event.size,
      sha256: f.event.sha256,
      verdict: f.event.verdict,
      checks: f.event.checks.map(check),
      contained: f.event.contained,
      ruleset: f.event.ruleset,
    })),
    behaviors: (d.behaviors ?? []).map(mapBehaviorEvent),
    traces: (dto.traces ?? []).map(mapTrace),
    hardware: dto.hardware
      ? {
          root: dto.hardware.root,
          entries: dto.hardware.entries,
          devices: dto.hardware.devices.map(mapHardwareDevice),
          lockdown: mapLockdown(dto.hardware.lockdown),
          known: (dto.hardware.known ?? []).map(mapKnownUsb),
        }
      : undefined,
    usbLockdown: d.usb_lockdown
      ? {
          since: Date.parse(d.usb_lockdown.since),
          eventId: d.usb_lockdown.event_id,
          reportedByAgent: opt(d.usb_lockdown.reported_by_agent),
          unlockPending: d.usb_lockdown.unlock_pending,
        }
      : undefined,
    usbTrusted: (d.usb_trusted ?? []).map(mapKnownUsb),
    processes: mapProcessTable(dto.processes),
    netIsolation: d.net_isolation
      ? {
          since: Date.parse(d.net_isolation.since),
          eventId: d.net_isolation.event_id,
          ruleId: opt(d.net_isolation.rule_id),
          reportedByAgent: opt(d.net_isolation.reported_by_agent),
          releasePending: d.net_isolation.release_pending,
        }
      : undefined,
    netRefused: (d.net_refused ?? []).map(mapNetRefusedEvent),
    baselineHistory: (d.baseline_history ?? []).map((b) => ({
      version: b.version,
      root: b.root,
      approvedAt: Date.parse(b.approved_at),
      approvedBy: b.approved_by,
      paths: b.paths,
    })),
  };
}
