// Raspunsurile puntii (`server/adminBridge.ts`) → modelul consolei.
// Regula: o valoare pe care backend-ul nu a raportat-o ramane `undefined`.

import type {
  DeviceDetail,
  EndpointDevice,
  FileScanView,
  HardwareDeviceView,
  KnownUsbView,
  ManifestEntry,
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
  };
}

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
    baselineHistory: (d.baseline_history ?? []).map((b) => ({
      version: b.version,
      root: b.root,
      approvedAt: Date.parse(b.approved_at),
      approvedBy: b.approved_by,
      paths: b.paths,
    })),
  };
}
