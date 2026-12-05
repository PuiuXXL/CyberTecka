// `DeviceStatus` (JSON-ul de la `{"op":"status"}`) → modelul consolei.

import type { CommandRecord, EndpointDevice, SecurityState, SystemSnapshot } from "@/domain/types";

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
}

/** Raspunsul puntii `server/adminBridge.ts`. */
export interface BridgeStatusDto {
  at: string;
  nodes: { name: string; reachable: boolean; error?: string }[];
  devices: DeviceStatusDto[] | null;
  database: "online" | "offline" | "unknown";
  detail?: string;
}

export interface CommandInfoDto {
  command_id: string;
  action: string;
  status: CommandRecord["status"];
  generation: number | null;
  detail: string | null;
  created_at: string;
}

const STATES: SecurityState[] = ["pending", "trusted", "suspicious", "quarantined", "recovering"];
const ts = (v: string | null | undefined) => (v ? Date.parse(v) : undefined);

function mapDevice(d: DeviceStatusDto, nodeUp: (n: string) => boolean): EndpointDevice {
  const online = d.connectivity === "online";
  const owner = d.owner_node ?? undefined;
  return {
    id: d.device_id,
    name: d.name,
    enrollment: d.enrollment === "revoked" ? "revoked" : "active",
    state: STATES.includes(d.security_state as SecurityState) ? (d.security_state as SecurityState) : "pending",
    connectivity: online ? "online" : owner && !nodeUp(owner) ? "reconnecting" : "offline",
    nodeId: owner,
    generation: d.generation ?? undefined,
    peerAddr: d.peer_addr ?? undefined,
    lastHeartbeatAt: ts(d.last_heartbeat_at),
    queueDepth: d.queue_depth ?? undefined,
    session: {
      phase: online ? "active" : "none",
      profile: "AHPQ2-LAB-2",
      epoch: d.ahpq_epoch ?? 0,
      startedAt: ts(d.session_started_at),
      rekeys: d.ahpq_epoch ?? 0,
    },
    baseline:
      d.baseline_version && d.baseline_root
        ? { version: d.baseline_version, root: d.baseline_root, files: 0, approvedAt: 0 }
        : undefined,
    observedRoot: d.observed_root ?? undefined,
    openIncidents: d.open_incidents,
    restore: d.restore_verified_at
      ? {
          commandId: "",
          baselineVersion: d.baseline_version ?? 0,
          status: "verified",
          filesTotal: 0,
          filesDone: 0,
          removed: [],
          resumed: false,
          startedAt: ts(d.restore_verified_at)!,
          verifiedAt: ts(d.restore_verified_at),
        }
      : undefined,
  };
}

export function mapStatus(dto: BridgeStatusDto, commands: CommandRecord[]): SystemSnapshot {
  const up = new Set(dto.nodes.filter((n) => n.reachable).map((n) => n.name));
  return {
    at: Date.parse(dto.at),
    nodes: dto.nodes.map((n) => ({ id: n.name, address: "", status: n.reachable ? "online" : "offline" })),
    devices: (dto.devices ?? []).map((d) => mapDevice(d, (n) => up.has(n))),
    store: { id: "postgres", status: dto.database === "online" ? "online" : "offline" },
    resource: { path: "/protected", status: "unknown" },
    incidents: [],
    commands,
    coverage: { incidents: false, commands: true, restore: false, tls: false, access: false },
  };
}

export function mapCommands(deviceId: string, list: CommandInfoDto[]): CommandRecord[] {
  return list.map((c) => ({
    id: c.command_id,
    deviceId,
    action: c.action,
    status: c.status,
    createdAt: Date.parse(c.created_at),
    detail: c.detail ?? undefined,
  }));
}
