// Asezarea fixa a topologiei, pe trei coloane: agentii (stanga), zona
// CyberTecka cu Security Nodes si carantina (centru), serviciile laboratorului
// (dreapta). Pozitiile depind doar de identificatori, deci nu se recalculeaza
// la fiecare schimbare de stare.

import type { Edge, Node } from "@xyflow/react";
import { FLOW_STEPS } from "@/domain/connection";
import { isAccessBlocked } from "@/domain/policy";
import { RESOURCE_ID, STORE_ID, type AccessObservation, type EndpointDevice, type SystemSnapshot, type Tone } from "@/domain/types";
import { CONNECT_REQUEST_MS, type Flow } from "@/store/console";

export const QUARANTINE_ID = "quarantine";
export const ZONE_OVERLAY = "zone:overlay";
export const ZONE_SERVICES = "zone:services";

/** Toate cardurile au aceeasi inaltime: liniile pleaca din mijlocul lor. */
export const CARD = { w: 264, h: 68 };

const ZONE = { pad: 18, head: 74 };
const ENDPOINT_GAP = 40;
const NODE_GAP = 60;
const CARD_GAP = 26;
const COL_GAP = 150;

const ZONE_W = CARD.w + ZONE.pad * 2;
const COL_OVERLAY = CARD.w + COL_GAP;
const COL_SERVICES = COL_OVERLAY + ZONE_W + COL_GAP;

export type TopologyNodeData = { id: string };
export type ZoneData = { kind: "overlay" | "services"; width: number; height: number };
export type LinkData = {
  a: string;
  b: string;
  kind: "session" | "infra" | "quarantine" | "failover" | "access";
  /** `connecting`: cerere sau handshake in curs (sau redarea lui). */
  status: "active" | "down" | "idle" | "connecting";
  tone?: Tone;
  deviceId?: string;
  /** Proba de acces: decizia resursei si culoarul orizontal, sub zone. */
  granted?: boolean;
  label?: string;
  laneY?: number;
};

const stack = (count: number, gap: number) => count * CARD.h + Math.max(0, count - 1) * gap;

/** Geometria comuna a nodurilor si a muchiilor (culoarul probei de acces). */
function frame(deviceCount: number, nodeCount: number) {
  const endpointsH = stack(deviceCount, ENDPOINT_GAP);
  const overlayH = ZONE.head + stack(nodeCount, NODE_GAP) + CARD_GAP + CARD.h + ZONE.pad;
  const servicesH = ZONE.head + stack(2, CARD_GAP) + ZONE.pad;
  const height = Math.max(endpointsH, overlayH, servicesH);
  const mid = height / 2;
  return {
    endpointsTop: mid - endpointsH / 2,
    overlayTop: mid - overlayH / 2,
    overlayH,
    servicesTop: mid - servicesH / 2,
    servicesH,
    /** Sub toate zonele: drumul probei de acces nu trece peste carduri. */
    laneY: height + 30,
  };
}

export function buildNodes(deviceIds: string[], nodeIds: string[]): Node[] {
  const { endpointsTop, overlayTop, overlayH, servicesTop, servicesH } = frame(deviceIds.length, nodeIds.length);
  const nodesTop = overlayTop + ZONE.head;
  const quarantineTop = nodesTop + stack(nodeIds.length, NODE_GAP) + CARD_GAP;

  const zone = (id: string, kind: ZoneData["kind"], x: number, y: number, height: number): Node<ZoneData> => ({
    id,
    type: "zone",
    position: { x, y },
    data: { kind, width: ZONE_W, height },
    zIndex: -1,
    selectable: false,
    focusable: false,
  });
  const card = (id: string, type: string, x: number, y: number): Node<TopologyNodeData> => ({ id, type, position: { x, y }, data: { id } });

  return [
    zone(ZONE_OVERLAY, "overlay", COL_OVERLAY, overlayTop, overlayH),
    zone(ZONE_SERVICES, "services", COL_SERVICES, servicesTop, servicesH),
    ...deviceIds.map((id, i) => card(id, "endpoint", 0, endpointsTop + i * (CARD.h + ENDPOINT_GAP))),
    ...nodeIds.map((id, i) => card(id, "securityNode", COL_OVERLAY + ZONE.pad, nodesTop + i * (CARD.h + NODE_GAP))),
    card(QUARANTINE_ID, "quarantine", COL_OVERLAY + ZONE.pad, quarantineTop),
    card(STORE_ID, "store", COL_SERVICES + ZONE.pad, servicesTop + ZONE.head),
    card(RESOURCE_ID, "resource", COL_SERVICES + ZONE.pad, servicesTop + ZONE.head + CARD.h + CARD_GAP),
  ];
}

/** Starile in care resursa protejata refuza dispozitivul pana la reintegrare. */
export const isHeld = isAccessBlocked;

export interface LinkContext {
  /** Redarile conectarilor, per dispozitiv, cu nodul fiecarei incercari. */
  flows: Record<string, Flow & { node?: string }>;
  /** Cererile `connect` din consola, inca fara admitere observata. */
  connectRequests: Record<string, number>;
  /** Ultima decizie a resursei protejate, per dispozitiv. */
  access: Record<string, AccessObservation>;
  now: number;
}

/** Cat timp ramane pe harta o decizie de acces. */
export const ACCESS_VISIBLE_MS = 10_000;

/**
 * Canalul unui endpoint, daca exista unul de desenat:
 * - agent in `standby`: nicio linie (nu exista conexiune si nici nu se cere);
 * - conectare ceruta sau handshake in curs (inclusiv redarea lui): `connecting`;
 * - sesiune cu lease activ: `active`;
 * - agent care nu raspunde, dar cu un lease vechi: `down` (ca inainte).
 */
function sessionLink(s: SystemSnapshot, d: EndpointDevice, ctx: LinkContext): { node: string; status: LinkData["status"] } | null {
  const nodeUp = (id: string) => s.nodes.find((n) => n.id === id)?.status === "online";
  const flow = ctx.flows[d.id];
  const replaying = flow !== undefined && flow.shown < FLOW_STEPS && flow.node !== undefined;
  const requested = ctx.connectRequests[d.id] !== undefined && ctx.now - ctx.connectRequests[d.id] < CONNECT_REQUEST_MS;
  const fallback = s.nodes[0]?.id;
  // O redare (din istoric sau a conectarii abia observate) se deseneaza chiar si in standby.
  if (replaying) return { node: flow.node!, status: "connecting" };
  if (d.link?.mode === "standby" && !requested) return null;
  const online = !!d.nodeId && nodeUp(d.nodeId) && d.session.online;
  if (online) return { node: d.nodeId!, status: "active" };
  if (d.link?.mode === "connect" || requested) {
    const node = d.link?.connectingTo ?? d.nodeId ?? fallback;
    return node ? { node, status: "connecting" } : null;
  }
  return d.nodeId ? { node: d.nodeId, status: "down" } : null;
}

export function buildEdges(s: SystemSnapshot, ctx: LinkContext): Edge<LinkData>[] {
  const edges: Edge<LinkData>[] = [];

  for (const d of s.devices) {
    const link = sessionLink(s, d, ctx);
    if (!link) continue;
    // Un dispozitiv blocat apare legat numai de „Access blocked”. Canalul de administrare
    // ramane deschis in laborator, dar nu se deseneaza; un handshake in curs (de exemplu
    // sesiunea noua din Repair) se vede, iar linia revine la reintegrare.
    if (isHeld(d.state) && link.status !== "connecting") continue;
    edges.push({
      id: `link:${d.id}`,
      source: d.id,
      target: link.node,
      type: "link",
      className: "is-session",
      data: {
        a: d.id,
        b: link.node,
        kind: "session",
        status: link.status,
        deviceId: d.id,
      },
    });
  }

  for (const d of s.devices) {
    if (!isHeld(d.state)) continue;
    edges.push({
      id: `hold:${d.id}`,
      source: d.id,
      target: QUARANTINE_ID,
      type: "link",
      data: { a: d.id, b: QUARANTINE_ID, kind: "quarantine", status: "active", tone: d.state === "suspicious" ? "suspicious" : d.state === "recovering" ? "recovering" : "quarantined" },
    });
  }

  for (let i = 0; i + 1 < s.nodes.length; i++) {
    const [a, b] = [s.nodes[i], s.nodes[i + 1]];
    edges.push({
      id: `failover:${a.id}:${b.id}`,
      source: a.id,
      target: b.id,
      sourceHandle: "down",
      targetHandle: "up",
      type: "link",
      data: { a: a.id, b: b.id, kind: "failover", status: a.status === "online" && b.status === "online" ? "idle" : "down" },
    });
  }

  for (const n of s.nodes)
    edges.push({
      id: `db:${n.id}`,
      source: n.id,
      target: STORE_ID,
      type: "link",
      data: { a: n.id, b: STORE_ID, kind: "infra", status: n.status === "online" && s.database === "online" ? "idle" : "down" },
    });

  // Proba de acces: endpoint → resursa protejata, direct (mTLS cu certificatul dispozitivului).
  const { laneY } = frame(s.devices.length, s.nodes.length);
  for (const d of s.devices) {
    const obs = ctx.access[d.id];
    if (!obs || ctx.now - obs.at > ACCESS_VISIBLE_MS) continue;
    edges.push({
      id: `access:${d.id}`,
      source: d.id,
      sourceHandle: "left",
      target: RESOURCE_ID,
      targetHandle: "in",
      type: "link",
      data: {
        a: d.id,
        b: RESOURCE_ID,
        kind: "access",
        status: "active",
        granted: obs.granted,
        label: obs.granted ? "granted" : "denied",
        laneY,
        deviceId: d.id,
      },
    });
  }

  edges.push({
    id: "db:resource",
    source: RESOURCE_ID,
    target: STORE_ID,
    targetHandle: "bottom",
    type: "link",
    data: { a: RESOURCE_ID, b: STORE_ID, kind: "infra", status: s.database === "online" ? "idle" : "down" },
  });

  return edges;
}
