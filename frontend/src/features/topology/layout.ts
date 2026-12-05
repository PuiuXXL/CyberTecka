// Asezarea fixa a topologiei: agenti (stanga), Security Nodes (centru),
// PostgreSQL (dreapta), serviciul protejat (jos, in centru). Pozitiile depind
// doar de identificatori, deci nu se recalculeaza la fiecare schimbare de stare.

import type { Edge, Node } from "@xyflow/react";
import { RESOURCE_ID, STORE_ID, type AccessObservation, type SystemSnapshot } from "@/domain/types";

export const SIZE = {
  endpoint: { w: 280, h: 118 },
  node: { w: 264, h: 118 },
  infra: { w: 280, h: 112 },
};

const ROW = 172;
const COL_NODES = 470;
const COL_STORE = 930;

export type TopologyNodeData = { id: string };
export type LinkData = {
  a: string;
  b: string;
  kind: "session" | "infra" | "access";
  status: "active" | "down" | "idle";
  label?: string;
  granted?: boolean;
  deviceId?: string;
};

export function buildNodes(deviceIds: string[], nodeIds: string[]): Node<TopologyNodeData>[] {
  const span = (deviceIds.length - 1) * ROW;
  const mid = span / 2 + SIZE.endpoint.h / 2;
  const nodeGap = 214;
  const nodesTop = mid - ((nodeIds.length - 1) * nodeGap) / 2 - SIZE.node.h / 2;
  const lastNodeBottom = nodesTop + (nodeIds.length - 1) * nodeGap + SIZE.node.h;
  return [
    ...deviceIds.map((id, i) => ({ id, type: "endpoint", position: { x: 0, y: i * ROW }, data: { id } })),
    ...nodeIds.map((id, i) => ({ id, type: "securityNode", position: { x: COL_NODES, y: nodesTop + i * nodeGap }, data: { id } })),
    { id: STORE_ID, type: "store", position: { x: COL_STORE, y: mid - SIZE.infra.h / 2 }, data: { id: STORE_ID } },
    {
      id: RESOURCE_ID,
      type: "resource",
      position: { x: COL_NODES + (SIZE.node.w - SIZE.infra.w) / 2, y: Math.max(lastNodeBottom + 70, span + SIZE.endpoint.h + 30) },
      data: { id: RESOURCE_ID },
    },
  ];
}

/** Cat timp ramane vizibila pe canvas o decizie de acces. */
export const ACCESS_VISIBLE_MS = 12_000;

export function buildEdges(s: SystemSnapshot, access: Record<string, AccessObservation>, now: number): Edge<LinkData>[] {
  const nodeUp = (id: string) => s.nodes.find((n) => n.id === id)?.status === "online";
  const edges: Edge<LinkData>[] = [];
  for (const d of s.devices) {
    if (!d.nodeId) continue;
    edges.push({
      id: `link:${d.id}`,
      source: d.id,
      target: d.nodeId,
      type: "link",
      className: "is-session",
      data: {
        a: d.id,
        b: d.nodeId,
        kind: "session",
        status: nodeUp(d.nodeId) && d.session.online ? "active" : "down",
        deviceId: d.id,
      },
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
  edges.push({
    id: "db:resource",
    source: RESOURCE_ID,
    target: STORE_ID,
    targetHandle: "bottom",
    type: "link",
    data: { a: RESOURCE_ID, b: STORE_ID, kind: "infra", status: s.database === "online" ? "idle" : "down" },
  });
  for (const d of s.devices) {
    const obs = access[d.id];
    if (!obs || now - obs.at > ACCESS_VISIBLE_MS) continue;
    edges.push({
      id: `access:${d.id}`,
      source: d.id,
      target: RESOURCE_ID,
      sourceHandle: "access",
      type: "link",
      data: {
        a: d.id,
        b: RESOURCE_ID,
        kind: "access",
        status: "active",
        granted: obs.granted,
        label: `${obs.httpCode ?? ""} ${obs.granted ? "granted" : "denied"}`.trim(),
      },
      zIndex: 0,
    });
  }
  return edges;
}
