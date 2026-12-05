// Asezarea fixa a topologiei: agenti (stanga), Security Nodes (centru),
// PostgreSQL (dreapta), serviciul protejat (jos, in centru).
// Pozitiile depind doar de identificatori, deci nu se recalculeaza la
// fiecare schimbare de stare.

import type { Edge, Node } from "@xyflow/react";
import { RESOURCE_ID, STORE_ID, type SystemSnapshot } from "@/domain/types";
import type { AccessFlash } from "@/store/console";

export const SIZE = {
  endpoint: { w: 248, h: 104 },
  node: { w: 228, h: 100 },
  infra: { w: 272, h: 100 },
};

const ROW = 156;
const COL_NODES = 400;
const COL_STORE = 800;

export type TopologyNodeData = { id: string };
export type LinkData = {
  a: string;
  b: string;
  kind: "session" | "infra" | "access";
  status: "active" | "handshake" | "down" | "idle";
  granted?: boolean;
};

export function buildNodes(deviceIds: string[], nodeIds: string[]): Node<TopologyNodeData>[] {
  const span = (deviceIds.length - 1) * ROW;
  const mid = span / 2 + SIZE.endpoint.h / 2;
  const nodeGap = 196;
  const nodesTop = mid - ((nodeIds.length - 1) * nodeGap) / 2 - SIZE.node.h / 2;
  const lastNodeBottom = nodesTop + (nodeIds.length - 1) * nodeGap + SIZE.node.h;
  return [
    ...deviceIds.map((id, i) => ({
      id,
      type: "endpoint",
      position: { x: 0, y: i * ROW },
      data: { id },
      className: "is-clickable",
    })),
    ...nodeIds.map((id, i) => ({
      id,
      type: "securityNode",
      position: { x: COL_NODES, y: nodesTop + i * nodeGap },
      data: { id },
    })),
    { id: STORE_ID, type: "store", position: { x: COL_STORE, y: mid - SIZE.infra.h / 2 }, data: { id: STORE_ID } },
    {
      id: RESOURCE_ID,
      type: "resource",
      // Centrat sub coloana nodurilor (cardul e mai lat).
      position: { x: COL_NODES + (SIZE.node.w - SIZE.infra.w) / 2, y: Math.max(lastNodeBottom + 84, span + SIZE.endpoint.h + 40) },
      data: { id: RESOURCE_ID },
    },
  ];
}

export function buildEdges(s: SystemSnapshot, access: AccessFlash[]): Edge<LinkData>[] {
  const nodeUp = (id: string) => s.nodes.find((n) => n.id === id)?.status === "online";
  const edges: Edge<LinkData>[] = [];
  for (const d of s.devices) {
    if (!d.nodeId) continue;
    const phase = d.session.phase;
    const status: LinkData["status"] =
      !nodeUp(d.nodeId) || d.connectivity === "offline" || phase === "none"
        ? "down"
        : phase === "mtls" || phase === "handshake" || phase === "rekeying"
          ? "handshake"
          : "active";
    edges.push({
      id: `link:${d.id}`,
      source: d.id,
      target: d.nodeId,
      type: "link",
      data: { a: d.id, b: d.nodeId, kind: "session", status },
    });
  }
  for (const n of s.nodes) {
    edges.push({
      id: `db:${n.id}`,
      source: n.id,
      target: STORE_ID,
      type: "link",
      data: { a: n.id, b: STORE_ID, kind: "infra", status: n.status === "online" ? "idle" : "down" },
    });
  }
  edges.push({
    id: "db:resource",
    source: RESOURCE_ID,
    target: STORE_ID,
    targetHandle: "bottom",
    type: "link",
    data: { a: RESOURCE_ID, b: STORE_ID, kind: "infra", status: "idle" },
  });
  for (const f of access) {
    edges.push({
      id: `access:${f.deviceId}`,
      source: f.deviceId,
      target: RESOURCE_ID,
      sourceHandle: "access",
      type: "link",
      data: { a: f.deviceId, b: RESOURCE_ID, kind: "access", status: "active", granted: f.granted },
      zIndex: 0,
    });
  }
  return edges;
}
