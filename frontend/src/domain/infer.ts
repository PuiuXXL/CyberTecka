// Ce poate deduce consola din doua citiri succesive ale starii. Aceste
// intrari sunt marcate `inferred`: nu le-a inregistrat niciun proces al
// laboratorului (un nod oprit nu isi poate anunta singur oprirea).

import type { FeedItem, Pulse, SystemSnapshot } from "./types";

type Draft = Omit<FeedItem, "key" | "at" | "provenance" | "source">;

export function infer(prev: SystemSnapshot, next: SystemSnapshot): { items: Draft[]; pulses: Omit<Pulse, "id">[] } {
  const items: Draft[] = [];
  const pulses: Omit<Pulse, "id">[] = [];

  for (const n of next.nodes) {
    const before = prev.nodes.find((x) => x.id === n.id);
    if (before && before.status !== n.status)
      items.push(
        n.status === "online"
          ? { kind: "node_up", tone: "neutral", title: `${n.id} answers again`, detail: "admin socket reachable", nodeId: n.id }
          : {
              kind: "node_down",
              tone: "offline",
              title: `${n.id} stopped answering`,
              detail: "admin socket unreachable; its leases expire in PostgreSQL after 15 s",
              nodeId: n.id,
            },
      );
  }
  if (prev.database !== next.database && next.database !== "unknown")
    items.push({
      kind: next.database === "online" ? "db_up" : "db_down",
      tone: next.database === "online" ? "neutral" : "quarantined",
      title: next.database === "online" ? "PostgreSQL available" : "PostgreSQL unavailable",
      detail: next.database === "online" ? undefined : "nodes refuse administration; the resource denies access",
    });

  for (const d of next.devices) {
    const p = prev.devices.find((x) => x.id === d.id);
    if (!p) continue;
    if (p.lastHeartbeatAt !== d.lastHeartbeatAt && d.nodeId && d.connectivity === "online")
      pulses.push({ from: d.id, to: d.nodeId, tone: "neutral" });
    if (p.connectivity === "online" && d.connectivity !== "online")
      items.push({
        kind: "device_offline",
        tone: "offline",
        title: `${d.name} went offline`,
        detail: "no recent heartbeat or no active lease",
        deviceId: d.id,
      });
    if (p.connectivity !== "online" && d.connectivity === "online")
      items.push({ kind: "device_online", tone: "neutral", title: `${d.name} is online`, detail: d.nodeId ? `lease held by ${d.nodeId}` : undefined, deviceId: d.id });
    if (p.agentProcess === "running" && d.agentProcess === "stopped")
      items.push({
        kind: "agent_stopped",
        tone: "offline",
        title: `${d.name}: agent process stopped`,
        detail: "local socket unreachable",
        deviceId: d.id,
      });
    if (p.agentProcess === "stopped" && d.agentProcess === "running")
      items.push({ kind: "agent_started", tone: "neutral", title: `${d.name}: agent process running`, deviceId: d.id });
    if (p.nodeId && d.nodeId && p.nodeId !== d.nodeId)
      items.push({
        kind: "lease_moved",
        tone: "neutral",
        title: `${d.name}: lease moved to ${d.nodeId}`,
        detail: `lease generation ${p.leaseGeneration ?? "?"} → ${d.leaseGeneration ?? "?"}`,
        deviceId: d.id,
        nodeId: d.nodeId,
      });
  }
  return { items, pulses };
}
