// Evenimente deduse din doua citiri succesive ale starii reale.
// API-ul de administrare nu expune fluxul de evenimente; aici se vede
// doar ce se poate deduce cinstit din `status`.

import { STATE_META } from "@/domain/policy";
import { STORE_ID, type Signal, type SystemEvent, type SystemSnapshot } from "@/domain/types";

type Draft = Omit<SystemEvent, "id" | "at">;

export function diff(prev: SystemSnapshot, next: SystemSnapshot): { events: Draft[]; signals: Signal[] } {
  const events: Draft[] = [];
  const signals: Signal[] = [];

  for (const n of next.nodes) {
    const before = prev.nodes.find((x) => x.id === n.id);
    if (before && before.status !== n.status)
      events.push(
        n.status === "online"
          ? { kind: "node_up", tone: "neutral", title: `${n.id} back online`, nodeId: n.id }
          : { kind: "node_down", tone: "offline", title: `${n.id} unreachable`, nodeId: n.id },
      );
  }
  if (prev.store.status !== next.store.status)
    events.push({
      kind: "lab",
      tone: next.store.status === "online" ? "neutral" : "quarantined",
      title: next.store.status === "online" ? "PostgreSQL available" : "PostgreSQL unavailable",
    });

  for (const d of next.devices) {
    const p = prev.devices.find((x) => x.id === d.id);
    if (!p) {
      events.push({ kind: "enrolled", tone: "neutral", title: "Device enrolled", detail: d.name, deviceId: d.id });
      continue;
    }
    const base = { deviceId: d.id, nodeId: d.nodeId };
    if (p.lastHeartbeatAt !== d.lastHeartbeatAt && d.nodeId && d.connectivity === "online") {
      signals.push({ kind: "pulse", from: d.id, to: d.nodeId, tone: "neutral" });
      signals.push({ kind: "pulse", from: d.nodeId, to: STORE_ID, tone: "neutral" });
    }
    if (p.nodeId && d.nodeId && p.nodeId !== d.nodeId)
      events.push({
        kind: "failover",
        tone: "neutral",
        title: `Failover to ${d.nodeId}`,
        detail: `${d.name} · generation ${p.generation ?? "?"} → ${d.generation ?? "?"}`,
        ...base,
      });
    else if (d.generation && p.generation !== d.generation && d.connectivity === "online") {
      events.push({
        kind: "session_established",
        tone: "crypto",
        title: "Secure session established",
        detail: `${d.name} ↔ ${d.nodeId} · generation ${d.generation}`,
        ...base,
      });
      if (d.nodeId) signals.push({ kind: "pulse", from: d.id, to: d.nodeId, tone: "crypto", count: 3 });
    }
    if (p.connectivity === "online" && d.connectivity !== "online")
      events.push({ kind: "session_lost", tone: "offline", title: "Session lost", detail: d.name, ...base });
    if (d.session.epoch > p.session.epoch && p.generation === d.generation) {
      events.push({
        kind: "rekey_completed",
        tone: "crypto",
        title: `Rekey completed · epoch ${d.session.epoch}`,
        detail: `${d.name} · Full Hybrid Rekey`,
        ...base,
      });
      if (d.nodeId) signals.push({ kind: "pulse", from: d.id, to: d.nodeId, tone: "crypto", count: 3 });
    }
    if (d.baseline && d.baseline.version !== p.baseline?.version)
      events.push({
        kind: "baseline_approved",
        tone: "trusted",
        title: "Baseline approved",
        detail: `${d.name} · v${d.baseline.version}`,
        ...base,
      });
    if (d.observedRoot && d.observedRoot !== p.observedRoot && d.baseline && d.observedRoot !== d.baseline.root)
      events.push({
        kind: "file_modified",
        tone: "suspicious",
        title: "Unapproved change detected",
        detail: `${d.name} · Merkle root ≠ baseline v${d.baseline.version}`,
        ...base,
      });
    if (d.openIncidents > p.openIncidents)
      events.push({ kind: "incident_opened", tone: "suspicious", title: "Incident opened", detail: d.name, ...base });
    if (d.openIncidents === 0 && p.openIncidents > 0)
      events.push({ kind: "incident_resolved", tone: "neutral", title: "Incidents resolved", detail: d.name, ...base });
    if (d.restore?.verifiedAt && d.restore.verifiedAt !== p.restore?.verifiedAt)
      events.push({
        kind: "restore_verified",
        tone: "recovering",
        title: "Restore verified",
        detail: `${d.name} · root equals the approved baseline`,
        ...base,
      });
    if (p.state !== d.state) {
      const meta = STATE_META[d.state];
      const reintegrated = d.state === "trusted" && p.state !== "pending";
      events.push({
        kind: reintegrated ? "reintegrated" : d.state === "quarantined" ? "quarantined" : d.state === "suspicious" ? "suspicious" : "state_changed",
        tone: meta.tone,
        title: reintegrated ? "Reintegrated · trusted" : `${meta.label}`,
        detail: `${d.name} · ${STATE_META[p.state].label} → ${meta.label}`,
        ...base,
      });
      if (d.nodeId) signals.push({ kind: "pulse", from: d.nodeId, to: STORE_ID, tone: meta.tone });
    }
  }
  return { events, signals };
}
