// Reguli de prezentare si de decizie, aliniate cu backend-ul.

import type { Connectivity, EndpointDevice, SecurityState, Tone } from "./types";

/** `OFFLINE_AFTER` din `security_common::limits`. */
export const OFFLINE_AFTER_MS = 20_000;
/** `HEARTBEAT_INTERVAL`. */
export const HEARTBEAT_MS = 5_000;
/** `LEASE_TTL`. */
export const LEASE_TTL_MS = 15_000;

export const STATE_META: Record<SecurityState, { label: string; tone: Tone; meaning: string }> = {
  pending: { label: "Pending", tone: "neutral", meaning: "Enrolled; waiting for an approved baseline." },
  trusted: { label: "Trusted", tone: "trusted", meaning: "Approved baseline, no open incident." },
  suspicious: { label: "Suspicious", tone: "suspicious", meaning: "Unknown USB device or blocked URL; access denied." },
  quarantined: { label: "Quarantined", tone: "quarantined", meaning: "Unapproved change in the protected directory." },
  recovering: { label: "Recovering", tone: "recovering", meaning: "Restored; blocked until administrative reintegration." },
};

export const CONNECTIVITY_META: Record<Connectivity, { label: string; tone: Tone }> = {
  online: { label: "Online", tone: "trusted" },
  reconnecting: { label: "Reconnecting", tone: "offline" },
  offline: { label: "Offline", tone: "offline" },
};

/** Tonul afisat pentru un dispozitiv: conectivitatea pierduta are prioritate vizuala. */
export function deviceTone(d: EndpointDevice): Tone {
  if (d.connectivity !== "online" && d.state === "trusted") return "offline";
  return STATE_META[d.state].tone;
}

/**
 * Decizia serviciului protejat (`demo-resource::decide`): acces numai pentru
 * un dispozitiv inscris, trusted, cu heartbeat recent si lease activ.
 */
export function accessDecision(d: EndpointDevice, now: number): { granted: boolean; reasons: string[] } {
  const reasons: string[] = [];
  if (d.enrollment !== "active") reasons.push("device revoked", "certificate not authorized");
  if (d.state !== "trusted") reasons.push(`state ${d.state}`);
  if (!d.lastHeartbeatAt || now - d.lastHeartbeatAt > OFFLINE_AFTER_MS) reasons.push("no recent heartbeat");
  if (!d.nodeId || d.connectivity === "offline") reasons.push("no active lease");
  return { granted: reasons.length === 0, reasons };
}
