// Reguli de prezentare si de decizie, aliniate cu backend-ul.

import type { AccessObservation, Connectivity, EndpointDevice, SecurityState, Tone } from "./types";

/** `OFFLINE_AFTER` din `security_common::limits`. */
export const OFFLINE_AFTER_MS = 20_000;
/** `HEARTBEAT_INTERVAL`. */
export const HEARTBEAT_MS = 5_000;
/** `LEASE_TTL`. */
export const LEASE_TTL_MS = 15_000;

/** Incident states that deny access to the protected resource until reintegration. */
export const isAccessBlocked = (state: SecurityState) => state === "suspicious" || state === "quarantined" || state === "recovering";

/**
 * O decizie a resursei protejate nu mai descrie dispozitivul dupa ce starea lui s-a schimbat:
 * „granted” cerea `trusted`, iar un refuz din cauza starii o numeste (`state quarantined`).
 * Resursa decide numai la cerere, deci o decizie veche nu se actualizeaza singura.
 */
export function isAccessOutdated(o: AccessObservation, state: SecurityState): boolean {
  if (o.granted) return state !== "trusted";
  const byState = o.reasons.find((reason) => reason.startsWith("state "));
  return byState !== undefined && byState !== `state ${state}`;
}

export const STATE_META: Record<SecurityState, { label: string; tone: Tone; meaning: string }> = {
  pending: { label: "Pending", tone: "neutral", meaning: "Not verified yet: trusted once the node sees the approved baseline in a heartbeat, after Connect." },
  trusted: { label: "Trusted", tone: "trusted", meaning: "Approved baseline, no open incident." },
  suspicious: { label: "Suspicious", tone: "suspicious", meaning: "Suspicious finding; resource access denied. Flagged files are isolated when possible; the file finding reports the outcome." },
  quarantined: { label: "Quarantined", tone: "quarantined", meaning: "Malicious file, or an approved file changed or removed; the demo resource denies access." },
  recovering: { label: "Recovering", tone: "recovering", meaning: "Restore requested; blocked until administrative reintegration." },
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

/** `DEFAULT_RATCHET_INTERVAL` si `DEFAULT_REKEY_INTERVAL` din profilul de laborator. */
export const RATCHET_MS = 5_000;
export const REKEY_MS = 60_000;
