// Modul ghidat: fiecare "moment" porneste de la o intrare reala din flux si
// ii adauga o explicatie educationala. `fact` este ce s-a observat; `explain`
// este textul nostru si este afisat ca explicatie, nu ca observatie.

import type { Exchange, FeedItem, InspectorTab, Tone } from "./types";

export interface Moment {
  key: string;
  at: number;
  deviceId?: string;
  nodeId?: string;
  tab?: InspectorTab;
  tone: Tone;
  title: string;
  fact: string;
  explain: string;
  /** Tranzactia AHPQ de redat pas cu pas. */
  transaction?: string;
  provenance: FeedItem["provenance"];
}

export function momentForExchange(ex: Exchange): Moment {
  const init = ex.op === "init";
  return {
    key: `x${ex.transaction}`,
    at: ex.firstAt,
    deviceId: ex.deviceId,
    nodeId: ex.node,
    tab: "channel",
    tone: "crypto",
    title: init ? "A new session negotiates its first keys" : `Full Hybrid Rekey: epoch ${ex.baseEpoch} → ${ex.targetEpoch}`,
    fact: `${ex.node} recorded the control messages of transaction ${ex.transaction.slice(0, 8)}…`,
    explain: init
      ? "After mutual TLS, agent and node run the six-message AHPQ exchange inside the TLS channel. Only then can management traffic flow."
      : "The same six messages run again on the live connection with fresh LWE and X25519 secrets. Traffic pauses, the new epoch activates, the old one is retired.",
    transaction: ex.transaction,
    provenance: "observed",
  };
}

const EXPLAIN: Record<string, { title: string; explain: string; tab?: InspectorTab }> = {
  event_file_integrity: {
    title: "The agent reports a change in its protected directory",
    explain: "The agent rebuilt the Merkle tree of the directory and the root no longer matches. It sent the changed paths and the new root over the AHPQ channel.",
    tab: "integrity",
  },
  event_behavior: {
    title: "A behavior rule fires on the endpoint",
    explain:
      "EDR-lite: the agent's lab rules, mapped to MITRE ATT&CK, watch its folder scans, its lab processes (unprivileged /proc sampling) and their connections (/proc/net). Ransomware (T1486), execution from a writable folder, a document viewer spawning a shell, persistence, a connection to a known C2 address and beaconing each report one detection with the process and what the agent did locally. In this lab each agent only sees its own lab processes.",
    tab: "integrity",
  },
  event_net_refused: {
    title: "A connection during isolation: the process is killed",
    explain:
      "While the host is isolated, the agent kills any lab process that opens a connection to anything but the Security Nodes and reports it once per process and destination. This is a simulation without root: nothing blocks the connection, the process is killed right after it connects. On a real host, firewall rules (nftables or WFP) allowing only the nodes would block it before the handshake. The node records it without a new incident.",
    tab: "integrity",
  },
  net_isolation_engaged: {
    title: "The host is isolated from the network",
    explain:
      "A malicious network detection made the agent isolate the host at once (simulated: only the Security Nodes stay reachable; the agent's own AHPQ channel keeps working). The node records it, re-imposes it if the agent stops applying it, and lifts it only after the incident is remediated.",
    tab: "integrity",
  },
  event_usb: {
    title: "The agent reports a USB device",
    explain: "The agent compares the vendor and product identifiers with its local allowlist. It reports identifiers only; it does not scan the device's content.",
    tab: "response",
  },
  event_url: {
    title: "The agent classifies a submitted URL",
    explain: "The URL is matched against a local list at DNS-label boundaries. Nothing is resolved or downloaded, and no browser traffic is intercepted.",
    tab: "response",
  },
  incident_opened: {
    title: "Policy opens an incident",
    explain: "The node applies a fixed policy to the event, in the same database transaction that stores it. Duplicate deliveries never create a second incident.",
    tab: "response",
  },
  restore_streamed: {
    title: "The approved baseline travels back to the agent",
    explain: "The node sends the approved files in chunks through the AHPQ channel. The agent writes each file atomically and removes files that are not in the baseline.",
    tab: "response",
  },
  restore_verified: {
    title: "The restore is verified, the device stays blocked",
    explain: "The agent recomputed the root of the whole directory and it equals the approved baseline. Access remains denied until an administrator reintegrates the device.",
    tab: "integrity",
  },
  reintegration_refused: {
    title: "Reintegration is refused",
    explain: "The node checks every precondition itself. Until all hold, the request is refused and the refusal is audited.",
    tab: "response",
  },
  access_decision: {
    title: "The protected resource decides",
    explain: "The demo resource reads PostgreSQL on every request: enrolled device, authorized certificate, trusted state, recent heartbeat and an active lease.",
    tab: "response",
  },
  node_down: {
    title: "A Security Node stopped answering",
    explain: "Its leases are not released; they expire in PostgreSQL after 15 s. Agents notice the silence and try the other node.",
  },
  lease_moved: {
    title: "The other node takes over the lease",
    explain: "The new owner gets a higher lease generation. Any write from the old connection is fenced out by that generation.",
  },
  db_down: {
    title: "PostgreSQL is unavailable",
    explain: "PostgreSQL is a single point of failure in this lab. Nodes refuse administration and the resource denies access until it returns.",
  },
};

/** Momentul pentru o intrare din flux, daca merita explicat. */
export function momentForItem(item: FeedItem): Moment | null {
  if (item.background) return null;
  let spec = EXPLAIN[item.kind];
  if (item.kind === "state_changed") {
    if (item.tone === "quarantined")
      spec = {
        title: "The device is quarantined",
        explain:
          "Quarantine is recorded in PostgreSQL. From now on the demo protected resource denies this device. The endpoint is not cut off from the network by quarantine alone; only a malicious network detection adds the (simulated) network isolation.",
        tab: "response",
      };
    else if (item.tone === "suspicious")
      spec = {
        title: "The device becomes suspicious",
        explain: "The state can only escalate automatically. The demo protected resource denies access until an administrator reintegrates the device.",
        tab: "response",
      };
    else if (item.tone === "recovering")
      spec = {
        title: "A restore was requested",
        explain: "The device moves to recovering and stays blocked. The restore command is stored before it is sent, so it survives a node or agent restart.",
        tab: "response",
      };
    else if (item.tone === "trusted")
      spec = {
        title: "The device is trusted again",
        explain: "All preconditions held: matching root, no open incident, a verification after the incident, and a fresh mTLS + AHPQ session.",
        tab: "response",
      };
  }
  if (!spec) return null;
  return {
    key: item.key,
    at: item.at,
    deviceId: item.deviceId,
    nodeId: item.nodeId,
    tab: spec.tab,
    tone: item.tone,
    title: spec.title,
    fact: item.detail ? `${item.title} · ${item.detail}` : item.title,
    explain: spec.explain,
    provenance: item.provenance,
  };
}
