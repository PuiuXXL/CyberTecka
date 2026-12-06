// Din fluxul real (jurnalul de audit + telemetria nodurilor) in evenimente
// afisabile si tranzactii AHPQ. Functii pure: nu inventeaza nimic, doar
// traduc ce a inregistrat laboratorul. Ce nu este recunoscut ramane vizibil,
// cu numele brut al actiunii.

import { STATE_META } from "./policy";
import type { AccessObservation, Exchange, ExchangeMessage, FeedItem, SecurityState, Tone } from "./types";

/** `security_common::admin::AuditEntry`. */
export interface AuditDto {
  id: number;
  at: string;
  actor: string;
  device_id: string | null;
  action: string;
  detail: Record<string, unknown>;
}

/** `security_common::admin::TelemetryEntry`. */
export interface TelemetryDto {
  id: number;
  at: string;
  node: string;
  device_id: string | null;
  connection_id: string | null;
  kind: string;
  detail: Record<string, unknown>;
}

const s = (v: unknown): string => (typeof v === "string" ? v : v === undefined || v === null ? "" : String(v));
const n = (v: unknown): number | undefined => (typeof v === "number" ? v : undefined);
const short = (h: unknown) => s(h).slice(0, 12);

const INCIDENT_LABEL: Record<string, string> = {
  unapproved_change: "Unapproved file change",
  unsafe_entry: "Unsafe entry in the protected directory",
  usb_unknown: "Unknown USB device",
  url_blocked: "Blocklisted URL",
  malware_detected: "Malicious file detected",
  suspicious_file: "Suspicious file",
  usb_malicious: "Malicious USB device",
  usb_suspicious: "Suspicious USB device",
};
/** Regulile comportamentale cunoscute de consola (EDR-lite); altele apar dupa identificator. */
const BEHAVIOR_LABEL: Record<string, string> = {
  ransomware: "Ransomware behavior · T1486",
  exec_from_writable: "Execution from a writable folder · T1204.002",
  shell_from_document: "Document viewer spawned a shell · T1059.004",
  persistence: "Persistence in startup files",
  c2_connection: "Connection to a known C2 address · T1071.001",
  beaconing: "Beaconing: regular repeated connections · T1071",
};
/** `behavior_<regula>` (politica v5 a nodului) → eticheta regulii. */
export const behaviorRule = (kind: string) => (kind.startsWith("behavior_") ? kind.slice("behavior_".length) : undefined);
/**
 * Eticheta regulii; cu evenimentul (tehnicile raportate de agent) devine mai precisa:
 * executia de pe un mediu amovibil (T1091) si tehnicile de persistenta efectiv vazute.
 */
export const behaviorLabel = (rule: string, event?: Record<string, unknown>) => {
  const mitre = Array.isArray(event?.mitre) ? (event.mitre as unknown[]).filter((m): m is string => typeof m === "string") : [];
  if (rule === "exec_from_writable" && mitre.includes("T1091")) return "Execution from removable media · T1091";
  if (rule === "persistence" && mitre.length) return `Persistence in startup files · ${mitre[0]}${mitre.length > 1 ? ` +${mitre.length - 1}` : ""}`;
  if (rule === "c2_connection" && mitre.length) return `Connection to a known C2 address · ${mitre.join(" · ")}`;
  return BEHAVIOR_LABEL[rule] ?? `Behavior detection · ${rule.replaceAll("_", " ")}`;
};
export const incidentLabel = (kind: string, event?: Record<string, unknown>) => {
  const rule = behaviorRule(kind);
  return rule ? behaviorLabel(rule, event) : (INCIDENT_LABEL[kind] ?? kind);
};

const COMMAND_LABEL: Record<string, string> = {
  request_snapshot: "Snapshot requested",
  restore: "Restore requested",
  reconnect: "New session requested",
  rekey: "Full Hybrid Rekey requested",
  quarantine: "Quarantine notice queued",
  usb_trust_list: "Known USB devices sent to the agent",
  usb_unlock: "USB lockdown lift sent to the agent",
  usb_lock: "USB lockdown re-imposed on the agent",
  kill_process: "Process kill sent to the agent",
  remove_persistence: "Persistence removal sent to the agent",
  net_isolate: "Network isolation re-imposed on the agent",
  net_release: "Network isolation lift sent to the agent",
};

/** `pid 123` sau `pid 123 · <nume>` din detaliile unei intrari de audit. */
const pidOf = (d: Record<string, unknown>) => `pid ${s(d.pid)}${s(d.name) ? ` · ${s(d.name)}` : ""}`;
const pathsOf = (d: Record<string, unknown>) => (Array.isArray(d.paths) ? d.paths.map(s).filter(Boolean) : []);

const STATE_TONE = (state: string): Tone => STATE_META[state as SecurityState]?.tone ?? "neutral";

export function auditToItem(a: AuditDto): FeedItem {
  const d = a.detail;
  const base = {
    key: `a${a.id}`,
    at: Date.parse(a.at),
    provenance: "observed" as const,
    source: a.actor,
    deviceId: a.device_id ?? undefined,
    kind: a.action,
  };
  switch (a.action) {
    case "enrolled":
      return { ...base, tone: "neutral", title: "Device enrolled", detail: `certificate ${short(d.fingerprint)}…` };
    case "certificate_rotated":
      return { ...base, tone: "neutral", title: "Certificate rotated", detail: `certificate ${short(d.fingerprint)}…` };
    case "session_started":
      return {
        ...base,
        tone: "crypto",
        title: "Session started",
        detail: `lease generation ${s(d.generation)} on ${a.actor}`,
        correlation: s(d.connection_id),
        nodeId: a.actor,
      };
    case "state_changed":
      return {
        ...base,
        tone: STATE_TONE(s(d.to)),
        title: `State: ${s(d.from)} → ${s(d.to)}`,
        detail: s(d.reason),
      };
    case "incident_opened":
      return { ...base, tone: "suspicious", title: "Incident opened", detail: incidentLabel(s(d.kind)), correlation: s(d.event_id) };
    case "incidents_resolved":
      return { ...base, tone: "neutral", title: "Incidents marked remediated", detail: `${s(d.count)} incident(s)` };
    case "command_created":
      return {
        ...base,
        tone: s(d.action) === "restore" ? "recovering" : s(d.action) === "quarantine" ? "quarantined" : "neutral",
        title: COMMAND_LABEL[s(d.action)] ?? `Command: ${s(d.action)}`,
        detail: `command ${short(d.command_id)}`,
        correlation: s(d.command_id),
      };
    case "command_result":
      return {
        ...base,
        tone: s(d.status) === "acked" ? "neutral" : "quarantined",
        title: `Command ${s(d.status)}`,
        detail: `command ${short(d.command_id)}`,
        correlation: s(d.command_id),
        background: true,
      };
    case "snapshot_complete":
      return { ...base, tone: "neutral", title: "Snapshot verified by the node", detail: `root ${short(d.root)}…` };
    case "snapshot_failed":
      return { ...base, tone: "quarantined", title: "Snapshot rejected", detail: s(d.reason) };
    case "baseline_approved":
      return d.by_policy
        ? {
            ...base,
            tone: "trusted",
            title: `Baseline v${s(d.version)} approved by policy`,
            detail: `${Array.isArray(d.added) ? d.added.map(s).join(", ") : ""} analysed clean · root ${short(d.root)}…`,
          }
        : { ...base, tone: "trusted", title: `Baseline v${s(d.version)} approved`, detail: `root ${short(d.root)}…` };
    case "restore_verified":
      return {
        ...base,
        tone: "recovering",
        title: "Restore verified",
        detail: `root ${short(d.root)}… equals the approved baseline · ${s(d.removed_total)} unapproved file(s) removed`,
        correlation: s(d.command_id),
      };
    case "restore_failed":
      return { ...base, tone: "quarantined", title: "Restore not verified", detail: `root ${short(d.root)}…`, correlation: s(d.command_id) };
    case "restore_removed_file":
      return { ...base, tone: "recovering", title: "Unapproved file removed", detail: s(d.path), correlation: s(d.command_id) };
    case "reintegration_refused":
      return {
        ...base,
        tone: "suspicious",
        title: "Reintegration refused",
        detail: Array.isArray(d.reasons) ? d.reasons.map(s).join("; ") : undefined,
      };
    case "lab_reset":
      return {
        ...base,
        tone: "neutral",
        title: "Lab reset",
        detail: `${s(d.incidents_resolved)} incident(s) closed · ${s(d.commands_expired)} command(s) expired · pending until the next Connect`,
      };
    case "usb_trusted":
      return {
        ...base,
        tone: "trusted",
        title: `USB device added: ${s(d.label)}`,
        detail: `${s(d.vendor_id)}:${s(d.product_id)} · serial ${s(d.serial)} · content root ${short(d.content_root)}… · decided on the node`,
      };
    case "usb_lockdown_engaged":
      return { ...base, tone: "quarantined", title: "USB blocked on the endpoint", detail: "a malicious device was ejected by the agent; only the node can lift the lockdown", correlation: s(d.event_id) };
    case "usb_lockdown_reasserted":
      return { ...base, tone: "quarantined", title: "USB lockdown re-imposed", detail: s(d.reason), correlation: s(d.event_id) };
    case "usb_attach_refused":
      return {
        ...base,
        tone: "suspicious",
        title: `USB device refused: ${s(d.label)}`,
        detail: `${s(d.vendor_id)}:${s(d.product_id)} · USB is blocked; identified only, not mounted`,
        correlation: s(d.event_id),
      };
    case "usb_unlock_requested":
      return { ...base, tone: "neutral", title: "USB lockdown lift requested", detail: "sent to the agent over AHPQ", correlation: s(d.command_id) };
    case "usb_unlock_refused":
      return { ...base, tone: "suspicious", title: "USB lockdown lift refused", detail: s(d.reason) };
    case "usb_lockdown_lifted":
      return { ...base, tone: "trusted", title: "USB unblocked", detail: "the agent applied the node's decision", correlation: s(d.command_id) };
    case "net_isolation_engaged":
      return {
        ...base,
        tone: "quarantined",
        title: "Network isolated (simulated)",
        detail: `engaged by the agent after ${s(d.rule_id).replaceAll("_", " ")}; only the Security Nodes stay reachable; only the node lifts it`,
        correlation: s(d.event_id),
      };
    case "net_isolation_reasserted":
      return { ...base, tone: "quarantined", title: "Network isolation re-imposed", detail: s(d.reason), correlation: s(d.event_id) };
    case "net_isolation_adopted":
      // Agentul o aplica, dar detectia nu a ajuns la nod: nodul o inregistreaza ca sa o poata ridica.
      return {
        ...base,
        tone: "quarantined",
        title: "Network isolation adopted by the node",
        detail: `reported by the agent (${s(d.rule_id).replaceAll("_", " ") || "network rule"}) without its detection; the node records it and lifts it under the same conditions`,
        correlation: s(d.event_id),
      };
    case "net_connection_refused": {
      // Izolarea e simulata: nimic nu refuza conexiunea; procesul e oprit dupa ce s-a conectat.
      const outcome = s(d.outcome);
      return {
        ...base,
        tone: "suspicious",
        title: `Connection during isolation: ${s(d.remote)}`,
        detail: `${pidOf(d)} · ${
          outcome === "killed" || !outcome
            ? "the process connected, then the agent killed it (simulated isolation, no firewall)"
            : outcome === "gone"
              ? "the process connected and had already exited"
              : "the process connected and could not be killed by the agent"
        }`,
        correlation: s(d.event_id),
      };
    }
    case "net_release_requested":
      return { ...base, tone: "neutral", title: "Network isolation lift requested", detail: "sent to the agent over AHPQ", correlation: s(d.command_id) };
    case "net_release_refused":
      return { ...base, tone: "suspicious", title: "Network isolation lift refused", detail: s(d.reason) };
    case "net_isolation_lifted":
      return { ...base, tone: "trusted", title: "Network isolation lifted", detail: "the agent applied the node's decision", correlation: s(d.command_id) };
    case "process_kill_requested":
      return { ...base, tone: "neutral", title: "Flagged process: kill ordered by the node", detail: `${pidOf(d)} · sent to the agent over AHPQ`, correlation: s(d.command_id) };
    case "process_killed":
      return { ...base, tone: "recovering", title: "Flagged process killed", detail: `${pidOf(d)}${s(d.outcome) ? ` · ${s(d.outcome)}` : ""}${s(d.detail) ? ` · ${s(d.detail)}` : ""}`, correlation: s(d.command_id) };
    case "process_kill_refused":
      // Refuzul vine de la nod (proces neraportat) sau de la agent (garda opririi).
      return { ...base, tone: "suspicious", title: "Process kill refused", detail: `${pidOf(d)}${s(d.reason ?? d.detail) ? ` · ${s(d.reason ?? d.detail)}` : ""}`, correlation: s(d.command_id) };
    case "incidents_folded": {
      const folded = Array.isArray(d.incidents) ? (d.incidents as { kind?: unknown }[]).map((i) => s(i.kind)).filter(Boolean) : [];
      return {
        ...base,
        tone: "neutral",
        title: "Incidents folded into the behavior detection",
        detail: `${folded.join(", ") || "file incidents"} · same files, same attack (one incident)`,
        correlation: s(d.event_id),
      };
    }
    case "persistence_removal_requested": {
      const paths = pathsOf(d);
      return { ...base, tone: "neutral", title: "Persistence removal ordered by the node", detail: `${paths.length} artifact${paths.length === 1 ? "" : "s"} · sent to the agent over AHPQ`, correlation: s(d.command_id) };
    }
    case "persistence_removed": {
      const paths = pathsOf(d);
      // `outcome`: `acked` (agentul a mutat artefactele) sau `failed` (nimic garantat mutat).
      if (s(d.outcome) && s(d.outcome) !== "acked")
        return {
          ...base,
          tone: "suspicious",
          title: "Persistence removal failed",
          detail: `${paths.length ? `${paths.join(", ")} · ` : ""}${s(d.detail) || "the agent did not confirm the removal"}`,
          correlation: s(d.command_id),
        };
      return { ...base, tone: "recovering", title: "Persistence moved to the agent's vault", detail: paths.length ? paths.join(", ") : s(d.detail), correlation: s(d.command_id) };
    }
    case "baseline_auto_approval_refused":
      return { ...base, tone: "suspicious", title: "Baseline not updated by policy", detail: `${s(d.path)} · ${s(d.reason)}` };
    case "revoked":
      return { ...base, tone: "quarantined", title: "Device revoked" };
    case "connection_rejected":
      return { ...base, tone: "quarantined", title: "Connection rejected before AHPQ", detail: s(d.reason) };
    default:
      return { ...base, tone: "neutral", title: a.action };
  }
}

function describeEvent(ev: Record<string, unknown>): { title: string; detail: string; tone: Tone } {
  switch (ev.kind) {
    case "file_integrity": {
      const changes = Array.isArray(ev.changes) ? (ev.changes as { path: string; change: string }[]) : [];
      return {
        title: "Monitored directory changed",
        detail: `${changes.map((c) => `${c.change} ${c.path}`).join(", ") || "no listed change"} · root ${short(ev.root)}…`,
        tone: "neutral",
      };
    }
    case "scan_failed":
      return { title: "Integrity scan failed", detail: s(ev.reason), tone: ev.violation ? "quarantined" : "suspicious" };
    case "usb": {
      const dev = (ev.device ?? {}) as Record<string, unknown>;
      const unknown = ev.verdict === "unknown";
      return {
        title: `USB ${s(ev.action)} · ${unknown ? "not on the allowlist" : "allowlisted"}`,
        detail: `${s(dev.vendor_id)}:${s(dev.product_id)}${ev.simulated ? " · demo fixture" : ""} · identifiers only, no content scan`,
        tone: unknown && ev.action === "attached" ? "suspicious" : "neutral",
      };
    }
    case "url":
      return {
        title: `URL checked · ${s(ev.verdict)}`,
        detail: `${s(ev.host) || "no host"} · local list v${s(ev.list_version)}, no DNS, no download`,
        tone: ev.verdict === "blocked" ? "suspicious" : "neutral",
      };
    case "file_scan": {
      const checks = Array.isArray(ev.checks) ? (ev.checks as { passed: boolean; id: string }[]) : [];
      const failed = checks.filter((c) => !c.passed).map((c) => c.id.replace(/^(owasp|hash|yara|content)\./, ""));
      return {
        title: `File analysed: ${s(ev.path)} · ${s(ev.verdict)}`,
        detail: `${failed.length ? `failed ${failed.join(", ")}` : `${checks.length} checks passed`}${ev.contained ? " · moved to the agent quarantine vault" : ""}`,
        tone: ev.verdict === "malicious" ? "quarantined" : ev.verdict === "suspicious" ? "suspicious" : "neutral",
      };
    }
    case "usb_scan": {
      const dev = (ev.device ?? {}) as Record<string, unknown>;
      const checks = Array.isArray(ev.checks) ? (ev.checks as { passed: boolean; id: string }[]) : [];
      const failed = checks.filter((c) => !c.passed).map((c) => c.id.replace(/^usb\./, ""));
      const attached = ev.action === "attached";
      const how = attached ? `${ev.known ? "known" : "new"} device · ${ev.fast_path ? "same content as verified" : `${s(ev.files)} files`}` : "inventory updated";
      const failedChecks = failed.filter((id) => id !== "known");
      return {
        title: attached ? `USB stick analysed · ${s(ev.verdict)}${ev.ejected ? " · ejected, USB blocked" : ""}` : "USB stick removed",
        detail: `${s(dev.vendor_id)}:${s(dev.product_id)} · ${how}${failedChecks.length ? ` · failed ${failedChecks.join(", ")}` : ""} · inventory root ${short(ev.inventory_root)}…`,
        tone: !attached ? "neutral" : ev.verdict === "malicious" ? "quarantined" : ev.verdict === "suspicious" ? "suspicious" : "neutral",
      };
    }
    case "usb_refused": {
      const dev = (ev.device ?? {}) as Record<string, unknown>;
      return {
        title: `USB device refused · ${s(ev.label) || "unknown device"}`,
        detail: `${s(dev.vendor_id)}:${s(dev.product_id)} · USB is blocked; identified only, not mounted or read`,
        tone: "suspicious",
      };
    }
    case "queue_overflow":
      return { title: "Agent queue overflow", detail: `${s(ev.dropped)} event(s) dropped`, tone: "suspicious" };
    case "net_refused": {
      const proc = ev.process && typeof ev.process === "object" ? (ev.process as Record<string, unknown>) : undefined;
      const outcome = s(ev.outcome) || "killed";
      return {
        title: `Connection during isolation · ${s(ev.remote)}`,
        detail: `${proc ? `process ${s(proc.pid)} · ` : ""}host network isolated (simulated); ${
          outcome === "killed" ? "killed by the agent after connecting" : outcome === "gone" ? "already exited" : "the agent could not kill it"
        }`,
        tone: "suspicious",
      };
    }
    case "behavior": {
      const mitre = Array.isArray(ev.mitre) ? ev.mitre.map(s).join(" · ") : "";
      const files = Array.isArray(ev.paths) ? ev.paths.length : 0;
      const proc = ev.process && typeof ev.process === "object" ? (ev.process as Record<string, unknown>) : undefined;
      const exe = proc ? s(proc.exe).split("/").pop() : "";
      return {
        title: `Behavior detected: ${behaviorLabel(s(ev.rule_id), ev)} · ${s(ev.verdict)}`,
        detail: `${mitre ? `MITRE ATT&CK ${mitre} · ` : ""}${files} file${files === 1 ? "" : "s"} involved · ${
          proc ? `process ${s(proc.pid)}${exe ? ` (${exe})` : ""}` : "process not attributed"
        }`,
        tone: ev.verdict === "malicious" ? "quarantined" : "suspicious",
      };
    }
    default:
      return { title: `Security event: ${s(ev.kind)}`, detail: "", tone: "neutral" };
  }
}

/** Telemetria care devine intrare in cronologie (mesajele AHPQ merg in tranzactii). */
export function telemetryToItem(t: TelemetryDto): FeedItem | null {
  const d = t.detail;
  const base = {
    key: `t${t.id}`,
    at: Date.parse(t.at),
    provenance: "observed" as const,
    source: t.node,
    deviceId: t.device_id ?? undefined,
    kind: t.kind,
  };
  switch (t.kind) {
    case "security_event": {
      if (d.duplicate) return null;
      const ev = (d.event ?? {}) as Record<string, unknown>;
      return { ...base, ...describeEvent(ev), kind: `event_${s(ev.kind)}`, correlation: s(d.event_id), nodeId: t.node };
    }
    case "access_decision":
      return {
        ...base,
        tone: d.granted ? "trusted" : "quarantined",
        title: d.granted ? "Protected resource: access granted" : "Protected resource: access denied",
        detail: Array.isArray(d.reasons) && d.reasons.length ? d.reasons.map(s).join(", ") : undefined,
      };
    case "restore_streamed":
      return {
        ...base,
        tone: "recovering",
        title: "Baseline files sent to the agent",
        detail: `${s(d.files)} file(s), ${s(d.bytes)} bytes over the AHPQ channel`,
        correlation: s(d.command_id),
        nodeId: t.node,
      };
    case "ahpq_record_rejected":
      return { ...base, tone: "suspicious", title: "AHPQ record rejected", detail: `${s(d.total)} on this connection` };
    default:
      return null;
  }
}

export function accessFromTelemetry(t: TelemetryDto): AccessObservation | null {
  if (t.kind !== "access_decision") return null;
  return {
    at: Date.parse(t.at),
    granted: t.detail.granted === true,
    reasons: Array.isArray(t.detail.reasons) ? t.detail.reasons.map(s) : [],
  };
}

/** Fereastra in care o comanda `rekey` explica tranzactia care urmeaza. */
const REQUEST_WINDOW_MS = 20_000;

export interface ExchangeState {
  byTransaction: Record<string, Exchange>;
  /** Tranzactiile in ordinea primei observatii. */
  order: string[];
  /** Ultima cerere explicita de rekey, per dispozitiv. */
  rekeyRequestedAt: Record<string, number>;
}

export const emptyExchanges = (): ExchangeState => ({ byTransaction: {}, order: [], rekeyRequestedAt: {} });

const MAX_EXCHANGES = 120;

/** Aplica un lot de intrari, in ordinea in care au fost inregistrate. Nu modifica starea primita. */
export function reduceExchanges(state: ExchangeState, audit: AuditDto[], telemetry: TelemetryDto[]): ExchangeState {
  const rekeyRequestedAt = { ...state.rekeyRequestedAt };
  for (const a of audit)
    if (a.action === "command_created" && a.detail.action === "rekey" && a.device_id) rekeyRequestedAt[a.device_id] = Date.parse(a.at);

  const byTransaction = { ...state.byTransaction };
  let order = state.order;
  for (const t of telemetry) {
    if (!t.device_id) continue;
    const at = Date.parse(t.at);
    if (t.kind === "ahpq_control") {
      const d = t.detail;
      const transaction = s(d.transaction);
      const step = n(d.step);
      if (!transaction || !step || step < 1 || step > 6) continue;
      const op = d.op === "init" ? "init" : "rekey";
      let ex = byTransaction[transaction];
      if (!ex) {
        const asked = rekeyRequestedAt[t.device_id];
        ex = {
          transaction,
          deviceId: t.device_id,
          node: t.node,
          connectionId: t.connection_id ?? undefined,
          session: s(d.session),
          op,
          baseEpoch: n(d.base_epoch) ?? 0,
          targetEpoch: n(d.target_epoch) ?? 0,
          messages: Array.from({ length: 6 }, () => undefined),
          // Un handshake conteaza ca operatie de prezentat numai daca a dus la o
          // sesiune (nodul il coreleaza cu o conexiune doar dupa acordarea
          // lease-ului); un rekey numai daca a fost cerut explicit.
          requested: op === "init" ? !!t.connection_id : asked !== undefined && at >= asked && at - asked < REQUEST_WINDOW_MS,
          firstAt: at,
        };
        order = [...order, transaction];
      } else ex = { ...ex, messages: [...ex.messages] };
      const msg: ExchangeMessage = {
        step,
        name: s(d.name),
        direction: d.direction === "node_to_agent" ? "node_to_agent" : "agent_to_node",
        at,
        frameLen: n(d.frame_len) ?? 0,
        accepted: d.accepted !== false,
      };
      ex.messages[step - 1] = msg;
      byTransaction[transaction] = ex;
    } else if (t.kind === "ahpq_epoch") {
      const epoch = n(t.detail.epoch);
      // Epoca activata apartine celei mai recente tranzactii a conexiunii care o tinteste.
      for (let i = order.length - 1; i >= 0; i--) {
        const ex = byTransaction[order[i]];
        if (ex.deviceId === t.device_id && ex.targetEpoch === epoch && ex.connectionId === (t.connection_id ?? undefined)) {
          if (!ex.activatedAt) byTransaction[order[i]] = { ...ex, activatedAt: at };
          break;
        }
      }
    }
  }
  if (order.length > MAX_EXCHANGES) {
    const drop = order.slice(0, order.length - MAX_EXCHANGES);
    order = order.slice(-MAX_EXCHANGES);
    for (const t of drop) delete byTransaction[t];
  }
  return { byTransaction, order, rekeyRequestedAt };
}

export const exchangeComplete = (ex: Exchange) => ex.messages.every((m) => m?.accepted) && ex.activatedAt !== undefined;
export const exchangeSeen = (ex: Exchange) => ex.messages.filter(Boolean).length;

/** Cea mai recenta tranzactie a unui dispozitiv (optional: numai cele cerute explicit). */
export function latestExchange(state: ExchangeState, deviceId: string, requestedOnly = false): Exchange | undefined {
  for (let i = state.order.length - 1; i >= 0; i--) {
    const ex = state.byTransaction[state.order[i]];
    if (ex.deviceId === deviceId && (!requestedOnly || ex.requested)) return ex;
  }
  return undefined;
}

/** Intrarea de cronologie pentru o tranzactie incheiata. */
export function exchangeToItem(ex: Exchange): FeedItem {
  const done = exchangeComplete(ex);
  // Handshake fara lease: celalalt nod inca detine dispozitivul ("busy").
  const noLease = ex.op === "init" && !ex.connectionId;
  return {
    key: `x${ex.transaction}`,
    at: ex.activatedAt ?? ex.firstAt,
    provenance: "observed",
    source: ex.node,
    deviceId: ex.deviceId,
    nodeId: ex.node,
    kind: ex.op === "init" ? "exchange_init" : "exchange_rekey",
    tone: "crypto",
    title:
      ex.op === "init"
        ? noLease
          ? "AHPQ handshake · no lease granted"
          : `AHPQ handshake${done ? " · epoch 0 active" : ""}`
        : `Full Hybrid Rekey · epoch ${ex.baseEpoch} → ${ex.targetEpoch}${done ? "" : " (in progress)"}`,
    detail: noLease
      ? `${exchangeSeen(ex)}/6 messages observed by ${ex.node} · the session was not established (lease held elsewhere or refused)`
      : `${exchangeSeen(ex)}/6 messages observed by ${ex.node}${ex.op === "rekey" && !ex.requested ? " · automatic" : ""}`,
    background: !ex.requested,
    correlation: ex.transaction,
  };
}
