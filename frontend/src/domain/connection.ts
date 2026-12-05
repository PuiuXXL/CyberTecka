// Prima legatura endpoint → Security Node, reconstruita numai din ce a
// inregistrat nodul (Bob):
//   1. mTLS 1.3 incheiat si admiterea zero trust: telemetria `peer_admitted`
//      (lantul CA, EKU clientAuth, rolul din SAN si allowlist-ul din PostgreSQL);
//   2. handshake-ul AHPQ in sase mesaje: telemetria `ahpq_control`, op `init`;
//   3. lease-ul: auditul `session_started` (generatia, conexiunea);
//   4. inchiderea: telemetria `session_closed`.
// Functii pure: nu inventeaza nimic. O etapa neinregistrata ramane lipsa.

import type { AuditDto, TelemetryDto } from "./feed";
import type { Exchange, ExchangeMessage } from "./types";

export interface ConnectionAttempt {
  /** Cheie stabila: `c<id telemetrie peer_admitted>`. */
  key: string;
  deviceId: string;
  node: string;
  /** Handshake-ul TLS 1.3 tocmai se incheiase (ceasul nodului). */
  tlsAt: number;
  /** Allowlist-ul a acceptat certificatul. */
  admittedAt: number;
  tls: {
    version?: string;
    suite?: string;
    group?: string;
    peerAddr?: string;
    identity?: string;
    fingerprint?: string;
    checks: string[];
  };
  /** Tranzactia AHPQ de initializare a acestei conexiuni. */
  transaction?: string;
  sessionAt?: number;
  generation?: number;
  connectionId?: string;
  closedAt?: number;
  closeReason?: string;
}

export interface ConnectionState {
  /** Cele mai recente incercari, per dispozitiv, in ordinea admiterii. */
  byDevice: Record<string, ConnectionAttempt[]>;
  /**
   * Observatii ale unei conexiuni sosite inaintea admiterii ei (nodul scrie
   * admiterea dupa lease, iar fluxul poate livra randurile in alte loturi).
   */
  early: Record<string, Partial<ConnectionAttempt>>;
}

export const emptyConnections = (): ConnectionState => ({ byDevice: {}, early: {} });

const KEEP = 8;
const KEEP_EARLY = 64;
/** Toleranta intre ceasurile aceluiasi nod (telemetrie scrisa din procese/fire diferite). */
const SKEW_MS = 1_000;
/** Cat poate dura, cel mult, de la admitere pana la lease (handshake AHPQ inclus). */
const ADOPT_MS = 10_000;

const str = (v: unknown): string | undefined => (typeof v === "string" && v ? v : undefined);
const num = (v: unknown): number | undefined => (typeof v === "number" ? v : undefined);

/**
 * Aplica un lot din flux. Nu modifica starea primita. Corelarea se face dupa
 * `connection_id` (admiterea, mesajele AHPQ, lease-ul si inchiderea unei
 * sesiuni il poarta toate), deci ordinea loturilor nu conteaza. O incercare
 * fara lease (alt nod il detine) nu are conexiune: mesajele ei se leaga de
 * cea mai recenta admitere a aceluiasi nod.
 */
export function reduceConnections(state: ConnectionState, audit: AuditDto[], telemetry: TelemetryDto[]): ConnectionState {
  const byDevice = { ...state.byDevice };
  const early = { ...state.early };
  let changed = false;

  /** Aplica `patch` incercarii cu aceasta conexiune sau il pastreaza pana la admitere. */
  const patchConnection = (device: string, connection: string, patch: Partial<ConnectionAttempt>) => {
    const list = byDevice[device];
    const i = list ? list.findLastIndex((a) => a.connectionId === connection) : -1;
    changed = true;
    if (i >= 0) {
      const next = [...list];
      next[i] = { ...next[i], ...patch };
      byDevice[device] = next;
    } else early[connection] = { ...early[connection], ...patch };
  };

  for (const t of telemetry) {
    const device = t.device_id;
    if (!device) continue;
    const at = Date.parse(t.at);
    const connection = t.connection_id ?? undefined;
    if (t.kind === "peer_admitted") {
      const key = `c${t.id}`;
      if (byDevice[device]?.some((a) => a.key === key)) continue;
      const d = t.detail;
      const attempt: ConnectionAttempt = {
        key,
        deviceId: device,
        node: t.node,
        tlsAt: str(d.tls_at) ? Date.parse(d.tls_at as string) : at,
        admittedAt: at,
        tls: {
          version: str(d.tls_version),
          suite: str(d.tls_suite),
          group: str(d.tls_group),
          peerAddr: str(d.peer_addr),
          identity: str(d.identity),
          fingerprint: str(d.fingerprint),
          checks: Array.isArray(d.checks) ? d.checks.filter((c): c is string => typeof c === "string") : [],
        },
        connectionId: connection,
        ...(connection ? early[connection] : undefined),
      };
      if (connection) delete early[connection];
      changed = true;
      // Admiterile se scriu dupa lease: ordinea se pastreaza dupa momentul real.
      byDevice[device] = [...(byDevice[device] ?? []), attempt].sort((a, b) => a.admittedAt - b.admittedAt).slice(-KEEP);
    } else if (t.kind === "ahpq_control" && t.detail.op === "init") {
      const transaction = str(t.detail.transaction);
      if (!transaction) continue;
      if (connection) patchConnection(device, connection, { transaction });
      else {
        // Fara lease: cea mai recenta admitere fara conexiune a aceluiasi nod.
        const list = byDevice[device];
        const i = list ? list.findLastIndex((a) => a.node === t.node && !a.connectionId && a.admittedAt <= at + SKEW_MS) : -1;
        if (i >= 0 && !list[i].transaction) {
          changed = true;
          const next = [...list];
          next[i] = { ...next[i], transaction };
          byDevice[device] = next;
        }
      }
    } else if (t.kind === "session_closed" && connection) {
      patchConnection(device, connection, { closedAt: at, closeReason: str(t.detail.reason) });
    }
  }

  for (const a of audit) {
    const connection = str(a.detail.connection_id);
    if (a.action !== "session_started" || !a.device_id || !connection) continue;
    const at = Date.parse(a.at);
    const list = byDevice[a.device_id];
    // Admitere scrisa fara conexiune (inainte de lease, de nodurile mai vechi):
    // lease-ul aceluiasi nod, in cateva secunde dupa ea, ii apartine.
    if (list && !list.some((x) => x.connectionId === connection)) {
      const i = list.findLastIndex((x) => x.node === a.actor && !x.connectionId && !x.sessionAt && x.admittedAt <= at + SKEW_MS && at - x.admittedAt < ADOPT_MS);
      if (i >= 0) {
        const next = [...list];
        next[i] = { ...next[i], connectionId: connection, ...early[connection] };
        delete early[connection];
        byDevice[a.device_id] = next;
      }
    }
    patchConnection(a.device_id, connection, { sessionAt: at, generation: num(a.detail.generation) });
  }

  if (!changed) return state;
  const keys = Object.keys(early);
  for (const k of keys.slice(0, Math.max(0, keys.length - KEEP_EARLY))) delete early[k];
  return { byDevice, early };
}

export const latestAttempt = (state: ConnectionState, deviceId: string): ConnectionAttempt | undefined => state.byDevice[deviceId]?.at(-1);

export function findAttempt(state: ConnectionState, deviceId: string, key: string): ConnectionAttempt | undefined {
  return state.byDevice[deviceId]?.find((a) => a.key === key);
}

// --- Redarea pas cu pas a unei conectari observate ---

/** mTLS, admitere, cele sase mesaje AHPQ, lease. */
export const FLOW_STEPS = 9;
export const FLOW_AHPQ_FIRST = 2;
export const FLOW_LEASE = 8;

export type FlowPhase = "mtls" | "admission" | "ahpq" | "session";

export const phaseOfStep = (i: number): FlowPhase => (i === 0 ? "mtls" : i === 1 ? "admission" : i === FLOW_LEASE ? "session" : "ahpq");

/** Mesajul AHPQ redat la pasul `i`, daca a fost observat. */
export const flowMessage = (ex: Exchange | undefined, i: number): ExchangeMessage | undefined =>
  i >= FLOW_AHPQ_FIRST && i < FLOW_LEASE ? ex?.messages[i - FLOW_AHPQ_FIRST] : undefined;

/** Pasul `i` se poate dezvalui numai daca nodul l-a inregistrat. */
export function flowStepObserved(a: ConnectionAttempt, ex: Exchange | undefined, i: number): boolean {
  if (i <= 1) return true;
  if (i < FLOW_LEASE) return !!flowMessage(ex, i);
  return a.sessionAt !== undefined;
}

/** Cat a durat, dupa ceasul nodului: de la TLS incheiat pana la lease. */
export function attemptDuration(a: ConnectionAttempt): number | undefined {
  return a.sessionAt !== undefined ? Math.max(0, a.sessionAt - a.tlsAt) : undefined;
}

const CLOSE_REASON: Record<string, string> = {
  "agent closed the session": "the agent closed the session",
  "no heartbeat: device offline": "no heartbeat; the node closed the session",
  "closed administratively or superseded": "closed by the node or replaced by a newer session",
};
export const closeReasonLabel = (r?: string) => (r ? (CLOSE_REASON[r] ?? r) : "reason not reported");
