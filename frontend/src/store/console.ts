// Starea consolei: ce a trimis adaptorul (stare, flux, detalii) plus
// selectia si comportamentul prezentarii. Sursa datelor si modul de
// prezentare sunt dimensiuni independente; pauza si viteza afecteaza numai
// explicatiile si animatiile, niciodata laboratorul.

import { create } from "zustand";
import { createAdapter, type AdapterSink, type SystemAdapter } from "@/api";
import {
  accessFromTelemetry,
  auditToItem,
  emptyExchanges,
  exchangeToItem,
  reduceExchanges,
  telemetryToItem,
  type ExchangeState,
} from "@/domain/feed";
import {
  emptyConnections,
  findAttempt,
  FLOW_LEASE,
  FLOW_STEPS,
  flowMessage,
  flowStepObserved,
  latestAttempt,
  reduceConnections,
  type ConnectionState,
} from "@/domain/connection";
import { momentForExchange, momentForItem, type Moment } from "@/domain/guide";
import { infer } from "@/domain/infer";
import { approvedPaths, hasProcess, isReplayable, scriptFor, tickOf, TICK_MS, totalTicks } from "@/domain/analysis";
import { requestTarget, type ActionRequest, type ActionResult } from "@/domain/scenarios";
import {
  RESOURCE_ID,
  STORE_ID,
  type AccessObservation,
  type ConnectionStatus,
  type DeviceDetail,
  type FeedItem,
  type InspectorTab,
  type Pulse,
  type SecurityState,
  type Selection,
  type SystemSnapshot,
} from "@/domain/types";

export type Mode = "guided" | "manual";
export type Speed = 0.5 | 1 | 2;

/** Redarea explicativa a unei tranzactii observate: cate mesaje sunt dezvaluite (0..6, 7 = epoca activa). */
export interface Replay {
  transaction: string;
  shown: number;
}

/** Redarea unei conectari observate: cati pasi (din `FLOW_STEPS`) sunt dezvaluiti. */
export interface Flow {
  attempt: string;
  shown: number;
  startedAt: number;
  /** Un pas nu a fost inregistrat la timp: redarea s-a incheiat fara el. */
  incomplete?: boolean;
  /** Redare ceruta din istoric, nu o conectare care tocmai are loc. */
  replay?: boolean;
}

/** Redarea pas cu pas a unei scanari a agentului (urma din `DeviceDetail.traces`). */
export interface AnalysisReplay {
  traceId: string;
  tick: number;
  total: number;
  /** Tick-ul pasului "Node decision": aici harta arata starea reala. */
  release: number;
  paused: boolean;
  /** O schimbare tocmai observata (nu o redare ceruta din istoric). */
  auto: boolean;
}

/** Starea afisata retinuta pana la decizia din redare. Numai prezentare: laboratorul nu asteapta. */
export interface Hold {
  state: SecurityState;
  until: number;
}

/** O injectare ceruta din consola retine starea pana soseste urma agentului. */
const PENDING_HOLD_MS = 12_000;
/** Cand se cere din nou detaliul dupa o injectare (urma apare dupa debounce + scanare). */
const TRACE_POLLS_MS = [700, 1_600, 3_000, 5_000];
const INJECTIONS = new Set(["inject_file", "behavior", "tamper", "add_file", "usb_insert", "usb_eject"]);

/** Dupa atat timp fara pasul urmator, redarea se incheie (etapele lipsa raman marcate). */
const FLOW_GIVE_UP_MS = 15_000;
/** O cerere `connect` fara admitere observata ramane afisata cel mult atat. */
export const CONNECT_REQUEST_MS = 20_000;

interface ConsoleState {
  adapter: SystemAdapter;
  /** Ce se afiseaza: ultimul snapshot, cu starile retinute de redari. */
  snapshot: SystemSnapshot | null;
  /** Ultimul snapshot primit, exact cum l-a trimis laboratorul. */
  rawSnapshot: SystemSnapshot | null;
  /** Redarile analizelor, per dispozitiv. */
  analyses: Record<string, AnalysisReplay>;
  holds: Record<string, Hold>;
  connection: ConnectionStatus;
  feed: FeedItem[];
  exchanges: ExchangeState;
  connections: ConnectionState;
  /** Cererile `connect` facute din consola, per dispozitiv (pana la admiterea observata). */
  connectRequests: Record<string, number>;
  /** Redarile conectarilor, per dispozitiv. */
  flows: Record<string, Flow>;
  access: Record<string, AccessObservation>;
  details: Record<string, DeviceDetail>;
  detailErrors: Record<string, string>;
  pulses: Pulse[];
  selection: Selection;
  tab: InspectorTab;
  mode: Mode;
  paused: boolean;
  speed: Speed;
  queue: Moment[];
  current: Moment | null;
  replay: Replay | null;
  busy: Record<string, boolean>;
  results: ActionResult[];
  /** Pana cand modul ghidat nu muta selectia sau fila alese de prezentator. */
  focusPinnedUntil: number;
  connect(): () => void;
  select(selection: Selection, tab?: InspectorTab): void;
  setTab(tab: InspectorTab): void;
  setMode(mode: Mode): void;
  setSpeed(speed: Speed): void;
  togglePause(): void;
  /** Trece la urmatorul moment din coada (sau inchide momentul curent). */
  next(): void;
  startReplay(transaction: string): void;
  advanceReplay(): void;
  /** Reda din nou o conectare observata a dispozitivului (implicit, ultima). */
  replayConnection(deviceId: string, attempt?: string): void;
  /** Un pas pentru fiecare conectare in curs de redare. */
  advanceFlows(): void;
  act(request: ActionRequest): Promise<ActionResult>;
  /** Porneste redarea unei urme; `auto` = schimbare tocmai observata (harta asteapta decizia). */
  startAnalysis(deviceId: string, traceId: string, auto?: boolean): void;
  toggleAnalysis(deviceId: string): void;
  skipAnalysis(deviceId: string): void;
  /** Un tick pentru fiecare redare care ruleaza. */
  advanceAnalyses(): void;
  refreshDetail(deviceId: string): Promise<void>;
  pulse(p: Omit<Pulse, "id">): void;
}

const MAX_FEED = 400;
const MAX_QUEUE = 12;
const FOCUS_PIN_MS = 25_000;
export const PULSE_MS = 1_300;
let nextId = 1;

/**
 * Intrarile unui flux sosesc in ordinea inregistrarii. Daca ceasul bazei de
 * date a fost candva inaintea ceasului consolei, o intrare veche nu trebuie
 * sa urce deasupra celor de dupa ea: pozitia ei nu depaseste intrarea urmatoare.
 */
function inOrder(items: FeedItem[]): FeedItem[] {
  let ceil = Date.now();
  const out = [...items];
  for (let i = out.length - 1; i >= 0; i--) {
    ceil = Math.min(out[i].at, ceil);
    out[i] = { ...out[i], rank: ceil - (out.length - 1 - i) * 0.0001 };
  }
  return out;
}

export const actionKey = (r: ActionRequest) => `${r.action}:${requestTarget(r)}`;

export const useConsole = create<ConsoleState>((set, get) => {
  const addItems = (items: FeedItem[]) => {
    if (!items.length) return;
    // Ceasul bazei de date poate fi inaintea ceasului consolei: ordinea nu
    // lasa o intrare veche sa stea deasupra celor noi.
    const now = Date.now();
    set((s) => {
      const old = new Map(s.feed.map((i) => [i.key, i]));
      const ranked = items.map((i) => ({ ...i, rank: old.get(i.key)?.rank ?? i.rank ?? Math.min(i.at, now) }));
      const seen = new Set(items.map((i) => i.key));
      return {
        feed: [...ranked, ...s.feed.filter((i) => !seen.has(i.key))].sort((a, b) => (b.rank ?? b.at) - (a.rank ?? a.at)).slice(0, MAX_FEED),
      };
    });
  };

  const enqueue = (moments: Moment[]) => {
    if (!moments.length || get().mode !== "guided") return;
    set((s) => {
      const known = new Set([s.current?.key, ...s.queue.map((m) => m.key)]);
      const queue = [...s.queue];
      // Aceeasi explicatie nu se repeta in coada pentru fiecare dispozitiv (de exemplu la failover).
      for (const m of moments) if (!known.has(m.key) && !queue.some((q) => q.title === m.title)) queue.push(m);
      return { queue: queue.slice(-MAX_QUEUE) };
    });
    if (!get().current && !get().paused) get().next();
  };

  /** Schimba selectia fara a o "fixa" (folosit de modul ghidat). */
  const focus = (selection: Selection, tab?: InspectorTab) => {
    set({ selection, ...(tab ? { tab } : {}) });
    if (selection?.type === "device") void get().refreshDetail(selection.id);
  };

  const nodeOf = (deviceId?: string) => get().snapshot?.devices.find((d) => d.id === deviceId)?.nodeId;

  /** Efecte vizuale pentru intrari noi (nu pentru istoric). */
  const animate = (item: FeedItem) => {
    const { pulse } = get();
    const node = item.nodeId ?? nodeOf(item.deviceId);
    if (item.kind.startsWith("event_") && item.deviceId && node) pulse({ from: item.deviceId, to: node, tone: item.tone });
    else if ((item.kind === "state_changed" || item.kind === "incident_opened") && node) pulse({ from: node, to: STORE_ID, tone: item.tone });
    else if (item.kind === "access_decision" && item.deviceId) {
      pulse({ from: item.deviceId, to: RESOURCE_ID, tone: item.tone, label: item.tone === "trusted" ? "granted" : "denied" });
      pulse({ from: RESOURCE_ID, to: STORE_ID, tone: "neutral" });
    } else if (item.kind === "restore_streamed" && item.deviceId && node)
      pulse({ from: node, to: item.deviceId, tone: "recovering", label: "baseline files" });
  };

  const detailTimers: Record<string, ReturnType<typeof setTimeout>> = {};
  const scheduleDetail = (deviceId: string) => {
    clearTimeout(detailTimers[deviceId]);
    detailTimers[deviceId] = setTimeout(() => void get().refreshDetail(deviceId), 250);
  };

  // --- Redarea analizelor si starea retinuta pe harta ---
  const consoleStart = Date.now();
  const seenTraces: Record<string, Set<string>> = {};
  /** Istoricul starilor reale, ca sa stim ce era afisat cand a inceput o schimbare. */
  const stateLog: Record<string, { at: number; state: SecurityState }[]> = {};
  const logStates = (raw: SystemSnapshot) => {
    for (const d of raw.devices) {
      const log = (stateLog[d.id] ??= []);
      if (log[log.length - 1]?.state !== d.state) log.push({ at: Date.now(), state: d.state });
      if (log.length > 20) log.shift();
    }
  };
  const stateAt = (deviceId: string, at: number): SecurityState | undefined => {
    const log = stateLog[deviceId] ?? [];
    return [...log].reverse().find((e) => e.at <= at)?.state ?? log[0]?.state;
  };
  const present = (raw: SystemSnapshot, holds: Record<string, Hold>): SystemSnapshot => {
    const now = Date.now();
    if (!Object.values(holds).some((h) => h.until > now)) return raw;
    return {
      ...raw,
      devices: raw.devices.map((d) => {
        const h = holds[d.id];
        return h && h.until > now && h.state !== d.state ? { ...d, state: h.state } : d;
      }),
    };
  };
  /** Afiseaza un snapshot nou; diferentele fata de cel afisat devin intrari si animatii. */
  const show = (snapshot: SystemSnapshot) => {
    const prev = get().snapshot;
    set({ snapshot });
    if (!prev) return;
    const { items, pulses } = infer(prev, snapshot);
    const made = items.map((i) => ({
      ...i,
      key: `i${nextId++}`,
      at: snapshot.at,
      provenance: "inferred" as const,
      source: "console",
    }));
    addItems(made);
    for (const p of pulses) get().pulse(p);
    enqueue(made.map(momentForItem).filter((m): m is Moment => !!m));
  };
  const setHolds = (holds: Record<string, Hold>) => {
    const now = Date.now();
    const kept = Object.fromEntries(Object.entries(holds).filter(([, h]) => h.until > now));
    set({ holds: kept });
    const raw = get().rawSnapshot;
    if (raw) show(present(raw, kept));
  };
  const releaseHold = (deviceId: string) => {
    const { [deviceId]: _gone, ...rest } = get().holds;
    if (_gone) setHolds(rest);
  };
  /** Urmele noi ale unui dispozitiv; o schimbare observata acum porneste redarea. */
  const noticeTraces = (deviceId: string, detail: DeviceDetail) => {
    const seen = seenTraces[deviceId];
    if (!seen) {
      // Prima citire: istoric, nu se reda singur.
      seenTraces[deviceId] = new Set(detail.traces.map((t) => t.id));
      return;
    }
    const fresh = detail.traces.filter((t) => !seen.has(t.id) && t.at >= consoleStart && isReplayable(t));
    for (const t of detail.traces) seen.add(t.id);
    // O detectie de proces (faza 2) are prioritate fata de analiza fisierului pe care l-a rulat:
    // incidentul nodului este al ei, iar analiza fisierului ramane in lista.
    const pick = fresh.find(hasProcess) ?? fresh[0];
    if (pick) get().startAnalysis(deviceId, pick.id, true);
  };

  const sink = (adapter: SystemAdapter): AdapterSink => {
    // Ignora mesajele unui adaptor oprit intre timp.
    const live = () => get().adapter === adapter;
    return {
      connection: (connection) => live() && set({ connection }),
      snapshot: (raw) => {
        if (!live()) return;
        logStates(raw);
        set({ rawSnapshot: raw });
        show(present(raw, get().holds));
      },
      feed: (audit, telemetry, backlog) => {
        if (!live()) return;
        const before = get().exchanges;
        const exchanges = reduceExchanges(before, audit, telemetry);
        const connBefore = get().connections;
        const connections = reduceConnections(connBefore, audit, telemetry);
        if (connections !== connBefore) {
          // O conectare noua, observata acum (nu din istoric): redarea porneste.
          const flows = { ...get().flows };
          const connectRequests = { ...get().connectRequests };
          for (const id of Object.keys(connections.byDevice)) {
            const now = latestAttempt(connections, id);
            if (!now || latestAttempt(connBefore, id)?.key === now.key) continue;
            delete connectRequests[id];
            if (!backlog) flows[id] = { attempt: now.key, shown: 0, startedAt: Date.now() };
          }
          set({ connections, flows, connectRequests });
        }
        const access = { ...get().access };
        for (const t of telemetry) {
          const obs = accessFromTelemetry(t);
          if (!obs || !t.device_id) continue;
          // Decizia inregistrata de resursa si proba facuta din consola descriu aceeasi cerere.
          const prev = access[t.device_id];
          const same = prev?.httpCode !== undefined && Math.abs(prev.at - obs.at) < 5_000 && prev.granted === obs.granted;
          access[t.device_id] = { ...obs, httpCode: same ? prev.httpCode : undefined };
        }
        set({ exchanges, access });

        const items = [
          ...inOrder(audit.map(auditToItem)),
          ...inOrder(telemetry.map(telemetryToItem).filter((i): i is FeedItem => !!i)),
          // O intrare per tranzactie atinsa de acest lot (cheia ei ramane stabila).
          ...exchanges.order
            .filter((tx) => exchanges.byTransaction[tx] !== before.byTransaction[tx])
            .map((tx) => exchangeToItem(exchanges.byTransaction[tx])),
        ];
        addItems(items);
        if (backlog) return;
        if (audit.length) adapter.refresh();

        const moments: Moment[] = [];
        for (const tx of exchanges.order) {
          const ex = exchanges.byTransaction[tx];
          if (!before.byTransaction[tx] && ex.requested) moments.push(momentForExchange(ex));
        }
        for (const item of items) {
          if (item.kind.startsWith("exchange_")) continue;
          animate(item);
          const m = momentForItem(item);
          if (m) moments.push(m);
        }
        enqueue(moments);

        // In modul manual, o tranzactie ceruta pentru dispozitivul selectat se reda imediat.
        const sel = get().selection;
        if (get().mode === "manual" && sel?.type === "device")
          for (const tx of exchanges.order) {
            const ex = exchanges.byTransaction[tx];
            if (!before.byTransaction[tx] && ex.requested && ex.deviceId === sel.id) get().startReplay(tx);
          }
        const touched = new Set([...audit.map((a) => a.device_id), ...telemetry.filter((t) => t.kind !== "ahpq_control").map((t) => t.device_id)]);
        for (const id of touched) if (id && (get().details[id] || (sel?.type === "device" && sel.id === id))) scheduleDetail(id);
      },
    };
  };

  return {
    adapter: createAdapter(),
    snapshot: null,
    rawSnapshot: null,
    analyses: {},
    holds: {},
    connection: { state: "connecting" },
    feed: [],
    exchanges: emptyExchanges(),
    connections: emptyConnections(),
    connectRequests: {},
    flows: {},
    access: {},
    details: {},
    detailErrors: {},
    pulses: [],
    selection: null,
    tab: "channel",
    // Bara de naratiune nu este afisata in aceasta etapa a consolei: modul ghidat
    // ar muta singur selectia, asa ca pornim in modul manual.
    mode: "manual",
    paused: false,
    speed: 1,
    queue: [],
    current: null,
    replay: null,
    busy: {},
    results: [],
    focusPinnedUntil: 0,

    connect() {
      const adapter = get().adapter;
      adapter.start(sink(adapter));
      return () => adapter.stop();
    },

    select(selection, tab) {
      focus(selection, tab);
      set({ focusPinnedUntil: selection ? Date.now() + FOCUS_PIN_MS : 0 });
    },
    setTab: (tab) => set({ tab, focusPinnedUntil: Date.now() + FOCUS_PIN_MS }),
    setMode: (mode) => set({ mode, queue: [], current: null, paused: false }),
    setSpeed: (speed) => set({ speed }),
    togglePause: () => {
      set((s) => ({ paused: !s.paused }));
      if (!get().paused && !get().current) get().next();
    },

    next() {
      const [current, ...queue] = get().queue;
      set({ current: current ?? null, queue });
      if (!current) return;
      // Momentul curent muta atentia (selectie, fila), dar nu peste prezentatorul
      // care tocmai lucreaza in inspector: atunci se schimba doar naratiunea.
      if (Date.now() >= get().focusPinnedUntil) {
        if (current.deviceId) focus({ type: "device", id: current.deviceId }, current.tab);
        else if (current.nodeId) focus({ type: "node", id: current.nodeId });
      }
      if (current.transaction) get().startReplay(current.transaction);
    },

    startReplay: (transaction) => set({ replay: { transaction, shown: 0 } }),
    advanceReplay() {
      const { replay, exchanges, pulse } = get();
      if (!replay) return;
      const ex = exchanges.byTransaction[replay.transaction];
      if (!ex || replay.shown >= 7) return;
      const msg = ex.messages[replay.shown];
      // Nu se dezvaluie un mesaj care nu a fost (inca) observat.
      if (replay.shown < 6 && !msg) return;
      if (replay.shown === 6 && !ex.activatedAt) return;
      if (msg)
        pulse({
          from: msg.direction === "agent_to_node" ? ex.deviceId : ex.node,
          to: msg.direction === "agent_to_node" ? ex.node : ex.deviceId,
          tone: "crypto",
          label: msg.name,
        });
      set({ replay: { transaction: replay.transaction, shown: replay.shown + 1 } });
    },

    replayConnection(deviceId, attempt) {
      const a = attempt ? findAttempt(get().connections, deviceId, attempt) : latestAttempt(get().connections, deviceId);
      if (a) set((s) => ({ flows: { ...s.flows, [deviceId]: { attempt: a.key, shown: 0, startedAt: Date.now(), replay: true } } }));
    },

    advanceFlows() {
      const { flows, connections, exchanges, pulse } = get();
      let next: Record<string, Flow> | null = null;
      for (const [deviceId, f] of Object.entries(flows)) {
        if (f.shown >= FLOW_STEPS) continue;
        const a = findAttempt(connections, deviceId, f.attempt);
        if (!a) continue;
        const ex = a.transaction ? exchanges.byTransaction[a.transaction] : undefined;
        if (!flowStepObserved(a, ex, f.shown)) {
          if (Date.now() - f.startedAt > FLOW_GIVE_UP_MS) (next ??= { ...flows })[deviceId] = { ...f, shown: FLOW_STEPS, incomplete: true };
          continue;
        }
        next ??= { ...flows };
        const i = f.shown;
        const msg = flowMessage(ex, i);
        if (i === 0) pulse({ from: deviceId, to: a.node, tone: "crypto", label: "mTLS 1.3" });
        else if (i === 1) pulse({ from: a.node, to: STORE_ID, tone: "neutral", label: "allowlist" });
        else if (msg)
          pulse({
            from: msg.direction === "agent_to_node" ? deviceId : a.node,
            to: msg.direction === "agent_to_node" ? a.node : deviceId,
            tone: "crypto",
            label: msg.name,
          });
        else if (i === FLOW_LEASE) pulse({ from: a.node, to: STORE_ID, tone: "trusted", label: a.generation ? `lease #${a.generation}` : "lease" });
        next[deviceId] = { ...f, shown: i + 1 };
      }
      if (next) set({ flows: next });
    },

    async act(request) {
      const key = actionKey(request);
      set((s) => ({ busy: { ...s.busy, [key]: true }, focusPinnedUntil: Date.now() + FOCUS_PIN_MS }));
      const pre = "device" in request ? get().snapshot?.devices.find((d) => d.name === request.device) : undefined;
      // O injectare: harta pastreaza starea de acum pana cand redarea analizei ajunge la decizie.
      const injecting = !!pre && INJECTIONS.has(request.action);
      if (injecting && pre) setHolds({ ...get().holds, [pre.id]: { state: pre.state, until: Date.now() + PENDING_HOLD_MS } });
      // Cererea apare imediat pe harta; admiterea reala o inlocuieste cand este observata.
      const alreadyOnline = pre?.link?.mode === "connect" && pre.session.online;
      if (request.action === "connect" && pre && !alreadyOnline) set((s) => ({ connectRequests: { ...s.connectRequests, [pre.id]: Date.now() } }));
      const result = await get().adapter.act(request);
      const device = "device" in request ? get().snapshot?.devices.find((d) => d.name === request.device) : undefined;
      // Un agent deja conectat raspunde cu nodul lui: nu urmeaza nicio conectare noua.
      const kept = request.action === "connect" && result.ok && !!(result.data as { node?: string | null } | undefined)?.node;
      if (device && (request.action === "disconnect" || (request.action === "connect" && (!result.ok || kept))))
        set((s) => {
          const { [device.id]: _gone, ...connectRequests } = s.connectRequests;
          return { connectRequests };
        });
      if (request.action === "disconnect_all") set({ connectRequests: {} });
      // Dupa reset, probele de acces si raspunsurile vechi nu mai descriu laboratorul.
      if (request.action === "reset_all" && result.ok) {
        set({ connectRequests: {}, access: {}, results: [], analyses: {} });
        setHolds({});
        for (const d of get().snapshot?.devices ?? []) scheduleDetail(d.id);
      }
      // Proba de acces: codul HTTP vazut de consola completeaza decizia inregistrata de resursa.
      if (request.action === "access" && result.ok && device) {
        const data = result.data as { code: number; body: { reasons?: string[] } };
        set((s) => ({
          access: {
            ...s.access,
            [device.id]: { at: Date.parse(result.at), granted: data.code === 200, reasons: data.body?.reasons ?? [], httpCode: data.code },
          },
        }));
      }
      addItems([
        {
          key: `r${nextId++}`,
          at: Date.parse(result.at),
          provenance: "action",
          source: "presenter",
          deviceId: device?.id,
          nodeId: "node" in request ? request.node : undefined,
          kind: `action_${request.action}`,
          tone: result.ok ? "neutral" : "suspicious",
          title: `${result.ok ? "Requested" : "Refused"}: ${request.action.replaceAll("_", " ")} · ${result.target}`,
          detail: result.message,
        },
      ]);
      set((s) => ({ busy: { ...s.busy, [key]: false }, results: [result, ...s.results].slice(0, 8) }));
      if (device) scheduleDetail(device.id);
      if (injecting && device) {
        if (!result.ok) releaseHold(device.id);
        else for (const ms of TRACE_POLLS_MS) setTimeout(() => void get().refreshDetail(device.id), ms);
        // Daca urma nu soseste, harta revine singura la starea reala.
        setTimeout(() => setHolds(get().holds), PENDING_HOLD_MS + 100);
      }
      return result;
    },

    startAnalysis(deviceId, traceId, auto = false) {
      const detail = get().details[deviceId];
      const trace = detail?.traces.find((t) => t.id === traceId);
      if (!trace) return;
      const script = scriptFor(trace, approvedPaths(detail, trace));
      const total = totalTicks(script);
      set((s) => ({ analyses: { ...s.analyses, [deviceId]: { traceId, tick: 0, total, release: tickOf(script, "decision"), paused: false, auto } } }));
      if (!auto) return;
      const state = get().holds[deviceId]?.state ?? stateAt(deviceId, trace.at);
      if (state) setHolds({ ...get().holds, [deviceId]: { state, until: Date.now() + (total * TICK_MS) / Math.min(1, get().speed) + 10_000 } });
    },

    toggleAnalysis(deviceId) {
      set((s) => {
        const a = s.analyses[deviceId];
        return a ? { analyses: { ...s.analyses, [deviceId]: { ...a, paused: !a.paused } } } : {};
      });
    },

    skipAnalysis(deviceId) {
      set((s) => {
        const a = s.analyses[deviceId];
        return a ? { analyses: { ...s.analyses, [deviceId]: { ...a, tick: a.total, paused: false } } } : {};
      });
      releaseHold(deviceId);
    },

    advanceAnalyses() {
      const analyses = { ...get().analyses };
      const release: string[] = [];
      for (const [id, a] of Object.entries(analyses)) {
        if (a.paused || a.tick >= a.total) continue;
        analyses[id] = { ...a, tick: a.tick + 1 };
        if (a.tick + 1 >= a.release) release.push(id);
      }
      set({ analyses });
      const holds = get().holds;
      if (release.some((id) => holds[id]) || Object.values(holds).some((h) => h.until <= Date.now()))
        setHolds(Object.fromEntries(Object.entries(holds).filter(([id]) => !release.includes(id))));
    },

    async refreshDetail(deviceId) {
      const device = get().snapshot?.devices.find((d) => d.id === deviceId);
      if (!device) return;
      const r = await get().adapter.detail(device.name, deviceId);
      if ("error" in r) set((s) => ({ detailErrors: { ...s.detailErrors, [deviceId]: r.error } }));
      else {
        set((s) => {
          const { [deviceId]: _gone, ...detailErrors } = s.detailErrors;
          return { details: { ...s.details, [deviceId]: r }, detailErrors };
        });
        noticeTraces(deviceId, r);
      }
    },

    pulse(p) {
      const made = { ...p, id: nextId++ };
      set((s) => ({ pulses: [...s.pulses, made] }));
      setTimeout(() => set((s) => ({ pulses: s.pulses.filter((x) => x.id !== made.id) })), PULSE_MS / Math.min(1, get().speed) + 200);
    },
  };
});

/** Dispozitivul dupa id (selector stabil). */
export const useDevice = (id: string | null | undefined) =>
  useConsole((s) => (id ? s.snapshot?.devices.find((d) => d.id === id) : undefined));

export const useSelectedDevice = () =>
  useConsole((s) => (s.selection?.type === "device" ? s.snapshot?.devices.find((d) => d.id === (s.selection as { id: string }).id) : undefined));
