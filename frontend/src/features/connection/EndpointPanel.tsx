// Panoul unui endpoint. Antetul: starea legaturii, Connect / Disconnect si
// proba de acces la resursa protejata. Doua file:
//  - Connection: cei patru pasi observati de nod (mTLS 1.3, admiterea zero
//    trust, handshake-ul AHPQ, lease-ul) si istoricul conectarilor;
//  - Integrity: raspunsul la incident, pas cu pas, si arborele Merkle.
// Explicatii extensibile si un parcurs simplu al handshake-ului, in panou.

import { ArrowLeft, ArrowRight, Loader2, Lock, Play, Plug, Unplug } from "lucide-react";
import { motion } from "motion/react";
import { useEffect, useId, useRef, useState, type ReactNode } from "react";
import { Mono, Source } from "@/components/status";
import { StepRow, type StepState } from "@/components/stepper";
import { TONE } from "@/components/tone";
import { Button } from "@/components/ui/button";
import { Segmented } from "@/components/ui/segmented";
import {
  attemptDuration,
  closeReasonLabel,
  FLOW_AHPQ_FIRST,
  FLOW_LEASE,
  FLOW_STEPS,
  type ConnectionAttempt,
  type FlowPhase,
} from "@/domain/connection";
import { isAccessOutdated, STATE_META } from "@/domain/policy";
import { AHPQ_STEPS } from "@/domain/ahpq";
import type { Exchange, InspectorTab } from "@/domain/types";
import { ago, clock, clockMs, shortHash } from "@/lib/format";
import { useNow } from "@/lib/useNow";
import { cn } from "@/lib/utils";
import { actionKey, CONNECT_REQUEST_MS, useConsole, useDevice, type Flow } from "@/store/console";
import { IntegrityView } from "../integrity/IntegrityView";
import { nodeTitle } from "../topology/nodes/SecurityNodeNode";
import { ConnectionExplanation } from "./ConnectionExplanation";
import { EncryptionPipeline } from "./EncryptionPipeline";

const PHASES: { id: FlowPhase; title: string; tip: string }[] = [
  {
    id: "mtls",
    title: "Mutual TLS 1.3",
    tip: "The agent checks the node's certificate against its pinned fingerprint and the lab CA. The node checks the agent's certificate chain and its clientAuth usage.",
  },
  {
    id: "admission",
    title: "Zero-trust admission",
    tip: "A valid certificate is not enough. The node reads the identity from the certificate and asks PostgreSQL whether this device is enrolled and this exact certificate is active.",
  },
  {
    id: "ahpq",
    title: "AHPQ handshake",
    tip: "Six messages inside the TLS channel: an experimental LWE-640 KEM and X25519, combined through HKDF-SHA-384 into AES-256-GCM keys for each direction.",
  },
  {
    id: "session",
    title: "Session",
    tip: "The node records a lease in PostgreSQL. From here on: heartbeat and symmetric ratchet every 5 s, Full Hybrid Rekey every 60 s.",
  },
];

/** Primul si ultimul pas (din `FLOW_STEPS`) al fiecarei etape. */
const RANGE: Record<FlowPhase, [number, number]> = {
  mtls: [0, 0],
  admission: [1, 1],
  ahpq: [FLOW_AHPQ_FIRST, FLOW_LEASE - 1],
  session: [FLOW_LEASE, FLOW_LEASE],
};

function phaseState(phase: FlowPhase, shown: number, observed: boolean, finished: boolean): StepState {
  const [first, last] = RANGE[phase];
  if (shown > last) return observed ? "done" : "missing";
  if (shown >= first) return "active";
  return finished && !observed ? "missing" : "pending";
}

const rel = (t: number | undefined, t0: number) => (t === undefined ? undefined : `+${Math.max(0, Math.round(t - t0))} ms`);
const seconds = (ms: number) => (ms < 1000 ? `${ms} ms` : `${(ms / 1000).toFixed(2)} s`);
const shortNode = (id: string) => nodeTitle(id).replace("Security ", "");

/** Cele sase mesaje AHPQ, dezvaluite pe masura redarii. */
function Messages({ ex, revealed }: { ex?: Exchange; revealed: number }) {
  const [picked, setPicked] = useState<number | null>(null);
  const id = useId();
  const selected = picked !== null && picked < revealed && ex?.messages[picked] ? picked : null;
  return (
    <div>
    <div className="grid grid-cols-2 gap-1">
      {Array.from({ length: 6 }, (_, i) => {
        const m = ex?.messages[i];
        const on = !!m && i < revealed;
        const toNode = m ? m.direction === "agent_to_node" : i % 2 === 0;
        return (
          <motion.button
            key={i}
            type="button"
            disabled={!on}
            aria-expanded={selected === i}
            aria-controls={selected === i ? id : undefined}
            onClick={() => setPicked((p) => p === i ? null : i)}
            initial={false}
            animate={{ opacity: on ? 1 : 0.35 }}
            transition={{ duration: 0.25 }}
            title={m ? `${m.frameLen.toLocaleString("en-US")} bytes · ${toNode ? "agent → node" : "node → agent"}` : undefined}
            className={cn(
              "flex h-7 items-center gap-1.5 rounded border px-1.5 text-left font-mono text-[10.5px] transition-colors disabled:cursor-default",
              selected === i ? "border-fg/50 bg-surface-3 text-fg" : on ? "border-line-strong text-fg hover:bg-surface-3" : "border-dashed border-line text-fg-faint",
            )}
          >
            <span className="truncate">{m?.name ?? "·"}</span>
            <span className="flex-1" />
            {toNode ? <ArrowRight className="size-3 shrink-0 text-fg-subtle" /> : <ArrowLeft className="size-3 shrink-0 text-fg-subtle" />}
          </motion.button>
        );
      })}
    </div>
    {selected !== null && <div id={id} className="mt-2 border-y border-line py-2.5 text-xs leading-relaxed text-fg-muted">
      <div className="mb-2 flex items-center justify-between gap-2"><span className="font-mono font-medium text-fg">{AHPQ_STEPS[selected].init}</span><Source kind="explained" className="text-fg-muted" /></div>
      <p>{AHPQ_STEPS[selected].explains}</p>
      <p className="mt-2"><span className="font-medium text-fg">Carries:</span> {AHPQ_STEPS[selected].carries}.</p>
      <p className="mt-2 text-[11px]">Control messages are authenticated with HMAC-SHA-384 and carried inside TLS. The contents above describe the protocol; their actual bytes are not logged.</p>
      <div className="mt-2 flex items-center gap-2 border-t border-line pt-2"><Source kind="observed" /><span>{ex!.messages[selected]!.frameLen.toLocaleString("en-US")} B · {ex!.messages[selected]!.direction === "agent_to_node" ? "agent → node" : "node → agent"}</span></div>
    </div>}
    <p className="mt-1.5 text-[11px] text-fg-muted">Select a recorded message to see what it carries.</p>
    </div>
  );
}

/** Cei patru pasi ai unei conectari observate (sau ai redarii ei). */
function Steps({ a, ex, flow }: { a: ConnectionAttempt; ex?: Exchange; flow?: Flow }) {
  const shown = flow ? flow.shown : FLOW_STEPS;
  const finished = shown >= FLOW_STEPS;
  const msgs = ex?.messages.filter(Boolean) ?? [];
  const observed: Record<FlowPhase, boolean> = { mtls: true, admission: true, ahpq: msgs.length === 6, session: a.sessionAt !== undefined };
  const st = PHASES.map((p) => phaseState(p.id, shown, observed[p.id], finished));
  const first = msgs[0]?.at;
  const lastMsg = msgs.at(-1)?.at;
  const row = (i: number, at: string | undefined, body: ReactNode) => (
    <StepRow index={i} state={st[i]} title={PHASES[i].title} tip={PHASES[i].tip} at={at} last={i === 3}>
      {body}
      <ConnectionExplanation phase={PHASES[i].id} />
    </StepRow>
  );
  return (
    <ol>
      {row(
        0,
        clockMs(a.tlsAt),
        <>
          <Mono className="text-[11px] text-fg-muted">{a.tls.group ?? "group not reported"}</Mono>
          <span className="text-fg-faint"> · </span>
          <Mono className="text-[11px] text-fg-muted">{a.tls.suite?.replace("TLS13_", "") ?? "suite not reported"}</Mono>
        </>,
      )}
      {row(
        1,
        rel(a.admittedAt, a.tlsAt),
        <>
          enrolled · certificate <Mono className="text-[11px] text-fg-muted">{shortHash(a.tls.fingerprint, 6, 4)}</Mono> is the authorized one
        </>,
      )}
      {row(
        2,
        first !== undefined && lastMsg !== undefined ? `${rel(first, a.tlsAt)} → ${rel(lastMsg, a.tlsAt)}` : undefined,
        <Messages ex={ex} revealed={Math.max(0, Math.min(6, shown - FLOW_AHPQ_FIRST))} />,
      )}
      {row(3, rel(a.sessionAt, a.tlsAt), a.sessionAt !== undefined ? <>lease #{a.generation ?? "?"} on {shortNode(a.node)} · epoch 0</> : null)}
    </ol>
  );
}

/** Pasii inainte de prima observatie: cererea a plecat, TLS-ul inca nu s-a incheiat. */
function Waiting() {
  return (
    <ol>
      {PHASES.map((p, i) => (
        <StepRow key={p.id} index={i} state={i === 0 ? "active" : "pending"} title={p.title} tip={p.tip} last={i === PHASES.length - 1} />
      ))}
    </ol>
  );
}

function History({ attempts, current, onPick }: { attempts: ConnectionAttempt[]; current?: string; onPick: (key: string) => void }) {
  if (!attempts.length) return <p className="px-5 py-4 text-xs text-fg-faint">No connection recorded yet.</p>;
  return (
    <section className="border-t border-line px-5 pt-4 pb-5">
      <h3 className="label-caps mb-2">History</h3>
      <ul className="-mx-2">
        {[...attempts].reverse().map((a) => {
          const d = attemptDuration(a);
          return (
            <li key={a.key}>
              <button
                type="button"
                onClick={() => onPick(a.key)}
                className={cn(
                  "flex w-full items-center gap-3 rounded-md px-2 py-1.5 text-left text-xs transition-colors hover:bg-surface-3",
                  a.key === current && "bg-surface-2",
                )}
              >
                <span className="font-mono text-fg-subtle tabular">{clock(a.tlsAt)}</span>
                <span className="text-fg">{shortNode(a.node)}</span>
                <span className="text-fg-subtle tabular">{d !== undefined ? seconds(d) : "no lease"}</span>
                <span className="flex-1" />
                {a.closedAt ? (
                  <span className="text-fg-faint" title={closeReasonLabel(a.closeReason)}>
                    closed {clock(a.closedAt)}
                  </span>
                ) : a.sessionAt ? (
                  <span className="text-trusted">active</span>
                ) : null}
              </button>
            </li>
          );
        })}
      </ul>
    </section>
  );
}

/** Ultima decizie a resursei protejate pentru acest endpoint, cat timp starea lui nu s-a schimbat. */
function AccessLine({ deviceId }: { deviceId: string }) {
  const access = useConsole((s) => s.access[deviceId]);
  const state = useConsole((s) => s.snapshot?.devices.find((d) => d.id === deviceId)?.state);
  const now = useNow(1_000);
  if (!access || !state || isAccessOutdated(access, state) || now - access.at > 120_000) return null;
  return (
    <p className={cn("mt-3 text-xs leading-relaxed", access.granted ? "text-trusted" : "text-quarantined")}>
      Protected resource: {access.granted ? "granted" : "denied"}
      {access.httpCode ? ` · HTTP ${access.httpCode}` : ""}
      {!access.granted && access.reasons.length > 0 ? ` · ${access.reasons.join(", ")}` : ""}
      <span className="text-fg-faint"> · {ago(access.at, now)}</span>
    </p>
  );
}

const TABS: { value: "channel" | "integrity"; label: string }[] = [
  { value: "channel", label: "Connection" },
  { value: "integrity", label: "Integrity" },
];

export function EndpointPanel({ deviceId }: { deviceId: string }) {
  const d = useDevice(deviceId);
  const attempts = useConsole((s) => s.connections.byDevice[deviceId]);
  const flow = useConsole((s) => s.flows[deviceId]);
  const asked = useConsole((s) => s.connectRequests[deviceId]);
  const exchanges = useConsole((s) => s.exchanges.byTransaction);
  const detail = useConsole((s) => s.details[deviceId]);
  const storeTab = useConsole((s) => s.tab);
  const setTab = useConsole((s) => s.setTab);
  const act = useConsole((s) => s.act);
  const replay = useConsole((s) => s.replayConnection);
  const refresh = useConsole((s) => s.refreshDetail);
  const name = d?.name ?? "";
  const busy = useConsole((s) => !!s.busy[actionKey({ action: "connect", device: name })] || !!s.busy[actionKey({ action: "disconnect", device: name })]);
  const probing = useConsole((s) => !!s.busy[actionKey({ action: "access", device: name })]);
  const [picked, setPicked] = useState<string | null>(null);
  const tab: "channel" | "integrity" = storeTab === "channel" ? "channel" : "integrity";

  // Detaliile (manifest, baseline, incidente, restaurare) se citesc cat timp panoul este deschis.
  useEffect(() => {
    void refresh(deviceId);
    const t = setInterval(() => void refresh(deviceId), 3_000);
    return () => clearInterval(t);
  }, [deviceId, refresh]);

  // O conectare noua observata trece inaintea alegerii din istoric.
  const latest = attempts?.at(-1);
  useEffect(() => setPicked(null), [latest?.key]);

  // O analiza care incepe sa fie redata deschide fila Integrity.
  const analysisTrace = useConsole((s) => s.analyses[deviceId]?.traceId);
  useEffect(() => {
    if (analysisTrace) setTab("integrity");
  }, [analysisTrace, setTab]);

  // Un incident nou deschide fila Integrity.
  const incidents = d?.openIncidents ?? 0;
  const seen = useRef(incidents);
  useEffect(() => {
    if (incidents > seen.current) setTab("integrity");
    seen.current = incidents;
  }, [incidents, setTab]);

  if (!d) return null;
  const standby = d.link?.mode === "standby";
  const requested = asked !== undefined && Date.now() - asked < CONNECT_REQUEST_MS;
  const stopped = d.agentProcess === "stopped";
  const connected = d.session.online && !standby;
  const liveFlow = flow && !flow.replay && flow.shown < FLOW_STEPS;
  const trying = !standby && !d.session.online && !liveFlow;
  const waiting = (requested && (!latest || latest.tlsAt < asked - 1_000)) || trying;
  const meta = STATE_META[d.state];
  const alert = d.state === "quarantined" || d.state === "suspicious" || d.state === "recovering";

  const shownAttempt = picked ? attempts?.find((a) => a.key === picked) : !standby || flow?.replay ? latest : undefined;
  const shownFlow = shownAttempt && flow?.attempt === shownAttempt.key ? flow : undefined;
  const ex = shownAttempt?.transaction ? exchanges[shownAttempt.transaction] : undefined;

  let status: ReactNode;
  if (stopped) status = <span className="text-quarantined">Agent process stopped</span>;
  else if (waiting || liveFlow)
    status = (
      <span className="flex items-center gap-1.5">
        <Loader2 className="size-3 animate-spin" /> Connecting{d.link?.connectingTo ? ` to ${shortNode(d.link.connectingTo)}` : ""}
      </span>
    );
  else if (connected) status = <span className="text-trusted">Connected to {shortNode(d.nodeId ?? "")}</span>;
  else status = "Not connected";

  return (
    <div className="flex h-full flex-col">
      <header className="px-5 pt-5 pb-4">
        <div className="flex items-baseline gap-2.5">
          <span className="text-xl font-semibold tracking-[-0.015em]">{d.name}</span>
          {alert && <span className={cn("text-[13px] font-medium", TONE[meta.tone].text)}>{meta.label}</span>}
        </div>
        <div className="mt-1 text-[13px] text-fg-subtle">{status}</div>

        <div className="mt-4 flex items-center gap-2">
          {standby && !requested ? (
            <Button
              variant="default"
              className="h-9 flex-1 text-[13.5px]"
              onClick={() => {
                setPicked(null);
                setTab("channel");
                void act({ action: "connect", device: d.name });
              }}
              disabled={busy || stopped}
            >
              {busy ? <Loader2 className="animate-spin" /> : <Plug />} Connect
            </Button>
          ) : (
            <Button variant="secondary" className="h-9 flex-1" onClick={() => void act({ action: "disconnect", device: d.name })} disabled={busy || stopped}>
              {busy ? <Loader2 className="animate-spin" /> : <Unplug />} Disconnect
            </Button>
          )}
          <Button
            variant="secondary"
            className="h-9"
            onClick={() => void act({ action: "access", device: d.name })}
            disabled={probing}
            title="GET /protected with this device's certificate. The resource decides from PostgreSQL on every request."
          >
            {probing ? <Loader2 className="animate-spin" /> : <Lock />} Try resource
          </Button>
        </div>
        <AccessLine deviceId={deviceId} />
        {d.link?.mode === "connect" && d.link.lastError && !connected && (
          <p className="mt-3 text-xs leading-relaxed text-suspicious">Retrying · {d.link.lastError}</p>
        )}
      </header>

      <div className="px-5 pb-3">
        <Segmented size="sm" className="w-full [&>button]:flex-1" value={tab} onChange={(v) => setTab(v as InspectorTab)} options={TABS} />
      </div>

      <div className="min-h-0 flex-1 overflow-y-auto">
        {tab === "channel" ? (
          <>
            {(waiting || shownAttempt) && (
              <section className="border-t border-line px-5 pt-4">
                <div className="mb-3 flex items-baseline justify-between gap-3">
                  <h3 className="label-caps">{waiting && !picked ? "Connecting" : shownFlow?.replay ? "Replay" : "Steps"}</h3>
                  {shownAttempt && !waiting && !(shownFlow && shownFlow.shown < FLOW_STEPS) && (
                    <button
                      type="button"
                      onClick={() => replay(deviceId, shownAttempt.key)}
                      className="flex items-center gap-1 text-[11px] text-fg-subtle transition-colors hover:text-fg"
                      title="Replay these steps on the map"
                    >
                      <Play className="size-3" /> Replay · {shownAttempt.node}
                      {attemptDuration(shownAttempt) !== undefined ? ` · ${seconds(attemptDuration(shownAttempt)!)}` : ""}
                    </button>
                  )}
                </div>
                {waiting && !picked ? <Waiting /> : shownAttempt && <Steps a={shownAttempt} ex={ex} flow={shownFlow} />}
              </section>
            )}
            <EncryptionPipeline
              key={deviceId}
              agent={d.name}
              node={shownAttempt ? shortNode(shownAttempt.node) : d.nodeId ? shortNode(d.nodeId) : "Security Node"}
            />
            <History
              attempts={attempts ?? []}
              current={shownAttempt?.key}
              onPick={(key) => {
                setPicked(key);
                replay(deviceId, key);
              }}
            />
          </>
        ) : (
          <IntegrityView device={d} detail={detail} />
        )}
      </div>
    </div>
  );
}
