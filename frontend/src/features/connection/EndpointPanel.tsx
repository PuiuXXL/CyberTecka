// Panoul unui endpoint, redus la legatura lui cu stratul de securitate:
// neconectat → doar `Connect`; dupa conectare → cei patru pasi observati de
// nod (mTLS 1.3, admiterea zero trust, handshake-ul AHPQ, lease-ul) si
// istoricul conectarilor. Explicatiile stau in tooltip, nu pe ecran.

import { ArrowLeft, ArrowRight, Check, Loader2, Play, Plug, Unplug } from "lucide-react";
import { motion } from "motion/react";
import { useEffect, useState, type ReactNode } from "react";
import { Mono } from "@/components/status";
import { Button } from "@/components/ui/button";
import { Tip } from "@/components/ui/tooltip";
import {
  attemptDuration,
  closeReasonLabel,
  FLOW_AHPQ_FIRST,
  FLOW_LEASE,
  FLOW_STEPS,
  type ConnectionAttempt,
  type FlowPhase,
} from "@/domain/connection";
import type { Exchange } from "@/domain/types";
import { clock, clockMs, shortHash } from "@/lib/format";
import { cn } from "@/lib/utils";
import { actionKey, CONNECT_REQUEST_MS, useConsole, useDevice, type Flow } from "@/store/console";
import { nodeTitle } from "../topology/nodes/SecurityNodeNode";

type PhaseState = "pending" | "active" | "done" | "missing";

const PHASES: { id: FlowPhase; title: string; explain: string }[] = [
  {
    id: "mtls",
    title: "Mutual TLS 1.3",
    explain:
      "The agent checks the node's certificate against its pinned fingerprint and the lab CA. The node checks the agent's certificate chain and its clientAuth usage.",
  },
  {
    id: "admission",
    title: "Zero-trust admission",
    explain:
      "A valid certificate is not enough. The node reads the identity from the certificate and asks PostgreSQL whether this device is enrolled and this exact certificate is active.",
  },
  {
    id: "ahpq",
    title: "AHPQ handshake",
    explain:
      "Six messages inside the TLS channel: an experimental LWE-640 KEM and X25519, combined through HKDF-SHA-384 into AES-256-GCM keys for each direction.",
  },
  {
    id: "session",
    title: "Session",
    explain: "The node records a lease in PostgreSQL. From here on: heartbeat and symmetric ratchet every 5 s, Full Hybrid Rekey every 60 s.",
  },
];

/** Primul si ultimul pas (din `FLOW_STEPS`) al fiecarei etape. */
const RANGE: Record<FlowPhase, [number, number]> = {
  mtls: [0, 0],
  admission: [1, 1],
  ahpq: [FLOW_AHPQ_FIRST, FLOW_LEASE - 1],
  session: [FLOW_LEASE, FLOW_LEASE],
};

function phaseState(phase: FlowPhase, shown: number, observed: boolean, finished: boolean): PhaseState {
  const [first, last] = RANGE[phase];
  if (shown > last) return observed ? "done" : "missing";
  if (shown >= first) return "active";
  return finished && !observed ? "missing" : "pending";
}

const rel = (t: number | undefined, t0: number) => (t === undefined ? undefined : `+${Math.max(0, Math.round(t - t0))} ms`);
const seconds = (ms: number) => (ms < 1000 ? `${ms} ms` : `${(ms / 1000).toFixed(2)} s`);
const shortNode = (id: string) => nodeTitle(id).replace("Security ", "");

function Marker({ state, index }: { state: PhaseState; index: number }) {
  return (
    <span
      className={cn(
        "relative z-10 grid size-5 shrink-0 place-items-center rounded-full border text-[10px] font-semibold tabular transition-colors duration-300",
        state === "done" && "border-fg bg-fg text-canvas",
        state === "active" && "border-fg bg-surface text-fg",
        state === "pending" && "border-line-strong bg-surface text-fg-faint",
        state === "missing" && "border-dashed border-line-strong bg-surface text-fg-faint",
      )}
    >
      {state === "active" && <span className="absolute inset-0 animate-ping rounded-full border border-fg/50" />}
      {state === "done" ? <Check className="size-3" strokeWidth={2.75} /> : index + 1}
    </span>
  );
}

function Step({ index, state, at, children, last }: { index: number; state: PhaseState; at?: string; children?: ReactNode; last?: boolean }) {
  const p = PHASES[index];
  const dim = state === "pending" || state === "missing";
  return (
    <li className="relative flex gap-3 pb-4">
      {!last && <span className="absolute top-5 bottom-0 left-[9.5px] w-px bg-line" />}
      <Marker state={state} index={index} />
      <div className="min-w-0 flex-1">
        <div className="flex items-baseline justify-between gap-3">
          <Tip content={p.explain} side="left">
            <span className={cn("cursor-help text-[13px] leading-5 font-medium", dim ? "text-fg-subtle" : "text-fg")}>{p.title}</span>
          </Tip>
          {at && !dim && <span className="shrink-0 font-mono text-[11px] text-fg-subtle tabular">{at}</span>}
        </div>
        {children && !dim && <div className="mt-1 text-xs leading-relaxed text-fg-subtle">{children}</div>}
        {state === "missing" && <div className="mt-0.5 text-xs text-fg-faint">not recorded</div>}
      </div>
    </li>
  );
}

/** Cele sase mesaje AHPQ, dezvaluite pe masura redarii. */
function Messages({ ex, revealed }: { ex?: Exchange; revealed: number }) {
  return (
    <div className="grid grid-cols-2 gap-1">
      {Array.from({ length: 6 }, (_, i) => {
        const m = ex?.messages[i];
        const on = !!m && i < revealed;
        const toNode = m ? m.direction === "agent_to_node" : i % 2 === 0;
        return (
          <motion.div
            key={i}
            initial={false}
            animate={{ opacity: on ? 1 : 0.35 }}
            transition={{ duration: 0.25 }}
            title={m ? `${m.frameLen.toLocaleString("en-US")} bytes · ${toNode ? "agent → node" : "node → agent"}` : undefined}
            className={cn(
              "flex h-6 items-center gap-1.5 rounded border px-1.5 font-mono text-[10.5px]",
              on ? "border-line-strong text-fg" : "border-dashed border-line text-fg-faint",
            )}
          >
            <span className="truncate">{m?.name ?? "·"}</span>
            <span className="flex-1" />
            {toNode ? <ArrowRight className="size-3 shrink-0 text-fg-subtle" /> : <ArrowLeft className="size-3 shrink-0 text-fg-subtle" />}
          </motion.div>
        );
      })}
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
  return (
    <ol>
      <Step index={0} state={st[0]} at={clockMs(a.tlsAt)}>
        <Mono className="text-[11px] text-fg-muted">{a.tls.group ?? "group not reported"}</Mono>
        <span className="text-fg-faint"> · </span>
        <Mono className="text-[11px] text-fg-muted">{a.tls.suite?.replace("TLS13_", "") ?? "suite not reported"}</Mono>
      </Step>
      <Step index={1} state={st[1]} at={rel(a.admittedAt, a.tlsAt)}>
        enrolled · certificate <Mono className="text-[11px] text-fg-muted">{shortHash(a.tls.fingerprint, 6, 4)}</Mono> is the authorized one
      </Step>
      <Step index={2} state={st[2]} at={first !== undefined && lastMsg !== undefined ? `${rel(first, a.tlsAt)} → ${rel(lastMsg, a.tlsAt)}` : undefined}>
        <Messages ex={ex} revealed={Math.max(0, Math.min(6, shown - FLOW_AHPQ_FIRST))} />
      </Step>
      <Step index={3} state={st[3]} at={rel(a.sessionAt, a.tlsAt)} last>
        {a.sessionAt !== undefined ? (
          <>
            lease #{a.generation ?? "?"} on {shortNode(a.node)} · epoch 0
          </>
        ) : null}
      </Step>
    </ol>
  );
}

/** Pasii inainte de prima observatie: cererea a plecat, TLS-ul inca nu s-a incheiat. */
function Waiting() {
  return (
    <ol>
      {PHASES.map((p, i) => (
        <Step key={p.id} index={i} state={i === 0 ? "active" : "pending"} last={i === PHASES.length - 1} />
      ))}
    </ol>
  );
}

function History({ attempts, current, onPick }: { attempts: ConnectionAttempt[]; current?: string; onPick: (key: string) => void }) {
  if (!attempts.length) return null;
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

export function EndpointPanel({ deviceId }: { deviceId: string }) {
  const d = useDevice(deviceId);
  const attempts = useConsole((s) => s.connections.byDevice[deviceId]);
  const flow = useConsole((s) => s.flows[deviceId]);
  const asked = useConsole((s) => s.connectRequests[deviceId]);
  const exchanges = useConsole((s) => s.exchanges.byTransaction);
  const act = useConsole((s) => s.act);
  const replay = useConsole((s) => s.replayConnection);
  const busy = useConsole((s) => !!s.busy[actionKey({ action: "connect", device: d?.name ?? "" })] || !!s.busy[actionKey({ action: "disconnect", device: d?.name ?? "" })]);
  const [picked, setPicked] = useState<string | null>(null);

  // O conectare noua observata trece inaintea alegerii din istoric.
  const latest = attempts?.at(-1);
  useEffect(() => setPicked(null), [latest?.key]);

  if (!d) return null;
  const standby = d.link?.mode === "standby";
  const requested = asked !== undefined && Date.now() - asked < CONNECT_REQUEST_MS;
  const stopped = d.agentProcess === "stopped";
  const connected = d.session.online && !standby;
  const liveFlow = flow && !flow.replay && flow.shown < FLOW_STEPS;
  const trying = !standby && !d.session.online && !liveFlow;
  const waiting = (requested && (!latest || latest.tlsAt < asked - 1_000)) || trying;

  // Ce pasi se arata: alegerea din istoric, altfel conectarea curenta (cand exista una).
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

  const doConnect = () => {
    setPicked(null);
    void act({ action: "connect", device: d.name });
  };

  return (
    <div className="flex h-full flex-col">
      <header className="px-5 pt-5 pb-4">
        <div className="text-xl font-semibold tracking-[-0.015em]">{d.name}</div>
        <div className="mt-1 text-[13px] text-fg-subtle">{status}</div>

        <div className="mt-4 flex items-center gap-2">
          {standby && !requested ? (
            <Button variant="default" className="h-9 flex-1 text-[13.5px]" onClick={doConnect} disabled={busy || stopped}>
              {busy ? <Loader2 className="animate-spin" /> : <Plug />} Connect
            </Button>
          ) : (
            <Button variant="secondary" className="h-9 flex-1" onClick={() => void act({ action: "disconnect", device: d.name })} disabled={busy || stopped}>
              {busy ? <Loader2 className="animate-spin" /> : <Unplug />} Disconnect
            </Button>
          )}
          {shownAttempt && !(shownFlow && shownFlow.shown < FLOW_STEPS) && (
            <Button variant="ghost" className="h-9" onClick={() => replay(deviceId, shownAttempt.key)} title="Replay these steps on the map">
              <Play /> Replay
            </Button>
          )}
        </div>
        {d.link?.mode === "connect" && d.link.lastError && !connected && (
          <p className="mt-3 text-xs leading-relaxed text-suspicious">Retrying · {d.link.lastError}</p>
        )}
      </header>

      <div className="min-h-0 flex-1 overflow-y-auto">
        {(waiting || shownAttempt) && (
          <section className="border-t border-line px-5 pt-4">
            <div className="mb-3 flex items-baseline justify-between gap-3">
              <h3 className="label-caps">{waiting && !picked ? "Connecting" : shownFlow?.replay ? "Replay" : "Steps"}</h3>
              {shownAttempt && !waiting && (
                <span className="text-[11px] text-fg-faint">
                  recorded by {shownAttempt.node}
                  {attemptDuration(shownAttempt) !== undefined ? ` · ${seconds(attemptDuration(shownAttempt)!)}` : ""}
                </span>
              )}
            </div>
            {waiting && !picked ? <Waiting /> : shownAttempt && <Steps a={shownAttempt} ex={ex} flow={shownFlow} />}
          </section>
        )}
        <History
          attempts={attempts ?? []}
          current={shownAttempt?.key}
          onPick={(key) => {
            setPicked(key);
            replay(deviceId, key);
          }}
        />
      </div>
    </div>
  );
}
