// Inspectorul canalului: cele trei contoare distincte ale sesiunii si schimbul
// in sase mesaje, asa cum l-a observat nodul. Redarea pas cu pas este o
// animatie explicativa peste date reale: ordinea, directia, dimensiunile si
// momentele sunt cele inregistrate. Fara material de cheie.

import { ArrowLeft, ArrowRight, Check, KeyRound, Play, RefreshCw, ShieldQuestion } from "lucide-react";
import { motion } from "motion/react";
import { useState } from "react";
import { KV, Note, Section } from "@/components/section";
import { Mono, Source, Unknown } from "@/components/status";
import { Button } from "@/components/ui/button";
import { AHPQ_STEPS, PROTECTION_LAYERS } from "@/domain/ahpq";
import { exchangeComplete, latestExchange } from "@/domain/feed";
import type { DeviceDetail, EndpointDevice, Exchange } from "@/domain/types";
import { clock, clockMs } from "@/lib/format";
import { cn } from "@/lib/utils";
import { useConsole } from "@/store/console";
import { ActionButton, LastResult } from "../inspector/ActionButton";

function Counter({ label, value, hint }: { label: string; value: React.ReactNode; hint: string }) {
  return (
    <div className="rounded-xl border border-line bg-surface-2 px-3 py-2.5" title={hint}>
      <div className="label-caps">{label}</div>
      <div className="mt-1 text-xl font-bold tracking-tight tabular">{value}</div>
      <div className="mt-0.5 text-xs leading-snug text-fg-subtle">{hint}</div>
    </div>
  );
}

const num = (v: number | undefined) => (v === undefined ? <Unknown>n/a</Unknown> : v);

function Ladder({ ex, shown, agent }: { ex: Exchange; shown: number; agent: string }) {
  const t0 = ex.messages.find(Boolean)?.at ?? ex.firstAt;
  const active = Math.min(shown, 6);
  const explain = active >= 1 ? AHPQ_STEPS[active - 1] : undefined;
  return (
    <div>
      {explain && shown <= 6 && (
        <div className="mb-3 min-h-[92px] rounded-lg bg-surface-2 px-3 py-2.5">
          <div className="mb-1 flex items-center gap-2">
            <Source kind="explained" />
            <span className="text-xs font-semibold text-fg-muted">Carries: {explain.carries}</span>
          </div>
          <p className="text-[13px] leading-relaxed text-fg-muted">{explain.explains}</p>
        </div>
      )}
      <div className="grid grid-cols-[5.5rem_1fr_5.5rem] items-center text-center text-xs font-bold">
        <span className="rounded-md bg-surface-3 py-1">{agent} · Alice</span>
        <span className="text-fg-subtle">inside the mTLS channel</span>
        <span className="rounded-md bg-crypto py-1 text-canvas">{ex.node} · Bob</span>
      </div>
      <ol className="relative mt-1">
        <span className="absolute inset-y-0 left-[2.75rem] w-px bg-line-strong" />
        <span className="absolute inset-y-0 right-[2.75rem] w-px bg-line-strong" />
        {ex.messages.map((m, i) => {
          const revealed = i < shown;
          const toNode = (m?.direction ?? (AHPQ_STEPS[i].from === "agent" ? "agent_to_node" : "node_to_agent")) === "agent_to_node";
          const current = revealed && i === active - 1 && shown <= 6;
          return (
            <li key={i} className="relative grid h-[42px] grid-cols-[2.75rem_1fr_2.75rem] items-center">
              <span />
              <div className="relative px-1">
                {revealed && m ? (
                  <motion.div
                    initial={{ opacity: 0, x: toNode ? -24 : 24 }}
                    animate={{ opacity: 1, x: 0 }}
                    transition={{ duration: 0.35, ease: [0.22, 1, 0.36, 1] }}
                    className={cn(
                      "flex items-center gap-2 rounded-lg border-2 px-2.5 py-1",
                      toNode ? "flex-row" : "flex-row-reverse",
                      !m.accepted ? "border-quarantined/60 bg-quarantined/5" : current ? "border-crypto bg-crypto/10" : "border-crypto/30 bg-surface",
                    )}
                  >
                    <span className="grid size-5 shrink-0 place-items-center rounded-full bg-crypto text-[11px] font-bold text-canvas">{m.step}</span>
                    <span className="font-mono text-[13px] font-bold text-fg">{m.name}</span>
                    <span className="flex-1" />
                    <span className="font-mono text-[11px] text-fg-subtle tabular">
                      {m.frameLen.toLocaleString("en-US")} B · +{m.at - t0} ms{m.accepted ? "" : " · rejected"}
                    </span>
                    {toNode ? <ArrowRight className="size-4 shrink-0 text-crypto" /> : <ArrowLeft className="size-4 shrink-0 text-crypto" />}
                  </motion.div>
                ) : (
                  <div className="flex items-center gap-2 rounded-lg border border-dashed border-line-strong px-2.5 py-1.5 text-xs text-fg-faint">
                    <span className="grid size-5 place-items-center rounded-full border border-line-strong text-[11px]">{i + 1}</span>
                    {m ? "…" : "not observed"}
                  </div>
                )}
              </div>
              <span />
            </li>
          );
        })}
      </ol>
      <div
        className={cn(
          "mt-2 flex items-center gap-2 rounded-lg border-2 px-3 py-2 text-[13px] font-semibold",
          shown >= 7 && ex.activatedAt ? "border-trusted/50 bg-trusted/5 text-trusted" : "border-dashed border-line-strong text-fg-faint",
        )}
      >
        <Check className="size-4" />
        {shown >= 7 && ex.activatedAt
          ? `Epoch ${ex.targetEpoch} active on ${ex.node} · ${clockMs(ex.activatedAt)}`
          : ex.activatedAt
            ? `Epoch ${ex.targetEpoch} activation`
            : `Epoch ${ex.targetEpoch} activation not observed`}
      </div>
    </div>
  );
}

export function CryptoMonitor({ device, detail }: { device: EndpointDevice; detail?: DeviceDetail }) {
  const exchanges = useConsole((s) => s.exchanges);
  const replay = useConsole((s) => s.replay);
  const startReplay = useConsole((s) => s.startReplay);
  const [picked, setPicked] = useState<string | null>(null);

  const mine = exchanges.order.map((t) => exchanges.byTransaction[t]).filter((e) => e.deviceId === device.id);
  const replaying = replay ? exchanges.byTransaction[replay.transaction] : undefined;
  const ex =
    (replaying?.deviceId === device.id ? replaying : undefined) ??
    (picked ? exchanges.byTransaction[picked] : undefined) ??
    latestExchange(exchanges, device.id);
  const shown = ex && replay?.transaction === ex.transaction ? replay.shown : 7;
  const c = detail?.connection;
  const recent = mine.slice(-6).reverse();

  return (
    <>
      <Section title="Three separate counters" aside={<Source kind="observed" />}>
        <div className="grid grid-cols-3 gap-2">
          <Counter label="Lease" value={device.leaseGeneration !== undefined ? `#${device.leaseGeneration}` : <Unknown>none</Unknown>} hint="New mTLS session" />
          <Counter label="AHPQ epoch" value={num(device.session.epoch)} hint="Full Hybrid Rekey" />
          <Counter
            label="Ratchet"
            value={
              <span className="text-base">
                ↑{num(device.session.genAgentToNode)} <span className="text-fg-faint">·</span> ↓{num(device.session.genNodeToAgent)}
              </span>
            }
            hint="Per direction · 5 s"
          />
        </div>
      </Section>

      <Section
        title={ex ? (ex.op === "init" ? "Handshake · six messages" : `Full Hybrid Rekey · epoch ${ex.baseEpoch} → ${ex.targetEpoch}`) : "Six-message exchange"}
        aside={
          ex && (
            <>
              <Source kind="observed" />
              <Button variant="outline" size="sm" onClick={() => startReplay(ex.transaction)}>
                <Play /> Replay
              </Button>
            </>
          )
        }
        className="border-t border-line"
      >
        {ex ? (
          <>
            <p className="mb-3 text-xs text-fg-subtle">
              Recorded by {ex.node} at {clockMs(ex.firstAt)} · transaction <Mono>{ex.transaction.slice(0, 12)}…</Mono> ·{" "}
              {ex.op === "init" ? "new session" : ex.requested ? "requested rekey" : "automatic rekey (60 s)"}
              {!exchangeComplete(ex) && " · incomplete"}
            </p>
            <Ladder ex={ex} shown={shown} agent={device.name} />
          </>
        ) : (
          <div className="flex items-start gap-3 rounded-lg border border-dashed border-line-strong px-3 py-3 text-[13px] text-fg-subtle">
            <ShieldQuestion className="mt-0.5 size-4 shrink-0" />
            No exchange has been recorded for this device since telemetry was enabled. Start a fresh session or request a rekey.
          </div>
        )}
        <div className="mt-4 flex flex-wrap gap-2">
          <ActionButton request={{ action: "rekey", device: device.name }} icon={<KeyRound />} variant="default" />
          <ActionButton request={{ action: "reconnect", device: device.name }} icon={<RefreshCw />} />
        </div>
        <LastResult target={device.name} />
      </Section>

      {recent.length > 1 && (
        <Section title="Recorded exchanges" className="border-t border-line">
          <ul className="space-y-1">
            {recent.map((e) => (
              <li key={e.transaction}>
                <button
                  type="button"
                  onClick={() => {
                    setPicked(e.transaction);
                    startReplay(e.transaction);
                  }}
                  className={cn(
                    "flex w-full items-center gap-2 rounded-md px-2 py-1.5 text-left text-[13px] hover:bg-surface-3",
                    e.transaction === ex?.transaction && "bg-surface-3 font-semibold",
                  )}
                >
                  <span className="font-mono text-xs text-fg-subtle tabular">{clock(e.firstAt)}</span>
                  <span>{e.op === "init" ? "Handshake" : `Rekey ${e.baseEpoch} → ${e.targetEpoch}`}</span>
                  <span className="flex-1" />
                  <span className="text-xs text-fg-subtle">{e.op === "init" ? "new session" : e.requested ? "requested" : "automatic"}</span>
                </button>
              </li>
            ))}
          </ul>
        </Section>
      )}

      <Section title="This connection" aside={<Source kind="observed" />} className="border-t border-line">
        {c ? (
          <KV
            items={[
              ["TLS cipher suite", c.tlsSuite ? <Mono>{c.tlsSuite}</Mono> : <Unknown />],
              ["TLS key exchange", c.tlsGroup ? <Mono>{c.tlsGroup}</Mono> : <Unknown />],
              ["AHPQ session id", c.ahpqSession ? <Mono>{c.ahpqSession}…</Mono> : <Unknown />],
              ["Agent address", c.peerAddr ? <Mono>{c.peerAddr}</Mono> : <Unknown />],
              ["Session started", clock(c.startedAt)],
              ["Owner node", c.node],
            ]}
          />
        ) : (
          <Note>No active lease: this device has no session right now.</Note>
        )}
      </Section>

      <Section title="What protects a management message" aside={<Source kind="explained" />} className="border-t border-line">
        <ol className="space-y-2">
          {PROTECTION_LAYERS.map((l, i) => (
            <li key={l.name} className="flex gap-3 text-[13px]">
              <span className="grid size-5 shrink-0 place-items-center rounded-full bg-surface-3 text-[11px] font-bold">{i + 1}</span>
              <span>
                <span className="font-semibold">{l.name}.</span> <span className="text-fg-subtle">{l.detail}</span>
              </span>
            </li>
          ))}
        </ol>
        <Note className="mt-3">AHPQ is an experimental research protocol and has not been audited. No key material is ever shown here.</Note>
      </Section>
    </>
  );
}
