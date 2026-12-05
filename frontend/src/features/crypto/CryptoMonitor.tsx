// Vederea criptografica: ciclul fiecarei sesiuni, schimbul in sase mesaje
// si straturile care protejeaza un mesaj. Fara material de cheie.

import { ArrowRight, Lock } from "lucide-react";
import { motion } from "motion/react";
import { useState } from "react";
import { Mono, StatePill } from "@/components/status";
import { AHPQ_MESSAGES, PROTECTION_LAYERS } from "@/domain/ahpq";
import type { EndpointDevice } from "@/domain/types";
import { ago, clock } from "@/lib/format";
import { useNow } from "@/lib/useNow";
import { cn } from "@/lib/utils";
import { useConsole } from "@/store/console";
import { SessionTrack } from "./SessionTrack";

// Referinta stabila: un `[]` nou la fiecare citire face store-ul sa randeze la infinit.
const NO_DEVICES: EndpointDevice[] = [];
const kib = (b: number) => (b >= 1024 ? `${(b / 1024).toFixed(1)} KiB` : `${b} B`);

function SessionRow({ d, focused, onFocus }: { d: EndpointDevice; focused: boolean; onFocus: () => void }) {
  const now = useNow(1_000);
  const tls = useConsole((s) => s.snapshot?.coverage.tls);
  return (
    <li>
      <button
        type="button"
        onClick={onFocus}
        className={cn(
          "w-full px-5 py-4 text-left transition-colors",
          focused ? "bg-white/[0.03]" : "hover:bg-white/[0.02]",
        )}
      >
        <div className="mb-4 flex items-center justify-between gap-3">
          <div className="flex items-center gap-3">
            <span className="text-[15px] font-semibold tracking-tight">{d.name}</span>
            <StatePill device={d} />
          </div>
          <span className="text-xs text-fg-subtle tabular">
            {d.nodeId ?? "no node"} · generation {d.generation ?? "—"}
          </span>
        </div>
        <SessionTrack device={d} />
        <div className="mt-4 flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-fg-subtle tabular">
          <span>Started {clock(d.session.startedAt)}</span>
          <span>
            {d.session.rekeys} rekey{d.session.rekeys === 1 ? "" : "s"} this session
            {d.session.lastRekeyAt ? ` · last ${ago(d.session.lastRekeyAt, now)}` : ""}
          </span>
          {tls && d.session.cipherSuite && (
            <Mono className="text-2xs text-fg-faint">
              {d.session.cipherSuite} · {d.session.keyExchange}
            </Mono>
          )}
        </div>
      </button>
    </li>
  );
}

function Exchange({ d }: { d?: EndpointDevice }) {
  const phase = d?.session.phase;
  const inFlight = phase === "handshake" || phase === "rekeying";
  const step = inFlight ? (d?.session.step ?? 0) : phase === "active" ? 6 : 0;
  const rekey = phase === "rekeying" || (!inFlight && (d?.session.epoch ?? 0) > 0);
  const title = phase === "rekeying" ? "Full Hybrid Rekey" : phase === "handshake" ? "Session handshake" : "Last exchange";

  return (
    <div className="px-6 py-5">
      <div className="flex items-center justify-between">
        <h3 className="text-sm font-semibold tracking-tight">{title}</h3>
        {d && (
          <span className="text-xs text-fg-subtle">
            {d.name} ↔ {d.nodeId ?? "—"}
          </span>
        )}
      </div>
      <p className="mt-1 text-xs leading-relaxed text-fg-subtle">
        The initial handshake and every rekey run the same authenticated six-message transaction.
      </p>
      <div className="mt-5 grid grid-cols-[4.5rem_1fr_4.5rem] items-center text-2xs text-fg-subtle">
        <span>Agent · A</span>
        <span />
        <span className="text-right">Node · B</span>
      </div>
      <ol className="relative mt-2">
        <span className="absolute top-0 bottom-0 left-[2.25rem] w-px bg-line" aria-hidden />
        <span className="absolute top-0 right-[2.25rem] bottom-0 w-px bg-line" aria-hidden />
        {AHPQ_MESSAGES.map((m) => {
          const done = m.step < step || (!inFlight && m.step <= step);
          const current = inFlight && m.step === step;
          const toNode = m.from === "agent";
          return (
            <li key={m.step} className="relative grid h-12 grid-cols-[2.25rem_1fr_2.25rem] items-center">
              <span />
              <div className="relative px-1">
                <div
                  className={cn(
                    "mb-1 flex items-baseline justify-between gap-2 text-2xs transition-colors duration-300",
                    current ? "text-crypto" : done ? "text-fg-muted" : "text-fg-faint",
                    !toNode && "flex-row-reverse",
                  )}
                >
                  <span className="font-mono font-medium">{rekey ? m.rekey : m.init}</span>
                  <span className="truncate">
                    {m.carries} · {kib(m.bytes)}
                  </span>
                </div>
                <div className="relative h-px">
                  <span className={cn("absolute inset-0", done || current ? "bg-crypto/50" : "bg-fg-faint/50")} />
                  {current && (
                    <motion.span
                      key={`${d?.id}-${m.step}-${phase}`}
                      className="absolute top-1/2 size-1.5 -translate-y-1/2 rounded-full bg-crypto"
                      initial={{ left: toNode ? "0%" : "100%" }}
                      animate={{ left: toNode ? "100%" : "0%" }}
                      transition={{ duration: 0.6, ease: [0.45, 0, 0.25, 1] }}
                    />
                  )}
                  <ArrowRight
                    className={cn(
                      "absolute top-1/2 size-3 -translate-y-1/2",
                      toNode ? "-right-1" : "-left-1 rotate-180",
                      done || current ? "text-crypto/70" : "text-fg-faint",
                    )}
                  />
                </div>
              </div>
              <span />
            </li>
          );
        })}
      </ol>
      <p className="mt-3 text-xs leading-relaxed text-fg-subtle">
        {phase === "rekeying"
          ? "Current keys stay in use until REKEY_COMMIT; then the old epoch is retired (Matrix Ruin v2)."
          : phase === "handshake"
            ? "Identities come from the TLS certificates and cannot change inside the exchange."
            : `Epoch ${d?.session.epoch ?? 0} is active. Each rekey uses fresh LWE and X25519 secrets; the old traffic secret is never an input.`}
      </p>
    </div>
  );
}

function Layers({ epoch }: { epoch?: number }) {
  return (
    <div className="px-6 py-5">
      <h3 className="text-sm font-semibold tracking-tight">How a message is protected</h3>
      <div className="mt-4 rounded-xl border border-line-strong p-2.5">
        <div className="mb-2 flex items-center gap-1.5 px-1 text-2xs text-fg-muted">
          <Lock className="size-3" /> {PROTECTION_LAYERS[0].name}
        </div>
        <div className="rounded-lg border border-crypto/30 bg-crypto/[0.04] p-2.5">
          <div className="mb-2 px-1 text-2xs text-crypto">
            {PROTECTION_LAYERS[1].name}
            {epoch !== undefined ? ` · epoch ${epoch}` : ""}
          </div>
          <div className="rounded-md border border-line-strong bg-surface p-2.5">
            <div className="mb-2 px-1 text-2xs text-fg-muted">{PROTECTION_LAYERS[2].name}</div>
            <div className="rounded border border-dashed border-line-strong px-2.5 py-2 text-center text-xs text-fg-muted">
              Heartbeat · event · command
            </div>
          </div>
        </div>
      </div>
      <dl className="mt-4 space-y-3">
        {PROTECTION_LAYERS.map((l) => (
          <div key={l.name}>
            <dt className="text-xs font-medium text-fg-muted">{l.name}</dt>
            <dd className="mt-0.5 text-xs leading-relaxed text-fg-subtle">{l.detail}</dd>
          </div>
        ))}
      </dl>
      <p className="mt-4 border-t border-line pt-3 text-2xs leading-relaxed text-fg-faint">
        AHPQ2-LAB-2 is an experimental lab profile without independent cryptanalysis. The console shows session
        metadata only, never keys.
      </p>
    </div>
  );
}

export function CryptoMonitor() {
  const devices = useConsole((s) => s.snapshot?.devices ?? NO_DEVICES);
  const selectedId = useConsole((s) => s.selectedId);
  const [pinned, setPinned] = useState<string | null>(null);
  const busy = devices.find((d) => d.session.phase === "rekeying" || d.session.phase === "handshake");
  const focus = busy ?? devices.find((d) => d.id === (pinned ?? selectedId)) ?? devices[0];
  const active = devices.filter((d) => d.session.phase !== "none").length;

  return (
    <div className="grid h-full min-h-0 grid-cols-[minmax(0,1fr)_400px]">
      <div className="min-h-0 overflow-y-auto px-6 py-5">
        <div className="mb-4 flex items-end justify-between">
          <div>
            <h2 className="text-base font-semibold tracking-tight">Secure sessions</h2>
            <p className="mt-1 text-[13px] text-fg-subtle">
              Every management channel is mutual TLS 1.3 with an AHPQ hybrid session inside it.
            </p>
          </div>
          <span className="text-xs text-fg-subtle tabular">
            {active}/{devices.length} active
          </span>
        </div>
        <ul className="divide-y divide-line overflow-hidden rounded-xl border border-line-strong bg-surface">
          {devices.map((d) => (
            <SessionRow key={d.id} d={d} focused={focus?.id === d.id} onFocus={() => setPinned(d.id)} />
          ))}
        </ul>
      </div>
      <aside className="min-h-0 divide-y divide-line overflow-y-auto border-l border-line">
        <Exchange d={focus} />
        <Layers epoch={focus?.session.epoch} />
      </aside>
    </div>
  );
}
