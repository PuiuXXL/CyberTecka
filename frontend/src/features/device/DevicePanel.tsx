// Detaliile unui endpoint, dezvaluite progresiv in coloana din dreapta.

import { Check, Copy, KeyRound, RotateCcw, ShieldCheck, X } from "lucide-react";
import { useState, type ReactNode } from "react";
import { EVENT_ICON } from "@/components/event-icon";
import { KV, Note, Section } from "@/components/section";
import { Dot, Mono, Pill, StatePill } from "@/components/status";
import { TONE } from "@/components/tone";
import { Button } from "@/components/ui/button";
import { Tip } from "@/components/ui/tooltip";
import { CONNECTIVITY_META, STATE_META } from "@/domain/policy";
import type { CommandRecord, EndpointDevice, Incident } from "@/domain/types";
import { ago, clock, shortHash } from "@/lib/format";
import { useNow } from "@/lib/useNow";
import { cn } from "@/lib/utils";
import { useConsole } from "@/store/console";
import { SessionTrack } from "../crypto/SessionTrack";

function CopyId({ value }: { value: string }) {
  const [done, setDone] = useState(false);
  return (
    <button
      type="button"
      className="group inline-flex items-center gap-1.5 font-mono text-[11.5px] text-fg-subtle hover:text-fg-muted"
      onClick={() => {
        void navigator.clipboard?.writeText(value);
        setDone(true);
        setTimeout(() => setDone(false), 1_200);
      }}
    >
      {value}
      {done ? <Check className="size-3 text-trusted" /> : <Copy className="size-3 opacity-0 group-hover:opacity-100" />}
    </button>
  );
}

const INCIDENT_LABEL: Record<Incident["kind"], string> = {
  file_integrity: "File integrity",
  usb_unknown: "Unknown USB device",
  url_blocked: "Blocked URL",
};

const COMMAND_TONE: Record<CommandRecord["status"], "neutral" | "trusted" | "quarantined" | "offline"> = {
  pending: "neutral",
  sent: "neutral",
  acked: "trusted",
  failed: "quarantined",
  expired: "offline",
};

function Integrity({ d }: { d: EndpointDevice }) {
  if (!d.baseline) return <Note>No approved baseline yet.</Note>;
  const match = d.observedRoot === d.baseline.root;
  return (
    <div className="space-y-3">
      <KV
        items={[
          ["Baseline", `v${d.baseline.version}${d.baseline.files ? ` · ${d.baseline.files} files` : ""}`],
          ["Approved root", <Mono key="b">{shortHash(d.baseline.root)}</Mono>],
          [
            "Observed root",
            <span key="o" className="flex items-center gap-2">
              <Mono>{shortHash(d.observedRoot)}</Mono>
              <span className={cn("text-2xs font-medium", match ? "text-trusted" : "text-quarantined")}>
                {match ? "matches" : "differs"}
              </span>
            </span>,
          ],
        ]}
      />
    </div>
  );
}

function Restore({ d }: { d: EndpointDevice }) {
  const r = d.restore;
  if (!r) return null;
  const tone = r.status === "interrupted" || r.status === "failed" ? "quarantined" : "recovering";
  const label = { running: "Running", interrupted: "Interrupted", verified: "Verified", failed: "Failed" }[r.status];
  return (
    <Section title="Restore" aside={<Pill tone={tone}>{label}</Pill>}>
      <div className="mb-3 h-1 overflow-hidden rounded-full bg-white/[0.06]">
        <div
          className={cn("h-full rounded-full transition-[width] duration-500", TONE[tone].dot)}
          style={{ width: `${r.filesTotal ? (r.filesDone / r.filesTotal) * 100 : 100}%` }}
        />
      </div>
      <KV
        items={[
          ["Source", `Approved baseline v${r.baselineVersion}`],
          ...(r.filesTotal ? ([["Files", `${r.filesDone} of ${r.filesTotal} written`]] as [string, string][]) : []),
          ...(r.resumed ? ([["Journal", "Resumed after agent restart"]] as [string, string][]) : []),
          ...(r.removed.length ? ([["Removed", <Mono key="r">{r.removed.join(", ")}</Mono>]] as [string, ReactNode][]) : []),
          ...(r.verifiedAt ? ([["Verified", clock(r.verifiedAt)]] as [string, string][]) : []),
        ]}
      />
    </Section>
  );
}

function Incidents({ list, covered, open }: { list: Incident[]; covered: boolean; open: number }) {
  if (!covered)
    return (
      <Note>
        {open} open incident{open === 1 ? "" : "s"}. Details are not exposed by the admin API; see the node's audit log.
      </Note>
    );
  if (list.length === 0) return <Note>No incidents recorded.</Note>;
  return (
    <ul className="space-y-2">
      {list.map((i) => (
        <li key={i.id} className="flex items-start gap-3 text-[13px]">
          <Dot tone={i.resolvedAt ? "offline" : i.kind === "file_integrity" ? "quarantined" : "suspicious"} className="mt-1.5" />
          <div className="min-w-0 flex-1">
            <div className="flex items-baseline justify-between gap-2">
              <span className="font-medium">{INCIDENT_LABEL[i.kind]}</span>
              <span className="font-mono text-2xs text-fg-faint">{clock(i.openedAt)}</span>
            </div>
            <div className="truncate text-xs text-fg-subtle">
              {i.summary} · {i.resolvedAt ? `remediated ${clock(i.resolvedAt)}` : "open"}
            </div>
          </div>
        </li>
      ))}
    </ul>
  );
}

function Commands({ list }: { list: CommandRecord[] }) {
  if (list.length === 0) return <Note>No commands sent to this endpoint.</Note>;
  return (
    <ul className="space-y-1.5">
      {list.slice(0, 6).map((c) => (
        <li key={c.id} className="flex items-center justify-between gap-3 text-[13px]">
          <span className="flex min-w-0 items-center gap-2">
            <span className="font-medium capitalize">{c.action.replaceAll("_", " ")}</span>
            <Mono className="text-fg-faint">{c.id.slice(0, 8)}</Mono>
          </span>
          <span className="flex shrink-0 items-center gap-2">
            <span className={cn("text-xs", TONE[COMMAND_TONE[c.status]].text)}>{c.status}</span>
            <span className="font-mono text-2xs text-fg-faint">{clock(c.createdAt)}</span>
          </span>
        </li>
      ))}
    </ul>
  );
}

function Actions({ d }: { d: EndpointDevice }) {
  const scenarios = useConsole((s) => s.adapter.scenarios);
  const running = useConsole((s) => !!s.scenario && !s.scenario.done);
  if (!scenarios) return null;
  const reintegrate = scenarios.availability("reintegrate", d.id);
  const rekey = scenarios.availability("rekey", d.id);
  return (
    <div className="flex gap-2 border-t border-line px-5 py-4">
      <Tip content={reintegrate.ok ? "Resolve incidents, open a fresh session, reintegrate" : running ? undefined : reintegrate.reason}>
        <span className="flex-1">
          <Button
            variant="secondary"
            className="w-full"
            disabled={!reintegrate.ok}
            onClick={() => scenarios.run("reintegrate", d.id)}
          >
            {d.state === "quarantined" ? <RotateCcw /> : <ShieldCheck />}
            {d.state === "quarantined" ? "Restore & reintegrate" : "Reintegrate"}
          </Button>
        </span>
      </Tip>
      <Tip content={rekey.ok ? "Full Hybrid Rekey on the current session" : running ? undefined : rekey.reason}>
        <span>
          <Button variant="outline" disabled={!rekey.ok} onClick={() => scenarios.run("rekey", d.id)}>
            <KeyRound />
            Rekey
          </Button>
        </span>
      </Tip>
    </div>
  );
}

export function DevicePanel({ deviceId }: { deviceId: string }) {
  const d = useConsole((s) => s.snapshot?.devices.find((x) => x.id === deviceId));
  const incidents = useConsole((s) => s.snapshot?.incidents);
  const commands = useConsole((s) => s.snapshot?.commands);
  const coverage = useConsole((s) => s.snapshot?.coverage);
  const lastEvent = useConsole((s) => s.events.find((e) => e.deviceId === deviceId && e.kind !== "heartbeat"));
  const select = useConsole((s) => s.select);
  const now = useNow(1_000);
  if (!d) return null;
  const meta = STATE_META[d.state];
  const LastIcon = lastEvent ? EVENT_ICON[lastEvent.kind] : null;

  return (
    <div className="flex h-full min-h-0 flex-col">
      <div className="px-5 pt-4 pb-4">
        <div className="flex items-center justify-between">
          <span className="label-caps">Endpoint</span>
          <Button variant="ghost" size="icon-sm" onClick={() => select(null)} aria-label="Close">
            <X />
          </Button>
        </div>
        <div className="mt-1 flex items-center justify-between gap-3">
          <h2 className="text-xl font-semibold tracking-tight">{d.name}</h2>
          <StatePill device={d} className="h-6 px-2.5 text-xs" />
        </div>
        <CopyId value={d.id} />
        <p className="mt-3 text-[13px] leading-relaxed text-fg-muted">{meta.meaning}</p>
        {lastEvent && LastIcon && (
          <div className="mt-3 flex items-center gap-2 rounded-lg border border-line bg-white/[0.02] px-3 py-2 text-xs">
            <LastIcon className={cn("size-3.5", TONE[lastEvent.tone].text)} />
            <span className="truncate text-fg-muted">{lastEvent.title}</span>
            <span className="ml-auto shrink-0 text-fg-faint">{ago(lastEvent.at, now)}</span>
          </div>
        )}
      </div>

      <div className="min-h-0 flex-1 divide-y divide-line overflow-y-auto border-t border-line">
        <Section title="Connection">
          <KV
            items={[
              [
                "Status",
                <span key="c" className="flex items-center gap-2">
                  <Dot tone={CONNECTIVITY_META[d.connectivity].tone} />
                  {CONNECTIVITY_META[d.connectivity].label}
                </span>,
              ],
              ["Security Node", d.nodeId ?? "—"],
              ["Lease generation", d.generation ?? "—"],
              ["Last heartbeat", ago(d.lastHeartbeatAt, now)],
              ["Peer address", <Mono key="p">{d.peerAddr ?? "—"}</Mono>],
              ["Queued events", d.queueDepth ?? "—"],
            ]}
          />
        </Section>

        <Section title="Secure session" aside={d.session.profile}>
          <SessionTrack device={d} />
          <div className="mt-4">
            <KV
              items={[
                ["Epoch", d.session.epoch],
                ["Started", clock(d.session.startedAt)],
                ["Last rekey", d.session.lastRekeyAt ? ago(d.session.lastRekeyAt, now) : "—"],
                ...(coverage?.tls
                  ? ([
                      ["TLS", <Mono key="t">{d.session.cipherSuite}</Mono>],
                      ["Key exchange", <Mono key="k">{d.session.keyExchange}</Mono>],
                    ] as [string, ReactNode][])
                  : []),
              ]}
            />
          </div>
        </Section>

        <Section title="Integrity">
          <Integrity d={d} />
        </Section>

        <Restore d={d} />

        <Section title="Incidents" aside={d.openIncidents ? `${d.openIncidents} open` : undefined}>
          <Incidents
            list={(incidents ?? []).filter((i) => i.deviceId === d.id)}
            covered={!!coverage?.incidents}
            open={d.openIncidents}
          />
        </Section>

        <Section title="Commands">
          <Commands list={(commands ?? []).filter((c) => c.deviceId === d.id)} />
        </Section>
      </div>
      <Actions d={d} />
    </div>
  );
}
