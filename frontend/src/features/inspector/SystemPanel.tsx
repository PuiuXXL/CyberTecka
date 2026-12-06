// Fara selectie: ce arata ecranul si ce NU pretinde sistemul. Tot aici:
// PostgreSQL si resursa protejata, cand sunt selectate.

import { Lock, MousePointerClick } from "lucide-react";
import { Note, Section } from "@/components/section";
import { Pill, Source } from "@/components/status";
import { HONEST_LIMITS } from "@/domain/ahpq";
import { isAccessOutdated, STATE_META } from "@/domain/policy";
import { clock } from "@/lib/format";
import { cn } from "@/lib/utils";
import { useConsole } from "@/store/console";
import { ActionButton } from "./ActionButton";

function Limits() {
  return (
    <Section title="What this system does not claim" className="border-t border-line">
      <ul className="space-y-2 text-[13px] leading-relaxed text-fg-muted">
        {HONEST_LIMITS.map((l) => (
          <li key={l} className="flex gap-2">
            <span className="mt-[7px] size-1.5 shrink-0 rounded-full bg-suspicious" />
            {l}
          </li>
        ))}
      </ul>
    </Section>
  );
}

export function SystemPanel() {
  return (
    <>
      <header className="border-b border-line px-5 py-4">
        <div className="text-2xl font-bold tracking-tight">Security overlay</div>
        <div className="text-[13px] text-fg-subtle">Three endpoint agents, two Security Nodes, one database, one protected resource</div>
      </header>
      <Section title="How to read the map">
        <ul className="space-y-2.5 text-[13.5px] leading-relaxed text-fg-muted">
          <li>
            <b className="text-fg">Endpoints</b> run an agent that watches a directory, USB events and submitted URLs.
          </li>
          <li>
            <b className="text-crypto">Purple links</b> are management channels: mutual TLS 1.3 with an experimental AHPQ session inside.
          </li>
          <li>
            <b className="text-fg">Security Nodes</b> apply a fixed policy and store every decision in PostgreSQL.
          </li>
          <li>
            The <b className="text-fg">protected resource</b> asks PostgreSQL on every request whether a device may enter.
          </li>
        </ul>
        <p className="mt-4 flex items-center gap-2 rounded-lg bg-surface-2 px-3 py-2.5 text-[13.5px] font-medium text-fg-muted">
          <MousePointerClick className="size-4 shrink-0 text-crypto" />
          Click an endpoint, a purple channel or a node to inspect it and to act on it.
        </p>
      </Section>
      <Limits />
    </>
  );
}

export function StorePanel() {
  const snapshot = useConsole((s) => s.snapshot);
  const db = snapshot?.database ?? "unknown";
  return (
    <>
      <header className="flex items-center justify-between border-b border-line px-5 py-4">
        <div>
          <div className="text-2xl font-bold tracking-tight">PostgreSQL</div>
          <div className="text-[13px] text-fg-subtle">Source of truth shared by both Security Nodes</div>
        </div>
        <Pill tone={db === "online" ? "trusted" : db === "offline" ? "quarantined" : "offline"}>{db}</Pill>
      </header>
      <Section title="What lives here" aside={<Source kind="explained" />}>
        <Note>
          Devices and the certificate allowlist, leases with their generations, events and incidents, commands, snapshots and approved baselines, and
          the audit log this console streams. No security state exists only in a node's memory.
        </Note>
        {snapshot?.databaseDetail && <p className="mt-3 text-[13px] font-semibold text-quarantined">{snapshot.databaseDetail}</p>}
      </Section>
      <Section title="Single point of failure" className="border-t border-line">
        <Note>
          If PostgreSQL is unavailable the nodes refuse administration and new connections, the protected resource denies every request, and agents keep
          queueing events locally until it returns. Node failover does not cover the database.
        </Note>
      </Section>
    </>
  );
}

export function ResourcePanel() {
  const snapshot = useConsole((s) => s.snapshot);
  const access = useConsole((s) => s.access);
  return (
    <>
      <header className="border-b border-line px-5 py-4">
        <div className="text-2xl font-bold tracking-tight">Protected resource</div>
        <div className="text-[13px] text-fg-subtle">Demo service · GET /protected over mutual TLS</div>
      </header>
      <Section title="Access decisions" aside={<Source kind="observed" />}>
        <ul className="space-y-2">
          {snapshot?.devices.map((d) => {
            const o = access[d.id];
            const outdated = !!o && isAccessOutdated(o, d.state);
            return (
              <li key={d.id} className="flex items-center gap-3 rounded-lg border border-line px-3 py-2">
                <span className="w-8 text-[15px] font-bold">{d.name}</span>
                <span className="min-w-0 flex-1 text-[13px]">
                  {o && outdated ? (
                    <span
                      className="text-fg-faint"
                      title={`Recorded before ${d.name} became ${STATE_META[d.state].label.toLowerCase()}. The resource only decides on request: probe again for a current decision.`}
                    >
                      {o.granted ? "granted" : "denied"} · {clock(o.at)} · <span className="italic">outdated</span>
                    </span>
                  ) : o ? (
                    <span className={cn("font-semibold", o.granted ? "text-trusted" : "text-quarantined")}>
                      {o.httpCode ? `HTTP ${o.httpCode} · ` : ""}
                      {o.granted ? "granted" : `denied · ${o.reasons.join(", ")}`}
                      <span className="font-normal text-fg-subtle"> · {clock(o.at)}</span>
                    </span>
                  ) : (
                    <span className="text-fg-faint italic">not probed yet</span>
                  )}
                </span>
                <ActionButton request={{ action: "access", device: d.name }} icon={<Lock />}>
                  Probe
                </ActionButton>
              </li>
            );
          })}
        </ul>
      </Section>
      <Section title="How it decides" aside={<Source kind="explained" />} className="border-t border-line">
        <Note>
          On every request the resource reads PostgreSQL: the device is enrolled, its certificate is the authorized one, its state is trusted, its last
          heartbeat is under 20 s old and a lease is active. If the database cannot be read, access is denied. This is the only thing quarantine
          controls in this lab.
        </Note>
      </Section>
    </>
  );
}
