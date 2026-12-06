// Segmentul „Processes” din fila Integrity (EDR-lite, faza 2): tabelul proceselor
// de laborator ale endpoint-ului, asa cum il tine agentul. In laborator trei
// endpoint-uri impart aceeasi masina, deci agentul vede numai procesele pornite cu
// marcajul lui (`CYBERTECKA_ENDPOINT=<nume>`, acelasi utilizator OS) si descendentii
// lor. Nicio actiune manuala de oprire: agentul opreste singur un proces malitios,
// iar restul il cere nodul prin „Repair problem”. Faza 3: conexiunile fiecarui proces
// (senzorul de retea) si bannerul „Network isolated” (izolarea simulata a gazdei).

import { Ban, Loader2, Network, Terminal } from "lucide-react";
import { useState, type ReactNode } from "react";
import { Dot, Mono, Source } from "@/components/status";
import { Button } from "@/components/ui/button";
import { Tip } from "@/components/ui/tooltip";
import { behaviorLabel } from "@/domain/feed";
import { BEHAVIOR_SAMPLES, type BehaviorSampleInfo } from "@/domain/scenarios";
import type {
  BehaviorVerdict,
  DeviceDetail,
  EndpointDevice,
  KillTargetView,
  NetIsolationView,
  PersistenceItemView,
  ProcessFlagView,
  ProcessInfoView,
  Tone,
} from "@/domain/types";
import { clock } from "@/lib/format";
import { cn } from "@/lib/utils";
import { actionKey, useConsole } from "@/store/console";
import { SampleRow } from "./Hardware";

export const VERDICT_TEXT: Record<BehaviorVerdict, string> = { suspicious: "text-suspicious", malicious: "text-quarantined" };
const VERDICT_TONE: Record<BehaviorVerdict, Tone> = { suspicious: "suspicious", malicious: "quarantined" };

const SCOPE_FALLBACK =
  "Lab scope: only processes started with this endpoint's marker (same OS user) and their descendants. A real deployment monitors the whole host with privileges (eBPF or auditd); polling /proc can miss processes shorter than one interval.";

/** Cea mai severa detectie a unui proces. */
export const worstFlag = (p: Pick<ProcessInfoView, "flags">): ProcessFlagView | undefined =>
  [...p.flags].sort((a, b) => (a.verdict === b.verdict ? 0 : a.verdict === "malicious" ? -1 : 1))[0];

/** Eticheta scurta a regulii (fara tehnica). */
export const ruleName = (ruleId: string) => behaviorLabel(ruleId).split(" · ")[0];

const ROLE_TEXT: Record<string, string> = {
  actor: "",
  parent: "parent of a flagged process",
  writer: "attributed writer",
};

/** Tooltip-ul unui proces: tot ce stie agentul despre el. */
export function procTip(p: ProcessInfoView): ReactNode {
  return (
    <span className="block space-y-0.5">
      <span className="block">
        {p.name} · pid {p.pid} · ppid {p.ppid} · start {p.startTime}
        {p.uid !== undefined ? ` · uid ${p.uid}` : ""}
      </span>
      {p.exe && <span className="block font-mono text-[11px] break-all opacity-80">exe {p.exe}</span>}
      <span className="block font-mono text-[11px] opacity-80">sha256 {p.exeSha256 ? `${p.exeSha256.slice(0, 16)}…` : "not computed (hashing or too large)"}</span>
      {p.cmdline && <span className="block font-mono text-[11px] break-all opacity-80">{p.cmdline}</span>}
      {p.cwd && <span className="block font-mono text-[11px] break-all opacity-70">cwd {p.cwd}</span>}
      <span className="block opacity-70">
        {p.marked ? "Carries this endpoint's lab marker." : "In scope as a descendant of a marked process."}
        {p.startedAt ? ` Started ${clock(p.startedAt)}.` : ""}
      </span>
      {p.kill && (
        <span className="block opacity-80">
          Killed by the {p.kill.by} · {p.kill.signal}
          {p.kill.at ? ` at ${clock(p.kill.at)}` : ""}
          {p.kill.detail ? ` · ${p.kill.detail}` : ""}
        </span>
      )}
    </span>
  );
}

/** Explicatia izolarii de retea simulate (tooltip-ul bannerului). */
export const ISOLATION_TIP =
  "Simulated host network isolation: the agent engaged it on a malicious network detection, keeps it in its local state (it survives a restart) and reports it in every heartbeat. While it lasts, any lab process of this endpoint that opens a connection to anything but the Security Nodes is killed and reported; the agent's own channel to the nodes keeps working. On a real host this maps to firewall rules (nftables or WFP) that allow only the Security Nodes; no OS firewall rule is changed here (no root). Only the node lifts it, after the incident is remediated; Repair problem does it as one of its steps.";

/** Izolarea aplicata de agent; daca numai nodul o are (reimpunere in curs), cea a nodului. */
export function isolationOf(detail: DeviceDetail): (NetIsolationView & { agent: boolean }) | undefined {
  const agent = detail.processes?.isolation;
  if (agent) return { ...agent, agent: true };
  const node = detail.netIsolation;
  return node ? { since: node.since, eventId: node.eventId, ruleId: node.ruleId ?? "", reason: "", allowed: [], agent: false } : undefined;
}

const TRY_CONNECTION: BehaviorSampleInfo = {
  id: "beaconing",
  label: "Try a connection",
  mitre: "T1071",
  expected: "suspicious",
  network: true,
  about:
    "Runs the inert beaconing sample (loopback only, 127.0.0.67:47445). While the host is isolated its first connection goes to something other than a Security Node. The isolation is simulated: nothing blocks the connection; the agent kills the process right after it connects and reports it to the node. No new incident.",
};

/** „Network isolated”: izolarea in vigoare; numai nodul o ridica (Repair problem). */
function Isolation({ device, detail, iso }: { device: EndpointDevice; detail: DeviceDetail; iso: NetIsolationView & { agent: boolean } }) {
  const refused = detail.netRefused?.length ?? 0;
  return (
    <div className="mb-3 rounded-md border border-quarantined/40 bg-quarantined/5 px-3 py-2.5 text-xs">
      <div className="flex items-center justify-between gap-2">
        <Tip content={ISOLATION_TIP}>
          <span className="inline-flex cursor-help items-center gap-1.5 font-semibold text-quarantined">
            <Ban className="size-3.5" /> Network isolated
            <span className="font-normal text-fg-subtle">· since {clock(iso.since)} · simulated</span>
          </span>
        </Tip>
        <BehaviorButton device={device.name} sample={TRY_CONNECTION} />
      </div>
      <p className="mt-1.5 leading-relaxed text-fg-muted">
        {iso.agent ? (
          <>
            {iso.reason || ruleName(iso.ruleId)}. Only the Security Nodes{iso.allowed.length ? <> (<Mono className="text-[11px]">{iso.allowed.join(", ")}</Mono>)</> : null} stay reachable.
          </>
        ) : (
          "Recorded by the node; the agent does not report it yet. The node sends it again."
        )}
        {refused > 0 && ` ${refused} connection${refused === 1 ? "" : "s"} made during isolation so far (process killed after connecting).`}
        {detail.netIsolation?.releasePending && " Lift requested: waiting for the agent."}
      </p>
    </div>
  );
}

/** Conexiunile unui proces, pe scurt: destinatiile iesite (cu numaratoarea) si socket-urile in ascultare. */
function Connections({ p }: { p: ProcessInfoView }) {
  const conns = p.connections ?? [];
  const dests = p.destinations ?? [];
  const listening = conns.filter((c) => c.direction === "listen");
  if (!dests.length && !listening.length) return null;
  const tip = (
    <span className="block space-y-0.5">
      {conns.map((c) => (
        <span key={`${c.inode ?? c.local}-${c.remote}`} className="block font-mono text-[11px]">
          {c.proto} {c.local} → {c.remote} · {c.state} · {c.direction}
          {c.open ? "" : " · closed"}
          {c.ioc ? ` · ${c.ioc}` : ""}
          {c.refused ? " · made while isolated: process killed" : ""}
          {c.node ? " · Security Node" : ""}
        </span>
      ))}
      <span className="block opacity-70">Sockets of this process only, read from /proc/net and tied by inode through /proc/{p.pid}/fd.</span>
    </span>
  );
  return (
    <Tip content={tip} side="left">
      <span className="mt-0.5 block cursor-help space-y-0.5 pl-3.5 text-[11px]">
        {listening.slice(0, 2).map((c) => (
          <span key={`l${c.local}`} className="block text-fg-subtle">
            listening <Mono className={cn("text-[10.5px]", c.ioc ? "text-quarantined" : "text-fg-muted")}>{c.local}</Mono>
            {c.ioc ? ` · ${c.ioc} stand-in` : ""}
          </span>
        ))}
        {dests.slice(0, 3).map((d) => {
          const refused = conns.some((c) => c.remote === d.remote && c.refused);
          return (
            <span key={d.remote} className="block text-fg-subtle">
              → <Mono className={cn("text-[10.5px]", d.ioc ? "text-quarantined" : refused ? "text-suspicious" : "text-fg-muted")}>{d.remote}</Mono> · {d.connections} conn
              {d.meanIntervalMs !== undefined && d.connections > 1 ? ` · every ${(d.meanIntervalMs / 1000).toFixed(1)} s` : ""}
              {d.ioc ? <span className="text-quarantined"> · {d.ioc}</span> : null}
              {refused ? <span className="text-suspicious"> · during isolation</span> : null}
            </span>
          );
        })}
      </span>
    </Tip>
  );
}

/** Starea unui proces, pe scurt. */
function stateText(p: ProcessInfoView): string {
  if (p.state === "killed" || p.kill) return `killed by ${p.kill?.by ?? "?"} · ${p.kill?.signal ?? "SIGKILL"}`;
  if (p.state === "exited") return p.endedAt ? `exited ${clock(p.endedAt)}` : "exited";
  return "running";
}

/** Un proces: nume, PID si (daca exista) detectia lui; oprit = taiat, terminat = estompat. */
export function ProcLabel({ p, decided = true, className }: { p: Pick<ProcessInfoView, "name" | "pid" | "state" | "kill" | "flags"> & Partial<ProcessInfoView>; decided?: boolean; className?: string }) {
  const flag = decided ? worstFlag(p) : undefined;
  const gone = p.state !== "running" || !!p.kill;
  return (
    <span className={cn("inline-flex min-w-0 items-baseline gap-1.5", className)}>
      <span className={cn("font-mono text-[11.5px]", flag ? VERDICT_TEXT[flag.verdict] : "text-fg", gone && "opacity-60", (p.state === "killed" || p.kill) && "line-through")}>{p.name}</span>
      <Mono className="text-[10.5px] text-fg-faint">{p.pid}</Mono>
    </span>
  );
}

/** Linia unui proces (cel mai vechi stramos sus), cu subarborele oprit sub proces. */
export function LineageChain({
  lineage,
  shown = lineage.length,
  decided,
  killed,
}: {
  lineage: ProcessInfoView[];
  shown?: number;
  /** Detectiile apar odata cu verdictul regulii. */
  decided: boolean;
  /** Tintele opririi (dupa pasul de oprire). */
  killed?: KillTargetView[];
}) {
  const visible = lineage.slice(Math.max(0, lineage.length - shown));
  const actor = lineage.at(-1);
  const extra = (killed ?? []).filter((k) => k.pid !== actor?.pid);
  return (
    <ol className="space-y-1 text-xs">
      {visible.map((p, i) => {
        const isActor = p === actor;
        const flag = decided ? worstFlag(p) : undefined;
        const k = killed?.find((x) => x.pid === p.pid);
        return (
          <li key={`${p.pid}-${p.startTime}`} className="flex items-baseline gap-2" style={{ paddingLeft: i * 14 }}>
            <span className="text-fg-faint">{i === 0 ? "•" : "└"}</span>
            <Tip content={procTip(p)} side="left">
              <span className="cursor-help">
                <ProcLabel p={{ ...p, kill: k ? (p.kill ?? { by: "agent", signal: "SIGKILL", detail: k.detail }) : undefined, state: k?.outcome === "killed" ? "killed" : decided ? p.state : "running" }} decided={decided} />
              </span>
            </Tip>
            {isActor && <span className="text-[11px] text-fg-subtle">{flag ? `${flag.verdict} · ${flag.mitre.join(" · ")}` : "the rule checks this process"}</span>}
            {!isActor && flag && ROLE_TEXT[flag.role] && <span className="text-[11px] text-fg-subtle">{ROLE_TEXT[flag.role]}</span>}
            {k && <span className={cn("text-[11px]", k.outcome === "killed" ? "text-recovering" : "text-suspicious")}>{k.outcome}</span>}
          </li>
        );
      })}
      {extra.map((k) => (
        <li key={`k${k.pid}-${k.startTime}`} className="flex items-baseline gap-2" style={{ paddingLeft: visible.length * 14 }}>
          <span className="text-fg-faint">└</span>
          <span className="font-mono text-[11.5px] text-fg line-through opacity-60">{k.name}</span>
          <Mono className="text-[10.5px] text-fg-faint">{k.pid}</Mono>
          <span className={cn("text-[11px]", k.outcome === "killed" ? "text-recovering" : "text-suspicious")}>{k.outcome} · subtree</span>
        </li>
      ))}
    </ol>
  );
}

/** Artefactele de persistenta semnalate: cale, mecanism, tehnica, starea. */
export function PersistenceList({ items, shown = items.length }: { items: PersistenceItemView[]; shown?: number }) {
  return (
    <ul className="space-y-1 text-xs">
      {items.slice(0, shown).map((it) => (
        <li key={it.path} className="flex items-baseline gap-2">
          <Tip
            content={
              <span className="block space-y-0.5">
                <span className="block">
                  {it.mechanism} · {it.change} · {it.size ?? "?"} B
                </span>
                {it.sha256 && <span className="block font-mono text-[11px] opacity-70">sha256 {it.sha256.slice(0, 16)}…</span>}
                {it.excerpt && <span className="block font-mono text-[11px] break-all opacity-80">{it.excerpt}</span>}
                <span className="block opacity-70">Relative to this endpoint's lab home (.demo/agents/&lt;agent&gt;/home), never the real home.</span>
              </span>
            }
            side="left"
          >
            <span className={cn("min-w-0 cursor-help break-all font-mono text-[11px]", it.state === "removed" ? "text-fg-subtle line-through" : "text-fg")}>{it.path}</span>
          </Tip>
          <span className="shrink-0 text-[11px] text-fg-subtle">
            {it.mechanism}
            {it.mitre && (
              <>
                {" "}
                · <Mono className="text-[10.5px] text-suspicious">{it.mitre}</Mono>
              </>
            )}
          </span>
          <span className={cn("ml-auto shrink-0 text-[11px]", it.state === "removed" ? "text-recovering" : "text-suspicious")}>
            {it.state === "removed" ? `in the vault${it.removedAt ? ` ${clock(it.removedAt)}` : ""}` : "present"}
          </span>
        </li>
      ))}
    </ul>
  );
}

interface Row {
  p: ProcessInfoView;
  depth: number;
}

/** Arborele: copiii sub parinte (dupa `ppid`), ordonati dupa pornire; un proces fara parinte vizibil e radacina. */
function treeRows(list: ProcessInfoView[]): Row[] {
  const key = (p: ProcessInfoView) => `${p.pid}-${p.startTime}`;
  const running = new Map(list.filter((p) => p.state === "running").map((p) => [p.pid, p]));
  const children = new Map<string, ProcessInfoView[]>();
  const roots: ProcessInfoView[] = [];
  for (const p of list) {
    // Un parinte oprit nu mai poate avea copii vii: legatura se face numai cu procesul viu cu acel PID,
    // sau cu un proces terminat pornit inaintea copilului.
    const parent = running.get(p.ppid) ?? list.find((x) => x.pid === p.ppid && x !== p && x.startTime <= p.startTime);
    if (parent && parent !== p) children.set(key(parent), [...(children.get(key(parent)) ?? []), p]);
    else roots.push(p);
  }
  const byStart = (a: ProcessInfoView, b: ProcessInfoView) => a.startTime - b.startTime || a.pid - b.pid;
  const out: Row[] = [];
  const seen = new Set<string>();
  const walk = (p: ProcessInfoView, depth: number) => {
    if (seen.has(key(p))) return;
    seen.add(key(p));
    out.push({ p, depth });
    for (const c of (children.get(key(p)) ?? []).sort(byStart)) walk(c, depth + 1);
  };
  for (const r of roots.sort(byStart)) walk(r, 0);
  return out;
}

/** Tabelul proceselor de laborator ale endpoint-ului. */
export function ProcessTree({ device, detail }: { device: EndpointDevice; detail: DeviceDetail }) {
  const [showEnded, setShowEnded] = useState(false);
  const table = detail.processes;
  const head = (
    <div className="mb-3 flex items-center justify-between gap-2">
      <h3 className="label-caps">Processes · lab scope</h3>
      <span className="flex items-center gap-2">
        {table?.sampledAt && (
          <span className="text-[11px] text-fg-faint">
            {clock(table.sampledAt)}
            {table.pollMs ? ` · every ${table.pollMs} ms` : ""}
          </span>
        )}
        <Tip
          content={
            <span className="block space-y-1">
              <span className="block">{table?.scope ?? SCOPE_FALLBACK}</span>
              {table?.network?.scope && <span className="block">{table.network.scope}</span>}
              {table?.network?.intel && (
                <span className="block opacity-80">
                  Threat intel: {table.network.intel}
                  {table.network.entries.length ? ` · ${table.network.entries.join(", ")}` : ""}
                </span>
              )}
            </span>
          }
        >
          <span className="cursor-help">
            <Source kind="observed" />
          </span>
        </Tip>
      </span>
    </div>
  );
  const iso = isolationOf(detail);
  if (!table)
    return (
      <section className="border-t border-line px-5 py-4">
        {head}
        {iso && <Isolation device={device} detail={detail} iso={iso} />}
        <p className="text-xs text-fg-subtle">
          Process table <span className="italic">not reported</span>: the agent does not answer.
        </p>
      </section>
    );
  if (table.error)
    return (
      <section className="border-t border-line px-5 py-4">
        {head}
        {iso && <Isolation device={device} detail={detail} iso={iso} />}
        <p className="rounded-md border border-quarantined/40 bg-quarantined/5 px-3 py-2.5 text-xs leading-relaxed text-quarantined">{table.error}</p>
      </section>
    );
  const important = (p: ProcessInfoView) => p.state === "running" || p.flags.length > 0 || !!p.kill;
  const ended = table.processes.filter((p) => !important(p));
  const visible = showEnded ? table.processes : table.processes.filter(important);
  const rows = treeRows(visible);
  return (
    <section className="border-t border-line px-5 pt-4 pb-5">
      {head}
      {iso && <Isolation device={device} detail={detail} iso={iso} />}
      {rows.length === 0 ? (
        <p className="text-xs text-fg-subtle">No lab processes on this endpoint.</p>
      ) : (
        <ul className="space-y-1">
          {rows.slice(0, 48).map(({ p, depth }) => {
            const flag = worstFlag(p);
            const tone: Tone = flag ? VERDICT_TONE[flag.verdict] : p.state === "running" ? "neutral" : "offline";
            return (
              <li key={`${p.pid}-${p.startTime}`} className="text-xs" style={{ paddingLeft: depth * 14 }}>
                <div className="flex items-baseline gap-2">
                  <Dot tone={tone} className="translate-y-[-1px]" />
                  <Tip content={procTip(p)} side="left">
                    <span className="min-w-0 cursor-help">
                      <ProcLabel p={p} />
                    </span>
                  </Tip>
                  {flag && (
                    <span className={cn("min-w-0 truncate text-[11px]", VERDICT_TEXT[flag.verdict])}>
                      {ROLE_TEXT[flag.role] ? `${ROLE_TEXT[flag.role]} · ` : ""}
                      {ruleName(flag.ruleId)} · <Mono className={cn("text-[10.5px]", VERDICT_TEXT[flag.verdict])}>{flag.mitre.join(" · ")}</Mono>
                    </span>
                  )}
                  <span className={cn("ml-auto shrink-0 text-[11px]", p.kill ? "text-recovering" : "text-fg-subtle")}>{stateText(p)}</span>
                </div>
                {p.kill?.detail && <p className="mt-0.5 pl-3.5 text-[11px] text-fg-subtle">{p.kill.detail}</p>}
                <Connections p={p} />
              </li>
            );
          })}
        </ul>
      )}
      {ended.length > 0 && (
        <button type="button" onClick={() => setShowEnded((v) => !v)} className="mt-2 text-[11px] text-fg-subtle hover:text-fg-muted">
          {showEnded ? "Hide ended processes" : `+${Math.min(ended.length, 99)} ended process${ended.length === 1 ? "" : "es"}`}
        </button>
      )}
      {table.persistence.length > 0 && (
        <div className="mt-4">
          <h4 className="label-caps mb-2">Persistence artifacts</h4>
          <PersistenceList items={table.persistence} />
        </div>
      )}
    </section>
  );
}

/** O proba comportamentala: ruleaza ca proces separat; tooltip-ul spune ce face si ce ar trebui sa vada regula. */
export function BehaviorButton({ device, sample }: { device: string; sample: BehaviorSampleInfo }) {
  const request = { action: "behavior", device, sample: sample.id } as const;
  const busy = useConsole((s) => !!s.busy[actionKey(request)]);
  const act = useConsole((s) => s.act);
  const suspicious = sample.expected === "suspicious";
  return (
    <Tip
      content={
        <span className="block space-y-1">
          <span className="block">{sample.about}</span>
          <span className="block font-mono text-[11px] opacity-70">
            MITRE ATT&CK {sample.mitre}
            {sample.network ? " · loopback only" : ""} · securityctl lab behavior --agent {device} --sample {sample.id}
          </span>
        </span>
      }
    >
      <span className="inline-flex">
        <Button
          variant="danger"
          size="sm"
          disabled={busy}
          onClick={() => void act(request)}
          className={suspicious ? "border-suspicious/50 bg-suspicious/5 text-suspicious hover:bg-suspicious/10" : undefined}
        >
          {busy ? <Loader2 className="animate-spin" /> : sample.network ? <Network /> : <Terminal />}
          {sample.label}
        </Button>
      </span>
    </Tip>
  );
}

/** Randurile „Simulate” pentru procese: probele inerte, grupate dupa verdictul asteptat. */
export function ProcessSimulate({ device }: { device: EndpointDevice }) {
  return (
    <>
      <SampleRow label="Malicious">
        {BEHAVIOR_SAMPLES.filter((x) => x.expected === "malicious" && !x.network).map((x) => (
          <BehaviorButton key={x.id} device={device.name} sample={x} />
        ))}
      </SampleRow>
      <SampleRow label="Suspicious">
        {BEHAVIOR_SAMPLES.filter((x) => x.expected === "suspicious" && !x.network).map((x) => (
          <BehaviorButton key={x.id} device={device.name} sample={x} />
        ))}
      </SampleRow>
      <SampleRow label="Network">
        {BEHAVIOR_SAMPLES.filter((x) => x.network).map((x) => (
          <BehaviorButton key={x.id} device={device.name} sample={x} />
        ))}
      </SampleRow>
    </>
  );
}
