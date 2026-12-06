// Integritatea unui endpoint: raspunsul la incident (pasii, numai-citire, si un
// singur buton "Repair problem"), redarea analizelor, arborele Merkle al directorului
// protejat, cel al inventarului hardware si procesele de laborator (EDR-lite). Nimic nu avanseaza singur din
// consola: repararea este o cerere explicita, iar nodul poate refuza orice pas.

import { Cpu, FileDiff, FileText, FileWarning, Loader2, Usb, Wrench } from "lucide-react";
import { useEffect, useState, type ReactNode } from "react";
import { Mono } from "@/components/status";
import { StepRow, type StepState } from "@/components/stepper";
import { Button } from "@/components/ui/button";
import { Segmented } from "@/components/ui/segmented";
import { Tip } from "@/components/ui/tooltip";
import { traceScopes, type TraceScope } from "@/domain/analysis";
import { incidentLabel } from "@/domain/feed";
import { baselineVerified, needsBaselineRestore } from "@/domain/integrity";
import { isAccessBlocked } from "@/domain/policy";
import { repairedAndQuiet } from "@/domain/report";
import { BEHAVIOR_SAMPLES, FILE_SAMPLES, type FileSampleInfo } from "@/domain/scenarios";
import type { DeviceDetail, EndpointDevice, FileVerdict, IncidentView } from "@/domain/types";
import { clock } from "@/lib/format";
import { cn } from "@/lib/utils";
import { actionKey, useConsole } from "@/store/console";
import { ActionButton } from "../inspector/ActionButton";
import { ChangeAnalysis } from "./ChangeAnalysis";
import { HardwareInventory, HardwareSimulate, SampleRow } from "./Hardware";
import { IncidentHistory } from "./History";
import { MerkleTree } from "./MerkleTree";
import { BehaviorButton, ProcessSimulate, ProcessTree, ruleName, worstFlag } from "./Processes";

const VERDICT_TEXT: Record<FileVerdict, string> = { clean: "text-trusted", suspicious: "text-suspicious", malicious: "text-quarantined" };

const isBlocked = (d: EndpointDevice) => isAccessBlocked(d.state);

function Changes({ incident }: { incident: IncidentView }) {
  const ev = incident.event;
  if (ev.kind === "file_integrity") {
    const changes = (ev.changes as { path: string; change: string }[] | undefined) ?? [];
    return (
      <span className="block space-y-0.5">
        {changes.map((c) => (
          <span key={c.path} className="block">
            <span className="text-quarantined">{c.change}</span> <Mono className="text-[11px] text-fg-muted">{c.path}</Mono>
          </span>
        ))}
      </span>
    );
  }
  if (ev.kind === "usb") {
    const d = (ev.device ?? {}) as Record<string, string | null>;
    return (
      <>
        USB <Mono className="text-[11px] text-fg-muted">{`${d.vendor_id}:${d.product_id}`}</Mono> not on the allowlist
      </>
    );
  }
  if (ev.kind === "url")
    return (
      <>
        <Mono className="text-[11px] text-fg-muted">{String(ev.host)}</Mono> is on the local blocklist
      </>
    );
  if (ev.kind === "file_scan")
    return (
      <>
        <Mono className="text-[11px] text-fg-muted">{String(ev.path)}</Mono> · {String(ev.verdict)}
        {ev.contained ? " · isolated by the agent" : " · not isolated at detection"}
      </>
    );
  if (ev.kind === "usb_scan") {
    const d = (ev.device ?? {}) as Record<string, string | null>;
    const failed = ((ev.checks as { id: string; passed: boolean }[] | undefined) ?? []).filter((c) => !c.passed).map((c) => c.id.replace(/^usb\./, ""));
    return (
      <>
        USB <Mono className="text-[11px] text-fg-muted">{`${d.vendor_id}:${d.product_id}`}</Mono> · {String(ev.verdict)}
        {failed.length > 0 && <span className="block text-fg-subtle">failed {failed.join(", ")}</span>}
      </>
    );
  }
  if (ev.kind === "scan_failed") return <>{String(ev.reason)}</>;
  if (ev.kind === "behavior") {
    const evidence = Array.isArray(ev.evidence) ? (ev.evidence as string[]) : [];
    const mitre = Array.isArray(ev.mitre) ? (ev.mitre as string[]) : [];
    return (
      <span className="block space-y-0.5">
        <span className="block">
          <span className={VERDICT_TEXT[ev.verdict === "malicious" ? "malicious" : "suspicious"]}>{String(ev.verdict)}</span>
          {mitre.length > 0 && (
            <>
              {" "}
              · <Mono className="text-[11px]">{mitre.join(" · ")}</Mono>
            </>
          )}{" "}
          · {processText(ev.process)}
        </span>
        {evidence.slice(0, 2).map((e) => (
          <span key={e} className="block text-fg-subtle">
            {e}
          </span>
        ))}
      </span>
    );
  }
  return null;
}

/** Procesul atribuit unei detectii, pe scurt (`ProcessRef` din eveniment). */
function processText(p: unknown): string {
  if (!p || typeof p !== "object") return "process not attributed";
  const r = p as { pid?: number; exe?: string | null };
  const exe = typeof r.exe === "string" ? r.exe.split("/").pop() : undefined;
  return `process ${r.pid ?? "?"}${exe ? ` (${exe})` : ""}`;
}

// Pasii sunt numai-citire: singura actiune este "Repair problem" din antet,
// iar pasii avanseaza pe masura ce nodul ii inregistreaza.
interface Stage {
  title: string;
  tip: string;
  done: boolean;
  failed?: boolean;
  at?: string;
  body?: ReactNode;
}

/**
 * Pasii EDR-lite ai raspunsului: oprirea proceselor semnalate care inca ruleaza si
 * mutarea artefactelor de persistenta in seif. Ambele le cere nodul, ca pasi ai
 * „Repair problem”; agentul a oprit deja local ce era malitios. Starea vine din
 * tabelul proceselor raportat de agent (lipsa = neraportat, nu „gata”).
 */
function processStages(device: EndpointDevice, detail: DeviceDetail, incident: IncidentView): Stage[] {
  if (!incident.kind.startsWith("behavior_")) return [];
  const table = detail.processes;
  const since = incident.openedAt - 60_000;
  const flaggedRunning = (table?.processes ?? []).filter((p) => p.state === "running" && !p.kill && p.flags.length > 0);
  const stopped = (table?.processes ?? []).filter((p) => p.kill && (p.kill.at ?? since) >= since);
  const stages: Stage[] = [];
  const attributed = !!incident.event.process || flaggedRunning.length > 0 || stopped.length > 0;
  if (attributed) {
    const running = table ? flaggedRunning.length : device.flaggedProcesses;
    const done = running === 0;
    stages.push({
      title: done ? (stopped.length ? `Flagged process${stopped.length > 1 ? "es" : ""} stopped` : "No flagged process running") : "Stop flagged processes",
      tip: "On a malicious verdict the agent kills the process and its marked subtree itself, at once. What is still running (a suspicious writer, the parent of a killed shell) is stopped on the node's order: Repair problem asks for it, and the agent checks again that it is the same lab process before it kills it.",
      done,
      body: !table ? (
        <>Process table not reported{running !== undefined ? ` · the agent's last heartbeat: ${running} running` : ""}.</>
      ) : (
        <span className="block space-y-0.5">
          {flaggedRunning.map((p) => {
            const f = worstFlag(p);
            return (
              <span key={`r${p.pid}`} className="block">
                <Mono className="text-[11px] text-fg">{p.name}</Mono> <Mono className="text-[10.5px] text-fg-faint">{p.pid}</Mono> · running
                {f ? <span className="text-fg-subtle"> · {ruleName(f.ruleId)}</span> : null}
              </span>
            );
          })}
          {stopped.slice(0, 4).map((p) => (
            <span key={`k${p.pid}`} className="block text-fg-subtle">
              <Mono className="text-[11px] line-through">{p.name}</Mono> <Mono className="text-[10.5px] text-fg-faint">{p.pid}</Mono> · killed by the {p.kill!.by}
              {p.kill!.at ? ` at ${clock(p.kill!.at)}` : ""}
            </span>
          ))}
        </span>
      ),
    });
  }
  const artifacts = (table?.persistence ?? []).filter((x) => (x.seenAt ?? since) >= since);
  if (incident.kind === "behavior_persistence" || artifacts.some((x) => x.state === "present")) {
    const present = table ? artifacts.filter((x) => x.state === "present").length : device.persistencePending;
    const done = present === 0;
    stages.push({
      title: done ? "Persistence removed" : "Remove persistence entries",
      tip: "On the node's order the agent moves each flagged entry (the autostart file, the unit, the crontab line, the changed .bashrc) to its read-only quarantine vault and puts back the startup files it saw when it started. Only inside this endpoint's lab home; never the real home.",
      done,
      body: !table ? (
        <>Not reported{present !== undefined ? ` · the agent's last heartbeat: ${present} left` : ""}.</>
      ) : artifacts.length ? (
        <span className="block space-y-0.5">
          {artifacts.slice(0, 6).map((x) => (
            <span key={x.path} className="block">
              <Mono className={cn("text-[11px]", x.state === "removed" ? "text-fg-subtle line-through" : "text-fg")}>{x.path}</Mono>{" "}
              <span className="text-fg-subtle">· {x.state === "removed" ? "in the vault" : x.mechanism}</span>
            </span>
          ))}
        </span>
      ) : undefined,
    });
  }
  return stages;
}

function IncidentSteps({ device, detail, incident }: { device: EndpointDevice; detail: DeviceDetail; incident: IncidentView }) {
  const t = device.name;
  const blocked = isBlocked(device);
  const since = incident.openedAt;
  const open = detail.incidents.filter((i) => !i.resolvedAt);
  const restoreNeeded = needsBaselineRestore(device, detail, incident);
  const restore = detail.restore && detail.restore.createdAt >= since ? detail.restore : undefined;
  const restoreVerified = !!device.restoreVerifiedAt && device.restoreVerifiedAt > since;
  const interrupted = restore?.status === "sent" && device.agentProcess === "stopped";
  const freshSession = device.session.online && (device.session.startedAt ?? 0) > since;
  const blockers = detail.reintegrationBlockers ?? [];
  const scanVerified = baselineVerified(device, detail);

  // Un incident USB: dispozitivul semnalat trebuie scos inainte de orice verificare.
  const stick = incident.kind.startsWith("usb_") ? String((incident.event.device as { devpath?: string } | undefined)?.devpath ?? "").replace(/^media\//, "") : "";
  const stillAttached = !!stick && !!detail.hardware?.devices.some((x) => x.id === stick);
  const autoEjected = incident.event.ejected === true;
  // Lockdown-ul USB: agentul il raporteaza in inventar, nodul il tine pana la remediere.
  const usbLocked = !!detail.hardware?.lockdown || !!detail.usbLockdown;
  // Izolarea de retea (faza 3): o detectie de retea malitioasa; agentul o raporteaza in tabela proceselor, nodul o tine pana la remediere.
  const isolation = detail.processes?.isolation ?? detail.netIsolation;
  const netIsolated = !!isolation;
  const isolating =
    isolation?.eventId === incident.eventId ||
    ((incident.kind === "behavior_c2_connection" || incident.kind === "behavior_beaconing") && incident.event.verdict === "malicious");
  const stages: Stage[] = [
    {
      title: `Detected · ${incidentLabel(incident.kind, incident.event)}`,
      tip: "The agent reported the event over its AHPQ channel; the node applied the fixed policy and opened an incident.",
      done: true,
      at: clock(incident.openedAt),
      body: <Changes incident={incident} />,
    },
    {
      title: blocked ? "Resource access blocked" : "Access block lifted",
      tip: isolating
        ? "The protected resource now denies this device on every request. The host is also isolated from the network (simulated, see below)."
        : "The protected resource now denies this device on every request. The endpoint is not isolated from the network.",
      done: true,
      at: blocked ? clock(device.stateChangedAt) : undefined,
      body: blocked ? <>The protected resource denies {t}.</> : undefined,
    },
    ...(stick
      ? [
          {
            title: stillAttached ? "Eject the device" : autoEjected ? "Ejected automatically" : "Device ejected",
            tip: autoEjected
              ? "The agent removed the malicious stick at detection, without waiting for the node: it left the hardware inventory and the inventory root changed back."
              : "The flagged stick is removed first: the agent drops it from its hardware inventory and the inventory root changes back.",
            done: !stillAttached,
          } satisfies Stage,
        ]
      : []),
    ...processStages(device, detail, incident),
    restoreNeeded
      ? {
          title: "Restore the approved baseline",
          tip: "The node streams the approved files over AHPQ; the agent writes them atomically, removes unapproved files and recomputes the root.",
          done: restoreVerified || !blocked,
          failed: interrupted || restore?.status === "failed",
          at: restore?.completedAt ? clock(restore.completedAt) : undefined,
          body: restore ? (
            <>
              {restoreVerified
                ? "Root recomputed by the agent equals the baseline."
                : interrupted
                  ? "The agent stopped mid-restore. Repair problem restarts it; the restore resumes from its journal."
                  : restore.status === "failed"
                    ? (restore.detail ?? "The restore was not verified.")
                    : `In progress · ${restore.fileCount} files`}
              {restore.removed.length > 0 && (
                <span className="block">
                  removed <Mono className="text-[11px] text-fg-muted">{restore.removed.join(", ")}</Mono>
                </span>
              )}
            </>
          ) : undefined,
        }
      : {
          title: scanVerified ? "Approved baseline verified" : "Verify the approved baseline",
          tip: "When isolation leaves the approved files intact, a matching scan after the incident is enough. The node still requires remediation and a fresh session before reintegration.",
          done: scanVerified || !blocked,
          body: scanVerified ? "The monitored directory matches the approved baseline. No restore was needed."
            : "Waiting for the node to confirm a matching scan after the incident; the agent reports its root in each heartbeat.",
        },
    {
      title: "Fresh mTLS + AHPQ session",
      tip: "Reintegration requires new keys negotiated after the incident: the agent closes its session and runs the full handshake again.",
      done: freshSession || !blocked,
      at: freshSession ? clock(device.session.startedAt) : undefined,
      body: freshSession ? <>lease #{device.leaseGeneration ?? "?"}</> : undefined,
    },
    {
      title: "Mark remediated",
      tip: "An administrator records that the cause was handled. The node keeps the incident and who closed it.",
      done: open.length === 0,
      at: incident.resolvedAt ? clock(incident.resolvedAt) : undefined,
    },
    ...(incident.kind === "usb_malicious"
      ? [
          {
            title: usbLocked ? "USB blocked" : "USB unblocked",
            tip: "Simulated USB lockdown: while it lasts every new device is refused and only identified. Only the node lifts it, after the USB incident is remediated; Repair problem does it as one of its steps.",
            done: !usbLocked,
            body: usbLocked ? <>New USB devices are refused on {t}.</> : undefined,
          } satisfies Stage,
        ]
      : []),
    ...(isolating
      ? [
          {
            title: netIsolated ? "Network isolated" : "Network isolation lifted",
            tip: "Simulated host network isolation: while it lasts, any lab process of this endpoint that opens a connection to anything but the Security Nodes is killed and reported. On a real host this maps to firewall rules (nftables or WFP) allowing only the Security Nodes; no OS firewall rule is changed here. Only the node lifts it, after the incident is remediated; Repair problem does it as one of its steps.",
            done: !netIsolated,
            at: isolation ? clock(isolation.since) : undefined,
            body: netIsolated ? <>Only the Security Nodes stay reachable from {t}&apos;s lab processes.</> : undefined,
          } satisfies Stage,
        ]
      : []),
    {
      title: blocked ? "Reintegrate" : "Reintegrated · trusted",
      tip: "The node checks every precondition (baseline root, restore, fresh session, no open incident) and only then returns the device to trusted. Never automatic.",
      done: !blocked,
      at: !blocked ? clock(device.stateChangedAt) : undefined,
      body:
        blocked && blockers.length > 0 ? (
          <span className="block space-y-0.5 text-suspicious">
            {blockers.map((b) => (
              <span key={b} className="block">
                {b}
              </span>
            ))}
          </span>
        ) : undefined,
    },
  ];

  const current = stages.findIndex((s) => !s.done);
  return (
    <ol>
      {stages.map((s, i) => {
        const state: StepState = s.done ? "done" : s.failed ? "failed" : i === current ? "active" : "pending";
        return (
          <StepRow
            key={s.title}
            index={i}
            state={state}
            title={s.title}
            tip={s.tip}
            at={s.at}
            last={i === stages.length - 1}
          >
            {s.body}
          </StepRow>
        );
      })}
    </ol>
  );
}

/** O proba: un click o scrie in directorul demo; tooltip-ul spune ce contine si ce ar trebui sa prinda analiza. */
function SampleButton({ device, sample }: { device: string; sample: FileSampleInfo }) {
  const request = { action: "inject_file", device, sample: sample.id } as const;
  const busy = useConsole((s) => !!s.busy[actionKey(request)]);
  const act = useConsole((s) => s.act);
  const bad = sample.expected !== "clean";
  return (
    <Tip
      content={
        <span className="block space-y-1">
          <span className="block">{sample.about}</span>
          <span className="block font-mono text-[11px] opacity-70">
            {sample.path} · securityctl lab inject-file --agent {device} --sample {sample.id}
          </span>
        </span>
      }
    >
      <span className="inline-flex">
        <Button variant={bad ? "danger" : "secondary"} size="sm" disabled={busy} onClick={() => void act(request)} className={sample.expected === "suspicious" ? "border-suspicious/50 bg-suspicious/5 text-suspicious hover:bg-suspicious/10" : undefined}>
          {busy ? <Loader2 className="animate-spin" /> : bad ? <FileWarning /> : <FileText />}
          {sample.label}
        </Button>
      </span>
    </Tip>
  );
}

/** Severity describes the finding; location describes whether the reported bytes were isolated. */
function FileFindings({ detail }: { detail: DeviceDetail }) {
  // Numai ce a aparut dupa ultimul incident inchis: un verdict vechi, deja reparat, ramane in History,
  // ca o proba curata apasata dupa Repair sa nu readuca pe ecran fisierele malitioase de dinainte.
  const closedAt = Math.max(0, ...detail.incidents.map((i) => i.resolvedAt ?? 0));
  const latest = new Map([...detail.fileScans].filter((scan) => scan.occurredAt > closedAt).reverse().map((scan) => [scan.path, scan]));
  const findings = [...latest.values()].filter((scan) => scan.verdict !== "clean").sort((a, b) => b.occurredAt - a.occurredAt).slice(0, 5);
  if (!findings.length) return null;
  return (
    <section className="border-t border-line px-5 py-4">
      <h3 className="label-caps mb-3">File findings</h3>
      <ul className="space-y-4">
        {findings.map((scan) => {
          const current = detail.observed?.entries.find((entry) => entry.path === scan.path);
          const present = current?.file_hash === scan.sha256;
          const location = !detail.observed ? "Not reported" : present ? "Present" : scan.contained ? "Isolated" : "No longer in folder";
          const reasons = scan.checks.filter((check) => !check.passed);
          return (
            <li key={scan.eventId} className="text-xs leading-relaxed">
              <p className="break-all font-mono text-[11px] text-fg">{scan.path}</p>
              <div className="mt-1 flex flex-wrap items-center gap-x-2 gap-y-1">
                <span className={VERDICT_TEXT[scan.verdict]}>{scan.verdict === "suspicious" ? "Suspicious" : "Malicious"}</span>
                <span className={present ? "text-suspicious" : "text-fg-muted"}>{location}</span>
                <span className="text-[11px] text-fg-muted">scan {clock(scan.occurredAt)}</span>
              </div>
              {scan.contained && <p className="mt-1 text-fg-muted">Isolation recorded by the agent at detection.</p>}
              {!scan.contained && present && <p className="mt-1 text-suspicious">Not isolated. Access stays blocked; the file still needs to be removed or restored.</p>}
              {reasons.length > 0 && <p className="mt-1 text-fg-muted">Why flagged: {reasons.map((check) => check.title).join(" · ")}</p>}
            </li>
          );
        })}
      </ul>
    </section>
  );
}

export function IntegrityView({ device, detail }: { device: EndpointDevice; detail?: DeviceDetail }) {
  const [tree, setTree] = useState<TraceScope>("files");
  const replayId = useConsole((s) => {
    const replay = s.analyses[device.id];
    return replay && replay.tick < replay.total ? replay.traceId : undefined;
  });
  const replayTrace = detail?.traces.find((t) => t.id === replayId);
  // Segmentul redarii: hardware pentru USB, procese pentru o detectie cu proces, altfel fisierele.
  const replayScope = replayTrace ? traceScopes(replayTrace)[0] : undefined;
  // Follow a newly started analysis once; manual selection stays in control afterwards.
  useEffect(() => {
    if (replayId && replayScope !== undefined) setTree(replayScope);
  }, [replayId, replayScope]);
  const analysing = useConsole((s) => {
    const a = s.analyses[device.id];
    return !!a && a.auto && a.tick < a.release;
  });
  if (!detail) return <p className="px-5 py-4 text-xs text-fg-subtle">Loading…</p>;
  const incident = detail.incidents[0];
  // In timpul redarii unei analize, raspunsul la incident apare dupa pasul de decizie.
  const active = incident && (isBlocked(device) || !incident.resolvedAt) && !analysing;
  const standby = device.link?.mode === "standby";
  // Dupa reparare, fara nimic nou de atunci: arborele si analiza raman numai in History.
  const quiet = repairedAndQuiet(device, detail, !!replayId || analysing);

  return (
    <>
      <div role="group" aria-label="Integrity tree" className="border-t border-line px-5 py-4">
        <Segmented
          size="sm"
          value={tree}
          onChange={setTree}
          className="w-full [&>button]:flex-1"
          options={[
            { value: "files", label: <span className="inline-flex items-center gap-1.5"><FileText className="size-3.5" /> Files</span> },
            { value: "hardware", label: <span className="inline-flex items-center gap-1.5"><Usb className="size-3.5" /> Hardware</span> },
            { value: "processes", label: <span className="inline-flex items-center gap-1.5"><Cpu className="size-3.5" /> Processes</span> },
          ]}
        />
        <p className="mt-2 text-xs text-fg-muted">
          {tree === "hardware"
            ? "USB devices in the hardware inventory."
            : tree === "processes"
              ? "Lab processes of this endpoint, as the agent sees them."
              : quiet
              ? `Last incident closed at ${clock(incident?.resolvedAt)}. Its Merkle tree and analysis are in History.`
              : "Files in the monitored directory."}
        </p>
      </div>

      {incident && active && (
        <section className="border-t border-line px-5 pt-4">
          <div className="mb-3 flex items-center justify-between gap-2">
            <h3 className="label-caps">Incident response</h3>
            <ActionButton request={{ action: "repair", device: device.name }} icon={<Wrench />} variant="go">
              Repair problem
            </ActionButton>
          </div>
          <IncidentSteps device={device} detail={detail} incident={incident} />
        </section>
      )}

      {tree === "processes" ? <ProcessTree device={device} detail={detail} /> : tree === "files" ? !quiet && <section className="border-t border-line px-5 pt-4 pb-5">
        <h3 className="label-caps mb-3">Merkle tree · monitored directory</h3>
        <MerkleTree
          observed={detail.observed}
          baseline={detail.baseline}
          reportedRoot={device.observedRoot}
          // Cele mai recente intai: primul verdict vazut pentru o cale este cel curent.
          verdicts={new Map([...detail.fileScans].reverse().map((f) => [f.path, f.verdict]))}
        />
      </section> : <HardwareInventory device={device} detail={detail} />}

      {tree === "files" && !quiet && <FileFindings detail={detail} />}
      {!quiet && <ChangeAnalysis device={device} detail={detail} scope={tree} />}

      {!active && !analysing && (
        <section className="border-t border-line px-5 pt-4 pb-5">
          <h3 className="label-caps mb-3">Simulate</h3>
          <div className="space-y-2.5">
            {tree === "processes" ? <ProcessSimulate device={device} /> : tree === "files" ? <>
            <SampleRow label="Clean file">
              {FILE_SAMPLES.filter((x) => x.expected === "clean").map((x) => (
                <SampleButton key={x.id} device={device.name} sample={x} />
              ))}
            </SampleRow>
            <SampleRow label="Suspicious file">
              {FILE_SAMPLES.filter((x) => x.expected === "suspicious").map((x) => (
                <SampleButton key={x.id} device={device.name} sample={x} />
              ))}
            </SampleRow>
            <SampleRow label="Malicious file">
              {FILE_SAMPLES.filter((x) => x.expected === "malicious").map((x) => (
                <SampleButton key={x.id} device={device.name} sample={x} />
              ))}
            </SampleRow>
            <SampleRow label="Protected file">
              <ActionButton request={{ action: "tamper", device: device.name }} icon={<FileDiff />} variant="danger">
                Modify app.conf
              </ActionButton>
            </SampleRow>
            <SampleRow label="Behavior">
              {BEHAVIOR_SAMPLES.filter((x) => x.id === "ransomware").map((x) => (
                <BehaviorButton key={x.id} device={device.name} sample={x} />
              ))}
            </SampleRow>
            </> : <>
            <HardwareSimulate device={device} detail={detail} />
            </>}
          </div>
          <p className="mt-3 text-xs leading-relaxed text-fg-subtle">
            {tree === "processes" ? (
              <>
                Every sample is inert: it only sleeps, starts <Mono className="text-[11px] text-fg-muted">sh -c 'sleep …'</Mono> children and writes text files inside{" "}
                <Mono className="text-[11px] text-fg-muted">backend/.demo/agents/{device.name}/</Mono>. Nothing is downloaded; the network samples connect over loopback only (127.0.0.66 and 127.0.0.67), and nothing leaves the machine.
              </>
            ) : (
              "Every sample is inert: files are never executed, and the behavior sample only touches this endpoint's monitored folder."
            )}
            {tree === "files" && <> Or put any file in <Mono className="text-[11px] text-fg-muted">backend/.demo/agents/{device.name}/monitored/</Mono>.</>}
            {standby && " The agent analyses it now and reports it once connected."}
          </p>
        </section>
      )}

      <IncidentHistory device={device} detail={detail} />
    </>
  );
}
