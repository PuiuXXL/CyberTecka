// Integritatea unui endpoint: raspunsul la incident (pasii, numai-citire, si un
// singur buton "Repair problem"), redarea analizelor, arborele Merkle al directorului
// protejat si cel al inventarului hardware. Nimic nu avanseaza singur din
// consola: repararea este o cerere explicita, iar nodul poate refuza orice pas.

import { FileDiff, FileText, FileWarning, Loader2, Usb, Wrench } from "lucide-react";
import { useEffect, useState, type ReactNode } from "react";
import { Mono } from "@/components/status";
import { StepRow, type StepState } from "@/components/stepper";
import { Button } from "@/components/ui/button";
import { Segmented } from "@/components/ui/segmented";
import { Tip } from "@/components/ui/tooltip";
import { isUsb } from "@/domain/analysis";
import { incidentLabel } from "@/domain/feed";
import { baselineVerified, needsBaselineRestore } from "@/domain/integrity";
import { isAccessBlocked } from "@/domain/policy";
import { repairedAndQuiet } from "@/domain/report";
import { FILE_SAMPLES, type FileSampleInfo } from "@/domain/scenarios";
import type { DeviceDetail, EndpointDevice, FileVerdict, IncidentView } from "@/domain/types";
import { clock } from "@/lib/format";
import { actionKey, useConsole } from "@/store/console";
import { ActionButton } from "../inspector/ActionButton";
import { ChangeAnalysis } from "./ChangeAnalysis";
import { HardwareInventory, HardwareSimulate, SampleRow } from "./Hardware";
import { IncidentHistory } from "./History";
import { MerkleTree } from "./MerkleTree";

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
  return null;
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
  const stages: Stage[] = [
    {
      title: `Detected · ${incidentLabel(incident.kind)}`,
      tip: "The agent reported the event over its AHPQ channel; the node applied the fixed policy and opened an incident.",
      done: true,
      at: clock(incident.openedAt),
      body: <Changes incident={incident} />,
    },
    {
      title: blocked ? "Resource access blocked" : "Access block lifted",
      tip: "The protected resource now denies this device on every request. The endpoint is not isolated from the network.",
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
  const latest = new Map([...detail.fileScans].reverse().map((scan) => [scan.path, scan]));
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
  const [tree, setTree] = useState<"files" | "hardware">("files");
  const replayId = useConsole((s) => {
    const replay = s.analyses[device.id];
    return replay && replay.tick < replay.total ? replay.traceId : undefined;
  });
  const replayTrace = detail?.traces.find((t) => t.id === replayId);
  const replayUsb = replayTrace ? isUsb(replayTrace) : undefined;
  // Follow a newly started analysis once; manual selection stays in control afterwards.
  useEffect(() => {
    if (replayId && replayUsb !== undefined) setTree(replayUsb ? "hardware" : "files");
  }, [replayId, replayUsb]);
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
          ]}
        />
        <p className="mt-2 text-xs text-fg-muted">
          {tree === "hardware"
            ? "USB devices in the hardware inventory."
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

      {tree === "files" ? !quiet && <section className="border-t border-line px-5 pt-4 pb-5">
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
            {tree === "files" ? <>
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
            </> : <>
            <HardwareSimulate device={device} detail={detail} />
            </>}
          </div>
          <p className="mt-3 text-xs leading-relaxed text-fg-subtle">
            Every sample is inert and is never executed.
            {tree === "files" && <> Or put any file in <Mono className="text-[11px] text-fg-muted">backend/.demo/agents/{device.name}/monitored/</Mono>.</>}
            {standby && " The agent analyses it now and reports it once connected."}
          </p>
        </section>
      )}

      <IncidentHistory device={device} detail={detail} />
    </>
  );
}
