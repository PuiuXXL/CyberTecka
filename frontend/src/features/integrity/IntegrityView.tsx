// Integritatea unui endpoint: raspunsul la incident, pas cu pas, si arborele
// Merkle al directorului protejat. Nimic nu avanseaza singur din consola:
// fiecare pas este o cerere explicita catre nod, iar nodul o poate refuza.
// Numai pasul curent are buton.

import { FileDiff, FileText, FileWarning, Loader2, RefreshCw, RotateCcw, ShieldCheck, Wrench } from "lucide-react";
import { useState, type ReactNode } from "react";
import { Mono } from "@/components/status";
import { StepRow, type StepState } from "@/components/stepper";
import { Button } from "@/components/ui/button";
import { Tip } from "@/components/ui/tooltip";
import { incidentLabel } from "@/domain/feed";
import { FILE_SAMPLES, type FileSampleInfo } from "@/domain/scenarios";
import type { DeviceDetail, EndpointDevice, IncidentView } from "@/domain/types";
import { clock } from "@/lib/format";
import { actionKey, useConsole } from "@/store/console";
import { ActionButton } from "../inspector/ActionButton";
import { FileAnalysis } from "./FileAnalysis";
import { MerkleTree } from "./MerkleTree";

/** Incidentele rezolvate prin restaurarea baseline-ului (fisierele neaprobate se sterg). */
const FILE_INCIDENTS = ["unapproved_change", "unsafe_entry", "malware_detected", "suspicious_file"];

const isBlocked = (d: EndpointDevice) => d.state === "suspicious" || d.state === "quarantined" || d.state === "recovering";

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
        {ev.contained ? " · moved to the agent quarantine vault" : ""}
      </>
    );
  if (ev.kind === "scan_failed") return <>{String(ev.reason)}</>;
  return null;
}

interface Stage {
  title: string;
  tip: string;
  done: boolean;
  failed?: boolean;
  at?: string;
  body?: ReactNode;
  action?: ReactNode;
}

function IncidentSteps({ device, detail, incident }: { device: EndpointDevice; detail: DeviceDetail; incident: IncidentView }) {
  const t = device.name;
  const blocked = isBlocked(device);
  const since = incident.openedAt;
  const open = detail.incidents.filter((i) => !i.resolvedAt);
  const fileIncident = FILE_INCIDENTS.includes(incident.kind);
  const restore = detail.restore && detail.restore.createdAt >= since ? detail.restore : undefined;
  const restoreVerified = !!device.restoreVerifiedAt && device.restoreVerifiedAt > since;
  const interrupted = restore?.status === "sent" && device.agentProcess === "stopped";
  const freshSession = device.session.online && (device.session.startedAt ?? 0) > since;
  const blockers = detail.reintegrationBlockers ?? [];
  const scanPending = blockers.some((b) => b.includes("verification scan"));

  const stages: Stage[] = [
    {
      title: `Detected · ${incidentLabel(incident.kind)}`,
      tip: "The agent reported the event over its AHPQ channel; the node applied the fixed policy and opened an incident.",
      done: true,
      at: clock(incident.openedAt),
      body: <Changes incident={incident} />,
    },
    {
      title: blocked ? `Contained · ${device.state}` : "Contained, then released",
      tip: "The protected resource now denies this device on every request. The endpoint is not isolated from the network.",
      done: true,
      at: blocked ? clock(device.stateChangedAt) : undefined,
      body: blocked ? <>The protected resource denies {t}.</> : undefined,
    },
    fileIncident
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
                  ? "The agent stopped mid-restore; it resumes from its journal when restarted."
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
          // In timpul restaurarii nu se cere inca una; dupa o cadere, agentul se reporneste.
          action: interrupted ? (
            <ActionButton request={{ action: "restart_agent", device: t }} icon={<RefreshCw />} variant="default">
              Restart agent · resume
            </ActionButton>
          ) : restore && restore.status !== "failed" ? undefined : (
            <ActionButton request={{ action: "restore", device: t }} icon={<RotateCcw />} variant="default">
              Restore baseline
            </ActionButton>
          ),
        }
      : {
          title: "Verification scan",
          tip: "For USB and URL incidents no file is restored: the node needs a scan matching the approved baseline after the incident.",
          done: !scanPending || !blocked,
        },
    {
      title: "Fresh mTLS + AHPQ session",
      tip: "Reintegration requires new keys negotiated after the incident: the agent closes its session and runs the full handshake again.",
      done: freshSession || !blocked,
      at: freshSession ? clock(device.session.startedAt) : undefined,
      body: freshSession ? <>lease #{device.leaseGeneration ?? "?"}</> : undefined,
      action: (
        <ActionButton request={{ action: "reconnect", device: t }} icon={<RefreshCw />} variant="default">
          Start fresh session
        </ActionButton>
      ),
    },
    {
      title: "Mark remediated",
      tip: "An administrator records that the cause was handled. The node keeps the incident and who closed it.",
      done: open.length === 0,
      at: incident.resolvedAt ? clock(incident.resolvedAt) : undefined,
      action: (
        <ActionButton request={{ action: "resolve", device: t }} icon={<Wrench />} variant="default">
          Mark remediated
        </ActionButton>
      ),
    },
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
      action: (
        <ActionButton request={{ action: "reintegrate", device: t }} icon={<ShieldCheck />} variant="go">
          Reintegrate
        </ActionButton>
      ),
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
            action={i === current && blocked ? s.action : undefined}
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
        <Button variant={bad ? "danger" : "secondary"} size="sm" disabled={busy} onClick={() => void act(request)}>
          {busy ? <Loader2 className="animate-spin" /> : bad ? <FileWarning /> : <FileText />}
          {sample.label}
        </Button>
      </span>
    </Tip>
  );
}

function SampleRow({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="flex items-start gap-3">
      <span className="w-[92px] shrink-0 pt-1.5 text-xs text-fg-subtle">{label}</span>
      <div className="flex flex-wrap gap-2">{children}</div>
    </div>
  );
}

export function IntegrityView({ device, detail }: { device: EndpointDevice; detail?: DeviceDetail }) {
  const [showClosed, setShowClosed] = useState(false);
  if (!detail) return <p className="px-5 py-4 text-xs text-fg-subtle">Loading…</p>;
  const incident = detail.incidents[0];
  const active = incident && (isBlocked(device) || !incident.resolvedAt);
  const standby = device.link?.mode === "standby";

  return (
    <>
      {incident && active && (
        <section className="border-t border-line px-5 pt-4">
          <h3 className="label-caps mb-3">Incident response</h3>
          <IncidentSteps device={device} detail={detail} incident={incident} />
        </section>
      )}

      <FileAnalysis device={device} detail={detail} />

      <section className="border-t border-line px-5 pt-4 pb-5">
        <h3 className="label-caps mb-3">Merkle tree · monitored directory</h3>
        <MerkleTree
          observed={detail.observed}
          baseline={detail.baseline}
          reportedRoot={device.observedRoot}
          // Cele mai recente intai: primul verdict vazut pentru o cale este cel curent.
          verdicts={new Map([...detail.fileScans].reverse().map((f) => [f.path, f.verdict]))}
        />
      </section>

      {!active && (
        <section className="border-t border-line px-5 pt-4 pb-5">
          <h3 className="label-caps mb-3">Simulate</h3>
          <div className="space-y-2.5">
            <SampleRow label="Normal file">
              {FILE_SAMPLES.filter((x) => x.expected === "clean").map((x) => (
                <SampleButton key={x.id} device={device.name} sample={x} />
              ))}
            </SampleRow>
            <SampleRow label="Malicious file">
              {FILE_SAMPLES.filter((x) => x.expected !== "clean").map((x) => (
                <SampleButton key={x.id} device={device.name} sample={x} />
              ))}
            </SampleRow>
            <SampleRow label="Protected file">
              <ActionButton request={{ action: "tamper", device: device.name }} icon={<FileDiff />} variant="danger">
                Modify app.conf
              </ActionButton>
            </SampleRow>
          </div>
          <p className="mt-3 text-xs leading-relaxed text-fg-subtle">
            Every sample is inert and is never executed. Or put any file in{" "}
            <Mono className="text-[11px] text-fg-muted">backend/.demo/agents/{device.name}/monitored/</Mono>.
            {standby && " The agent analyses it now and reports it once connected."}
          </p>
          {incident && (
            <div className="mt-4 text-xs text-fg-subtle">
              Last incident: {incidentLabel(incident.kind)} · closed {clock(incident.resolvedAt)}{" "}
              <button type="button" className="text-fg-muted underline-offset-2 hover:underline" onClick={() => setShowClosed((v) => !v)}>
                {showClosed ? "hide steps" : "show steps"}
              </button>
              {showClosed && (
                <div className="mt-3">
                  <IncidentSteps device={device} detail={detail} incident={incident} />
                </div>
              )}
            </div>
          )}
        </section>
      )}
    </>
  );
}
