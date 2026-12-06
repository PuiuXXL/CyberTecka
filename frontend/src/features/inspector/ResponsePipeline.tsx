// De la detectie la reintegrare, cu dovezi reale la fiecare pas. Nimic nu
// avanseaza singur din consola: restaurarea, sesiunea noua, remedierea si
// reintegrarea sunt cereri explicite, iar nodul le poate refuza.

import { Ban, Check, CircleDashed, Loader2, Lock, RefreshCw, RotateCcw, ShieldCheck, Wrench } from "lucide-react";
import type { ReactNode } from "react";
import { Note, Section } from "@/components/section";
import { Mono, Source } from "@/components/status";
import { TONE } from "@/components/tone";
import { incidentLabel } from "@/domain/feed";
import { STATE_META } from "@/domain/policy";
import type { DeviceDetail, EndpointDevice, IncidentView, Tone } from "@/domain/types";
import { bytes, clock, clockMs } from "@/lib/format";
import { cn } from "@/lib/utils";
import { useConsole } from "@/store/console";
import { ActionButton, LastResult } from "./ActionButton";

type StageState = "done" | "active" | "pending" | "failed";

function Stage({
  n,
  state,
  tone,
  title,
  children,
  action,
  last,
}: {
  n: number;
  state: StageState;
  tone: Tone;
  title: string;
  children?: ReactNode;
  action?: ReactNode;
  last?: boolean;
}) {
  const Icon = state === "done" ? Check : state === "active" ? Loader2 : state === "failed" ? Ban : CircleDashed;
  return (
    <li className="relative flex gap-3 pb-4">
      {!last && <span className={cn("absolute top-7 bottom-0 left-[13px] w-0.5", state === "done" ? "bg-fg/25" : "bg-line")} />}
      <span
        className={cn(
          "relative grid size-7 shrink-0 place-items-center rounded-full border-2 bg-surface",
          state === "pending" ? "border-line-strong text-fg-faint" : cn(TONE[tone].border, TONE[tone].text),
          state === "done" && "border-fg bg-fg text-canvas",
        )}
      >
        <Icon className={cn("size-3.5", state === "active" && "animate-spin")} strokeWidth={2.5} />
      </span>
      <div className="min-w-0 flex-1 pt-0.5">
        <div className={cn("text-[15px] font-bold", state === "pending" && "text-fg-subtle")}>
          <span className="mr-1.5 text-fg-faint">{n}</span>
          {title}
        </div>
        {children && <div className="mt-1 space-y-1 text-[13px] leading-relaxed text-fg-muted">{children}</div>}
        {action && <div className="mt-2 flex flex-wrap gap-2">{action}</div>}
      </div>
    </li>
  );
}

function EventFacts({ incident }: { incident: IncidentView }) {
  const ev = incident.event;
  if (ev.kind === "file_integrity") {
    const changes = (ev.changes as { path: string; change: string }[] | undefined) ?? [];
    return (
      <ul className="space-y-0.5">
        {changes.map((c) => (
          <li key={c.path}>
            <span className="font-semibold text-quarantined">{c.change}</span> <Mono className="text-fg">{c.path}</Mono>
          </li>
        ))}
        {ev.truncated === true && <li>…list truncated by the agent</li>}
      </ul>
    );
  }
  if (ev.kind === "usb") {
    const d = (ev.device ?? {}) as Record<string, string | null>;
    return (
      <p>
        USB <Mono className="text-fg">{d.vendor_id}:{d.product_id}</Mono>
        {d.serial ? <> · serial <Mono className="text-fg">{d.serial}</Mono></> : null}
        {ev.simulated === true && " · demo fixture"}. Identifiers reported by udev; the device content was not scanned.
      </p>
    );
  }
  if (ev.kind === "url")
    return (
      <p>
        Host <Mono className="text-fg">{String(ev.host)}</Mono> matched the local blocklist (v{String(ev.list_version)}). No DNS lookup, no
        download; browser traffic is not intercepted.
      </p>
    );
  if (ev.kind === "scan_failed") return <p>{String(ev.reason)}</p>;
  if (ev.kind === "behavior") {
    const mitre = Array.isArray(ev.mitre) ? (ev.mitre as string[]).join(" · ") : "";
    const p = ev.process && typeof ev.process === "object" ? (ev.process as { pid?: number; exe?: string | null }) : undefined;
    return (
      <p>
        Rule <Mono className="text-fg">{String(ev.rule_id)}</Mono> · {String(ev.verdict)}
        {mitre && <> · <Mono className="text-fg">{mitre}</Mono></>} ·{" "}
        {p ? (
          <>
            process <Mono className="text-fg">{p.pid ?? "?"}</Mono>
            {p.exe ? <> ({String(p.exe).split("/").pop()})</> : null}
          </>
        ) : (
          "process not attributed"
        )}
        .
      </p>
    );
  }
  return null;
}

export function ResponsePipeline({ device, detail }: { device: EndpointDevice; detail?: DeviceDetail }) {
  const access = useConsole((s) => s.access[device.id]);
  if (!detail) return <Section title="Response"><Note>Loading…</Note></Section>;

  const blocked = device.state === "suspicious" || device.state === "quarantined" || device.state === "recovering";
  const incident = detail.incidents[0];
  const open = detail.incidents.filter((i) => !i.resolvedAt);
  const since = incident?.openedAt ?? 0;
  const fileIncident = incident?.kind === "unapproved_change" || incident?.kind === "unsafe_entry" || !!incident?.kind.startsWith("behavior_");
  const restore = detail.restore && detail.restore.createdAt >= since ? detail.restore : undefined;
  const restoreVerified = !!device.restoreVerifiedAt && device.restoreVerifiedAt > since;
  const interrupted = restore?.status === "sent" && device.agentProcess === "stopped";
  const freshSession = device.session.online && (device.session.startedAt ?? 0) > since;
  const blockers = detail.reintegrationBlockers;

  const accessLine = (
    <p>
      Protected resource:{" "}
      {access ? (
        <span className={cn("font-semibold", access.granted ? "text-trusted" : "text-quarantined")}>
          {access.httpCode ? `HTTP ${access.httpCode} · ` : ""}
          {access.granted ? "access granted" : `access denied (${access.reasons.join(", ") || "no reason given"})`} at {clock(access.at)}
        </span>
      ) : (
        <span className="text-fg-subtle">no decision observed yet — probe it.</span>
      )}
    </p>
  );

  if (!incident)
    return (
      <>
        <Section title="Response">
          <div className="rounded-xl border-2 border-trusted/40 bg-trusted/5 px-3.5 py-3 text-[14px] font-semibold text-trusted">
            <ShieldCheck className="mr-2 inline size-5" />
            No incident has been recorded for {device.name}.
          </div>
          <div className="mt-3 text-[13px] text-fg-muted">{accessLine}</div>
          <div className="mt-2">
            <ActionButton request={{ action: "access", device: device.name }} icon={<Lock />} />
          </div>
          <Note className="mt-3">Inject a harmless incident from the Actions tab to see detection, containment and recovery here.</Note>
          <LastResult target={device.name} />
        </Section>
      </>
    );

  return (
    <>
      <Section
        title={blocked ? "From detection to reintegration" : "Last incident · closed"}
        aside={<Source kind="observed" />}
      >
        <ol>
          <Stage n={1} state="done" tone="suspicious" title={`Detected: ${incidentLabel(incident.kind, incident.event)}`}>
            <p>
              Agent clock {clockMs(incident.occurredAt)} · incident opened by the node at {clockMs(incident.openedAt)}
              {open.length > 1 && ` · ${open.length} open incidents`}
            </p>
            <EventFacts incident={incident} />
          </Stage>

          <Stage
            n={2}
            state={blocked ? "done" : "done"}
            tone={STATE_META[device.state].tone}
            title={blocked ? `Contained: ${STATE_META[device.state].label.toLowerCase()}` : "Contained, then released"}
            action={<ActionButton request={{ action: "access", device: device.name }} icon={<Lock />} />}
          >
            <p>
              Node policy: <Mono className="text-fg">{incident.kind}</Mono> →{" "}
              {fileIncident && incident.event.verdict !== "suspicious" ? "quarantined" : "suspicious"}. State changed at{" "}
              {clock(device.stateChangedAt)}.
            </p>
            {accessLine}
            <p className="text-fg-subtle">Containment means the demo resource denies this device. The endpoint is not isolated from the network.</p>
          </Stage>

          {fileIncident ? (
            <Stage
              n={3}
              state={restoreVerified ? "done" : interrupted || restore?.status === "failed" ? "failed" : restore ? "active" : "pending"}
              tone={interrupted ? "quarantined" : "recovering"}
              title={
                restoreVerified
                  ? "Restore verified"
                  : interrupted
                    ? "Restore interrupted"
                    : restore
                      ? `Restore ${restore.status === "pending" ? "queued" : restore.status === "sent" ? "in progress" : restore.status}`
                      : "Restore the approved baseline"
              }
              action={
                blocked &&
                !restoreVerified && (
                  <>
                    <ActionButton request={{ action: "restore", device: device.name }} icon={<RotateCcw />} variant={restore ? "secondary" : "default"} />
                    {(interrupted || device.agentProcess === "stopped") && (
                      <ActionButton request={{ action: "restart_agent", device: device.name }} icon={<RefreshCw />} variant="default">
                        Restart agent · resume restore
                      </ActionButton>
                    )}
                  </>
                )
              }
            >
              {restore ? (
                <>
                  <p>
                    Baseline v{restore.version}: {restore.fileCount} files, {bytes(restore.totalSize)} · command <Mono>{restore.commandId.slice(0, 8)}</Mono>{" "}
                    requested {clock(restore.createdAt)}
                    {restore.sentAt && ` · sent ${clock(restore.sentAt)}`}
                    {restore.completedAt && ` · result ${clock(restore.completedAt)}`}
                  </p>
                  {interrupted && (
                    <p className="font-semibold text-quarantined">
                      The agent process stopped before reporting a result. The command stays stored; the agent resumes from its journal when it restarts.
                    </p>
                  )}
                  {restore.removed.length > 0 && (
                    <p>
                      Unapproved files removed: <Mono className="text-fg">{restore.removed.join(", ")}</Mono>
                    </p>
                  )}
                  {restoreVerified && <p className="font-semibold text-recovering">Root recomputed by the agent equals the approved baseline. Still blocked.</p>}
                  {restore.status === "failed" && <p className="font-semibold text-quarantined">{restore.detail ?? "The restore was not verified."}</p>}
                </>
              ) : (
                <p>Not requested. Only the last approved version can be restored.</p>
              )}
            </Stage>
          ) : (
            <Stage n={3} state={blockers?.some((b) => b.includes("verification scan")) ? "pending" : "done"} tone="recovering" title="Verification scan">
              <p>For USB and URL incidents no file is restored. The node needs a scan matching the approved baseline after the incident.</p>
            </Stage>
          )}

          <Stage
            n={4}
            state={freshSession ? "done" : "pending"}
            tone="crypto"
            title="Fresh mTLS + AHPQ session"
            action={blocked && !freshSession && <ActionButton request={{ action: "reconnect", device: device.name }} icon={<RefreshCw />} />}
          >
            <p>
              {freshSession
                ? `New session since ${clock(device.session.startedAt)} (lease #${device.leaseGeneration ?? "?"}).`
                : "The current session predates the incident. Reintegration requires new keys negotiated after it."}
            </p>
          </Stage>

          <Stage
            n={5}
            state={open.length === 0 ? "done" : "pending"}
            tone="neutral"
            title="Incidents remediated"
            action={open.length > 0 && <ActionButton request={{ action: "resolve", device: device.name }} icon={<Wrench />} />}
          >
            <p>
              {open.length === 0
                ? `Marked remediated${incident.resolvedBy ? ` by ${incident.resolvedBy}` : ""}${incident.resolvedAt ? ` at ${clock(incident.resolvedAt)}` : ""}.`
                : `${open.length} incident(s) still open. An administrator records the remediation.`}
            </p>
          </Stage>

          <Stage
            n={6}
            last
            state={!blocked ? "done" : "pending"}
            tone="trusted"
            title={!blocked ? "Reintegrated: trusted" : "Administrative reintegration"}
            action={blocked && <ActionButton request={{ action: "reintegrate", device: device.name }} icon={<ShieldCheck />} variant="go" />}
          >
            {blocked ? (
              blockers && blockers.length > 0 ? (
                <>
                  <p>The node would refuse right now:</p>
                  <ul className="list-disc space-y-0.5 pl-5 font-medium text-suspicious">
                    {blockers.map((b) => (
                      <li key={b}>{b}</li>
                    ))}
                  </ul>
                </>
              ) : (
                <p className="font-semibold text-trusted">All preconditions hold. Reintegration still needs an explicit approval.</p>
              )
            ) : (
              <p>Back to trusted since {clock(device.stateChangedAt)}.</p>
            )}
            <p className="text-fg-subtle">The console never approves reintegration on its own.</p>
          </Stage>
        </ol>
        <LastResult target={device.name} />
      </Section>
    </>
  );
}
