// Incidentele si drumul fiecaruia spre recuperare.

import { EVENT_ICON } from "@/components/event-icon";
import { Pill } from "@/components/status";
import { TONE } from "@/components/tone";
import type { EndpointDevice, Incident } from "@/domain/types";
import { clock } from "@/lib/format";
import { cn } from "@/lib/utils";
import { useConsole } from "@/store/console";

const KIND = {
  file_integrity: { label: "File integrity", icon: EVENT_ICON.file_modified, tone: "quarantined" as const },
  usb_unknown: { label: "Unknown USB device", icon: EVENT_ICON.usb_unknown, tone: "suspicious" as const },
  url_blocked: { label: "Blocked URL", icon: EVENT_ICON.url_blocked, tone: "suspicious" as const },
};

function track(i: Incident, d?: EndpointDevice) {
  const after = (t?: number) => !!t && t >= i.openedAt;
  const steps = [
    { label: "Detected", done: true },
    { label: i.kind === "file_integrity" ? "Quarantined" : "Suspicious", done: true },
  ];
  if (i.kind === "file_integrity") steps.push({ label: "Restored", done: after(d?.restore?.verifiedAt) });
  steps.push({ label: "Remediated", done: !!i.resolvedAt });
  steps.push({ label: "Reintegrated", done: after(d?.reintegratedAt) });
  return steps;
}

function Row({ i, d, onOpen }: { i: Incident; d?: EndpointDevice; onOpen: () => void }) {
  const k = KIND[i.kind];
  const Icon = k.icon;
  const steps = track(i, d);
  const closed = steps.every((s) => s.done);
  return (
    <li>
      <button type="button" onClick={onOpen} className="grid w-full grid-cols-[minmax(0,1.1fr)_minmax(0,1fr)_auto] items-center gap-6 px-5 py-4 text-left hover:bg-white/[0.02]">
        <div className="flex min-w-0 items-start gap-3">
          <span className={cn("mt-0.5 grid size-7 shrink-0 place-items-center rounded-full border border-line", TONE[k.tone].soft, TONE[k.tone].text)}>
            <Icon className="size-3.5" />
          </span>
          <div className="min-w-0">
            <div className="flex items-baseline gap-2">
              <span className="text-[13.5px] font-medium">{k.label}</span>
              <span className="text-xs text-fg-subtle">{d?.name}</span>
            </div>
            <div className="truncate text-xs text-fg-subtle">{i.summary}</div>
          </div>
        </div>
        <ol className="flex items-center">
          {steps.map((s, n) => (
            <li key={s.label} className="flex flex-1 items-center last:flex-none">
              <span className="flex flex-col items-center gap-1.5">
                <span className={cn("size-2 rounded-full", s.done ? (closed ? "bg-trusted" : "bg-fg-muted") : "border border-fg-faint")} />
                <span className={cn("text-[10.5px] whitespace-nowrap", s.done ? "text-fg-muted" : "text-fg-faint")}>{s.label}</span>
              </span>
              {n < steps.length - 1 && <span className={cn("mx-1.5 mb-4 h-px flex-1", steps[n + 1].done ? "bg-fg-subtle" : "bg-fg-faint/50")} />}
            </li>
          ))}
        </ol>
        <div className="flex flex-col items-end gap-1">
          <Pill tone={i.resolvedAt ? (closed ? "trusted" : "neutral") : k.tone}>{i.resolvedAt ? (closed ? "Closed" : "Remediated") : "Open"}</Pill>
          <span className="font-mono text-2xs text-fg-faint">{clock(i.openedAt)}</span>
        </div>
      </button>
    </li>
  );
}

export function IncidentsView() {
  const snapshot = useConsole((s) => s.snapshot);
  const select = useConsole((s) => s.select);
  if (!snapshot) return null;
  const { incidents, devices, coverage } = snapshot;
  const open = incidents.filter((i) => !i.resolvedAt).length;

  return (
    <div className="h-full overflow-y-auto px-6 py-5">
      <div className="mb-4 flex items-end justify-between">
        <div>
          <h2 className="text-base font-semibold tracking-tight">Incidents</h2>
          <p className="mt-1 text-[13px] text-fg-subtle">
            Every incident blocks access until it is remediated and the endpoint is reintegrated by an administrator.
          </p>
        </div>
        {coverage.incidents && (
          <span className="text-xs text-fg-subtle tabular">
            {open} open · {incidents.length - open} remediated
          </span>
        )}
      </div>
      {!coverage.incidents ? (
        <div className="rounded-xl border border-line-strong bg-surface">
          <ul className="divide-y divide-line">
            {devices.map((d) => (
              <li key={d.id} className="flex items-center justify-between px-5 py-3.5 text-[13px]">
                <span className="font-medium">{d.name}</span>
                <span className={d.openIncidents ? "text-suspicious" : "text-fg-subtle"}>
                  {d.openIncidents} open incident{d.openIncidents === 1 ? "" : "s"}
                </span>
              </li>
            ))}
          </ul>
          <p className="border-t border-line px-5 py-3 text-xs text-fg-subtle">
            The admin API reports open incident counts only. Incident details live in PostgreSQL (incidents, audit_log).
          </p>
        </div>
      ) : incidents.length === 0 ? (
        <div className="grid h-48 place-items-center rounded-xl border border-dashed border-line-strong text-center">
          <div>
            <p className="text-sm text-fg-muted">No incidents</p>
            <p className="mt-1 text-xs text-fg-subtle">Run a scenario from the bar below to see detection and recovery.</p>
          </div>
        </div>
      ) : (
        <ul className="divide-y divide-line overflow-hidden rounded-xl border border-line-strong bg-surface">
          {incidents.map((i) => (
            <Row key={i.id} i={i} d={devices.find((d) => d.id === i.deviceId)} onOpen={() => select(i.deviceId)} />
          ))}
        </ul>
      )}
    </div>
  );
}
