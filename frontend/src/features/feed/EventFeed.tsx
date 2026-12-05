// Fluxul de activitate: evenimente semnificative, cel mai nou sus.
// Heartbeat-urile nu intra in lista; apar ca un singur rand de sumar.

import { Activity } from "lucide-react";
import { AnimatePresence, motion } from "motion/react";
import { useMemo, useState } from "react";
import { EVENT_ICON } from "@/components/event-icon";
import { TONE } from "@/components/tone";
import { Segmented } from "@/components/ui/segmented";
import type { EndpointDevice, EventKind, SystemEvent } from "@/domain/types";
import { ago, clock } from "@/lib/format";
import { useNow } from "@/lib/useNow";
import { cn } from "@/lib/utils";
import { useConsole } from "@/store/console";

type Filter = "all" | "security" | "crypto" | "system";

const GROUP: Record<EventKind, Exclude<Filter, "all"> | "hidden"> = {
  heartbeat: "hidden",
  lab: "system",
  enrolled: "system",
  baseline_approved: "security",
  node_down: "system",
  node_up: "system",
  failover: "system",
  queue_drained: "system",
  session_established: "crypto",
  session_lost: "crypto",
  rekey_started: "crypto",
  rekey_completed: "crypto",
  file_modified: "security",
  usb_unknown: "security",
  usb_allowed: "security",
  url_checked: "security",
  url_blocked: "security",
  incident_opened: "security",
  incident_resolved: "security",
  state_changed: "security",
  quarantined: "security",
  suspicious: "security",
  restore_started: "security",
  restore_interrupted: "security",
  restore_resumed: "security",
  restore_verified: "security",
  reintegrated: "security",
  access_granted: "security",
  access_denied: "security",
};

const VISIBLE = 80;
// Referinta stabila: un `[]` nou la fiecare citire face store-ul sa randeze la infinit.
const NO_DEVICES: EndpointDevice[] = [];

function HeartbeatSummary() {
  const now = useNow(1_000);
  const last = useConsole((s) => s.events.find((e) => e.kind === "heartbeat"));
  const devices = useConsole((s) => s.snapshot?.devices ?? NO_DEVICES);
  const reporting = devices.filter((d) => d.lastHeartbeatAt && now - d.lastHeartbeatAt < 20_000).length;
  const lastAt = Math.max(0, ...devices.map((d) => d.lastHeartbeatAt ?? 0)) || last?.at;
  return (
    <div className="flex items-center justify-between border-b border-line px-5 py-2.5 text-xs text-fg-subtle">
      <span className="flex items-center gap-2">
        <Activity className="size-3.5" />
        Heartbeats · {reporting}/{devices.length} reporting
      </span>
      <span className="tabular">{lastAt ? ago(lastAt, now) : "—"}</span>
    </div>
  );
}

function EventRow({ e, deviceName, onSelect }: { e: SystemEvent; deviceName?: string; onSelect?: () => void }) {
  const Icon = EVENT_ICON[e.kind];
  const t = TONE[e.tone];
  return (
    <motion.li
      layout="position"
      initial={{ opacity: 0, y: -6 }}
      animate={{ opacity: 1, y: 0 }}
      exit={{ opacity: 0 }}
      transition={{ duration: 0.35, ease: [0.22, 1, 0.36, 1] }}
      className="relative"
    >
      <button
        type="button"
        onClick={onSelect}
        disabled={!onSelect}
        className={cn(
          "group flex w-full gap-3 px-5 py-2.5 text-left transition-colors",
          onSelect && "hover:bg-white/[0.025]",
        )}
      >
        <span
          className={cn(
            "relative z-10 mt-0.5 grid size-6 shrink-0 place-items-center rounded-full border border-line bg-surface",
            t.text,
          )}
        >
          <span className={cn("absolute inset-0 rounded-full", t.soft)} />
          <Icon className="relative size-3" strokeWidth={2} />
        </span>
        <span className="min-w-0 flex-1">
          <span className="flex items-baseline justify-between gap-3">
            <span className="truncate text-[13px] font-medium text-fg">{e.title}</span>
            <span className="shrink-0 font-mono text-2xs text-fg-faint tabular">{clock(e.at)}</span>
          </span>
          {(e.detail || deviceName) && (
            <span className="mt-0.5 line-clamp-2 block text-xs leading-relaxed text-fg-subtle">
              {e.detail ?? deviceName}
            </span>
          )}
        </span>
      </button>
    </motion.li>
  );
}

export function EventFeed() {
  const [filter, setFilter] = useState<Filter>("all");
  const events = useConsole((s) => s.events);
  const devices = useConsole((s) => s.snapshot?.devices);
  const select = useConsole((s) => s.select);

  const shown = useMemo(
    () =>
      events
        .filter((e) => GROUP[e.kind] !== "hidden" && (filter === "all" || GROUP[e.kind] === filter))
        .slice(0, VISIBLE),
    [events, filter],
  );
  const nameOf = (id?: string) => devices?.find((d) => d.id === id)?.name;

  return (
    <div className="flex h-full min-h-0 flex-col">
      <div className="flex items-center justify-between gap-3 px-5 pt-4 pb-3">
        <h2 className="text-sm font-semibold tracking-tight">Activity</h2>
        <Segmented
          size="sm"
          value={filter}
          onChange={setFilter}
          options={[
            { value: "all", label: "All" },
            { value: "security", label: "Security" },
            { value: "crypto", label: "Crypto" },
            { value: "system", label: "System" },
          ]}
        />
      </div>
      <HeartbeatSummary />
      <div className="relative min-h-0 flex-1 overflow-y-auto">
        <span className="absolute top-0 bottom-0 left-[31.5px] w-px bg-line" aria-hidden />
        <ul className="relative py-1.5">
          <AnimatePresence initial={false}>
            {shown.map((e) => (
              <EventRow
                key={e.id}
                e={e}
                deviceName={nameOf(e.deviceId)}
                onSelect={e.deviceId ? () => select(e.deviceId!) : undefined}
              />
            ))}
          </AnimatePresence>
        </ul>
        {shown.length === 0 && <p className="px-5 py-8 text-center text-xs text-fg-subtle">No events yet.</p>}
      </div>
    </div>
  );
}
