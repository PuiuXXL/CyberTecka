// Postura flotei dintr-o privire: cate endpoint-uri in fiecare stare si care.

import { Dot } from "@/components/status";
import { TONE } from "@/components/tone";
import { STATE_META } from "@/domain/policy";
import type { SecurityState } from "@/domain/types";
import { cn } from "@/lib/utils";
import { useConsole } from "@/store/console";

const ORDER: SecurityState[] = ["trusted", "suspicious", "quarantined", "recovering", "pending"];

export function PostureStrip() {
  const snapshot = useConsole((s) => s.snapshot);
  const select = useConsole((s) => s.select);
  if (!snapshot) return <div className="h-12 shrink-0 border-b border-line" />;
  const { devices, nodes } = snapshot;
  const sessions = devices.filter((d) => d.session.online).length;
  const incidents = devices.reduce((n, d) => n + d.openIncidents, 0);
  const nodesUp = nodes.filter((n) => n.status === "online").length;
  const stat = (label: string, value: string, warn = false) => (
    <span className="text-[13px] text-fg-subtle">
      {label} <b className={cn("tabular", warn ? "text-suspicious" : "text-fg")}>{value}</b>
    </span>
  );
  return (
    <div className="flex h-12 shrink-0 items-center gap-5 border-b border-line bg-surface px-6">
      {ORDER.map((state) => {
        const list = devices.filter((d) => d.state === state);
        if (state === "pending" && list.length === 0) return null;
        const meta = STATE_META[state];
        return (
          <div key={state} className={cn("flex items-center gap-2", list.length === 0 && "opacity-45")}>
            <span className={cn("text-xl font-bold tabular", list.length ? TONE[meta.tone].text : "text-fg-faint")}>{list.length}</span>
            <span className="flex items-center gap-1.5 text-[13px] font-semibold text-fg-muted">
              {list.length > 0 && <Dot tone={meta.tone} />}
              {meta.label}
            </span>
            {list.map((d) => (
              <button
                key={d.id}
                type="button"
                onClick={() => select({ type: "device", id: d.id })}
                className={cn("rounded-md border px-1.5 py-0.5 font-mono text-xs font-bold", TONE[meta.tone].border, TONE[meta.tone].text, "hover:bg-surface-3")}
              >
                {d.name}
              </button>
            ))}
          </div>
        );
      })}
      <span className="flex-1" />
      {stat("open incidents", String(incidents), incidents > 0)}
      {stat("sessions", `${sessions}/${devices.length}`, sessions < devices.length)}
      {stat("nodes", `${nodesUp}/${nodes.length}`, nodesUp < nodes.length)}
    </div>
  );
}
