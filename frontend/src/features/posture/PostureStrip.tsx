// Postura flotei dintr-o privire: cate endpoint-uri in fiecare stare, care
// anume, si sanatatea infrastructurii. Tine loc si de panoul de recuperare.

import { AnimatePresence, motion } from "motion/react";
import { Dot } from "@/components/status";
import { TONE } from "@/components/tone";
import { STATE_META } from "@/domain/policy";
import type { EndpointDevice, SecurityState } from "@/domain/types";
import { cn } from "@/lib/utils";
import { useConsole } from "@/store/console";

const ORDER: SecurityState[] = ["trusted", "suspicious", "quarantined", "recovering"];
const RECENT_MS = 90_000;

function Chip({ d, onClick }: { d: EndpointDevice; onClick: () => void }) {
  return (
    <motion.button
      layout
      initial={{ opacity: 0, scale: 0.9 }}
      animate={{ opacity: 1, scale: 1 }}
      exit={{ opacity: 0, scale: 0.9 }}
      transition={{ duration: 0.25 }}
      type="button"
      onClick={onClick}
      className="rounded-md border border-line bg-white/[0.03] px-1.5 py-0.5 font-mono text-2xs text-fg-muted hover:border-line-strong hover:text-fg"
    >
      {d.name}
    </motion.button>
  );
}

function Metric({ label, value, tone }: { label: string; value: string; tone?: "warn" }) {
  return (
    <div className="flex flex-col items-end leading-tight">
      <span className={cn("text-sm font-semibold tabular", tone === "warn" ? "text-suspicious" : "text-fg")}>{value}</span>
      <span className="text-2xs text-fg-subtle">{label}</span>
    </div>
  );
}

export function PostureStrip() {
  const snapshot = useConsole((s) => s.snapshot);
  const select = useConsole((s) => s.select);
  if (!snapshot) return <div className="h-[68px] border-b border-line" />;
  const { devices, nodes } = snapshot;
  const now = snapshot.at;
  const reintegrated = devices.filter((d) => d.state === "trusted" && d.reintegratedAt && now - d.reintegratedAt < RECENT_MS);
  const sessions = devices.filter((d) => d.session.phase !== "none").length;
  const openIncidents = devices.reduce((n, d) => n + d.openIncidents, 0);
  const nodesUp = nodes.filter((n) => n.status === "online").length;

  return (
    <div className="flex h-[68px] shrink-0 items-center gap-6 border-b border-line px-6">
      <div className="flex min-w-0 flex-1 items-center">
        {ORDER.map((state, i) => {
          const list = devices.filter((d) => d.state === state);
          const meta = STATE_META[state];
          const empty = list.length === 0;
          return (
            <div key={state} className={cn("flex min-w-0 items-center gap-3 pr-6", i > 0 && "border-l border-line pl-6")}>
              <div className="flex items-baseline gap-2">
                <span className={cn("text-xl font-semibold tabular transition-colors", empty ? "text-fg-faint" : TONE[meta.tone].text)}>
                  {list.length}
                </span>
                <span className={cn("flex items-center gap-1.5 text-xs", empty ? "text-fg-faint" : "text-fg-muted")}>
                  {!empty && <Dot tone={meta.tone} />}
                  {meta.label}
                </span>
              </div>
              <div className="flex gap-1">
                <AnimatePresence mode="popLayout">
                  {list.map((d) => (
                    <Chip key={d.id} d={d} onClick={() => select(d.id)} />
                  ))}
                </AnimatePresence>
              </div>
            </div>
          );
        })}
        <AnimatePresence>
          {reintegrated.length > 0 && (
            <motion.div
              initial={{ opacity: 0, x: -6 }}
              animate={{ opacity: 1, x: 0 }}
              exit={{ opacity: 0 }}
              className="flex items-center gap-2 border-l border-line pl-6 text-xs text-trusted"
            >
              <Dot tone="trusted" pulse />
              Reintegrated {reintegrated.map((d) => d.name).join(", ")}
            </motion.div>
          )}
        </AnimatePresence>
      </div>
      <div className="flex shrink-0 items-center gap-6">
        <Metric label="Open incidents" value={String(openIncidents)} tone={openIncidents ? "warn" : undefined} />
        <Metric label="Secure sessions" value={`${sessions}/${devices.length}`} />
        <Metric label="Security Nodes" value={`${nodesUp}/${nodes.length}`} tone={nodesUp < nodes.length ? "warn" : undefined} />
      </div>
    </div>
  );
}
