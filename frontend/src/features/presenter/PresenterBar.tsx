// Naratiunea operatiei curente. In modul ghidat explica, pe rand, operatiile
// reale observate; pauza opreste numai explicatia, nu laboratorul. In modul
// manual arata ultima operatie a elementului selectat.

import { ChevronRight, Pause, Play, Radio } from "lucide-react";
import { AnimatePresence, motion } from "motion/react";
import { Source } from "@/components/status";
import { TONE } from "@/components/tone";
import { Button } from "@/components/ui/button";
import type { Moment } from "@/domain/guide";
import { momentForItem } from "@/domain/guide";
import { clock } from "@/lib/format";
import { cn } from "@/lib/utils";
import { useConsole } from "@/store/console";

function MomentView({ m, name }: { m: Moment; name?: string }) {
  return (
    <motion.div
      key={m.key}
      initial={{ opacity: 0, y: 10 }}
      animate={{ opacity: 1, y: 0 }}
      exit={{ opacity: 0, y: -8 }}
      transition={{ duration: 0.3, ease: [0.22, 1, 0.36, 1] }}
      className="flex min-w-0 flex-1 items-stretch gap-4"
    >
      <span className={cn("w-1.5 shrink-0 rounded-full", TONE[m.tone].dot)} />
      <div className="min-w-0 flex-1">
        <div className="flex items-baseline gap-3">
          <h2 className="truncate text-[21px] leading-tight font-bold tracking-tight">{m.title}</h2>
          <span className="shrink-0 font-mono text-xs text-fg-subtle tabular">
            {name ? `${name} · ` : ""}
            {clock(m.at)}
          </span>
        </div>
        <p className="mt-1 flex items-center gap-2 truncate text-[13.5px] text-fg-muted">
          <Source kind={m.provenance} />
          <span className="truncate">{m.fact}</span>
        </p>
        <p className="mt-1 flex items-start gap-2 text-[13.5px] leading-snug text-fg-muted">
          <Source kind="explained" className="mt-0.5" />
          <span className="line-clamp-2">{m.explain}</span>
        </p>
      </div>
    </motion.div>
  );
}

export function PresenterBar() {
  const mode = useConsole((s) => s.mode);
  const paused = useConsole((s) => s.paused);
  const current = useConsole((s) => s.current);
  const queued = useConsole((s) => s.queue.length);
  const togglePause = useConsole((s) => s.togglePause);
  const next = useConsole((s) => s.next);
  const selection = useConsole((s) => s.selection);
  const devices = useConsole((s) => s.snapshot?.devices);
  const feed = useConsole((s) => s.feed);

  const nameOf = (id?: string) => devices?.find((d) => d.id === id)?.name;
  let shown: Moment | null = current;
  if (mode === "manual") {
    const id = selection && "id" in selection ? selection.id : undefined;
    for (const item of feed) {
      if (id && item.deviceId !== id && item.nodeId !== id) continue;
      const m = momentForItem(item);
      if (m) {
        shown = m;
        break;
      }
    }
  }

  return (
    <div className="flex h-[112px] shrink-0 items-center gap-5 border-t border-line-strong bg-surface px-6">
      <AnimatePresence mode="wait" initial={false}>
        {shown ? (
          <MomentView key={shown.key} m={shown} name={nameOf(shown.deviceId) ?? shown.nodeId} />
        ) : (
          <motion.div key="idle" initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }} className="flex min-w-0 flex-1 items-center gap-4">
            <span className="grid size-11 shrink-0 place-items-center rounded-full bg-surface-3 text-crypto">
              <Radio className="size-5" />
            </span>
            <div>
              <h2 className="text-[19px] font-bold tracking-tight">{mode === "guided" ? "Watching the live lab" : "Manual mode"}</h2>
              <p className="text-[13.5px] text-fg-muted">
                {mode === "guided"
                  ? "The next observed operation is explained here step by step. Select an endpoint and trigger one from its Actions tab."
                  : "Select an endpoint, a channel or a node, then inject a single harmless incident from the inspector."}
              </p>
            </div>
          </motion.div>
        )}
      </AnimatePresence>

      {mode === "guided" && (
        <div className="flex shrink-0 flex-col items-end gap-1.5">
          <div className="flex items-center gap-2">
            <Button variant={paused ? "default" : "secondary"} onClick={togglePause} title="Space">
              {paused ? <Play /> : <Pause />}
              {paused ? "Continue" : "Pause"}
            </Button>
            <Button variant="secondary" onClick={next} disabled={!current && queued === 0} title="→">
              Next <ChevronRight />
            </Button>
          </div>
          <span className="text-xs text-fg-subtle">
            {paused ? "Explanation paused · the lab keeps running" : queued ? `${queued} more observed operation${queued === 1 ? "" : "s"} queued` : "Space pause · → next"}
          </span>
        </div>
      )}
    </div>
  );
}
