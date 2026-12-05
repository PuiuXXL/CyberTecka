// Zona prezentatorului: alegerea unui scenariu, apoi naratiunea lui pas cu pas.

import {
  ArrowLeftRight,
  FileWarning,
  KeyRound,
  Link2Off,
  Pause,
  Play,
  RotateCcw,
  SkipForward,
  StepForward,
  Terminal,
  Unplug,
  Usb,
  type LucideIcon,
} from "lucide-react";
import { AnimatePresence, motion } from "motion/react";
import { Button } from "@/components/ui/button";
import { Tip } from "@/components/ui/tooltip";
import { SCENARIOS, type ScenarioId, type ScenarioProgress } from "@/domain/scenarios";
import { cn } from "@/lib/utils";
import { useConsole } from "@/store/console";

const ICON: Record<ScenarioId, LucideIcon> = {
  tamper: FileWarning,
  usb: Usb,
  phishing: Link2Off,
  failover: ArrowLeftRight,
  "restore-interrupted": Unplug,
  rekey: KeyRound,
  reintegrate: RotateCcw,
};

const ease = [0.22, 1, 0.36, 1] as const;

function Dock() {
  const control = useConsole((s) => s.adapter.scenarios);
  const devices = useConsole((s) => s.snapshot?.devices);
  const setView = useConsole((s) => s.setView);
  useConsole((s) => s.snapshot); // re-evalueaza disponibilitatea la fiecare schimbare
  const visible = SCENARIOS.filter((s) => !s.hidden);

  if (!control)
    return (
      <div className="flex items-center gap-3 text-[13px] text-fg-subtle">
        <Terminal className="size-4" />
        <span>Live mode: scenarios run on the lab itself, e.g.</span>
        <code className="rounded-md border border-line bg-white/[0.03] px-2 py-1 font-mono text-xs text-fg-muted">
          cargo run -p securityctl -- demo integrity --agent a1
        </code>
      </div>
    );

  return (
    <div className="flex items-center gap-4">
      <span className="label-caps shrink-0">Simulate</span>
      <div className="flex min-w-0 flex-wrap items-center gap-1.5">
        {visible.map((s) => {
          const a = control.availability(s.id);
          const Icon = ICON[s.id];
          const target = s.id === "failover" ? a.target : devices?.find((d) => d.id === a.target)?.name;
          return (
            <Tip
              key={s.id}
              content={
                <span className="block">
                  <span className="block text-fg">{s.summary}</span>
                  <span className="mt-1 block text-fg-subtle">
                    {a.ok ? `Target: ${target}` : a.reason}
                  </span>
                </span>
              }
            >
              <span>
                <Button
                  variant="secondary"
                  size="sm"
                  disabled={!a.ok}
                  onClick={() => {
                    if (s.view) setView(s.view);
                    control.run(s.id);
                  }}
                  className="h-8 gap-1.5 px-3 text-[13px]"
                >
                  <Icon className="text-fg-subtle" />
                  {s.title}
                </Button>
              </span>
            </Tip>
          );
        })}
      </div>
      <div className="ml-auto shrink-0">
        <Tip content="Back to three trusted endpoints on node-a">
          <Button variant="ghost" size="sm" onClick={() => control.reset()}>
            <RotateCcw />
            Reset
          </Button>
        </Tip>
      </div>
    </div>
  );
}

function Narrator({ p }: { p: ScenarioProgress }) {
  const control = useConsole((s) => s.adapter.scenarios);
  return (
    <div className="flex items-center gap-6">
      <div className="min-w-0 flex-1">
        <div className="flex items-center gap-3 text-xs">
          <span className="font-medium text-fg">{p.title}</span>
          {p.target && <span className="rounded-md border border-line px-1.5 py-0.5 font-mono text-2xs text-fg-muted">{p.target}</span>}
          <span className="text-fg-subtle tabular">
            {p.done ? "Complete" : `Step ${p.step} of ${p.total}`}
          </span>
          <div className="flex items-center gap-1">
            {Array.from({ length: p.total }, (_, i) => (
              <span
                key={i}
                className={cn(
                  "h-1 rounded-full transition-all duration-500",
                  p.done || i < p.step - 1 ? "w-4 bg-fg-muted" : i === p.step - 1 ? "w-6 bg-fg" : "w-4 bg-white/10",
                )}
              />
            ))}
          </div>
        </div>
        <AnimatePresence mode="wait" initial={false}>
          <motion.p
            key={`${p.step}-${p.done}`}
            initial={{ opacity: 0, y: 4 }}
            animate={{ opacity: 1, y: 0 }}
            exit={{ opacity: 0, y: -4 }}
            transition={{ duration: 0.3, ease }}
            className="mt-1.5 truncate text-[14px] leading-snug text-fg-muted"
          >
            <span className="font-medium text-fg">{p.done ? "Done." : `${p.stepTitle}.`}</span>{" "}
            {p.done ? "The system is back in a consistent state; every step is in the activity feed." : p.caption}
          </motion.p>
        </AnimatePresence>
      </div>
      {!p.done && control && (
        <div className="flex shrink-0 items-center gap-1">
          <Tip content={p.paused ? "Resume (Space)" : "Pause (Space)"}>
            <Button variant="outline" size="icon" onClick={() => control.togglePause()} aria-label="Pause or resume">
              {p.paused ? <Play /> : <Pause />}
            </Button>
          </Tip>
          <Tip content="Next step (→)">
            <Button variant="outline" size="icon" onClick={() => control.next()} aria-label="Next step">
              <StepForward />
            </Button>
          </Tip>
          <Tip content="Apply the remaining steps">
            <Button variant="ghost" size="icon" onClick={() => control.finish()} aria-label="Skip to end">
              <SkipForward />
            </Button>
          </Tip>
        </div>
      )}
    </div>
  );
}

export function PresenterBar() {
  const progress = useConsole((s) => s.scenario);
  return (
    <div className="relative h-[76px] shrink-0 border-t border-line bg-surface/60 px-6">
      <AnimatePresence mode="wait" initial={false}>
        <motion.div
          key={progress ? "narrator" : "dock"}
          initial={{ opacity: 0, y: 6 }}
          animate={{ opacity: 1, y: 0 }}
          exit={{ opacity: 0, y: -6 }}
          transition={{ duration: 0.25, ease }}
          className="flex h-full flex-col justify-center"
        >
          {progress ? <Narrator p={progress} /> : <Dock />}
        </motion.div>
      </AnimatePresence>
    </div>
  );
}
