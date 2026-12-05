// Doua dimensiuni independente, mereu vizibile: sursa datelor (laboratorul
// real) si comportamentul prezentarii (ghidat / manual, viteza explicatiilor).

import { FlaskConical } from "lucide-react";
import { Dot } from "@/components/status";
import { Segmented } from "@/components/ui/segmented";
import { Tip } from "@/components/ui/tooltip";
import { clock } from "@/lib/format";
import { useNow } from "@/lib/useNow";
import { useConsole, type Mode, type Speed } from "@/store/console";

function Mark() {
  return (
    <svg viewBox="0 0 32 32" className="size-7" aria-hidden>
      <rect width="32" height="32" rx="8" fill="#0f172a" />
      <path d="M16 7.5 23.5 11v6.2c0 4-3.1 6.9-7.5 7.8-4.4-.9-7.5-3.8-7.5-7.8V11z" fill="none" stroke="#fff" strokeWidth="1.7" strokeLinejoin="round" />
      <circle cx="16" cy="16" r="2.4" fill="#a78bfa" />
    </svg>
  );
}

const Label = ({ children }: { children: string }) => <span className="label-caps">{children}</span>;

export function TopBar() {
  const connection = useConsole((s) => s.connection);
  const mode = useConsole((s) => s.mode);
  const setMode = useConsole((s) => s.setMode);
  const speed = useConsole((s) => s.speed);
  const setSpeed = useConsole((s) => s.setSpeed);
  const now = useNow(1_000);

  const live =
    connection.state === "ok"
      ? connection.stream === "live"
        ? { tone: "trusted" as const, text: "Live laboratory" }
        : { tone: "suspicious" as const, text: "Live laboratory · event stream reconnecting" }
      : connection.state === "connecting"
        ? { tone: "offline" as const, text: "Connecting to the laboratory" }
        : { tone: "quarantined" as const, text: "Laboratory unavailable" };

  return (
    <header className="flex h-14 shrink-0 items-center gap-6 border-b border-line-strong bg-surface px-5">
      <div className="flex items-center gap-2.5">
        <Mark />
        <span className="text-[17px] font-bold tracking-tight">CyberTecka</span>
        <span className="text-sm text-fg-subtle">Security Overlay</span>
      </div>

      <div className="flex items-center gap-2">
        <Label>Data</Label>
        <Tip content={connection.state === "connecting" ? "Waiting for the bridge." : connection.detail}>
          <span className="flex h-8 items-center gap-2 rounded-lg border border-line-strong bg-surface-2 px-3 text-[13px] font-semibold">
            <Dot tone={live.tone} pulse={connection.state === "ok" && connection.stream === "live"} />
            {live.text}
          </span>
        </Tip>
        <Tip content="An educational simulation is not implemented. This console only shows real lab processes and never substitutes simulated data.">
          <span className="flex h-8 cursor-not-allowed items-center rounded-lg border border-dashed border-line-strong px-3 text-[13px] text-fg-faint">Simulation · n/a</span>
        </Tip>
      </div>

      <span className="flex-1" />

      <div className="flex items-center gap-2">
        <Label>Presentation</Label>
        <Segmented<Mode>
          value={mode}
          onChange={setMode}
          options={[
            { value: "guided", label: "Guided" },
            { value: "manual", label: "Manual" },
          ]}
        />
        <Tip content="Speed of explanations and animations only. Real security operations are never slowed, paused or sped up.">
          <span>
            <Segmented<`${Speed}`>
              value={`${speed}`}
              onChange={(v) => setSpeed(Number(v) as Speed)}
              options={[
                { value: "0.5", label: "0.5×" },
                { value: "1", label: "1×" },
                { value: "2", label: "2×" },
              ]}
            />
          </span>
        </Tip>
      </div>

      <Tip content="AHPQ2-LAB-2 is an experimental, unaudited research protocol. See the limits in the inspector with nothing selected.">
        <span className="flex h-8 items-center gap-1.5 rounded-lg border border-suspicious/50 bg-suspicious/8 px-2.5 text-xs font-bold text-suspicious">
          <FlaskConical className="size-3.5" /> Experimental
        </span>
      </Tip>
      <span className="w-[4.6rem] text-right font-mono text-[13px] text-fg-subtle tabular">{clock(now)}</span>
    </header>
  );
}
