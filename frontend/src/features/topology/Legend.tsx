// Legenda de la baza ecranului: ce inseamna fiecare culoare si fiecare linie,
// plus limita pe care consola nu o ascunde niciodata.

import { Info } from "lucide-react";
import { TONE } from "@/components/tone";
import type { Tone } from "@/domain/types";

const STATES: { tone: Tone; label: string }[] = [
  { tone: "trusted", label: "Trusted" },
  { tone: "suspicious", label: "Suspicious" },
  { tone: "quarantined", label: "Quarantined" },
  { tone: "recovering", label: "Recovering" },
  { tone: "offline", label: "Offline" },
];

const LINES: { label: string; stroke: string; dash?: string }[] = [
  { label: "mTLS + AHPQ channel", stroke: "rgb(236 233 226 / 0.6)" },
  { label: "Failover", stroke: "rgb(236 233 226 / 0.4)", dash: "3 4" },
  { label: "Access blocked", stroke: TONE.suspicious.hex, dash: "5 5" },
];

export function Legend() {
  return (
    <footer className="flex h-12 shrink-0 items-center gap-6 border-t border-line px-6 text-xs text-fg-subtle">
      <div className="flex items-center gap-5">
        {STATES.map((s) => (
          <span key={s.label} className="flex items-center gap-2">
            <span className="size-1.5 rounded-full" style={{ background: TONE[s.tone].hex }} />
            {s.label}
          </span>
        ))}
      </div>
      <span className="h-4 w-px bg-line-strong" />
      <div className="flex items-center gap-5">
        {LINES.map((l) => (
          <span key={l.label} className="flex items-center gap-2">
            <svg width="26" height="6" aria-hidden>
              <line x1="1" y1="3" x2="25" y2="3" stroke={l.stroke} strokeWidth="1.5" strokeDasharray={l.dash} strokeLinecap="round" />
            </svg>
            {l.label}
          </span>
        ))}
      </div>
      <span className="flex-1" />
      <span className="flex items-center gap-2 text-fg-faint">
        <Info className="size-3.5" strokeWidth={1.6} />
        AHPQ is an experimental, unaudited research protocol.
      </span>
    </footer>
  );
}
