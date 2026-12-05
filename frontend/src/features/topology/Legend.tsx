// Legenda culorilor, discreta, in coltul canvas-ului.

import { TONE } from "@/components/tone";
import type { Tone } from "@/domain/types";

const ITEMS: { tone: Tone; label: string }[] = [
  { tone: "crypto", label: "Secure channel" },
  { tone: "neutral", label: "Heartbeat" },
  { tone: "suspicious", label: "Alert" },
  { tone: "quarantined", label: "Containment" },
  { tone: "recovering", label: "Restore" },
  { tone: "trusted", label: "Reintegration" },
];

export function Legend() {
  return (
    <div className="pointer-events-none absolute top-3 right-4 flex items-center gap-3.5 text-2xs text-fg-subtle">
      {ITEMS.map((i) => (
        <span key={i.label} className="flex items-center gap-1.5">
          <span className="size-1.5 rounded-full" style={{ background: TONE[i.tone].hex }} />
          {i.label}
        </span>
      ))}
    </div>
  );
}
