// Legenda: tipuri de noduri si sensul culorilor, discret, in coltul canvas-ului.

import { TONE } from "@/components/tone";
import type { Tone } from "@/domain/types";

const ITEMS: { tone: Tone; label: string }[] = [
  { tone: "crypto", label: "mTLS + AHPQ channel" },
  { tone: "suspicious", label: "Alert" },
  { tone: "quarantined", label: "Containment" },
  { tone: "recovering", label: "Restore" },
  { tone: "trusted", label: "Trusted / granted" },
];

export function Legend() {
  return (
    <div className="pointer-events-none absolute top-3 left-5 flex items-center gap-4 text-xs font-medium text-fg-subtle">
      {ITEMS.map((i) => (
        <span key={i.label} className="flex items-center gap-1.5">
          <span className="size-2.5 rounded-full" style={{ background: TONE[i.tone].hex }} />
          {i.label}
        </span>
      ))}
    </div>
  );
}
