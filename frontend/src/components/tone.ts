// Clase statice per ton (Tailwind trebuie sa le vada scrise complet).

import type { Tone } from "@/domain/types";

export const TONE: Record<Tone, { text: string; dot: string; soft: string; border: string; hex: string }> = {
  neutral: { text: "text-fg-muted", dot: "bg-fg-subtle", soft: "bg-fg/[0.06]", border: "border-line-strong", hex: "#475569" },
  trusted: { text: "text-trusted", dot: "bg-trusted", soft: "bg-trusted/10", border: "border-trusted/50", hex: "#15803d" },
  suspicious: { text: "text-suspicious", dot: "bg-suspicious", soft: "bg-suspicious/12", border: "border-suspicious/60", hex: "#b45309" },
  quarantined: { text: "text-quarantined", dot: "bg-quarantined", soft: "bg-quarantined/10", border: "border-quarantined/60", hex: "#dc2626" },
  recovering: { text: "text-recovering", dot: "bg-recovering", soft: "bg-recovering/10", border: "border-recovering/55", hex: "#0e7490" },
  crypto: { text: "text-crypto", dot: "bg-crypto", soft: "bg-crypto/10", border: "border-crypto/50", hex: "#6d28d9" },
  offline: { text: "text-offline", dot: "bg-offline", soft: "bg-fg/[0.06]", border: "border-line-strong", hex: "#64748b" },
};
