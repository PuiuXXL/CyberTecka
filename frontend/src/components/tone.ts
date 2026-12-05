// Clase statice per ton (Tailwind trebuie sa le vada scrise complet).

import type { Tone } from "@/domain/types";

export const TONE: Record<Tone, { text: string; dot: string; soft: string; border: string; hex: string }> = {
  neutral: { text: "text-fg-muted", dot: "bg-fg-subtle", soft: "bg-fg/[0.06]", border: "border-line-strong", hex: "#8f8d87" },
  trusted: { text: "text-trusted", dot: "bg-trusted", soft: "bg-trusted/10", border: "border-trusted/40", hex: "#45d08a" },
  suspicious: { text: "text-suspicious", dot: "bg-suspicious", soft: "bg-suspicious/10", border: "border-suspicious/45", hex: "#f0a63a" },
  quarantined: { text: "text-quarantined", dot: "bg-quarantined", soft: "bg-quarantined/10", border: "border-quarantined/45", hex: "#ff5f57" },
  recovering: { text: "text-recovering", dot: "bg-recovering", soft: "bg-recovering/10", border: "border-recovering/45", hex: "#5cc3ea" },
  crypto: { text: "text-crypto", dot: "bg-crypto", soft: "bg-crypto/10", border: "border-crypto/40", hex: "#eceae4" },
  offline: { text: "text-offline", dot: "bg-offline", soft: "bg-fg/[0.06]", border: "border-line-strong", hex: "#6f6e69" },
};
