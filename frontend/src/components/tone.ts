// Clase statice per ton (Tailwind trebuie sa le vada scrise complet).

import type { Tone } from "@/domain/types";

export const TONE: Record<Tone, { text: string; dot: string; soft: string; border: string; hex: string }> = {
  neutral: { text: "text-fg-muted", dot: "bg-fg-subtle", soft: "bg-white/[0.04]", border: "border-line-strong", hex: "#a0a6ae" },
  trusted: { text: "text-trusted", dot: "bg-trusted", soft: "bg-trusted/10", border: "border-trusted/30", hex: "#3dd68c" },
  suspicious: { text: "text-suspicious", dot: "bg-suspicious", soft: "bg-suspicious/10", border: "border-suspicious/35", hex: "#f5a524" },
  quarantined: { text: "text-quarantined", dot: "bg-quarantined", soft: "bg-quarantined/10", border: "border-quarantined/40", hex: "#f2555a" },
  recovering: { text: "text-recovering", dot: "bg-recovering", soft: "bg-recovering/10", border: "border-recovering/35", hex: "#3fc6e0" },
  crypto: { text: "text-crypto", dot: "bg-crypto", soft: "bg-crypto/10", border: "border-crypto/35", hex: "#a593ff" },
  offline: { text: "text-offline", dot: "bg-offline", soft: "bg-white/[0.04]", border: "border-line-strong", hex: "#7b828b" },
};
