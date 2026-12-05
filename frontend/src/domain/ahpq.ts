// Fapte despre protocol folosite in vizualizari (README radacina, §8 si §12).
// Doar structura publica a mesajelor; niciodata material de cheie.

export interface AhpqMessage {
  step: number;
  /** Numele la initializare (`op=0`) si la rekey (`op=1`). */
  init: string;
  rekey: string;
  from: "agent" | "node";
  carries: string;
  bytes: number;
}

/** Tranzactia in sase mesaje, aceeasi pentru initializare si rekey. */
export const AHPQ_MESSAGES: AhpqMessage[] = [
  { step: 1, init: "INIT", rekey: "REKEY_INIT", from: "agent", carries: "LWE public key + X25519 share", bytes: 20546 },
  { step: 2, init: "RESPONSE", rekey: "RESPONSE", from: "node", carries: "KEM ciphertext + X25519 share", bytes: 21024 },
  { step: 3, init: "KEY_CONFIRM_A", rekey: "KEY_CONFIRM_A", from: "agent", carries: "finished_A", bytes: 48 },
  { step: 4, init: "KEY_CONFIRM_B", rekey: "KEY_CONFIRM_B", from: "node", carries: "finished_B", bytes: 48 },
  { step: 5, init: "REKEY_COMMIT", rekey: "REKEY_COMMIT", from: "agent", carries: "commit_A", bytes: 48 },
  { step: 6, init: "COMMIT_ACK", rekey: "COMMIT_ACK", from: "node", carries: "ack_B", bytes: 48 },
];

/** Straturile care protejeaza un mesaj de management, din exterior spre interior. */
export const PROTECTION_LAYERS = [
  {
    name: "TLS 1.3, mutual authentication",
    detail: "Both sides present certificates from the lab CA; the node also checks the device allowlist in PostgreSQL.",
  },
  {
    name: "AHPQ2-LAB-2 hybrid session",
    detail: "LWE-640 KEM and X25519, combined with HKDF-SHA-384 and bound to the TLS channel via exporters.",
  },
  {
    name: "AES-256-GCM records",
    detail: "Sequenced records with a directional ratchet; epochs change only through an authenticated rekey.",
  },
] as const;
