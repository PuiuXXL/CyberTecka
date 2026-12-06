// Fapte despre protocol folosite in vizualizari (README radacina, §8 si §12,
// si `ahpq::types::Step`). Doar structura publica a mesajelor; niciodata
// material de cheie. Textele de aici sunt explicatii educationale, nu
// observatii: UI-ul le marcheaza ca atare.

export interface AhpqStep {
  step: number;
  /** Numele la initializare (`op=0`) si la Full Hybrid Rekey (`op=1`). */
  init: string;
  rekey: string;
  from: "agent" | "node";
  carries: string;
  explains: string;
}

/** Tranzactia in sase mesaje; aceeasi structura pentru initializare si rekey. */
export const AHPQ_STEPS: AhpqStep[] = [
  {
    step: 1,
    init: "INIT",
    rekey: "REKEY_INIT",
    from: "agent",
    carries: "seed_A, LWE public matrix B, X25519 share, padding choice",
    explains: "Alice (the agent) picks a fresh public seed for this epoch, derives the matrix A, and sends her LWE public key together with an ephemeral X25519 share.",
  },
  {
    step: 2,
    init: "RESPONSE",
    rekey: "RESPONSE",
    from: "node",
    carries: "LWE ciphertext (U, V), X25519 share",
    explains: "Bob (the Security Node) encapsulates a secret under Alice's LWE key and answers with his own X25519 share. Both sides can now derive the same hybrid secret.",
  },
  {
    step: 3,
    init: "KEY_CONFIRM_A",
    rekey: "KEY_CONFIRM_A",
    from: "agent",
    carries: "finished_A (48 bytes)",
    explains: "Alice proves she derived the same keys by sending a confirmation value bound to the whole transcript.",
  },
  {
    step: 4,
    init: "KEY_CONFIRM_B",
    rekey: "KEY_CONFIRM_B",
    from: "node",
    carries: "finished_B (48 bytes)",
    explains: "Bob proves the same in the other direction. Neither side uses the new keys for traffic yet.",
  },
  {
    step: 5,
    init: "REKEY_COMMIT",
    rekey: "REKEY_COMMIT",
    from: "agent",
    carries: "commit_A (48 bytes)",
    explains: "Alice commits to switching to the new epoch.",
  },
  {
    step: 6,
    init: "COMMIT_ACK",
    rekey: "COMMIT_ACK",
    from: "node",
    carries: "ack_B (48 bytes)",
    explains: "Bob acknowledges. The new epoch becomes active on both sides and the secrets of the old epoch are retired.",
  },
];

export const stepName = (step: number, op: "init" | "rekey") => {
  const s = AHPQ_STEPS[step - 1];
  return op === "init" ? s.init : s.rekey;
};

/** Straturile care protejeaza un mesaj de management, din exterior spre interior. */
export const PROTECTION_LAYERS = [
  {
    name: "TLS 1.3, mutual authentication",
    detail: "Both sides present certificates from the lab CA; the node also checks the device allowlist in PostgreSQL.",
  },
  {
    name: "AHPQ2-LAB-2 hybrid session",
    detail: "Experimental LWE-640 KEM combined with X25519 through HKDF-SHA-384, bound to this TLS connection.",
  },
  {
    name: "AES-256-GCM records",
    detail: "Sequenced records; a symmetric ratchet advances each direction separately between full rekeys.",
  },
] as const;

/** Limitele pe care interfata trebuie sa le spuna explicit. */
export const HONEST_LIMITS = [
  "AHPQ is an experimental research protocol. It has not been audited and makes no proven security claim.",
  "PostgreSQL is a single point of failure: without it the nodes refuse administration and the resource denies access.",
  "Quarantine blocks access to the demo protected resource. It does not isolate the endpoint from the network; the network isolation after a malicious network detection is simulated (lab processes that connect anywhere but the Security Nodes are killed after connecting; no firewall rule is changed).",
  "USB detection reports the device identifiers seen by udev. It does not scan the device for malware.",
  "URL checking classifies a URL that is submitted to the agent. It does not intercept browser traffic.",
] as const;
