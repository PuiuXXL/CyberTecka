// Educational descriptions of the implemented connection phases.
export const PHASE_EXPLANATIONS = {
  mtls: {
    title: "Who is on the other end?",
    text: "Certificates identify both peers. The agent checks the lab CA and its pinned node fingerprint; the node checks the agent certificate. TLS establishes the outer encrypted channel before AHPQ starts.",
    flow: ["Certificates", "Peer verification", "TLS channel"],
  },
  admission: {
    title: "Is this device allowed in?",
    text: "The node reads the device identity from its certificate and checks PostgreSQL for active enrollment and that exact authorized certificate. This is an access decision, not an encryption step.",
    flow: ["Device identity", "Database allowlist", "Admit or refuse"],
  },
  ahpq: {
    title: "How do both sides get matching keys?",
    text: "The experimental LWE KEM and an independent X25519 exchange contribute secrets. HKDF-SHA-384 combines them, bound to the handshake transcript, and derives separate traffic keys for each direction. The final messages confirm and commit the exchange.",
    flow: ["LWE + X25519", "HKDF-SHA-384", "Directional keys"],
  },
  session: {
    title: "What happens to application data?",
    text: "Heartbeats, security events, commands and backup data travel as AES-256-GCM records inside TLS. A lease records which node owns the device; it is separate from the encryption keys. Ratchet and full rekey refresh traffic protection.",
    flow: ["Application data", "AHPQ record", "Inside TLS"],
  },
} as const;
