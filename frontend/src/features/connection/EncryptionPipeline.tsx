import { ArrowDown, ArrowRight, ChevronRight, LockKeyhole, RotateCcw } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { Button } from "@/components/ui/button";
import { HANDSHAKE_EXAMPLE as example } from "@/domain/handshakeExample";
import { encryptExample, type EncryptedExample } from "@/lib/handshakeExample";
import { cn } from "@/lib/utils";

// Published backend handshake values, followed by a real local record round-trip.
const STEPS = [
  {
    title: "Identify both sides",
    route: "both",
    message: "Certificates → TLS 1.3 channel",
    text: "Certificates identify the agent and node. The node also checks that this device is enrolled and allowed to connect.",
  },
  {
    title: "The agent sends its public data",
    route: "agent_to_node",
    message: "INIT · fresh seed + LWE and X25519 public keys",
    text: "The node receives the public information needed to start the exchange. The agent's private keys stay on the agent.",
  },
  {
    title: "The node sends its reply",
    route: "node_to_agent",
    message: "RESPONSE · LWE ciphertext + X25519 public key",
    text: "The agent can now recover the same LWE secret as the node. Both sides also compute their shared X25519 secret.",
  },
  {
    title: "Both sides create matching keys",
    route: "local",
    message: "LWE secret + X25519 secret → HKDF → AES keys",
    text: "Each side calculates the keys locally: one for each direction. The encryption keys themselves are never sent.",
  },
  {
    title: "The agent confirms its keys",
    route: "agent_to_node",
    message: "KEY_CONFIRM_A",
    text: "The agent sends a confirmation value so the node can check that they derived matching keys.",
  },
  {
    title: "The node confirms its keys",
    route: "node_to_agent",
    message: "KEY_CONFIRM_B",
    text: "The node sends its confirmation in return. Both sides have checked the exchange; application traffic has not started yet.",
  },
  {
    title: "The agent is ready to switch",
    route: "agent_to_node",
    message: "REKEY_COMMIT",
    text: "The agent commits to using the new epoch and its keys. This message name is also used for the first handshake.",
  },
  {
    title: "The node agrees. Handshake complete.",
    route: "node_to_agent",
    message: "COMMIT_ACK",
    text: "The node acknowledges the switch. Once the agent receives this reply, it can send application data with the new keys.",
  },
  {
    title: "The agent encrypts our message",
    route: "agent_to_node",
    message: "Message → AES-256-GCM → ciphertext + tag",
    text: "Now the handshake is complete. The message is encrypted using the agent-to-node key and a nonce. The bytes and tag below are calculated in your browser. TLS would protect this AHPQ record in transit.",
  },
  {
    title: "The node recovers the original message",
    route: "node_local",
    message: "Ciphertext + tag → verify → decrypt",
    text: "The receiver uses the matching key and nonce to authenticate and decrypt the record. The original message comes back unchanged.",
  },
] as const;

function ConcreteValues({ index, result, error, retry }: { index: number; result?: EncryptedExample; error?: string; retry: () => void }) {
  let values: [string, string][];
  switch (index) {
    case 0:
      values = [["Message waiting for the handshake", `"${example.message}"`]];
      break;
    case 1:
      values = [["seed_A · 32 B", example.seedA], [`LWE public matrix B · first 16 of ${example.matrixBBytes.toLocaleString("en-US")} B`, example.matrixBPrefix], ["Agent X25519 public key · 32 B", example.publicA]];
      break;
    case 2:
      values = [[`LWE ciphertext · first 16 of ${example.ciphertextLweBytes.toLocaleString("en-US")} B`, example.ciphertextLwePrefix], ["Node X25519 public key · 32 B", example.publicB]];
      break;
    case 3:
      values = [["LWE secret · local test value", example.secretLwe], ["X25519 secret · local test value", example.secretX25519], ["Agent → node AES key · same at both peers", example.keyAgentToNode], ["Node → agent AES key · separate direction", example.keyNodeToAgent]];
      break;
    case 4:
    case 5:
    case 6:
    case 7:
      values = [["Sent confirmation · 48 B", example.confirmations[index - 4]]];
      break;
    default:
      if (error) return <div role="alert" className="mt-3 text-xs leading-relaxed text-suspicious"><p>{error}</p><Button size="sm" variant="secondary" onClick={retry} className="mt-2">Try again</Button></div>;
      if (!result) return <p role="status" className="mt-3 text-xs text-fg-muted">Preparing the encryption example…</p>;
      values = index === 8
        ? [["Readable message", `"${example.message}"`], ["AES key · from step 4", example.keyAgentToNode], ["Nonce · 12 B, sequence 0", result.nonce], ["Encrypted content · hex", result.ciphertext], ["Authentication tag · 16 B", result.tag]]
        : [["Received encrypted content · hex", result.ciphertext], ["Recovered message", `"${result.recovered}"`]];
  }
  return (
    <div className="mt-3 border-y border-line py-2.5">
      <dl className="space-y-2.5">
        {values.map(([label, value]) => (
          <div key={label}>
            <dt className="text-[11px] leading-relaxed text-fg-muted">{label}</dt>
            <dd className={cn("mt-0.5 break-all font-mono text-[11px] leading-relaxed", index === 9 ? "text-trusted" : "text-fg")}>
              <code title={value}>{value.length > 56 ? `${value.slice(0, 20)}…${value.slice(-12)}` : value}</code>
            </dd>
          </div>
        ))}
      </dl>
      {index === 9 && <p className="mt-2 flex items-center gap-1 text-[11px] font-medium text-trusted"><LockKeyhole className="size-3" /> Authentication passed · message recovered</p>}
    </div>
  );
}

export function EncryptionPipeline({ agent, node }: { agent: string; node: string }) {
  const [visible, setVisible] = useState(1);
  const [opened, setOpened] = useState(false);
  const [result, setResult] = useState<EncryptedExample>();
  const [error, setError] = useState<string>();
  const [retry, setRetry] = useState(0);
  const controls = useRef<HTMLDivElement>(null);
  const complete = visible === STEPS.length;

  useEffect(() => {
    if (!opened || result) return;
    let active = true;
    setError(undefined);
    void encryptExample().then(
      (value) => { if (active) setResult(value); },
      (e: Error) => { if (active) setError(e.message); },
    );
    return () => { active = false; };
  }, [opened, result, retry]);

  useEffect(() => {
    if (visible > 1) controls.current?.scrollIntoView({ block: "nearest" });
  }, [visible]);

  return (
    <details data-encryption-pipeline onToggle={(e) => setOpened(e.currentTarget.open)} className="connection-explanation border-t border-line px-5 py-4">
      <summary className="flex w-full items-center gap-3 rounded-md text-fg-muted hover:text-fg">
        <ChevronRight className="size-4 shrink-0" />
        <LockKeyhole className="size-4 shrink-0" />
        <span className="min-w-0 flex-1">
          <span className="block text-[13px] font-semibold text-fg">Explore encryption</span>
          <span className="mt-0.5 block text-xs leading-relaxed">One concrete handshake, then one encrypted message.</span>
        </span>
      </summary>

      <p className="mt-4 text-[11px] leading-relaxed text-fg-muted">Public backend test values, separate from the live session. Handshake values are recorded fixtures; the final encryption and decryption run locally. Long hex values are shortened.</p>
      <ol aria-label="Handshake explained step by step" aria-live="polite" aria-relevant="additions" className="mt-4">
        {STEPS.slice(0, visible).map((step, i) => {
          const current = i === visible - 1;
          const toNode = step.route === "agent_to_node";
          return (
            <li key={step.title} aria-current={current ? "step" : undefined} className="relative flex gap-3 pb-5">
              {!current && <span aria-hidden="true" className="absolute top-6 bottom-0 left-[11.5px] w-px bg-line-strong" />}
              <span className={cn("relative z-10 grid size-6 shrink-0 place-items-center rounded-full border text-[11px] font-semibold tabular", current ? "border-fg bg-fg text-canvas" : "border-line-strong bg-surface text-fg-muted")}>
                {i + 1}
              </span>
              <div className="min-w-0 flex-1">
                <h4 className="text-[13px] leading-6 font-semibold text-fg">{step.title}</h4>
                <p className="mt-1 flex flex-wrap items-center gap-1.5 text-[11px] text-fg-muted">
                  {step.route === "local" ? "Both sides · calculated locally" : step.route === "node_local" ? `${node} · receive and decrypt` : step.route === "both" ? `${agent} + ${node}` : (
                    <>{toNode ? agent : node}<ArrowRight aria-hidden="true" className="size-3" />{toNode ? node : agent}</>
                  )}
                </p>
                <p className="mt-2 break-words font-mono text-[11px] leading-relaxed text-fg">{step.message}</p>
                <p className="mt-1.5 text-xs leading-relaxed text-fg-muted">{step.text}</p>
                <ConcreteValues index={i} result={result} error={error} retry={() => setRetry((n) => n + 1)} />
              </div>
            </li>
          );
        })}
      </ol>

      <div ref={controls} className="flex items-center justify-between gap-3 border-t border-line pt-3">
        <span className="text-[11px] text-fg-muted tabular">{visible} / {STEPS.length}</span>
        <div className="flex gap-1">
          {visible > 1 && <Button variant="ghost" size="sm" onClick={() => setVisible(1)}><RotateCcw /> Start again</Button>}
          <Button variant="secondary" size="sm" disabled={complete} onClick={() => setVisible((n) => Math.min(n + 1, STEPS.length))}>
            {complete ? "Complete" : "Next"}{!complete && <ArrowDown />}
          </Button>
        </div>
      </div>
    </details>
  );
}
