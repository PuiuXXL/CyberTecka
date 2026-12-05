// Un Security Node: sesiunile pe care le detine, lease-urile cu fencing si
// simularea autorizata a unei caderi (numai procesul nodului din laborator).

import { Power, PowerOff } from "lucide-react";
import { Note, Section } from "@/components/section";
import { Mono, Pill, Source, StatePill } from "@/components/status";
import { useConsole } from "@/store/console";
import { ActionButton, LastResult } from "./ActionButton";

export function NodePanel({ nodeId }: { nodeId: string }) {
  const snapshot = useConsole((s) => s.snapshot);
  const select = useConsole((s) => s.select);
  const node = snapshot?.nodes.find((n) => n.id === nodeId);
  if (!snapshot || !node) return null;
  const up = node.status === "online";
  const owned = snapshot.devices.filter((d) => d.nodeId === nodeId);
  const others = snapshot.nodes.filter((n) => n.id !== nodeId);
  const survivorsUp = others.some((n) => n.status === "online");

  return (
    <>
      <header className="border-b border-line px-5 py-4">
        <div className="flex items-center justify-between">
          <div>
            <div className="text-2xl font-bold tracking-tight">{node.id}</div>
            <div className="text-[13px] text-fg-subtle">
              Security Node · AHPQ role: Bob · <Mono>{node.address || "address not reported"}</Mono>
            </div>
          </div>
          <Pill tone={up ? "trusted" : "offline"}>{up ? "Online" : "Not answering"}</Pill>
        </div>
      </header>

      <Section title="Leases held by this node" aside={<Source kind="observed" />}>
        {owned.length === 0 ? (
          <Note>{up ? "Standby: no device lease is held here right now." : "No active lease points here."}</Note>
        ) : (
          <table className="w-full text-[13px]">
            <thead>
              <tr className="label-caps text-left">
                <th className="pb-1.5 font-semibold">Device</th>
                <th className="pb-1.5 font-semibold">Lease</th>
                <th className="pb-1.5 font-semibold">Epoch</th>
                <th className="pb-1.5 text-right font-semibold">State</th>
              </tr>
            </thead>
            <tbody>
              {owned.map((d) => (
                <tr key={d.id} className="cursor-pointer border-t border-line hover:bg-surface-2" onClick={() => select({ type: "device", id: d.id }, "channel")}>
                  <td className="py-1.5 font-semibold">{d.name}</td>
                  <td className="tabular">#{d.leaseGeneration ?? "?"}</td>
                  <td className="tabular">{d.session.epoch ?? "—"}</td>
                  <td className="py-1.5 text-right">
                    <StatePill device={d} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Section>

      <Section title="Failover and fencing" aside={<Source kind="explained" />} className="border-t border-line">
        <ol className="list-decimal space-y-1.5 pl-5 text-[13px] leading-relaxed text-fg-muted">
          <li>A lease lives in PostgreSQL for 15 s and is renewed every 5 s by the node that owns the session.</li>
          <li>If the node dies, nothing releases the lease: it simply expires. Until then the other node answers “busy”.</li>
          <li>The agent notices the silence, retries with backoff, and opens a new mTLS + AHPQ session with the surviving node.</li>
          <li>The new owner gets a higher lease generation. Every write checks owner and generation, so the old connection is fenced out.</li>
          <li>Device identity, security state and open incidents come from PostgreSQL and survive the move.</li>
        </ol>
        <Note className="mt-3">PostgreSQL itself is a single point of failure in this lab: failover covers a node, not the database.</Note>
      </Section>

      <Section title="Authorized lab fault" className="border-t border-line">
        <div className="flex flex-wrap gap-2">
          <ActionButton
            request={{ action: "stop_node", node: node.id }}
            icon={<PowerOff />}
            variant="danger"
            disabledReason={!up ? "This node is already stopped." : !survivorsUp ? "No other node is online to take over." : undefined}
          />
          <ActionButton request={{ action: "start_node", node: node.id }} icon={<Power />} disabledReason={up ? "This node is running." : undefined} />
        </div>
        <Note className="mt-3">
          Stop sends SIGKILL to this lab's node process only, after checking its PID and command line. A restarted node does not take sessions back from
          the current owner.
        </Note>
        <LastResult target={node.id} />
      </Section>
    </>
  );
}
