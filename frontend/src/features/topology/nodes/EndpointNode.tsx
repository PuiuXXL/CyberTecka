import { Handle, Position, type Node, type NodeProps } from "@xyflow/react";
import { Laptop } from "lucide-react";
import { motion } from "motion/react";
import { memo } from "react";
import { Pill, StatePill } from "@/components/status";
import { TONE } from "@/components/tone";
import { findAttempt, FLOW_STEPS } from "@/domain/connection";
import { deviceTone } from "@/domain/policy";
import type { EndpointDevice } from "@/domain/types";
import { cn } from "@/lib/utils";
import { CONNECT_REQUEST_MS, useConsole, useDevice } from "@/store/console";
import type { TopologyNodeData } from "../layout";
import { nodeTitle } from "./SecurityNodeNode";
import { Card, Sep, useFocus } from "./shell";

type Link = "stopped" | "standby" | "connecting" | "connected" | "lost";

/** Starea legaturii, din ce raporteaza agentul si din redarea in curs. */
function linkOf(d: EndpointDevice, connecting: boolean): Link {
  if (d.agentProcess === "stopped") return "stopped";
  if (connecting) return "connecting";
  if (d.link?.mode === "standby") return "standby";
  if (d.session.online) return "connected";
  return d.link?.mode === "connect" ? "connecting" : "lost";
}

function EndpointNodeImpl({ data }: NodeProps<Node<TopologyNodeData>>) {
  const d = useDevice(data.id);
  const focus = useFocus("device", data.id);
  const connecting = useConsole((s) => {
    const f = s.flows[data.id];
    const asked = s.connectRequests[data.id];
    // O redare din istoric nu schimba starea afisata a endpoint-ului.
    return (f !== undefined && !f.replay && f.shown < FLOW_STEPS) || (asked !== undefined && Date.now() - asked < CONNECT_REQUEST_MS);
  });
  // Nodul catre care merge conectarea: cel al incercarii observate, apoi cel raportat de agent.
  const target = useConsole((s) => {
    const f = s.flows[data.id];
    const a = f ? findAttempt(s.connections, data.id, f.attempt) : undefined;
    return a?.node ?? s.snapshot?.devices.find((x) => x.id === data.id)?.link?.connectingTo ?? s.snapshot?.nodes[0]?.id ?? "";
  });
  const analysing = useConsole((s) => {
    const a = s.analyses[data.id];
    return !!a && a.auto && a.tick < a.release;
  });
  if (!d) return null;
  const link = linkOf(d, connecting);
  const tone = deviceTone(d);
  const alert = tone === "quarantined" || tone === "suspicious" || tone === "recovering";
  // Neconectat si fara incident: starea legaturii spune mai mult decat "trusted".
  const quiet = !alert && (link === "standby" || link === "connecting" || link === "stopped");

  return (
    <>
      <Handle type="source" position={Position.Right} />
      <Handle id="left" type="source" position={Position.Left} />
      {/* Un singur inel la schimbarea starii, apoi nimic. */}
      <motion.span
        key={`${d.state}-${link}`}
        initial={{ opacity: 0.8, scale: 1 }}
        animate={{ opacity: 0, scale: 1.06 }}
        transition={{ duration: 1.2, ease: "easeOut" }}
        className={cn("pointer-events-none absolute -inset-px rounded-xl border", alert ? TONE[tone].border : "border-fg/40")}
      />
      <Card
        icon={<Laptop />}
        title={d.name}
        aside={
          analysing ? (
            <Pill tone="crypto" className="animate-pulse">
              Analysing…
            </Pill>
          ) : quiet ? (
            <Pill tone="offline">{link === "connecting" ? "Connecting" : link === "stopped" ? "Stopped" : "Not connected"}</Pill>
          ) : (
            <StatePill device={d} />
          )
        }
        tone={alert ? tone : undefined}
        {...focus}
        dimmed={focus.dimmed || link === "stopped"}
      >
        <span>Endpoint agent</span>
        <Sep />
        {d.netIsolatedSince !== undefined ? (
          // Izolarea de retea simulata (faza 3): numai Security Nodes raman accesibile.
          <span
            className="text-quarantined"
            title="Simulated network isolation: the agent kills any lab process that connects to anything but the Security Nodes; on a real host, firewall rules allowing only the nodes. Lifted only by the node."
          >
            network isolated
          </span>
        ) : link === "connected" ? (
          <span className="tabular">epoch {d.session.epoch ?? "?"}</span>
        ) : link === "connecting" ? (
          <span className="text-fg-muted">to {nodeTitle(target).replace("Security ", "")}</span>
        ) : link === "stopped" ? (
          <span className="text-quarantined">agent stopped</span>
        ) : link === "lost" ? (
          <span>no session</span>
        ) : (
          <span>standby</span>
        )}
      </Card>
    </>
  );
}

export const EndpointNode = memo(EndpointNodeImpl);
