import { Handle, Position, type Node, type NodeProps } from "@xyflow/react";
import { HeartPulse, Laptop, Lock, PowerOff, Unplug } from "lucide-react";
import { motion } from "motion/react";
import { memo } from "react";
import { Mono, StatePill } from "@/components/status";
import { TONE } from "@/components/tone";
import { deviceTone } from "@/domain/policy";
import type { EndpointDevice } from "@/domain/types";
import { ago, shortId } from "@/lib/format";
import { useNow } from "@/lib/useNow";
import { cn } from "@/lib/utils";
import { useDevice } from "@/store/console";
import { SIZE, type TopologyNodeData } from "../layout";
import { Shell, useFocus } from "./shell";

function SessionLabel({ d }: { d: EndpointDevice }) {
  if (d.agentProcess === "stopped")
    return (
      <span className="flex items-center gap-1.5 font-semibold text-quarantined">
        <PowerOff className="size-3.5" /> Agent stopped
      </span>
    );
  if (!d.session.online)
    return (
      <span className="flex items-center gap-1.5 text-fg-subtle">
        <Unplug className="size-3.5" /> {d.connectivity === "reconnecting" ? "Reconnecting" : "No session"}
      </span>
    );
  return (
    <span className="flex items-center gap-1.5 font-semibold text-crypto">
      <Lock className="size-3.5" /> Epoch {d.session.epoch ?? "?"}
    </span>
  );
}

function EndpointNodeImpl({ data }: NodeProps<Node<TopologyNodeData>>) {
  const d = useDevice(data.id);
  const focus = useFocus("device", data.id);
  const now = useNow(1_000);
  if (!d) return null;
  const tone = deviceTone(d);
  const alert = tone === "quarantined" || tone === "suspicious" || tone === "recovering";

  return (
    <Shell width={SIZE.endpoint.w} tone={alert ? tone : "crypto"} alert={alert} {...focus} dimmed={focus.dimmed || d.connectivity === "offline"}>
      <Handle type="source" position={Position.Right} />
      <Handle id="access" type="source" position={Position.Right} style={{ top: "82%" }} />
      {/* Un singur inel la schimbarea starii, apoi nimic. */}
      <motion.span
        key={`${d.state}-${d.connectivity}`}
        initial={{ opacity: 0.9, scale: 1 }}
        animate={{ opacity: 0, scale: 1.08 }}
        transition={{ duration: 1.4, ease: "easeOut" }}
        className={cn("pointer-events-none absolute -inset-0.5 rounded-2xl border-2", TONE[tone].border)}
      />
      <div className="flex items-start justify-between gap-2">
        <div className="flex min-w-0 items-center gap-3">
          <div className={cn("grid size-10 shrink-0 place-items-center rounded-xl", alert ? TONE[tone].soft : "bg-surface-3", alert ? TONE[tone].text : "text-fg-muted")}>
            <Laptop className="size-5" strokeWidth={1.9} />
          </div>
          <div className="min-w-0 leading-tight">
            <div className="text-[19px] font-bold tracking-tight text-fg">{d.name}</div>
            <Mono className="whitespace-nowrap text-fg-subtle">agent {shortId(d.id)}</Mono>
          </div>
        </div>
        <StatePill device={d} />
      </div>
      <div className="mt-3 flex items-center justify-between border-t border-line pt-2.5 text-[13px] tabular">
        <SessionLabel d={d} />
        <span className="text-fg-subtle" title="Lease generation: increases with every new session">
          {d.leaseGeneration !== undefined ? `lease #${d.leaseGeneration}` : "no lease"}
        </span>
        <span className="flex items-center gap-1 text-fg-subtle" title="Last heartbeat received by the node">
          <HeartPulse className="size-3.5" />
          {d.lastHeartbeatAt ? ago(d.lastHeartbeatAt, now).replace(" ago", "") : "—"}
        </span>
      </div>
    </Shell>
  );
}

export const EndpointNode = memo(EndpointNodeImpl);
