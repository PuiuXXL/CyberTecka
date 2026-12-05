import { Handle, Position, type Node, type NodeProps } from "@xyflow/react";
import { HeartPulse, Laptop, Lock, LockKeyhole, Unplug } from "lucide-react";
import { motion } from "motion/react";
import { memo } from "react";
import { Mono, StatePill } from "@/components/status";
import { TONE } from "@/components/tone";
import { deviceTone } from "@/domain/policy";
import type { EndpointDevice } from "@/domain/types";
import { ago, shortId } from "@/lib/format";
import { useNow } from "@/lib/useNow";
import { cn } from "@/lib/utils";
import { useConsole, useDevice } from "@/store/console";
import { SIZE, type TopologyNodeData } from "../layout";

function SessionLabel({ d }: { d: EndpointDevice }) {
  const s = d.session;
  if (d.connectivity === "reconnecting" && s.phase === "none")
    return (
      <span className="flex items-center gap-1 text-fg-subtle">
        <Unplug className="size-3" /> Reconnecting
      </span>
    );
  if (s.phase === "none")
    return (
      <span className="flex items-center gap-1 text-fg-subtle">
        <Unplug className="size-3" /> No session
      </span>
    );
  if (s.phase === "mtls" || s.phase === "handshake")
    return (
      <span className="flex items-center gap-1 text-crypto">
        <LockKeyhole className="size-3 animate-soft-blink" /> {s.phase === "mtls" ? "mTLS" : `Handshake ${s.step}/6`}
      </span>
    );
  if (s.phase === "rekeying")
    return (
      <span className="flex items-center gap-1 text-crypto">
        <LockKeyhole className="size-3 animate-soft-blink" /> Rekey {s.step ?? 0}/6
      </span>
    );
  return (
    <span className="flex items-center gap-1 text-fg-muted">
      <Lock className="size-3 text-crypto" /> Epoch {s.epoch}
    </span>
  );
}

function EndpointNodeImpl({ data }: NodeProps<Node<TopologyNodeData>>) {
  const d = useDevice(data.id);
  const selected = useConsole((s) => s.selectedId === data.id);
  const now = useNow(1_000);
  if (!d) return null;
  const tone = deviceTone(d);
  const alert = tone === "quarantined" || tone === "suspicious" || tone === "recovering";
  const restore = d.restore && d.restore.status !== "verified" ? d.restore : undefined;

  return (
    <div
      style={{ width: SIZE.endpoint.w }}
      className={cn(
        "relative rounded-xl border bg-surface px-3.5 pt-3 pb-2.5 shadow-[0_1px_0_rgb(255_255_255/0.03)_inset,0_12px_32px_-12px_rgb(0_0_0/0.8)] transition-[border-color,opacity] duration-500",
        alert ? TONE[tone].border : "border-line-strong",
        selected && "border-white/30",
        d.connectivity === "offline" && "opacity-55",
      )}
    >
      <Handle type="source" position={Position.Right} />
      <Handle id="access" type="source" position={Position.Right} style={{ top: "80%" }} />
      {/* Un singur inel la schimbarea starii, apoi nimic. */}
      <motion.span
        key={`${d.state}-${d.connectivity}`}
        initial={{ opacity: 0.7, scale: 1 }}
        animate={{ opacity: 0, scale: 1.05 }}
        transition={{ duration: 1.1, ease: "easeOut" }}
        className={cn("pointer-events-none absolute -inset-px rounded-xl border", TONE[tone].border)}
      />
      <div className="flex items-start justify-between gap-2">
        <div className="flex min-w-0 items-center gap-2.5">
          <div className="grid size-8 shrink-0 place-items-center rounded-lg border border-line bg-white/[0.03] text-fg-muted">
            <Laptop className="size-4" strokeWidth={1.75} />
          </div>
          <div className="min-w-0 leading-tight">
            <div className="text-[13.5px] font-semibold tracking-tight text-fg">{d.name}</div>
            <Mono className="text-fg-subtle">{shortId(d.id)}</Mono>
          </div>
        </div>
        <StatePill device={d} />
      </div>
      <div className="mt-3 flex items-center justify-between border-t border-line pt-2 text-2xs tabular">
        <SessionLabel d={d} />
        <span className="text-fg-subtle">{d.nodeId ?? "—"}</span>
        <span className="flex items-center gap-1 text-fg-subtle">
          <HeartPulse className="size-3" />
          {d.lastHeartbeatAt ? ago(d.lastHeartbeatAt, now).replace(" ago", "") : "—"}
        </span>
      </div>
      {restore && (
        <div className="absolute inset-x-3.5 bottom-0 h-0.5 overflow-hidden rounded-full bg-white/[0.06]">
          <motion.div
            className={cn("h-full", restore.status === "interrupted" ? "bg-quarantined" : "bg-recovering")}
            animate={{ width: `${(restore.filesDone / Math.max(1, restore.filesTotal)) * 100}%` }}
            transition={{ duration: 0.5, ease: "easeOut" }}
          />
        </div>
      )}
    </div>
  );
}

export const EndpointNode = memo(EndpointNodeImpl);
