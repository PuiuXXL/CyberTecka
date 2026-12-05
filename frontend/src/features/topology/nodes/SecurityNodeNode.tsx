import { Handle, Position, type Node, type NodeProps } from "@xyflow/react";
import { Server, ServerOff } from "lucide-react";
import { memo } from "react";
import { Mono, Pill } from "@/components/status";
import { plural } from "@/lib/format";
import { useNow } from "@/lib/useNow";
import { cn } from "@/lib/utils";
import { useConsole } from "@/store/console";
import { SIZE, type TopologyNodeData } from "../layout";

function Countdown({ until, total }: { until: number; total: number }) {
  const now = useNow(200);
  const left = Math.max(0, until - now);
  const r = 7;
  const c = 2 * Math.PI * r;
  return (
    <span className="flex items-center gap-1.5 text-fg-muted">
      <svg viewBox="0 0 18 18" className="size-3.5 -rotate-90">
        <circle cx="9" cy="9" r={r} fill="none" stroke="rgb(255 255 255 / 0.1)" strokeWidth="2" />
        <circle
          cx="9"
          cy="9"
          r={r}
          fill="none"
          stroke="#e7e9ec"
          strokeWidth="2"
          strokeDasharray={c}
          strokeDashoffset={c * (1 - left / total)}
          strokeLinecap="round"
        />
      </svg>
      Lease takeover in {Math.ceil(left / 1000)}s
    </span>
  );
}

function SecurityNodeNodeImpl({ data }: NodeProps<Node<TopologyNodeData>>) {
  const node = useConsole((s) => s.snapshot?.nodes.find((n) => n.id === data.id));
  const sessions = useConsole(
    (s) => s.snapshot?.devices.filter((d) => d.nodeId === data.id && d.session.phase !== "none").length ?? 0,
  );
  const failover = useConsole((s) => s.snapshot?.failover);
  if (!node) return null;
  const up = node.status === "online";
  const waiting = failover?.status === "waiting" && failover.to === node.id;
  const Icon = up ? Server : ServerOff;

  return (
    <div
      style={{ width: SIZE.node.w }}
      className={cn(
        "relative rounded-xl border bg-surface px-3.5 pt-3 pb-2.5 shadow-[0_1px_0_rgb(255_255_255/0.03)_inset,0_12px_32px_-12px_rgb(0_0_0/0.8)] transition-[border-color,opacity] duration-500",
        up ? "border-line-strong" : "border-dashed border-white/15 opacity-60",
      )}
    >
      <Handle type="target" position={Position.Left} />
      <Handle type="source" position={Position.Right} />
      <div className="flex items-start justify-between gap-2">
        <div className="flex items-center gap-2.5">
          <div
            className={cn(
              "grid size-8 place-items-center rounded-lg border border-line",
              up ? "bg-crypto/10 text-crypto" : "bg-white/[0.03] text-fg-subtle",
            )}
          >
            <Icon className="size-4" strokeWidth={1.75} />
          </div>
          <div className="leading-tight">
            <div className="text-[13.5px] font-semibold tracking-tight">{node.id}</div>
            <div className="text-2xs text-fg-subtle">Security Node</div>
          </div>
        </div>
        <Pill tone={up ? "trusted" : "offline"}>{up ? "Online" : "Offline"}</Pill>
      </div>
      <div className="mt-3 flex items-center justify-between border-t border-line pt-2 text-2xs tabular">
        {waiting && failover ? (
          <Countdown until={failover.leaseExpiresAt} total={failover.leaseExpiresAt - failover.startedAt} />
        ) : (
          <span className={up ? "text-fg-muted" : "text-fg-subtle"}>
            {up ? (sessions ? plural(sessions, "session") : "Standby") : "Leases expiring"}
          </span>
        )}
        {node.address && <Mono className="text-2xs text-fg-subtle">{node.address}</Mono>}
      </div>
    </div>
  );
}

export const SecurityNodeNode = memo(SecurityNodeNodeImpl);
