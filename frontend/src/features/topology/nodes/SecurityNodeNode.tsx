import { Handle, Position, type Node, type NodeProps } from "@xyflow/react";
import { ShieldCheck, ShieldOff } from "lucide-react";
import { memo } from "react";
import { Mono, Pill } from "@/components/status";
import { plural } from "@/lib/format";
import { cn } from "@/lib/utils";
import { useConsole } from "@/store/console";
import { SIZE, type TopologyNodeData } from "../layout";
import { Shell, useFocus } from "./shell";

function SecurityNodeNodeImpl({ data }: NodeProps<Node<TopologyNodeData>>) {
  const node = useConsole((s) => s.snapshot?.nodes.find((n) => n.id === data.id));
  const sessions = useConsole((s) => s.snapshot?.devices.filter((d) => d.nodeId === data.id && d.session.online).length ?? 0);
  const focus = useFocus("node", data.id);
  if (!node) return null;
  const up = node.status === "online";
  const Icon = up ? ShieldCheck : ShieldOff;

  return (
    <Shell width={SIZE.node.w} tone={up ? "crypto" : "offline"} {...focus} dashed={!up} dimmed={!up && !focus.selected}>
      <Handle type="target" position={Position.Left} />
      <Handle type="source" position={Position.Right} />
      <div className="flex items-start justify-between gap-2">
        <div className="flex items-center gap-3">
          <div className={cn("grid size-10 place-items-center rounded-xl", up ? "bg-crypto text-white" : "bg-surface-3 text-fg-subtle")}>
            <Icon className="size-5" strokeWidth={1.9} />
          </div>
          <div className="leading-tight">
            <div className="text-[19px] font-bold tracking-tight whitespace-nowrap">{node.id}</div>
            <div className="text-xs text-fg-subtle">Security Node</div>
          </div>
        </div>
        <Pill tone={up ? "trusted" : "offline"}>{up ? "Online" : "Down"}</Pill>
      </div>
      <div className="mt-3 flex items-center justify-between border-t border-line pt-2.5 text-[13px] tabular">
        <span className={cn("whitespace-nowrap", up ? "font-semibold text-fg-muted" : "text-fg-subtle")}>
          {up ? (sessions ? `owns ${plural(sessions, "session")}` : "standby") : "leases expire in 15 s"}
        </span>
        {node.address && <Mono className="text-fg-subtle">{node.address}</Mono>}
      </div>
    </Shell>
  );
}

export const SecurityNodeNode = memo(SecurityNodeNodeImpl);
