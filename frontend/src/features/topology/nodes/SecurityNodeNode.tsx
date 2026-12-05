import { Handle, Position, type Node, type NodeProps } from "@xyflow/react";
import { Server } from "lucide-react";
import { memo } from "react";
import { Dot } from "@/components/status";
import { plural } from "@/lib/format";
import { useConsole } from "@/store/console";
import type { TopologyNodeData } from "../layout";
import { Card, Sep, useFocus } from "./shell";

/** `node-a` -> `Security Node A`; orice alt identificator ramane neschimbat. */
export const nodeTitle = (id: string) => {
  const m = /^node-(\w+)$/.exec(id);
  return m ? `Security Node ${m[1].toUpperCase()}` : id;
};

function SecurityNodeNodeImpl({ data }: NodeProps<Node<TopologyNodeData>>) {
  const node = useConsole((s) => s.snapshot?.nodes.find((n) => n.id === data.id));
  const sessions = useConsole((s) => s.snapshot?.devices.filter((d) => d.nodeId === data.id && d.session.online).length ?? 0);
  const focus = useFocus("node", data.id);
  if (!node) return null;
  const up = node.status === "online";
  const active = up && sessions > 0;

  return (
    <>
      <Handle type="target" position={Position.Left} />
      <Handle type="source" position={Position.Right} />
      <Handle id="up" type="target" position={Position.Top} />
      <Handle id="down" type="source" position={Position.Bottom} />
      <Card icon={<Server />} title={nodeTitle(node.id)} {...focus} dashed={!up} dimmed={!up && !focus.selected}>
        <Dot tone={active ? "trusted" : "offline"} />
        <span className={active ? "text-trusted" : undefined}>{!up ? "Down" : active ? "Active" : "Standby"}</span>
        {active && (
          <>
            <Sep />
            <span className="tabular">{plural(sessions, "session")}</span>
          </>
        )}
      </Card>
    </>
  );
}

export const SecurityNodeNode = memo(SecurityNodeNodeImpl);
