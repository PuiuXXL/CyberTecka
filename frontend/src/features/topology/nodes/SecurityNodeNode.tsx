import { Handle, Position, type Node, type NodeProps } from "@xyflow/react";
import { Server } from "lucide-react";
import { memo } from "react";
import { useShallow } from "zustand/react/shallow";
import { Dot } from "@/components/status";
import { isAccessBlocked } from "@/domain/policy";
import type { EndpointDevice } from "@/domain/types";
import { plural } from "@/lib/format";
import { useConsole } from "@/store/console";
import type { TopologyNodeData } from "../layout";
import { Card, Sep, useFocus } from "./shell";

/** `node-a` -> `Security Node A`; orice alt identificator ramane neschimbat. */
export const nodeTitle = (id: string) => {
  const m = /^node-(\w+)$/.exec(id);
  return m ? `Security Node ${m[1].toUpperCase()}` : id;
};

const NONE: EndpointDevice[] = [];

function SecurityNodeNodeImpl({ data }: NodeProps<Node<TopologyNodeData>>) {
  const node = useConsole((s) => s.snapshot?.nodes.find((n) => n.id === data.id));
  // Se numara doar sesiunile desenate pe harta. Un endpoint blocat isi pastreaza canalul de
  // administrare cu nodul, dar apare legat numai de „Access blocked”; il numim in tooltip.
  const open = useConsole(useShallow((s) => s.snapshot?.devices.filter((d) => d.nodeId === data.id && d.session.online) ?? NONE));
  const focus = useFocus("node", data.id);
  if (!node) return null;
  const up = node.status === "online";
  const sessions = open.filter((d) => !isAccessBlocked(d.state)).length;
  const held = open.filter((d) => isAccessBlocked(d.state)).map((d) => d.name);
  const active = up && sessions > 0;
  const note = up && held.length > 0
    ? `${held.join(", ")} also keep${held.length === 1 ? "s" : ""} a management channel with this node; access is blocked, so it is not counted or drawn.`
    : undefined;

  return (
    <>
      <Handle type="target" position={Position.Left} />
      <Handle type="source" position={Position.Right} />
      <Handle id="up" type="target" position={Position.Top} />
      <Handle id="down" type="source" position={Position.Bottom} />
      <Card icon={<Server />} title={nodeTitle(node.id)} {...focus} dashed={!up} dimmed={!up && !focus.selected}>
        <Dot tone={active ? "trusted" : "offline"} />
        <span className={active ? "text-trusted" : undefined} title={note}>{!up ? "Down" : active ? "Active" : "Standby"}</span>
        {active && (
          <>
            <Sep />
            <span className="tabular" title={note}>{plural(sessions, "session")}</span>
          </>
        )}
      </Card>
    </>
  );
}

export const SecurityNodeNode = memo(SecurityNodeNodeImpl);
