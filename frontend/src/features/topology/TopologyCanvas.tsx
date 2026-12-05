// Vederea principala: cine vorbeste cu cine, in ce stare, prin ce canal.

import {
  Background,
  BackgroundVariant,
  ReactFlow,
  ReactFlowProvider,
  useReactFlow,
  type EdgeTypes,
  type NodeTypes,
} from "@xyflow/react";
import { useEffect, useMemo, useRef } from "react";
import { useShallow } from "zustand/react/shallow";
import { useConsole } from "@/store/console";
import { LinkEdge } from "./edges/LinkEdge";
import { buildEdges, buildNodes } from "./layout";
import { Legend } from "./Legend";
import { EndpointNode } from "./nodes/EndpointNode";
import { ResourceNode, StoreNode } from "./nodes/InfraNodes";
import { SecurityNodeNode } from "./nodes/SecurityNodeNode";

const nodeTypes: NodeTypes = {
  endpoint: EndpointNode,
  securityNode: SecurityNodeNode,
  store: StoreNode,
  resource: ResourceNode,
};
const edgeTypes: EdgeTypes = { link: LinkEdge };
const FIT = { padding: { top: 0.08, bottom: 0.08, left: 0.06, right: 0.06 }, maxZoom: 1.15 };

function Canvas() {
  const deviceIds = useConsole(useShallow((s) => s.snapshot?.devices.map((d) => d.id) ?? []));
  const nodeIds = useConsole(useShallow((s) => s.snapshot?.nodes.map((n) => n.id) ?? []));
  const snapshot = useConsole((s) => s.snapshot);
  const access = useConsole((s) => s.access);
  const select = useConsole((s) => s.select);
  const flow = useReactFlow();
  const box = useRef<HTMLDivElement>(null);

  const key = `${deviceIds.join(",")}|${nodeIds.join(",")}`;
  const nodes = useMemo(() => buildNodes(deviceIds, nodeIds), [key]);
  const edges = useMemo(() => (snapshot ? buildEdges(snapshot, access) : []), [snapshot, access]);

  // Re-incadreaza la redimensionare si cand se schimba componenta topologiei.
  useEffect(() => {
    const el = box.current;
    if (!el) return;
    const fit = () => void flow.fitView(FIT);
    const ro = new ResizeObserver(() => requestAnimationFrame(fit));
    ro.observe(el);
    fit();
    return () => ro.disconnect();
  }, [flow, key]);

  return (
    <div ref={box} className="absolute inset-0">
      <ReactFlow
        nodes={nodes}
        edges={edges}
        nodeTypes={nodeTypes}
        edgeTypes={edgeTypes}
        fitView
        fitViewOptions={FIT}
        nodesDraggable={false}
        nodesConnectable={false}
        elementsSelectable={false}
        panOnDrag={false}
        panOnScroll={false}
        zoomOnScroll={false}
        zoomOnPinch={false}
        zoomOnDoubleClick={false}
        preventScrolling={false}
        onNodeClick={(_, n) => n.type === "endpoint" && select(n.id)}
        onPaneClick={() => select(null)}
        proOptions={{ hideAttribution: true }}
      >
        <Background variant={BackgroundVariant.Dots} gap={22} size={1} color="rgb(255 255 255 / 0.05)" />
      </ReactFlow>
      <Legend />
    </div>
  );
}

export function TopologyCanvas() {
  return (
    <ReactFlowProvider>
      <Canvas />
    </ReactFlowProvider>
  );
}
