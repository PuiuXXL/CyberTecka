// Vederea permanenta: cine vorbeste cu cine, in ce stare, prin ce canal.
// Ramane vizibila in timpul oricarei operatii; inspectorul din dreapta
// explica elementul selectat.

import { Background, BackgroundVariant, ReactFlow, ReactFlowProvider, useReactFlow, type EdgeTypes, type NodeTypes } from "@xyflow/react";
import { useEffect, useMemo, useRef } from "react";
import { useShallow } from "zustand/react/shallow";
import { RESOURCE_ID, STORE_ID } from "@/domain/types";
import { useNow } from "@/lib/useNow";
import { useConsole } from "@/store/console";
import { LinkEdge } from "./edges/LinkEdge";
import { buildEdges, buildNodes, type LinkData } from "./layout";
import { Legend } from "./Legend";
import { EndpointNode } from "./nodes/EndpointNode";
import { ResourceNode, StoreNode } from "./nodes/InfraNodes";
import { SecurityNodeNode } from "./nodes/SecurityNodeNode";

const nodeTypes: NodeTypes = { endpoint: EndpointNode, securityNode: SecurityNodeNode, store: StoreNode, resource: ResourceNode };
const edgeTypes: EdgeTypes = { link: LinkEdge };
const FIT = { padding: { top: 0.1, bottom: 0.06, left: 0.04, right: 0.04 }, maxZoom: 1.25 };
const NONE: string[] = [];

function Canvas() {
  const deviceIds = useConsole(useShallow((s) => s.snapshot?.devices.map((d) => d.id) ?? NONE));
  const nodeIds = useConsole(useShallow((s) => s.snapshot?.nodes.map((n) => n.id) ?? NONE));
  const snapshot = useConsole((s) => s.snapshot);
  const access = useConsole((s) => s.access);
  const select = useConsole((s) => s.select);
  const now = useNow(2_000);
  const flow = useReactFlow();
  const box = useRef<HTMLDivElement>(null);

  const key = `${deviceIds.join(",")}|${nodeIds.join(",")}`;
  const nodes = useMemo(() => buildNodes(deviceIds, nodeIds), [key]);
  const edges = useMemo(() => (snapshot ? buildEdges(snapshot, access, now) : []), [snapshot, access, now]);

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
        onNodeClick={(_, n) => {
          if (n.type === "endpoint") select({ type: "device", id: n.id });
          else if (n.type === "securityNode") select({ type: "node", id: n.id });
          else if (n.id === STORE_ID) select({ type: "store" });
          else if (n.id === RESOURCE_ID) select({ type: "resource" });
        }}
        onEdgeClick={(_, e) => {
          const d = e.data as LinkData | undefined;
          if (d?.kind === "session" && d.deviceId) select({ type: "device", id: d.deviceId }, "channel");
        }}
        onPaneClick={() => select(null)}
      >
        <Background variant={BackgroundVariant.Dots} gap={26} size={1.4} color="rgb(15 23 42 / 0.1)" />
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
