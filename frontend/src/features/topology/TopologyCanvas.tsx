// Vederea permanenta: cine vorbeste cu cine, in ce stare, prin ce canal.
// Ramane vizibila in timpul oricarei operatii; panoul lateral explica
// elementul selectat.

import { ReactFlow, ReactFlowProvider, useReactFlow, type EdgeTypes, type NodeTypes } from "@xyflow/react";
import { useEffect, useMemo, useRef } from "react";
import { useShallow } from "zustand/react/shallow";
import { findAttempt } from "@/domain/connection";
import { RESOURCE_ID, STORE_ID } from "@/domain/types";
import { useNow } from "@/lib/useNow";
import { useConsole } from "@/store/console";
import { LinkEdge } from "./edges/LinkEdge";
import { buildEdges, buildNodes, type LinkData } from "./layout";
import { EndpointNode } from "./nodes/EndpointNode";
import { QuarantineNode, ResourceNode, StoreNode } from "./nodes/InfraNodes";
import { SecurityNodeNode } from "./nodes/SecurityNodeNode";
import { ZoneNode } from "./nodes/ZoneNode";

const nodeTypes: NodeTypes = {
  endpoint: EndpointNode,
  securityNode: SecurityNodeNode,
  store: StoreNode,
  resource: ResourceNode,
  quarantine: QuarantineNode,
  zone: ZoneNode,
};
const edgeTypes: EdgeTypes = { link: LinkEdge };
const FIT = { padding: { x: "72px", top: "40px", bottom: "64px" }, maxZoom: 1.4 } as const;
const NONE: string[] = [];

function Canvas() {
  const deviceIds = useConsole(useShallow((s) => s.snapshot?.devices.map((d) => d.id) ?? NONE));
  const nodeIds = useConsole(useShallow((s) => s.snapshot?.nodes.map((n) => n.id) ?? NONE));
  const snapshot = useConsole((s) => s.snapshot);
  const flows = useConsole((s) => s.flows);
  const connections = useConsole((s) => s.connections);
  const connectRequests = useConsole((s) => s.connectRequests);
  const access = useConsole((s) => s.access);
  const now = useNow(1_000);
  const select = useConsole((s) => s.select);
  const flow = useReactFlow();
  const box = useRef<HTMLDivElement>(null);

  const key = `${deviceIds.join(",")}|${nodeIds.join(",")}`;
  const nodes = useMemo(() => buildNodes(deviceIds, nodeIds), [key]);
  const edges = useMemo(() => {
    if (!snapshot) return [];
    // Nodul fiecarei redari vine din incercarea observata, nu din starea curenta.
    const withNode = Object.fromEntries(
      Object.entries(flows).map(([id, f]) => [id, { ...f, node: findAttempt(connections, id, f.attempt)?.node }]),
    );
    return buildEdges(snapshot, { flows: withNode, connectRequests, access, now });
  }, [snapshot, flows, connections, connectRequests, access, now]);

  // Re-incadreaza la redimensionare (inclusiv cand se deschide panoul lateral)
  // si cand se schimba componenta topologiei.
  useEffect(() => {
    const el = box.current;
    if (!el) return;
    let first = true;
    const ro = new ResizeObserver(() => {
      const duration = first ? 0 : 320;
      first = false;
      requestAnimationFrame(() => void flow.fitView({ ...FIT, duration }));
    });
    ro.observe(el);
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
          if (n.type === "endpoint") {
            // Un endpoint fara sesiune se deschide direct pe conectare.
            const d = snapshot?.devices.find((x) => x.id === n.id);
            select({ type: "device", id: n.id }, d && !d.session.online ? "channel" : undefined);
          }
          else if (n.type === "securityNode") select({ type: "node", id: n.id });
          else if (n.id === STORE_ID) select({ type: "store" });
          else if (n.id === RESOURCE_ID) select({ type: "resource" });
        }}
        onEdgeClick={(_, e) => {
          const d = e.data as LinkData | undefined;
          if (d?.kind === "session" && d.deviceId) select({ type: "device", id: d.deviceId }, "channel");
        }}
        onPaneClick={() => select(null)}
      />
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
