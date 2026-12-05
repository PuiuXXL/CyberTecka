// Muchie cu "pulsuri": un punct care parcurge legatura cand trece un mesaj.
// Culoarea pulsului spune ce fel de mesaj este (vezi `components/tone.ts`).

import { BaseEdge, EdgeLabelRenderer, getBezierPath, type Edge, type EdgeProps } from "@xyflow/react";
import { memo, useLayoutEffect, useRef, useState } from "react";
import { useShallow } from "zustand/react/shallow";
import { TONE } from "@/components/tone";
import { cn } from "@/lib/utils";
import { PULSE_MS, useConsole, type Pulse } from "@/store/console";
import type { LinkData } from "../layout";

function PulseDot({ path, pulse, reverse }: { path: string; pulse: Pulse; reverse: boolean }) {
  const [visible, setVisible] = useState(pulse.delay === 0);
  const motionRef = useRef<SVGAnimateMotionElement>(null);
  const fadeRef = useRef<SVGAnimateElement>(null);

  useLayoutEffect(() => {
    if (!visible) {
      const t = setTimeout(() => setVisible(true), pulse.delay);
      return () => clearTimeout(t);
    }
    // Elementele SMIL inserate dinamic pornesc numai explicit.
    motionRef.current?.beginElement();
    fadeRef.current?.beginElement();
  }, [visible, pulse.delay]);

  if (!visible) return null;
  const color = TONE[pulse.tone].hex;
  return (
    <g opacity={0}>
      <animate
        ref={fadeRef}
        attributeName="opacity"
        values="0;1;1;0"
        keyTimes="0;0.12;0.82;1"
        dur={`${PULSE_MS}ms`}
        begin="indefinite"
        fill="freeze"
      />
      <circle r={7} fill={color} opacity={0.16} />
      <circle r={2.6} fill={color} />
      <animateMotion
        ref={motionRef}
        dur={`${PULSE_MS}ms`}
        begin="indefinite"
        fill="freeze"
        path={path}
        keyPoints={reverse ? "1;0" : "0;1"}
        keyTimes="0;1"
        calcMode="spline"
        keySplines="0.45 0 0.25 1"
      />
    </g>
  );
}

function LinkEdgeImpl({ id, sourceX, sourceY, targetX, targetY, sourcePosition, targetPosition, data }: EdgeProps<Edge<LinkData>>) {
  const [path, labelX, labelY] = getBezierPath({ sourceX, sourceY, targetX, targetY, sourcePosition, targetPosition, curvature: 0.35 });
  const a = data?.a ?? "";
  const b = data?.b ?? "";
  const pulses = useConsole(
    useShallow((s) => s.pulses.filter((p) => (p.from === a && p.to === b) || (p.from === b && p.to === a))),
  );
  const status = data?.status ?? "idle";
  const kind = data?.kind ?? "infra";
  const active = pulses.length > 0;
  const accent = active ? TONE[pulses[pulses.length - 1].tone].hex : undefined;

  let stroke = "rgb(255 255 255 / 0.12)";
  let dash: string | undefined;
  let width = 1.25;
  if (kind === "session") {
    if (status === "active") {
      stroke = "rgb(165 147 255 / 0.38)";
      width = 1.5;
    } else if (status === "handshake") {
      stroke = "rgb(165 147 255 / 0.75)";
      dash = "4 4";
      width = 1.5;
    } else {
      stroke = "rgb(123 130 139 / 0.35)";
      dash = "3 5";
    }
  } else if (kind === "access") {
    stroke = data?.granted ? "rgb(61 214 140 / 0.6)" : "rgb(242 85 90 / 0.65)";
    dash = "2 4";
  } else if (status === "down") {
    stroke = "rgb(123 130 139 / 0.22)";
    dash = "3 5";
  }

  return (
    <>
      <BaseEdge
        id={id}
        path={path}
        style={{
          stroke,
          strokeWidth: width,
          strokeDasharray: dash,
          transition: "stroke 400ms ease",
          animation: status === "handshake" && kind === "session" ? "dash-flow 0.8s linear infinite" : undefined,
        }}
      />
      {accent && (
        <path d={path} fill="none" stroke={accent} strokeOpacity={0.22} strokeWidth={4} style={{ filter: "blur(2px)" }} />
      )}
      {pulses.map((p) => (
        <PulseDot key={p.id} path={path} pulse={p} reverse={p.from !== a} />
      ))}
      {kind === "access" && (
        <EdgeLabelRenderer>
          <div
            className={cn(
              "nodrag nopan pointer-events-none absolute rounded-full border px-2 py-0.5 font-mono text-2xs font-medium",
              data?.granted ? "border-trusted/30 bg-surface text-trusted" : "border-quarantined/35 bg-surface text-quarantined",
            )}
            style={{ transform: `translate(-50%, -50%) translate(${labelX}px, ${labelY}px)` }}
          >
            {data?.granted ? "200 granted" : "403 denied"}
          </div>
        </EdgeLabelRenderer>
      )}
    </>
  );
}

export const LinkEdge = memo(LinkEdgeImpl);
