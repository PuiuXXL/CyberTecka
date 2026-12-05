// Muchie cu "pulsuri": un punct etichetat care parcurge legatura in directia
// reala a mesajului. Culoarea spune ce fel de mesaj este (`components/tone.ts`).

import { BaseEdge, EdgeLabelRenderer, getBezierPath, type Edge, type EdgeProps } from "@xyflow/react";
import { memo, useLayoutEffect, useRef } from "react";
import { useShallow } from "zustand/react/shallow";
import { TONE } from "@/components/tone";
import type { Pulse } from "@/domain/types";
import { cn } from "@/lib/utils";
import { PULSE_MS, useConsole } from "@/store/console";
import type { LinkData } from "../layout";

function PulseDot({ path, pulse, reverse, dur }: { path: string; pulse: Pulse; reverse: boolean; dur: number }) {
  const motionRef = useRef<SVGAnimateMotionElement>(null);
  const fadeRef = useRef<SVGAnimateElement>(null);
  // Elementele SMIL inserate dinamic pornesc numai explicit.
  useLayoutEffect(() => {
    motionRef.current?.beginElement();
    fadeRef.current?.beginElement();
  }, []);
  const color = TONE[pulse.tone].hex;
  return (
    <g opacity={0}>
      <animate ref={fadeRef} attributeName="opacity" values="0;1;1;0" keyTimes="0;0.1;0.85;1" dur={`${dur}ms`} begin="indefinite" fill="freeze" />
      <circle r={11} fill={color} opacity={0.18} />
      <circle r={5} fill={color} />
      {pulse.label && (
        <g transform="translate(0,-16)">
          <rect x={-pulse.label.length * 3.6 - 7} y={-11} width={pulse.label.length * 7.2 + 14} height={20} rx={10} fill={color} />
          <text textAnchor="middle" y={3.5} fontSize={11.5} fontWeight={700} fill="#fff" fontFamily="var(--font-mono)">
            {pulse.label}
          </text>
        </g>
      )}
      <animateMotion
        ref={motionRef}
        dur={`${dur}ms`}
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
  const pulses = useConsole(useShallow((s) => s.pulses.filter((p) => (p.from === a && p.to === b) || (p.from === b && p.to === a))));
  const speed = useConsole((s) => s.speed);
  const focused = useConsole((s) => !!data?.deviceId && ((s.selection?.type === "device" && s.selection.id === data.deviceId) || s.current?.deviceId === data.deviceId));
  const status = data?.status ?? "idle";
  const kind = data?.kind ?? "infra";
  const accent = pulses.length > 0 ? TONE[pulses[pulses.length - 1].tone].hex : undefined;

  let stroke = "rgb(15 23 42 / 0.22)";
  let dash: string | undefined;
  let width = 1.75;
  if (kind === "session") {
    if (status === "active") {
      stroke = focused ? "rgb(109 40 217 / 0.95)" : "rgb(109 40 217 / 0.45)";
      width = focused ? 3.5 : 2.25;
    } else {
      stroke = "rgb(100 116 139 / 0.5)";
      dash = "4 6";
    }
  } else if (kind === "access") {
    stroke = data?.granted ? "rgb(21 128 61 / 0.8)" : "rgb(220 38 38 / 0.8)";
    dash = "3 5";
    width = 2.25;
  } else if (status === "down") {
    stroke = "rgb(100 116 139 / 0.35)";
    dash = "4 6";
  }

  return (
    <>
      <BaseEdge
        id={id}
        path={path}
        interactionWidth={kind === "session" ? 28 : 0}
        style={{ stroke, strokeWidth: width, strokeDasharray: dash, transition: "stroke 400ms ease, stroke-width 300ms ease" }}
      />
      {accent && <path d={path} fill="none" stroke={accent} strokeOpacity={0.25} strokeWidth={8} style={{ filter: "blur(3px)" }} />}
      {pulses.map((p) => (
        <PulseDot key={p.id} path={path} pulse={p} reverse={p.from !== a} dur={PULSE_MS / Math.min(1, speed)} />
      ))}
      {kind === "access" && data?.label && (
        <EdgeLabelRenderer>
          <div
            className={cn(
              "nodrag nopan pointer-events-none absolute rounded-full border-2 bg-surface px-2.5 py-0.5 font-mono text-xs font-bold",
              data.granted ? "border-trusted/60 text-trusted" : "border-quarantined/60 text-quarantined",
            )}
            style={{ transform: `translate(-50%, -50%) translate(${labelX}px, ${labelY}px)` }}
          >
            {data.label}
          </div>
        </EdgeLabelRenderer>
      )}
    </>
  );
}

export const LinkEdge = memo(LinkEdgeImpl);
