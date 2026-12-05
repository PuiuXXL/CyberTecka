// Muchie cu "pulsuri": un punct care parcurge legatura in directia reala a
// mesajului. Liniile sunt fildes, subtiri; culoarea apare numai pe drumul
// catre carantina si pe pulsuri (`components/tone.ts`).

import { BaseEdge, EdgeLabelRenderer, getBezierPath, getStraightPath, type Edge, type EdgeProps } from "@xyflow/react";
import { memo, useLayoutEffect, useRef } from "react";
import { useShallow } from "zustand/react/shallow";
import { TONE } from "@/components/tone";
import type { Pulse } from "@/domain/types";
import { PULSE_MS, useConsole } from "@/store/console";
import type { LinkData } from "../layout";

const INK = "236 233 226";

/**
 * Drumul probei de acces, ortogonal, cu colturi rotunjite: iese pe stanga
 * endpoint-ului, coboara pe langa coloana agentilor pana la culoarul de sub
 * zone, merge orizontal si urca in resursa. Nu trece peste niciun card.
 */
function lanePath(sx: number, sy: number, tx: number, ty: number, laneY: number): [string, number, number] {
  const gx = sx - 26;
  const r = 12;
  const path = [
    `M ${sx} ${sy}`,
    `L ${gx + r} ${sy}`,
    `Q ${gx} ${sy} ${gx} ${sy + r}`,
    `L ${gx} ${laneY - r}`,
    `Q ${gx} ${laneY} ${gx + r} ${laneY}`,
    `L ${tx - r} ${laneY}`,
    `Q ${tx} ${laneY} ${tx} ${laneY - r}`,
    `L ${tx} ${ty}`,
  ].join(" ");
  return [path, (gx + tx) / 2, laneY];
}
const ink = (alpha: number) => `rgb(${INK} / ${alpha})`;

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
      <circle r={8} fill={color} opacity={0.16} />
      <circle r={3.5} fill={color} />
      {pulse.label && (
        <g transform="translate(0,-15)">
          <rect x={-pulse.label.length * 3.3 - 7} y={-10} width={pulse.label.length * 6.6 + 14} height={18} rx={9} fill={color} />
          <text textAnchor="middle" y={3.5} fontSize={10.5} fontWeight={600} fill="#0b0b0a" style={{ fontFamily: "var(--font-mono)" }}>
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
  const kind = data?.kind ?? "infra";
  const [path, labelX, labelY] =
    kind === "failover"
      ? getStraightPath({ sourceX, sourceY, targetX, targetY })
      : kind === "access" && data?.laneY !== undefined
        ? lanePath(sourceX, sourceY, targetX, targetY, data.laneY)
        : getBezierPath({ sourceX, sourceY, targetX, targetY, sourcePosition, targetPosition, curvature: 0.4 });
  const a = data?.a ?? "";
  const b = data?.b ?? "";
  const pulses = useConsole(useShallow((s) => s.pulses.filter((p) => (p.from === a && p.to === b) || (p.from === b && p.to === a))));
  const speed = useConsole((s) => s.speed);
  const focused = useConsole((s) => !!data?.deviceId && ((s.selection?.type === "device" && s.selection.id === data.deviceId) || s.current?.deviceId === data.deviceId));
  const status = data?.status ?? "idle";
  const accent = pulses.length > 0 ? TONE[pulses[pulses.length - 1].tone].hex : undefined;

  let stroke = ink(0.16);
  let dash: string | undefined;
  let width = 1.25;
  let flowing = false;
  if (kind === "session") {
    if (status === "connecting") {
      // Cerere sau handshake in curs: linie punctata care curge spre nod.
      stroke = ink(focused ? 0.75 : 0.5);
      dash = "4 6";
      width = 1.5;
      flowing = true;
    } else if (status !== "active") {
      stroke = ink(0.2);
      dash = "2 5";
    } else if (focused) {
      stroke = ink(0.95);
      width = 1.75;
    } else stroke = ink(data?.muted ? 0.18 : 0.42);
  } else if (kind === "quarantine") {
    stroke = TONE[data?.tone ?? "quarantined"].hex;
    dash = "5 5";
    width = 1.5;
    flowing = true;
  } else if (kind === "access") {
    stroke = data?.granted ? TONE.trusted.hex : TONE.quarantined.hex;
    dash = "5 5";
    width = 1.5;
    flowing = true;
  } else if (kind === "failover") {
    stroke = ink(status === "down" ? 0.12 : 0.26);
    dash = "3 4";
  } else if (status === "down") {
    stroke = ink(0.14);
    dash = "2 5";
  }

  return (
    <>
      <BaseEdge
        id={id}
        path={path}
        className={flowing ? "edge-flow" : undefined}
        interactionWidth={kind === "session" ? 24 : 0}
        style={{ stroke, strokeWidth: width, strokeDasharray: dash, strokeLinecap: "round", transition: "stroke 400ms ease, stroke-width 300ms ease" }}
      />
      {accent && <path d={path} fill="none" stroke={accent} strokeOpacity={0.5} strokeWidth={1.5} />}
      {pulses.map((p) => (
        <PulseDot key={p.id} path={path} pulse={p} reverse={p.from !== a} dur={PULSE_MS / Math.min(1, speed)} />
      ))}
      {kind === "access" && data?.label && (
        <EdgeLabelRenderer>
          <div
            className="nodrag nopan pointer-events-none absolute rounded-full border bg-canvas px-2.5 py-[3px] text-[11px] leading-none font-medium"
            style={{
              transform: `translate(-50%, -50%) translate(${labelX}px, ${labelY}px)`,
              color: data.granted ? TONE.trusted.hex : TONE.quarantined.hex,
              borderColor: data.granted ? TONE.trusted.hex : TONE.quarantined.hex,
            }}
          >
            Protected resource · {data.label}
          </div>
        </EdgeLabelRenderer>
      )}
      {kind === "failover" && (
        <EdgeLabelRenderer>
          <div
            className="nodrag nopan pointer-events-none absolute rounded-full border border-line-strong bg-canvas px-2.5 py-[3px] text-[11px] leading-none text-fg-subtle"
            style={{ transform: `translate(-50%, -50%) translate(${labelX}px, ${labelY}px)` }}
          >
            Failover
          </div>
        </EdgeLabelRenderer>
      )}
    </>
  );
}

export const LinkEdge = memo(LinkEdgeImpl);
