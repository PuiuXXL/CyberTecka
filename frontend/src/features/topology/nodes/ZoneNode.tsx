// Conturul unei zone: ce apartine stratului CyberTecka si ce este serviciu
// al laboratorului. Decor pur, fara interactiune.

import type { Node, NodeProps } from "@xyflow/react";
import { Layers, ShieldCheck } from "lucide-react";
import { memo } from "react";
import type { ZoneData } from "../layout";

const ZONES = {
  overlay: { icon: ShieldCheck, title: "CyberTecka", subtitle: "Security verification layer", strong: true },
  services: { icon: Layers, title: "Lab services", subtitle: "Shared state and the protected resource", strong: false },
};

function ZoneNodeImpl({ data }: NodeProps<Node<ZoneData>>) {
  const z = ZONES[data.kind];
  return (
    <div
      style={{ width: data.width, height: data.height }}
      className={`rounded-[20px] border border-dashed px-[18px] pt-[18px] ${z.strong ? "border-fg/30" : "border-line-strong"}`}
    >
      <div className="flex items-center gap-3">
        <z.icon className={`size-[22px] ${z.strong ? "text-fg" : "text-fg-subtle"}`} strokeWidth={1.5} />
        <div className="leading-tight">
          <div className="text-[15px] font-semibold tracking-[-0.01em] text-fg">{z.title}</div>
          <div className="mt-0.5 text-xs text-fg-subtle">{z.subtitle}</div>
        </div>
      </div>
    </div>
  );
}

export const ZoneNode = memo(ZoneNodeImpl);
