// Serviciile laboratorului (PostgreSQL, resursa protejata) si cardul de
// carantina. Carantina nu este un proces: arata cui ii refuza resursa accesul.

import { Handle, Position } from "@xyflow/react";
import { Database, FileLock, ShieldAlert } from "lucide-react";
import { memo } from "react";
import { useShallow } from "zustand/react/shallow";
import { Dot } from "@/components/status";
import { ago } from "@/lib/format";
import { useNow } from "@/lib/useNow";
import { useConsole } from "@/store/console";
import { isHeld } from "../layout";
import { isAccessOutdated, STATE_META } from "@/domain/policy";
import { TONE } from "@/components/tone";
import type { EndpointDevice, Tone } from "@/domain/types";
import { Card, Sep, useFocus } from "./shell";

export const StoreNode = memo(function StoreNode() {
  const database = useConsole((s) => s.snapshot?.database);
  const focus = useFocus("store");
  const down = database === "offline";
  return (
    <>
      <Handle type="target" position={Position.Left} />
      <Handle id="bottom" type="target" position={Position.Bottom} />
      <Card icon={<Database />} title="PostgreSQL" tone={down ? "quarantined" : undefined} {...focus}>
        <Dot tone={database === "online" ? "trusted" : down ? "quarantined" : "offline"} />
        <span>{database === "online" ? "Online" : down ? "Down" : "Not reported"}</span>
        <Sep />
        <span>shared state</span>
      </Card>
    </>
  );
});

export const ResourceNode = memo(function ResourceNode() {
  const focus = useFocus("resource");
  const now = useNow(2_000);
  // Ultima decizie care inca descrie dispozitivul: un „granted” dat inainte de carantina nu se mai arata.
  const last = useConsole((s) => {
    let best: { name: string; at: number; granted: boolean } | undefined;
    for (const d of s.snapshot?.devices ?? []) {
      const o = s.access[d.id];
      if (o && !isAccessOutdated(o, d.state) && (!best || o.at > best.at)) best = { name: d.name, at: o.at, granted: o.granted };
    }
    return best ? `${best.name}|${best.at}|${best.granted}` : "";
  });
  const [name, at, granted] = last.split("|");
  return (
    <>
      <Handle type="source" position={Position.Top} />
      <Handle id="in" type="target" position={Position.Bottom} />
      <Card icon={<FileLock />} title="Protected resource" {...focus}>
        {name ? (
          <>
            <span className={granted === "true" ? "text-trusted" : "text-quarantined"}>
              {name} {granted === "true" ? "granted" : "denied"}
            </span>
            <Sep />
            <span className="tabular">{ago(Number(at), now)}</span>
          </>
        ) : (
          <span className="font-mono">GET /protected</span>
        )}
      </Card>
    </>
  );
});

const NONE: EndpointDevice[] = [];

export const QuarantineNode = memo(function QuarantineNode() {
  const held = useConsole(useShallow((s) => s.snapshot?.devices.filter((d) => isHeld(d.state)) ?? NONE));
  const tone: Tone = held.some((device) => device.state === "quarantined") ? "quarantined"
    : held.some((device) => device.state === "recovering") ? "recovering" : held.length ? "suspicious" : "neutral";
  return (
    <>
      <Handle type="target" position={Position.Left} />
      <Card icon={<ShieldAlert />} title="Access blocked" tone={held.length ? tone : undefined} inert>
        {held.length ? (
          <>
            <span className="font-medium" style={{ color: TONE[tone].hex }} title={held.map((device) => `${device.name} (${STATE_META[device.state].label.toLowerCase()}${device.netIsolatedSince !== undefined ? ", network isolated" : ""})`).join(", ")}>{held.map((device) => device.name).join(", ")}</span>
            <Sep />
            <span>
              resource access denied{held.some((device) => device.netIsolatedSince !== undefined) ? " · network isolated" : ""}
            </span>
          </>
        ) : (
          <span>No incident restrictions</span>
        )}
      </Card>
    </>
  );
});
