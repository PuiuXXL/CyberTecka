// Inspectorul contextual al unui endpoint. Fila se alege singura dupa context
// (canal selectat, modificare de fisier, incident), iar topologia ramane
// vizibila in stanga.

import { Fingerprint, KeyRound, ShieldAlert, SlidersHorizontal } from "lucide-react";
import { useEffect } from "react";
import { Mono, StatePill, Unknown } from "@/components/status";
import { Segmented } from "@/components/ui/segmented";
import { STATE_META } from "@/domain/policy";
import type { InspectorTab } from "@/domain/types";
import { ago } from "@/lib/format";
import { useNow } from "@/lib/useNow";
import { useConsole, useDevice } from "@/store/console";
import { CryptoMonitor } from "../crypto/CryptoMonitor";
import { ActionsPanel } from "../inspector/ActionsPanel";
import { MerkleInspector } from "../inspector/MerkleInspector";
import { ResponsePipeline } from "../inspector/ResponsePipeline";

const TAB = (icon: React.ReactNode, label: string, count = 0) => (
  <span className="flex items-center justify-center gap-1.5 whitespace-nowrap">
    {icon}
    {label}
    {count > 0 && <span className="grid size-4 place-items-center rounded-full bg-suspicious text-[10px] font-bold text-canvas">{count}</span>}
  </span>
);

export function DevicePanel({ deviceId }: { deviceId: string }) {
  const d = useDevice(deviceId);
  const detail = useConsole((s) => s.details[deviceId]);
  const error = useConsole((s) => s.detailErrors[deviceId]);
  const tab = useConsole((s) => s.tab);
  const setTab = useConsole((s) => s.setTab);
  const refresh = useConsole((s) => s.refreshDetail);
  const now = useNow(1_000);

  // Detaliile se reimprospateaza cat timp panoul este deschis (ratchet, restaurare).
  useEffect(() => {
    void refresh(deviceId);
    const t = setInterval(() => void refresh(deviceId), 3_000);
    return () => clearInterval(t);
  }, [deviceId, refresh]);

  if (!d) return null;
  return (
    <div className="flex h-full flex-col">
      <header className="shrink-0 border-b border-line px-5 pt-4 pb-3">
        <div className="flex items-start justify-between gap-3">
          <div className="min-w-0">
            <div className="text-2xl font-bold tracking-tight">{d.name}</div>
            <div className="truncate text-[13px] text-fg-subtle">
              Endpoint agent · AHPQ role: Alice · <Mono>{d.id}</Mono>
            </div>
          </div>
          <StatePill device={d} className="h-7 px-3 text-[13px]" />
        </div>
        <p className="mt-2 text-[13px] text-fg-muted">{STATE_META[d.state].meaning}</p>
        <div className="mt-2 flex flex-wrap gap-x-4 gap-y-1 text-xs text-fg-subtle tabular">
          <span>
            connectivity <b className="text-fg">{d.connectivity}</b>
          </span>
          <span>
            owner <b className="text-fg">{d.nodeId ?? "none"}</b>
          </span>
          <span>
            heartbeat <b className="text-fg">{d.lastHeartbeatAt ? ago(d.lastHeartbeatAt, now) : "never"}</b>
          </span>
          <span>
            queue <b className="text-fg">{d.queueDepth ?? <Unknown>n/a</Unknown>}</b>
          </span>
          <span>
            agent process <b className={d.agentProcess === "stopped" ? "text-quarantined" : "text-fg"}>{d.agentProcess}</b>
          </span>
        </div>
        <Segmented<InspectorTab>
          className="mt-3 w-full [&>button]:flex-1"
          value={tab}
          onChange={setTab}
          options={[
            { value: "channel", label: TAB(<KeyRound className="size-3.5" />, "Channel") },
            { value: "integrity", label: TAB(<Fingerprint className="size-3.5" />, "Integrity") },
            {
              value: "response",
              label: TAB(<ShieldAlert className="size-3.5" />, "Response", d.openIncidents),
            },
            { value: "actions", label: TAB(<SlidersHorizontal className="size-3.5" />, "Actions") },
          ]}
        />
      </header>
      <div className="min-h-0 flex-1 overflow-y-auto">
        {error && !detail && <p className="px-5 py-3 text-[13px] font-semibold text-suspicious">Details unavailable: {error}</p>}
        {tab === "channel" && <CryptoMonitor device={d} detail={detail} />}
        {tab === "integrity" && <MerkleInspector device={d} detail={detail} />}
        {tab === "response" && <ResponsePipeline device={d} detail={detail} />}
        {tab === "actions" && <ActionsPanel device={d} />}
      </div>
    </div>
  );
}
