import { Handle, Position } from "@xyflow/react";
import { Database, FileLock2 } from "lucide-react";
import { memo, type ReactNode } from "react";
import { Pill } from "@/components/status";
import { useNow } from "@/lib/useNow";
import { cn } from "@/lib/utils";
import { useConsole } from "@/store/console";
import { SIZE } from "../layout";
import { Shell, useFocus } from "./shell";

function Head({ icon, title, subtitle, status, iconClass }: { icon: ReactNode; title: string; subtitle: string; status: ReactNode; iconClass: string }) {
  return (
    <div className="flex items-start justify-between gap-2">
      <div className="flex min-w-0 items-center gap-3">
        <div className={cn("grid size-10 shrink-0 place-items-center rounded-xl", iconClass)}>{icon}</div>
        <div className="min-w-0 leading-tight">
          <div className="truncate text-[17px] font-bold tracking-tight">{title}</div>
          <div className="truncate text-xs text-fg-subtle">{subtitle}</div>
        </div>
      </div>
      {status}
    </div>
  );
}

export const StoreNode = memo(function StoreNode() {
  const database = useConsole((s) => s.snapshot?.database);
  const focus = useFocus("store");
  const tone = database === "online" ? "trusted" : database === "offline" ? "quarantined" : "offline";
  return (
    <>
      <Handle type="target" position={Position.Left} />
      <Handle id="bottom" type="target" position={Position.Bottom} />
      <Shell width={SIZE.infra.w} tone={tone} alert={database === "offline"} {...focus}>
        <Head
          icon={<Database className="size-5" strokeWidth={1.9} />}
          iconClass="bg-fg text-white"
          title="PostgreSQL"
          subtitle="Shared state"
          status={<Pill tone={tone}>{database === "online" ? "Online" : database === "offline" ? "Down" : "Unknown"}</Pill>}
        />
        <div className="mt-3 border-t border-line pt-2.5 text-[13px] text-fg-subtle">Single point of failure in this lab</div>
      </Shell>
    </>
  );
});

export const ResourceNode = memo(function ResourceNode() {
  const focus = useFocus("resource");
  const now = useNow(2_000);
  const last = useConsole((s) => {
    let best: { name: string; at: number; granted: boolean; reason?: string } | undefined;
    for (const d of s.snapshot?.devices ?? []) {
      const o = s.access[d.id];
      if (o && (!best || o.at > best.at)) best = { name: d.name, at: o.at, granted: o.granted, reason: o.reasons[0] };
    }
    return best ? `${best.name}|${best.at}|${best.granted}|${best.reason ?? ""}` : "";
  });
  const [name, at, granted, reason] = last.split("|");
  return (
    <>
      <Handle type="target" position={Position.Left} />
      <Handle type="source" position={Position.Right} />
      <Shell width={SIZE.infra.w} tone="neutral" {...focus}>
        <Head
          icon={<FileLock2 className="size-5" strokeWidth={1.9} />}
          iconClass="bg-surface-3 text-fg-muted"
          title="Resource"
          subtitle="GET /protected · mTLS"
          status={<Pill tone="neutral">Demo</Pill>}
        />
        <div className="mt-3 truncate border-t border-line pt-2.5 text-[13px]">
          {name ? (
            <span className={cn("font-semibold", granted === "true" ? "text-trusted" : "text-quarantined")}>
              {name}: {granted === "true" ? "granted" : `denied${reason ? ` · ${reason}` : ""}`}
              <span className="font-normal text-fg-subtle"> · {Math.max(0, Math.round((now - Number(at)) / 1000))}s ago</span>
            </span>
          ) : (
            <span className="text-fg-subtle">No access decision observed yet</span>
          )}
        </div>
      </Shell>
    </>
  );
});
