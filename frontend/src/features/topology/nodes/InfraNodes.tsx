import { Handle, Position } from "@xyflow/react";
import { Database, FileLock2 } from "lucide-react";
import { memo, type ReactNode } from "react";
import { Pill } from "@/components/status";
import { cn } from "@/lib/utils";
import { useConsole } from "@/store/console";
import { SIZE } from "../layout";

function Card({ icon, title, subtitle, status, footer }: { icon: ReactNode; title: string; subtitle: string; status: ReactNode; footer: ReactNode }) {
  return (
    <div
      style={{ width: SIZE.infra.w }}
      className="relative rounded-xl border border-line-strong bg-surface px-3.5 pt-3 pb-2.5 shadow-[0_1px_0_rgb(255_255_255/0.03)_inset,0_12px_32px_-12px_rgb(0_0_0/0.8)]"
    >
      <div className="flex items-start justify-between gap-2">
        <div className="flex min-w-0 items-center gap-2.5">
          <div className="grid size-8 shrink-0 place-items-center rounded-lg border border-line bg-white/[0.03] text-fg-muted">
            {icon}
          </div>
          <div className="min-w-0 leading-tight">
            <div className="truncate text-[13.5px] font-semibold tracking-tight">{title}</div>
            <div className="truncate text-2xs text-fg-subtle">{subtitle}</div>
          </div>
        </div>
        {status}
      </div>
      <div className="mt-3 truncate border-t border-line pt-2 text-2xs text-fg-subtle">{footer}</div>
    </div>
  );
}

export const StoreNode = memo(function StoreNode() {
  const store = useConsole((s) => s.snapshot?.store);
  const up = store?.status === "online";
  return (
    <>
      <Handle type="target" position={Position.Left} />
      <Handle id="bottom" type="target" position={Position.Bottom} />
      <Card
        icon={<Database className="size-4" strokeWidth={1.75} />}
        title="PostgreSQL"
        subtitle="Shared state of both nodes"
        status={<Pill tone={up ? "trusted" : "quarantined"}>{up ? "Online" : "Down"}</Pill>}
        footer="Leases · events · incidents · baselines"
      />
    </>
  );
});

export const ResourceNode = memo(function ResourceNode() {
  const resource = useConsole((s) => s.snapshot?.resource);
  const last = resource?.last;
  const name = useConsole((s) => s.snapshot?.devices.find((d) => d.id === last?.deviceId)?.name);
  return (
    <>
      <Handle type="target" position={Position.Left} />
      <Handle type="source" position={Position.Right} />
      <Card
        icon={<FileLock2 className="size-4" strokeWidth={1.75} />}
        title="Protected resource"
        subtitle="GET /protected · mTLS"
        status={
          resource?.status === "unknown" ? (
            <Pill tone="neutral">Not polled</Pill>
          ) : (
            <Pill tone="trusted">Online</Pill>
          )
        }
        footer={
          last && name ? (
            <span className={cn(last.granted ? "text-trusted" : "text-quarantined")}>
              {name} · {last.granted ? "200 granted" : `403 · ${last.reasons[0]}`}
            </span>
          ) : (
            "Checks device state on every request"
          )
        }
      />
    </>
  );
});
