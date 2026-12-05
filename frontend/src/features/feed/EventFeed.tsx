// Cronologia: secundara si compacta. Activitatea periodica (heartbeat-uri,
// rekey automat) este grupata, ca sa nu fure atentia. Fiecare rand spune de
// unde stim: observat, dedus sau cerut de prezentator.

import { ChevronDown, ChevronUp, HeartPulse, KeyRound } from "lucide-react";
import { useMemo, useState } from "react";
import { Dot } from "@/components/status";
import { TONE } from "@/components/tone";
import type { EndpointDevice, FeedItem } from "@/domain/types";
import { ago, clock } from "@/lib/format";
import { useNow } from "@/lib/useNow";
import { cn } from "@/lib/utils";
import { useConsole } from "@/store/console";

const NO_DEVICES: EndpointDevice[] = [];
const VISIBLE = 60;

type Row = { type: "item"; item: FeedItem } | { type: "group"; key: string; at: number; count: number; devices: Set<string> };

/** Rekey-urile automate consecutive devin un singur rand. */
function group(items: FeedItem[]): Row[] {
  const rows: Row[] = [];
  for (const item of items) {
    if (item.background && item.kind === "exchange_rekey") {
      const last = rows[rows.length - 1];
      if (last?.type === "group") {
        last.count++;
        if (item.deviceId) last.devices.add(item.deviceId);
      } else rows.push({ type: "group", key: item.key, at: item.at, count: 1, devices: new Set(item.deviceId ? [item.deviceId] : []) });
    } else if (!item.background) rows.push({ type: "item", item });
  }
  return rows;
}

const PROV = { observed: "obs", inferred: "inf", action: "you" } as const;

export function EventFeed() {
  const feed = useConsole((s) => s.feed);
  const devices = useConsole((s) => s.snapshot?.devices ?? NO_DEVICES);
  const selection = useConsole((s) => s.selection);
  const select = useConsole((s) => s.select);
  const [open, setOpen] = useState(true);
  const [onlySelected, setOnlySelected] = useState(false);
  const now = useNow(1_000);

  const selectedId = selection && "id" in selection ? selection.id : undefined;
  const rows = useMemo(() => {
    const list = onlySelected && selectedId ? feed.filter((i) => i.deviceId === selectedId || i.nodeId === selectedId) : feed;
    return group(list).slice(0, VISIBLE);
  }, [feed, onlySelected, selectedId]);
  const name = (id?: string) => devices.find((d) => d.id === id)?.name;
  const reporting = devices.filter((d) => d.lastHeartbeatAt && now - d.lastHeartbeatAt < 20_000).length;
  const lastBeat = Math.max(0, ...devices.map((d) => d.lastHeartbeatAt ?? 0));

  return (
    <div className={cn("flex shrink-0 flex-col border-t border-line-strong bg-surface-2", open ? "h-[188px]" : "h-10")}>
      <div className="flex h-10 shrink-0 items-center gap-3 px-5">
        <button type="button" onClick={() => setOpen((v) => !v)} className="flex items-center gap-1.5 text-[13px] font-bold">
          {open ? <ChevronDown className="size-4" /> : <ChevronUp className="size-4" />}
          Activity
        </button>
        <span className="flex items-center gap-1.5 text-xs text-fg-subtle tabular">
          <HeartPulse className="size-3.5" />
          {reporting}/{devices.length} heartbeats · {lastBeat ? ago(lastBeat, now) : "none yet"}
        </span>
        <span className="flex-1" />
        {selectedId && (
          <label className="flex items-center gap-1.5 text-xs font-medium text-fg-muted">
            <input type="checkbox" checked={onlySelected} onChange={(e) => setOnlySelected(e.target.checked)} className="accent-crypto" />
            selected only
          </label>
        )}
      </div>
      {open && (
        <ul className="min-h-0 flex-1 overflow-y-auto px-2 pb-2">
          {rows.length === 0 && <li className="px-3 py-2 text-[13px] text-fg-subtle">Nothing recorded yet.</li>}
          {rows.map((r) =>
            r.type === "group" ? (
              <li key={r.key} className="flex items-center gap-2 px-3 py-1 text-xs text-fg-subtle">
                <span className="w-[4.2rem] shrink-0 font-mono tabular">{clock(r.at)}</span>
                <KeyRound className="size-3.5 shrink-0" />
                Automatic rekey ×{r.count} ({[...r.devices].map(name).filter(Boolean).join(", ")}) · every 60 s
              </li>
            ) : (
              <li key={r.item.key}>
                <button
                  type="button"
                  onClick={() => r.item.deviceId && select({ type: "device", id: r.item.deviceId })}
                  className="flex w-full items-baseline gap-2 rounded-md px-3 py-1 text-left hover:bg-surface-3"
                >
                  <span className="w-[4.2rem] shrink-0 font-mono text-xs text-fg-subtle tabular">{clock(r.item.at)}</span>
                  <Dot tone={r.item.tone} className="translate-y-[-1px]" />
                  <span className="w-7 shrink-0 text-[10.5px] font-bold tracking-wide text-fg-faint uppercase" title={`${r.item.provenance} · ${r.item.source}`}>
                    {PROV[r.item.provenance]}
                  </span>
                  {name(r.item.deviceId) && <span className="shrink-0 text-[13px] font-bold">{name(r.item.deviceId)}</span>}
                  <span className={cn("shrink-0 text-[13px] font-semibold", TONE[r.item.tone].text)}>{r.item.title}</span>
                  {r.item.detail && <span className="min-w-0 truncate text-[13px] text-fg-subtle">{r.item.detail}</span>}
                </button>
              </li>
            ),
          )}
        </ul>
      )}
    </div>
  );
}
