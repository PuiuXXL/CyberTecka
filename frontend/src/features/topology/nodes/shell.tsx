// Cardul comun al topologiei: o pictograma, un titlu, o linie de stare.
// Selectia, focalizarea si estomparea se decid aici, la fel pentru toate.

import type { ReactNode } from "react";
import { TONE } from "@/components/tone";
import type { Tone } from "@/domain/types";
import { cn } from "@/lib/utils";
import { useConsole } from "@/store/console";
import { CARD } from "../layout";

/** Elementul selectat sau cel vizat de momentul curent al prezentarii. */
export function useFocus(kind: "device" | "node" | "store" | "resource", id?: string) {
  const selected = useConsole((s) => {
    const sel = s.selection;
    if (!sel || sel.type !== kind) return false;
    return "id" in sel ? sel.id === id : true;
  });
  const spotlight = useConsole((s) => (kind === "device" ? s.current?.deviceId === id : kind === "node" ? s.current?.nodeId === id : false));
  const dimmed = useConsole((s) => {
    const c = s.current;
    if (!c || (!c.deviceId && !c.nodeId)) return false;
    if (kind === "device") return c.deviceId !== undefined && c.deviceId !== id;
    return false;
  });
  return { selected, spotlight, dimmed };
}

export function Card({
  icon,
  title,
  aside,
  children,
  tone,
  selected,
  spotlight,
  dimmed,
  dashed,
  inert,
}: {
  icon: ReactNode;
  title: ReactNode;
  /** Dreapta titlului: de obicei eticheta starii. */
  aside?: ReactNode;
  /** A doua linie. */
  children: ReactNode;
  /** Prezent numai cand cardul semnaleaza o stare; altfel cardul ramane neutru. */
  tone?: Tone;
  selected?: boolean;
  spotlight?: boolean;
  dimmed?: boolean;
  dashed?: boolean;
  /** Fara reactie la hover: cardul nu se poate selecta. */
  inert?: boolean;
}) {
  const hex = tone ? TONE[tone].hex : "#eceae4";
  return (
    <div
      style={{
        width: CARD.w,
        height: CARD.h,
        backgroundColor: tone ? `color-mix(in oklab, ${hex} 5%, var(--color-surface))` : undefined,
        boxShadow: spotlight ? `0 0 0 4px ${hex}26` : selected ? "0 0 0 4px rgb(236 233 226 / 0.07)" : undefined,
      }}
      className={cn(
        "relative flex items-center gap-3 rounded-xl border bg-surface px-3.5 transition-[border-color,opacity,box-shadow,background-color] duration-300",
        selected ? "border-fg/70" : tone ? TONE[tone].border : cn("border-line-strong", !inert && "hover:border-fg/35"),
        dashed && "border-dashed",
        dimmed && "opacity-40",
      )}
    >
      <div
        className={cn(
          "grid size-9 shrink-0 place-items-center rounded-lg border [&_svg]:size-[18px] [&_svg]:stroke-[1.6]",
          tone ? cn(TONE[tone].text, TONE[tone].soft, "border-transparent") : "border-line bg-surface-2 text-fg-muted",
        )}
      >
        {icon}
      </div>
      <div className="min-w-0 flex-1">
        <div className="flex items-center justify-between gap-2">
          <span className="truncate text-[14.5px] leading-5 font-semibold tracking-[-0.01em] text-fg">{title}</span>
          {aside}
        </div>
        <div className="mt-0.5 flex items-center gap-1.5 truncate text-xs leading-4 text-fg-subtle">{children}</div>
      </div>
    </div>
  );
}

/** Separator discret intre doua fapte de pe aceeasi linie. */
export const Sep = () => <span className="text-fg-faint">·</span>;
