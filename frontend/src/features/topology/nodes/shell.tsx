// Carcasa comuna a nodurilor din topologie: selectie, focalizare si estompare.

import type { ReactNode } from "react";
import { TONE } from "@/components/tone";
import type { Tone } from "@/domain/types";
import { cn } from "@/lib/utils";
import { useConsole } from "@/store/console";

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

export function Shell({
  width,
  tone,
  alert,
  selected,
  spotlight,
  dimmed,
  dashed,
  children,
}: {
  width: number;
  tone: Tone;
  alert?: boolean;
  selected?: boolean;
  spotlight?: boolean;
  dimmed?: boolean;
  dashed?: boolean;
  children: ReactNode;
}) {
  return (
    <div
      style={{
        width,
        boxShadow: spotlight
          ? `0 0 0 4px ${TONE[tone].hex}33, 0 18px 40px -16px ${TONE[tone].hex}88`
          : selected
            ? "0 0 0 3px rgb(15 23 42 / 0.85)"
            : "var(--shadow-card)",
      }}
      className={cn(
        "relative rounded-2xl border-2 bg-surface px-4 pt-3.5 pb-3 transition-[border-color,opacity,box-shadow] duration-500",
        alert || spotlight ? TONE[tone].border : "border-line-strong",
        dashed && "border-dashed",
        dimmed && "opacity-45",
      )}
    >
      {children}
    </div>
  );
}
