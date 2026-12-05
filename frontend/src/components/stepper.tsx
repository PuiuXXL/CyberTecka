// Lista verticala de pasi, comuna conectarii si raspunsului la incident:
// un marcaj (numar, activ, bifat), titlul cu explicatia in tooltip, momentul
// si, sub titlu, datele observate si actiunea pasului curent.

import type { ReactNode } from "react";
import { Check, X } from "lucide-react";
import { Tip } from "@/components/ui/tooltip";
import { cn } from "@/lib/utils";

export type StepState = "pending" | "active" | "done" | "missing" | "failed";

export function StepMarker({ state, index }: { state: StepState; index: number }) {
  return (
    <span
      className={cn(
        "relative z-10 grid size-5 shrink-0 place-items-center rounded-full border text-[10px] font-semibold tabular transition-colors duration-300",
        state === "done" && "border-fg bg-fg text-canvas",
        state === "active" && "border-fg bg-surface text-fg",
        state === "pending" && "border-line-strong bg-surface text-fg-faint",
        state === "missing" && "border-dashed border-line-strong bg-surface text-fg-faint",
        state === "failed" && "border-quarantined bg-surface text-quarantined",
      )}
    >
      {state === "active" && <span className="absolute inset-0 animate-ping rounded-full border border-fg/50" />}
      {state === "done" ? <Check className="size-3" strokeWidth={2.75} /> : state === "failed" ? <X className="size-3" strokeWidth={2.75} /> : index + 1}
    </span>
  );
}

export function StepRow({
  index,
  state,
  title,
  tip,
  at,
  children,
  action,
  last,
  explainMissing,
}: {
  index: number;
  state: StepState;
  title: ReactNode;
  /** Explicatia pasului (tooltip pe titlu). */
  tip?: string;
  at?: string;
  children?: ReactNode;
  action?: ReactNode;
  last?: boolean;
  /** Un pas `missing` isi arata continutul (de ce lipseste) in loc de "not recorded". */
  explainMissing?: boolean;
}) {
  const dim = state === "pending" || state === "missing";
  const label = <span className={cn("text-[13px] leading-5 font-medium", dim ? "text-fg-subtle" : "text-fg", tip && "cursor-help")}>{title}</span>;
  return (
    <li className="relative flex gap-3 pb-4">
      {!last && <span className="absolute top-5 bottom-0 left-[9.5px] w-px bg-line" />}
      <StepMarker state={state} index={index} />
      <div className="min-w-0 flex-1">
        <div className="flex items-baseline justify-between gap-3">
          {tip ? (
            <Tip content={tip} side="left">
              {label}
            </Tip>
          ) : (
            label
          )}
          {at && !dim && <span className="shrink-0 font-mono text-[11px] text-fg-subtle tabular">{at}</span>}
        </div>
        {children && (!dim || (state === "missing" && explainMissing)) && <div className="mt-1 text-xs leading-relaxed text-fg-subtle">{children}</div>}
        {state === "missing" && !explainMissing && <div className="mt-0.5 text-xs text-fg-faint">not recorded</div>}
        {action && <div className="mt-2.5 flex flex-wrap gap-2">{action}</div>}
      </div>
    </li>
  );
}
