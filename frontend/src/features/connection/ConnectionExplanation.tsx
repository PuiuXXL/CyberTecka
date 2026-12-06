import { ChevronRight } from "lucide-react";
import { Source } from "@/components/status";
import { PHASE_EXPLANATIONS } from "@/domain/encryption";
import type { FlowPhase } from "@/domain/connection";

export function ConnectionExplanation({ phase }: { phase: FlowPhase }) {
  const explanation = PHASE_EXPLANATIONS[phase];
  return (
    <details className="connection-explanation mt-2">
      <summary className="flex w-fit items-center gap-1 rounded text-[11px] font-medium text-fg-muted hover:text-fg">
        <ChevronRight className="size-3 shrink-0" /> How this works
      </summary>
      <div className="mt-2 border-t border-line pt-2.5 text-xs leading-relaxed text-fg-muted">
        <Source kind="explained" className="mb-2 text-fg-muted" />
        <p className="font-medium text-fg">{explanation.title}</p>
        <p className="mt-1">{explanation.text}</p>
        <ol className="mt-2 flex flex-wrap items-center gap-x-1.5 gap-y-1 text-[11px]">
          {explanation.flow.map((label, i) => <li key={label} className="flex items-center gap-1.5">{i > 0 && <ChevronRight aria-hidden="true" className="size-3" />}<span>{label}</span></li>)}
        </ol>
      </div>
    </details>
  );
}
