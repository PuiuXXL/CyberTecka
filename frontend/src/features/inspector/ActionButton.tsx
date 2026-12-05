// Un buton = o singura actiune reala de laborator. Tooltip-ul spune exact ce
// face si comanda echivalenta; rezultatul vine de la punte, nu este presupus.

import { Loader2 } from "lucide-react";
import type { ComponentProps, ReactNode } from "react";
import { Button } from "@/components/ui/button";
import { Tip } from "@/components/ui/tooltip";
import { ACTIONS, type ActionRequest } from "@/domain/scenarios";
import { actionKey, useConsole } from "@/store/console";

export function ActionButton({
  request,
  children,
  icon,
  disabledReason,
  ...props
}: { request: ActionRequest; children?: ReactNode; icon?: ReactNode; disabledReason?: string } & Omit<ComponentProps<typeof Button>, "onClick">) {
  const busy = useConsole((s) => !!s.busy[actionKey(request)]);
  const act = useConsole((s) => s.act);
  const info = ACTIONS[request.action];
  const target = "node" in request ? request.node : request.device;
  return (
    <Tip
      content={
        <span className="block space-y-1">
          <span className="block">{disabledReason ?? info.does}</span>
          <span className="block font-mono text-[11px] opacity-70">{info.cli.replace("{t}", target)}</span>
        </span>
      }
    >
      <span className="inline-flex">
        <Button variant="secondary" size="sm" {...props} disabled={busy || !!disabledReason || props.disabled} onClick={() => void act(request)}>
          {busy ? <Loader2 className="animate-spin" /> : icon}
          {children ?? info.label}
        </Button>
      </span>
    </Tip>
  );
}

/** Ultimul raspuns al puntii pentru tinta data. */
export function LastResult({ target }: { target: string }) {
  const r = useConsole((s) => s.results.find((x) => x.target === target));
  if (!r) return null;
  return (
    <p className={`mt-3 rounded-md border px-3 py-2 text-[13px] ${r.ok ? "border-line bg-surface-2 text-fg-muted" : "border-suspicious/50 bg-suspicious/5 text-suspicious"}`}>
      <span className="font-semibold">{r.ok ? "Accepted" : "Refused"}:</span> {r.action.replaceAll("_", " ")} — {r.message}
    </p>
  );
}
