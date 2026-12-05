import type { ReactNode } from "react";
import { STATE_META, deviceTone } from "@/domain/policy";
import type { EndpointDevice, Provenance, Tone } from "@/domain/types";
import { cn } from "@/lib/utils";
import { TONE } from "./tone";

export function Dot({ tone, pulse = false, className }: { tone: Tone; pulse?: boolean; className?: string }) {
  return (
    <span className={cn("relative inline-flex size-1.5 shrink-0", className)}>
      {pulse && <span className={cn("absolute inset-0 animate-ping rounded-full opacity-60", TONE[tone].dot)} />}
      <span className={cn("relative size-1.5 rounded-full", TONE[tone].dot)} />
    </span>
  );
}

export function Pill({ tone, children, className }: { tone: Tone; children: ReactNode; className?: string }) {
  return (
    <span
      className={cn(
        "inline-flex h-[22px] shrink-0 items-center gap-1.5 rounded-full px-2 text-[11.5px] leading-none font-medium whitespace-nowrap",
        TONE[tone].soft,
        TONE[tone].text,
        className,
      )}
    >
      <Dot tone={tone} />
      {children}
    </span>
  );
}

/** Starea de securitate; conectivitatea pierduta apare separat. */
export function StatePill({ device, className }: { device: EndpointDevice; className?: string }) {
  const meta = STATE_META[device.state];
  return (
    <Pill tone={deviceTone(device) === "offline" ? "offline" : meta.tone} className={className}>
      {meta.label}
    </Pill>
  );
}

export function Mono({ children, className }: { children: ReactNode; className?: string }) {
  return <span className={cn("font-mono text-xs tracking-tight text-fg-muted", className)}>{children}</span>;
}

const PROVENANCE: Record<Provenance | "explained", { label: string; title: string; cls: string }> = {
  observed: { label: "Observed", title: "Recorded by a lab process (audit log or telemetry).", cls: "border-trusted/40 text-trusted" },
  inferred: { label: "Inferred", title: "Deduced by the console from two status readings.", cls: "border-line-strong text-fg-subtle" },
  action: { label: "Presenter", title: "A request made from this console, and the bridge's answer.", cls: "border-crypto/40 text-crypto" },
  explained: { label: "Explanation", title: "Educational text. Not a measurement.", cls: "border-line-strong text-fg-subtle border-dashed" },
};

/** De unde stim ce afisam: observat, dedus, cerut de prezentator sau explicatie. */
export function Source({ kind, className }: { kind: Provenance | "explained"; className?: string }) {
  const p = PROVENANCE[kind];
  return (
    <span
      title={p.title}
      className={cn("inline-flex h-[18px] shrink-0 items-center rounded border px-1.5 text-[10.5px] font-semibold tracking-wide uppercase", p.cls, className)}
    >
      {p.label}
    </span>
  );
}

/** O valoare pe care backend-ul nu a raportat-o. */
export function Unknown({ children = "not reported" }: { children?: ReactNode }) {
  return <span className="text-fg-faint italic">{children}</span>;
}
