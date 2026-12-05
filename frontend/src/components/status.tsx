import type { ReactNode } from "react";
import { STATE_META } from "@/domain/policy";
import type { EndpointDevice, Tone } from "@/domain/types";
import { deviceTone } from "@/domain/policy";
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
        "inline-flex h-5 items-center gap-1.5 rounded-full px-2 text-2xs font-medium whitespace-nowrap",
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

/** Starea de securitate; conectivitatea pierduta apare ca text secundar. */
export function StatePill({ device, className }: { device: EndpointDevice; className?: string }) {
  const meta = STATE_META[device.state];
  return (
    <Pill tone={deviceTone(device) === "offline" ? "offline" : meta.tone} className={className}>
      {meta.label}
    </Pill>
  );
}

export function Mono({ children, className }: { children: ReactNode; className?: string }) {
  return <span className={cn("font-mono text-[11.5px] tracking-tight text-fg-muted", className)}>{children}</span>;
}
