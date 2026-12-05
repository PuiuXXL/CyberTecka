// Ciclul de viata al canalului: mTLS → handshake AHPQ → canal → epoca.

import { motion } from "motion/react";
import type { EndpointDevice } from "@/domain/types";
import { cn } from "@/lib/utils";

type StageState = "done" | "active" | "pending";

function stages(d: EndpointDevice): { label: string; state: StageState }[] {
  const p = d.session.phase;
  const has = (...phases: string[]) => phases.includes(p);
  return [
    { label: "mTLS 1.3", state: has("handshake", "active", "rekeying") ? "done" : p === "mtls" ? "active" : "pending" },
    {
      label: p === "handshake" ? `AHPQ ${d.session.step ?? 0}/6` : "AHPQ handshake",
      state: has("active", "rekeying") ? "done" : p === "handshake" ? "active" : "pending",
    },
    { label: "Channel bound", state: has("active", "rekeying") ? "done" : "pending" },
    {
      label: p === "rekeying" ? `Rekey ${d.session.step ?? 0}/6` : `Epoch ${d.session.epoch}`,
      state: p === "rekeying" ? "active" : p === "active" ? "done" : "pending",
    },
  ];
}

export function SessionTrack({ device, compact = false }: { device: EndpointDevice; compact?: boolean }) {
  const list = stages(device);
  return (
    <ol className="grid grid-cols-4">
      {list.map((s, i) => (
        <li key={i} className="relative flex flex-col items-start">
          <div className="flex w-full items-center">
            <span
              className={cn(
                "relative z-10 grid size-3 shrink-0 place-items-center rounded-full border transition-colors duration-500",
                s.state === "done" && "border-crypto bg-crypto",
                s.state === "active" && "border-crypto bg-canvas",
                s.state === "pending" && "border-fg-faint bg-canvas",
              )}
            >
              {s.state === "active" && (
                <motion.span
                  className="absolute -inset-1 rounded-full border border-crypto/60"
                  animate={{ opacity: [0.8, 0], scale: [1, 1.5] }}
                  transition={{ duration: 1.2, repeat: Infinity, ease: "easeOut" }}
                />
              )}
            </span>
            {i < list.length - 1 && (
              <span className="relative mx-1 h-px flex-1 bg-fg-faint/60">
                <span
                  className={cn(
                    "absolute inset-y-0 left-0 bg-crypto transition-[width] duration-500",
                    list[i + 1].state !== "pending" ? "w-full" : "w-0",
                  )}
                />
              </span>
            )}
          </div>
          <span
            className={cn(
              "mt-2 text-2xs whitespace-nowrap tabular",
              s.state === "pending" ? "text-fg-faint" : s.state === "active" ? "text-crypto" : "text-fg-muted",
              compact && "text-[10.5px]",
            )}
          >
            {s.label}
          </span>
        </li>
      ))}
    </ol>
  );
}
