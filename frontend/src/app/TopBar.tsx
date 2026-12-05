// Bara de sus: marca, ecranul curent si sursa datelor (laboratorul real).

import { Unplug } from "lucide-react";
import { Dot } from "@/components/status";
import { Tip } from "@/components/ui/tooltip";
import { ActionButton } from "@/features/inspector/ActionButton";
import { useConsole } from "@/store/console";

function Mark() {
  return (
    <svg viewBox="0 0 24 24" className="size-6 text-fg" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinejoin="round" strokeLinecap="round" aria-hidden>
      <path d="M12 2.75 20 6v6.1c0 4.6-3.3 7.9-8 9.15-4.7-1.25-8-4.55-8-9.15V6z" />
      <path d="m8.75 12.1 2.3 2.3 4.3-4.6" />
    </svg>
  );
}

export function TopBar() {
  const connection = useConsole((s) => s.connection);
  const anyLinked = useConsole((s) => s.snapshot?.devices.some((d) => d.link?.mode === "connect") ?? false);

  const live =
    connection.state === "ok"
      ? connection.stream === "live"
        ? { tone: "trusted" as const, text: "Live laboratory" }
        : { tone: "suspicious" as const, text: "Event stream reconnecting" }
      : connection.state === "connecting"
        ? { tone: "offline" as const, text: "Connecting" }
        : { tone: "quarantined" as const, text: "Laboratory unavailable" };

  return (
    <header className="flex h-14 shrink-0 items-stretch border-b border-line px-6">
      <div className="flex items-center gap-2.5">
        <Mark />
        <span className="text-[16px] font-semibold tracking-[-0.015em]">CyberTecka</span>
      </div>

      <span className="mx-6 my-auto h-5 w-px bg-line-strong" />

      <nav className="flex items-stretch">
        <span className="relative flex items-center text-[13.5px] font-medium text-fg">
          Overview
          <span className="absolute inset-x-0 -bottom-px h-px bg-fg" />
        </span>
      </nav>

      <span className="flex-1" />

      {anyLinked && (
        <span className="my-auto mr-5">
          <ActionButton request={{ action: "disconnect_all" }} icon={<Unplug />} variant="outline" />
        </span>
      )}

      <Tip content={connection.state === "connecting" ? "Waiting for the bridge." : connection.detail} side="bottom">
        <span className="flex items-center gap-2.5 text-[13px] text-fg-muted">
          <Dot tone={live.tone} pulse={connection.state === "ok" && connection.stream === "live"} />
          {live.text}
        </span>
      </Tip>
    </header>
  );
}
