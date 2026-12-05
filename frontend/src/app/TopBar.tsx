import { Segmented } from "@/components/ui/segmented";
import { Tip } from "@/components/ui/tooltip";
import { Dot } from "@/components/status";
import { clock } from "@/lib/format";
import { useNow } from "@/lib/useNow";
import { useConsole, type View } from "@/store/console";

function Mark() {
  return (
    <svg viewBox="0 0 32 32" className="size-6" aria-hidden>
      <rect width="32" height="32" rx="8" fill="#13161a" stroke="rgb(255 255 255 / 0.1)" />
      <path
        d="M16 7.5 23.5 11v6.2c0 4-3.1 6.9-7.5 7.8-4.4-.9-7.5-3.8-7.5-7.8V11z"
        fill="none"
        stroke="#e7e9ec"
        strokeWidth="1.6"
        strokeLinejoin="round"
      />
      <circle cx="16" cy="16" r="2.3" fill="#a593ff" />
    </svg>
  );
}

export function TopBar() {
  const view = useConsole((s) => s.view);
  const setView = useConsole((s) => s.setView);
  const connection = useConsole((s) => s.connection);
  const openIncidents = useConsole((s) => s.snapshot?.devices.reduce((n, d) => n + d.openIncidents, 0) ?? 0);
  const now = useNow(1_000);

  const status =
    connection.state === "ok"
      ? { tone: "trusted" as const, text: "Live lab" }
      : connection.state === "connecting"
        ? { tone: "offline" as const, text: "Connecting" }
        : { tone: "quarantined" as const, text: "Unavailable" };

  return (
    <header className="grid h-[52px] shrink-0 grid-cols-[1fr_auto_1fr] items-center border-b border-line px-5">
      <div className="flex items-center gap-3">
        <Mark />
        <div className="flex items-baseline gap-2">
          <span className="text-sm font-semibold tracking-tight">CyberTecka</span>
          <span className="text-[13px] text-fg-subtle">Security Overlay</span>
        </div>
      </div>
      <Segmented<View>
        value={view}
        onChange={setView}
        options={[
          { value: "overview", label: "Overview" },
          { value: "crypto", label: "Cryptography" },
          {
            value: "incidents",
            label: (
              <span className="flex items-center gap-1.5">
                Incidents
                {openIncidents > 0 && (
                  <span className="grid h-4 min-w-4 place-items-center rounded-full bg-suspicious/15 px-1 text-[10px] font-semibold text-suspicious tabular">
                    {openIncidents}
                  </span>
                )}
              </span>
            ),
          },
        ]}
      />
      <div className="flex items-center justify-end gap-4">
        <Tip content={connection.state === "connecting" ? undefined : connection.detail}>
          <span className="flex items-center gap-2 text-xs text-fg-muted">
            <Dot tone={status.tone} pulse={connection.state === "ok"} />
            {status.text}
          </span>
        </Tip>
        <span className="w-[4.5rem] text-right font-mono text-xs text-fg-subtle tabular">{clock(now)}</span>
      </div>
    </header>
  );
}
