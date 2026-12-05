import { PlugZap } from "lucide-react";
import type { ConnectionStatus } from "@/domain/types";

/** Ce lipseste si cum se porneste laboratorul. */
export function Unavailable({ connection }: { connection: ConnectionStatus }) {
  if (connection.state !== "error")
    return <div className="grid h-full place-items-center text-xs text-fg-subtle">Connecting to the lab…</div>;
  return (
    <div className="grid h-full place-items-center px-6">
      <div className="max-w-md text-center">
        <div className="mx-auto grid size-10 place-items-center rounded-xl border border-line-strong bg-surface text-fg-muted">
          <PlugZap className="size-5" />
        </div>
        <h2 className="mt-4 text-base font-semibold">Lab not reachable</h2>
        <p className="mt-2 text-[13px] leading-relaxed text-fg-subtle">{connection.detail}</p>
        <pre className="mt-4 rounded-lg border border-line bg-surface px-4 py-3 text-left font-mono text-xs leading-relaxed text-fg-muted">
          {"cd backend\n./scripts/demo-up.sh\ncargo run --locked -p securityctl -- demo approve-clean-baselines"}
        </pre>
      </div>
    </div>
  );
}
