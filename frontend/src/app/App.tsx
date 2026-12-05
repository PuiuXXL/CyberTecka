import { useEffect } from "react";
import { TooltipProvider } from "@/components/ui/tooltip";
import { EventFeed } from "@/features/feed/EventFeed";
import { Inspector } from "@/features/inspector/Inspector";
import { PostureStrip } from "@/features/posture/PostureStrip";
import { PresenterBar } from "@/features/presenter/PresenterBar";
import { TopologyCanvas } from "@/features/topology/TopologyCanvas";
import { useConsole } from "@/store/console";
import { TopBar } from "./TopBar";
import { Unavailable } from "./Unavailable";
import { usePresentation } from "./usePresentation";
import { useShortcuts } from "./useShortcuts";

/** Un singur ecran: topologia ramane vizibila, inspectorul explica in context. */
export function App() {
  const connect = useConsole((s) => s.connect);
  const hasData = useConsole((s) => !!s.snapshot);
  const connection = useConsole((s) => s.connection);
  useEffect(() => connect(), [connect]);
  useShortcuts();
  usePresentation();

  return (
    <TooltipProvider>
      <div className="grid h-full min-h-[720px] min-w-[1280px] grid-rows-[auto_1fr]">
        <TopBar />
        <div className="grid min-h-0 grid-cols-[minmax(0,1fr)_500px]">
          <main className="flex min-h-0 flex-col">
            <PostureStrip />
            <div className="relative min-h-0 flex-1">{hasData ? <TopologyCanvas /> : <Unavailable connection={connection} />}</div>
            <PresenterBar />
          </main>
          <aside className="flex min-h-0 flex-col border-l border-line-strong bg-surface">
            <div className="min-h-0 flex-1">
              <Inspector />
            </div>
            <EventFeed />
          </aside>
        </div>
      </div>
    </TooltipProvider>
  );
}
