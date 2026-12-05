import { AnimatePresence, motion } from "motion/react";
import { useEffect } from "react";
import { TooltipProvider } from "@/components/ui/tooltip";
import { CryptoMonitor } from "@/features/crypto/CryptoMonitor";
import { DevicePanel } from "@/features/device/DevicePanel";
import { EventFeed } from "@/features/feed/EventFeed";
import { IncidentsView } from "@/features/incidents/IncidentsView";
import { PostureStrip } from "@/features/posture/PostureStrip";
import { PresenterBar } from "@/features/presenter/PresenterBar";
import { TopologyCanvas } from "@/features/topology/TopologyCanvas";
import { useConsole } from "@/store/console";
import { TopBar } from "./TopBar";
import { Unavailable } from "./Unavailable";
import { useShortcuts } from "./useShortcuts";

function MainView() {
  const view = useConsole((s) => s.view);
  return (
    <AnimatePresence mode="wait" initial={false}>
      <motion.div
        key={view}
        className="absolute inset-0"
        initial={{ opacity: 0 }}
        animate={{ opacity: 1 }}
        exit={{ opacity: 0 }}
        transition={{ duration: 0.18 }}
      >
        {view === "overview" && <TopologyCanvas />}
        {view === "crypto" && <CryptoMonitor />}
        {view === "incidents" && <IncidentsView />}
      </motion.div>
    </AnimatePresence>
  );
}

function Rail() {
  const selectedId = useConsole((s) => s.selectedId);
  return (
    <aside className="relative min-h-0 overflow-hidden border-l border-line bg-surface/50">
      <EventFeed />
      <AnimatePresence>
        {selectedId && (
          <motion.div
            key={selectedId}
            className="absolute inset-0 bg-surface"
            initial={{ opacity: 0, x: 24 }}
            animate={{ opacity: 1, x: 0 }}
            exit={{ opacity: 0, x: 24 }}
            transition={{ duration: 0.28, ease: [0.22, 1, 0.36, 1] }}
          >
            <DevicePanel deviceId={selectedId} />
          </motion.div>
        )}
      </AnimatePresence>
    </aside>
  );
}

export function App() {
  const connect = useConsole((s) => s.connect);
  const hasData = useConsole((s) => !!s.snapshot);
  const connection = useConsole((s) => s.connection);
  useEffect(() => connect(), [connect]);
  useShortcuts();

  return (
    <TooltipProvider>
      <div className="grid h-full min-h-[640px] min-w-[1180px] grid-rows-[auto_1fr]">
        <TopBar />
        <div className="grid min-h-0 grid-cols-[minmax(0,1fr)_384px]">
          <main className="flex min-h-0 flex-col">
            <PostureStrip />
            <div className="relative min-h-0 flex-1">
              {hasData ? <MainView /> : <Unavailable connection={connection} />}
            </div>
            <PresenterBar />
          </main>
          <Rail />
        </div>
      </div>
    </TooltipProvider>
  );
}
