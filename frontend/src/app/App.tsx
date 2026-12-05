import { X } from "lucide-react";
import { AnimatePresence, motion } from "motion/react";
import { useEffect } from "react";
import { TooltipProvider } from "@/components/ui/tooltip";
import { Inspector } from "@/features/inspector/Inspector";
import { Legend } from "@/features/topology/Legend";
import { TopologyCanvas } from "@/features/topology/TopologyCanvas";
import { useConsole } from "@/store/console";
import { TopBar } from "./TopBar";
import { Unavailable } from "./Unavailable";
import { usePresentation } from "./usePresentation";
import { useShortcuts } from "./useShortcuts";

const PANEL_W = 400;

/** Un singur ecran: topologia ocupa tot spatiul; panoul apare numai la selectie. */
export function App() {
  const connect = useConsole((s) => s.connect);
  const hasData = useConsole((s) => !!s.snapshot);
  const connection = useConsole((s) => s.connection);
  const open = useConsole((s) => !!s.selection);
  const select = useConsole((s) => s.select);
  useEffect(() => connect(), [connect]);
  useShortcuts();
  usePresentation();

  return (
    <TooltipProvider>
      <div className="flex h-full min-h-[640px] min-w-[1180px] flex-col">
        <TopBar />
        <main className="relative min-h-0 flex-1 overflow-hidden">
          {/* Topologia se restrange langa panou, nu sub el. */}
          <div className="absolute inset-y-0 left-0" style={{ right: open ? PANEL_W : 0 }}>
            {hasData ? <TopologyCanvas /> : <Unavailable connection={connection} />}
          </div>
          <AnimatePresence>
            {open && (
              <motion.aside
                key="panel"
                initial={{ x: PANEL_W }}
                animate={{ x: 0 }}
                exit={{ x: PANEL_W }}
                transition={{ duration: 0.32, ease: [0.22, 1, 0.36, 1] }}
                style={{ width: PANEL_W }}
                className="absolute inset-y-0 right-0 flex flex-col border-l border-line bg-surface"
              >
                <button
                  type="button"
                  onClick={() => select(null)}
                  title="Close (Esc)"
                  className="absolute top-4 right-3 z-10 grid size-7 place-items-center rounded-md text-fg-subtle transition-colors hover:bg-surface-3 hover:text-fg"
                >
                  <X className="size-4" strokeWidth={1.6} />
                </button>
                <div className="min-h-0 flex-1">
                  <Inspector />
                </div>
              </motion.aside>
            )}
          </AnimatePresence>
        </main>
        <Legend />
      </div>
    </TooltipProvider>
  );
}
