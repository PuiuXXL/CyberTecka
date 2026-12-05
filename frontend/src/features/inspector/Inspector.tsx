// Inspectorul contextual: explica elementul selectat fara a parasi Overview.

import { AnimatePresence, motion } from "motion/react";
import { useConsole } from "@/store/console";
import { DevicePanel } from "../device/DevicePanel";
import { NodePanel } from "./NodePanel";
import { ResourcePanel, StorePanel, SystemPanel } from "./SystemPanel";

export function Inspector() {
  const selection = useConsole((s) => s.selection);
  const key = !selection ? "system" : "id" in selection ? `${selection.type}:${selection.id}` : selection.type;
  return (
    <AnimatePresence mode="wait" initial={false}>
      <motion.div
        key={key}
        className="h-full overflow-y-auto"
        initial={{ opacity: 0, x: 16 }}
        animate={{ opacity: 1, x: 0 }}
        exit={{ opacity: 0 }}
        transition={{ duration: 0.2, ease: [0.22, 1, 0.36, 1] }}
      >
        {!selection && <SystemPanel />}
        {selection?.type === "device" && <DevicePanel deviceId={selection.id} />}
        {selection?.type === "node" && <NodePanel nodeId={selection.id} />}
        {selection?.type === "store" && <StorePanel />}
        {selection?.type === "resource" && <ResourcePanel />}
      </motion.div>
    </AnimatePresence>
  );
}
