import { useEffect } from "react";
import { useConsole, type View } from "@/store/console";

const VIEWS: View[] = ["overview", "crypto", "incidents"];

/** Scurtaturi pentru prezentator: Space pauza, → pasul urmator, Esc inchide, 1–3 vederi. */
export function useShortcuts(): void {
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const t = e.target as HTMLElement | null;
      if (t && (t.isContentEditable || ["INPUT", "TEXTAREA", "SELECT"].includes(t.tagName))) return;
      if (e.metaKey || e.ctrlKey || e.altKey) return;
      const s = useConsole.getState();
      const running = !!s.scenario && !s.scenario.done;
      if (e.key === " " && running) {
        e.preventDefault();
        s.adapter.scenarios?.togglePause();
      } else if (e.key === "ArrowRight" && running) {
        e.preventDefault();
        s.adapter.scenarios?.next();
      } else if (e.key === "Escape") {
        s.select(null);
      } else if (["1", "2", "3"].includes(e.key)) {
        s.setView(VIEWS[Number(e.key) - 1]);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);
}
