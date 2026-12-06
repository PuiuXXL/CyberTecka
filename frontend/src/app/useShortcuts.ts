import { useEffect } from "react";
import { useConsole } from "@/store/console";

/** Scurtaturi pentru prezentator: Space pauza, → urmatorul moment, Esc inchide selectia, G/M modul. */
export function useShortcuts(): void {
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const t = e.target as HTMLElement | null;
      if (t?.closest("[data-encryption-pipeline]")) return;
      if (t && (t.isContentEditable || ["INPUT", "TEXTAREA", "SELECT", "BUTTON"].includes(t.tagName))) return;
      if (e.metaKey || e.ctrlKey || e.altKey) return;
      const s = useConsole.getState();
      if (e.key === " " && s.mode === "guided") {
        e.preventDefault();
        s.togglePause();
      } else if (e.key === "ArrowRight" && s.mode === "guided") {
        e.preventDefault();
        s.next();
      } else if (e.key === "Escape") s.select(null);
      else if (e.key === "g") s.setMode("guided");
      else if (e.key === "m") s.setMode("manual");
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);
}
