// Ceasurile prezentarii. Afecteaza numai explicatiile: redarea pas cu pas a
// unei tranzactii deja observate si trecerea la urmatorul moment ghidat.

import { useEffect } from "react";
import { useConsole } from "@/store/console";

const STEP_MS = 1_150;
const MOMENT_MS = 8_000;
const AFTER_REPLAY_MS = 3_500;

export function usePresentation(): void {
  const paused = useConsole((s) => s.paused);
  const speed = useConsole((s) => s.speed);
  const mode = useConsole((s) => s.mode);
  const replayTx = useConsole((s) => s.replay?.transaction);
  const replayDone = useConsole((s) => (s.replay ? s.replay.shown >= 7 : true));
  const currentKey = useConsole((s) => s.current?.key);
  const currentHasReplay = useConsole((s) => !!s.current?.transaction && s.replay?.transaction === s.current.transaction);

  // Redarea: un mesaj observat la fiecare pas.
  useEffect(() => {
    if (!replayTx || replayDone || paused) return;
    const t = setInterval(() => useConsole.getState().advanceReplay(), STEP_MS / speed);
    return () => clearInterval(t);
  }, [replayTx, replayDone, paused, speed]);

  // Modul ghidat: dupa un timp de citire, urmatorul moment din coada.
  useEffect(() => {
    if (mode !== "guided" || !currentKey || paused) return;
    if (currentHasReplay && !replayDone) return;
    const t = setTimeout(() => useConsole.getState().next(), (currentHasReplay ? AFTER_REPLAY_MS : MOMENT_MS) / speed);
    return () => clearTimeout(t);
  }, [mode, currentKey, paused, speed, currentHasReplay, replayDone]);
}
