// Stratul de adaptare: UI-ul vorbeste doar cu aceasta interfata; sursa de
// date (laboratorul real) se poate inlocui fara a atinge componentele.

import type { ScenarioControl, ScenarioProgress } from "@/domain/scenarios";
import type { ConnectionStatus, Signal, SystemEvent, SystemSnapshot } from "@/domain/types";

export interface AdapterSink {
  snapshot(s: SystemSnapshot): void;
  /** `replace` inlocuieste istoricul (de exemplu la reconectare). */
  events(e: SystemEvent[], replace?: boolean): void;
  signal(s: Signal): void;
  scenario(p: ScenarioProgress | null): void;
  connection(c: ConnectionStatus): void;
}

export interface SystemAdapter {
  /** `null` cand scenariile nu pot fi declansate din consola. */
  readonly scenarios: ScenarioControl | null;
  start(sink: AdapterSink): void;
  stop(): void;
  /** Istoricul comenzilor unui dispozitiv, la cerere. */
  loadCommands?(deviceName: string): Promise<void>;
}
