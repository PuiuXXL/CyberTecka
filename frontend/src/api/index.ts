// Consola citeste numai laboratorul real (Security Nodes + PostgreSQL + agenti).

import type { SystemAdapter } from "./adapter";
import { LiveAdapter } from "./live/liveAdapter";

export type { AdapterSink, SystemAdapter } from "./adapter";

export function createAdapter(): SystemAdapter {
  return new LiveAdapter();
}
