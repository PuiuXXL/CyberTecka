// Starea UI-ului: ce a trimis adaptorul + selectia si vederea curenta.

import { create } from "zustand";
import { createAdapter, type AdapterSink, type SystemAdapter } from "@/api";
import type { ScenarioProgress } from "@/domain/scenarios";
import type { ConnectionStatus, SystemEvent, SystemSnapshot, Tone } from "@/domain/types";

export type View = "overview" | "crypto" | "incidents";

export interface Pulse {
  id: number;
  from: string;
  to: string;
  tone: Tone;
  delay: number;
}

export interface AccessFlash {
  id: number;
  deviceId: string;
  granted: boolean;
}

interface ConsoleState {
  adapter: SystemAdapter;
  snapshot: SystemSnapshot | null;
  events: SystemEvent[];
  connection: ConnectionStatus;
  scenario: ScenarioProgress | null;
  pulses: Pulse[];
  access: AccessFlash[];
  view: View;
  selectedId: string | null;
  connect(): () => void;
  setView(view: View): void;
  select(deviceId: string | null): void;
}

const MAX_EVENTS = 250;
export const PULSE_MS = 1_300;
const ACCESS_MS = 3_200;
let nextId = 1;

export const useConsole = create<ConsoleState>((set, get) => {
  const sink = (adapter: SystemAdapter): AdapterSink => {
    // Ignora mesajele unui adaptor oprit intre timp.
    const live = () => get().adapter === adapter;
    return {
      snapshot: (snapshot) => live() && set({ snapshot }),
      events: (incoming, replace) =>
        live() &&
        set((s) => ({
          events: incoming
            .concat(replace ? [] : s.events)
            .sort((a, b) => b.at - a.at)
            .slice(0, MAX_EVENTS),
        })),
      scenario: (scenario) => live() && set({ scenario }),
      connection: (connection) => live() && set({ connection }),
      signal: (sig) => {
        if (!live()) return;
        if (sig.kind === "pulse") {
          const created = Array.from({ length: sig.count ?? 1 }, (_, i) => ({
            id: nextId++,
            from: sig.from,
            to: sig.to,
            tone: sig.tone,
            delay: i * 220,
          }));
          set((s) => ({ pulses: [...s.pulses, ...created] }));
          const ids = new Set(created.map((p) => p.id));
          setTimeout(
            () => set((s) => ({ pulses: s.pulses.filter((p) => !ids.has(p.id)) })),
            PULSE_MS + created.length * 220 + 100,
          );
        } else {
          const flash = { id: nextId++, deviceId: sig.deviceId, granted: sig.granted };
          set((s) => ({ access: [...s.access.filter((a) => a.deviceId !== sig.deviceId), flash] }));
          setTimeout(() => set((s) => ({ access: s.access.filter((a) => a.id !== flash.id) })), ACCESS_MS);
        }
      },
    };
  };

  return {
    adapter: createAdapter(),
    snapshot: null,
    events: [],
    connection: { state: "connecting" },
    scenario: null,
    pulses: [],
    access: [],
    view: "overview",
    selectedId: null,

    connect() {
      const adapter = get().adapter;
      adapter.start(sink(adapter));
      return () => adapter.stop();
    },


    setView: (view) => set({ view }),
    select: (selectedId) => {
      set({ selectedId });
      const { adapter, snapshot } = get();
      const name = snapshot?.devices.find((d) => d.id === selectedId)?.name;
      if (name) void adapter.loadCommands?.(name);
    },
  };
});

/** Dispozitivul dupa id (selector stabil). */
export const useDevice = (id: string | null | undefined) =>
  useConsole((s) => (id ? s.snapshot?.devices.find((d) => d.id === id) : undefined));
