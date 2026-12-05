// Adaptorul live: citeste starea reala prin puntea de dezvoltare
// (`server/adminBridge.ts`) si deduce evenimentele din diferente.

import type { AdapterSink, SystemAdapter } from "@/api/adapter";
import type { CommandRecord, SystemSnapshot } from "@/domain/types";
import { diff } from "./diff";
import { mapCommands, mapStatus, type BridgeStatusDto, type CommandInfoDto } from "./mapping";

const POLL_MS = 1_500;
const BASE = import.meta.env.VITE_LIVE_API ?? "/api/live";

let seq = 0;
const eventId = () => `live-${Date.now().toString(36)}-${(seq++).toString(36)}`;

export class LiveAdapter implements SystemAdapter {
  readonly scenarios = null;
  private sink?: AdapterSink;
  private timer?: ReturnType<typeof setTimeout>;
  private prev?: SystemSnapshot;
  private commands: CommandRecord[] = [];
  private stopped = false;

  start(sink: AdapterSink): void {
    this.sink = sink;
    this.stopped = false;
    sink.connection({ state: "connecting" });
    sink.events([], true);
    void this.poll();
  }

  stop(): void {
    this.stopped = true;
    clearTimeout(this.timer);
    this.sink = undefined;
  }

  async loadCommands(deviceName: string): Promise<void> {
    const device = this.prev?.devices.find((d) => d.name === deviceName);
    if (!device) return;
    const res = await fetch(`${BASE}/commands?device=${encodeURIComponent(deviceName)}`);
    if (!res.ok) return;
    const body = (await res.json()) as { commands: CommandInfoDto[] };
    this.commands = [...this.commands.filter((c) => c.deviceId !== device.id), ...mapCommands(device.id, body.commands)];
    if (this.prev) this.sink?.snapshot({ ...this.prev, commands: this.commands });
  }

  private async poll(): Promise<void> {
    try {
      const res = await fetch(`${BASE}/status`, { cache: "no-store" });
      if (!res.ok) throw new Error(`bridge answered ${res.status}`);
      const dto = (await res.json()) as BridgeStatusDto;
      if (this.stopped) return;
      this.apply(dto);
    } catch (e) {
      if (this.stopped) return;
      this.sink?.connection({
        state: "error",
        detail: `Live API not reachable (${(e as Error).message}). Run the console with "npm run dev" next to the lab.`,
      });
    }
    if (!this.stopped) this.timer = setTimeout(() => void this.poll(), POLL_MS);
  }

  private apply(dto: BridgeStatusDto): void {
    const reachable = dto.nodes.filter((n) => n.reachable).length;
    const next = mapStatus(dto, this.commands);
    if (reachable === 0) {
      this.sink?.connection({
        state: "error",
        detail: "No Security Node reachable. Start the lab with backend/scripts/demo-up.sh.",
      });
    } else {
      this.sink?.connection({
        state: "ok",
        detail: `${reachable}/${dto.nodes.length} nodes · database ${dto.database}`,
      });
    }
    if (this.prev) {
      const { events, signals } = diff(this.prev, next);
      if (events.length) this.sink?.events(events.map((e) => ({ ...e, id: eventId(), at: next.at })));
      for (const s of signals) this.sink?.signal(s);
    } else if (reachable > 0) {
      this.sink?.events([
        {
          id: eventId(),
          at: next.at,
          kind: "lab",
          tone: "neutral",
          title: "Connected to the live lab",
          detail: `${next.devices.length} devices · ${reachable} nodes reachable`,
        },
      ]);
    }
    this.prev = next;
    this.sink?.snapshot(next);
  }
}
