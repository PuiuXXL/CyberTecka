// Adaptorul live. Doua canale complementare:
//  - `GET /status` la 1,5 s: starea curenta (sincronizare initiala si recuperare);
//  - `GET /stream` (SSE): jurnalul de audit si telemetria reala, cu reluare
//    de la ultimul cursor dupa o intrerupere.
// Actiunile trec prin `POST /action` cu token-ul sesiunii.

import type { AdapterSink, SystemAdapter } from "@/api/adapter";
import type { AuditDto, TelemetryDto } from "@/domain/feed";
import type { ActionRequest, ActionResult } from "@/domain/scenarios";
import type { DeviceDetail, SystemSnapshot } from "@/domain/types";
import { mapDetail, mapStatus, type BridgeDetailDto, type BridgeStatusDto } from "./mapping";

const POLL_MS = 1_500;
const BASE = import.meta.env.VITE_LIVE_API ?? "/api/live";

interface FeedDto {
  audit: AuditDto[];
  telemetry: TelemetryDto[];
}

export class LiveAdapter implements SystemAdapter {
  readonly source = "live" as const;
  private sink?: AdapterSink;
  private timer?: ReturnType<typeof setTimeout>;
  private stream?: EventSource;
  private prev?: SystemSnapshot;
  private token?: string;
  private stopped = false;
  private streamLive = false;
  private polling = false;
  private cursor = { audit: 0, telemetry: 0, any: false };

  start(sink: AdapterSink): void {
    this.sink = sink;
    this.stopped = false;
    sink.connection({ state: "connecting" });
    void this.poll();
    this.openStream();
  }

  stop(): void {
    this.stopped = true;
    clearTimeout(this.timer);
    this.stream?.close();
    this.stream = undefined;
    this.sink = undefined;
  }

  refresh(): void {
    if (this.stopped || this.polling) return;
    clearTimeout(this.timer);
    void this.poll();
  }

  async detail(deviceName: string, deviceId: string): Promise<DeviceDetail | { error: string }> {
    try {
      const res = await fetch(`${BASE}/detail?device=${encodeURIComponent(deviceName)}`, { cache: "no-store" });
      if (!res.ok) return { error: `bridge answered ${res.status}` };
      return mapDetail((await res.json()) as BridgeDetailDto, deviceId, Date.now());
    } catch (e) {
      return { error: (e as Error).message };
    }
  }

  async act(request: ActionRequest): Promise<ActionResult> {
    const target = "node" in request ? request.node : request.device;
    const fail = (message: string): ActionResult => ({ ok: false, action: request.action, target, message, at: new Date().toISOString() });
    try {
      for (let attempt = 0; attempt < 2; attempt++) {
        this.token ??= ((await (await fetch(`${BASE}/session`, { cache: "no-store" })).json()) as { token: string }).token;
        const res = await fetch(`${BASE}/action`, {
          method: "POST",
          headers: { "Content-Type": "application/json", "X-Lab-Token": this.token },
          body: JSON.stringify(request),
        });
        // Token-ul se schimba la repornirea serverului de dezvoltare.
        if (res.status === 401 && attempt === 0) {
          this.token = undefined;
          continue;
        }
        const body = (await res.json()) as ActionResult | { error: string };
        return "error" in body ? fail(body.error) : body;
      }
      return fail("session token rejected");
    } catch (e) {
      return fail(`bridge not reachable (${(e as Error).message})`);
    }
  }

  private openStream(): void {
    if (this.stopped) return;
    const q = this.cursor.any ? `?after_audit=${this.cursor.audit}&after_telemetry=${this.cursor.telemetry}` : "";
    const es = new EventSource(`${BASE}/stream${q}`);
    this.stream = es;
    const onFeed = (backlog: boolean) => (ev: MessageEvent<string>) => {
      const d = JSON.parse(ev.data) as FeedDto;
      for (const a of d.audit) this.cursor.audit = Math.max(this.cursor.audit, a.id);
      for (const t of d.telemetry) this.cursor.telemetry = Math.max(this.cursor.telemetry, t.id);
      this.cursor.any = true;
      this.sink?.feed(d.audit, d.telemetry, backlog);
    };
    es.addEventListener("backlog", onFeed(true));
    es.addEventListener("feed", onFeed(false));
    es.addEventListener("state", (ev: MessageEvent<string>) => {
      this.streamLive = (JSON.parse(ev.data) as { reachable: boolean }).reachable;
    });
    es.onerror = () => {
      // Reluare explicita de la cursor (nu ne bazam pe `Last-Event-ID`).
      this.streamLive = false;
      es.close();
      if (!this.stopped) setTimeout(() => this.openStream(), 1_500);
    };
  }

  private async poll(): Promise<void> {
    this.polling = true;
    try {
      const res = await fetch(`${BASE}/status`, { cache: "no-store" });
      if (!res.ok) throw new Error(`bridge answered ${res.status}`);
      const dto = (await res.json()) as BridgeStatusDto;
      if (this.stopped) return;
      const reachable = dto.nodes.filter((n) => n.reachable).length;
      const next = mapStatus(dto, this.prev);
      this.prev = next;
      this.sink?.snapshot(next);
      this.sink?.connection(
        reachable === 0
          ? { state: "error", detail: "No Security Node reachable. Start the lab with backend/scripts/demo-up.sh." }
          : {
              state: "ok",
              detail: `${reachable}/${dto.nodes.length} nodes · database ${dto.database}`,
              stream: this.streamLive ? "live" : "reconnecting",
            },
      );
    } catch (e) {
      if (this.stopped) return;
      this.sink?.connection({
        state: "error",
        detail: `Live API not reachable (${(e as Error).message}). Run the console with "npm run dev" next to the lab.`,
      });
    }
    this.polling = false;
    if (!this.stopped) this.timer = setTimeout(() => void this.poll(), POLL_MS);
  }
}
