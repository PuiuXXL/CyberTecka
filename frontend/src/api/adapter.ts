// Stratul de adaptare: UI-ul vorbeste doar cu aceasta interfata. Sursa de
// date este o dimensiune explicita (`source`), afisata permanent; consola nu
// inlocuieste niciodata tacit datele live cu o simulare.

import type { AuditDto, TelemetryDto } from "@/domain/feed";
import type { ActionRequest, ActionResult } from "@/domain/scenarios";
import type { ConnectionStatus, DeviceDetail, SystemSnapshot } from "@/domain/types";

export interface AdapterSink {
  snapshot(s: SystemSnapshot): void;
  /** Un lot din fluxul real. `backlog` = istoric citit la conectare, nu evenimente noi. */
  feed(audit: AuditDto[], telemetry: TelemetryDto[], backlog: boolean): void;
  connection(c: ConnectionStatus): void;
}

export interface SystemAdapter {
  /** Sursa datelor. Singura implementata: laboratorul real. */
  readonly source: "live";
  start(sink: AdapterSink): void;
  stop(): void;
  /** Citeste starea acum (dupa o intrare noua in flux), fara a astepta urmatorul ciclu. */
  refresh(): void;
  /** Detaliile unui dispozitiv (conexiune, baseline, incidente, restaurare, manifest observat). */
  detail(deviceName: string, deviceId: string): Promise<DeviceDetail | { error: string }>;
  /** O actiune de laborator. Raspunsul este al puntii, nu o presupunere. */
  act(request: ActionRequest): Promise<ActionResult>;
}
