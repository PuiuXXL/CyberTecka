// Istoricul incidentelor si raportul exportat. Functii pure: faptele vin din
// inregistrarea incidentului pe nod, din urmele de scanare pastrate de agent si
// din jurnalul de audit vazut de consola. Ce lipseste se spune, nu se completeaza.
// Raportul HTML este autonom (fara scripturi, fara resurse externe) si fiecare
// valoare inserata trece prin `escapeHtml`: caile si numele vin de la endpoint-uri.

import {
  actorOf,
  approvedPaths,
  baselineAt,
  burstRows,
  isBehavior,
  isRefused,
  isReplayable,
  isUsb,
  policyVersionFor,
  processOnly,
  ransomExtensions,
  scriptFor,
  stoppedAfter,
} from "./analysis";
import { behaviorLabel, behaviorRule, incidentLabel } from "./feed";
import { integrityTones, type IntegrityTone } from "./integrity";
import { buildTree, type MerkleTree } from "./merkle";
import { isAccessBlocked, STATE_META } from "./policy";
import type { DeviceDetail, EndpointDevice, FeedItem, FileVerdict, IncidentView, ProcessInfoView, ScanTraceView } from "./types";

// --- Regula de ascundere dupa reparare ---

/**
 * Ultimul incident este inchis, accesul nu mai este blocat, nu ruleaza nicio
 * redare si nimic nou nu s-a intamplat dupa inchidere (nicio urma redabila,
 * nicio analiza de fisier mai noua). Atunci arborele si analiza raman numai in
 * istoric. Urmele de restaurare sau inventarul initial nu sunt "ceva nou".
 */
export function repairedAndQuiet(
  device: Pick<EndpointDevice, "state">,
  detail: Pick<DeviceDetail, "incidents" | "traces" | "fileScans">,
  replaying: boolean,
): boolean {
  if (replaying || isAccessBlocked(device.state) || detail.incidents.length === 0) return false;
  if (detail.incidents.some((i) => !i.resolvedAt)) return false;
  const latest = detail.incidents.reduce((a, b) => (b.openedAt > a.openedAt ? b : a));
  const since = latest.resolvedAt!;
  return !detail.traces.some((t) => isReplayable(t) && t.at > since) && !detail.fileScans.some((f) => f.occurredAt > since);
}

// --- Potrivirea incident <-> urma agentului ---

/** Evenimentele trimise de agent din aceasta scanare: integritatea, analizele fisierelor, analiza stick-ului, detectia comportamentala. */
export const traceEventIds = (t: ScanTraceView): string[] =>
  [t.behavior?.eventId, t.integrityEvent, ...t.analyses.map((a) => a.eventId), t.media?.eventId, t.refused?.eventId].filter((x): x is string => !!x);

/** Urma scanarii care a produs evenimentul ce a deschis incidentul, daca agentul o mai pastreaza. */
export function traceForIncident(incident: Pick<IncidentView, "eventId">, traces: ScanTraceView[]): ScanTraceView | undefined {
  return traces.find((t) => traceEventIds(t).includes(incident.eventId));
}

/** Evenimentele care au, prin constructie, o urma de scanare pe agent. */
export const hasTraceByDesign = (incident: Pick<IncidentView, "event">) =>
  incident.event.kind === "file_integrity" || incident.event.kind === "file_scan" || incident.event.kind === "usb_scan" || incident.event.kind === "behavior";

// --- Severitatea (politica fixa a nodului, `security-node/src/policy.rs`) ---

export type IncidentSeverity = "quarantined" | "suspicious" | "unclassified";

const SEVERITY: Record<string, IncidentSeverity> = {
  unapproved_change: "quarantined",
  unsafe_entry: "quarantined",
  malware_detected: "quarantined",
  usb_malicious: "quarantined",
  suspicious_file: "suspicious",
  usb_suspicious: "suspicious",
  usb_unknown: "suspicious",
  url_blocked: "suspicious",
};
/** Severitatea dupa tipul incidentului; `behavior_<regula>` (politica v5) o ia din verdictul detectiei. */
export const incidentSeverity = (kind: string, event?: Record<string, unknown>): IncidentSeverity => {
  if (behaviorRule(kind)) return event?.verdict === "malicious" ? "quarantined" : event?.verdict === "suspicious" ? "suspicious" : "unclassified";
  return SEVERITY[kind] ?? "unclassified";
};
export const SEVERITY_LABEL: Record<IncidentSeverity, string> = { quarantined: "Quarantine", suspicious: "Suspicious", unclassified: "Unclassified" };

// --- Ce s-a detectat (din evenimentul inregistrat de nod) ---

export interface ReportCheck {
  id: string;
  title: string;
  passed: boolean;
  severity: FileVerdict;
  mitre?: string;
  detail?: string;
}

export interface Detection {
  summary: string;
  facts: { label: string; value: string; mono?: boolean }[];
  files: { path: string; change: string }[];
  failed: ReportCheck[];
  mitre: string[];
  verdict?: FileVerdict;
  /** Detectie comportamentala: ce a vazut regula. */
  evidence?: string[];
  /** Detectie comportamentala: ce a facut agentul local. */
  response?: string[];
}

const str = (v: unknown): string | undefined =>
  typeof v === "string" ? v : typeof v === "number" || typeof v === "boolean" ? String(v) : undefined;
const rec = (v: unknown): Record<string, unknown> => (v && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : {});
const arr = (v: unknown): unknown[] => (Array.isArray(v) ? v : []);
const VERDICTS: FileVerdict[] = ["clean", "suspicious", "malicious"];
const verdictOf = (v: unknown): FileVerdict | undefined => (VERDICTS.includes(v as FileVerdict) ? (v as FileVerdict) : undefined);
const short = (h?: string, n = 12) => (h ? h.slice(0, n) : "—");
const fileName = (p: string) => p.split("/").pop() ?? p;
const plural = (n: number, one: string) => `${n} ${one}${n === 1 ? "" : "s"}`;
const ms = (us: number) => (us < 1000 ? `${us} µs` : `${(us / 1000).toFixed(1)} ms`);

function checksOf(v: unknown): ReportCheck[] {
  return arr(v).map((x) => {
    const c = rec(x);
    return {
      id: str(c.id) ?? "",
      title: str(c.title) ?? str(c.id) ?? "check",
      passed: c.passed === true,
      severity: verdictOf(c.severity) ?? "suspicious",
      mitre: str(c.mitre),
      detail: str(c.detail),
    };
  });
}

const techniques = (cs: { passed: boolean; mitre?: string }[]) => [...new Set(cs.filter((c) => !c.passed && c.mitre).map((c) => c.mitre!))];

function usbFacts(d: Record<string, unknown>) {
  const facts: Detection["facts"] = [{ label: "Device", value: `${str(d.vendor_id) ?? "?"}:${str(d.product_id) ?? "?"}`, mono: true }];
  if (str(d.serial)) facts.push({ label: "Serial", value: str(d.serial)!, mono: true });
  if (str(d.device_type)) facts.push({ label: "Type", value: str(d.device_type)!, mono: true });
  if (str(d.devpath)) facts.push({ label: "Device path", value: str(d.devpath)!, mono: true });
  return facts;
}

export function detectionOf(incident: Pick<IncidentView, "event">): Detection {
  const ev = incident.event;
  const kind = str(ev.kind) ?? "unknown";
  const empty = { facts: [], files: [], failed: [], mitre: [] };
  switch (kind) {
    case "file_integrity": {
      const files = arr(ev.changes).map((c) => ({ path: str(rec(c).path) ?? "?", change: str(rec(c).change) ?? "changed" }));
      return {
        ...empty,
        summary: `${plural(files.length, "change")} in the monitored directory`,
        files,
        facts: [
          { label: "New root", value: str(ev.root) ?? "not reported", mono: true },
          ...(ev.truncated === true ? [{ label: "Changes", value: "list truncated by the agent" }] : []),
        ],
      };
    }
    case "file_scan": {
      const checks = checksOf(ev.checks);
      const path = str(ev.path) ?? "?";
      const verdict = verdictOf(ev.verdict);
      return {
        summary: `${path} · ${verdict ?? "no verdict"}`,
        files: [{ path, change: str(ev.change) ?? "changed" }],
        facts: [
          { label: "File", value: path, mono: true },
          { label: "Change", value: str(ev.change) ?? "not reported" },
          { label: "Size", value: str(ev.size) !== undefined ? `${str(ev.size)} B` : "not reported" },
          { label: "SHA-256", value: str(ev.sha256) ?? "not reported", mono: true },
          { label: "Isolation", value: ev.contained === true ? "isolated by the agent at detection" : "not isolated at detection" },
          { label: "Ruleset", value: str(ev.ruleset) ?? "not reported", mono: true },
        ],
        failed: checks.filter((c) => !c.passed),
        mitre: techniques(checks),
        verdict,
      };
    }
    case "usb_scan": {
      const d = rec(ev.device);
      const checks = checksOf(ev.checks);
      const verdict = verdictOf(ev.verdict);
      const interfaces = arr(ev.interfaces).map(str).filter(Boolean).join(" · ");
      return {
        summary: `USB ${str(d.vendor_id) ?? "?"}:${str(d.product_id) ?? "?"} · ${verdict ?? "no verdict"}`,
        files: [],
        facts: [
          ...usbFacts(d),
          { label: "Action", value: str(ev.action) ?? "not reported" },
          ...(interfaces ? [{ label: "Interfaces", value: interfaces, mono: true }] : []),
          { label: "Files", value: str(ev.files) ?? "not reported" },
          { label: "Content root", value: str(ev.content_root) ?? "not reported", mono: true },
          { label: "Inventory root", value: str(ev.inventory_root) ?? "not reported", mono: true },
          ...(ev.simulated === true ? [{ label: "Origin", value: "lab-simulated device" }] : []),
        ],
        failed: checks.filter((c) => !c.passed),
        mitre: techniques(checks),
        verdict,
      };
    }
    case "usb": {
      const d = rec(ev.device);
      return {
        ...empty,
        summary: `USB ${str(d.vendor_id) ?? "?"}:${str(d.product_id) ?? "?"} not on the allowlist`,
        facts: [
          ...usbFacts(d),
          { label: "Allowlist", value: str(ev.verdict) ?? "not reported" },
          { label: "Scope", value: "identifiers only, no content scan" },
          ...(ev.simulated === true ? [{ label: "Origin", value: "lab fixture" }] : []),
        ],
      };
    }
    case "url":
      return {
        ...empty,
        summary: `${str(ev.host) ?? "?"} is on the local blocklist`,
        facts: [
          { label: "Host", value: str(ev.host) ?? "not reported", mono: true },
          { label: "URL", value: str(ev.sanitized_url) ?? "not reported", mono: true },
          { label: "Verdict", value: str(ev.verdict) ?? "not reported" },
          { label: "List version", value: str(ev.list_version) ?? "not reported" },
        ],
      };
    case "behavior": {
      const rule = str(ev.rule_id) ?? "?";
      const verdict = verdictOf(ev.verdict);
      const process = rec(ev.process);
      const lineage = arr(ev.lineage).map(rec).filter((p) => str(p.pid));
      const procText = (p: Record<string, unknown>) => `pid ${str(p.pid) ?? "?"}${str(p.exe) ? ` · ${str(p.exe)}` : ""}`;
      return {
        summary: `${behaviorLabel(rule, ev)} · ${verdict ?? "no verdict"}`,
        files: arr(ev.paths).map((p) => ({ path: str(p) ?? "?", change: rule === "persistence" ? "written (lab home)" : "involved" })),
        facts: [
          { label: "Rule", value: `${rule} · ${str(ev.title) ?? ""}` },
          { label: "Verdict", value: verdict ?? "not reported" },
          {
            label: "Process",
            value: ev.process ? `${procText(process)}${str(process.cmdline) ? ` · ${str(process.cmdline)}` : ""}` : "not attributed",
          },
          ...(lineage.length ? [{ label: "Lineage", value: [...lineage.map(procText), ev.process ? `pid ${str(process.pid) ?? "?"}` : "?"].join(" → ") }] : []),
        ],
        failed: [],
        mitre: arr(ev.mitre).map(str).filter((x): x is string => !!x),
        verdict,
        evidence: arr(ev.evidence).map(str).filter((x): x is string => !!x),
        response: arr(ev.response).map(str).filter((x): x is string => !!x),
      };
    }
    case "scan_failed":
      return {
        ...empty,
        summary: str(ev.reason) ?? "Integrity scan failed",
        facts: [{ label: "Violation", value: ev.violation === true ? "unsafe entry or limit exceeded" : "transient" }],
      };
    default:
      return { ...empty, summary: `Event ${kind}` };
  }
}

// --- Raspunsul: momentele inregistrate ---

export interface TimelineEntry {
  at: number;
  title: string;
  detail?: string;
  /** `incident` = inregistrarea incidentului pe nod; `audit` = jurnalul de audit vazut de consola. */
  source: "incident" | "audit";
}

/** Actiunile de audit care descriu raspunsul (incidentul insusi vine din inregistrarea lui). */
const RESPONSE_KINDS = new Set([
  "state_changed",
  "command_created",
  "restore_verified",
  "restore_failed",
  "restore_removed_file",
  "session_started",
  "snapshot_complete",
  "snapshot_failed",
  "baseline_approved",
  "reintegration_refused",
  "lab_reset",
  "revoked",
  "process_kill_requested",
  "process_killed",
  "process_kill_refused",
  "persistence_removal_requested",
  "persistence_removed",
  "net_isolation_engaged",
  "net_isolation_reasserted",
  "net_isolation_adopted",
  "net_connection_refused",
  "net_release_requested",
  "net_release_refused",
  "net_isolation_lifted",
]);

/**
 * Cronologia unui incident: detectia si inchiderea din inregistrarea nodului,
 * intre ele intrarile de audit ale dispozitivului vazute de consola, pana la
 * reintegrare (sau pana la incidentul urmator). `feedFrom` = de cand are consola
 * jurnal; pasii mai vechi nu sunt inventati.
 */
export function responseTimeline(
  incident: IncidentView,
  deviceId: string,
  feed: FeedItem[],
  next?: Pick<IncidentView, "openedAt">,
): { entries: TimelineEntry[]; feedFrom?: number } {
  const own = feed.filter((f) => f.provenance === "observed" && f.deviceId === deviceId && RESPONSE_KINDS.has(f.kind));
  const start = incident.openedAt - 1_000;
  let end = next ? next.openedAt : Number.POSITIVE_INFINITY;
  if (incident.resolvedAt) {
    const back = own
      .filter((f) => f.kind === "state_changed" && f.at >= incident.resolvedAt! && f.at < end && /→ trusted$/.test(f.title))
      .sort((a, b) => a.at - b.at)[0];
    end = Math.min(end, back ? back.at + 1 : incident.resolvedAt + 1_000);
  }
  const entries: TimelineEntry[] = [
    { at: incident.occurredAt, title: "Event recorded by the agent", detail: incidentLabel(incident.kind, incident.event), source: "incident" },
    { at: incident.openedAt, title: "Incident opened by the node", detail: incidentLabel(incident.kind, incident.event), source: "incident" },
    ...own.filter((f) => f.at >= start && f.at <= end).map((f) => ({ at: f.at, title: f.title, detail: f.detail, source: "audit" as const })),
  ];
  if (incident.resolvedAt)
    entries.push({ at: incident.resolvedAt, title: "Marked remediated", detail: incident.resolvedBy ? `by ${incident.resolvedBy}` : undefined, source: "incident" });
  entries.sort((a, b) => a.at - b.at || (a.source === "incident" ? -1 : 1));
  const feedFrom = feed.length ? Math.min(...feed.map((f) => f.at)) : undefined;
  return { entries, feedFrom };
}

// --- Analiza pas cu pas, ca text (pentru raport) ---

export interface AnalysisStepText {
  title: string;
  state: "done" | "failed" | "missing";
  at?: number;
  lines: string[];
}

const RANK: Record<FileVerdict, number> = { clean: 0, suspicious: 1, malicious: 2 };
const worst = (vs: FileVerdict[]) => vs.reduce<FileVerdict>((w, v) => (RANK[v] > RANK[w] ? v : w), "clean");
const procLine = (p: Pick<ProcessInfoView, "name" | "pid">) => `${p.name} (pid ${p.pid})`;
const checkLine = (c: { passed: boolean; title: string; mitre?: string; detail?: string; severity: FileVerdict }) =>
  c.passed ? `✓ ${c.title}` : `✗ ${c.title}${c.mitre ? ` · ${c.mitre}` : ""} · ${c.severity}${c.detail ? ` · ${c.detail}` : ""}`;

function recomputed(now?: MerkleTree, before?: MerkleTree): number {
  if (!now) return 0;
  return now.levels.reduce((n, level, d) => n + level.filter((h, i) => before?.levels[d]?.[i] !== h).length, 0);
}

/** Aceiasi pasi ca redarea din "Change analysis", cu datele urmei, toti vizibili. */
export function analysisSteps(
  trace: ScanTraceView,
  detail: DeviceDetail,
  incident?: IncidentView,
  trees: { prev?: MerkleTree; obs?: MerkleTree } = {},
): AnalysisStepText[] {
  const approved = approvedPaths(detail, trace);
  const usb = isUsb(trace);
  const media = trace.media;
  const ids = new Set(traceEventIds(trace));
  const atNode = [
    ...detail.behaviors.filter((f) => ids.has(f.eventId)),
    ...detail.fileScans.filter((f) => ids.has(f.eventId)),
    ...(detail.netRefused ?? []).filter((f) => ids.has(f.eventId)),
  ];
  const behavior = isBehavior(trace) ? trace.behavior : undefined;
  const burst = behavior?.burst;
  const act = behavior?.activity;
  const net = act?.network;
  const refused = isRefused(trace) ? trace.refused : undefined;
  const conn = (c: { proto: string; local: string; remote: string; state: string; ioc?: string; refused: boolean }) =>
    `${c.proto} ${c.local} → ${c.remote} · ${c.state}${c.ioc ? ` · ${c.ioc}` : ""}${c.refused ? " · refused" : ""}`;
  return scriptFor(trace, approved).map((step): AnalysisStepText => {
    const a = step.analysis !== undefined ? trace.analyses[step.analysis] : undefined;
    const stage = (s: string) => a?.checks.filter((c) => c.stage === s) ?? [];
    const pass = (cs: { passed: boolean }[]): "done" | "failed" => (cs.every((c) => c.passed) ? "done" : "failed");
    switch (step.kind) {
      case "usb_seen":
        return {
          title: trace.cause === "usb_detached" ? "USB device removed" : "USB device attached",
          state: "done",
          at: trace.at,
          lines: media ? [`${media.device.label} · ${media.device.vendorId}:${media.device.productId}${media.device.serial ? ` · serial ${media.device.serial}` : ""}`] : [],
        };
      case "identify":
        return {
          title: "Identify the device",
          state: "done",
          lines: media ? [`${media.device.manufacturer} · ${media.device.product}`, `interfaces ${media.device.interfaces.join(" · ")}`, `leaf path ${media.device.leafPath}`] : [],
        };
      case "content":
        return { title: "Hash the stick's content", state: "done", lines: [`${media?.content.entries.length ?? 0} files · content root ${short(media?.content.root)}`] };
      case "device": {
        const cs = (media?.deviceChecks ?? []).filter((c) => c.id !== "usb.content");
        return { title: "Device checks", state: pass(cs), lines: cs.map(checkLine) };
      }
      case "files":
        return {
          title: "Files on the stick",
          state: trace.analyses.every((x) => x.verdict === "clean") ? "done" : "failed",
          lines: trace.analyses.length
            ? trace.analyses.map((x) => `${x.path} · ${x.verdict}${x.verdict !== "clean" ? ` · failed ${x.checks.filter((c) => !c.passed).map((c) => c.id).join(", ")}` : ""}`)
            : ["No files."],
        };
      case "seen":
        return { title: "Change seen", state: "done", at: trace.at, lines: [`${plural(trace.changes.length, "change")} since the previous scan`] };
      case "leaf":
        return {
          title: "Hash the new content",
          state: "done",
          lines: trace.changes.map((c) => {
            if (c.change === "removed") return `${c.path} · removed`;
            const leaf = trees.obs?.leaves.find((l) => l.path === c.path);
            const entry = trace.observed.entries.find((e) => e.path === c.path);
            return `${c.path} · sha256 ${short(entry?.file_hash)}${leaf ? ` → leaf ${short(leaf.hash)}` : ""}`;
          }),
        };
      case "rebuild": {
        const total = trees.obs ? trees.obs.levels.reduce((n, l) => n + l.length, 0) : undefined;
        return {
          title: usb ? "Rebuild the hardware inventory" : "Rebuild the tree",
          state: "done",
          lines: [
            total !== undefined
              ? `${recomputed(trees.obs, trees.prev)} of ${total} nodes recomputed${usb ? "" : ` · ${ms(trace.manifestUs)}`}`
              : `${trace.observed.entries.length} leaves`,
          ],
        };
      }
      case "roots": {
        if (usb)
          return {
            title: "Compare the inventory roots",
            state: "done",
            lines: [
              `before ${short(trace.previous?.root)}`,
              `now ${short(trace.observed.root)} ${trace.observed.root === trace.previous?.root ? "= before" : "≠ before"}`,
              ...(trace.cause === "usb_attached"
                ? [
                    media?.seenBefore
                      ? media.seenBefore.root === media.content.root
                        ? `Stick seen before at ${stamp(media.seenBefore.at)} with the same content.`
                        : `Stick seen before at ${stamp(media.seenBefore.at)} with other content.`
                      : "First time this stick is seen on this endpoint.",
                  ]
                : []),
            ],
          };
        const base = baselineAt(detail, trace.at);
        const lines = [
          `previous scan ${short(trace.previous?.root)}`,
          `this scan ${short(trace.observed.root)} ${trace.observed.root === trace.previous?.root ? "= previous" : "≠ previous"}`,
        ];
        if (base) lines.push(`approved v${base.version} ${short(base.root)} ${base.root === trace.observed.root ? "= this scan" : "≠ this scan"}`);
        if (trees.obs) lines.push(trees.obs.root === trace.observed.root ? "Recomputed by the console: same root." : "Recomputed by the console: different root.");
        return { title: "Compare the roots", state: "done", lines };
      }
      case "diff":
        return {
          title: "Name the difference",
          state: trace.changes.some((c) => approved.has(c.path)) ? "failed" : "done",
          lines: trace.changes.map(
            (c) =>
              `${c.change === "added" ? "+" : c.change === "removed" ? "−" : "~"} ${c.path} · ${c.change}${approved.has(c.path) ? " · approved file" : c.change === "added" ? " · new, outside the baseline" : ""}`,
          ),
        };
      case "burst": {
        const span = burst ? (burst.lastAt - burst.firstAt) / 1000 : 0;
        return {
          title: "Burst of changes",
          state: burst && burst.affected >= burst.minFiles ? "failed" : "done",
          at: burst?.firstAt ?? trace.at,
          lines: [
            ...burstRows(burst?.files ?? []).map(
              ({ file: f, replacedBy }) =>
                `${f.change === "added" ? "+" : f.change === "removed" ? "−" : "~"} ${f.path}${replacedBy ? ` → ${replacedBy.path}` : ` · ${f.change === "added" ? "new" : f.change}`}`,
            ),
            ...(burst
              ? [
                  `${plural(burst.affected, "existing file")} rewritten, renamed or deleted ${span < 0.001 ? "in one scan" : `within ${span.toFixed(1)} s`} · rule: at least ${burst.minFiles} within ${burst.windowMs / 1000} s`,
                ]
              : []),
          ],
        };
      }
      case "measure": {
        const written = (burst?.files ?? []).filter((f) => f.change !== "removed");
        return {
          title: "Measure the new content",
          state: written.some((f) => f.encrypted) ? "failed" : "done",
          lines: written.map(
            (f) =>
              `${f.path} · ${f.entropy !== undefined ? `${f.entropy.toFixed(2)} bits/byte` : "not measured"}${f.size !== undefined ? ` · ${f.size} B` : ""} · ${
                f.encrypted ? "looks encrypted" : f.container ? `${f.container}: exempt` : f.size !== undefined && burst && f.size < burst.entropyMinBytes ? "too small to judge" : "plain content"
              }`,
          ),
        };
      }
      case "evidence": {
        const files = burst?.files ?? [];
        const exts = ransomExtensions(files);
        const notes = files.filter((f) => f.ransomNote);
        return {
          title: "Extensions and ransom note",
          state: exts.length || notes.length ? "failed" : "done",
          lines: [
            ...exts.map((e) => `${e.ext} · ${plural(e.files, "file")}${e.replacing ? ` · ${e.replacing === e.files ? "each" : e.replacing} replacing an existing file` : ""}`),
            ...notes.map((f) => `ransom note ${f.path}`),
            ...(exts.length || notes.length ? [] : ["No ransomware extension and no ransom note."]),
          ],
        };
      }
      case "rule":
        return {
          title: `Rule ${behavior?.ruleId ?? "?"} · ${behavior?.verdict ?? "?"}`,
          state: "failed",
          lines: [
            ...(burst
              ? [
                  `burst: ${burst.affected} existing files (at least ${burst.minFiles})`,
                  `encryption evidence: ${burst.evidenceFiles} new files (at least ${burst.minEvidence})`,
                  `ransom note: ${burst.files.some((f) => f.ransomNote) ? "yes" : "no"}`,
                ]
              : []),
            `MITRE ATT&CK ${behavior?.mitre.join(" · ") ?? ""}`,
          ],
        };
      case "respond":
        return {
          title: "Local response",
          state: "done",
          lines: [...(behavior?.response ?? []), ...(trace.afterContainment ? [`root now ${short(trace.afterContainment.root)}`] : [])],
        };
      case "entropy":
        return { title: "Content entropy", state: pass(stage("content")), lines: stage("content").map(checkLine) };
      case "owasp":
        return { title: `OWASP checks · ${fileName(a!.path)}`, state: pass(stage("owasp")), lines: stage("owasp").map(checkLine) };
      case "reputation":
        return { title: "Hash reputation", state: pass(stage("hash")), lines: stage("hash").map(checkLine) };
      case "yara":
        return { title: "YARA rules", state: pass(stage("yara")), lines: stage("yara").map(checkLine) };
      case "verdict": {
        if (usb) {
          const all = [...(media?.deviceChecks ?? []), ...trace.analyses.flatMap((x) => x.checks)];
          const v = media?.device.verdict ?? worst(all.filter((c) => !c.passed).map((c) => c.severity));
          const t = techniques(all);
          return { title: `Verdict · ${v}`, state: v === "clean" ? "done" : "failed", lines: [t.length ? `MITRE ATT&CK ${t.join(" · ")}` : "No check failed."] };
        }
        const t = techniques(a!.checks);
        return {
          title: `Verdict · ${a!.verdict}`,
          state: a!.verdict === "clean" ? "done" : "failed",
          lines: [`${t.length ? `MITRE ATT&CK ${t.join(" · ")}` : "No check failed"} · analysed in ${ms(a!.durationUs)}`],
        };
      }
      case "contain": {
        const moved = trace.analyses.filter((x) => x.contained).map((x) => x.path);
        const back = trace.afterContainment?.root === trace.previous?.root;
        return {
          title: "Contained on the agent",
          state: "done",
          lines: [`${moved.join(", ")} moved to the quarantine vault (read-only)`, `root now ${short(trace.afterContainment?.root)}${back ? ", equal to the previous root" : ""}`],
        };
      }
      case "report": {
        const first = atNode[0];
        return {
          title: "Reported to the node",
          state: first || incident ? "done" : "missing",
          lines: [
            first
              ? `${plural(atNode.length, "event")} received by the node · +${Math.max(0, first.receivedAt - first.occurredAt)} ms`
              : incident
                ? "Received by the node (it opened the incident)."
                : "Not in the node's recent scan list.",
          ],
        };
      }
      case "decision":
        return {
          title: incident ? `Node decision · ${incidentLabel(incident.kind, incident.event)}` : "Node decision",
          state: incident ? "failed" : atNode.length ? "done" : "missing",
          at: incident?.openedAt,
          lines: [incident ? "Incident opened; the protected resource denied the endpoint until reintegration." : atNode.length ? "Recorded, no incident." : "Not in the node's recent records."],
        };
      case "baseline": {
        const v = policyVersionFor(detail, trace);
        return {
          title: v ? `Baseline v${v.version} approved by policy` : "Update the baseline",
          state: v ? "done" : "missing",
          at: v?.approvedAt,
          lines: [v ? `root ${short(v.root)} · ${plural(v.paths.length, "approved file")}` : "No policy-approved version found for these files."],
        };
      }
      case "eject": {
        const back = trace.afterContainment?.root === trace.previous?.root;
        return {
          title: "Ejected automatically",
          state: "done",
          lines: [
            `${media?.device.label ?? "The device"} removed from the inventory · root now ${short(trace.afterContainment?.root)}${back ? ", equal to the root before it was attached" : ""}`,
          ],
        };
      }
      case "lockdown": {
        const lock = media?.lockdown;
        const refused = trace.cause === "usb_refused";
        return refused
          ? {
              title: "Refused · USB is blocked",
              state: "failed",
              at: trace.at,
              lines: [`Not mounted, not read${lock ? ` · USB blocked since ${stamp(lock.since)} after ${lock.device}` : ""}.`],
            }
          : {
              title: "USB communication cut",
              state: "done",
              at: lock?.since,
              lines: [
                "Every new USB device is refused and only identified until the node lifts the lockdown after the incident is repaired (simulated: on a real host, deauthorized USB ports or a USBGuard block rule).",
              ],
            };
      }
      case "artifacts": {
        const items = act?.persistence ?? [];
        return {
          title: `Persistence written · ${items.length} entr${items.length === 1 ? "y" : "ies"}`,
          state: "failed",
          at: items[0]?.seenAt,
          lines: items.map((x) => `${x.path} · ${x.mechanism}${x.mitre ? ` · ${x.mitre}` : ""} · ${x.change}${x.excerpt ? ` · ${x.excerpt}` : ""}`),
        };
      }
      case "proc_seen": {
        const p = actorOf(trace);
        return p
          ? {
              title: `Process seen · ${p.name}`,
              state: "done",
              at: p.startedAt,
              lines: [
                `${procLine(p)} · ppid ${p.ppid} · start ${p.startTime}`,
                ...(p.cmdline ? [p.cmdline] : []),
                ...(p.cwd ? [`cwd ${p.cwd}`] : []),
                ...(act?.attribution ? [`attribution: ${act.attribution}`] : []),
              ],
            }
          : { title: "Process not attributed", state: "missing", lines: [`No lab process could be tied to this activity${act?.attribution ? ` (${act.attribution})` : ""}.`] };
      }
      case "lineage":
        return {
          title: "Lineage · parent → child",
          state: "done",
          lines: [(act?.lineage ?? []).map(procLine).join(" → ")],
        };
      case "exe": {
        const t = act?.target;
        const p = actorOf(trace);
        if (!t)
          return { title: "Executable", state: "done", lines: [`${p?.exe ?? "executable not readable"} · sha256 ${p?.exeSha256 ? short(p.exeSha256) : "not computed"}`] };
        const where = t.location === "monitored" ? "the monitored folder" : t.location === "media" ? "removable media" : "outside the watched folders";
        return {
          title: `Runs a file from ${where}`,
          state: t.location === "other" ? "done" : "failed",
          lines: [
            `${t.relative ?? t.path}${t.via === "interpreter argument" && t.interpreter ? ` · run by ${t.interpreter}` : ""}`,
            `sha256 ${short(t.sha256)}${t.size !== undefined ? ` · ${t.size} B` : ""}${t.ageS !== undefined ? ` · arrived ${t.ageS.toFixed(1)} s before it ran` : ""}`,
            ...(t.stick ? [`stick ${t.stick}${t.stickVerdict ? ` · ${t.stickVerdict}` : ""}`] : []),
            ...(t.analysis ? [`per-file analysis ${t.analysis}${t.contained ? " · moved to the quarantine vault" : ""}`] : []),
          ],
        };
      }
      case "checks":
        return {
          title: "Rule checks",
          state: act?.checks.some((c) => c.matched) ? "failed" : "done",
          lines: (act?.checks ?? []).map((c) => `${c.matched ? "✗" : "✓"} ${c.title}${c.matched && c.mitre.length ? ` · ${c.mitre.join(" · ")}` : ""}${c.detail ? ` · ${c.detail}` : ""}`),
        };
      case "proc_rule":
        return {
          title: `Rule ${behavior?.ruleId ?? "?"} · ${behavior?.verdict ?? "?"}`,
          state: "failed",
          lines: [behavior?.title ?? "", `MITRE ATT&CK ${behavior?.mitre.join(" · ") ?? ""}`, ...(behavior?.evidence.slice(0, 3) ?? [])].filter(Boolean),
        };
      case "net_seen": {
        const p = actorOf(trace);
        const conns = refused ? [refused.connection] : (net?.connections ?? []);
        return {
          title: refused ? `New connection while isolated · ${refused.connection.remote}` : `Connections seen · ${conns.length} to ${net?.destination ?? "?"}`,
          state: "failed",
          at: conns[0]?.firstSeen,
          lines: [...(p ? [procLine(p)] : []), ...conns.slice(-8).map(conn)],
        };
      }
      case "interval": {
        const bs = net?.beacon;
        const sec = (x: number) => (x / 1000).toFixed(2);
        return bs
          ? {
              title: `Interval ${sec(bs.meanMs)} s · jitter ${Math.round(bs.jitter * 100)}%`,
              state: bs.regular ? "failed" : "done",
              lines: [
                `${plural(bs.connections, "connection")} · intervals ${bs.intervalsMs.join(", ")} ms`,
                `mean ${sec(bs.meanMs)} s · stddev ${sec(bs.stddevMs)} s · ${bs.regular ? "regular" : "irregular"} (at least ${bs.minConnections} connections in ${Math.round(bs.windowMs / 1000)} s, jitter at most ${Math.round(bs.maxJitter * 100)}%)`,
              ],
            }
          : { title: "Interval", state: "missing", lines: ["Interval statistics not kept in the trace."] };
      }
      case "intel": {
        const ioc = net?.ioc;
        return ioc
          ? {
              title: `Threat intel · ${ioc.label}`,
              state: "failed",
              lines: [`${ioc.indicator} listed in ${ioc.source}${ioc.mitre.length ? ` · ${ioc.mitre.join(" · ")}` : ""}`, ...(ioc.note ? [ioc.note] : [])],
            }
          : {
              title: "Threat intel · not listed",
              state: "done",
              lines: [`${net?.destination ?? "The destination"} is not in ${net?.intel ?? "the threat-intel list"}: regular check-ins alone are suspicious, not proof.`],
            };
      }
      case "isolate": {
        const iso = refused?.isolation ?? net?.isolation;
        return {
          title: refused
            ? "Host is isolated · only the Security Nodes allowed"
            : iso?.eventId === behavior?.eventId
              ? "Network isolated (simulated)"
              : "Network isolation already in force",
          state: refused ? "failed" : "done",
          at: iso?.since,
          lines: iso
            ? [
                `allowed: ${iso.allowed.join(", ") || "the Security Nodes"}`,
                refused ? `isolated since ${stamp(iso.since)} by ${iso.ruleId.replaceAll("_", " ")}` : iso.reason,
                "Simulated: no OS firewall rule is changed; on a real host this maps to nftables or WFP rules that allow only the Security Nodes.",
              ]
            : ["Isolation not kept in the trace."],
        };
      }
      case "kill": {
        if (refused) {
          const k = refused.kill;
          const killed = k?.targets.filter((x) => x.outcome === "killed") ?? [];
          return {
            title: k ? `Killed by the agent · ${k.signal}` : "Process not stopped",
            state: killed.length ? "done" : "failed",
            at: k?.at,
            lines: [...(k?.targets ?? []).map((x) => `${x.name} (pid ${x.pid}) · ${x.outcome}`), ...(k?.summary ? [k.summary] : [])],
          };
        }
        const k = act?.kill;
        const stop = stoppedAfter(trace, detail);
        const killed = k?.targets.filter((x) => x.outcome === "killed") ?? [];
        return {
          title: k
            ? `Killed by the ${k.by} · ${k.signal}${killed.length > 1 ? ` · ${killed.length} processes` : ""}`
            : behavior?.verdict === "malicious"
              ? "Local response · nothing killed"
              : "Local response · no kill (suspicious)",
          state: k ? (killed.length ? "done" : "failed") : behavior?.verdict === "malicious" ? "missing" : "done",
          at: k?.at,
          lines: [
            ...(k?.targets ?? []).map((x) => `${x.name} (pid ${x.pid}) · ${x.outcome}${x.detail ? ` · ${x.detail}` : ""}`),
            ...(behavior?.response ?? []),
            ...(stop ? [`Stopped after ${stop.affected} of the ${stop.of} approved files; the rest were not touched.`] : []),
            ...(k?.summary ? [k.summary] : []),
          ],
        };
      }
      default:
        // Un pas nou al redarii, necunoscut raportului: apare cu numele lui, fara date inventate.
        return { title: String(step.kind), state: "done", lines: [] };
    }
  });
}

// --- Arborele Merkle al urmei (pentru raport) ---

export interface TreeDrawing {
  tree: MerkleTree;
  /** `tones[level][i]`, ca in consola. */
  tones: IntegrityTone[][];
  titles: string[];
  subs: (string | undefined)[];
  caption: string;
  notes: string[];
}

/** Arborele scanarii asa cum a fost observat (inainte de izolare), cu frunzele schimbate si verdictele lor. */
export function traceTree(trace: ScanTraceView, detail: DeviceDetail, obs: MerkleTree): TreeDrawing {
  const usb = isUsb(trace);
  const approved = approvedPaths(detail, trace);
  const changed = new Map(trace.changes.map((c) => [c.path, c.change]));
  const verdicts = new Map<string, FileVerdict>(usb ? [] : trace.analyses.map((a) => [a.path, a.verdict]));
  if (usb && trace.media) verdicts.set(trace.media.device.leafPath, trace.media.device.verdict);
  const status = new Map(obs.leaves.map((l) => [l.path, changed.has(l.path) ? (approved.has(l.path) && !usb ? ("modified" as const) : ("added" as const)) : ("same" as const)]));
  let tones = integrityTones(obs, status, verdicts);
  // In inventarul hardware numai frunza dispozitivului poarta verdictul (ca in consola).
  if (usb) tones = tones.map((level, d) => (d === 0 ? level : level.map(() => "normal" as const)));
  const labels = new Map<string, string>(detail.hardware?.devices.map((d) => [d.leafPath, d.label]) ?? []);
  if (trace.media) labels.set(trace.media.device.leafPath, trace.media.device.label);
  const notes: string[] = [];
  const removed = trace.changes.filter((c) => c.change === "removed").map((c) => c.path);
  if (removed.length) notes.push(`${usb ? "Removed" : "Missing from disk"}: ${removed.join(", ")}`);
  if (trace.afterContainment)
    notes.push(
      `After containment the agent rebuilt the tree without the isolated file${trace.analyses.filter((a) => a.contained).length > 1 ? "s" : ""}: root ${short(trace.afterContainment.root)}${trace.afterContainment.root === trace.previous?.root ? " (equal to the previous scan)" : ""}.`,
    );
  notes.push(obs.root === trace.observed.root ? "Recomputed by the console from the agent's manifest: same root." : "Recomputed by the console: differs from the agent's root.");
  return {
    tree: obs,
    tones,
    titles: obs.leaves.map((l) => labels.get(l.path) ?? fileName(l.path)),
    subs: obs.leaves.map((l) => {
      const st = status.get(l.path);
      if (st === "same") return undefined;
      const v = verdicts.get(l.path);
      return v ? (usb ? v : st === "added" ? `new · ${v}` : `${st} · ${v}`) : st;
    }),
    caption: `${usb ? "Hardware inventory" : "This scan"} · root ${short(obs.root)} · previous ${short(trace.previous?.root)}`,
    notes,
  };
}

// --- Modelul raportului ---

export interface IncidentReport {
  incident: IncidentView;
  severity: IncidentSeverity;
  detection: Detection;
  timeline: TimelineEntry[];
  /** De cand are consola jurnal: pasii mai vechi lipsesc din cronologie. */
  feedFrom?: number;
  trace?: ScanTraceView;
  /** De ce lipseste analiza, cand lipseste. */
  traceNote?: string;
  tree?: TreeDrawing;
  steps?: AnalysisStepText[];
}

export interface EndpointReport {
  name: string;
  state?: EndpointDevice["state"];
  detail?: DeviceDetail;
  error?: string;
  incidents: IncidentReport[];
}

export interface ReportModel {
  generatedAt: number;
  scope: "endpoint" | "all";
  endpoints: EndpointReport[];
}

export interface ReportInput {
  generatedAt: number;
  scope: "endpoint" | "all";
  endpoints: { device: Pick<EndpointDevice, "id" | "name" | "state">; detail?: DeviceDetail; error?: string }[];
  feed: FeedItem[];
}

/** De ce un incident nu are analiza pas cu pas. */
export function missingTraceNote(incident: Pick<IncidentView, "event">, detail: Pick<DeviceDetail, "observed">): string {
  if (!hasTraceByDesign(incident)) return "This kind of event has no agent scan trace.";
  if (!detail.observed) return "The agent did not answer: its analysis traces are unavailable.";
  return "Analysis trace no longer kept by the agent.";
}

/** Raportul unui endpoint (sincron, fara arbori). */
export function incidentReports(device: Pick<EndpointDevice, "id">, detail: DeviceDetail, feed: FeedItem[]): IncidentReport[] {
  const sorted = [...detail.incidents].sort((a, b) => b.openedAt - a.openedAt);
  return sorted.map((incident, i) => {
    const trace = traceForIncident(incident, detail.traces);
    const { entries, feedFrom } = responseTimeline(incident, device.id, feed, sorted[i - 1]);
    return {
      incident,
      severity: incidentSeverity(incident.kind, incident.event),
      detection: detectionOf(incident),
      timeline: entries,
      feedFrom: feedFrom !== undefined && feedFrom > incident.openedAt ? feedFrom : undefined,
      trace,
      traceNote: trace ? undefined : missingTraceNote(incident, detail),
    };
  });
}

/** Modelul complet: arborii se recalculeaza din manifestele urmelor (WebCrypto, asincron). */
export async function prepareReport(input: ReportInput): Promise<ReportModel> {
  const endpoints: EndpointReport[] = [];
  for (const { device, detail, error } of input.endpoints) {
    if (!detail) {
      endpoints.push({ name: device.name, state: device.state, error: error ?? "detail unavailable", incidents: [] });
      continue;
    }
    const incidents = incidentReports(device, detail, input.feed);
    for (const r of incidents) {
      if (!r.trace) continue;
      const obs = await buildTree(r.trace.observed.entries);
      const prev = r.trace.previous ? await buildTree(r.trace.previous.entries) : undefined;
      // O detectie numai de proces nu schimba directorul: fara arbore, doar pasii.
      if (!processOnly(r.trace)) r.tree = traceTree(r.trace, detail, obs);
      r.steps = analysisSteps(r.trace, detail, r.incident, { prev, obs });
    }
    endpoints.push({ name: device.name, state: device.state, detail, error, incidents });
  }
  return { generatedAt: input.generatedAt, scope: input.scope, endpoints };
}

// --- HTML ---

const ESC: Record<string, string> = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };
export const escapeHtml = (v: unknown): string => String(v ?? "").replace(/[&<>"']/g, (c) => ESC[c]);

/** Fragment HTML deja sigur. Se obtine numai din `html` (valorile sunt scapate). */
class Safe {
  constructor(readonly value: string) {}
}
const render = (v: unknown): string =>
  v instanceof Safe ? v.value : Array.isArray(v) ? v.map(render).join("") : v === undefined || v === null || v === false ? "" : escapeHtml(v);
/** Sablon HTML: orice valoare interpolata este scapata, cu exceptia fragmentelor produse tot de `html`. */
function html(strings: TemplateStringsArray, ...values: unknown[]): Safe {
  let out = strings[0];
  values.forEach((v, i) => (out += render(v) + strings[i + 1]));
  return new Safe(out);
}

const pad = (n: number) => String(n).padStart(2, "0");
/** `2026-12-06 14:32:05`, ora locala. */
export function stamp(at?: number): string {
  if (!at) return "—";
  const d = new Date(at);
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

/** `cybertecka-report-<scope>-<YYYYMMDD-HHMM>.html`; scope-ul devine un slug sigur pentru numele fisierului. */
export function reportFileName(scope: string, at: number): string {
  const d = new Date(at);
  const slug = scope.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "") || "report";
  return `cybertecka-report-${slug}-${d.getFullYear()}${pad(d.getMonth() + 1)}${pad(d.getDate())}-${pad(d.getHours())}${pad(d.getMinutes())}.html`;
}

const PRINT_TONE: Record<IntegrityTone, { stroke: string; fill: string; text: string; dash?: string }> = {
  normal: { stroke: "#9a978f", fill: "#ffffff", text: "#55534e" },
  new: { stroke: "#55534e", fill: "#ffffff", text: "#1c1b19", dash: "3 3" },
  warn: { stroke: "#b26a00", fill: "#fff4e0", text: "#8a5200" },
  alert: { stroke: "#c62828", fill: "#fdecea", text: "#a31f1f" },
};
const clip = (s: string, n: number) => (s.length > n ? `${s.slice(0, n - 1)}…` : s);

/** Arborele ca SVG inline (frunzele jos, radacina sus); peste 8 frunze, o lista. */
function treeSvg(t: TreeDrawing): Safe {
  const { tree, tones } = t;
  const n = tree.leaves.length;
  if (n === 0) return html`<p class="muted">Empty tree · root ${short(tree.root)}</p>`;
  if (n > 8)
    return html`<ul class="leaves">${tree.leaves.map(
      (l, i) => html`<li class="${tones[0][i]}"><code>${l.path}</code> · ${short(l.hash)}${t.subs[i] ? html` · <strong>${t.subs[i]}</strong>` : ""}</li>`,
    )}</ul><p class="muted">Root ${short(tree.root, 16)}</p>`;
  const W = 680;
  const ROW = 58;
  const NODE_W = 70;
  const NODE_H = 20;
  const LEAF_H = 40;
  const depth = tree.levels.length;
  const xs: number[][] = [tree.levels[0].map((_, i) => ((i + 0.5) * W) / n)];
  for (let d = 1; d < depth; d++) xs.push(tree.levels[d].map((_, i) => (xs[d - 1][2 * i + 1] !== undefined ? (xs[d - 1][2 * i] + xs[d - 1][2 * i + 1]) / 2 : xs[d - 1][2 * i])));
  const y = (d: number) => (depth - 1 - d) * ROW + 4;
  const height = y(0) + LEAF_H + 4;
  const leafW = Math.min(130, W / n - 8);
  const edges = tree.levels.slice(1).flatMap((level, k) => {
    const d = k + 1;
    return level.flatMap((_, i) =>
      [2 * i, 2 * i + 1]
        .filter((c) => c < tree.levels[d - 1].length)
        .map((c) => {
          const tone = PRINT_TONE[tones[d - 1][c]];
          return html`<path d="M ${xs[d][i].toFixed(1)} ${(y(d) + NODE_H).toFixed(1)} L ${xs[d - 1][c].toFixed(1)} ${y(d - 1).toFixed(1)}" stroke="${tone.stroke}" fill="none" stroke-width="1.2"/>`;
        }),
    );
  });
  const nodes = tree.levels.slice(1).flatMap((level, k) => {
    const d = k + 1;
    return level.map((hash, i) => {
      const tone = PRINT_TONE[tones[d][i]];
      const x = xs[d][i] - NODE_W / 2;
      return html`<g><rect x="${x.toFixed(1)}" y="${y(d)}" width="${NODE_W}" height="${NODE_H}" rx="4" fill="${tone.fill}" stroke="${tone.stroke}"/><text x="${xs[d][i].toFixed(1)}" y="${y(d) + 14}" text-anchor="middle" class="h" fill="${tone.text}">${d === depth - 1 ? `root ${short(hash, 6)}` : short(hash, 6)}</text><title>${hash}</title></g>`;
    });
  });
  const leaves = tree.leaves.map((leaf, i) => {
    const tone = PRINT_TONE[tones[0][i]];
    const x = xs[0][i] - leafW / 2;
    const chars = Math.max(6, Math.floor(leafW / 6.2));
    return html`<g><rect x="${x.toFixed(1)}" y="${y(0)}" width="${leafW.toFixed(1)}" height="${LEAF_H}" rx="4" fill="${tone.fill}" stroke="${tone.stroke}"${tone.dash ? html` stroke-dasharray="${tone.dash}"` : ""}/><text x="${xs[0][i].toFixed(1)}" y="${y(0) + 16}" text-anchor="middle" class="l" fill="${tone.text}">${clip(t.titles[i], chars)}</text><text x="${xs[0][i].toFixed(1)}" y="${y(0) + 31}" text-anchor="middle" class="h" fill="${tone.text}">${clip(t.subs[i] ?? short(leaf.hash, 6), chars)}</text><title>${leaf.path} · ${leaf.size} B · ${leaf.fileHash}</title></g>`;
  });
  return html`<svg class="tree" viewBox="0 0 ${W} ${height}" width="${W}" height="${height}" role="img" aria-label="Merkle tree">${edges}${nodes}${leaves}</svg>`;
}

const STEP_MARK: Record<AnalysisStepText["state"], string> = { done: "✓", failed: "✗", missing: "·" };

function incidentHtml(r: IncidentReport): Safe {
  const i = r.incident;
  const d = r.detection;
  return html`<article class="incident ${r.severity}">
<h3><span class="sev">${SEVERITY_LABEL[r.severity]}</span> ${incidentLabel(i.kind, i.event)}</h3>
<p class="times">Opened ${stamp(i.openedAt)} → ${i.resolvedAt ? html`closed ${stamp(i.resolvedAt)}${i.resolvedBy ? ` by ${i.resolvedBy}` : ""}` : html`<strong>open</strong>`} · incident <code>${short(i.id, 8)}</code> · event <code>${short(i.eventId, 8)}</code></p>
<h4>What was detected <span class="src">Observed · node incident record</span></h4>
<p>${d.summary}</p>
${d.facts.length ? html`<dl>${d.facts.map((f) => html`<dt>${f.label}</dt><dd>${f.mono ? html`<code>${f.value}</code>` : f.value}</dd>`)}</dl>` : ""}
${d.files.length ? html`<p class="label">Changed files</p><ul>${d.files.map((f) => html`<li>${f.change} <code>${f.path}</code></li>`)}</ul>` : ""}
${d.failed.length ? html`<p class="label">Failed checks</p><ul>${d.failed.map((c) => html`<li class="${c.severity}">${c.title}${c.mitre ? html` · <code>${c.mitre}</code>` : ""} · ${c.severity}${c.detail ? html`<br><small>${c.detail}</small>` : ""}</li>`)}</ul>` : ""}
${d.mitre.length ? html`<p>MITRE ATT&amp;CK: <code>${d.mitre.join(" · ")}</code></p>` : ""}
${d.evidence?.length ? html`<p class="label">Evidence</p><ul>${d.evidence.map((e) => html`<li>${e}</li>`)}</ul>` : ""}
${d.response?.length ? html`<p class="label">Agent response</p><ul>${d.response.map((e) => html`<li>${e}</li>`)}</ul>` : ""}
<h4>Response timeline <span class="src">Observed · incident record + node audit log seen by the console</span></h4>
<ol class="timeline">${r.timeline.map((e) => html`<li><span class="at">${stamp(e.at)}</span> ${e.title}${e.detail ? html` · <span class="muted">${e.detail}</span>` : ""}</li>`)}</ol>
${r.feedFrom ? html`<p class="muted">The console's audit feed starts at ${stamp(r.feedFrom)}; earlier response steps are not shown.</p>` : ""}
${r.trace && r.steps
  ? html`${r.tree
      ? html`<h4>Merkle tree <span class="src">Observed · agent scan trace ${stamp(r.trace.at)}; tree recomputed by the console</span></h4>
${treeSvg(r.tree)}
<p class="muted">${r.tree.caption}</p>
${r.tree.notes.map((n) => html`<p class="muted">${n}</p>`)}`
      : ""}
<h4>${processOnly(r.trace) ? "Process analysis" : "Change analysis"} <span class="src">Observed · agent ${processOnly(r.trace) ? "process" : "scan"} trace ${stamp(r.trace.at)}</span></h4>
<ol class="steps">${r.steps.map((s) => html`<li class="${s.state}"><span class="mark">${STEP_MARK[s.state]}</span> <strong>${s.title}</strong>${s.at ? html` <span class="at">${stamp(s.at)}</span>` : ""}${s.lines.length ? html`<ul>${s.lines.map((l) => html`<li>${l}</li>`)}</ul>` : ""}</li>`)}</ol>`
  : html`<h4>Merkle tree and change analysis</h4><p class="muted">${r.traceNote ?? "Analysis trace no longer kept by the agent."}</p>`}
</article>`;
}

const CSS = `
*{box-sizing:border-box}
body{margin:0 auto;max-width:820px;padding:32px 28px;font:13px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Helvetica,Arial,sans-serif;color:#1c1b19;background:#fff}
h1{font-size:22px;margin:0 0 4px}h2{font-size:17px;margin:32px 0 4px;padding-top:12px;border-top:2px solid #1c1b19}
h3{font-size:15px;margin:0 0 2px}h4{font-size:12px;text-transform:uppercase;letter-spacing:.04em;color:#55534e;margin:16px 0 6px}
code,.h{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:11.5px;word-break:break-all}
.muted,.times{color:#6b6963}.times{margin:0 0 6px}.label{margin:8px 0 2px;color:#55534e}
.src{font-weight:400;text-transform:none;letter-spacing:0;color:#8a877f;font-size:11px;margin-left:6px}
table{border-collapse:collapse;width:100%;margin:10px 0}th,td{text-align:left;padding:4px 8px;border-bottom:1px solid #e3e1db}th{color:#55534e;font-weight:600}
dl{display:grid;grid-template-columns:130px 1fr;gap:2px 12px;margin:6px 0}dt{color:#6b6963}dd{margin:0}
ul,ol{margin:4px 0;padding-left:20px}
.incident{border:1px solid #e3e1db;border-left:4px solid #9a978f;border-radius:6px;padding:14px 16px;margin:14px 0;break-inside:avoid-page}
.incident.quarantined{border-left-color:#c62828}.incident.suspicious{border-left-color:#b26a00}
.sev{display:inline-block;font-size:11px;font-weight:600;padding:1px 6px;border-radius:4px;background:#f1f0ec;color:#55534e;vertical-align:2px}
.quarantined .sev{background:#fdecea;color:#a31f1f}.suspicious .sev{background:#fff4e0;color:#8a5200}
li.malicious,li.alert{color:#a31f1f}li.suspicious,li.warn{color:#8a5200}
.timeline{list-style:none;padding-left:0}.at{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:11px;color:#6b6963;margin-right:6px}
.steps{list-style:none;padding-left:0}.steps>li{margin:4px 0}.steps .mark{display:inline-block;width:14px}.steps li.failed .mark{color:#a31f1f}.steps li.missing{color:#8a877f}
.steps ul{color:#3d3c38}
.tree{display:block;max-width:100%;height:auto;margin:6px 0}.tree .l{font-size:11px}.tree .h{font-size:10px}
.leaves{list-style:none;padding-left:0}
footer{margin-top:36px;padding-top:12px;border-top:1px solid #e3e1db;color:#6b6963;font-size:12px}
@page{margin:16mm}@media print{body{padding:0;max-width:none}h2{break-before:page}h2.first{break-before:auto}}
`;

/** Raportul ca document HTML autonom. Nicio valoare nu este inserata nescapata. */
export function renderReportHtml(model: ReportModel): string {
  const all = model.endpoints.flatMap((e) => e.incidents);
  const count = (f: (r: IncidentReport) => boolean) => all.filter(f).length;
  const scopeText = model.scope === "all" ? "All endpoints" : `This endpoint (${model.endpoints[0]?.name ?? "?"})`;
  const doc = html`<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>CyberTecka incident report · ${scopeText} · ${stamp(model.generatedAt)}</title>
<style>${new Safe(CSS)}</style></head>
<body>
<header>
<h1>CyberTecka · Incident report</h1>
<p class="muted">Generated ${stamp(model.generatedAt)} (local time) by the presentation console · Scope: ${scopeText}</p>
<table>
<tr><th>Endpoints covered</th><td>${model.endpoints.map((e) => e.name).join(", ") || "none"}</td></tr>
<tr><th>Incidents</th><td>${all.length} · ${count((r) => !r.incident.resolvedAt)} open · ${count((r) => !!r.incident.resolvedAt)} closed</td></tr>
<tr><th>By severity</th><td>${SEVERITY_LABEL.quarantined} ${count((r) => r.severity === "quarantined")} · ${SEVERITY_LABEL.suspicious} ${count((r) => r.severity === "suspicious")}${count((r) => r.severity === "unclassified") ? ` · ${SEVERITY_LABEL.unclassified} ${count((r) => r.severity === "unclassified")}` : ""}</td></tr>
</table>
<table><thead><tr><th>Endpoint</th><th>State at export</th><th>Incidents</th><th>Open</th><th>Quarantine</th><th>Suspicious</th><th>Traces kept</th></tr></thead><tbody>
${model.endpoints.map(
  (e) =>
    html`<tr><td>${e.name}</td><td>${e.state ? STATE_META[e.state].label : "not reported"}</td><td>${e.detail ? e.incidents.length : "—"}</td><td>${e.incidents.filter((r) => !r.incident.resolvedAt).length}</td><td>${e.incidents.filter((r) => r.severity === "quarantined").length}</td><td>${e.incidents.filter((r) => r.severity === "suspicious").length}</td><td>${e.detail ? (e.detail.observed ? e.detail.traces.length : "agent not answering") : "—"}</td></tr>`,
)}
</tbody></table>
</header>
${model.endpoints.map(
  (e, k) => html`<section>
<h2 class="${k === 0 ? "first" : ""}">${e.name}</h2>
<p class="muted">State at export: ${e.state ? STATE_META[e.state].label : "not reported"}${e.detail ? ` · detail read ${stamp(e.detail.fetchedAt)}` : ""}</p>
${e.error ? html`<p class="muted">${e.detail ? "Latest read failed" : "Detail unavailable"}: ${e.error}</p>` : ""}
${e.detail && e.incidents.length === 0 ? html`<p class="muted">No incidents recorded by the node for this endpoint.</p>` : ""}
${e.detail && e.detail.incidents.length >= 20 ? html`<p class="muted">The node returns the latest 20 incidents per endpoint; older ones are not in this report.</p>` : ""}
${e.incidents.map(incidentHtml)}
</section>`,
)}
<footer>
<p><strong>Sources.</strong> Incidents, their events and who closed them come from the Security Node (PostgreSQL), through the console's read path. Response steps are the node's audit log entries this console received (it keeps the latest 400 feed entries). Merkle trees and change analyses come from the scan traces the endpoint agent still keeps (the latest 10, cleared by a lab reset); every tree was recomputed by the console from the agent's manifest. Severity follows the node's fixed policy: quarantine for malicious files, changed approved files, unsafe entries, malicious USB devices and malicious behavior detections; suspicious otherwise.</p>
<p><strong>Limits.</strong> AHPQ is experimental and has not been audited. Quarantine blocks the demo resource; it does not isolate the endpoint from the network. Network isolation after a malicious network detection is simulated: no firewall rule is changed, and a lab process that connects anywhere but the Security Nodes is killed after it connects. Clean means the lab's rules found nothing, not that a file is proven safe. File samples are inert and are never executed; behavior samples are inert lab processes that only sleep, write text files inside the endpoint's lab folder and, for the network samples, connect over loopback only. Behavior detection is EDR-lite: lab rules mapped to MITRE ATT&amp;CK, no kernel sensor; /proc and /proc/net are sampled, so short-lived processes or connections can be missed. Process attribution is limited: a burst or a persistence write is attributed with certainty only when exactly one lab process of the endpoint holds the folder open, otherwise it is inferred or ambiguous and nothing is killed; only this endpoint's marked lab processes are ever reported or signalled.</p>
<p>Generated without scripts or external resources; safe to print or save as PDF from the browser.</p>
</footer>
</body></html>
`;
  return doc.value;
}
