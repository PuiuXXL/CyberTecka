// Redarea pas cu pas a unei scanari a agentului. Agentul lucreaza in cateva
// milisecunde; consola reda acelasi rationament, cu datele lui reale, intr-un
// ritm care se poate urmari. Fiecare pas are un numar de "tick-uri": arborele
// se reconstruieste nivel cu nivel, verificarile apar una cate una.

import type { BaselineVersion, BurstFileView, DeviceDetail, ProcessInfoView, ScanTraceView } from "./types";

export type StepKind =
  | "seen"
  | "leaf"
  | "rebuild"
  | "roots"
  | "diff"
  | "owasp"
  | "entropy"
  | "reputation"
  | "yara"
  | "verdict"
  | "contain"
  | "report"
  | "decision"
  | "baseline"
  // USB
  | "usb_seen"
  | "identify"
  | "content"
  | "device"
  | "files"
  | "eject"
  | "lockdown"
  // Comportament (EDR-lite): valul, entropia, dovezile, regula, raspunsul local
  | "burst"
  | "measure"
  | "evidence"
  | "rule"
  | "respond"
  // Procese (EDR-lite, faza 2): artefactele scrise, procesul, linia lui, executabilul,
  // verificarile regulii una cate una, verdictul si oprirea
  | "artifacts"
  | "proc_seen"
  | "lineage"
  | "exe"
  | "checks"
  | "proc_rule"
  | "kill"
  // Retea (EDR-lite, faza 3): conexiunile vazute, destinatia verificata in threat intel,
  // intervalele (beaconing), izolarea de retea a gazdei
  | "net_seen"
  | "interval"
  | "intel"
  | "isolate";

export interface ScriptStep {
  kind: StepKind;
  ticks: number;
  /** Indexul analizei (pentru pasii per fisier). */
  analysis?: number;
}

/** Durata unui tick la viteza 1. */
export const TICK_MS = 420;

/** Numarul de niveluri al unui arbore cu `n` frunze (inclusiv radacina). */
export const depthFor = (n: number) => (n <= 1 ? 1 : Math.ceil(Math.log2(n)) + 1);

/** Baseline-ul in vigoare la momentul `at` (ultima versiune aprobata inainte). */
export function baselineAt(detail: DeviceDetail, at: number): BaselineVersion | undefined {
  return detail.baselineHistory.find((b) => b.approvedAt <= at) ?? detail.baselineHistory.at(-1);
}

/**
 * Politica v3: fisiere noi, toate `clean`, fara fisiere aprobate atinse -> nodul
 * cere un snapshot si il aproba automat ca versiune noua a baseline-ului.
 */
export function updatesBaseline(trace: ScanTraceView, approved: Set<string>): boolean {
  return (
    trace.analyses.length > 0 &&
    trace.analyses.every((a) => a.verdict === "clean") &&
    trace.changes.every((c) => c.change !== "removed" && !approved.has(c.path))
  );
}

/** Versiunea aprobata de politica pentru fisierele acestei urme, daca exista deja. */
export function policyVersionFor(detail: DeviceDetail, trace: ScanTraceView): BaselineVersion | undefined {
  const paths = trace.changes.map((c) => c.path);
  return [...detail.baselineHistory]
    .reverse()
    .find((b) => b.approvedAt >= trace.at && b.approvedBy.startsWith("policy") && paths.every((p) => b.paths.includes(p)));
}

/**
 * Redarea unei schimbari in inventarul hardware: un stick conectat (cu eject
 * automat si lockdown daca e malitios), scos, sau refuzat in lockdown (doar
 * identificat, nemontat).
 */
function usbScript(trace: ScanTraceView): ScriptStep[] {
  const inventory = Math.max(2, depthFor(trace.observed.entries.length)) + 1;
  if (trace.cause === "usb_detached")
    return [
      { kind: "usb_seen", ticks: 3 },
      { kind: "rebuild", ticks: inventory },
      { kind: "roots", ticks: 3 },
      { kind: "report", ticks: 2 },
      { kind: "decision", ticks: 2 },
    ];
  if (trace.cause === "usb_refused")
    return [
      { kind: "usb_seen", ticks: 3 },
      { kind: "identify", ticks: 3 },
      { kind: "lockdown", ticks: 3 },
      { kind: "report", ticks: 2 },
      { kind: "decision", ticks: 2 },
    ];
  const media = trace.media;
  const steps: ScriptStep[] = [
    { kind: "usb_seen", ticks: 3 },
    { kind: "identify", ticks: 3 },
    { kind: "content", ticks: Math.max(2, depthFor(media?.content.entries.length ?? 0)) + 1 },
    { kind: "rebuild", ticks: inventory },
    { kind: "roots", ticks: 4 },
    { kind: "device", ticks: (media?.deviceChecks.length ?? 0) + 1 },
    { kind: "files", ticks: media?.fastPath ? 2 : trace.analyses.length + 1 },
    { kind: "verdict", ticks: 3 },
  ];
  if (media?.ejected) steps.push({ kind: "eject", ticks: 4 }, { kind: "lockdown", ticks: 3 });
  steps.push({ kind: "report", ticks: 3 }, { kind: "decision", ticks: 3 });
  return steps;
}

/**
 * Redarea unei detectii comportamentale (regula de ransomware, T1486): valul vazut
 * in fereastra → entropia fiecarui fisier nou → extensiile si nota → verdictul
 * regulii → raspunsul local al agentului → raportul → decizia nodului. Analizele
 * per fisier (OWASP, hash, YARA) raman in urma; aici apar numai prin verdictul lor.
 */
function behaviorScript(trace: ScanTraceView): ScriptStep[] {
  const b = trace.behavior!;
  const act = b.activity;
  if (act?.network) {
    // Faza 3: conexiunile vazute → (linia) → intervalele (beaconing) → threat intel →
    // verdict + MITRE → raspunsul local (oprire, izolare) → raport → decizia nodului.
    const n = act.network;
    const steps: ScriptStep[] = [{ kind: "net_seen", ticks: Math.min(n.connections.length, 6) + 2 }];
    if (act.lineage.length > 1) steps.push({ kind: "lineage", ticks: Math.min(act.lineage.length, 6) + 1 });
    if (b.ruleId === "beaconing" && n.beacon) steps.push({ kind: "interval", ticks: Math.min(n.beacon.intervalsMs.length, 6) + 2 });
    steps.push({ kind: "intel", ticks: 3 }, { kind: "proc_rule", ticks: 3 });
    steps.push({ kind: "kill", ticks: Math.min((act.kill?.targets.length ?? 0) + b.response.length, 6) + 2 });
    if (n.isolation) steps.push({ kind: "isolate", ticks: 3 });
    steps.push({ kind: "report", ticks: 3 }, { kind: "decision", ticks: 3 });
    return steps;
  }
  const files = b.burst?.files ?? [];
  const written = files.filter((f) => f.change !== "removed").length;
  const steps: ScriptStep[] = [];
  if (b.burst)
    steps.push(
      { kind: "burst", ticks: Math.min(burstRows(files).length, 8) + 2 },
      { kind: "measure", ticks: Math.min(written, 8) + 1 },
      { kind: "evidence", ticks: 3 },
      { kind: "rule", ticks: 3 },
    );
  if (!act) {
    steps.push({ kind: "respond", ticks: Math.min(b.response.length, 6) + 1 });
  } else {
    // Faza 2: procesul vazut, linia lui (parinte → copil), executabilul, verificarile, verdictul, oprirea.
    if (act.persistence.length) steps.push({ kind: "artifacts", ticks: Math.min(act.persistence.length, 6) + 1 });
    steps.push({ kind: "proc_seen", ticks: 3 });
    if (act.lineage.length > 1) steps.push({ kind: "lineage", ticks: Math.min(act.lineage.length, 6) + 1 });
    if (act.target || actorOf(trace)) steps.push({ kind: "exe", ticks: 3 });
    if (!b.burst) {
      if (act.checks.length) steps.push({ kind: "checks", ticks: Math.min(act.checks.length, 8) + 1 });
      steps.push({ kind: "proc_rule", ticks: 3 });
    }
    steps.push({ kind: "kill", ticks: Math.min((act.kill?.targets.length ?? 0) + b.response.length, 6) + 2 });
  }
  steps.push({ kind: "report", ticks: 3 }, { kind: "decision", ticks: 3 });
  return steps;
}

/** O conexiune refuzata in izolarea de retea: conexiunea vazuta → izolarea in vigoare → oprire → raport → decizie. */
function refusedScript(trace: ScanTraceView): ScriptStep[] {
  const r = trace.refused!;
  return [
    { kind: "net_seen", ticks: 3 },
    { kind: "isolate", ticks: 3 },
    { kind: "kill", ticks: Math.min(r.kill?.targets.length ?? 0, 4) + 2 },
    { kind: "report", ticks: 3 },
    { kind: "decision", ticks: 3 },
  ];
}

/** Procesul pe care a declansat regula: ultimul din linie (cel mai vechi stramos primul). */
export const actorOf = (trace: ScanTraceView): ProcessInfoView | undefined => (trace.behavior?.activity ?? trace.refused)?.lineage.at(-1);

/** O conexiune refuzata in timpul izolarii de retea (faza 3). */
export const isRefused = (t: ScanTraceView) => t.cause === "net_refused" && !!t.refused;

/** O detectie de retea (faza 3): `c2_connection`, `beaconing`. */
export const isNetwork = (t: ScanTraceView) => (t.cause === "behavior" && !!t.behavior?.activity?.network) || isRefused(t);

/** O detectie cu parte de proces (faza 2) sau o conexiune refuzata: redarea ei apare in segmentul „Processes”. */
export const hasProcess = (t: ScanTraceView) => (t.cause === "behavior" && !!t.behavior?.activity) || isRefused(t);

/** Numai procese (fara un val de fisiere): nimic nu s-a schimbat in directorul monitorizat. */
export const processOnly = (t: ScanTraceView) => hasProcess(t) && !t.behavior?.burst;

/** Segmentul Integrity in care se reda o urma. */
export type TraceScope = "files" | "hardware" | "processes";
export function traceScopes(t: ScanTraceView): TraceScope[] {
  if (isUsb(t)) return ["hardware"];
  if (processOnly(t)) return ["processes"];
  // Un val de fisiere atribuit unui proces: in ambele (arborele Merkle si procesul).
  return hasProcess(t) ? ["processes", "files"] : ["files"];
}

/**
 * Randurile valului: fiecare fisier existent afectat, cu copia care l-a inlocuit
 * (`records.csv` → `records.csv.locked`), apoi fisierele noi fara pereche (nota).
 */
export function burstRows(files: BurstFileView[]): { file: BurstFileView; replacedBy?: BurstFileView }[] {
  const by = new Map(files.filter((f) => f.renamedFrom).map((f) => [f.renamedFrom!, f]));
  const replacements = new Set([...by.values()].map((f) => f.path));
  return files.filter((f) => !replacements.has(f.path)).map((file) => ({ file, replacedBy: by.get(file.path) }));
}

/** Extensiile de ransomware vazute, cu numarul de fisiere. */
export function ransomExtensions(files: BurstFileView[]): { ext: string; files: number; replacing: number }[] {
  const out = new Map<string, { ext: string; files: number; replacing: number }>();
  for (const f of files.filter((x) => x.ransomExtension)) {
    const ext = `.${f.path.split(".").pop() ?? ""}`;
    const e = out.get(ext) ?? { ext, files: 0, replacing: 0 };
    e.files += 1;
    if (f.renamedFrom) e.replacing += 1;
    out.set(ext, e);
  }
  return [...out.values()];
}

/** Urma unei detectii comportamentale (EDR-lite). */
export const isBehavior = (t: ScanTraceView) => t.cause === "behavior" && !!t.behavior;

export function scriptFor(trace: ScanTraceView, approved: Set<string> = new Set()): ScriptStep[] {
  if (isUsb(trace)) return usbScript(trace);
  if (isRefused(trace)) return refusedScript(trace);
  if (isBehavior(trace)) return behaviorScript(trace);
  const steps: ScriptStep[] = [
    { kind: "seen", ticks: 3 },
    { kind: "leaf", ticks: 3 },
    { kind: "rebuild", ticks: Math.max(2, depthFor(trace.observed.entries.length)) + 1 },
    { kind: "roots", ticks: 4 },
    { kind: "diff", ticks: 3 },
  ];
  trace.analyses.forEach((a, i) => {
    const count = (stage: string) => a.checks.filter((c) => c.stage === stage).length;
    steps.push({ kind: "owasp", ticks: count("owasp") + 1, analysis: i });
    // Urmele mai vechi nu au verificarea entropiei.
    if (count("content")) steps.push({ kind: "entropy", ticks: count("content") + 1, analysis: i });
    steps.push(
      { kind: "reputation", ticks: count("hash") + 2, analysis: i },
      { kind: "yara", ticks: count("yara") + 2, analysis: i },
      { kind: "verdict", ticks: 3, analysis: i },
    );
  });
  if (trace.afterContainment) steps.push({ kind: "contain", ticks: 4 });
  steps.push({ kind: "report", ticks: 3 }, { kind: "decision", ticks: 3 });
  if (updatesBaseline(trace, approved)) steps.push({ kind: "baseline", ticks: 4 });
  return steps;
}

export const totalTicks = (script: ScriptStep[]) => script.reduce((n, s) => n + s.ticks, 0);

/** Tick-ul la care incepe primul pas de tipul dat (sau finalul). */
export function tickOf(script: ScriptStep[], kind: StepKind): number {
  let t = 0;
  for (const s of script) {
    if (s.kind === kind) return t;
    t += s.ticks;
  }
  return t;
}

/** Pasul curent si cate tick-uri din el au trecut; `step === script.length` = redare terminata. */
export function locate(script: ScriptStep[], tick: number): { step: number; sub: number } {
  let t = tick;
  for (let i = 0; i < script.length; i++) {
    if (t < script[i].ticks) return { step: i, sub: t };
    t -= script[i].ticks;
  }
  return { step: script.length, sub: 0 };
}

/**
 * O urma care merita redata: o schimbare fata de o scanare anterioara (nu inventarul
 * initial, nu o restaurare), sau un dispozitiv USB refuzat in lockdown (inventarul nu se schimba).
 */
export const isReplayable = (t: ScanTraceView) =>
  t.cause === "usb_refused" || hasProcess(t) || (t.cause !== "restore" && !!t.previous && t.changes.length > 0);

/** „Oprit dupa N din M fisiere aprobate”, cand valul atribuit a fost oprit inainte sa le atinga pe toate. */
export function stoppedAfter(trace: ScanTraceView, detail: DeviceDetail): { affected: number; of: number } | undefined {
  const burst = trace.behavior?.burst;
  const killed = trace.behavior?.activity?.kill?.targets.some((t) => t.outcome === "killed");
  if (!burst || !killed) return undefined;
  const of = baselineAt(detail, trace.at)?.paths.length ?? detail.baseline?.entries.length;
  return of && burst.affected < of ? { affected: burst.affected, of } : undefined;
}

/** Urma unei schimbari hardware (USB), inclusiv un dispozitiv refuzat. */
export const isUsb = (t: ScanTraceView) => t.cause === "usb_attached" || t.cause === "usb_detached" || t.cause === "usb_refused";

/** Caile aprobate la momentul urmei. */
export const approvedPaths = (detail: DeviceDetail, trace: ScanTraceView) =>
  new Set(baselineAt(detail, trace.at)?.paths ?? detail.baseline?.entries.map((e) => e.path) ?? []);
