// Redarea pas cu pas a unei scanari a agentului. Agentul lucreaza in cateva
// milisecunde; consola reda acelasi rationament, cu datele lui reale, intr-un
// ritm care se poate urmari. Fiecare pas are un numar de "tick-uri": arborele
// se reconstruieste nivel cu nivel, verificarile apar una cate una.

import type { BaselineVersion, DeviceDetail, ScanTraceView } from "./types";

export type StepKind =
  | "seen"
  | "leaf"
  | "rebuild"
  | "roots"
  | "diff"
  | "owasp"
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
  | "lockdown";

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

export function scriptFor(trace: ScanTraceView, approved: Set<string> = new Set()): ScriptStep[] {
  if (isUsb(trace)) return usbScript(trace);
  const steps: ScriptStep[] = [
    { kind: "seen", ticks: 3 },
    { kind: "leaf", ticks: 3 },
    { kind: "rebuild", ticks: Math.max(2, depthFor(trace.observed.entries.length)) + 1 },
    { kind: "roots", ticks: 4 },
    { kind: "diff", ticks: 3 },
  ];
  trace.analyses.forEach((a, i) => {
    const count = (stage: string) => a.checks.filter((c) => c.stage === stage).length;
    steps.push(
      { kind: "owasp", ticks: count("owasp") + 1, analysis: i },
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
export const isReplayable = (t: ScanTraceView) => t.cause === "usb_refused" || (t.cause !== "restore" && !!t.previous && t.changes.length > 0);

/** Urma unei schimbari hardware (USB), inclusiv un dispozitiv refuzat. */
export const isUsb = (t: ScanTraceView) => t.cause === "usb_attached" || t.cause === "usb_detached" || t.cause === "usb_refused";

/** Caile aprobate la momentul urmei. */
export const approvedPaths = (detail: DeviceDetail, trace: ScanTraceView) =>
  new Set(baselineAt(detail, trace.at)?.paths ?? detail.baseline?.entries.map((e) => e.path) ?? []);
