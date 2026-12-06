// Istoricul incidentelor unui endpoint, inchis implicit. Fiecare incident se
// deschide intr-o analiza de raport: ce s-a detectat (inregistrarea nodului),
// momentele raspunsului (jurnalul de audit vazut de consola) si, daca agentul
// mai pastreaza urma scanarii, arborele Merkle si analiza pas cu pas, statice
// (pentru o detectie de proces: linia procesului si verificarile regulii).
// "Export report" descarca acelasi continut ca un fisier HTML autonom.

import { ChevronRight, Download, Loader2, X } from "lucide-react";
import { useMemo, useState } from "react";
import { Dot, Mono, Source } from "@/components/status";
import { StepRow } from "@/components/stepper";
import { Button } from "@/components/ui/button";
import { Tip } from "@/components/ui/tooltip";
import { incidentLabel } from "@/domain/feed";
import { incidentReports, prepareReport, renderReportHtml, reportFileName, type IncidentReport, type IncidentSeverity } from "@/domain/report";
import type { DeviceDetail, EndpointDevice, FileVerdict, Tone } from "@/domain/types";
import { clock } from "@/lib/format";
import { cn } from "@/lib/utils";
import { useConsole } from "@/store/console";
import { analysisTitle, StaticChangeAnalysis } from "./ChangeAnalysis";

const SEVERITY_TONE: Record<IncidentSeverity, Tone> = { quarantined: "quarantined", suspicious: "suspicious", unclassified: "neutral" };
const VERDICT_TEXT: Record<FileVerdict, string> = { clean: "text-trusted", suspicious: "text-suspicious", malicious: "text-quarantined" };

/**
 * Raportul pentru un endpoint sau pentru toate. Detaliile se recitesc pe aceeasi
 * cale ca panoul (`adapter.detail` → `/api/live/detail?device=`), fara a le pune in
 * store: exportul nu porneste redari si nu schimba ce urmareste consola.
 */
async function buildReport(scope: "endpoint" | "all", device: EndpointDevice): Promise<{ name: string; html: string }> {
  const { rawSnapshot, snapshot, adapter, details, feed } = useConsole.getState();
  // Starea reala, nu cea retinuta pe harta in timpul unei redari.
  const known = rawSnapshot?.devices ?? snapshot?.devices ?? [];
  const devices = scope === "all" && known.length ? known : [known.find((d) => d.id === device.id) ?? device];
  const endpoints = await Promise.all(
    devices.map(async (d) => {
      const r = await adapter.detail(d.name, d.id);
      // O citire esuata: ultima citire din consola, daca exista, cu eroarea afisata in raport.
      return "error" in r ? { device: d, detail: details[d.id], error: r.error } : { device: d, detail: r };
    }),
  );
  const now = Date.now();
  const model = await prepareReport({ generatedAt: now, scope, feed, endpoints });
  return { name: reportFileName(scope === "all" ? "all-endpoints" : device.name, now), html: renderReportHtml(model) };
}

function download(name: string, html: string) {
  const url = URL.createObjectURL(new Blob([html], { type: "text/html;charset=utf-8" }));
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1_000);
}

function ExportReport({ device }: { device: EndpointDevice }) {
  const [busy, setBusy] = useState<"endpoint" | "all" | null>(null);
  const [error, setError] = useState<string>();
  const run = async (scope: "endpoint" | "all") => {
    setBusy(scope);
    setError(undefined);
    try {
      const { name, html } = await buildReport(scope, device);
      download(name, html);
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(null);
    }
  };
  return (
    <div>
      <div className="flex flex-wrap items-center gap-2">
        <Tip content="A standalone HTML file, ready to print or save as PDF: every incident the node returns, what was detected, the response steps this console saw and, when the agent still keeps it, the Merkle tree and the change analysis. No scripts, no external resources.">
          <span className="mr-1 cursor-help text-xs text-fg-subtle">Export report</span>
        </Tip>
        <Button variant="secondary" size="sm" disabled={!!busy} onClick={() => void run("endpoint")}>
          {busy === "endpoint" ? <Loader2 className="animate-spin" /> : <Download />}
          This endpoint
        </Button>
        <Button variant="ghost" size="sm" disabled={!!busy} onClick={() => void run("all")}>
          {busy === "all" && <Loader2 className="animate-spin" />}
          All endpoints
        </Button>
      </div>
      {error && <p className="mt-2 text-xs text-suspicious">Report not generated: {error}</p>}
    </div>
  );
}

/** Analiza de raport a unui incident: detectie, raspuns, apoi urma agentului (daca mai exista). */
function IncidentAnalysis({ device, detail, report }: { device: EndpointDevice; detail: DeviceDetail; report: IncidentReport }) {
  const d = report.detection;
  return (
    <div className="mt-3 space-y-5 pl-3.5">
      <div>
        <div className="mb-2 flex items-center gap-2">
          <span className="label-caps">Detected</span>
          <Source kind="observed" />
        </div>
        <p className="text-xs leading-relaxed text-fg">{d.summary}</p>
        {d.facts.length > 0 && (
          <dl className="mt-2 grid grid-cols-[minmax(0,6.5rem)_1fr] gap-x-3 gap-y-1 text-xs">
            {d.facts.map((f) => (
              <div key={f.label} className="contents">
                <dt className="text-fg-subtle">{f.label}</dt>
                <dd className="min-w-0 truncate" title={f.value}>
                  {f.mono ? <Mono className="text-[11px]">{f.value}</Mono> : <span className="text-fg-muted">{f.value}</span>}
                </dd>
              </div>
            ))}
          </dl>
        )}
        {d.files.length > 0 && (
          <ul className="mt-2 space-y-0.5 text-xs">
            {d.files.map((f) => (
              <li key={f.path} className="break-all">
                <span className="text-quarantined">{f.change}</span> <Mono className="text-[11px]">{f.path}</Mono>
              </li>
            ))}
          </ul>
        )}
        {d.failed.length > 0 && (
          <ul className="mt-2 space-y-1 text-xs">
            {d.failed.map((c) => (
              <li key={c.id || c.title} className="flex items-start gap-1.5">
                <X className={cn("mt-0.5 size-3 shrink-0", VERDICT_TEXT[c.severity])} />
                <span className="min-w-0">
                  <span className="text-fg">{c.title}</span>
                  {c.mitre && <Mono className={cn("ml-1.5 text-[10.5px]", VERDICT_TEXT[c.severity])}>{c.mitre}</Mono>}
                  {c.detail && <span className="block text-[11.5px] text-fg-subtle">{c.detail}</span>}
                </span>
              </li>
            ))}
          </ul>
        )}
      </div>

      <div>
        <div className="mb-2 flex items-center gap-2">
          <span className="label-caps">Response</span>
          <Source kind="observed" />
        </div>
        <ol>
          {report.timeline.map((e, i) => (
            <StepRow key={`${e.at}-${e.title}-${i}`} index={i} state="done" title={e.title} at={clock(e.at)} last={i === report.timeline.length - 1}>
              {e.detail}
            </StepRow>
          ))}
        </ol>
        {report.feedFrom && <p className="text-[11px] text-fg-faint">This console's audit feed starts at {clock(report.feedFrom)}; earlier response steps are not shown.</p>}
      </div>

      <div>
        <div className="mb-3 flex items-center gap-2">
          <span className="label-caps">{report.trace ? analysisTitle(report.trace) : "Change analysis"}</span>
          {report.trace && <Source kind="observed" />}
        </div>
        {report.trace ? (
          <StaticChangeAnalysis device={device} detail={detail} trace={report.trace} />
        ) : (
          <Tip content="The agent keeps its latest 10 scan traces and clears them on a lab reset. The incident record above comes from the node and is kept.">
            <p className="cursor-help text-xs text-fg-subtle">{report.traceNote}</p>
          </Tip>
        )}
      </div>
    </div>
  );
}

function HistoryBody({ device, detail }: { device: EndpointDevice; detail: DeviceDetail }) {
  const feed = useConsole((s) => s.feed);
  const reports = useMemo(() => incidentReports(device, detail, feed), [device, detail, feed]);
  const [picked, setPicked] = useState<string | null>(null);
  return (
    <div className="mt-3">
      <ExportReport device={device} />
      {reports.length === 0 ? (
        <p className="mt-3 text-xs text-fg-subtle">No incidents recorded by the node for this endpoint.</p>
      ) : (
        <ul className="mt-3 divide-y divide-line">
          {reports.map((r) => {
            const open = picked === r.incident.id;
            return (
              <li key={r.incident.id} className="py-2.5">
                <button
                  type="button"
                  aria-expanded={open}
                  onClick={() => setPicked(open ? null : r.incident.id)}
                  className="flex w-full items-start gap-2.5 text-left"
                >
                  <Dot tone={SEVERITY_TONE[r.severity]} className="mt-[7px]" />
                  <span className="min-w-0 flex-1">
                    <span className="block text-[13px] font-medium text-fg">{incidentLabel(r.incident.kind, r.incident.event)}</span>
                    <span className="block text-[11px] text-fg-subtle">
                      <span className="font-mono tabular">
                        {clock(r.incident.openedAt)} → {r.incident.resolvedAt ? clock(r.incident.resolvedAt) : "open"}
                      </span>
                      {r.incident.resolvedAt && r.incident.resolvedBy && <> · closed by {r.incident.resolvedBy}</>}
                    </span>
                  </span>
                  <ChevronRight className={cn("mt-1 size-3.5 shrink-0 text-fg-subtle transition-transform", open && "rotate-90")} />
                </button>
                {open && <IncidentAnalysis device={device} detail={detail} report={r} />}
              </li>
            );
          })}
        </ul>
      )}
      {detail.incidents.length >= 20 && <p className="mt-2 text-[11px] text-fg-faint">The node returns the latest 20 incidents per endpoint.</p>}
    </div>
  );
}

/** Sectiunea „History”: inchisa implicit, ca sa nu incarce panoul. */
export function IncidentHistory({ device, detail }: { device: EndpointDevice; detail: DeviceDetail }) {
  const [open, setOpen] = useState(false);
  const count = detail.incidents.length;
  return (
    <section className="border-t border-line px-5 py-4">
      <button type="button" aria-expanded={open} onClick={() => setOpen((v) => !v)} className="flex w-full items-center gap-2 text-left text-fg-subtle hover:text-fg">
        <ChevronRight className={cn("size-3.5 shrink-0 transition-transform", open && "rotate-90")} />
        <h3 className="label-caps">History</h3>
        <span className="ml-auto text-[11px]">{count === 0 ? "no incidents" : `${count >= 20 ? "latest " : ""}${count} incident${count > 1 ? "s" : ""}`}</span>
      </button>
      {open && <HistoryBody device={device} detail={detail} />}
    </section>
  );
}
