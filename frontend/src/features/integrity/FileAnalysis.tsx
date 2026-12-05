// Analiza unui fisier, pas cu pas, exact cum a raportat-o agentul: detectia
// (FIM), verificarile OWASP, reputatia hash-ului, regulile YARA, verdictul cu
// tehnicile MITRE ATT&CK, izolarea pe agent si decizia nodului. Explicatiile
// stau in tooltip; pe ecran raman numai verificarile si ce s-a observat.

import { Check, X } from "lucide-react";
import { useState } from "react";
import { Mono } from "@/components/status";
import { StepRow, type StepState } from "@/components/stepper";
import { Tip } from "@/components/ui/tooltip";
import { incidentLabel } from "@/domain/feed";
import { STATE_META } from "@/domain/policy";
import type { DeviceDetail, EndpointDevice, FileScanView, FileVerdict, ScanCheck, ScanStage } from "@/domain/types";
import { clock } from "@/lib/format";
import { cn } from "@/lib/utils";

const VERDICT_TEXT: Record<FileVerdict, string> = {
  clean: "text-trusted",
  suspicious: "text-suspicious",
  malicious: "text-quarantined",
};

function CheckLine({ c }: { c: ScanCheck }) {
  const tone = c.passed ? "text-fg-subtle" : VERDICT_TEXT[c.severity];
  return (
    <span className="flex items-start gap-1.5">
      {c.passed ? <Check className="mt-0.5 size-3 shrink-0 text-fg-faint" /> : <X className={cn("mt-0.5 size-3 shrink-0", tone)} />}
      <span className="min-w-0">
        <Tip content={<span className="block space-y-1"><span className="block">{c.reference}</span>{c.detail && <span className="block opacity-70">{c.detail}</span>}</span>} side="left">
          <span className={cn("cursor-help", c.passed ? "text-fg-subtle" : "text-fg")}>{c.title}</span>
        </Tip>
        {c.mitre && <Mono className={cn("ml-1.5 text-[10.5px]", tone)}>{c.mitre}</Mono>}
        {!c.passed && c.detail && <span className="block text-[11.5px] text-fg-subtle">{c.detail}</span>}
      </span>
    </span>
  );
}

function Checks({ checks }: { checks: ScanCheck[] }) {
  return (
    <span className="block space-y-1">
      {checks.map((c) => (
        <CheckLine key={c.id} c={c} />
      ))}
    </span>
  );
}

const stageOf = (scan: FileScanView, stage: ScanStage) => scan.checks.filter((c) => c.stage === stage);
const passed = (checks: ScanCheck[]) => checks.every((c) => c.passed);

function Steps({ device, detail, scan }: { device: EndpointDevice; detail: DeviceDetail; scan: FileScanView }) {
  const owasp = stageOf(scan, "owasp");
  const hash = stageOf(scan, "hash");
  const yara = stageOf(scan, "yara");
  const techniques = [...new Set(scan.checks.filter((c) => !c.passed && c.mitre).map((c) => c.mitre!))];
  const incident = detail.incidents.find((i) => i.eventId === scan.eventId);
  const flagged = scan.verdict !== "clean";

  const steps: { title: string; tip: string; state: StepState; at?: string; body?: React.ReactNode }[] = [
    {
      title: `Detected · ${scan.change} file`,
      tip: "The agent's watcher saw the change and the Merkle diff against its previous scan listed this file. Every added or modified file is analysed before the directory change is reported.",
      state: "done",
      at: clock(scan.occurredAt),
      body: (
        <>
          <Mono className="text-[11px] text-fg-muted">{scan.path}</Mono> · {scan.size} B · sha256 <Mono className="text-[11px]">{scan.sha256.slice(0, 12)}</Mono>
        </>
      ),
    },
    {
      title: "OWASP file validation",
      tip: "Checks from the OWASP File Upload Cheat Sheet: a safe name, no disguised double extension, an extension allowed in this folder, content whose signature matches the extension, and no executable content where none is expected.",
      state: passed(owasp) ? "done" : "failed",
      body: <Checks checks={owasp} />,
    },
    {
      title: "Hash reputation",
      tip: "The file's SHA-256 is compared with a local, versioned list of known samples. No network lookup and no upload.",
      state: passed(hash) ? "done" : "failed",
      body: <Checks checks={hash} />,
    },
    {
      title: "YARA rules",
      tip: "YARA-X runs the lab's rules over the content. Each rule declares a severity and, where it applies, a MITRE ATT&CK technique.",
      state: passed(yara) ? "done" : "failed",
      body: <Checks checks={yara} />,
    },
    {
      title: `Verdict · ${scan.verdict}`,
      tip: `The highest severity among the failed checks. Clean means these rules found nothing, not that the file is proven safe. Rule set: ${scan.ruleset}.`,
      state: flagged ? "failed" : "done",
      body: techniques.length ? (
        <>
          MITRE ATT&CK <Mono className={cn("text-[11px]", VERDICT_TEXT[scan.verdict])}>{techniques.join(" · ")}</Mono>
        </>
      ) : (
        "No check failed."
      ),
    },
    {
      title: scan.contained ? "Contained on the agent" : flagged ? "Left in place, flagged" : "Nothing to contain",
      tip: "A malicious file is moved out of the monitored folder into the agent's quarantine vault: read-only, never executed. A suspicious file stays where it is until the incident is handled.",
      state: scan.contained ? "done" : flagged ? "failed" : "done",
      body: scan.contained ? "Moved to the agent quarantine vault (read-only)." : undefined,
    },
    {
      title: incident ? `Node decision · ${incidentLabel(incident.kind)}` : "Node decision · recorded",
      tip: "The node applies its fixed policy to the verdict: malicious opens an incident and quarantines the device, suspicious opens an incident and marks it suspicious, clean is only recorded.",
      state: incident ? "failed" : "done",
      at: incident ? clock(incident.openedAt) : undefined,
      body: incident ? (
        <>Incident opened; the protected resource denies {device.name}.</>
      ) : (
        <>No incident. {device.name} stays {STATE_META[device.state].label.toLowerCase()}.</>
      ),
    },
  ];

  return (
    <ol>
      {steps.map((s, i) => (
        <StepRow key={s.title} index={i} state={s.state} title={s.title} tip={s.tip} at={s.at} last={i === steps.length - 1}>
          {s.body}
        </StepRow>
      ))}
    </ol>
  );
}

/** Ultima analiza, cu analizele anterioare selectabile. */
export function FileAnalysis({ device, detail }: { device: EndpointDevice; detail: DeviceDetail }) {
  const [picked, setPicked] = useState<string | null>(null);
  const scans = detail.fileScans;
  if (scans.length === 0) return null;
  const scan = scans.find((s) => s.eventId === picked) ?? scans[0];
  return (
    <section className="border-t border-line px-5 pt-4">
      <h3 className="label-caps mb-3">File analysis</h3>
      {scans.length > 1 && (
        <div className="mb-3 flex flex-wrap gap-1.5">
          {scans.map((s) => (
            <button
              key={s.eventId}
              type="button"
              onClick={() => setPicked(s.eventId)}
              className={cn(
                "rounded-md border px-2 py-0.5 text-[11.5px] transition-colors",
                s.eventId === scan.eventId ? "border-fg/40 text-fg" : "border-line text-fg-subtle hover:text-fg-muted",
              )}
            >
              <span className={VERDICT_TEXT[s.verdict]}>●</span> {s.path.split("/").pop()}
            </button>
          ))}
        </div>
      )}
      <Steps device={device} detail={detail} scan={scan} />
    </section>
  );
}
