// Rationamentul agentului la o schimbare in directorul monitorizat, redat pas
// cu pas din urma lui reala: fisierul devine frunza, arborele se reconstruieste
// nivel cu nivel, radacina noua se compara cu cea veche si cu baseline-ul,
// apoi fiecare fisier trece prin verificarile OWASP, reputatia hash-ului si
// YARA. Agentul a facut totul in cateva milisecunde; ritmul este al consolei.

import { Check, Minus, Pause, Play, RotateCcw, SkipForward, X } from "lucide-react";
import { useMemo, useState, type ReactNode } from "react";
import { Mono } from "@/components/status";
import { StepRow, type StepState } from "@/components/stepper";
import { Button } from "@/components/ui/button";
import { Tip } from "@/components/ui/tooltip";
import {
  approvedPaths,
  baselineAt,
  depthFor,
  isReplayable,
  isUsb,
  locate,
  policyVersionFor,
  scriptFor,
  totalTicks,
  type ScriptStep,
} from "@/domain/analysis";
import { incidentLabel } from "@/domain/feed";
import { integrityTones } from "@/domain/integrity";
import type { MerkleTree as Tree } from "@/domain/merkle";
import { STATE_META } from "@/domain/policy";
import type { DeviceDetail, EndpointDevice, FileVerdict, ScanCheck, ScanTraceView, TraceAnalysis } from "@/domain/types";
import { clock } from "@/lib/format";
import { cn } from "@/lib/utils";
import { useConsole } from "@/store/console";
import { h6, MAX_DRAWN, TreeView, useTree, type NodeTone } from "./TreeView";

const VERDICT_TEXT: Record<FileVerdict, string> = {
  clean: "text-trusted",
  suspicious: "text-suspicious",
  malicious: "text-quarantined",
};
const VERDICT_TONE: Record<FileVerdict, NodeTone> = { clean: "new", suspicious: "warn", malicious: "alert" };
const RANK: Record<FileVerdict, number> = { clean: 0, suspicious: 1, malicious: 2 };
const ms = (us: number) => (us < 1000 ? `${us} µs` : `${(us / 1000).toFixed(1)} ms`);
const fileName = (p: string) => p.split("/").pop() ?? p;

function CheckLine({ c }: { c: ScanCheck }) {
  // Esuata cu severitate `clean` = informativa (de exemplu "dispozitiv nou"): nu schimba verdictul.
  const info = !c.passed && c.severity === "clean";
  const tone = c.passed ? "text-fg-subtle" : info ? "text-fg-muted" : VERDICT_TEXT[c.severity];
  return (
    <span className="flex items-start gap-1.5">
      {c.passed ? (
        <Check className="mt-0.5 size-3 shrink-0 text-fg-faint" />
      ) : info ? (
        <Minus className="mt-0.5 size-3 shrink-0 text-fg-muted" />
      ) : (
        <X className={cn("mt-0.5 size-3 shrink-0", tone)} />
      )}
      <span className="min-w-0">
        <Tip
          content={
            <span className="block space-y-1">
              <span className="block">{c.reference}</span>
              {c.detail && <span className="block opacity-70">{c.detail}</span>}
            </span>
          }
          side="left"
        >
          <span className={cn("cursor-help", c.passed ? "text-fg-subtle" : "text-fg")}>{c.title}</span>
        </Tip>
        {c.mitre && <Mono className={cn("ml-1.5 text-[10.5px]", tone)}>{c.mitre}</Mono>}
        {!c.passed && c.detail && <span className="block text-[11.5px] text-fg-subtle">{c.detail}</span>}
      </span>
    </span>
  );
}

/** Verificarile unei etape; in timpul redarii apar una cate una. */
function Checks({ checks, shown }: { checks: ScanCheck[]; shown: number }) {
  return (
    <span className="block space-y-1">
      {checks.slice(0, shown).map((c) => (
        <CheckLine key={c.id} c={c} />
      ))}
    </span>
  );
}

/** Nodurile care difera de arborele anterior, pe aceeasi pozitie. */
function changedNodes(now: Tree, before: Tree | undefined): Set<number>[] {
  return now.levels.map((level, d) => new Set(level.map((h, i) => (before?.levels[d]?.[i] === h ? -1 : i)).filter((i) => i >= 0)));
}

function RootRow({ label, hash, note, tone }: { label: string; hash?: string; note?: ReactNode; tone?: string }) {
  return (
    <span className="flex items-baseline gap-2">
      <span className="w-[86px] shrink-0 text-fg-subtle">{label}</span>
      <Mono className={cn("text-[11px]", tone ?? "text-fg-muted")}>{hash ? h6(hash) : "—"}</Mono>
      {note && <span className="text-[11px] text-fg-subtle">{note}</span>}
    </span>
  );
}

interface Ctx {
  device: EndpointDevice;
  detail: DeviceDetail;
  trace: ScanTraceView;
  prev?: Tree;
  obs?: Tree;
  fin?: Tree;
  /** Arborele continutului unui stick (USB). */
  content?: Tree;
  /** Redare statica din istoric: textul nu descrie starea de acum a dispozitivului. */
  historical?: boolean;
}

const FAILED_SHORT = (cs: ScanCheck[]) =>
  cs
    .filter((c) => !c.passed)
    .map((c) => c.id.replace(/^(owasp|hash|yara|usb)\./, ""))
    .join(", ");

/** Titlul, explicatia, starea si continutul unui pas, la momentul `sub` al redarii. */
function describe(step: ScriptStep, sub: number, live: boolean, ctx: Ctx) {
  const { trace, detail, device, obs } = ctx;
  const a: TraceAnalysis | undefined = step.analysis !== undefined ? trace.analyses[step.analysis] : undefined;
  const approved = approvedPaths(detail, trace);
  const stage = (s: ScanCheck["stage"]) => a?.checks.filter((c) => c.stage === s) ?? [];
  const passed = (cs: ScanCheck[]) => cs.every((c) => c.passed);
  const reveal = (n: number) => (live ? Math.min(n, sub) : n);
  const media = trace.media;
  const usb = isUsb(trace);
  const ids = new Set([...trace.analyses.map((x) => x.eventId), trace.integrityEvent, media?.eventId].filter(Boolean));
  const incident = detail.incidents.find((i) => ids.has(i.eventId));
  // Evenimentele USB nu apar in `fileScans`: primirea lor se vede din incident sau din starea nodului.
  const atNode = usb
    ? incident || device.session.online
      ? [{ eventId: media?.eventId ?? "", occurredAt: trace.at, receivedAt: incident?.openedAt ?? trace.at }]
      : []
    : detail.fileScans.filter((f) => ids.has(f.eventId));
  const verdict = usb ? (media?.deviceChecks.filter((c) => !c.passed).map((c) => c.severity) ?? []).reduce<FileVerdict>((w, v) => (RANK[v] > RANK[w] ? v : w), "clean") : a?.verdict;

  switch (step.kind) {
    case "usb_seen":
      return {
        title: trace.cause === "usb_detached" ? "USB device removed" : trace.cause === "usb_refused" ? "USB device plugged in while USB is blocked" : "USB device attached",
        tip:
          trace.cause === "usb_refused"
            ? "udev reports the device. USB is blocked on this endpoint, so the agent only reads what the device declares about itself; it does not mount or read it."
            : "udev reports the device; for the simulated stick the agent reads the descriptor and the mounted file system. Nothing on it is executed or modified.",
        state: "done" as StepState,
        at: clock(trace.at),
        body: media ? (
          <>
            {media.device.label} · <Mono className="text-[11px]">{`${media.device.vendorId}:${media.device.productId}`}</Mono>
            {media.device.serial ? (
              <>
                {" "}
                · serial <Mono className="text-[11px]">{media.device.serial}</Mono>
              </>
            ) : null}
          </>
        ) : undefined,
      };
    case "identify": {
      const leaf = obs?.leaves.find((l) => l.path === media?.device.leafPath);
      const identity = media?.deviceChecks.find((c) => c.id === "usb.known");
      return {
        title: media?.known ? "Identify the device · known" : "Identify the device · new",
        tip: "What the device declares about itself: vendor, product, serial and USB interface classes, matched against this endpoint's known devices (its configuration plus the ones an administrator added on the node). These are claims, not proof: a malicious device can copy them, so the content is always checked. The device's leaf in the inventory tree is the SHA-256 of these claims and of its content root.",
        state: "done" as StepState,
        body: media ? (
          <span className="block space-y-0.5">
            <span className="block">
              {media.device.manufacturer} · {media.device.product}
            </span>
            <span className="block">
              interfaces <Mono className="text-[11px] text-fg-muted">{media.device.interfaces.join(" · ")}</Mono>
            </span>
            <span className="block text-fg-subtle">
              {media.known ? "Known device on this endpoint" : trace.cause === "usb_refused" ? "Not a known device" : "New device: never trusted on this endpoint"}
              {identity?.detail && !media.known && trace.cause !== "usb_refused" && identity.detail.includes("allowlisted model") ? " · its model is allowlisted, its serial is not" : ""}
            </span>
            {leaf && (
              <span className="block">
                leaf <Mono className="text-[11px] text-fg">{h6(leaf.hash)}</Mono> = H(descriptor ‖ content root)
              </span>
            )}
          </span>
        ) : undefined,
      };
    }
    case "content": {
      const depth = ctx.content ? ctx.content.levels.length : depthFor(media?.content.entries.length ?? 0);
      const level = Math.min(sub + 1, depth);
      return {
        title: "Hash the stick's content",
        tip: "The files on the stick get their own Merkle tree, built exactly like the monitored folder. Its root goes into the device's leaf: the same stick with different files is a different leaf.",
        state: "done" as StepState,
        body: live ? (
          <>
            level {level} of {depth}
          </>
        ) : (
          <>
            {media?.content.entries.length ?? 0} files · content root <Mono className="text-[11px] text-fg">{h6(media?.content.root ?? "")}</Mono>
          </>
        ),
      };
    }
    case "device": {
      const cs = media?.deviceChecks ?? [];
      return {
        title: "Device checks",
        tip: "Allowlist (CIS Controls 10, NIST MP-7), the declared interfaces (a keyboard or a network card on a storage stick is BadUSB, MITRE T1200), autorun and launchers (T1091, T1204.002), hidden executables (T1564.001), and a comparison with the last time this device was seen.",
        state: (cs.filter((c) => c.id !== "usb.content").every((c) => c.passed) ? "done" : "failed") as StepState,
        body: <Checks checks={cs.filter((c) => c.id !== "usb.content")} shown={reveal(cs.length)} />,
      };
    }
    case "files": {
      if (media?.fastPath)
        return {
          title: "Files on the stick · not analysed again",
          tip: "A known device whose content root equals the root last analysed clean has exactly the same files: the agent recomputed the content tree to know that, and skips the per-file analysis. Any change to any file changes the root and brings back the full analysis.",
          state: "done" as StepState,
          body: (
            <>
              Same content as the copy verified{media.verified ? ` at ${clock(media.verified.at)}` : ""} · {media.device.files} files
            </>
          ),
        };
      const shown = reveal(trace.analyses.length);
      return {
        title: "Files on the stick",
        tip: "Every file goes through the same pipeline as the monitored folder: OWASP checks (with the document types expected on removable media), hash reputation and YARA rules.",
        state: (trace.analyses.every((x) => x.verdict === "clean") ? "done" : "failed") as StepState,
        body: (
          <span className="block space-y-0.5">
            {trace.analyses.slice(0, shown).map((x) => (
              <span key={x.path} className="flex items-start gap-1.5">
                {x.verdict === "clean" ? <Check className="mt-0.5 size-3 shrink-0 text-fg-faint" /> : <X className={cn("mt-0.5 size-3 shrink-0", VERDICT_TEXT[x.verdict])} />}
                <span className="min-w-0">
                  <Mono className="text-[11px] text-fg-muted">{x.path}</Mono> · <span className={VERDICT_TEXT[x.verdict]}>{x.verdict}</span>
                  {x.verdict !== "clean" && <span className="block text-[11.5px] text-fg-subtle">{FAILED_SHORT(x.checks)}</span>}
                </span>
              </span>
            ))}
            {trace.analyses.length === 0 && "No files."}
          </span>
        ),
      };
    }
    case "seen":
      return {
        title: "Change seen",
        tip: "The agent watches the folder (inotify). After a 0.5 s pause it rescans the whole folder; a scan every 10 s catches anything the watcher missed.",
        state: "done" as StepState,
        at: clock(trace.at),
        body: <>{trace.changes.length} change{trace.changes.length > 1 ? "s" : ""} since the previous scan</>,
      };
    case "leaf":
      return {
        title: "Hash the new content",
        tip: "Each file becomes a leaf: SHA-256 of its content, then SHA-256(0x00 ‖ path length ‖ path ‖ size ‖ content hash). The path and size are part of the leaf, so a rename or a truncation changes it too.",
        state: "done" as StepState,
        body: (
          <span className="block space-y-0.5">
            {trace.changes.slice(0, 4).map((c) => {
              const leaf = obs?.leaves.find((l) => l.path === c.path);
              return (
                <span key={c.path} className="block">
                  <Mono className="text-[11px] text-fg-muted">{c.path}</Mono>
                  {c.change === "removed" ? (
                    " · removed"
                  ) : leaf ? (
                    <>
                      {" "}
                      · sha256 <Mono className="text-[11px]">{h6(leaf.fileHash)}</Mono> → leaf <Mono className="text-[11px] text-fg">{h6(leaf.hash)}</Mono>
                    </>
                  ) : null}
                </span>
              );
            })}
          </span>
        ),
      };
    case "rebuild": {
      const depth = obs ? obs.levels.length : depthFor(trace.observed.entries.length);
      const changed = obs ? changedNodes(obs, ctx.prev) : [];
      const count = changed.reduce((n, s) => n + s.size, 0);
      const total = obs ? obs.levels.reduce((n, l) => n + l.length, 0) : 0;
      const level = Math.min(sub + 1, depth);
      return {
        title: usb ? "Rebuild the hardware inventory" : "Rebuild the tree",
        tip: usb
          ? "Every connected device is a leaf of the inventory tree, built like the folder's. A device added, removed or with other content changes the inventory root."
          : "A parent is SHA-256(0x01 ‖ left ‖ right); an odd node is paired with itself. Every node above a changed leaf gets a new hash, all the way to the root.",
        state: "done" as StepState,
        body: live ? (
          <>
            level {level} of {depth}
            {level === depth ? " · root" : ""}
          </>
        ) : (
          <>
            {count} of {total} nodes recomputed{usb ? "" : ` · ${ms(trace.manifestUs)}`}
          </>
        ),
      };
    }
    case "roots": {
      if (usb) {
        const seen = media?.seenBefore;
        return {
          title: "Compare the inventory roots",
          tip: "The previous inventory root against the new one: different roots mean the hardware changed. For a stick seen before, its content root is compared with the one remembered from last time.",
          state: "done" as StepState,
          body: (
            <span className="block space-y-0.5">
              <RootRow label="before" hash={trace.previous?.root} />
              {reveal(2) >= 1 && <RootRow label="now" hash={trace.observed.root} tone="text-fg" note={trace.observed.root === trace.previous?.root ? "= before" : "≠ before"} />}
              {reveal(3) >= 2 && trace.cause === "usb_attached" && (
                <span className="block text-[11px] text-fg-subtle">
                  {seen
                    ? seen.root === media?.content.root
                      ? `This stick was seen at ${clock(seen.at)} with the same content.`
                      : `This stick was seen at ${clock(seen.at)} with other content (${h6(seen.root)} → ${h6(media?.content.root ?? "")}).`
                    : "First time this stick is seen on this endpoint."}
                  {media?.known &&
                    (media.fastPath
                      ? " Known device, content root equal to the verified copy: the files are not analysed again."
                      : media.verified
                        ? ` Known device, content root different from the copy verified at ${clock(media.verified.at)}: every file is analysed again.`
                        : " Known device without a verified copy yet: every file is analysed.")}
                </span>
              )}
            </span>
          ),
        };
      }
      const base = baselineAt(detail, trace.at) ?? (detail.baseline ? { version: detail.baseline.version, root: detail.baseline.root } : undefined);
      const same = trace.observed.root === trace.previous?.root;
      const atBase = base && trace.observed.root === base.root;
      const verified = obs ? obs.root === trace.observed.root : undefined;
      return {
        title: "Compare the roots",
        tip: "One comparison is enough to know whether anything changed: equal roots end the scan here. Different roots say that something changed, not yet what.",
        state: "done" as StepState,
        body: (
          <span className="block space-y-0.5">
            <RootRow label="previous scan" hash={trace.previous?.root} />
            {reveal(2) >= 1 && <RootRow label="this scan" hash={trace.observed.root} tone="text-fg" note={same ? "= previous" : "≠ previous"} />}
            {reveal(3) >= 2 && base && (
              <RootRow label={`approved v${base.version}`} hash={base.root} tone={atBase ? "text-trusted" : undefined} note={atBase ? "= this scan" : "≠ this scan"} />
            )}
            {reveal(4) >= 3 && verified !== undefined && (
              <span className="block text-[11px] text-fg-faint">{verified ? "Recomputed in this browser: same root." : "Recomputed in this browser: different root."}</span>
            )}
          </span>
        ),
      };
    }
    case "diff":
      return {
        title: "Name the difference",
        tip: "The agent compares the two manifests path by path to find the files behind the new root. A change to an approved file is an integrity violation by itself; a new file is judged by its analysis.",
        state: trace.changes.some((c) => approved.has(c.path)) ? ("failed" as StepState) : ("done" as StepState),
        body: (
          <span className="block space-y-0.5">
            {trace.changes.map((c) => (
              <span key={c.path} className="block">
                <span className={approved.has(c.path) ? "text-quarantined" : "text-fg"}>{c.change === "added" ? "+" : c.change === "removed" ? "−" : "~"}</span>{" "}
                <Mono className="text-[11px] text-fg-muted">{c.path}</Mono> · {c.change}
                {approved.has(c.path) ? <span className="text-quarantined"> · approved file</span> : c.change === "added" ? " · new, outside the baseline" : ""}
              </span>
            ))}
          </span>
        ),
      };
    case "owasp": {
      const cs = stage("owasp");
      return {
        title: `OWASP checks · ${fileName(a!.path)}`,
        tip: "From the OWASP File Upload Cheat Sheet: a safe name, no disguised double extension, an extension allowed in this folder, content whose signature matches the extension, no executable content where none is expected.",
        state: (passed(cs) ? "done" : "failed") as StepState,
        body: <Checks checks={cs} shown={reveal(cs.length)} />,
      };
    }
    case "reputation": {
      const cs = stage("hash");
      return {
        title: "Hash reputation",
        tip: "The SHA-256 of the content is compared with a local, versioned list of known samples. No network lookup, no upload.",
        state: (passed(cs) ? "done" : "failed") as StepState,
        body: <Checks checks={cs} shown={reveal(cs.length)} />,
      };
    }
    case "yara": {
      const cs = stage("yara");
      return {
        title: "YARA rules",
        tip: "YARA-X runs the lab's rules over the content. Each rule declares a severity and, where it applies, a MITRE ATT&CK technique.",
        state: (passed(cs) ? "done" : "failed") as StepState,
        body: <Checks checks={cs} shown={reveal(cs.length)} />,
      };
    }
    case "verdict": {
      if (usb) {
        const all = [...(media?.deviceChecks ?? []), ...trace.analyses.flatMap((x) => x.checks)];
        const techniques = [...new Set(all.filter((c) => !c.passed && c.mitre).map((c) => c.mitre!))];
        const v = verdict ?? "clean";
        return {
          title: `Verdict · ${v}`,
          tip: "The highest severity among the device checks and its files; being new is informative only. A clean device, new or known, is only recorded (a new one can then be added). Suspicious structure or files mark the endpoint suspicious. Malicious content or a disguised keyboard quarantines the endpoint, ejects the device and blocks USB.",
          state: (v === "clean" ? "done" : "failed") as StepState,
          body: techniques.length ? (
            <>
              MITRE ATT&CK <Mono className={cn("text-[11px]", VERDICT_TEXT[v])}>{techniques.join(" · ")}</Mono>
              {v === "suspicious" && " · nothing on the stick was run; it stays attached and flagged until it is ejected"}
              {v === "malicious" && " · nothing on the stick was run"}
            </>
          ) : v === "clean" && !media?.known ? (
            "No check failed · new device, not trusted yet: it can be added."
          ) : (
            "No check failed."
          ),
        };
      }
      const techniques = [...new Set(a!.checks.filter((c) => !c.passed && c.mitre).map((c) => c.mitre!))];
      return {
        title: `Verdict · ${a!.verdict}`,
        tip: "The highest severity among the failed checks. Clean means these rules found nothing, not that the file is proven safe.",
        state: (a!.verdict === "clean" ? "done" : "failed") as StepState,
        body: (
          <>
            {techniques.length ? (
              <>
                MITRE ATT&CK <Mono className={cn("text-[11px]", VERDICT_TEXT[a!.verdict])}>{techniques.join(" · ")}</Mono> ·{" "}
              </>
            ) : (
              "No check failed · "
            )}
            analysed in {ms(a!.durationUs)}
          </>
        ),
      };
    }
    case "contain": {
      const moved = trace.analyses.filter((x) => x.contained).map((x) => x.path);
      const back = trace.afterContainment?.root === trace.previous?.root;
      return {
        title: "Contained on the agent",
        tip: "A suspicious or malicious file is isolated outside the monitored folder in the agent's read-only quarantine vault. Its verdict stays unchanged. The agent then rebuilds the tree without it.",
        state: "done" as StepState,
        body: (
          <>
            <Mono className="text-[11px] text-fg-muted">{moved.join(", ")}</Mono> moved to the quarantine vault (read-only). Root now{" "}
            <Mono className="text-[11px]">{h6(trace.afterContainment!.root)}</Mono>
            {back ? ", equal to the previous root." : "."}
          </>
        ),
      };
    }
    case "eject": {
      const back = trace.afterContainment?.root === trace.previous?.root;
      return {
        title: "Ejected automatically",
        tip: "The agent removes a malicious device at once, without waiting for the node: it leaves the hardware inventory and the inventory tree is rebuilt without it. Nothing on it was run or modified.",
        state: "done" as StepState,
        body: (
          <>
            {media?.device.label ?? "The device"} removed from the inventory · root now <Mono className="text-[11px]">{h6(trace.afterContainment?.root ?? "")}</Mono>
            {back ? ", equal to the root before it was attached." : "."}
          </>
        ),
      };
    }
    case "lockdown": {
      const lock = media?.lockdown;
      const refused = trace.cause === "usb_refused";
      return {
        title: refused ? "Refused · USB is blocked" : "USB communication cut",
        tip: "Simulated USB lockdown: the agent keeps it in its local state (it survives a restart) and reports it to the node in every heartbeat. On a real host this is deauthorizing the USB ports (sysfs authorized=0) or a USBGuard block rule. While it lasts, every new device is refused and only identified. Only the node lifts it, and only after the USB incident is remediated; Repair problem does it as one of its steps.",
        state: (refused ? "failed" : "done") as StepState,
        at: lock && !refused ? clock(lock.since) : undefined,
        body: refused ? (
          <>
            Not mounted, not read{lock ? ` · USB blocked since ${clock(lock.since)} after ${lock.device}` : ""}.
          </>
        ) : (
          <>Every new USB device is now refused and only identified, until the node lifts the lockdown after the incident is repaired.</>
        ),
      };
    }
    case "report": {
      const first = atNode[0];
      return {
        title: "Reported to the node",
        tip: "The agent queues each event locally and sends it over its mutual TLS + AHPQ channel; it is deleted from the queue only after the node confirms it.",
        state: (first || (ctx.historical && incident) ? "done" : "missing") as StepState,
        body: !first && ctx.historical ? (
          incident ? "Received by the node (it opened the incident)." : "Not in the node's recent scan list."
        ) : first ? (
          usb ? (
            trace.cause === "usb_refused" ? "UsbRefused event sent over the AHPQ channel." : "UsbScan event sent over the AHPQ channel."
          ) : (
            <>
              {atNode.length} event{atNode.length > 1 ? "s" : ""} received by the node · +{Math.max(0, first.receivedAt - first.occurredAt)} ms
            </>
          )
        ) : device.link?.mode === "standby" ? (
          "Queued on the agent until it connects."
        ) : (
          "Waiting for the node…"
        ),
      };
    }
    case "decision":
      return {
        title: incident ? `Node decision · ${incidentLabel(incident.kind)}` : "Node decision",
        tip: usb
          ? "The node applies its fixed policy: a malicious device quarantines the endpoint and the node records the USB lockdown (only the node can lift it); a suspicious one marks it suspicious; a clean one, new or known, and a refused one are only recorded."
          : "The node applies its fixed policy: a malicious file quarantines the device, a suspicious file marks it suspicious, a clean new file is only recorded. A changed approved file is always quarantine.",
        state: (incident ? "failed" : atNode.length ? "done" : "missing") as StepState,
        at: incident ? clock(incident.openedAt) : undefined,
        body: ctx.historical ? (
          incident ? `Incident opened · the protected resource denied ${device.name} until reintegration.` : atNode.length ? "Recorded, no incident." : "Not in the node's recent records."
        ) : incident ? (
          <>
            Incident opened · {device.name} is {STATE_META[device.state].label.toLowerCase()}; the protected resource denies it.
          </>
        ) : atNode.length ? (
          <>
            Recorded, no incident · {device.name} stays {STATE_META[device.state].label.toLowerCase()}.
          </>
        ) : (
          "Not decided yet: the node has not received the events."
        ),
      };
    case "baseline": {
      const v = policyVersionFor(detail, trace);
      return {
        title: v ? `Baseline v${v.version} approved by policy` : "Update the baseline",
        tip: "Policy v3: the node asks for a snapshot and approves it automatically only if it differs from the approved baseline by new files the agent analysed clean (same path, same SHA-256). An approved file that changes is never approved automatically. Earlier versions are kept.",
        state: (v ? "done" : "missing") as StepState,
        at: v ? clock(v.approvedAt) : undefined,
        body: v ? (
          <>
            Snapshot uploaded and verified by the node · root <Mono className="text-[11px] text-trusted">{h6(v.root)}</Mono> · {v.paths.length} approved files. From now on a
            change to {trace.changes.length > 1 ? "these files" : "this file"} is an integrity violation.
          </>
        ) : (
          "Waiting for the node to receive and verify a snapshot…"
        ),
      };
    }
  }
}

/** Arborele afisat la pasul curent, cu tonul fiecarui nod. */
function Stage({ script, current, sub, live, ctx }: { script: ScriptStep[]; current: number; sub: number; live: boolean; ctx: Ctx }) {
  const { trace, prev, obs, fin, content, detail } = ctx;
  const usb = isUsb(trace);
  const kind = script[current]?.kind ?? script.at(-1)?.kind ?? "decision";
  const before = kind === "seen" || kind === "leaf" || kind === "usb_seen" || kind === "identify";
  const after = kind === "contain" || kind === "eject" || kind === "lockdown" || kind === "report" || kind === "decision" || kind === "baseline";
  const approvedNow = kind === "baseline" && !!policyVersionFor(detail, trace);
  const showContent = usb && kind === "content";
  const tree = showContent ? content : before ? prev : after && fin ? fin : obs;
  const changedPaths = new Set(trace.changes.map((c) => c.path));
  const verdictOf = new Map<string, FileVerdict>(trace.analyses.map((a) => [a.path, a.verdict]));
  if (usb && trace.media) {
    const worst = trace.media.deviceChecks.filter((c) => !c.passed).reduce<FileVerdict>((w, c) => (RANK[c.severity] > RANK[w] ? c.severity : w), "clean");
    verdictOf.set(trace.media.device.leafPath, worst);
  }
  // Pana la verdict, frunza ramane doar "schimbata".
  const decided = new Set<string>();
  script.forEach((s, i) => {
    if (s.kind !== "verdict" || !(i < current || (i === current && sub > 0) || !live)) return;
    if (usb && trace.media) decided.add(trace.media.device.leafPath);
    else if (s.analysis !== undefined) decided.add(trace.analyses[s.analysis].path);
  });
  // Numele dispozitivelor in inventar (frunzele au calea `usb/<vid>-<pid>/<serie>`).
  const labels = new Map<string, string>(detail.hardware?.devices.map((d) => [d.leafPath, d.label]) ?? []);
  if (trace.media) labels.set(trace.media.device.leafPath, trace.media.device.label);

  if (!tree) return <p className="text-xs text-fg-subtle">{(before ? trace.previous?.entries.length : 1) === 0 ? "No device attached before." : "Computing…"}</p>;
  if (tree.leaves.length === 0)
    return (
      <p className="text-xs text-fg-subtle">
        {trace.cause === "usb_refused" ? "No device attached: the refused device was never mounted." : usb ? "No device attached." : "The directory is empty."}
      </p>
    );
  if (tree.leaves.length > MAX_DRAWN) return <p className="text-xs text-fg-subtle">{tree.leaves.length} leaves: too many to draw here.</p>;
  const changed = tree === obs ? changedNodes(obs, prev) : [];
  const depth = tree.levels.length;
  const approved = approvedPaths(detail, trace);
  const severityTones = integrityTones(tree, new Map(tree.leaves.map((leaf) => [leaf.path,
    changedPaths.has(leaf.path) && decided.has(leaf.path) ? approved.has(leaf.path) ? "modified" : "added" : "same",
  ])), verdictOf);

  const tone = (level: number, i: number): NodeTone => {
    if (showContent) {
      if (live && level > sub) return "pending";
      return level === depth - 1 ? "accent" : "normal";
    }
    if (level === 0) {
      const path = tree.leaves[i].path;
      if (!changedPaths.has(path) || before || approvedNow) return "normal";
      const v = verdictOf.get(path);
      if (v && decided.has(path)) return usb ? VERDICT_TONE[v] : severityTones[0][i];
      return "accent";
    }
    if (tree !== obs) return "normal";
    if (kind === "rebuild" && live && level > sub) return "pending";
    if (kind === "rebuild" || kind === "roots") return changed[level]?.has(i) ? "accent" : "normal";
    return usb ? "normal" : severityTones[level][i];
  };

  const caption = showContent
    ? `${trace.media?.device.label ?? "Stick"} content · root ${live && sub < depth - 1 ? "……" : h6(tree.root)}`
    : trace.cause === "usb_refused"
      ? `Inventory unchanged · root ${h6(tree.root)} · the refused device was never mounted`
      : before
      ? `${usb ? "Inventory before" : "Previous scan"} · root ${h6(trace.previous?.root ?? "")}`
      : approvedNow
        ? `Approved baseline · root ${h6(tree.root)}`
        : tree === fin
          ? `${usb ? "After the automatic eject" : "After containment"} · root ${h6(fin.root)}`
          : `${usb ? "Inventory now" : "This scan"} · root ${kind === "rebuild" && live && sub < depth - 1 ? "……" : h6(tree.root)}`;

  return (
    <div>
      <TreeView
        tree={tree}
        tone={tone}
        leafTitle={showContent ? undefined : (i) => labels.get(tree.leaves[i].path)}
        leafSub={(i) => {
          if (showContent) return undefined;
          const path = tree.leaves[i].path;
          if (before || !changedPaths.has(path)) return undefined;
          if (approvedNow) return "approved";
          const v = verdictOf.get(path);
          if (v && decided.has(path)) return usb ? v : `new · ${v}`;
          return usb ? "attached" : trace.changes.find((c) => c.path === path)?.change;
        }}
      />
      <p className="mt-2 text-[11px] text-fg-faint">{caption}</p>
    </div>
  );
}

/** Eticheta unei urme in lista: schimbarea principala si verdictul cel mai sever. */
function TraceChip({ trace, active, onClick }: { trace: ScanTraceView; active: boolean; onClick: () => void }) {
  const verdicts = [...trace.analyses.map((a) => a.verdict), ...(trace.media?.deviceChecks.filter((c) => !c.passed).map((c) => c.severity) ?? [])];
  const worst = verdicts.sort((x, y) => RANK[y] - RANK[x])[0];
  const main = trace.changes[0];
  const refused = trace.cause === "usb_refused";
  const sign = refused ? "×" : main?.change === "added" ? "+" : main?.change === "removed" ? "−" : "~";
  return (
    <button
      type="button"
      onClick={onClick}
      className={cn(
        "rounded-md border px-2 py-0.5 text-[11.5px] transition-colors",
        active ? "border-fg/40 text-fg" : "border-line text-fg-subtle hover:text-fg-muted",
      )}
    >
      <span className={refused ? "text-quarantined" : worst ? VERDICT_TEXT[worst] : "text-fg-muted"}>{sign}</span> {trace.media ? trace.media.device.label : fileName(main?.path ?? "")}
      {!trace.media && trace.changes.length > 1 ? ` +${trace.changes.length - 1}` : ""} <span className="text-fg-faint">{clock(trace.at)}</span>
    </button>
  );
}

export function ChangeAnalysis({ device, detail, scope }: { device: EndpointDevice; detail: DeviceDetail; scope: "files" | "hardware" }) {
  const replay = useConsole((s) => s.analyses[device.id]);
  const start = useConsole((s) => s.startAnalysis);
  const toggle = useConsole((s) => s.toggleAnalysis);
  const skip = useConsole((s) => s.skipAnalysis);
  const [picked, setPicked] = useState<string | null>(null);

  const traces = useMemo(() => detail.traces.filter((t) => isReplayable(t) && isUsb(t) === (scope === "hardware")).slice(0, 6), [detail.traces, scope]);
  const running = !!replay && replay.tick < replay.total && traces.some((t) => t.id === replay.traceId);
  const trace = (running ? traces.find((t) => t.id === replay.traceId) : undefined) ?? traces.find((t) => t.id === picked) ?? traces[0];

  const prev = useTree(trace?.previous?.entries);
  const obs = useTree(trace?.observed.entries);
  const fin = useTree(trace?.afterContainment?.entries);
  const content = useTree(trace?.media?.content.entries.length ? trace.media.content.entries : undefined);
  if (!trace) return null;

  const script = scriptFor(trace, approvedPaths(detail, trace));
  const live = running && replay.traceId === trace.id;
  const tick = live ? replay.tick : totalTicks(script);
  const { step: current, sub } = locate(script, tick);
  const ctx: Ctx = { device, detail, trace, prev, obs, fin, content };

  return (
    <section className="border-t border-line px-5 pt-4">
      <div className="mb-3 flex items-center justify-between gap-2">
        <h3 className="label-caps">{isUsb(trace) ? "Hardware change analysis" : "Change analysis"}</h3>
        <span className="flex items-center gap-1">
          {live ? (
            <>
              <Tip content={replay.paused ? "Resume" : "Pause"}>
                <Button variant="ghost" size="icon-sm" onClick={() => toggle(device.id)} aria-label={replay.paused ? "Resume" : "Pause"}>
                  {replay.paused ? <Play /> : <Pause />}
                </Button>
              </Tip>
              <Tip content="Show the result">
                <Button variant="ghost" size="icon-sm" onClick={() => skip(device.id)} aria-label="Skip">
                  <SkipForward />
                </Button>
              </Tip>
            </>
          ) : (
            <Tip content="Replay the agent's reasoning step by step. The agent did it in milliseconds; only the explanation is slowed down.">
              <Button variant="ghost" size="sm" onClick={() => start(device.id, trace.id)}>
                <RotateCcw /> Replay
              </Button>
            </Tip>
          )}
        </span>
      </div>

      {traces.length > 1 && (
        <div className="mb-3 flex flex-wrap gap-1.5">
          {traces.map((t) => (
            <TraceChip key={t.id} trace={t} active={t.id === trace.id} onClick={() => !running && setPicked(t.id)} />
          ))}
        </div>
      )}

      <div className="mb-4">
        <Stage script={script} current={current} sub={sub} live={live} ctx={ctx} />
      </div>

      <ol>
        {script.map((step, i) => {
          const d = describe(step, i === current ? sub + 1 : step.ticks, live && i === current, ctx);
          const state: StepState = i < current ? d.state : i === current ? (live ? "active" : d.state) : "pending";
          return (
            <StepRow
              key={`${step.kind}-${step.analysis ?? ""}`}
              index={i}
              state={state}
              title={d.title}
              tip={d.tip}
              at={i <= current ? d.at : undefined}
              last={i === script.length - 1}
              explainMissing
            >
              {d.body}
            </StepRow>
          );
        })}
      </ol>
    </section>
  );
}

/**
 * O urma redata static (istoric, raport): toti pasii vizibili, fara cronometre.
 * Arborele afisat este cel de la verdict (frunza semnalata si drumul ei pana la
 * radacina), nu cel de dupa izolare.
 */
export function StaticChangeAnalysis({ device, detail, trace }: { device: EndpointDevice; detail: DeviceDetail; trace: ScanTraceView }) {
  const prev = useTree(trace.previous?.entries);
  const obs = useTree(trace.observed.entries);
  const fin = useTree(trace.afterContainment?.entries);
  const content = useTree(trace.media?.content.entries.length ? trace.media.content.entries : undefined);
  const script = scriptFor(trace, approvedPaths(detail, trace));
  const kinds: string[] = script.map((s) => s.kind);
  const focus = ["verdict", "diff", "roots"].map((k) => kinds.lastIndexOf(k)).find((i) => i >= 0) ?? script.length;
  const ctx: Ctx = { device, detail, trace, prev, obs, fin, content, historical: true };
  return (
    <div>
      <div className="mb-4">
        <Stage script={script} current={focus} sub={0} live={false} ctx={ctx} />
      </div>
      <ol>
        {script.map((step, i) => {
          const d = describe(step, step.ticks, false, ctx);
          return (
            <StepRow key={`${step.kind}-${step.analysis ?? ""}`} index={i} state={d.state} title={d.title} tip={d.tip} at={d.at} last={i === script.length - 1} explainMissing>
              {d.body}
            </StepRow>
          );
        })}
      </ol>
    </div>
  );
}
