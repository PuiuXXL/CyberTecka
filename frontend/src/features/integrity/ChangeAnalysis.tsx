// Rationamentul agentului la o schimbare in directorul monitorizat, redat pas
// cu pas din urma lui reala: fisierul devine frunza, arborele se reconstruieste
// nivel cu nivel, radacina noua se compara cu cea veche si cu baseline-ul,
// apoi fiecare fisier trece prin verificarile OWASP, reputatia hash-ului si
// YARA. Agentul a facut totul in cateva milisecunde; ritmul este al consolei.
// O detectie comportamentala (ransomware, T1486) are redarea ei: valul vazut in
// fereastra, entropia fisierelor noi, extensiile si nota, regula, raspunsul local.
// Faza 2 adauga procesul: procesul vazut, linia lui (parinte → copil), executabilul
// si locatia lui, verificarile regulii una cate una, verdictul si oprirea locala.
// Faza 3 adauga reteaua: conexiunile vazute, destinatia verificata in threat intel sau
// intervalele (beaconing), verdictul, oprirea si izolarea de retea simulata a gazdei.

import { Check, Minus, Pause, Play, RotateCcw, SkipForward, X } from "lucide-react";
import { useMemo, useState, type ReactNode } from "react";
import { Mono } from "@/components/status";
import { StepRow, type StepState } from "@/components/stepper";
import { Button } from "@/components/ui/button";
import { Tip } from "@/components/ui/tooltip";
import {
  actorOf,
  approvedPaths,
  baselineAt,
  burstRows,
  depthFor,
  isBehavior,
  isRefused,
  isReplayable,
  isUsb,
  locate,
  policyVersionFor,
  processOnly,
  ransomExtensions,
  scriptFor,
  stoppedAfter,
  totalTicks,
  traceScopes,
  type ScriptStep,
  type TraceScope,
} from "@/domain/analysis";
import { incidentLabel } from "@/domain/feed";
import { integrityTones } from "@/domain/integrity";
import type { MerkleTree as Tree } from "@/domain/merkle";
import { STATE_META } from "@/domain/policy";
import type { DeviceDetail, EndpointDevice, FileVerdict, NetConnectionView, ScanCheck, ScanTraceView, TraceAnalysis } from "@/domain/types";
import { clock } from "@/lib/format";
import { cn } from "@/lib/utils";
import { useConsole } from "@/store/console";
import { LineageChain, PersistenceList, ProcLabel } from "./Processes";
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
    .map((c) => c.id.replace(/^(owasp|hash|yara|usb|content)\./, ""))
    .join(", ");

const SIGN = { added: "+", removed: "−", modified: "~" } as const;
const MAX_LISTED = 8;

/** Cum decide fiecare regula de proces (tooltip-ul pasului de verdict). */
const RULE_TIP: Record<string, string> = {
  exec_from_writable:
    "Malicious when the executed file was flagged by the per-file analysis or arrived minutes before it ran (the dropper pattern: write, then run); suspicious when a file that was already there runs from a data folder. Running from removable media adds T1091.",
  shell_from_document:
    "A document viewer has no reason to start a shell: this is how a macro or an exploit in a document gets a foothold (T1059.004 after T1204.002). Malicious: the agent kills the shell subtree and leaves the viewer to the node. In the lab the viewer is recognised by its process name, which a real EDR would confirm with the image path and signer.",
  persistence:
    "Installers write startup entries too (sync clients, shell managers), so persistence alone is suspicious: nothing is killed. It is malicious when an entry points into a writable staging folder or its writer is already flagged malicious.",
  c2_connection:
    "Malicious: the destination is listed in the lab's threat-intel file. The techniques come from the intel entry (the beacon speaks HTTP: T1071.001) plus what the agent observes itself: a port that is not a well-known service port (T1571). The agent sees addresses and ports, never payloads. It kills the process and isolates the host.",
  beaconing:
    "Suspicious: the same process connects to the same destination at a regular interval (at least 4 connections within 120 s, mean interval 0.5 s to 300 s, jitter at most 25%). Regularity alone is not proof (update checks are regular too), so nothing is killed unless the destination is also in the threat-intel list. T1071 is the usual mapping of C2 check-ins; T1029 is not claimed because no data volume is observed.",
};

/** Explicatia izolarii de retea simulate (tooltip). */
const ISOLATION_TIP =
  "Simulated host network isolation: the agent keeps it in its local state (it survives a restart) and reports it in every heartbeat; the node records it, re-imposes it if the agent stops applying it, and is the only one to lift it, after the incident is remediated (Repair problem does it as a step). While it lasts, any lab process of this endpoint that opens a connection to anything but the Security Nodes is killed and reported; the agent's own channel to the nodes keeps working. On a real host this maps to firewall rules (nftables or WFP) that allow only the Security Nodes; nothing in the OS firewall is changed here (no root).";

/** O conexiune: protocol, adrese, starea, eticheta threat intel. */
function ConnLine({ c, proc }: { c: NetConnectionView; proc?: string }) {
  return (
    <span className="block">
      {proc && <span className="text-fg-muted">{proc} · </span>}
      <Mono className="text-[11px] text-fg-subtle">{c.proto}</Mono> <Mono className="text-[11px]">{c.local}</Mono> →{" "}
      <Mono className={cn("text-[11px]", c.ioc ? "text-quarantined" : c.refused ? "text-suspicious" : "text-fg")}>{c.remote}</Mono>{" "}
      <span className="text-fg-subtle">
        · {c.state}
        {c.firstSeen ? ` · first seen ${clock(c.firstSeen)}` : ""}
        {c.ioc ? ` · ${c.ioc}` : ""}
        {c.refused ? " · refused" : ""}
      </span>
    </span>
  );
}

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
  const behavior = isBehavior(trace) ? trace.behavior : undefined;
  const burst = behavior?.burst;
  const act = behavior?.activity;
  const net = act?.network;
  const refused = isRefused(trace) ? trace.refused : undefined;
  const ids = new Set([...trace.analyses.map((x) => x.eventId), trace.integrityEvent, media?.eventId, behavior?.eventId, refused?.eventId].filter(Boolean));
  // O detectie comportamentala deschide incidentul; analizele fisierelor ei se leaga de el.
  const incident = (behavior && detail.incidents.find((i) => i.eventId === behavior.eventId)) ?? detail.incidents.find((i) => ids.has(i.eventId));
  // Evenimentele USB nu apar in `fileScans`: primirea lor se vede din incident sau din starea nodului.
  const atNode = usb
    ? incident || device.session.online
      ? [{ eventId: media?.eventId ?? "", occurredAt: trace.at, receivedAt: incident?.openedAt ?? trace.at }]
      : []
    : [
        ...detail.behaviors.filter((f) => ids.has(f.eventId)),
        ...detail.fileScans.filter((f) => ids.has(f.eventId)),
        ...(detail.netRefused ?? []).filter((f) => ids.has(f.eventId)),
      ];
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
    case "burst": {
      const rows = burstRows(burst?.files ?? []);
      const listed = Math.min(rows.length, MAX_LISTED);
      const shown = Math.min(reveal(rows.length), listed);
      const span = burst ? (burst.lastAt - burst.firstAt) / 1000 : 0;
      const windowS = (burst?.windowMs ?? 10_000) / 1000;
      return {
        title: "Burst of changes",
        tip: `The ransomware rule keeps a ${windowS} s sliding window over what the folder scans see. A burst is at least ${burst?.minFiles ?? 3} existing files rewritten, renamed or deleted inside the window; new files alone (a copy, a download) are not a burst. A scan runs 0.5 s after the folder goes quiet, so the rule sees a burst within about a second.`,
        state: (burst && burst.affected >= burst.minFiles ? "failed" : "done") as StepState,
        at: clock(burst?.firstAt ?? trace.at),
        body: (
          <span className="block space-y-0.5">
            {rows.slice(0, shown).map(({ file: f, replacedBy }) => (
              <span key={f.path} className="block">
                <span className={f.change === "added" ? "text-fg" : "text-quarantined"}>{SIGN[f.change]}</span> <Mono className="text-[11px] text-fg-muted">{f.path}</Mono>
                {replacedBy ? (
                  <>
                    {" "}
                    → <Mono className="text-[11px] text-quarantined">{fileName(replacedBy.path)}</Mono>
                  </>
                ) : (
                  <> · {f.change === "added" ? "new" : f.change}</>
                )}
              </span>
            ))}
            {rows.length > listed && shown >= listed && <span className="block text-fg-subtle">+{rows.length - listed} more</span>}
            {(!live || sub > listed) && burst && (
              <span className="block text-fg-subtle">
                {burst.affected} existing file{burst.affected === 1 ? "" : "s"} rewritten, renamed or deleted {span < 0.001 ? "in one scan" : `within ${span.toFixed(1)} s`} · rule: at least{" "}
                {burst.minFiles} within {windowS} s
              </span>
            )}
          </span>
        ),
      };
    }
    case "measure": {
      const written = (burst?.files ?? []).filter((f) => f.change !== "removed");
      const shown = Math.min(reveal(written.length), MAX_LISTED);
      const min = burst?.entropyMinBytes ?? 512;
      return {
        title: "Measure the new content",
        tip: `Shannon entropy of each new file's bytes. Encrypted data looks random: close to 8 bits per byte. Above ${burst?.entropyThreshold ?? 7.2} bits/byte over at least ${min} bytes, with no compressed or media signature (ZIP, PNG, JPEG, gzip, PDF…), the content looks encrypted. Smaller files are not judged: a few hundred random bytes measure well below 8.`,
        state: (written.some((f) => f.encrypted) ? "failed" : "done") as StepState,
        body: (
          <span className="block space-y-0.5">
            {written.slice(0, shown).map((f) => (
              <span key={f.path} className="block">
                <Mono className="text-[11px] text-fg-muted">{fileName(f.path)}</Mono> ·{" "}
                {f.entropy !== undefined ? `${f.entropy.toFixed(2)} bits/byte` : "not measured"}
                {f.size !== undefined && <span className="text-fg-subtle"> · {f.size} B</span>} ·{" "}
                {f.encrypted ? (
                  <span className="text-quarantined">looks encrypted</span>
                ) : f.container ? (
                  <span className="text-fg-subtle">{f.container}: exempt</span>
                ) : f.size !== undefined && f.size < min ? (
                  <span className="text-fg-subtle">too small to judge</span>
                ) : (
                  <span className="text-fg-subtle">plain content</span>
                )}
              </span>
            ))}
            {written.length > MAX_LISTED && shown >= MAX_LISTED && <span className="block text-fg-subtle">+{written.length - MAX_LISTED} more</span>}
          </span>
        ),
      };
    }
    case "evidence": {
      const files = burst?.files ?? [];
      const exts = ransomExtensions(files);
      const notes = files.filter((f) => f.ransomNote);
      const yaraNote = (path: string) => trace.analyses.some((x) => x.path === path && x.checks.some((c) => !c.passed && c.id === "yara.Ransom_Note"));
      return {
        title: "Extensions and ransom note",
        tip: "A ransomware extension (.locked, .enc, .crypt…) on a file that replaced an existing one, and a file named like a ransom note (README_DECRYPT, HOW_TO_RECOVER…). The note's text is also checked by the Ransom_Note YARA rule in its own analysis. .lock is not on the list: Cargo.lock and yarn.lock are ordinary files.",
        state: (exts.length || notes.length ? "failed" : "done") as StepState,
        body: (
          <span className="block space-y-0.5">
            {exts.map((e) => (
              <span key={e.ext} className="block">
                <Mono className="text-[11px] text-quarantined">{e.ext}</Mono> · {e.files} file{e.files === 1 ? "" : "s"}
                {e.replacing ? <span className="text-fg-subtle"> · {e.replacing === e.files ? "each" : e.replacing} replacing an existing file</span> : null}
              </span>
            ))}
            {reveal(3) >= 2 &&
              notes.map((f) => (
                <span key={f.path} className="block">
                  ransom note <Mono className="text-[11px] text-quarantined">{f.path}</Mono>
                  {yaraNote(f.path) && <span className="text-fg-subtle"> · its text matched YARA Ransom_Note</span>}
                </span>
              ))}
            {!exts.length && !notes.length && "No ransomware extension and no ransom note."}
          </span>
        ),
      };
    }
    case "rule": {
      const b = behavior!;
      const conditions: [string, boolean, string][] = burst
        ? [
            ["Burst", burst.affected >= burst.minFiles, `${burst.affected} existing files, at least ${burst.minFiles}`],
            ["Encryption evidence", burst.evidenceFiles >= burst.minEvidence, `${burst.evidenceFiles} new files, at least ${burst.minEvidence}`],
            ["Ransom note", burst.files.some((f) => f.ransomNote), "extra evidence"],
          ]
        : [];
      return {
        title: `Rule ${b.ruleId} · ${b.verdict}`,
        tip: "Malicious when a burst comes with at least 2 new files carrying encryption evidence (entropy or a ransomware extension); a ransom note is extra evidence. A burst with a single piece of evidence, or a note next to an encrypted file, is suspicious. New files alone, ordinary edits, archives and bulk deletions do not match. MITRE ATT&CK T1486: Data Encrypted for Impact.",
        state: "failed" as StepState,
        body: (
          <span className="block space-y-1">
            {conditions.slice(0, reveal(conditions.length)).map(([label, met, text]) => (
              <span key={label} className="flex items-start gap-1.5">
                {met ? <X className={cn("mt-0.5 size-3 shrink-0", VERDICT_TEXT[b.verdict])} /> : <Minus className="mt-0.5 size-3 shrink-0 text-fg-muted" />}
                <span>
                  {label} <span className="text-fg-subtle">· {text}</span>
                </span>
              </span>
            ))}
            <span className="block">
              MITRE ATT&CK <Mono className={cn("text-[11px]", VERDICT_TEXT[b.verdict])}>{b.mitre.join(" · ")}</Mono>
            </span>
          </span>
        ),
      };
    }
    case "respond": {
      const b = behavior!;
      const shown = reveal(b.response.length);
      return {
        title: "Local response",
        tip: "What the agent did on its own, before the node decides: flagged files go to its read-only quarantine vault, it proposes no snapshot while the burst lasts, and it reports. It does not repair approved files: restoring the baseline is the node's decision. No lab process was attributed to this burst (Phase 1 traces have no process telemetry), so nothing was killed.",
        state: "done" as StepState,
        body: (
          <span className="block space-y-0.5">
            {b.response.slice(0, shown).map((r) => (
              <span key={r} className="block">
                {r}
              </span>
            ))}
            {b.process && (
              <span className="block">
                process <Mono className="text-[11px]">{b.process.pid}</Mono>
                {b.process.exe ? <> · <Mono className="text-[11px] text-fg-muted">{b.process.exe}</Mono></> : null}
              </span>
            )}
            {(!live || shown >= b.response.length) && trace.afterContainment && (
              <span className="block text-fg-subtle">
                Root now <Mono className="text-[11px]">{h6(trace.afterContainment.root)}</Mono>
              </span>
            )}
          </span>
        ),
      };
    }
    case "artifacts": {
      const items = act?.persistence ?? [];
      return {
        title: `Persistence written · ${items.length} entr${items.length === 1 ? "y" : "ies"}`,
        tip: "The agent watches the persistence locations of this endpoint's lab home (.demo/agents/<agent>/home, never the real home): shell startup files (.bashrc, .profile: T1546.004), XDG autostart entries (.config/autostart/*.desktop: T1547.013), systemd user units (.config/systemd/user/*.service: T1543.002) and a crontab file (T1053.003). Any entry added or changed after the agent started is reported.",
        state: "failed" as StepState,
        at: items[0]?.seenAt ? clock(items[0].seenAt) : undefined,
        body: <PersistenceList items={items.map((x) => ({ ...x, state: "present" as const }))} shown={reveal(items.length)} />,
      };
    }
    case "proc_seen": {
      const p = actorOf(trace);
      return {
        title: p ? `Process seen · ${p.name}` : "Process not attributed",
        tip: `The agent polls /proc (unprivileged) and keeps the table of this endpoint's lab processes: only processes carrying its marker (CYBERTECKA_ENDPOINT=${device.name}, same OS user) and their descendants, because three endpoints share this machine. A real deployment monitors the whole host with privileges (eBPF or auditd). Polling can miss processes that live shorter than one interval.`,
        state: (p ? "done" : "missing") as StepState,
        at: p?.startedAt ? clock(p.startedAt) : undefined,
        body: p ? (
          <span className="block space-y-0.5">
            <span className="block">
              <ProcLabel p={p} decided={false} /> <span className="text-fg-subtle">· ppid {p.ppid} · start {p.startTime}</span>
            </span>
            {p.cmdline && <Mono className="block truncate text-[11px] text-fg-muted">{p.cmdline}</Mono>}
            {p.cwd && (
              <span className="block truncate text-[11px] text-fg-subtle">
                cwd <Mono className="text-[11px]">{p.cwd}</Mono>
              </span>
            )}
            {act?.attribution && <span className="block text-fg-subtle">attribution: {act.attribution}</span>}
          </span>
        ) : (
          <>No lab process could be tied to this activity{act?.attribution ? ` (${act.attribution})` : ""}; nothing to stop.</>
        ),
      };
    }
    case "lineage": {
      const lin = act?.lineage ?? [];
      return {
        title: "Lineage · parent → child",
        tip: "The in-scope ancestors of the process, oldest first, following the parent PID of each one. (PID, start time) identifies a process even after its PID is reused.",
        state: "done" as StepState,
        body: <LineageChain lineage={lin} shown={reveal(lin.length)} decided={false} />,
      };
    }
    case "exe": {
      const t = act?.target;
      const p = actorOf(trace);
      const where = t?.location === "monitored" ? "the monitored folder" : t?.location === "media" ? "removable media" : "outside the watched folders";
      const age = t?.ageS;
      return {
        title: t ? `Runs a file from ${where}` : "Executable",
        tip: "What the process runs and where it lives: the executable (/proc/<pid>/exe) or, for an interpreter (sh, bash, python…), the script it was given. A file in the monitored data folder or on a USB stick is user-writable: it can arrive and run without any installation. The executable's SHA-256 is cached by path, size and modification time.",
        state: (t && t.location !== "other" ? "failed" : "done") as StepState,
        body: t ? (
          <span className="block space-y-0.5">
            <Mono className="block break-all text-[11px] text-fg">{t.relative ?? t.path}</Mono>
            <span className="block text-fg-subtle">
              {t.via === "interpreter argument" && t.interpreter ? (
                <>
                  run by <Mono className="text-[11px]">{t.interpreter}</Mono> ·{" "}
                </>
              ) : null}
              {t.sha256 ? (
                <>
                  sha256 <Mono className="text-[11px]">{h6(t.sha256)}</Mono> ·{" "}
                </>
              ) : null}
              {t.size !== undefined ? `${t.size} B · ` : ""}
              {age !== undefined ? `arrived ${age < 60 ? `${age.toFixed(1)} s` : `${Math.round(age / 60)} min`} before it ran` : "arrival time not known"}
            </span>
            {(t.analysis || t.stick) && (
              <span className="block">
                {t.stick ? `stick ${t.stick}${t.stickVerdict ? ` · ${t.stickVerdict}` : ""} · ` : null}
                {t.analysis ? (
                  <>
                    per-file analysis <span className={VERDICT_TEXT[t.analysis]}>{t.analysis}</span>
                    {t.contained ? " · moved to the quarantine vault" : ""}
                  </>
                ) : null}
              </span>
            )}
          </span>
        ) : p ? (
          <span className="block space-y-0.5">
            <Mono className="block break-all text-[11px] text-fg">{p.exe ?? "executable not readable"}</Mono>
            <span className="block text-fg-subtle">sha256 {p.exeSha256 ? <Mono className="text-[11px]">{h6(p.exeSha256)}</Mono> : "not computed"}</span>
          </span>
        ) : undefined,
      };
    }
    case "checks": {
      const cs = act?.checks ?? [];
      const v = behavior?.verdict ?? "suspicious";
      return {
        title: "Rule checks",
        tip: "The rule's conditions, one by one, as the agent evaluated them. A matched condition is evidence; together they decide the verdict.",
        state: (cs.some((c) => c.matched) ? "failed" : "done") as StepState,
        body: (
          <span className="block space-y-1">
            {cs.slice(0, reveal(cs.length)).map((c) => (
              <span key={c.id || c.title} className="flex items-start gap-1.5">
                {c.matched ? <X className={cn("mt-0.5 size-3 shrink-0", VERDICT_TEXT[v])} /> : <Check className="mt-0.5 size-3 shrink-0 text-fg-faint" />}
                <span className="min-w-0">
                  <span className={c.matched ? "text-fg" : "text-fg-subtle"}>{c.title}</span>
                  {c.matched && c.mitre.length > 0 && <Mono className={cn("ml-1.5 text-[10.5px]", VERDICT_TEXT[v])}>{c.mitre.join(" · ")}</Mono>}
                  {c.detail && <span className="block text-[11.5px] text-fg-subtle">{c.detail}</span>}
                </span>
              </span>
            ))}
          </span>
        ),
      };
    }
    case "proc_rule": {
      const b = behavior!;
      return {
        title: `Rule ${b.ruleId} · ${b.verdict}`,
        tip: RULE_TIP[b.ruleId] ?? "The rule's verdict and the MITRE ATT&CK techniques it claims.",
        state: "failed" as StepState,
        body: (
          <span className="block space-y-0.5">
            <span className="block">{b.title}</span>
            <span className="block">
              MITRE ATT&CK <Mono className={cn("text-[11px]", VERDICT_TEXT[b.verdict])}>{b.mitre.join(" · ")}</Mono>
            </span>
            {b.evidence.slice(0, reveal(Math.min(b.evidence.length, 3))).map((e) => (
              <span key={e} className="block text-fg-subtle">
                {e}
              </span>
            ))}
          </span>
        ),
      };
    }
    case "net_seen": {
      const p = actorOf(trace);
      const conns = refused ? [refused.connection] : (net?.connections ?? []);
      const name = p ? `${p.name} (pid ${p.pid})` : undefined;
      return {
        title: refused
          ? `New connection while isolated · ${refused.connection.remote}`
          : `Connections seen · ${conns.length} to ${net?.destination ?? "?"}`,
        tip: "The agent reads /proc/net/tcp, tcp6, udp and udp6 (unprivileged) and ties each socket to a process through its inode in /proc/<pid>/fd, only for this endpoint's lab processes: other programs' connections are never read into the table. Sampling every 200 ms can miss a connection shorter than that; a real deployment hooks connect() (eBPF, ETW).",
        state: "failed" as StepState,
        at: conns[0]?.firstSeen ? clock(conns[0].firstSeen) : undefined,
        body: (
          <span className="block space-y-0.5">
            {conns.slice(0, reveal(Math.min(conns.length, 6))).map((c, i) => (
              <ConnLine key={`${c.inode ?? i}`} c={c} proc={i === 0 ? name : undefined} />
            ))}
            {conns.length > 6 && <span className="block text-fg-faint">+{conns.length - 6} earlier</span>}
          </span>
        ),
      };
    }
    case "interval": {
      const bs = net?.beacon;
      const iv = bs?.intervalsMs ?? [];
      const sec = (ms: number) => (ms / 1000).toFixed(2);
      return {
        title: bs ? `Interval ${sec(bs.meanMs)} s · jitter ${Math.round(bs.jitter * 100)}%` : "Interval",
        tip: `Beaconing rule: at least ${bs?.minConnections ?? 4} distinct connections from the same process to the same destination within ${Math.round((bs?.windowMs ?? 120000) / 1000)} s, a mean interval between ${sec(bs?.minIntervalMs ?? 500)} s and ${Math.round((bs?.maxIntervalMs ?? 300000) / 1000)} s and a jitter (standard deviation / mean) of at most ${Math.round((bs?.maxJitter ?? 0.25) * 100)}%. Each connection is timed when the sensor first sees it, to ${bs?.resolutionMs ?? 200} ms.`,
        state: (bs?.regular ? "failed" : "done") as StepState,
        body: bs ? (
          <span className="block space-y-0.5">
            <span className="block">
              {bs.connections} connections · intervals <Mono className="text-[11px]">{iv.slice(0, reveal(iv.length)).map((x) => `${x}`).join(", ")}</Mono> ms
            </span>
            <span className="block text-fg-subtle">
              mean {sec(bs.meanMs)} s · stddev {sec(bs.stddevMs)} s · {bs.regular ? "regular" : "irregular"} (at most {Math.round(bs.maxJitter * 100)}%)
            </span>
          </span>
        ) : undefined,
      };
    }
    case "intel": {
      const ioc = net?.ioc;
      return {
        title: ioc ? `Threat intel · ${ioc.label}` : "Threat intel · not listed",
        tip: "The destination (address and port, IPv4-mapped addresses normalised) is checked against the agent's local threat-intel list, config/demo/threat-intel.json: no network lookup, no DNS. The lab list holds only loopback addresses of the inert samples.",
        state: (ioc ? "failed" : "done") as StepState,
        body: ioc ? (
          <span className="block space-y-0.5">
            <span className="block">
              <Mono className="text-[11px] text-quarantined">{ioc.indicator}</Mono> listed in {ioc.source}
              {ioc.mitre.length > 0 && (
                <>
                  {" "}
                  · <Mono className="text-[11px] text-quarantined">{ioc.mitre.join(" · ")}</Mono>
                </>
              )}
            </span>
            {ioc.note && <span className="block text-fg-subtle">{ioc.note}</span>}
          </span>
        ) : (
          <>
            <Mono className="text-[11px]">{net?.destination}</Mono> is not in {net?.intel ?? "the threat-intel list"}: regular check-ins alone are suspicious, not proof.
          </>
        ),
      };
    }
    case "isolate": {
      const iso = refused?.isolation ?? net?.isolation;
      const fresh = !refused && iso?.eventId === behavior?.eventId;
      return {
        title: refused ? "Host is isolated · only the Security Nodes allowed" : fresh ? "Network isolated (simulated)" : "Network isolation already in force",
        tip: ISOLATION_TIP,
        state: (refused ? "failed" : "done") as StepState,
        at: iso ? clock(iso.since) : undefined,
        body: iso ? (
          <span className="block space-y-0.5">
            <span className="block">
              allowed: <Mono className="text-[11px]">{iso.allowed.join(", ") || "the Security Nodes"}</Mono>
            </span>
            <span className="block text-fg-subtle">
              {refused ? `isolated since ${clock(iso.since)} by ${iso.ruleId.replaceAll("_", " ")}; ${refused.connection.remote} is not a Security Node` : iso.reason}
            </span>
            <span className="block text-fg-faint">Simulated: no OS firewall rule is changed; on a real host, nftables or WFP rules.</span>
          </span>
        ) : undefined,
      };
    }
    case "kill": {
      if (refused) {
        const k = refused.kill;
        const killed = k?.targets.filter((x) => x.outcome === "killed") ?? [];
        return {
          title: k ? `Killed by the agent · ${k.signal}` : "Process not stopped",
          tip: "While the host is isolated the agent kills (SIGKILL, through a pidfd after re-checking user, marker and start time) any lab process that opens a connection to anything but the Security Nodes, and reports it. No new incident: the endpoint is already blocked by the detection that isolated it.",
          state: (killed.length ? "done" : "failed") as StepState,
          at: k?.at ? clock(k.at) : undefined,
          body: (
            <span className="block space-y-0.5">
              {(k?.targets ?? []).slice(0, reveal(k?.targets.length ?? 0)).map((x) => (
                <span key={`t${x.pid}-${x.startTime}`} className="block">
                  <ProcLabel p={{ name: x.name, pid: x.pid, state: x.outcome === "killed" ? "killed" : "running", flags: [] }} />{" "}
                  <span className={x.outcome === "killed" ? "text-recovering" : "text-suspicious"}>{x.outcome}</span>
                </span>
              ))}
              {k?.summary && <span className="block text-fg-subtle">{k.summary}</span>}
            </span>
          ),
        };
      }
      const b = behavior!;
      const k = act?.kill;
      const stop = stoppedAfter(trace, detail);
      const killed = k?.targets.filter((x) => x.outcome === "killed") ?? [];
      const rows: { key: string; node: ReactNode }[] = [
        ...(k?.targets ?? []).map((x) => ({
          key: `t${x.pid}-${x.startTime}`,
          node: (
            <>
              <ProcLabel p={{ name: x.name, pid: x.pid, state: x.outcome === "killed" ? "killed" : "running", flags: [] }} />{" "}
              <span className={x.outcome === "killed" ? "text-recovering" : "text-suspicious"}>{x.outcome}</span>
              {x.detail ? <span className="text-fg-subtle"> · {x.detail}</span> : null}
            </>
          ),
        })),
        ...b.response.map((r) => ({ key: `r${r}`, node: <>{r}</> })),
      ];
      const done = !live || sub > rows.length;
      return {
        title: k
          ? `Killed by the ${k.by} · ${k.signal}${killed.length > 1 ? ` · ${killed.length} processes` : ""}`
          : b.verdict === "malicious"
            ? "Local response · nothing killed"
            : "Local response · no kill (suspicious)",
        tip: "Local prevention, like the USB auto-eject: on a malicious verdict the agent kills the process and its marked subtree at once (SIGKILL), without waiting for the node. Before each kill it checks again: same OS user, still carries this endpoint's marker, same start time (no PID reuse), never PID 1, never the agent or its parent. A suspicious verdict kills nothing; the node decides, and Repair problem asks it to stop what is still running.",
        state: (k ? (killed.length ? "done" : "failed") : b.verdict === "malicious" ? "missing" : "done") as StepState,
        at: k?.at ? clock(k.at) : undefined,
        body: (
          <span className="block space-y-0.5">
            {rows.slice(0, reveal(rows.length)).map((r) => (
              <span key={r.key} className="block">
                {r.node}
              </span>
            ))}
            {stop && done && <span className="block text-recovering">Stopped after {stop.affected} of the {stop.of} approved files; the rest were not touched.</span>}
            {k?.summary && done && <span className="block text-fg-subtle">{k.summary}</span>}
          </span>
        ),
      };
    }
    case "entropy": {
      const cs = stage("content");
      return {
        title: "Content entropy",
        tip: "Shannon entropy of the bytes. Above 7.2 bits/byte over at least 512 bytes, with no compressed or media signature, the content looks encrypted: suspicious. One encrypted file alone could be a legitimate archive, so no ATT&CK technique is claimed here; the ransomware rule judges bursts.",
        state: (passed(cs) ? "done" : "failed") as StepState,
        body: <Checks checks={cs} shown={reveal(cs.length)} />,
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
        title: incident ? `Node decision · ${incidentLabel(incident.kind, incident.event)}` : "Node decision",
        tip: usb
          ? "The node applies its fixed policy: a malicious device quarantines the endpoint and the node records the USB lockdown (only the node can lift it); a suspicious one marks it suspicious; a clean one, new or known, and a refused one are only recorded."
          : refused || net
            ? "The node applies policy v5: a malicious network detection opens one incident, quarantines the endpoint and records the host's network isolation (re-imposed from heartbeats, lifted only by the node after the incident is remediated); a suspicious one (beaconing to an unlisted address) marks it suspicious. A connection made during isolation (the process is killed right after it connects) is only recorded. An isolated endpoint is never reintegrated."
            : behavior
            ? "The node applies policy v5: a malicious behavior detection opens one incident and quarantines the endpoint; a suspicious one marks it suspicious. The file analyses and integrity changes of the files a malicious detection names are recorded under that incident, not as new ones. Files named by a detection are never approved into the baseline automatically. Reintegration also waits until no flagged process is still running and no persistence entry is left."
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
/**
 * Pentru o detectie numai de proces (nimic schimbat in director): linia procesului
 * in locul arborelui Merkle. Detectiile apar la verdict, oprirea la pasul de oprire.
 */
function ProcessStage({ script, current, sub, live, ctx }: { script: ScriptStep[]; current: number; sub: number; live: boolean; ctx: Ctx }) {
  const act = ctx.trace.behavior?.activity ?? ctx.trace.refused;
  if (!act) return null;
  const net = ctx.trace.behavior?.activity?.network;
  const conn = ctx.trace.refused?.connection;
  const iso = net?.isolation ?? ctx.trace.refused?.isolation;
  const kinds = script.map((x) => x.kind);
  const reached = (k: ScriptStep["kind"]) => {
    const i = kinds.indexOf(k);
    return i >= 0 && (!live || i < current || (i === current && sub > 0));
  };
  const lin = act.lineage;
  if (lin.length === 0)
    return (
      <p className="text-xs text-fg-subtle">
        Writer not attributed: no lab process of {ctx.device.name} held these files open or was active when they changed.
      </p>
    );
  const shown = !kinds.includes("lineage") || reached("lineage") ? lin.length : 1;
  const actor = lin[lin.length - 1];
  return (
    <div>
      <LineageChain lineage={lin} shown={shown} decided={reached("proc_rule") || reached("rule") || reached("kill")} killed={reached("kill") ? act.kill?.targets : undefined} />
      {(net || conn) && (
        <p className="mt-2 text-[11px] text-fg-subtle">
          → <Mono className={cn("text-[11px]", net?.ioc ? "text-quarantined" : "text-fg-muted")}>{net?.destination ?? conn?.remote}</Mono>
          {net?.ioc && reached("intel") ? ` · ${net.ioc.label}` : ""}
          {iso && reached("isolate") ? " · network isolated" : ""}
        </p>
      )}
      <p className="mt-2 text-[11px] text-fg-faint">
        Lab processes of {ctx.device.name} · pid {actor.pid} · start {actor.startTime}
      </p>
    </div>
  );
}

function Stage({ script, current, sub, live, ctx }: { script: ScriptStep[]; current: number; sub: number; live: boolean; ctx: Ctx }) {
  if (processOnly(ctx.trace)) return <ProcessStage script={script} current={current} sub={sub} live={live} ctx={ctx} />;
  const { trace, prev, obs, fin, content, detail } = ctx;
  const usb = isUsb(trace);
  const kind = script[current]?.kind ?? script.at(-1)?.kind ?? "decision";
  const before = kind === "seen" || kind === "leaf" || kind === "usb_seen" || kind === "identify";
  const after =
    kind === "contain" || kind === "eject" || kind === "lockdown" || kind === "report" || kind === "decision" || kind === "baseline" || kind === "respond";
  const entropyOf = new Map((trace.behavior?.burst?.files ?? []).filter((f) => f.entropy !== undefined).map((f) => [f.path, f.entropy!]));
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
    if (!(i < current || (i === current && sub > 0) || !live)) return;
    // Detectie comportamentala: verdictele fisierelor apar odata cu verdictul regulii.
    if (s.kind === "rule") for (const a of trace.analyses) decided.add(a.path);
    if (s.kind !== "verdict") return;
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
    if (kind === "rebuild" || kind === "roots" || kind === "burst") return changed[level]?.has(i) ? "accent" : "normal";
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
          if ((kind === "measure" || kind === "evidence") && entropyOf.has(path)) return `${entropyOf.get(path)!.toFixed(2)} bits/B`;
          const v = verdictOf.get(path);
          if (v && decided.has(path)) return usb ? v : `new · ${v}`;
          return usb ? "attached" : trace.changes.find((c) => c.path === path)?.change;
        }}
      />
      <p className="mt-2 text-[11px] text-fg-faint">{caption}</p>
    </div>
  );
}

/** Titlul sectiunii de analiza pentru o urma. */
export const analysisTitle = (t: ScanTraceView) => (isUsb(t) ? "Hardware change analysis" : processOnly(t) ? "Process analysis" : "Change analysis");

/** Eticheta unei urme in lista: schimbarea principala si verdictul cel mai sever. */
function TraceChip({ trace, active, onClick }: { trace: ScanTraceView; active: boolean; onClick: () => void }) {
  const verdicts = [...trace.analyses.map((a) => a.verdict), ...(trace.media?.deviceChecks.filter((c) => !c.passed).map((c) => c.severity) ?? [])];
  const worst = verdicts.sort((x, y) => RANK[y] - RANK[x])[0];
  const main = trace.changes[0];
  const refused = trace.cause === "usb_refused";
  const b = isBehavior(trace) ? trace.behavior : undefined;
  if (isRefused(trace))
    return (
      <button
        type="button"
        onClick={onClick}
        className={cn(
          "rounded-md border px-2 py-0.5 text-[11.5px] transition-colors",
          active ? "border-fg/40 text-fg" : "border-line text-fg-subtle hover:text-fg-muted",
        )}
      >
        <span className="text-suspicious">×</span> Connection during isolation · {trace.refused!.connection.remote} <span className="text-fg-faint">{clock(trace.at)}</span>
      </button>
    );
  if (b)
    return (
      <button
        type="button"
        onClick={onClick}
        className={cn(
          "rounded-md border px-2 py-0.5 text-[11.5px] transition-colors",
          active ? "border-fg/40 text-fg" : "border-line text-fg-subtle hover:text-fg-muted",
        )}
      >
        <span className={VERDICT_TEXT[b.verdict]}>!</span> {incidentLabel(`behavior_${b.ruleId}`).split(" · ")[0]}
        {b.burst ? ` · ${b.burst.affected} files` : actorOf(trace) ? ` · ${actorOf(trace)!.name}` : ""} <span className="text-fg-faint">{clock(trace.at)}</span>
      </button>
    );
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

export function ChangeAnalysis({ device, detail, scope }: { device: EndpointDevice; detail: DeviceDetail; scope: TraceScope }) {
  const replay = useConsole((s) => s.analyses[device.id]);
  const start = useConsole((s) => s.startAnalysis);
  const toggle = useConsole((s) => s.toggleAnalysis);
  const skip = useConsole((s) => s.skipAnalysis);
  const [picked, setPicked] = useState<string | null>(null);

  const traces = useMemo(() => detail.traces.filter((t) => isReplayable(t) && traceScopes(t).includes(scope)).slice(0, 6), [detail.traces, scope]);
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
        <h3 className="label-caps">{analysisTitle(trace)}</h3>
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
  const focus = ["verdict", "rule", "diff", "roots"].map((k) => kinds.lastIndexOf(k)).find((i) => i >= 0) ?? script.length;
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
