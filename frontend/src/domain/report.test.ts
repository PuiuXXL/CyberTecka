import { describe, expect, it } from "vitest";
import {
  analysisSteps,
  detectionOf,
  escapeHtml,
  incidentReports,
  incidentSeverity,
  prepareReport,
  renderReportHtml,
  repairedAndQuiet,
  reportFileName,
  responseTimeline,
  traceForIncident,
} from "./report";
import { hasProcess, isNetwork, isRefused, isReplayable, processOnly, scriptFor, stoppedAfter, traceScopes } from "./analysis";
import { auditToItem, incidentLabel } from "./feed";
import type { BurstFileView, DeviceDetail, FeedItem, IncidentView, NetConnectionView, ProcessActivityView, ProcessInfoView, ScanTraceView, TraceAnalysis } from "./types";

const H = (c: string) => c.repeat(64);
const EVIL = "<img src=x onerror=alert(1)>.csv";

const incident = (over: Partial<IncidentView> = {}): IncidentView => ({
  id: "inc-1",
  kind: "malware_detected",
  eventId: "ev-scan",
  openedAt: 10_000,
  resolvedAt: 20_000,
  resolvedBy: "node-a",
  occurredAt: 9_900,
  event: { kind: "file_scan", path: EVIL, change: "added", size: 68, sha256: H("a"), verdict: "malicious", checks: [], contained: true, ruleset: "lab-1" },
  ...over,
});

const analysis = (over: Partial<TraceAnalysis> = {}): TraceAnalysis => ({
  eventId: "ev-scan",
  path: EVIL,
  change: "added",
  size: 68,
  sha256: H("a"),
  verdict: "malicious",
  checks: [
    { stage: "owasp", id: "owasp.double_extension", title: "No disguised extension <b>", passed: false, severity: "suspicious", reference: "OWASP", detail: `${EVIL} has two` },
    { stage: "hash", id: "hash.known", title: "Known sample", passed: false, severity: "malicious", reference: "local list", mitre: "T1204.002" },
    { stage: "yara", id: "yara.EICAR", title: "EICAR test file", passed: true, severity: "malicious", reference: "YARA" },
  ],
  contained: true,
  durationUs: 1_500,
  ...over,
});

const trace = (over: Partial<ScanTraceView> = {}): ScanTraceView => ({
  id: "tr-1",
  at: 9_800,
  previous: { root: H("1"), entries: [{ path: "app.conf", size: 10, file_hash: H("b") }] },
  observed: {
    root: H("2"),
    entries: [
      { path: "app.conf", size: 10, file_hash: H("b") },
      { path: EVIL, size: 68, file_hash: H("a") },
    ],
  },
  afterContainment: { root: H("1"), entries: [{ path: "app.conf", size: 10, file_hash: H("b") }] },
  changes: [{ path: EVIL, change: "added" }],
  analyses: [analysis()],
  integrityEvent: undefined,
  manifestUs: 300,
  cause: "change",
  ...over,
});

const detail = (over: Partial<DeviceDetail> = {}): DeviceDetail => ({
  deviceId: "dev-1",
  fetchedAt: 30_000,
  baseline: { version: 1, root: H("1"), approvedAt: 1_000, approvedBy: "admin", totalSize: 10, entries: [{ path: "app.conf", size: 10, file_hash: H("b") }] },
  observed: { root: H("1"), entries: [{ path: "app.conf", size: 10, file_hash: H("b") }] },
  incidents: [incident()],
  fileScans: [],
  behaviors: [],
  traces: [trace()],
  baselineHistory: [{ version: 1, root: H("1"), approvedAt: 1_000, approvedBy: "admin", paths: ["app.conf"] }],
  ...over,
});

describe("hide the files sections after a repair", () => {
  const trusted = { state: "trusted" as const };

  it("hides once the latest incident is closed, access is no longer blocked and nothing happened since", () => {
    expect(repairedAndQuiet(trusted, detail(), false)).toBe(true);
    // Inainte de reintegrare accesul este inca blocat.
    expect(repairedAndQuiet({ state: "recovering" }, detail(), false)).toBe(false);
    expect(repairedAndQuiet({ state: "quarantined" }, detail(), false)).toBe(false);
  });

  it("keeps everything visible while an incident is open or a replay runs", () => {
    expect(repairedAndQuiet(trusted, detail({ incidents: [incident({ resolvedAt: undefined })] }), false)).toBe(false);
    expect(repairedAndQuiet(trusted, detail({ incidents: [incident({ id: "new", openedAt: 25_000, resolvedAt: undefined }), incident()] }), false)).toBe(false);
    expect(repairedAndQuiet(trusted, detail(), true)).toBe(false);
  });

  it("shows the sections again as soon as something new happens after the resolution", () => {
    const later = trace({ id: "tr-2", at: 21_000 });
    expect(repairedAndQuiet(trusted, detail({ traces: [later, trace()] }), false)).toBe(false);
    const scan = { eventId: "e2", occurredAt: 22_000, receivedAt: 22_010, path: "notes.txt", change: "added" as const, size: 1, sha256: H("c"), verdict: "clean" as const, checks: [], contained: false, ruleset: "lab-1" };
    expect(repairedAndQuiet(trusted, detail({ fileScans: [scan] }), false)).toBe(false);
  });

  it("does not count a restore or an initial inventory as something new, and needs an incident at all", () => {
    const restore = trace({ id: "tr-r", at: 21_000, cause: "restore" });
    const initial = trace({ id: "tr-i", at: 21_000, previous: undefined });
    expect(repairedAndQuiet(trusted, detail({ traces: [restore, initial, trace()] }), false)).toBe(true);
    expect(repairedAndQuiet(trusted, detail({ incidents: [] }), false)).toBe(false);
  });
});

describe("incident ↔ trace matching", () => {
  const file = trace();
  const integrity = trace({ id: "tr-int", analyses: [], integrityEvent: "ev-int" });
  const usb = trace({
    id: "tr-usb",
    cause: "usb_attached",
    analyses: [analysis({ eventId: "ev-usb", path: "autorun.inf" })],
    media: {
      device: { id: "badusb", label: "Stick", vendorId: "1234", productId: "5678", manufacturer: "M", product: "P", interfaces: ["08/06/50"], leafPath: "usb/1234-5678/x", contentRoot: H("d"), files: 1, verdict: "malicious", attachedAt: 1 },
      content: { root: H("d"), entries: [] },
      deviceChecks: [],
      eventId: "ev-usb",
    },
  });
  const traces = [usb, integrity, file];

  it("matches the event that opened the incident: file analysis, integrity event or USB scan", () => {
    expect(traceForIncident({ eventId: "ev-scan" }, traces)?.id).toBe("tr-1");
    expect(traceForIncident({ eventId: "ev-int" }, traces)?.id).toBe("tr-int");
    expect(traceForIncident({ eventId: "ev-usb" }, traces)?.id).toBe("tr-usb");
  });

  it("returns nothing (never a neighbour) when the agent no longer keeps the trace", () => {
    expect(traceForIncident({ eventId: "ev-gone" }, traces)).toBeUndefined();
    const [r] = incidentReports({ id: "dev-1" }, detail({ traces: [] }), []);
    expect(r.trace).toBeUndefined();
    expect(r.traceNote).toBe("Analysis trace no longer kept by the agent.");
    const [url] = incidentReports({ id: "dev-1" }, detail({ traces: [], incidents: [incident({ kind: "url_blocked", event: { kind: "url", host: "bad.example" } })] }), []);
    expect(url.traceNote).toBe("This kind of event has no agent scan trace.");
  });
});

describe("report content", () => {
  it("lists what the node recorded, without inventing missing values", () => {
    const d = detectionOf(incident({ event: { kind: "usb_scan", device: { vendor_id: "1234", product_id: "5678" }, verdict: "malicious", checks: [{ id: "usb.hid", title: "No keyboard", passed: false, severity: "malicious", mitre: "T1200" }] } }));
    expect(d.summary).toBe("USB 1234:5678 · malicious");
    expect(d.mitre).toEqual(["T1200"]);
    expect(d.facts.find((f) => f.label === "Content root")?.value).toBe("not reported");
  });

  it("keeps the response steps of the incident window, from the device's audit entries", () => {
    const feed: FeedItem[] = [
      { key: "a1", at: 5_000, provenance: "observed", source: "node-a", deviceId: "dev-1", kind: "state_changed", tone: "neutral", title: "State: pending → trusted" },
      { key: "a2", at: 10_000, provenance: "observed", source: "node-a", deviceId: "dev-1", kind: "state_changed", tone: "quarantined", title: "State: trusted → quarantined" },
      { key: "a3", at: 15_000, provenance: "observed", source: "node-a", deviceId: "dev-1", kind: "restore_verified", tone: "recovering", title: "Restore verified" },
      { key: "a4", at: 15_500, provenance: "observed", source: "node-a", deviceId: "dev-2", kind: "restore_verified", tone: "recovering", title: "Other device" },
      { key: "a5", at: 21_000, provenance: "observed", source: "node-a", deviceId: "dev-1", kind: "state_changed", tone: "trusted", title: "State: recovering → trusted" },
      { key: "a6", at: 40_000, provenance: "observed", source: "node-a", deviceId: "dev-1", kind: "state_changed", tone: "suspicious", title: "State: trusted → suspicious" },
    ];
    const { entries, feedFrom } = responseTimeline(incident(), "dev-1", feed);
    expect(entries.map((e) => e.title)).toEqual([
      "Event recorded by the agent",
      "Incident opened by the node",
      "State: trusted → quarantined",
      "Restore verified",
      "Marked remediated",
      "State: recovering → trusted",
    ]);
    expect(feedFrom).toBe(5_000);
  });

  it("says honestly when the agent failed to remove persistence", () => {
    const at = (ms: number) => new Date(ms).toISOString();
    const feed: FeedItem[] = [
      auditToItem({ id: 1, at: at(12_000), actor: "node-a", device_id: "dev-1", action: "persistence_removal_requested", detail: { paths: [".bashrc"], command_id: "c1" } }),
      auditToItem({ id: 2, at: at(13_000), actor: "node-a", device_id: "dev-1", action: "persistence_removed", detail: { paths: [".bashrc"], command_id: "c1", outcome: "failed", detail: "unsafe filesystem entry" } }),
    ];
    const { entries } = responseTimeline(incident(), "dev-1", feed);
    const failed = entries.find((e) => e.title === "Persistence removal failed");
    expect(failed?.detail).toBe(".bashrc · unsafe filesystem entry");
    expect(entries.some((e) => e.title === "Persistence moved to the agent's vault")).toBe(false);
  });

  it("renders every step of the trace statically, in the order of the replay", () => {
    const steps = analysisSteps(trace(), detail(), incident());
    expect(steps.map((s) => s.title)).toEqual([
      "Change seen",
      "Hash the new content",
      "Rebuild the tree",
      "Compare the roots",
      "Name the difference",
      `OWASP checks · ${EVIL}`,
      "Hash reputation",
      "YARA rules",
      "Verdict · malicious",
      "Contained on the agent",
      "Reported to the node",
      "Node decision · Malicious file detected",
    ]);
    expect(steps.at(-2)?.state).toBe("done");
  });

  it("names the file like cybertecka-report-<scope>-<YYYYMMDD-HHMM>.html", () => {
    const at = new Date(2026, 11, 6, 9, 5).getTime();
    expect(reportFileName("agent-1", at)).toBe("cybertecka-report-agent-1-20261206-0905.html");
    expect(reportFileName("../All Endpoints!", at)).toBe("cybertecka-report-all-endpoints-20261206-0905.html");
  });
});

describe("exported HTML", () => {
  const ALLOWED = new Set(
    "html head meta title style body header footer section article h1 h2 h3 h4 p table thead tbody tr th td ul ol li dl dt dd span strong small code br svg g rect path text".split(" "),
  );

  it("escapes every value from the endpoints: a hostile file name stays inert text", async () => {
    expect(escapeHtml(`<a href="x" onclick='y'>&`)).toBe("&lt;a href=&quot;x&quot; onclick=&#39;y&#39;&gt;&amp;");
    const hostile = detail({
      incidents: [
        incident(),
        incident({ id: "inc-2", kind: "<script>alert(2)</script>", eventId: "ev-x", openedAt: 2_000, resolvedAt: 3_000, resolvedBy: `"><svg onload=alert(3)>`, event: { kind: "file_integrity", changes: [{ path: EVIL, change: "modified" }], root: "</style><script>" } }),
        incident({ id: "inc-3", kind: "url_blocked", eventId: "ev-u", openedAt: 1_000, event: { kind: "url", host: "<iframe src=//x>", sanitized_url: "javascript:alert(4)" } }),
      ],
    });
    const feed: FeedItem[] = [{ key: "a", at: 12_000, provenance: "observed", source: "node-a", deviceId: "dev-1", kind: "restore_removed_file", tone: "recovering", title: "Unapproved file removed", detail: EVIL }];
    const model = await prepareReport({
      generatedAt: Date.now(),
      scope: "all",
      feed,
      endpoints: [
        { device: { id: "dev-1", name: `agent-1<img src=y onerror=alert(5)>`, state: "trusted" }, detail: hostile },
        { device: { id: "dev-2", name: "agent-2", state: "pending" }, error: "<b>bridge</b> down" },
      ],
    });
    expect(model.endpoints[0].incidents[0].tree).toBeDefined();
    const html = renderReportHtml(model);

    const tags = [...html.matchAll(/<\/?([a-zA-Z][a-zA-Z0-9-]*)/g)].map((m) => m[1].toLowerCase());
    expect(tags.filter((t) => !ALLOWED.has(t))).toEqual([]);
    expect(html).not.toMatch(/<(img|script|iframe)/i);
    expect(html).not.toMatch(/<svg[^>]*onload/i);
    expect(html).toContain("&lt;img src=x onerror=alert(1)&gt;.csv");
    expect(html).toContain("&lt;script&gt;alert(2)&lt;/script&gt;");
    expect(html).toContain("&quot;&gt;&lt;svg onload=alert(3)&gt;");
    // Un singur bloc de stil (cel al raportului) si nicio resursa externa.
    expect(html.match(/<\/style>/g)).toHaveLength(1);
    expect(html).not.toMatch(/<[^>]*\s(src|href|on[a-z]+)=/i);
    expect(html).toContain("Content-Security-Policy");
  });
});

describe("behavior detection (EDR-lite ransomware, T1486)", () => {
  const RULE_EVENT = "ev-behavior";
  const burstFiles: BurstFileView[] = [
    { path: "data/records.csv", change: "removed", at: 9_800, encrypted: false, ransomExtension: false, ransomNote: false, contained: false },
    {
      path: "data/records.csv.locked",
      change: "added",
      at: 9_800,
      size: 621,
      entropy: 7.69,
      encrypted: true,
      renamedFrom: "data/records.csv",
      ransomExtension: true,
      ransomNote: false,
      verdict: "suspicious",
      contained: true,
    },
    { path: "README_DECRYPT.txt", change: "added", at: 9_800, size: 518, entropy: 4.77, encrypted: false, ransomExtension: false, ransomNote: true, verdict: "suspicious", contained: true },
  ];
  const behaviorTrace = trace({
    id: "tr-b",
    cause: "behavior",
    changes: [
      { path: "data/records.csv", change: "removed" },
      { path: "data/records.csv.locked", change: "added" },
      { path: "README_DECRYPT.txt", change: "added" },
    ],
    analyses: [analysis({ eventId: "ev-locked", path: "data/records.csv.locked", verdict: "suspicious" })],
    behavior: {
      eventId: RULE_EVENT,
      ruleId: "ransomware",
      title: "Ransomware behavior: files encrypted in a burst",
      mitre: ["T1486"],
      verdict: "malicious",
      evidence: ["3 existing files rewritten, renamed or deleted, seen in one scan", `ransom note: ${EVIL}`],
      response: ["isolated 2 flagged new files", "process attribution: not available in Phase 1"],
      burst: {
        windowMs: 10_000,
        minFiles: 3,
        minEvidence: 2,
        entropyThreshold: 7.2,
        entropyMinBytes: 512,
        firstAt: 9_800,
        lastAt: 9_800,
        affected: 3,
        evidenceFiles: 3,
        files: burstFiles,
      },
    },
  });
  const behaviorIncident = incident({
    id: "inc-b",
    kind: "behavior_ransomware",
    eventId: RULE_EVENT,
    resolvedAt: undefined,
    resolvedBy: undefined,
    event: {
      kind: "behavior",
      rule_id: "ransomware",
      title: "Ransomware behavior: files encrypted in a burst",
      mitre: ["T1486"],
      verdict: "malicious",
      evidence: [`ransom note: ${EVIL}`],
      paths: ["data/records.csv", "data/records.csv.locked"],
      process: null,
      response: ["process attribution: not available in Phase 1"],
    },
  });

  it("labels the incident, its severity and what was detected, without inventing a process", () => {
    expect(incidentLabel("behavior_ransomware")).toBe("Ransomware behavior · T1486");
    expect(incidentLabel("behavior_reverse_shell")).toBe("Behavior detection · reverse shell");
    expect(incidentSeverity("behavior_ransomware", { verdict: "malicious" })).toBe("quarantined");
    expect(incidentSeverity("behavior_ransomware", { verdict: "suspicious" })).toBe("suspicious");
    expect(incidentSeverity("behavior_ransomware")).toBe("unclassified");
    const d = detectionOf(behaviorIncident);
    expect(d.summary).toBe("Ransomware behavior · T1486 · malicious");
    expect(d.mitre).toEqual(["T1486"]);
    expect(d.files.map((f) => f.path)).toEqual(["data/records.csv", "data/records.csv.locked"]);
    expect(d.facts.find((f) => f.label === "Process")?.value).toBe("not attributed");
    expect(d.evidence).toEqual([`ransom note: ${EVIL}`]);
  });

  it("matches the incident to the agent's behavior trace and replays the rule's reasoning", () => {
    expect(traceForIncident(behaviorIncident, [trace(), behaviorTrace])?.id).toBe("tr-b");
    expect(scriptFor(behaviorTrace).map((s) => s.kind)).toEqual(["burst", "measure", "evidence", "rule", "respond", "report", "decision"]);
    const steps = analysisSteps(behaviorTrace, detail({ incidents: [behaviorIncident], traces: [behaviorTrace] }), behaviorIncident);
    expect(steps.map((s) => s.title)).toEqual([
      "Burst of changes",
      "Measure the new content",
      "Extensions and ransom note",
      "Rule ransomware · malicious",
      "Local response",
      "Reported to the node",
      "Node decision · Ransomware behavior · T1486",
    ]);
    expect(steps[1].lines).toContain("data/records.csv.locked · 7.69 bits/byte · 621 B · looks encrypted");
    expect(steps[0].lines.slice(0, 2)).toEqual(["− data/records.csv → data/records.csv.locked", "+ README_DECRYPT.txt · new"]);
    expect(steps[2].lines).toEqual([".locked · 1 file · each replacing an existing file", "ransom note README_DECRYPT.txt"]);
    expect(steps[3].lines).toContain("MITRE ATT&CK T1486");
    expect(steps[4].lines).toContain("process attribution: not available in Phase 1");
    // Nicio redare nu ajunge in raport cu numele intern al unui pas.
    for (const s of steps) expect(s.title).not.toMatch(/^[a-z_]+$/);
  });

  it("exports the detection with escaped evidence and the per-file entropy check of a plain change", async () => {
    const model = await prepareReport({
      generatedAt: 40_000,
      scope: "endpoint",
      feed: [],
      endpoints: [{ device: { id: "dev-1", name: "a1", state: "quarantined" }, detail: detail({ incidents: [behaviorIncident], traces: [behaviorTrace] }) }],
    });
    const html = renderReportHtml(model);
    expect(html).toContain("Ransomware behavior · T1486");
    expect(html).toContain("Evidence");
    expect(html).toContain("ransom note: &lt;img src=x onerror=alert(1)&gt;.csv");
    expect(html).not.toMatch(/<img/i);
    expect(html).toContain("Measure the new content");
    // O schimbare obisnuita cu verificarea entropiei primeste pasul "Content entropy".
    const plain = trace({
      analyses: [
        analysis({
          checks: [
            ...analysis().checks,
            { stage: "content", id: "content.entropy", title: "Content does not look encrypted", passed: false, severity: "suspicious", reference: "Shannon entropy", detail: "7.80 bits/byte over 4096 bytes" },
          ],
        }),
      ],
    });
    const titles = analysisSteps(plain, detail()).map((s) => s.title);
    expect(titles).toContain("Content entropy");
    expect(titles.indexOf("Content entropy")).toBe(titles.findIndex((t) => t.startsWith("OWASP")) + 1);
  });
});

describe("process detections (EDR-lite phase 2)", () => {
  const proc = (over: Partial<ProcessInfoView>): ProcessInfoView => ({
    pid: 100,
    ppid: 1,
    startTime: 5000,
    name: "cybertecka-lab-sample",
    marked: true,
    state: "running",
    flags: [],
    ...over,
  });
  const viewer = proc({ pid: 101, ppid: 100, startTime: 5010, name: "invoice-viewer", flags: [{ ruleId: "shell_from_document", verdict: "malicious", mitre: ["T1059.004"], role: "parent" }] });
  const shell = proc({
    pid: 102,
    ppid: 101,
    startTime: 5020,
    name: "sh",
    exe: "/usr/bin/bash",
    exeSha256: H("c"),
    cmdline: `sh -c sleep 300; true ${EVIL}`,
    state: "killed",
    flags: [{ ruleId: "shell_from_document", verdict: "malicious", mitre: ["T1059.004", "T1204.002"], role: "actor" }],
    kill: { by: "agent", signal: "SIGKILL", detail: "subtree of 2" },
  });
  const activity = (over: Partial<ProcessActivityView> = {}): ProcessActivityView => ({
    lineage: [proc({}), viewer, shell],
    checks: [
      { id: "parent.viewer", title: "Parent is a document viewer", matched: true, detail: "invoice-viewer", mitre: ["T1204.002"] },
      { id: "child.shell", title: "Child is a shell", matched: true, detail: "sh", mitre: ["T1059.004"] },
      { id: "scope", title: "Carries the endpoint marker", matched: true, detail: "CYBERTECKA_ENDPOINT=a1", mitre: [] },
    ],
    kill: {
      at: 9_900,
      by: "agent",
      signal: "SIGKILL",
      targets: [
        { pid: 102, startTime: 5020, name: "sh", outcome: "killed", detail: "re-verified: same uid, marker, start time" },
        { pid: 103, startTime: 5021, name: "sleep", outcome: "killed", detail: "" },
      ],
      summary: "killed the shell subtree; the viewer is left to the node",
    },
    persistence: [],
    ...over,
  });
  const procTrace = (ruleId: string, verdict: "malicious" | "suspicious", act: ProcessActivityView): ScanTraceView =>
    trace({
      id: `tr-${ruleId}`,
      cause: "behavior",
      previous: { root: H("1"), entries: [{ path: "app.conf", size: 10, file_hash: H("b") }] },
      observed: { root: H("1"), entries: [{ path: "app.conf", size: 10, file_hash: H("b") }] },
      afterContainment: undefined,
      changes: [],
      analyses: [],
      behavior: {
        eventId: `ev-${ruleId}`,
        ruleId,
        title: "t",
        mitre: ruleId === "persistence" ? ["T1547.013", "T1543.002"] : ["T1059.004", "T1204.002"],
        verdict,
        evidence: [`invoice-viewer (pid 101) started sh (pid 102) ${EVIL}`],
        response: ["killed sh (pid 102) and 1 descendant"],
        activity: act,
      },
    });
  const doc = procTrace("shell_from_document", "malicious", activity());
  const docIncident = incident({
    id: "inc-doc",
    kind: "behavior_shell_from_document",
    eventId: "ev-shell_from_document",
    resolvedAt: undefined,
    resolvedBy: undefined,
    event: {
      kind: "behavior",
      rule_id: "shell_from_document",
      title: "Document viewer spawned a shell",
      mitre: ["T1059.004", "T1204.002"],
      verdict: "malicious",
      evidence: [],
      paths: [],
      process: { pid: 102, start_time: 5020, exe: "/usr/bin/bash", exe_sha256: null, cmdline: "sh -c sleep 300; true", ppid: 101 },
      lineage: [
        { pid: 100, start_time: 5000, exe: "/x/securityctl", exe_sha256: null, cmdline: null, ppid: 1 },
        { pid: 101, start_time: 5010, exe: "/x/securityctl", exe_sha256: null, cmdline: null, ppid: 100 },
      ],
      response: [],
    },
  });

  it("labels the new rules, with the technique the agent reported", () => {
    expect(incidentLabel("behavior_exec_from_writable")).toBe("Execution from a writable folder · T1204.002");
    expect(incidentLabel("behavior_exec_from_writable", { mitre: ["T1091", "T1204.002"] })).toBe("Execution from removable media · T1091");
    expect(incidentLabel("behavior_shell_from_document")).toBe("Document viewer spawned a shell · T1059.004");
    expect(incidentLabel("behavior_persistence", { mitre: ["T1547.013", "T1543.002"] })).toBe("Persistence in startup files · T1547.013 +1");
    expect(incidentLabel("behavior_persistence")).toBe("Persistence in startup files");
  });

  it("replays a process-only detection in the Processes segment, without a Merkle tree change", () => {
    expect(hasProcess(doc) && processOnly(doc) && isReplayable(doc)).toBe(true);
    expect(traceScopes(doc)).toEqual(["processes"]);
    expect(scriptFor(doc).map((x) => x.kind)).toEqual(["proc_seen", "lineage", "exe", "checks", "proc_rule", "kill", "report", "decision"]);
    const steps = analysisSteps(doc, detail({ incidents: [docIncident], traces: [doc] }), docIncident);
    expect(steps.map((x) => x.title)).toEqual([
      "Process seen · sh",
      "Lineage · parent → child",
      "Executable",
      "Rule checks",
      "Rule shell_from_document · malicious",
      "Killed by the agent · SIGKILL · 2 processes",
      "Reported to the node",
      "Node decision · Document viewer spawned a shell · T1059.004",
    ]);
    expect(steps[1].lines).toEqual(["cybertecka-lab-sample (pid 100) → invoice-viewer (pid 101) → sh (pid 102)"]);
    expect(steps[3].lines[0]).toBe("✗ Parent is a document viewer · T1204.002 · invoice-viewer");
    expect(steps[5].lines).toContain("sleep (pid 103) · killed");
    for (const x of steps) expect(x.title).not.toMatch(/^[a-z_]+$/);
    const d = detectionOf(docIncident);
    expect(d.facts.find((f) => f.label === "Process")?.value).toBe("pid 102 · /usr/bin/bash · sh -c sleep 300; true");
    expect(d.facts.find((f) => f.label === "Lineage")?.value).toBe("pid 100 · /x/securityctl → pid 101 · /x/securityctl → pid 102");
  });

  it("shows the exec target and the persistence entries, and says when nothing is killed", () => {
    const dropper = procTrace(
      "exec_from_writable",
      "malicious",
      activity({
        lineage: [proc({}), proc({ pid: 110, ppid: 100, name: "sh", state: "killed" })],
        target: { path: "/lab/a1/monitored/invoice-update.sh", location: "monitored", relative: "invoice-update.sh", via: "interpreter argument", interpreter: "/usr/bin/sh", sha256: H("d"), size: 120, ageS: 0.4, analysis: "suspicious", contained: true },
      }),
    );
    const exe = analysisSteps(dropper, detail()).find((x) => x.title.startsWith("Runs a file"))!;
    expect(exe.title).toBe("Runs a file from the monitored folder");
    expect(exe.lines).toContain("per-file analysis suspicious · moved to the quarantine vault");
    expect(exe.state).toBe("failed");
    const persist = procTrace(
      "persistence",
      "suspicious",
      activity({
        lineage: [],
        kill: undefined,
        checks: [],
        persistence: [
          { path: ".config/autostart/cybertecka-updater.desktop", mechanism: "XDG autostart entry", mitre: "T1547.013", change: "added", state: "present", excerpt: "Exec=/bin/true" },
          { path: ".bashrc", mechanism: "Shell startup file", mitre: "T1546.004", change: "modified", state: "present" },
        ],
      }),
    );
    expect(scriptFor(persist).map((x) => x.kind)).toEqual(["artifacts", "proc_seen", "proc_rule", "kill", "report", "decision"]);
    const steps = analysisSteps(persist, detail());
    expect(steps[0].title).toBe("Persistence written · 2 entries");
    expect(steps[0].lines[0]).toBe(".config/autostart/cybertecka-updater.desktop · XDG autostart entry · T1547.013 · added · Exec=/bin/true");
    expect(steps[1].title).toBe("Process not attributed");
    expect(steps[3].title).toBe("Local response · no kill (suspicious)");
  });

  it("adds the process to an attributed ransomware burst and says how much it was stopped before", () => {
    const burst = {
      windowMs: 10_000,
      minFiles: 2,
      minEvidence: 2,
      entropyThreshold: 7.2,
      entropyMinBytes: 512,
      firstAt: 9_000,
      lastAt: 9_800,
      affected: 2,
      evidenceFiles: 2,
      files: [] as BurstFileView[],
    };
    const ransom = trace({
      id: "tr-r",
      cause: "behavior",
      behavior: {
        eventId: "ev-r",
        ruleId: "ransomware",
        title: "t",
        mitre: ["T1486"],
        verdict: "malicious",
        evidence: [],
        response: [],
        burst,
        activity: activity({
          lineage: [proc({ name: "cybertecka-lab-sample" })],
          attribution: "holds an open descriptor on the monitored folder",
          kill: { by: "agent", signal: "SIGKILL", targets: [{ pid: 100, startTime: 5000, name: "cybertecka-lab-sample", outcome: "killed", detail: "" }], summary: "" },
        }),
      },
    });
    expect(processOnly(ransom)).toBe(false);
    expect(traceScopes(ransom)).toEqual(["processes", "files"]);
    expect(scriptFor(ransom).map((x) => x.kind)).toEqual(["burst", "measure", "evidence", "rule", "proc_seen", "exe", "kill", "report", "decision"]);
    const d = detail({ baselineHistory: [{ version: 1, root: H("1"), approvedAt: 1_000, approvedBy: "admin", paths: ["README.txt", "config/app.conf", "data/records.csv"] }] });
    expect(stoppedAfter(ransom, d)).toEqual({ affected: 2, of: 3 });
    const steps = analysisSteps(ransom, d);
    expect(steps.find((x) => x.title.startsWith("Process seen"))?.lines).toContain("attribution: holds an open descriptor on the monitored folder");
    expect(steps.find((x) => x.title.startsWith("Killed"))?.lines).toContain("Stopped after 2 of the 3 approved files; the rest were not touched.");
  });

  it("exports a process detection as escaped steps, with no Merkle tree", async () => {
    const model = await prepareReport({
      generatedAt: 40_000,
      scope: "endpoint",
      feed: [],
      endpoints: [{ device: { id: "dev-1", name: "a1", state: "quarantined" }, detail: detail({ incidents: [docIncident], traces: [doc] }) }],
    });
    expect(model.endpoints[0].incidents[0].tree).toBeUndefined();
    const html = renderReportHtml(model);
    expect(html).toContain("Process analysis");
    expect(html).toContain("Lineage · parent → child");
    expect(html).not.toContain("<h4>Merkle tree <span");
    expect(html).toContain("&lt;img src=x onerror=alert(1)&gt;.csv");
    expect(html).not.toMatch(/<img/i);
  });
});

describe("network detections and isolation (EDR-lite phase 3)", () => {
  const beacon: ProcessInfoView = {
    pid: 201,
    ppid: 200,
    startTime: 7000,
    name: "cybertecka-beacon",
    marked: true,
    state: "killed",
    flags: [{ ruleId: "c2_connection", verdict: "malicious", mitre: ["T1071.001", "T1571"], role: "actor" }],
    kill: { by: "agent", ruleId: "c2_connection", signal: "SIGKILL", detail: "Connection to a known C2 address" },
  };
  const sample: ProcessInfoView = { pid: 200, ppid: 1, startTime: 6990, name: "cybertecka-lab-sample", marked: true, state: "exited", flags: [] };
  const conn = (remote: string, over: Partial<NetConnectionView> = {}): NetConnectionView => ({
    proto: "tcp",
    local: "127.0.0.1:50000",
    remote,
    state: "established",
    direction: "outbound",
    inode: 9,
    firstSeen: 9_700,
    open: false,
    node: false,
    refused: false,
    ...over,
  });
  const isolation = { since: 9_750, eventId: "ev-c2", ruleId: "c2_connection", reason: `cybertecka-beacon (pid 201) connected to 127.0.0.66:47444 ${EVIL}`, allowed: ["127.0.0.1:7401", "127.0.0.1:7402"] };
  const netTrace = (ruleId: "c2_connection" | "beaconing", verdict: "malicious" | "suspicious", network: ProcessActivityView["network"]): ScanTraceView =>
    trace({
      id: `tr-${ruleId}`,
      cause: "behavior",
      previous: { root: H("1"), entries: [{ path: "app.conf", size: 10, file_hash: H("b") }] },
      observed: { root: H("1"), entries: [{ path: "app.conf", size: 10, file_hash: H("b") }] },
      afterContainment: undefined,
      changes: [],
      analyses: [],
      behavior: {
        eventId: `ev-${ruleId === "c2_connection" ? "c2" : "beacon"}`,
        ruleId,
        title: ruleId,
        mitre: ruleId === "c2_connection" ? ["T1071.001", "T1571"] : ["T1071"],
        verdict,
        evidence: [`cybertecka-beacon (pid 201) opened tcp 127.0.0.1:50000 -> 127.0.0.66:47444 ${EVIL}`],
        response: verdict === "malicious" ? ["local prevention: killed 1 process with SIGKILL: cybertecka-beacon (pid 201)", "host network isolation engaged (simulated)"] : ["no process killed: the verdict is suspicious"],
        activity: {
          lineage: [sample, beacon],
          checks: [],
          kill:
            verdict === "malicious"
              ? { at: 9_760, by: "agent", signal: "SIGKILL", targets: [{ pid: 201, startTime: 7000, name: "cybertecka-beacon", outcome: "killed", detail: "" }], summary: "killed 1 process" }
              : undefined,
          persistence: [],
          network,
        },
      },
    });
  const c2 = netTrace("c2_connection", "malicious", {
    destination: "127.0.0.66:47444",
    connections: [conn("127.0.0.66:47444", { ioc: "lab C2 (inert)" })],
    ioc: { indicator: "127.0.0.66:47444", label: "lab C2 (inert)", mitre: ["T1071.001", "T1571"], note: "loopback stand-in", source: "lab intel v1", entries: 1 },
    intel: "lab intel v1 (1 entry)",
    isolation,
  });
  const c2Incident = incident({
    id: "inc-c2",
    kind: "behavior_c2_connection",
    eventId: "ev-c2",
    resolvedAt: undefined,
    resolvedBy: undefined,
    event: { kind: "behavior", rule_id: "c2_connection", title: "Connection to a known C2 address", mitre: ["T1071.001", "T1571"], verdict: "malicious", evidence: [], paths: [], response: [] },
  });

  it("labels the network rules and their severity", () => {
    expect(incidentLabel("behavior_c2_connection")).toBe("Connection to a known C2 address · T1071.001");
    expect(incidentLabel("behavior_c2_connection", { mitre: ["T1071.001", "T1571"] })).toBe("Connection to a known C2 address · T1071.001 · T1571");
    expect(incidentLabel("behavior_beaconing")).toBe("Beaconing: regular repeated connections · T1071");
    expect(incidentSeverity("behavior_c2_connection", { verdict: "malicious" })).toBe("quarantined");
    expect(incidentSeverity("behavior_beaconing", { verdict: "suspicious" })).toBe("suspicious");
  });

  it("replays a C2 connection: connections → threat intel → verdict → kill → isolation → report → decision", () => {
    expect(hasProcess(c2) && processOnly(c2) && isNetwork(c2)).toBe(true);
    expect(traceScopes(c2)).toEqual(["processes"]);
    expect(scriptFor(c2).map((x) => x.kind)).toEqual(["net_seen", "lineage", "intel", "proc_rule", "kill", "isolate", "report", "decision"]);
    const steps = analysisSteps(c2, detail({ incidents: [c2Incident], traces: [c2] }), c2Incident);
    expect(steps.map((x) => x.title)).toEqual([
      "Connections seen · 1 to 127.0.0.66:47444",
      "Lineage · parent → child",
      "Threat intel · lab C2 (inert)",
      "Rule c2_connection · malicious",
      "Killed by the agent · SIGKILL",
      "Network isolated (simulated)",
      "Reported to the node",
      "Node decision · Connection to a known C2 address · T1071.001 · T1571",
    ]);
    expect(steps[0].lines).toContain("tcp 127.0.0.1:50000 → 127.0.0.66:47444 · established · lab C2 (inert)");
    expect(steps[2].lines[0]).toBe("127.0.0.66:47444 listed in lab intel v1 · T1071.001 · T1571");
    expect(steps[5].lines[0]).toBe("allowed: 127.0.0.1:7401, 127.0.0.1:7402");
    expect(steps[5].lines.join(" ")).toContain("no OS firewall rule is changed");
    for (const x of steps) expect(x.title).not.toMatch(/^[a-z_]+$/);
  });

  it("replays beaconing with the interval statistics and no isolation", () => {
    const b = netTrace("beaconing", "suspicious", {
      destination: "127.0.0.67:47445",
      connections: [1, 2, 3, 4].map((i) => conn("127.0.0.67:47445", { inode: i, firstSeen: 9_000 + i * 1000 })),
      intel: "lab intel v1 (1 entry)",
      beacon: {
        connections: 4,
        minConnections: 4,
        windowMs: 120_000,
        intervalsMs: [995, 1004, 994],
        meanMs: 998,
        stddevMs: 4,
        jitter: 0.005,
        maxJitter: 0.25,
        minIntervalMs: 500,
        maxIntervalMs: 300_000,
        resolutionMs: 200,
        regular: true,
      },
    });
    expect(scriptFor(b).map((x) => x.kind)).toEqual(["net_seen", "lineage", "interval", "intel", "proc_rule", "kill", "report", "decision"]);
    const steps = analysisSteps(b, detail({ incidents: [], traces: [b] }));
    expect(steps[2].title).toBe("Interval 1.00 s · jitter 1%");
    expect(steps[2].lines[0]).toBe("4 connections · intervals 995, 1004, 994 ms");
    expect(steps[3].title).toBe("Threat intel · not listed");
    expect(steps[5].title).toBe("Local response · no kill (suspicious)");
  });

  it("replays a connection refused while isolated, without an incident", () => {
    const refused: ScanTraceView = trace({
      id: "tr-refused",
      cause: "net_refused",
      changes: [],
      analyses: [],
      afterContainment: undefined,
      refused: {
        eventId: "ev-refused",
        connection: conn("127.0.0.67:47445", { refused: true }),
        lineage: [{ ...beacon, pid: 301, flags: [] }],
        isolation,
        kill: { at: 9_900, by: "agent", signal: "SIGKILL", targets: [{ pid: 301, startTime: 8000, name: "cybertecka-beacon", outcome: "killed", detail: "" }], summary: "killed 1 process with SIGKILL" },
      },
    });
    expect(isRefused(refused) && hasProcess(refused) && isReplayable(refused)).toBe(true);
    expect(traceScopes(refused)).toEqual(["processes"]);
    expect(scriptFor(refused).map((x) => x.kind)).toEqual(["net_seen", "isolate", "kill", "report", "decision"]);
    const d = detail({
      incidents: [c2Incident],
      traces: [refused],
      netRefused: [{ eventId: "ev-refused", occurredAt: 9_900, receivedAt: 9_950, remote: "127.0.0.67:47445", outcome: "killed", detail: "" }],
    });
    const steps = analysisSteps(refused, d);
    expect(steps.map((x) => x.title)).toEqual([
      "New connection while isolated · 127.0.0.67:47445",
      "Host is isolated · only the Security Nodes allowed",
      "Killed by the agent · SIGKILL",
      "Reported to the node",
      "Node decision",
    ]);
    expect(steps[3].lines[0]).toBe("1 event received by the node · +50 ms");
    expect(steps[4].lines[0]).toBe("Recorded, no incident.");
  });

  it("exports a network detection as escaped steps, with no Merkle tree", async () => {
    const model = await prepareReport({
      generatedAt: 40_000,
      scope: "endpoint",
      feed: [],
      endpoints: [{ device: { id: "dev-1", name: "a1", state: "quarantined" }, detail: detail({ incidents: [c2Incident], traces: [c2] }) }],
    });
    expect(model.endpoints[0].incidents[0].tree).toBeUndefined();
    const html = renderReportHtml(model);
    expect(html).toContain("Threat intel · lab C2 (inert)");
    expect(html).toContain("Network isolated (simulated)");
    expect(html).not.toContain("isolate</");
    expect(html).not.toMatch(/<img/i);
  });
});
