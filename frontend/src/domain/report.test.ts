import { describe, expect, it } from "vitest";
import {
  analysisSteps,
  detectionOf,
  escapeHtml,
  incidentReports,
  prepareReport,
  renderReportHtml,
  repairedAndQuiet,
  reportFileName,
  responseTimeline,
  traceForIncident,
} from "./report";
import type { DeviceDetail, FeedItem, IncidentView, ScanTraceView, TraceAnalysis } from "./types";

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
