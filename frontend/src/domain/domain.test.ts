import { describe, expect, it } from "vitest";
import { mapActivity, mapBehaviorEvent, mapDetail, mapProcessTable, mapTrace, mapStatus, type BridgeStatusDto, type DeviceStatusDto } from "../api/live/mapping";
import {
  auditToItem,
  emptyExchanges,
  exchangeComplete,
  exchangeToItem,
  latestExchange,
  reduceExchanges,
  telemetryToItem,
  type AuditDto,
  type TelemetryDto,
} from "./feed";
import { momentForItem } from "./guide";
import { infer } from "./infer";
import { buildTree, diffManifests, pathToRoot } from "./merkle";

const DEV = "ba832454-5163-4571-92b1-f5ad7bff2626";
const CONN = "1e7382af-e3f7-43b2-b8a7-445461653caf";
const NAMES = (op: "init" | "rekey") => [op === "init" ? "INIT" : "REKEY_INIT", "RESPONSE", "KEY_CONFIRM_A", "KEY_CONFIRM_B", "REKEY_COMMIT", "COMMIT_ACK"];

let tid = 0;
function control(op: "init" | "rekey", tx: string, base: number, target: number, at: number, steps = [1, 2, 3, 4, 5, 6]): TelemetryDto[] {
  return steps.map((step) => ({
    id: ++tid,
    at: new Date(at + step).toISOString(),
    node: "node-a",
    device_id: DEV,
    connection_id: CONN,
    kind: "ahpq_control",
    detail: {
      op,
      step,
      name: NAMES(op)[step - 1],
      direction: step % 2 ? "agent_to_node" : "node_to_agent",
      accepted: true,
      base_epoch: base,
      target_epoch: target,
      session: "67bc9341cd4795f5",
      transaction: tx,
      frame_len: step === 1 ? 20673 : step === 2 ? 21151 : 175,
    },
  }));
}
const epoch = (e: number, at: number): TelemetryDto => ({
  id: ++tid,
  at: new Date(at).toISOString(),
  node: "node-a",
  device_id: DEV,
  connection_id: CONN,
  kind: "ahpq_epoch",
  detail: { epoch: e },
});
const audit = (id: number, action: string, detail: Record<string, unknown>, at: number): AuditDto => ({
  id,
  at: new Date(at).toISOString(),
  actor: "node-a",
  device_id: DEV,
  action,
  detail,
});

describe("AHPQ exchanges from node telemetry", () => {
  const T0 = Date.parse("2026-12-05T15:46:04.968Z");

  it("groups six control messages per transaction and keeps the exact wire names", () => {
    const s = reduceExchanges(emptyExchanges(), [], [...control("init", "aa", 0, 0, T0), epoch(0, T0 + 10)]);
    const ex = s.byTransaction.aa;
    expect(ex.op).toBe("init");
    expect(ex.messages.map((m) => m?.name)).toEqual(["INIT", "RESPONSE", "KEY_CONFIRM_A", "KEY_CONFIRM_B", "REKEY_COMMIT", "COMMIT_ACK"]);
    expect(ex.messages.map((m) => m?.direction)).toEqual([
      "agent_to_node",
      "node_to_agent",
      "agent_to_node",
      "node_to_agent",
      "agent_to_node",
      "node_to_agent",
    ]);
    expect(ex.activatedAt).toBe(T0 + 10);
    expect(exchangeComplete(ex)).toBe(true);
    expect(ex.requested).toBe(true);
  });

  it("distinguishes REKEY_INIT from INIT and a requested rekey from an automatic one", () => {
    let s = reduceExchanges(emptyExchanges(), [], [...control("init", "aa", 0, 0, T0), epoch(0, T0 + 10)]);
    // Rekey automat: nicio comanda inainte.
    s = reduceExchanges(s, [], [...control("rekey", "bb", 0, 1, T0 + 60_000), epoch(1, T0 + 60_010)]);
    expect(s.byTransaction.bb.messages[0]?.name).toBe("REKEY_INIT");
    expect(s.byTransaction.bb.requested).toBe(false);
    expect(exchangeToItem(s.byTransaction.bb).background).toBe(true);
    // Rekey cerut: comanda `rekey` cu cateva secunde inainte.
    s = reduceExchanges(s, [audit(1, "command_created", { action: "rekey", command_id: "c1" }, T0 + 70_000)], control("rekey", "cc", 1, 2, T0 + 71_000));
    expect(s.byTransaction.cc.requested).toBe(true);
    expect(exchangeToItem(s.byTransaction.cc).background).toBe(false);
    expect(latestExchange(s, DEV)?.transaction).toBe("cc");
    expect(latestExchange(s, DEV, true)?.transaction).toBe("cc");
  });

  it("treats a handshake without a granted lease as background, not as a new session", () => {
    const busy = control("init", "ff", 0, 0, T0).map((t) => ({ ...t, connection_id: null }));
    const s = reduceExchanges(emptyExchanges(), [], busy);
    expect(s.byTransaction.ff.requested).toBe(false);
    const item = exchangeToItem(s.byTransaction.ff);
    expect(item.background).toBe(true);
    expect(item.title).toBe("AHPQ handshake · no lease granted");
  });

  it("never completes an exchange from partial observations", () => {
    const s = reduceExchanges(emptyExchanges(), [], control("rekey", "dd", 3, 4, T0, [1, 2, 3]));
    const ex = s.byTransaction.dd;
    expect(ex.messages.filter(Boolean)).toHaveLength(3);
    expect(ex.messages[3]).toBeUndefined();
    expect(ex.activatedAt).toBeUndefined();
    expect(exchangeComplete(ex)).toBe(false);
    // Epoca altei tinte nu o completeaza.
    const s2 = reduceExchanges(s, [], [epoch(9, T0 + 50)]);
    expect(s2.byTransaction.dd.activatedAt).toBeUndefined();
  });

  it("does not mutate the previous state", () => {
    const a = reduceExchanges(emptyExchanges(), [], control("init", "ee", 0, 0, T0, [1]));
    const b = reduceExchanges(a, [], control("init", "ee", 0, 0, T0, [2]));
    expect(a.byTransaction.ee.messages[1]).toBeUndefined();
    expect(b.byTransaction.ee.messages[1]?.name).toBe("RESPONSE");
  });
});

describe("feed mapping keeps provenance and correlation", () => {
  it("maps audit entries and keeps unknown actions visible", () => {
    const a = auditToItem(audit(7, "state_changed", { from: "trusted", to: "quarantined", reason: "unapproved_change" }, 1000));
    expect(a).toMatchObject({ key: "a7", provenance: "observed", tone: "quarantined", title: "State: trusted → quarantined", source: "node-a" });
    expect(auditToItem(audit(8, "something_new", {}, 1000)).title).toBe("something_new");
    expect(auditToItem(audit(9, "incident_opened", { kind: "usb_unknown", event_id: "e1" }, 1000)).correlation).toBe("e1");
  });

  it("maps security events honestly and drops duplicate deliveries", () => {
    const ev = (event: Record<string, unknown>, duplicate = false): TelemetryDto => ({
      id: ++tid,
      at: new Date(2000).toISOString(),
      node: "node-a",
      device_id: DEV,
      connection_id: CONN,
      kind: "security_event",
      detail: { event_id: "e1", duplicate, event },
    });
    const usb = telemetryToItem(ev({ kind: "usb", action: "attached", verdict: "unknown", simulated: true, device: { vendor_id: "dead", product_id: "beef" } }))!;
    expect(usb.detail).toContain("dead:beef");
    expect(usb.detail).toContain("no content scan");
    const url = telemetryToItem(ev({ kind: "url", host: "login-demo.invalid", verdict: "blocked", list_version: 1 }))!;
    expect(url.detail).toContain("no DNS, no download");
    expect(telemetryToItem(ev({ kind: "url", host: "x", verdict: "blocked", list_version: 1 }, true))).toBeNull();
    // Mesajele de control nu devin randuri separate in cronologie.
    expect(telemetryToItem(control("init", "zz", 0, 0, 0, [1])[0])).toBeNull();
  });

  it("maps behavior detections, labels the incident and never claims an unattributed process", () => {
    const ev = (event: Record<string, unknown>): TelemetryDto => ({
      id: ++tid,
      at: new Date(3000).toISOString(),
      node: "node-a",
      device_id: DEV,
      connection_id: CONN,
      kind: "security_event",
      detail: { event_id: "eb", duplicate: false, event },
    });
    const item = telemetryToItem(
      ev({ kind: "behavior", rule_id: "ransomware", title: "t", mitre: ["T1486"], verdict: "malicious", evidence: [], paths: ["a", "b", "c"], process: null }),
    )!;
    expect(item).toMatchObject({ tone: "quarantined", title: "Behavior detected: Ransomware behavior · T1486 · malicious", kind: "event_behavior" });
    expect(item.detail).toBe("MITRE ATT&CK T1486 · 3 files involved · process not attributed");
    expect(auditToItem(audit(10, "incident_opened", { kind: "behavior_ransomware", event_id: "eb" }, 1000)).detail).toBe("Ransomware behavior · T1486");
    const folded = auditToItem(audit(12, "incidents_folded", { event_id: "e1", rule_id: "ransomware", incidents: [{ kind: "suspicious_file" }, { kind: "unapproved_change" }] }, 1000));
    expect(folded.title).toBe("Incidents folded into the behavior detection");
    expect(folded.detail).toContain("suspicious_file, unapproved_change");
    expect(auditToItem(audit(13, "process_kill_refused", { pid: 4242, reason: "not named by a behavior detection of this device" }, 1000)).title).toBe("Process kill refused");
    expect(auditToItem(audit(11, "baseline_auto_approval_refused", { path: "README_DECRYPT.txt", reason: "named by a behavior detection" }, 1000)).title).toBe(
      "Baseline not updated by policy",
    );
  });

  it("explains only meaningful, non-background items", () => {
    expect(momentForItem(auditToItem(audit(1, "command_result", { command_id: "c", status: "acked" }, 0)))).toBeNull();
    const m = momentForItem(auditToItem(audit(2, "state_changed", { from: "trusted", to: "quarantined", reason: "unapproved_change" }, 0)))!;
    expect(m.tab).toBe("response");
    expect(m.explain).toContain("not cut off from the network");
  });
});

describe("Merkle tree matches security_common::merkle", () => {
  // Manifestul fixture-ului curat si radacina raportata de backend-ul real.
  const entries = [
    { path: "README.txt", size: 134, file_hash: "596c6e1be136c42a73b3ce95f9cdb54b3bc2a21838aca54d6685ef1a8903e354" },
    { path: "config/app.conf", size: 97, file_hash: "17d495c7866dd6d75831f073e0433f956e17766f2ac6ab78cd9ddc484210a81d" },
    { path: "data/records.csv", size: 81, file_hash: "4e7db5c261c3a4bb9f904b061c1a5d8574bbd1a90660e063255acfe2a743fdb6" },
  ];
  const ROOT = "df23409087934dffff5b22d988b1a4c312c082c2c3089b13ef59b2fe812baf9f";

  it("recomputes the approved root of the clean fixture", async () => {
    const tree = await buildTree(entries);
    expect(tree.root).toBe(ROOT);
    expect(tree.levels.map((l) => l.length)).toEqual([3, 2, 1]);
    // Ordinea de intrare nu conteaza: manifestul este sortat dupa octeti.
    expect((await buildTree([...entries].reverse())).root).toBe(ROOT);
  });

  it("a one-byte difference changes the leaf, its ancestors and the root", async () => {
    const tampered = entries.map((e) => (e.path === "config/app.conf" ? { ...e, size: 141, file_hash: "ee".repeat(32) } : e));
    const [a, b] = [await buildTree(entries), await buildTree(tampered)];
    expect(b.root).not.toBe(a.root);
    expect(b.leaves[0].hash).toBe(a.leaves[0].hash);
    expect(b.leaves[1].hash).not.toBe(a.leaves[1].hash);
    expect(pathToRoot(b, [1]).map((s) => [...s])).toEqual([[1], [0], [0]]);
    const diff = diffManifests(entries, [...tampered, { path: "dropper.sh", size: 34, file_hash: "ab".repeat(32) }]);
    expect(diff.map((d) => `${d.path}:${d.status}`)).toEqual(["README.txt:same", "config/app.conf:modified", "data/records.csv:same", "dropper.sh:added"]);
    expect(diffManifests(entries, entries.slice(1))[0].status).toBe("removed");
  });

  it("hashes the empty directory like the backend", async () => {
    // SHA256(0x02)
    expect((await buildTree([])).root).toBe("dbc1b4c900ffe48d575b5da5c638040125f65db0fe3e24494b76ea986457d986");
  });
});

describe("status mapping never invents values", () => {
  const device = (over: Partial<DeviceStatusDto>): DeviceStatusDto => ({
    device_id: DEV,
    name: "a1",
    enrollment: "active",
    security_state: "trusted",
    connectivity: "online",
    owner_node: "node-a",
    generation: 3,
    session_started_at: "2026-12-05T15:46:05Z",
    peer_addr: "127.0.0.1:42572",
    last_heartbeat_at: "2026-12-05T15:46:10Z",
    observed_root: "aa",
    baseline_version: 1,
    baseline_root: "aa",
    open_incidents: 0,
    restore_verified_at: null,
    queue_depth: 0,
    ahpq_epoch: 2,
    state_changed_at: "2026-12-05T15:00:00Z",
    connection_id: CONN,
    gen_agent_to_node: 4,
    gen_node_to_agent: 5,
    ...over,
  });
  const dto = (devices: DeviceStatusDto[] | null, over: Partial<BridgeStatusDto> = {}): BridgeStatusDto => ({
    at: "2026-12-05T15:46:11Z",
    nodes: [
      { name: "node-a", listen: "127.0.0.1:7401", reachable: true },
      { name: "node-b", listen: "127.0.0.1:7402", reachable: true },
    ],
    agents: [{ name: "a1", reachable: true }],
    devices,
    database: "online",
    ...over,
  });

  it("reads the EDR-lite heartbeat counters only when the node reports them", () => {
    expect(mapStatus(dto([device({})])).devices[0]).toMatchObject({ flaggedProcesses: undefined, persistencePending: undefined });
    expect(mapStatus(dto([device({ flagged_processes: 1, persistence_pending: 0 })])).devices[0]).toMatchObject({ flaggedProcesses: 1, persistencePending: 0 });
    expect(mapStatus(dto([device({ flagged_processes: null })])).devices[0].flaggedProcesses).toBeUndefined();
  });

  it("reads the network isolation recorded by the node only when it is reported", () => {
    expect(mapStatus(dto([device({})])).devices[0].netIsolatedSince).toBeUndefined();
    expect(mapStatus(dto([device({ net_isolated_since: null })])).devices[0].netIsolatedSince).toBeUndefined();
    expect(mapStatus(dto([device({ net_isolated_since: "2026-12-06T03:45:25Z" })])).devices[0].netIsolatedSince).toBe(Date.parse("2026-12-06T03:45:25Z"));
  });

  it("keeps lease generation, AHPQ epoch and directional ratchet generations distinct", () => {
    const d = mapStatus(dto([device({})])).devices[0];
    expect(d.leaseGeneration).toBe(3);
    expect(d.session.epoch).toBe(2);
    expect(d.session.genAgentToNode).toBe(4);
    expect(d.session.genNodeToAgent).toBe(5);
    expect(d.agentProcess).toBe("running");
  });

  it("leaves unreported values undefined instead of zero or empty", () => {
    const d = mapStatus(
      dto([
        device({
          connectivity: "offline",
          owner_node: null,
          generation: null,
          session_started_at: null,
          peer_addr: null,
          last_heartbeat_at: null,
          observed_root: null,
          baseline_version: null,
          baseline_root: null,
          queue_depth: null,
          ahpq_epoch: null,
          connection_id: null,
          gen_agent_to_node: null,
          gen_node_to_agent: null,
        }),
      ]),
    ).devices[0];
    expect(d.leaseGeneration).toBeUndefined();
    expect(d.session.epoch).toBeUndefined();
    expect(d.session.genAgentToNode).toBeUndefined();
    expect(d.queueDepth).toBeUndefined();
    expect(d.baseline).toBeUndefined();
    expect(d.observedRoot).toBeUndefined();
    expect(d.lastHeartbeatAt).toBeUndefined();
    expect(d.restoreVerifiedAt).toBeUndefined();
    expect(d.session.online).toBe(false);
  });

  it("keeps the last known devices when the database does not answer, and says so", () => {
    const first = mapStatus(dto([device({})]));
    const down = mapStatus(dto(null, { database: "offline", detail: "database: pool timed out" }), first);
    expect(down.devices).toHaveLength(1);
    expect(down.database).toBe("offline");
    expect(down.databaseDetail).toContain("pool timed out");
  });

  it("marks console deductions as such", () => {
    const prev = mapStatus(dto([device({})]));
    const next = mapStatus(
      dto([device({ connectivity: "offline" })], {
        nodes: [
          { name: "node-a", listen: "", reachable: false },
          { name: "node-b", listen: "", reachable: true },
        ],
        agents: [{ name: "a1", reachable: false }],
      }),
    );
    const kinds = infer(prev, next).items.map((i) => i.kind);
    expect(kinds).toEqual(expect.arrayContaining(["node_down", "device_offline", "agent_stopped"]));
    expect(next.devices[0].connectivity).toBe("reconnecting");
    expect(infer(prev, prev).items).toEqual([]);
  });
});

describe("behavior trace mapping (agent scan_traces, node detail)", () => {
  const H = (c: string) => c.repeat(64);
  it("maps the rule, the burst files and absent values as undefined", () => {
    const t = mapTrace({
      id: "t1",
      at: "2026-12-06T02:17:09.133Z",
      previous: { root: H("1"), entries: [] },
      observed: { root: H("2"), entries: [] },
      after_containment: null,
      changes: [{ path: "a.locked", change: "added" }],
      analyses: [],
      integrity_event: null,
      manifest_us: 10,
      cause: "behavior",
      behavior: {
        event_id: "eb",
        rule_id: "ransomware",
        title: "Ransomware behavior: files encrypted in a burst",
        mitre: ["T1486"],
        verdict: "malicious",
        evidence: ["e"],
        response: ["r"],
        process: null,
        burst: {
          window_ms: 10000,
          min_files: 3,
          min_evidence: 2,
          entropy_threshold: 7.2,
          entropy_min_bytes: 512,
          first_at: "2026-12-06T02:17:09.133Z",
          last_at: "2026-12-06T02:17:09.633Z",
          affected: 3,
          evidence_files: 3,
          files: [
            { path: "a", change: "removed", at: "2026-12-06T02:17:09.133Z", size: null, entropy: null, encrypted: false, container: null, renamed_from: null, ransom_extension: false, ransom_note: false, verdict: null, contained: false },
            { path: "a.locked", change: "added", at: "2026-12-06T02:17:09.133Z", size: 621, entropy: 7.69, encrypted: true, container: null, renamed_from: "a", ransom_extension: true, ransom_note: false, verdict: "suspicious", contained: true },
          ],
        },
      },
    });
    expect(t.cause).toBe("behavior");
    expect(t.behavior?.process).toBeUndefined();
    expect(t.behavior?.burst?.lastAt! - t.behavior?.burst?.firstAt!).toBe(500);
    expect(t.behavior?.burst?.files[0]).toMatchObject({ path: "a", size: undefined, entropy: undefined, verdict: undefined, renamedFrom: undefined });
    expect(t.behavior?.burst?.files[1]).toMatchObject({ renamedFrom: "a", encrypted: true, ransomExtension: true, contained: true });
    const b = mapBehaviorEvent({
      event_id: "eb",
      occurred_at: "2026-12-06T02:17:09.150Z",
      received_at: "2026-12-06T02:17:09.170Z",
      event: { rule_id: "ransomware", title: "t", mitre: ["T1486"], verdict: "suspicious", evidence: [] },
    });
    expect(b).toMatchObject({ ruleId: "ransomware", verdict: "suspicious", paths: [], response: [], process: undefined });
    expect(b.receivedAt - b.occurredAt).toBe(20);
  });
});

describe("process telemetry mapping (EDR-lite phase 2)", () => {
  it("maps the agent's process table and drops entries it cannot identify", () => {
    const t = mapProcessTable({
      endpoint: "a1",
      sampled_at: "2026-12-06T03:00:00.000Z",
      poll_ms: 400,
      scope: "Lab scope: …",
      processes: [
        {
          pid: 4321,
          ppid: 4300,
          start_time: 998877,
          started_at: "2026-12-06T02:59:58.000Z",
          uid: 1000,
          name: "invoice-viewer",
          exe: "/x/securityctl",
          exe_sha256: null,
          cmdline: "invoice-viewer sample-run",
          cwd: "/x/.demo/agents/a1",
          marked: true,
          state: "running",
          ended_at: null,
          flags: [
            { rule_id: "shell_from_document", verdict: "malicious", mitre: ["T1059.004"], event_id: "e1", role: "parent", at: "2026-12-06T02:59:59.000Z" },
            { rule_id: "x", verdict: "benign", mitre: [], role: "actor" },
          ],
          kill: null,
        },
        { pid: 4330, ppid: 4321, start_time: 998900, name: "sh", marked: true, state: "killed", flags: [], kill: { at: "2026-12-06T02:59:59.100Z", by: "agent", rule_id: "shell_from_document", signal: "SIGKILL", detail: "subtree" } },
        { name: "no pid" },
        "garbage",
      ],
      persistence: [
        { path: ".bashrc", mechanism: "Shell startup file", mitre: "T1546.004", change: "modified", sha256: "ab", size: 3, excerpt: null, seen_at: "2026-12-06T03:00:00.000Z", event_id: null, state: "removed", removed_at: "2026-12-06T03:01:00.000Z" },
        { mechanism: "no path" },
      ],
    })!;
    expect(t).toMatchObject({ endpoint: "a1", pollMs: 400 });
    expect(t.processes).toHaveLength(2);
    expect(t.processes[0]).toMatchObject({ pid: 4321, startTime: 998877, exeSha256: undefined, marked: true, state: "running", kill: undefined, endedAt: undefined });
    // Un verdict necunoscut nu devine o detectie.
    expect(t.processes[0].flags).toEqual([{ ruleId: "shell_from_document", verdict: "malicious", mitre: ["T1059.004"], eventId: "e1", role: "parent", at: Date.parse("2026-12-06T02:59:59.000Z") }]);
    expect(t.processes[1]).toMatchObject({ state: "killed", kill: { by: "agent", signal: "SIGKILL", detail: "subtree" }, uid: undefined, cwd: undefined });
    expect(t.persistence).toEqual([
      expect.objectContaining({ path: ".bashrc", change: "modified", state: "removed", excerpt: undefined, eventId: undefined, removedAt: Date.parse("2026-12-06T03:01:00.000Z") }),
    ]);
    // Senzorul oprit (fail-closed): motivul ajunge in consola.
    expect(mapProcessTable({ endpoint: "a1", processes: [], error: "Process sensor disabled (fail-closed)" })?.error).toBe("Process sensor disabled (fail-closed)");
    expect(mapProcessTable({ endpoint: "a1", processes: [] })?.error).toBeUndefined();
    expect(mapProcessTable(null)).toBeUndefined();
    expect(mapProcessTable([])).toBeUndefined();
  });

  it("keeps the table off the detail when the agent does not answer", () => {
    const base = {
      detail: {
        device_id: DEV,
        connection: null,
        baseline: null,
        incidents: [],
        restore: null,
        reintegration_blockers: null,
      },
      observed: null,
    };
    const none = mapDetail({ ...base, processes: null }, DEV, 0);
    expect("error" in none ? none : none.processes).toBeUndefined();
    const some = mapDetail({ ...base, processes: { endpoint: "a1", processes: [], persistence: [] } }, DEV, 0);
    expect("error" in some ? undefined : some.processes).toEqual({ endpoint: "a1", sampledAt: undefined, pollMs: undefined, scope: undefined, processes: [], persistence: [] });
  });

  it("maps the process part of a behavior trace and the lineage of the event", () => {
    const a = mapActivity({
      lineage: [{ pid: 1, ppid: 0, start_time: 1, name: "cybertecka-lab-sample", marked: true, state: "exited", flags: [] }, { pid: 2, ppid: 1, start_time: 2, name: "sh", marked: true, state: "killed", flags: [] }],
      target: { path: "/x/monitored/a.sh", location: "monitored", relative: "a.sh", via: "interpreter argument", interpreter: "/usr/bin/sh", sha256: null, size: 40, age_s: 0.3, analysis: "suspicious", contained: true, stick: null, stick_verdict: null },
      checks: [{ id: "c", title: "In a writable folder", matched: true, detail: "monitored", mitre: ["T1204.002"] }, { nope: 1 }],
      attribution: null,
      kill: { at: "2026-12-06T03:00:00.000Z", by: "agent", signal: "SIGKILL", targets: [{ pid: 2, start_time: 2, name: "sh", outcome: "killed", detail: "" }, { name: "no pid" }], summary: "s" },
      persistence: null,
    })!;
    expect(a.lineage.map((p) => p.name)).toEqual(["cybertecka-lab-sample", "sh"]);
    expect(a.target).toMatchObject({ location: "monitored", sha256: undefined, ageS: 0.3, analysis: "suspicious", contained: true, stick: undefined });
    expect(a.checks).toHaveLength(2);
    expect(a.checks[1]).toEqual({ id: "", title: "check", matched: false, detail: "", mitre: [] });
    expect(a.kill?.targets).toHaveLength(1);
    expect(a.persistence).toEqual([]);
    expect(a.attribution).toBeUndefined();
    expect(mapActivity(undefined)).toBeUndefined();
    const b = mapBehaviorEvent({
      event_id: "eb",
      occurred_at: "2026-12-06T02:17:09.150Z",
      received_at: "2026-12-06T02:17:09.170Z",
      event: {
        rule_id: "shell_from_document",
        title: "t",
        mitre: ["T1059.004"],
        verdict: "malicious",
        evidence: [],
        process: { pid: 3, start_time: 30, exe: "/usr/bin/bash", exe_sha256: null, cmdline: null, ppid: 2 },
        lineage: [{ pid: 1, start_time: 10, exe: null, exe_sha256: null, cmdline: null, ppid: null }, { start_time: 9 }],
      },
    });
    expect(b.process).toMatchObject({ pid: 3, ppid: 2 });
    expect(b.lineage).toEqual([{ pid: 1, startTime: 10, exe: undefined, exeSha256: undefined, cmdline: undefined, ppid: undefined }]);
  });

  it("maps per-process connections, the network isolation and the network sensor (phase 3)", () => {
    const t = mapProcessTable({
      endpoint: "a1",
      processes: [
        {
          pid: 77,
          ppid: 1,
          start_time: 70,
          name: "cybertecka-beacon",
          marked: true,
          state: "killed",
          flags: [],
          connections: [
            { proto: "tcp", local: "127.0.0.1:50000", remote: "127.0.0.66:47444", state: "established", direction: "outbound", inode: 9, first_seen: "2026-12-06T03:45:25.147Z", last_seen: "2026-12-06T03:45:25.147Z", open: true, ioc: "lab C2 (inert)", node: false, refused: false },
            { proto: "tcp", local: "127.0.0.1:50001" },
            { remote: 5 },
          ],
          destinations: [{ remote: "127.0.0.66:47444", connections: 1, first_seen: "2026-12-06T03:45:25.147Z", last_seen: "2026-12-06T03:45:25.147Z", ioc: "lab C2 (inert)", mean_interval_ms: null, jitter: null }, { connections: 2 }],
        },
        { pid: 78, ppid: 1, start_time: 71, name: "old-agent-process", marked: true, state: "running", flags: [] },
      ],
      persistence: [],
      isolation: { since: "2026-12-06T03:45:25.149Z", event_id: "ev-c2", rule_id: "c2_connection", reason: "beacon to 127.0.0.66:47444", allowed: ["127.0.0.1:7401", 7402] },
      network: { poll_ms: 200, intel: "lab intel v1 (1 entry)", entries: ["127.0.0.66:47444 · lab C2 (inert)"], scope: "Network sensor: …" },
    })!;
    const p = t.processes[0];
    // Fara destinatie: ignorata; valorile neraportate raman `undefined`, nu zero.
    expect(p.connections).toEqual([
      {
        proto: "tcp",
        local: "127.0.0.1:50000",
        remote: "127.0.0.66:47444",
        state: "established",
        direction: "outbound",
        inode: 9,
        firstSeen: Date.parse("2026-12-06T03:45:25.147Z"),
        lastSeen: Date.parse("2026-12-06T03:45:25.147Z"),
        open: true,
        ioc: "lab C2 (inert)",
        node: false,
        refused: false,
      },
    ]);
    expect(p.destinations).toEqual([expect.objectContaining({ remote: "127.0.0.66:47444", connections: 1, ioc: "lab C2 (inert)", meanIntervalMs: undefined, jitter: undefined })]);
    expect(t.processes[1]).toMatchObject({ connections: [], destinations: [] });
    expect(t.isolation).toEqual({ since: Date.parse("2026-12-06T03:45:25.149Z"), eventId: "ev-c2", ruleId: "c2_connection", reason: "beacon to 127.0.0.66:47444", allowed: ["127.0.0.1:7401"] });
    expect(t.network).toEqual({ pollMs: 200, intel: "lab intel v1 (1 entry)", entries: ["127.0.0.66:47444 · lab C2 (inert)"], scope: "Network sensor: …" });
    expect(mapProcessTable({ endpoint: "a1", processes: [], persistence: [], isolation: { since: "x" } })!.isolation).toBeUndefined();
  });

  it("maps a refused-connection trace and the node's isolation record", () => {
    const tr = mapTrace({
      id: "t-r",
      at: "2026-12-06T05:11:58.951Z",
      previous: null,
      observed: { root: "aa", entries: [] },
      after_containment: null,
      changes: [],
      analyses: [],
      integrity_event: null,
      manifest_us: 0,
      cause: "net_refused",
      behavior: null,
      refused: {
        event_id: "ev-r",
        connection: { proto: "tcp", local: "127.0.0.1:50968", remote: "127.0.0.67:47445", state: "established", direction: "outbound", inode: 1, first_seen: "2026-12-06T05:11:58.949Z", last_seen: "2026-12-06T05:11:58.949Z", open: true, ioc: null, node: false, refused: true },
        lineage: [{ pid: 9, ppid: 1, start_time: 90, name: "cybertecka-beacon", marked: true, state: "killed", flags: [] }],
        isolation: { since: "2026-12-06T03:45:25.149Z", event_id: "ev-c2", rule_id: "c2_connection", reason: "r", allowed: [] },
        kill: { at: "2026-12-06T05:11:58.951Z", by: "agent", signal: "SIGKILL", targets: [{ pid: 9, start_time: 90, name: "cybertecka-beacon", outcome: "killed", detail: "" }], summary: "killed 1 process" },
      },
    });
    expect(tr.cause).toBe("net_refused");
    expect(tr.refused).toMatchObject({ eventId: "ev-r", connection: { remote: "127.0.0.67:47445", refused: true, ioc: undefined }, isolation: { eventId: "ev-c2" }, kill: { summary: "killed 1 process" } });
    expect(tr.refused!.lineage.map((x) => x.name)).toEqual(["cybertecka-beacon"]);
    // Fara conexiune: nu se inventeaza una.
    expect(
      mapTrace({ id: "t2", at: "2026-12-06T05:00:00Z", previous: null, observed: { root: "aa", entries: [] }, after_containment: null, changes: [], analyses: [], integrity_event: null, manifest_us: 0, cause: "net_refused", refused: { event_id: "x" } }).refused,
    ).toBeUndefined();
    const base = {
      detail: { device_id: DEV, connection: null, baseline: null, incidents: [], restore: null, reintegration_blockers: null },
      observed: null,
    };
    const none = mapDetail(base, DEV, 0);
    expect("error" in none ? "error" : [none.netIsolation, none.netRefused]).toEqual([undefined, []]);
    const some = mapDetail(
      {
        ...base,
        detail: {
          ...base.detail,
          net_isolation: { since: "2026-12-06T03:45:25.149Z", event_id: "ev-c2", rule_id: "c2_connection", reported_by_agent: null, release_pending: true },
          net_refused: [{ event_id: "ev-r", occurred_at: "2026-12-06T05:11:58.951Z", received_at: "2026-12-06T05:11:58.990Z", event: { kind: "net_refused", remote: "127.0.0.67:47445", outcome: "killed", detail: "d", process: { pid: 9, start_time: 90 } } }],
        },
      },
      DEV,
      0,
    );
    if ("error" in some) throw new Error(some.error);
    expect(some.netIsolation).toEqual({ since: Date.parse("2026-12-06T03:45:25.149Z"), eventId: "ev-c2", ruleId: "c2_connection", reportedByAgent: undefined, releasePending: true });
    expect(some.netRefused).toEqual([
      expect.objectContaining({ eventId: "ev-r", receivedAt: Date.parse("2026-12-06T05:11:58.990Z"), remote: "127.0.0.67:47445", outcome: "killed", process: expect.objectContaining({ pid: 9 }) }),
    ]);
  });

  it("labels the node's network isolation audit entries and the refused-connection event", () => {
    expect(auditToItem(audit(30, "net_isolation_engaged", { event_id: "e", rule_id: "c2_connection" }, 1000))).toMatchObject({
      title: "Network isolated (simulated)",
      tone: "quarantined",
      correlation: "e",
    });
    // Izolarea e simulata: conexiunea nu e refuzata, procesul e oprit dupa ce s-a conectat.
    expect(auditToItem(audit(31, "net_connection_refused", { pid: 9, remote: "127.0.0.67:47445", outcome: "killed" }, 1000))).toMatchObject({
      title: "Connection during isolation: 127.0.0.67:47445",
      detail: "pid 9 · the process connected, then the agent killed it (simulated isolation, no firewall)",
    });
    expect(auditToItem(audit(35, "net_connection_refused", { pid: 9, remote: "127.0.0.67:47445", outcome: "refused" }, 1000)).detail).toBe(
      "pid 9 · the process connected and could not be killed by the agent",
    );
    expect(auditToItem(audit(36, "net_isolation_adopted", { event_id: "x", rule_id: "c2_connection" }, 1000))).toMatchObject({
      title: "Network isolation adopted by the node",
      tone: "quarantined",
      correlation: "x",
    });
    expect(auditToItem(audit(32, "net_release_refused", { reason: "still open" }, 1000)).title).toBe("Network isolation lift refused");
    expect(auditToItem(audit(33, "net_isolation_lifted", { command_id: "c" }, 1000))).toMatchObject({ title: "Network isolation lifted", tone: "trusted" });
    expect(auditToItem(audit(34, "command_created", { action: "net_release", command_id: "c" }, 1000)).title).toBe("Network isolation lift sent to the agent");
  });

  it("labels the node's process and persistence audit entries", () => {
    expect(auditToItem(audit(20, "process_kill_requested", { pid: 101, name: "invoice-viewer", command_id: "c9" }, 1000))).toMatchObject({
      title: "Flagged process: kill ordered by the node",
      detail: "pid 101 · invoice-viewer · sent to the agent over AHPQ",
      correlation: "c9",
    });
    expect(auditToItem(audit(21, "process_killed", { pid: 101, command_id: "c9" }, 1000)).title).toBe("Flagged process killed");
    expect(auditToItem(audit(22, "process_kill_refused", { pid: 101, reason: "pid reused" }, 1000)).detail).toBe("pid 101 · pid reused");
    expect(auditToItem(audit(23, "persistence_removal_requested", { paths: [".bashrc", "crontab"] }, 1000)).detail).toBe("2 artifacts · sent to the agent over AHPQ");
    // Formele reale ale nodului: `outcome` = `acked` sau `failed` (security-node store.rs).
    expect(auditToItem(audit(24, "persistence_removed", { paths: [".bashrc"], outcome: "acked", detail: ".bashrc: restored" }, 1000))).toMatchObject({
      title: "Persistence moved to the agent's vault",
      detail: ".bashrc",
      tone: "recovering",
    });
    expect(auditToItem(audit(26, "persistence_removed", { paths: [".bashrc"], outcome: "failed", detail: "unsafe filesystem entry: home" }, 1000))).toMatchObject({
      title: "Persistence removal failed",
      detail: ".bashrc · unsafe filesystem entry: home",
      tone: "suspicious",
    });
    expect(auditToItem(audit(25, "command_created", { action: "kill_process", command_id: "c9" }, 1000)).title).toBe("Process kill sent to the agent");
  });
});
