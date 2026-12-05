import { describe, expect, it } from "vitest";
import { mapStatus, type BridgeStatusDto, type DeviceStatusDto } from "../api/live/mapping";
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
