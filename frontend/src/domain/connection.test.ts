import { describe, expect, it } from "vitest";
import { emptyConnections, flowStepObserved, latestAttempt, reduceConnections, attemptDuration } from "./connection";
import type { AuditDto, TelemetryDto } from "./feed";
import { emptyExchanges, reduceExchanges } from "./feed";

const DEV = "ba832454-5163-4571-92b1-f5ad7bff2626";
const t0 = Date.parse("2026-12-05T18:00:00.000Z");
const iso = (ms: number) => new Date(t0 + ms).toISOString();

let id = 1;
const tel = (ms: number, kind: string, detail: Record<string, unknown>, connection: string | null = null, node = "node-a"): TelemetryDto => ({
  id: id++,
  at: iso(ms),
  node,
  device_id: DEV,
  connection_id: connection,
  kind,
  detail,
});
const audit = (ms: number, action: string, detail: Record<string, unknown>, actor = "node-a"): AuditDto => ({
  id: id++,
  at: iso(ms),
  actor,
  device_id: DEV,
  action,
  detail,
});

const admitted = (ms: number, connection: string | null, node = "node-a") =>
  tel(
    ms,
    "peer_admitted",
    {
      tls_at: iso(ms - 2),
      tls_version: "TLS 1.3",
      tls_suite: "TLS13_AES_256_GCM_SHA384",
      tls_group: "X25519MLKEM768",
      identity: `urn:ahpq:agent:${DEV}`,
      fingerprint: "ab".repeat(32),
      checks: ["ca_chain", "allowlist_active"],
    },
    connection,
    node,
  );
const NAMES = ["INIT", "RESPONSE", "KEY_CONFIRM_A", "KEY_CONFIRM_B", "REKEY_COMMIT", "COMMIT_ACK"];
const handshake = (ms: number, tx: string, connection: string | null, count = 6) =>
  NAMES.slice(0, count).map((name, i) =>
    tel(
      ms + i * 40,
      "ahpq_control",
      { op: "init", step: i + 1, name, transaction: tx, session: "s1", direction: i % 2 ? "node_to_agent" : "agent_to_node", frame_len: 175, accepted: true, base_epoch: 0, target_epoch: 0 },
      connection,
    ),
  );

describe("reduceConnections: the first link, only from what the node recorded", () => {
  it("assembles mTLS admission, the six-message handshake, the lease and the close", () => {
    const tx = "t-1";
    const conn = "c-1";
    const telemetry = [admitted(0, conn), ...handshake(5, tx, conn)];
    const audits = [audit(230, "session_started", { generation: 10, connection_id: conn })];
    let s = reduceConnections(emptyConnections(), audits, telemetry);
    let a = latestAttempt(s, DEV)!;
    expect(a.node).toBe("node-a");
    expect(a.tls.group).toBe("X25519MLKEM768");
    expect(a.tls.identity).toBe(`urn:ahpq:agent:${DEV}`);
    expect(a.transaction).toBe(tx);
    expect(a.generation).toBe(10);
    expect(a.connectionId).toBe(conn);
    expect(attemptDuration(a)).toBe(232);

    s = reduceConnections(s, [], [tel(5_000, "session_closed", { generation: 10, reason: "agent closed the session" }, conn)]);
    a = latestAttempt(s, DEV)!;
    expect(a.closedAt).toBe(t0 + 5_000);
    expect(a.closeReason).toBe("agent closed the session");
  });

  it("does not depend on batch order: lease and handshake may arrive before the admission", () => {
    // Nodul scrie admiterea si mesajele AHPQ dupa lease; fluxul le poate livra in alt lot.
    let s = reduceConnections(emptyConnections(), [audit(230, "session_started", { generation: 3, connection_id: "c-2" })], []);
    expect(latestAttempt(s, DEV)).toBeUndefined();
    s = reduceConnections(s, [], handshake(5, "t-2", "c-2"));
    s = reduceConnections(s, [], [admitted(0, "c-2")]);
    const a = latestAttempt(s, DEV)!;
    expect(a.transaction).toBe("t-2");
    expect(a.generation).toBe(3);
    expect(a.sessionAt).toBe(t0 + 230);
    expect(s.early).toEqual({});
  });

  it("links a handshake without lease to the latest admission of that node", () => {
    const s = reduceConnections(emptyConnections(), [], [admitted(0, null, "node-b"), ...handshake(5, "t-9", null)]);
    const a = latestAttempt(s, DEV)!;
    expect(a.node).toBe("node-b");
    expect(a.connectionId).toBeUndefined();
    // Mesajele sunt ale lui node-a in fixture: nu se leaga de admiterea lui node-b.
    expect(a.transaction).toBeUndefined();
    const own = reduceConnections(emptyConnections(), [], [admitted(0, null), ...handshake(5, "t-9", null)]);
    expect(latestAttempt(own, DEV)!.transaction).toBe("t-9");
  });

  it("keeps attempts apart: a new admission does not inherit the previous lease", () => {
    let s = reduceConnections(emptyConnections(), [audit(230, "session_started", { generation: 1, connection_id: "c-1" })], [admitted(0, "c-1"), ...handshake(5, "t-1", "c-1")]);
    s = reduceConnections(s, [], [admitted(60_000, null, "node-b")]);
    const a = latestAttempt(s, DEV)!;
    expect(a.node).toBe("node-b");
    expect(a.sessionAt).toBeUndefined();
    expect(a.transaction).toBeUndefined();
    expect(s.byDevice[DEV]).toHaveLength(2);
  });

  it("ignores rekey messages and leases of other connections", () => {
    const rekey = tel(10, "ahpq_control", { op: "rekey", step: 1, name: "REKEY_INIT", transaction: "r-1" });
    const s = reduceConnections(emptyConnections(), [audit(20, "session_started", { generation: 9, connection_id: "x" }, "node-b")], [admitted(0, "c-0"), rekey]);
    const a = latestAttempt(s, DEV)!;
    expect(a.transaction).toBeUndefined();
    expect(a.sessionAt).toBeUndefined();
  });

  it("adopts the lease and handshake of an admission recorded without a connection (older nodes)", () => {
    // Nodurile mai vechi scriau admiterea inainte de lease, fara conexiune.
    const s = reduceConnections(
      emptyConnections(),
      [audit(1_200, "session_started", { generation: 7, connection_id: "c-7" })],
      [admitted(0, null), ...handshake(900, "t-7", "c-7")],
    );
    const a = latestAttempt(s, DEV)!;
    expect(a.connectionId).toBe("c-7");
    expect(a.transaction).toBe("t-7");
    expect(a.generation).toBe(7);
    expect(s.early).toEqual({});
    // Un lease mult mai tarziu (alta conexiune) nu este adoptat.
    const late = reduceConnections(emptyConnections(), [audit(60_000, "session_started", { generation: 8, connection_id: "c-8" })], [admitted(0, null)]);
    expect(latestAttempt(late, DEV)!.sessionAt).toBeUndefined();
  });

  it("does not duplicate an attempt replayed by the stream, and leaves unrelated batches untouched", () => {
    const row = admitted(0, "c-5");
    const once = reduceConnections(emptyConnections(), [], [row]);
    const s = reduceConnections(once, [], [row]);
    expect(s.byDevice[DEV]).toHaveLength(1);
    expect(reduceConnections(s, [audit(1, "command_created", {})], [tel(2, "access_decision", {})])).toBe(s);
  });

  it("reveals a replay step only once the node recorded it", () => {
    const telemetry = [admitted(0, "c-3"), ...handshake(5, "t-3", "c-3", 2)];
    const s = reduceConnections(emptyConnections(), [], telemetry);
    const ex = reduceExchanges(emptyExchanges(), [], telemetry).byTransaction["t-3"];
    const a = latestAttempt(s, DEV)!;
    expect([0, 1, 2, 3].map((i) => flowStepObserved(a, ex, i))).toEqual([true, true, true, true]);
    expect(flowStepObserved(a, ex, 4)).toBe(false);
    expect(flowStepObserved(a, ex, 8)).toBe(false);
  });
});
