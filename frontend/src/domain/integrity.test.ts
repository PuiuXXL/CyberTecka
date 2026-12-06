import { describe, expect, it } from "vitest";
import { buildTree } from "./merkle";
import { baselineVerified, fileTone, integrityTones, needsBaselineRestore } from "./integrity";
import { isAccessBlocked, isAccessOutdated } from "./policy";
import { buildEdges } from "../features/topology/layout";
import type { DeviceDetail, EndpointDevice, IncidentView } from "./types";

describe("integrity severity and recovery", () => {
  it("keeps every suspicious path amber and lets a malicious or approved-file change dominate in red", async () => {
    const tree = await buildTree(["a.csv", "b.csv", "c.csv"].map((path, i) => ({ path, size: 1, file_hash: String(i).repeat(64) })));
    const status = new Map<string, "added">([["a.csv", "added"], ["c.csv", "added"]]);
    const verdicts = new Map<string, "suspicious" | "malicious">([["a.csv", "suspicious"]]);
    let tones = integrityTones(tree, status, verdicts);
    expect(tones.map((level) => level[0])).toEqual(["warn", "warn", "warn"]);
    verdicts.set("c.csv", "malicious");
    tones = integrityTones(tree, status, verdicts);
    expect(tones[0][0]).toBe("warn");
    expect(tones.at(-1)).toEqual(["alert"]);
    expect(fileTone("modified", "clean")).toBe("alert");
    expect(fileTone("removed", "suspicious")).toBe("alert");
    expect(fileTone("added", "clean")).toBe("new");
  });

  const device = { state: "suspicious", observedRoot: "baseline", baseline: { root: "baseline" } } as EndpointDevice;
  const detail = { observed: { root: "baseline", entries: [] }, reintegrationBlockers: [] } as unknown as DeviceDetail;
  const incident = { kind: "suspicious_file" } as IncidentView;

  it("verifies an intact baseline after preventive isolation without requiring a restore", () => {
    expect(needsBaselineRestore(device, detail, incident)).toBe(false);
    expect(baselineVerified(device, detail)).toBe(true);
    expect(baselineVerified(device, { ...detail, reintegrationBlockers: ["no verification scan matching the baseline after the incident"] })).toBe(false);
    expect(baselineVerified(device, { ...detail, reintegrationBlockers: undefined })).toBe(false);
  });

  it("still requires restore when an approved file is missing, containment failed, or the endpoint is quarantined", () => {
    const changed = { ...detail, observed: { root: "changed", entries: [] } };
    expect(needsBaselineRestore(device, changed, incident)).toBe(true);
    expect(baselineVerified(device, changed)).toBe(false);
    expect(needsBaselineRestore({ ...device, state: "quarantined" }, detail, incident)).toBe(true);
    expect(needsBaselineRestore({ ...device, state: "recovering" }, detail, incident)).toBe(true);
  });

  it("shows all incident states as access blocked without changing their severity", () => {
    for (const state of ["suspicious", "quarantined", "recovering"] as const) expect(isAccessBlocked(state)).toBe(true);
    for (const state of ["trusted", "pending"] as const) expect(isAccessBlocked(state)).toBe(false);
  });

  it("treats a resource decision as outdated once the device state it depended on has changed", () => {
    const granted = { at: 0, granted: true, reasons: [] };
    expect(isAccessOutdated(granted, "trusted")).toBe(false);
    expect(isAccessOutdated(granted, "quarantined")).toBe(true);
    const deniedQuarantined = { at: 0, granted: false, reasons: ["state quarantined"] };
    expect(isAccessOutdated(deniedQuarantined, "quarantined")).toBe(false);
    expect(isAccessOutdated(deniedQuarantined, "trusted")).toBe(true);
    // Un refuz care nu tine de stare (lease, heartbeat) ramane valabil pana la o proba noua.
    expect(isAccessOutdated({ at: 0, granted: false, reasons: ["no active lease"] }, "trusted")).toBe(false);
  });

  const nodes = [{ id: "node-a", address: "127.0.0.1:7401", status: "online" as const }];
  const noContext = { flows: {}, connectRequests: {}, access: {}, now: 0 };

  it("hides the session link of a blocked endpoint and draws only the severity-colored access restriction", () => {
    for (const [state, expectedTone] of [["suspicious", "suspicious"], ["quarantined", "quarantined"], ["recovering", "recovering"]] as const) {
      const endpoint = { ...device, id: "a1", name: "a1", state, nodeId: "node-a", session: { online: true } } as EndpointDevice;
      const edges = buildEdges({ at: 0, nodes, devices: [endpoint], database: "online" }, noContext);
      expect(edges.find((edge) => edge.id === "link:a1")).toBeUndefined();
      expect(edges.find((edge) => edge.id === "hold:a1")?.data).toMatchObject({ kind: "quarantine", tone: expectedTone });
    }
  });

  it("still shows a handshake in progress for a blocked endpoint and the link again once it is trusted", () => {
    const blocked = { ...device, id: "a1", name: "a1", state: "quarantined", nodeId: "node-a", session: { online: false }, link: { mode: "connect", connectingTo: "node-a" } } as EndpointDevice;
    const connecting = buildEdges({ at: 0, nodes, devices: [blocked], database: "online" }, noContext);
    expect(connecting.find((edge) => edge.id === "link:a1")?.data).toMatchObject({ status: "connecting" });
    const trusted = { ...blocked, state: "trusted", session: { online: true } } as EndpointDevice;
    const reintegrated = buildEdges({ at: 0, nodes, devices: [trusted], database: "online" }, noContext);
    expect(reintegrated.find((edge) => edge.id === "link:a1")?.data).toMatchObject({ status: "active" });
    expect(reintegrated.find((edge) => edge.id === "hold:a1")).toBeUndefined();
  });
});
