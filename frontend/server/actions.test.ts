import { describe, expect, it } from "vitest";
import { behaviorMessage, parseAction, repairDevice, usbMessage, type RepairIo } from "./actions.ts";
import { sameOrigin, tokenMatches } from "./adminBridge.ts";

const lab = {
  agents: [
    { name: "a1", socket: "/x/a1.sock" },
    { name: "a2", socket: "/x/a2.sock" },
  ],
  nodes: [{ name: "node-a", listen: "127.0.0.1:7401", socket: "/x/node-a.sock" }],
};

describe("behavior samples (EDR-lite): closed list, lab targets only", () => {
  it("accepts the six behavior samples for a lab agent", () => {
    for (const sample of ["ransomware", "dropper", "doc_macro", "persistence", "c2_beacon", "beaconing"])
      expect(parseAction({ action: "behavior", device: "a1", sample }, lab)).toEqual({
        ok: true,
        value: { action: "behavior", device: "a1", sample },
      });
  });

  it("refuses unknown samples, other targets and extra fields", () => {
    for (const sample of ["wiper", "", undefined, null, "ransomware --dir /", "../ransomware", ["ransomware"], "Dropper", "doc-macro", "persistence;sh", "kill", "c2-beacon", "c2_beacon --role beacon", "net_release"])
      expect(parseAction({ action: "behavior", device: "a1", sample }, lab)).toEqual({ ok: false, error: "unknown behavior sample" });
    expect(parseAction({ action: "behavior", device: "a9", sample: "ransomware" }, lab)).toEqual({ ok: false, error: "unknown device" });
    expect(parseAction({ action: "behavior", device: "a1", sample: "ransomware", url: "x" }, lab).ok).toBe(false);
    expect(parseAction({ action: "behavior", device: "a1", sample: "ransomware", stick: "badusb" }, lab).ok).toBe(false);
    expect(parseAction({ action: "behavior", device: "a1", sample: "ransomware", dir: "/home" }, lab)).toEqual({ ok: false, error: "unknown field 'dir'" });
    expect(parseAction({ action: "behavior", device: "a1", sample: "ransomware", node: "node-a" }, lab).ok).toBe(false);
    expect(parseAction({ action: "behavior", device: "a1", sample: "dropper", pid: 1 }, lab)).toEqual({ ok: false, error: "unknown field 'pid'" });
    expect(parseAction({ action: "behavior", device: "a1", sample: "persistence", content: "same" }, lab).ok).toBe(false);
    // Nicio actiune de oprire manuala a unui proces din consola: numai Repair problem.
    for (const action of ["kill", "kill_process", "remove_persistence"]) expect(parseAction({ action, device: "a1" }, lab)).toEqual({ ok: false, error: "unknown action" });
    // Proba de fisier si proba comportamentala nu se amesteca.
    expect(parseAction({ action: "inject_file", device: "a1", sample: "ransomware" }, lab).ok).toBe(false);
    expect(parseAction({ action: "behavior", device: "a1", sample: "eicar" }, lab).ok).toBe(false);
  });

  it("summarises the securityctl answer without inventing values", () => {
    // Formele reale din `securityctl lab behavior` (crates/securityctl/src/behavior.rs).
    const step = (from: string) => ({ from, to: `${from}.locked`, bytes: 1044 });
    const completed = {
      agent: "a1",
      sample: "ransomware",
      mitre: "T1486",
      expected: "malicious",
      pid: 4242,
      process: "cybertecka-lab-sample",
      cwd: "/lab/.demo/agents/a1",
      exit: 0,
      signal: null,
      killed_by_agent: false,
      duration_ms: 3700,
      result: {
        endpoint: "a1",
        encrypted: [step("README.txt"), step("config/app.conf"), step("data/records.csv")],
        skipped: [],
        note: "README_DECRYPT.txt",
        key: "random AES-256 key, never stored",
      },
    };
    expect(behaviorMessage(completed)).toBe(
      "ransomware sample ran as process 4242 (cybertecka-lab-sample): 3 files encrypted, README_DECRYPT.txt written; exit 0. The agent judges the burst.",
    );
    // Oprita de agent: securityctl nu are `result` de la copil, numai progresul pana la SIGKILL.
    const killed = {
      ...completed,
      exit: null,
      signal: 9,
      killed_by_agent: true,
      duration_ms: 2600,
      result: {
        progress: [{ encrypted: step("README.txt") }, { encrypted: step("config/app.conf") }],
        stopped: "killed with SIGKILL after 2 steps",
      },
    };
    expect(behaviorMessage(killed)).toBe(
      "ransomware sample ran as process 4242 (cybertecka-lab-sample): killed by the agent (SIGKILL) after 2 files encrypted, before the ransom note. The agent judges the burst.",
    );
    expect(behaviorMessage({ ...killed, result: { progress: [], stopped: "killed with SIGKILL after 0 steps" } })).toContain("after 0 files encrypted");
    expect(behaviorMessage({ sample: "doc_macro", pid: 77, process: "cybertecka-lab-sample", exit: 0, killed_by_agent: false, result: null })).toBe(
      "doc_macro sample ran as process 77 (cybertecka-lab-sample); exit 0. The agent judges what the process does.",
    );
    expect(
      behaviorMessage({
        sample: "c2_beacon",
        pid: 90,
        process: "cybertecka-lab-sample",
        exit: 0,
        result: { beacon: { destination: "127.0.0.66:47444", outcome: "killed with SIGKILL after 1.1 s" } },
      }),
    ).toBe("c2_beacon sample ran as process 90 (cybertecka-lab-sample): beacon to 127.0.0.66:47444 (loopback, inert) killed with SIGKILL after 1.1 s. The agent judges the connections.");
    expect(behaviorMessage({ sample: "beaconing", pid: 91, exit: 0, result: { beacon: null } })).toBe(
      "beaconing sample ran as process 91 (lab sample); exit 0. The agent judges what the process does.",
    );
    expect(behaviorMessage({ sample: "ransomware" })).toBeUndefined();
    expect(behaviorMessage(undefined)).toBeUndefined();
  });
});

describe("parseAction: closed list, lab targets only", () => {
  it("accepts device actions for enrolled lab agents", () => {
    expect(parseAction({ action: "rekey", device: "a1" }, lab)).toEqual({ ok: true, value: { action: "rekey", device: "a1" } });
    expect(parseAction({ action: "usb", device: "a2", fixture: "unknown" }, lab)).toEqual({
      ok: true,
      value: { action: "usb", device: "a2", fixture: "unknown" },
    });
    expect(parseAction({ action: "url", device: "a1", url: "https://login-demo.invalid/" }, lab).ok).toBe(true);
    expect(parseAction({ action: "stop_node", node: "node-a" }, lab)).toEqual({ ok: true, value: { action: "stop_node", node: "node-a" } });
  });

  it("refuses unknown actions, including shell-like ones", () => {
    for (const action of ["exec", "shell", "revoke", "approve_baseline", "", null, 7, "rekey; rm -rf /"])
      expect(parseAction({ action, device: "a1" }, lab).ok).toBe(false);
  });

  it("refuses targets outside lab.json and path-like targets", () => {
    for (const device of ["a9", "../a1", "/etc/passwd", "a1 --lab /tmp/x", "", null, ["a1"]])
      expect(parseAction({ action: "tamper", device }, lab)).toEqual({ ok: false, error: "unknown device" });
    expect(parseAction({ action: "stop_node", node: "node-z" }, lab)).toEqual({ ok: false, error: "unknown node" });
    expect(parseAction({ action: "stop_node", node: "a1" }, lab).ok).toBe(false);
  });

  it("refuses extra or misplaced fields (no path, no command, no arguments)", () => {
    expect(parseAction({ action: "tamper", device: "a1", path: "/etc/hosts" }, lab)).toEqual({ ok: false, error: "unknown field 'path'" });
    expect(parseAction({ action: "access", device: "a1", args: ["--lab", "x"] }, lab).ok).toBe(false);
    expect(parseAction({ action: "tamper", device: "a1", url: "x" }, lab).ok).toBe(false);
    expect(parseAction({ action: "rekey", device: "a1", node: "node-a" }, lab).ok).toBe(false);
    expect(parseAction({ action: "stop_node", node: "node-a", device: "a1" }, lab).ok).toBe(false);
  });

  it("validates USB fixtures and URL size and characters", () => {
    expect(parseAction({ action: "usb", device: "a1", fixture: "evil" }, lab).ok).toBe(false);
    expect(parseAction({ action: "usb", device: "a1" }, lab).ok).toBe(false);
    expect(parseAction({ action: "url", device: "a1", url: "" }, lab).ok).toBe(false);
    expect(parseAction({ action: "url", device: "a1", url: "x".repeat(2049) }, lab).ok).toBe(false);
    expect(parseAction({ action: "url", device: "a1", url: "https://a.example/\n--flag" }, lab).ok).toBe(false);
    expect(parseAction({ action: "url", device: "a1", url: 42 }, lab).ok).toBe(false);
    // Un URL malformat este o intrare valida: agentul il clasifica `malformed`.
    expect(parseAction({ action: "url", device: "a1", url: "not a url" }, lab).ok).toBe(true);
  });

  it("accepts connect and disconnect for lab agents only", () => {
    expect(parseAction({ action: "connect", device: "a1" }, lab)).toEqual({ ok: true, value: { action: "connect", device: "a1" } });
    expect(parseAction({ action: "disconnect", device: "a2" }, lab)).toEqual({ ok: true, value: { action: "disconnect", device: "a2" } });
    expect(parseAction({ action: "connect", device: "a9" }, lab)).toEqual({ ok: false, error: "unknown device" });
    expect(parseAction({ action: "connect", device: "a1", node: "node-a" }, lab).ok).toBe(false);
  });

  it("accepts disconnect_all only without any target or field", () => {
    expect(parseAction({ action: "disconnect_all" }, lab)).toEqual({ ok: true, value: { action: "disconnect_all" } });
    expect(parseAction({ action: "disconnect_all", device: "a1" }, lab).ok).toBe(false);
    expect(parseAction({ action: "disconnect_all", node: "node-a" }, lab).ok).toBe(false);
    expect(parseAction({ action: "connect_all" }, lab).ok).toBe(false);
  });

  it("accepts inject_file only with a known sample", () => {
    expect(parseAction({ action: "inject_file", device: "a1", sample: "eicar" }, lab)).toEqual({
      ok: true,
      value: { action: "inject_file", device: "a1", sample: "eicar" },
    });
    for (const sample of ["", "evil", "../etc/passwd", "eicar; rm -rf /", null, 3, ["eicar"]])
      expect(parseAction({ action: "inject_file", device: "a1", sample }, lab).ok).toBe(false);
    expect(parseAction({ action: "inject_file", device: "a1" }, lab).ok).toBe(false);
    expect(parseAction({ action: "inject_file", device: "a9", sample: "report" }, lab).ok).toBe(false);
    expect(parseAction({ action: "inject_file", device: "a1", sample: "report", url: "x" }, lab).ok).toBe(false);
    expect(parseAction({ action: "tamper", device: "a1", sample: "report" }, lab).ok).toBe(false);
  });

  it("accepts USB insert and eject only with a known stick", () => {
    expect(parseAction({ action: "usb_insert", device: "a1", stick: "badusb" }, lab)).toEqual({
      ok: true,
      value: { action: "usb_insert", device: "a1", stick: "badusb" },
    });
    expect(parseAction({ action: "usb_eject", device: "a2", stick: "infected_stick" }, lab).ok).toBe(true);
    for (const stick of ["", "evil", "../media", null, 1])
      expect(parseAction({ action: "usb_insert", device: "a1", stick }, lab).ok).toBe(false);
    expect(parseAction({ action: "usb_insert", device: "a1" }, lab).ok).toBe(false);
    expect(parseAction({ action: "usb_insert", device: "a1", stick: "badusb", sample: "eicar" }, lab).ok).toBe(false);
    expect(parseAction({ action: "repair", device: "a1" }, lab)).toEqual({ ok: true, value: { action: "repair", device: "a1" } });
    expect(parseAction({ action: "repair", device: "a1", stick: "badusb" }, lab).ok).toBe(false);
  });

  it("accepts known-device reconnects only with a fixed content variant", () => {
    expect(parseAction({ action: "usb_insert", device: "a1", stick: "company_stick", content: "changed" }, lab)).toEqual({
      ok: true,
      value: { action: "usb_insert", device: "a1", stick: "company_stick", content: "changed" },
    });
    expect(parseAction({ action: "usb_insert", device: "a1", stick: "partner_stick" }, lab).ok).toBe(true);
    for (const content of ["", "evil", "../x", null, 1, ["same"]])
      expect(parseAction({ action: "usb_insert", device: "a1", stick: "company_stick", content }, lab).ok).toBe(false);
    // `content` exista numai pentru o reconectare.
    expect(parseAction({ action: "usb_eject", device: "a1", stick: "company_stick", content: "same" }, lab).ok).toBe(false);
    expect(parseAction({ action: "usb_trust", device: "a1", stick: "company_stick", content: "same" }, lab).ok).toBe(false);
    expect(parseAction({ action: "tamper", device: "a1", content: "same" }, lab).ok).toBe(false);
    expect(parseAction({ action: "stop_node", node: "node-a", content: "same" }, lab).ok).toBe(false);
  });

  it("accepts USB trust with a known stick and USB unlock without any extra field", () => {
    expect(parseAction({ action: "usb_trust", device: "a1", stick: "unknown_stick" }, lab)).toEqual({
      ok: true,
      value: { action: "usb_trust", device: "a1", stick: "unknown_stick" },
    });
    expect(parseAction({ action: "usb_trust", device: "a1" }, lab).ok).toBe(false);
    expect(parseAction({ action: "usb_trust", device: "a1", stick: "media/x" }, lab).ok).toBe(false);
    expect(parseAction({ action: "usb_trust", device: "a9", stick: "unknown_stick" }, lab).ok).toBe(false);
    expect(parseAction({ action: "usb_unlock", device: "a2" }, lab)).toEqual({ ok: true, value: { action: "usb_unlock", device: "a2" } });
    expect(parseAction({ action: "usb_unlock", device: "a2", stick: "badusb" }, lab).ok).toBe(false);
    expect(parseAction({ action: "usb_unlock", device: "a2", node: "node-a" }, lab).ok).toBe(false);
  });

  it("describes the USB outcome in one sentence", () => {
    const r = (result: Record<string, unknown>) => ({ label: "Infected stick", result });
    expect(usbMessage("a2", r({ verdict: "malicious", outcome: "ejected" }))).toMatch(/ejected automatically and USB blocked on a2/);
    expect(usbMessage("a2", r({ verdict: null, outcome: "refused" }))).toMatch(/refused: USB is blocked/);
    expect(usbMessage("a1", { label: "Unknown stick", result: { verdict: "clean", outcome: "attached", known: false } })).toMatch(/new device .* not trusted yet/);
    expect(usbMessage("a1", { label: "Company stick", result: { verdict: "clean", outcome: "attached", known: true, fast_path: true } })).toMatch(
      /known device · same content/,
    );
    expect(usbMessage("a1", undefined)).toBeUndefined();
  });

  it("accepts reset_all only without any target or field", () => {
    expect(parseAction({ action: "reset_all" }, lab)).toEqual({ ok: true, value: { action: "reset_all" } });
    expect(parseAction({ action: "reset_all", device: "a1" }, lab).ok).toBe(false);
    expect(parseAction({ action: "reset_all", node: "node-a" }, lab).ok).toBe(false);
    expect(parseAction({ action: "reset_all", fixture: "clean" }, lab).ok).toBe(false);
  });

  it("refuses non-object bodies", () => {
    for (const body of [null, "rekey", 3, ["rekey"], undefined]) expect(parseAction(body, lab).ok).toBe(false);
  });
});

describe("bridge request guards", () => {
  it("accepts same-origin loopback requests only", () => {
    expect(sameOrigin({ host: "127.0.0.1:5173" })).toBe(true);
    expect(sameOrigin({ host: "localhost:5173", "sec-fetch-site": "same-origin", origin: "http://localhost:5173" })).toBe(true);
    expect(sameOrigin({ host: "127.0.0.1:5173", "sec-fetch-site": "cross-site" })).toBe(false);
    expect(sameOrigin({ host: "127.0.0.1:5173", "sec-fetch-site": "same-site" })).toBe(false);
    expect(sameOrigin({ host: "127.0.0.1:5173", origin: "http://evil.example" })).toBe(false);
    // DNS rebinding: numele de gazda nu este local.
    expect(sameOrigin({ host: "evil.example:5173" })).toBe(false);
    expect(sameOrigin({ host: "127.0.0.1.evil.example" })).toBe(false);
    expect(sameOrigin({})).toBe(false);
  });

  it("compares the session token exactly", () => {
    expect(tokenMatches("abc123", "abc123")).toBe(true);
    expect(tokenMatches("abc123", "abc124")).toBe(false);
    expect(tokenMatches("abc123", "abc12")).toBe(false);
    expect(tokenMatches("abc123", undefined)).toBe(false);
    expect(tokenMatches("abc123", ["abc123"])).toBe(false);
  });
});

describe("repair: a stopped agent is restarted first", () => {
  /** Agentul raspunde dupa `downFor` sonde; jurnalul pastreaza ordinea apelurilor. */
  function fakeIo(opts: { downFor: number; restartOk?: boolean; repairOk?: boolean }) {
    const log: string[] = [];
    let probes = 0;
    const io: RepairIo = {
      agentUp: async () => {
        log.push("probe");
        return probes++ >= opts.downFor;
      },
      restartAgent: async () => {
        log.push("restart");
        return { ok: opts.restartOk ?? true, message: opts.restartOk === false ? "unknown agent" : "started agent-a2" };
      },
      repair: async () => {
        log.push("repair");
        return opts.repairOk === false ? { ok: false, message: "reintegration refused: 1 unresolved incident(s)" } : { ok: true, message: "done", data: { steps: [] } };
      },
      sleep: async () => {},
    };
    return { io, log };
  }

  it("runs securityctl lab repair directly when the agent answers", async () => {
    const { io, log } = fakeIo({ downFor: 0 });
    expect(await repairDevice(io)).toEqual({ ok: true, message: "done", data: { steps: [] } });
    expect(log).toEqual(["probe", "repair"]);
  });

  it("restarts a stopped agent, waits for its socket, then repairs", async () => {
    const { io, log } = fakeIo({ downFor: 3 });
    const r = await repairDevice(io);
    expect(log).toEqual(["probe", "restart", "probe", "probe", "probe", "repair"]);
    expect(r.ok).toBe(true);
    expect(r.message).toMatch(/^agent was not running and was restarted first; done$/);
    expect(r.data).toEqual({ steps: [] });
  });

  it("keeps the node's refusal after a restart", async () => {
    const { io } = fakeIo({ downFor: 1, repairOk: false });
    const r = await repairDevice(io);
    expect(r.ok).toBe(false);
    expect(r.message).toMatch(/reintegration refused: 1 unresolved incident\(s\)$/);
  });

  it("stops when the restart fails or the agent never answers", async () => {
    const failed = fakeIo({ downFor: 1, restartOk: false });
    expect(await repairDevice(failed.io)).toEqual({ ok: false, message: "agent restart failed: unknown agent" });
    expect(failed.log).toEqual(["probe", "restart"]);

    const silent = fakeIo({ downFor: Infinity });
    const r = await repairDevice(silent.io, 2_000);
    expect(r.ok).toBe(false);
    expect(r.message).toMatch(/did not answer/);
    expect(silent.log).not.toContain("repair");
    expect(silent.log.filter((x) => x === "probe")).toHaveLength(1 + 4);
  });
});
