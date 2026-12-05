import { describe, expect, it } from "vitest";
import { parseAction } from "./actions.ts";
import { sameOrigin, tokenMatches } from "./adminBridge.ts";

const lab = {
  agents: [
    { name: "a1", socket: "/x/a1.sock" },
    { name: "a2", socket: "/x/a2.sock" },
  ],
  nodes: [{ name: "node-a", listen: "127.0.0.1:7401", socket: "/x/node-a.sock" }],
};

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
