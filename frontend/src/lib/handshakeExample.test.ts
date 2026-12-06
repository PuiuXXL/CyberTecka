import { describe, expect, it } from "vitest";
import fixtureSource from "../../tests/fixtures/handshake-example.json?raw";
import { HANDSHAKE_EXAMPLE as example } from "../domain/handshakeExample";
import { decryptExample, encryptExample } from "./handshakeExample";

const fixture = JSON.parse(fixtureSource);

describe("concrete AHPQ example", () => {
  it("keeps displayed handshake values consistent with the backend's public test vector", () => {
    expect(example.seedA).toBe(fixture.inputs.seed_A);
    expect(example.seedA).toMatch(/^[a-f0-9]{64}$/);
    expect(example.seedA).not.toBe("00".repeat(32));
    expect(example.sessionId).toBe(fixture.inputs.session_id);
    expect(example.matrixBPrefix).toBe(fixture.lattice.B_prefix);
    expect(example.matrixBBytes).toBe(fixture.lattice.B_bytes);
    expect(example.publicA).toBe(fixture.x25519.P_A);
    expect(example.publicB).toBe(fixture.x25519.P_B);
    expect(example.ciphertextLwePrefix).toBe(fixture.lattice.ct_prefix);
    expect(example.ciphertextLweBytes).toBe(fixture.lattice.ct_bytes);
    expect(example.secretLwe).toBe(fixture.lattice.K_LWE);
    expect(example.secretX25519).toBe(fixture.x25519.X);
    expect(example.keyAgentToNode).toBe(fixture.schedule.K_AB_0);
    expect(example.keyNodeToAgent).toBe(fixture.schedule.K_BA_0);
    expect(example.ivAgentToNode).toBe(fixture.schedule.IV_AB_0);
    expect(example.confirmations).toEqual([fixture.confirm.finished_A, fixture.confirm.finished_B, fixture.confirm.commit_A, fixture.confirm.ack_B]);
  });

  it("reproduces the backend AES-GCM record byte for byte", async () => {
    const record = fixture.records[0];
    const message = new TextDecoder().decode(Uint8Array.from(record.payload.match(/../g), (v: string) => Number.parseInt(v, 16)));
    const encrypted = await encryptExample(message);
    expect(Array.from(encrypted.frame, (v) => v.toString(16).padStart(2, "0")).join("")).toBe(record.frame);
    expect(encrypted.recovered).toBe(message);
  });

  it("encrypts and recovers the visible message, including UTF-8 bytes", async () => {
    for (const message of [example.message, "Salut, nod! Și diacritice."]) {
      const encrypted = await encryptExample(message);
      expect(encrypted.recovered).toBe(message);
      expect(encrypted.tag).toHaveLength(32);
      expect(encrypted.nonce).toHaveLength(24);
      expect(encrypted.ciphertext).toHaveLength((4 + new TextEncoder().encode(message).length) * 2);
    }
  });

  it("rejects a modified header, ciphertext or authentication tag", async () => {
    const encrypted = await encryptExample();
    for (const offset of [13, 71, encrypted.frame.length - 1]) {
      const changed = encrypted.frame.slice();
      changed[offset] ^= 1;
      await expect(decryptExample(changed)).rejects.toMatchObject({ name: "OperationError" });
    }
    expect(await decryptExample(encrypted.frame)).toBe(example.message);
  });
});
