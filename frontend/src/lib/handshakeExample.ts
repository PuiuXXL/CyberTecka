import { HANDSHAKE_EXAMPLE as example } from "@/domain/handshakeExample";

const bytes = (value: string): Uint8Array<ArrayBuffer> => Uint8Array.from(value.match(/../g) ?? [], (v) => Number.parseInt(v, 16));
const hex = (value: Uint8Array) => Array.from(value, (v) => v.toString(16).padStart(2, "0")).join("");
const HEADER_BYTES = 71; // BE32(frame length) + class + 66-byte AHPQ header.

function demoKey() {
  if (!globalThis.crypto?.subtle) throw new Error("Open the console on 127.0.0.1 or HTTPS to run this encryption example.");
  return crypto.subtle.importKey("raw", bytes(example.keyAgentToNode), "AES-GCM", false, ["encrypt", "decrypt"]);
}

export interface EncryptedExample {
  frame: Uint8Array<ArrayBuffer>;
  ciphertext: string;
  tag: string;
  nonce: string;
  recovered: string;
}

// Reproduce one real AHPQ application-record format using PUBLIC test keys.
// The message is an example of raw AHPQ payload, not a security-common envelope.
// Fixed session, epoch 0, A->B, generation 0, sequence 0, no padding.
export async function encryptExample(message: string = example.message): Promise<EncryptedExample> {
  const key = await demoKey();
  const payload = new TextEncoder().encode(message);
  const plain = new Uint8Array(4 + payload.length);
  new DataView(plain.buffer).setUint32(0, payload.length);
  plain.set(payload, 4);

  const aad = new Uint8Array(HEADER_BYTES);
  const fields = new DataView(aad.buffer);
  fields.setUint32(0, 1 + 66 + plain.length + 16);
  aad[4] = 1;
  aad.set(new TextEncoder().encode("AHP2"), 5);
  fields.setUint16(9, 2);
  fields.setUint16(11, 2);
  aad.set(bytes(example.sessionId), 13);
  // Epoch, direction, generation, sequence and record type are all zero.
  fields.setUint32(67, plain.length);
  const iv = bytes(example.ivAgentToNode); // IV XOR sequence=0 gives IV.
  const sealed = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: aad, tagLength: 128 }, key, plain));
  const frame = new Uint8Array(aad.length + sealed.length);
  frame.set(aad);
  frame.set(sealed, aad.length);
  return {
    frame,
    ciphertext: hex(sealed.slice(0, -16)),
    tag: hex(sealed.slice(-16)),
    nonce: example.ivAgentToNode,
    recovered: await decryptExample(frame),
  };
}

export async function decryptExample(frame: Uint8Array<ArrayBuffer>): Promise<string> {
  const key = await demoKey();
  const plaintext = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: bytes(example.ivAgentToNode), additionalData: frame.slice(0, HEADER_BYTES), tagLength: 128 },
    key,
    frame.slice(HEADER_BYTES),
  );
  const length = new DataView(plaintext).getUint32(0);
  if (length !== plaintext.byteLength - 4) throw new Error("The recovered message has an invalid length.");
  return new TextDecoder().decode(new Uint8Array(plaintext, 4));
}
