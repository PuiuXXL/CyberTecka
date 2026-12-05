// Arborele Merkle al manifestului, recalculat in browser exact ca in
// `security_common::merkle`:
//   frunza  = SHA256(0x00 || len_u32_be(path) || path || size_u64_be || file_hash)
//   parinte = SHA256(0x01 || stanga || dreapta); ultimul nod se dubleaza la nivel impar
//   gol     = SHA256(0x02)
// Intrarile sunt sortate dupa octetii UTF-8 ai caii.

import type { ManifestEntry } from "./types";

export interface MerkleLeaf {
  path: string;
  size: number;
  fileHash: string;
  hash: string;
}

export interface MerkleTree {
  leaves: MerkleLeaf[];
  /** `levels[0]` = frunzele, ultimul nivel = radacina. */
  levels: string[][];
  root: string;
}

const enc = new TextEncoder();

export const toHex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");

export function fromHex(h: string): Uint8Array {
  const out = new Uint8Array(h.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(h.slice(i * 2, i * 2 + 2), 16);
  return out;
}

async function sha256(...parts: Uint8Array[]): Promise<Uint8Array> {
  const total = parts.reduce((n, p) => n + p.length, 0);
  const buf = new Uint8Array(total);
  let o = 0;
  for (const p of parts) {
    buf.set(p, o);
    o += p.length;
  }
  return new Uint8Array(await crypto.subtle.digest("SHA-256", buf));
}

function compareBytes(a: Uint8Array, b: Uint8Array): number {
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i++) if (a[i] !== b[i]) return a[i] - b[i];
  return a.length - b.length;
}

export async function leafHash(e: ManifestEntry): Promise<string> {
  const path = enc.encode(e.path);
  const head = new Uint8Array(5);
  new DataView(head.buffer).setUint32(1, path.length);
  const size = new Uint8Array(8);
  new DataView(size.buffer).setBigUint64(0, BigInt(e.size));
  return toHex(await sha256(head, path, size, fromHex(e.file_hash)));
}

export async function buildTree(entries: ManifestEntry[]): Promise<MerkleTree> {
  const sorted = [...entries].sort((a, b) => compareBytes(enc.encode(a.path), enc.encode(b.path)));
  const leaves: MerkleLeaf[] = [];
  for (const e of sorted) leaves.push({ path: e.path, size: e.size, fileHash: e.file_hash, hash: await leafHash(e) });
  if (leaves.length === 0) {
    const root = toHex(await sha256(new Uint8Array([2])));
    return { leaves, levels: [[root]], root };
  }
  const levels: string[][] = [leaves.map((l) => l.hash)];
  while (levels[levels.length - 1].length > 1) {
    const cur = levels[levels.length - 1];
    const next: string[] = [];
    for (let i = 0; i < cur.length; i += 2) {
      const left = fromHex(cur[i]);
      const right = fromHex(cur[i + 1] ?? cur[i]);
      next.push(toHex(await sha256(new Uint8Array([1]), left, right)));
    }
    levels.push(next);
  }
  return { leaves, levels, root: levels[levels.length - 1][0] };
}

export type LeafStatus = "same" | "modified" | "added" | "removed";

export interface LeafDiff {
  path: string;
  status: LeafStatus;
  baseline?: ManifestEntry;
  observed?: ManifestEntry;
}

/** Compara manifestul observat cu baseline-ul aprobat, cale cu cale. */
export function diffManifests(baseline: ManifestEntry[], observed: ManifestEntry[]): LeafDiff[] {
  const b = new Map(baseline.map((e) => [e.path, e]));
  const o = new Map(observed.map((e) => [e.path, e]));
  const paths = [...new Set([...b.keys(), ...o.keys()])].sort((x, y) => compareBytes(enc.encode(x), enc.encode(y)));
  return paths.map((path) => {
    const be = b.get(path);
    const oe = o.get(path);
    const status: LeafStatus = !be ? "added" : !oe ? "removed" : be.file_hash === oe.file_hash && be.size === oe.size ? "same" : "modified";
    return { path, status, baseline: be, observed: oe };
  });
}

/** Indicii nodurilor, pe fiecare nivel, aflate pe drumul de la frunzele date la radacina. */
export function pathToRoot(tree: MerkleTree, leafIndexes: number[]): Set<number>[] {
  let current = new Set(leafIndexes);
  const out: Set<number>[] = [current];
  for (let level = 1; level < tree.levels.length; level++) {
    current = new Set([...current].map((i) => Math.floor(i / 2)));
    out.push(current);
  }
  return out;
}
