// Desenul unui arbore Merkle: frunzele jos, radacina sus, fiecare nod cu
// primele caractere ale hash-ului. Cine il foloseste decide tonul fiecarui
// nod (arborele directorului fata de baseline, redarea unei scanari).

import { useEffect, useState } from "react";
import { TONE } from "@/components/tone";
import { buildTree, type MerkleTree as Tree } from "@/domain/merkle";
import type { ManifestEntry } from "@/domain/types";
import { bytes } from "@/lib/format";
import { cn } from "@/lib/utils";

export type NodeTone = "normal" | "accent" | "alert" | "warn" | "new" | "pending";

const W = 360;
const LEAF_H = 44;
const NODE_H = 22;
const ROW = 50;
/** Peste atatea frunze, arborele nu mai incape lizibil in panou. */
export const MAX_DRAWN = 6;
export const h6 = (h: string) => h.slice(0, 6);

const STROKE: Record<NodeTone, string> = {
  normal: "rgb(236 233 226 / 0.18)",
  pending: "rgb(236 233 226 / 0.08)",
  new: "rgb(236 233 226 / 0.45)",
  accent: "rgb(236 233 226 / 0.85)",
  alert: TONE.quarantined.hex,
  warn: TONE.suspicious.hex,
};

const BOX: Record<NodeTone, string> = {
  normal: "border-line-strong text-fg-muted",
  pending: "border-dashed border-line text-fg-faint",
  new: "border-dashed border-fg/40 text-fg",
  accent: "border-fg/70 text-fg",
  alert: "border-quarantined/70 bg-quarantined/5 text-quarantined",
  warn: "border-suspicious/70 bg-suspicious/5 text-suspicious",
};

/** Arborele unui manifest, recalculat in browser (asincron, WebCrypto). */
export function useTree(entries: ManifestEntry[] | undefined): Tree | undefined {
  const [tree, setTree] = useState<Tree>();
  const key = entries?.map((e) => `${e.path}:${e.size}:${e.file_hash}`).join("|");
  useEffect(() => {
    let alive = true;
    if (!entries) setTree(undefined);
    else void buildTree(entries).then((t) => alive && setTree(t));
    return () => {
      alive = false;
    };
    // `key` rezuma continutul intrarilor.
  }, [key]);
  return tree;
}

/** Pozitia orizontala a fiecarui nod: frunzele pe coloane egale, parintii intre copii. */
function layout(tree: Tree): number[][] {
  const n = tree.leaves.length;
  const xs: number[][] = [tree.levels[0].map((_, i) => ((i + 0.5) * W) / n)];
  for (let d = 1; d < tree.levels.length; d++) {
    const below = xs[d - 1];
    xs.push(tree.levels[d].map((_, i) => (below[2 * i + 1] !== undefined ? (below[2 * i] + below[2 * i + 1]) / 2 : below[2 * i])));
  }
  return xs;
}

/**
 * `tone(level, index)`: nivelul 0 sunt frunzele. O muchie ia tonul nodului de
 * jos. Un nod `pending` nu si-a calculat inca hash-ul: apare ca "…".
 */
export function TreeView({
  tree,
  tone,
  leafSub,
  leafTitle,
}: {
  tree: Tree;
  tone: (level: number, index: number) => NodeTone;
  /** Al doilea rand al unei frunze (implicit: primele caractere ale hash-ului). */
  leafSub?: (index: number) => string | undefined;
  /** Numele afisat al unei frunze (implicit: ultima componenta a caii). */
  leafTitle?: (index: number) => string | undefined;
}) {
  const depth = tree.levels.length;
  const xs = layout(tree);
  const y = (d: number) => (depth - 1 - d) * ROW;
  const height = y(0) + LEAF_H;
  const leafW = Math.min(112, W / tree.leaves.length - 6);

  return (
    <div className="relative" style={{ height }}>
      <svg viewBox={`0 0 ${W} ${height}`} className="absolute inset-0 h-full w-full overflow-visible" aria-hidden>
        {tree.levels.slice(1).flatMap((level, k) => {
          const d = k + 1;
          return level.flatMap((_, i) =>
            [2 * i, 2 * i + 1]
              .filter((c) => c < tree.levels[d - 1].length)
              .map((c) => {
                const x1 = xs[d][i];
                const y1 = y(d) + NODE_H / 2;
                const x2 = xs[d - 1][c];
                const y2 = y(d - 1) - (d - 1 === 0 ? 0 : NODE_H / 2);
                const mid = (y1 + y2) / 2;
                const t = tone(d - 1, c);
                const strong = t === "accent" || t === "alert" || t === "warn";
                return (
                  <path
                    key={`${d}-${i}-${c}`}
                    d={`M ${x1} ${y1} C ${x1} ${mid}, ${x2} ${mid}, ${x2} ${y2}`}
                    fill="none"
                    stroke={STROKE[t]}
                    strokeWidth={strong ? 1.5 : 1}
                    strokeDasharray={t === "pending" ? "3 3" : undefined}
                    style={{ transition: "stroke 400ms ease" }}
                  />
                );
              }),
          );
        })}
      </svg>

      {tree.levels.slice(1).flatMap((level, k) => {
        const d = k + 1;
        const root = d === depth - 1;
        return level.map((hash, i) => {
          const t = tone(d, i);
          return (
            <div
              key={`n${d}-${i}`}
              title={t === "pending" ? undefined : hash}
              className={cn(
                "absolute flex -translate-x-1/2 -translate-y-1/2 items-center gap-1 rounded-md border bg-surface px-1.5 font-mono text-[10.5px] whitespace-nowrap transition-colors duration-500",
                BOX[t],
                root && "px-2 text-[11px]",
              )}
              style={{ left: `${(xs[d][i] / W) * 100}%`, top: y(d), height: NODE_H }}
            >
              {root && <span className="font-sans text-[9.5px] tracking-wide text-fg-subtle uppercase">root</span>}
              {t === "pending" ? "……" : h6(hash)}
            </div>
          );
        });
      })}

      {tree.leaves.map((leaf, i) => {
        const t = tone(0, i);
        return (
          <div
            key={leaf.path}
            title={`${leaf.path} · ${bytes(leaf.size)} · ${leaf.fileHash}`}
            className={cn("absolute -translate-x-1/2 rounded-md border bg-surface px-1.5 py-1 text-center transition-colors duration-500", BOX[t])}
            style={{ left: `${(xs[0][i] / W) * 100}%`, top: y(0), width: leafW, height: LEAF_H }}
          >
            <div className={cn("truncate text-[11px] leading-4 font-medium", t === "normal" || t === "pending" ? "text-fg" : "")}>{leafTitle?.(i) ?? leaf.path.split("/").pop()}</div>
            <div className="truncate font-mono text-[10px] leading-4 text-fg-subtle">{leafSub?.(i) ?? h6(leaf.hash)}</div>
          </div>
        );
      })}
    </div>
  );
}
