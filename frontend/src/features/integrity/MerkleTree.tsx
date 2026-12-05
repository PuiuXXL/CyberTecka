// Arborele Merkle al directorului protejat, recalculat in browser din
// manifestul real al agentului (aceeasi constructie ca `security_common::merkle`)
// si comparat cu baseline-ul aprobat. O frunza schimbata coloreaza tot drumul
// pana la radacina: de aceea compararea a doua radacini ajunge. Un fisier nou,
// in afara baseline-ului, este judecat de analiza lui (politica v2): numai
// fisierele aprobate modificate si fisierele noi semnalate apar ca alerta.

import { useEffect, useMemo, useState } from "react";
import { Mono } from "@/components/status";
import { TONE } from "@/components/tone";
import { buildTree, diffManifests, pathToRoot, type LeafStatus, type MerkleTree as Tree } from "@/domain/merkle";
import type { FileVerdict, ManifestEntry } from "@/domain/types";
import { bytes } from "@/lib/format";
import { cn } from "@/lib/utils";

const W = 360;
const LEAF_H = 44;
const NODE_H = 22;
const ROW = 50;
const MAX_DRAWN = 6;
const h6 = (h: string) => h.slice(0, 6);
const INK = "rgb(236 233 226 / 0.18)";
const HOT = TONE.quarantined.hex;

function useTree(entries: ManifestEntry[] | undefined): Tree | undefined {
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

/** O frunza este alerta daca e un fisier aprobat schimbat sau un fisier nou semnalat de analiza. */
function isAlert(st: LeafStatus, verdict: FileVerdict | undefined): boolean {
  if (st === "same") return false;
  if (st === "added") return verdict === "suspicious" || verdict === "malicious";
  return true;
}

function Drawing({ tree, status, verdicts }: { tree: Tree; status: Map<string, LeafStatus>; verdicts: Map<string, FileVerdict> }) {
  const depth = tree.levels.length;
  const xs = layout(tree);
  const changed = tree.leaves.map((l, i) => (isAlert(status.get(l.path) ?? "same", verdicts.get(l.path)) ? i : -1)).filter((i) => i >= 0);
  const hot = pathToRoot(tree, changed);
  // Randul 0 = radacina (sus); ultimul rand = frunzele.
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
                const on = hot[d - 1]?.has(c);
                return (
                  <path
                    key={`${d}-${i}-${c}`}
                    d={`M ${x1} ${y1} C ${x1} ${mid}, ${x2} ${mid}, ${x2} ${y2}`}
                    fill="none"
                    stroke={on ? HOT : INK}
                    strokeWidth={on ? 1.5 : 1}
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
        return level.map((hash, i) => (
          <div
            key={`n${d}-${i}`}
            title={hash}
            className={cn(
              "absolute flex -translate-x-1/2 -translate-y-1/2 items-center gap-1 rounded-md border bg-surface px-1.5 font-mono text-[10.5px] whitespace-nowrap transition-colors duration-500",
              hot[d]?.has(i) ? "border-quarantined/70 text-quarantined" : "border-line-strong text-fg-muted",
              root && "px-2 text-[11px]",
            )}
            style={{ left: `${(xs[d][i] / W) * 100}%`, top: y(d), height: NODE_H }}
          >
            {root && <span className="font-sans text-[9.5px] tracking-wide text-fg-subtle uppercase">root</span>}
            {h6(hash)}
          </div>
        ));
      })}

      {tree.leaves.map((leaf, i) => {
        const st = status.get(leaf.path) ?? "same";
        const verdict = verdicts.get(leaf.path);
        const alert = isAlert(st, verdict);
        const warn = alert && st === "added" && verdict === "suspicious";
        return (
          <div
            key={leaf.path}
            title={`${leaf.path} · ${bytes(leaf.size)} · ${leaf.fileHash}`}
            className={cn(
              "absolute -translate-x-1/2 rounded-md border bg-surface px-1.5 py-1 text-center",
              !alert ? (st === "same" ? "border-line-strong" : "border-dashed border-fg/30") : warn ? "border-suspicious/70 bg-suspicious/5" : "border-quarantined/70 bg-quarantined/5",
            )}
            style={{ left: `${(xs[0][i] / W) * 100}%`, top: y(0), width: leafW, height: LEAF_H }}
          >
            <div className={cn("truncate text-[11px] leading-4 font-medium", !alert ? "text-fg" : warn ? "text-suspicious" : "text-quarantined")}>
              {leaf.path.split("/").pop()}
            </div>
            <div className="truncate font-mono text-[10px] leading-4 text-fg-subtle">
              {st === "same" ? h6(leaf.fileHash) : st === "added" && verdict ? `new · ${verdict}` : st}
            </div>
          </div>
        );
      })}
    </div>
  );
}

const NO_VERDICTS = new Map<string, FileVerdict>();

export function MerkleTree({
  observed,
  baseline,
  reportedRoot,
  verdicts = NO_VERDICTS,
}: {
  observed?: { root?: string; entries: ManifestEntry[] };
  baseline?: { version: number; root: string; entries: ManifestEntry[] };
  reportedRoot?: string;
  /** Ultimul verdict al analizei, per cale. */
  verdicts?: Map<string, FileVerdict>;
}) {
  const entries = observed?.entries ?? baseline?.entries;
  const tree = useTree(entries);
  const diff = useMemo(() => (baseline && observed ? diffManifests(baseline.entries, observed.entries) : []), [baseline, observed]);
  const status = useMemo(() => new Map(diff.map((d) => [d.path, d.status])), [diff]);
  const removed = diff.filter((d) => d.status === "removed");

  if (!baseline) return <p className="text-xs text-fg-subtle">No approved baseline yet: nothing to compare against.</p>;
  const root = reportedRoot ?? observed?.root;
  const matches = root !== undefined && root === baseline.root;
  // Radacina difera numai prin fisiere noi analizate fara probleme: nu e o incalcare.
  const onlyNewClean = !matches && diff.length > 0 && diff.every((d) => d.status === "added" && !isAlert("added", verdicts.get(d.path)));
  const recomputed = tree && observed?.root ? tree.root === observed.root : undefined;

  return (
    <div>
      <div className="mb-4 flex items-baseline justify-between gap-3 text-xs">
        <span className={matches ? "text-trusted" : onlyNewClean ? "text-fg-muted" : "text-quarantined"}>
          {root === undefined
            ? "No root reported"
            : matches
              ? "Root equals the approved baseline"
              : onlyNewClean
                ? `${diff.length} new file${diff.length > 1 ? "s" : ""} outside the baseline, analysed clean`
                : "Root differs from the approved baseline"}
        </span>
        <span className="font-mono text-[11px] text-fg-subtle">
          {root ? h6(root) : "—"} {matches ? "=" : "≠"} v{baseline.version} {h6(baseline.root)}
        </span>
      </div>

      {!tree ? (
        <p className="text-xs text-fg-subtle">Computing…</p>
      ) : tree.leaves.length === 0 ? (
        <p className="text-xs text-fg-subtle">The directory is empty.</p>
      ) : tree.leaves.length <= MAX_DRAWN ? (
        <Drawing tree={tree} status={status} verdicts={verdicts} />
      ) : (
        <ul className="space-y-1 text-xs">
          {tree.leaves.map((l) => (
            <li key={l.path} className="flex justify-between gap-3">
              <Mono className={isAlert(status.get(l.path) ?? "same", verdicts.get(l.path)) ? "text-quarantined" : ""}>{l.path}</Mono>
              <Mono>{h6(l.fileHash)}</Mono>
            </li>
          ))}
        </ul>
      )}

      {removed.length > 0 && <p className="mt-3 text-xs text-quarantined">Missing from disk: {removed.map((r) => r.path).join(", ")}</p>}
      {recomputed !== undefined && (
        <p className="mt-3 text-[11px] text-fg-faint">
          Recomputed in this browser from {tree!.leaves.length} files: {recomputed ? "same root as the agent" : "differs from the agent (a scan may be running)"}.
        </p>
      )}
      {!observed && <p className="mt-3 text-[11px] text-fg-faint">The agent did not answer: showing the approved baseline.</p>}
    </div>
  );
}
