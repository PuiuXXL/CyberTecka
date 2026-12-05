// Arborele Merkle al directorului protejat, recalculat in browser din
// manifestul real al agentului (aceeasi constructie ca `security_common::merkle`)
// si comparat cu baseline-ul aprobat. O frunza schimbata coloreaza tot drumul
// pana la radacina: de aceea compararea a doua radacini ajunge. Un fisier nou,
// in afara baseline-ului, este judecat de analiza lui (politica v2): numai
// fisierele aprobate modificate si fisierele noi semnalate apar ca alerta.

import { useMemo } from "react";
import { Mono } from "@/components/status";
import { diffManifests, pathToRoot, type LeafStatus, type MerkleTree as Tree } from "@/domain/merkle";
import type { FileVerdict, ManifestEntry } from "@/domain/types";
import { h6, MAX_DRAWN, TreeView, useTree, type NodeTone } from "./TreeView";

/** O frunza este alerta daca e un fisier aprobat schimbat sau un fisier nou semnalat de analiza. */
function isAlert(st: LeafStatus, verdict: FileVerdict | undefined): boolean {
  if (st === "same") return false;
  if (st === "added") return verdict === "suspicious" || verdict === "malicious";
  return true;
}

function Drawing({ tree, status, verdicts }: { tree: Tree; status: Map<string, LeafStatus>; verdicts: Map<string, FileVerdict> }) {
  const alerts = tree.leaves.map((l, i) => (isAlert(status.get(l.path) ?? "same", verdicts.get(l.path)) ? i : -1)).filter((i) => i >= 0);
  const hot = pathToRoot(tree, alerts);
  const leafTone = (i: number): NodeTone => {
    const leaf = tree.leaves[i];
    const st = status.get(leaf.path) ?? "same";
    const v = verdicts.get(leaf.path);
    if (!isAlert(st, v)) return st === "same" ? "normal" : "new";
    return st === "added" && v === "suspicious" ? "warn" : "alert";
  };
  return (
    <TreeView
      tree={tree}
      tone={(level, i) => (level === 0 ? leafTone(i) : hot[level]?.has(i) ? "alert" : "normal")}
      leafSub={(i) => {
        const leaf = tree.leaves[i];
        const st = status.get(leaf.path) ?? "same";
        const v = verdicts.get(leaf.path);
        return st === "same" ? undefined : st === "added" && v ? `new · ${v}` : st;
      }}
    />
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
