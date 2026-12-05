// Inspectorul de integritate: arborele Merkle al directorului protejat,
// recalculat in browser din manifestul real (aceeasi constructie ca in
// `security_common::merkle`), comparat cu baseline-ul aprobat.

import { CheckCircle2, FileDiff, FilePlus2, FileX2, FolderTree, TriangleAlert } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { Note, Section } from "@/components/section";
import { Mono, Source, Unknown } from "@/components/status";
import { buildTree, diffManifests, pathToRoot, type LeafStatus, type MerkleTree } from "@/domain/merkle";
import type { DeviceDetail, EndpointDevice, ManifestEntry } from "@/domain/types";
import { bytes, clock } from "@/lib/format";
import { cn } from "@/lib/utils";
import { ActionButton, LastResult } from "./ActionButton";

const MAX_DRAWN_LEAVES = 8;
const h8 = (h: string) => h.slice(0, 8);

function useTree(entries: ManifestEntry[] | undefined): MerkleTree | undefined {
  const [tree, setTree] = useState<MerkleTree>();
  const key = entries?.map((e) => `${e.path}:${e.size}:${e.file_hash}`).join("|");
  useEffect(() => {
    let alive = true;
    setTree(undefined);
    if (entries) void buildTree(entries).then((t) => alive && setTree(t));
    return () => {
      alive = false;
    };
  }, [key]);
  return tree;
}

const LEAF_STYLE: Record<LeafStatus, string> = {
  same: "border-line-strong bg-surface",
  modified: "border-quarantined bg-quarantined/5",
  added: "border-suspicious bg-suspicious/8",
  removed: "border-quarantined bg-quarantined/5",
};
const LEAF_ICON = { same: CheckCircle2, modified: FileDiff, added: FilePlus2, removed: FileX2 };

function Tree({ tree, status }: { tree: MerkleTree; status: Map<string, LeafStatus> }) {
  const changed = tree.leaves.map((l, i) => (status.get(l.path) && status.get(l.path) !== "same" ? i : -1)).filter((i) => i >= 0);
  const hot = pathToRoot(tree, changed);
  const n = tree.leaves.length;
  // De sus (radacina) in jos (frunze); fiecare nod acopera coloanele frunzelor sale.
  const rows = tree.levels.map((level, depth) => ({ level, depth })).reverse();
  return (
    <div className="grid gap-y-3" style={{ gridTemplateColumns: `repeat(${n}, minmax(0, 1fr))` }}>
      {rows.map(({ level, depth }) =>
        level.map((hash, i) => {
          const span = 2 ** depth;
          const start = i * span;
          const end = Math.min(n, start + span);
          const isHot = hot[depth]?.has(i);
          const isRoot = depth === tree.levels.length - 1;
          if (depth === 0) {
            const leaf = tree.leaves[i];
            const st = status.get(leaf.path) ?? "same";
            const Icon = LEAF_ICON[st];
            return (
              <div key={`0-${i}`} style={{ gridColumn: `${start + 1} / ${end + 1}` }} className="px-1">
                <div className={cn("rounded-lg border-2 px-2 py-1.5 text-center", LEAF_STYLE[st])}>
                  <Icon className={cn("mx-auto size-4", st === "same" ? "text-trusted" : st === "added" ? "text-suspicious" : "text-quarantined")} />
                  <div className="mt-1 truncate font-mono text-[11.5px] font-semibold" title={leaf.path}>
                    {leaf.path.split("/").pop()}
                  </div>
                  <div className="font-mono text-[10.5px] text-fg-subtle">
                    {bytes(leaf.size)} · {h8(leaf.fileHash)}
                  </div>
                  {st !== "same" && <div className="mt-0.5 text-[10.5px] font-bold text-quarantined uppercase">{st}</div>}
                </div>
              </div>
            );
          }
          return (
            <div key={`${depth}-${i}`} style={{ gridColumn: `${start + 1} / ${end + 1}` }} className="relative px-1">
              <div
                className={cn(
                  "mx-auto w-fit rounded-md border-2 px-2.5 py-1 font-mono text-xs font-semibold transition-colors duration-500",
                  isHot ? "border-quarantined bg-quarantined/5 text-quarantined" : "border-line-strong bg-surface text-fg-muted",
                  isRoot && "px-3.5 py-1.5 text-[13px]",
                )}
              >
                {isRoot && <span className="mr-1.5 font-sans text-[10.5px] tracking-wide uppercase">root</span>}
                {h8(hash)}…
              </div>
              {/* Legatura catre nivelul de dedesubt. */}
              <span className={cn("absolute top-full left-1/2 h-3 w-px", isHot ? "bg-quarantined" : "bg-line-strong")} />
            </div>
          );
        }),
      )}
    </div>
  );
}

export function MerkleInspector({ device, detail }: { device: EndpointDevice; detail?: DeviceDetail }) {
  const baseline = detail?.baseline;
  const observed = detail?.observed;
  const shownEntries = observed?.entries ?? baseline?.entries;
  const tree = useTree(shownEntries);
  const baselineTree = useTree(baseline?.entries);
  const diff = useMemo(() => (baseline && observed ? diffManifests(baseline.entries, observed.entries) : []), [baseline, observed]);
  const status = useMemo(() => new Map(diff.map((d) => [d.path, d.status])), [diff]);
  const removed = diff.filter((d) => d.status === "removed");
  const changed = diff.filter((d) => d.status !== "same");

  if (!detail) return <Section title="Integrity"><Note>Loading the manifest…</Note></Section>;
  if (!baseline)
    return (
      <Section title="Integrity">
        <Note>No approved baseline for this device yet, so there is nothing to compare against.</Note>
      </Section>
    );

  const reportedRoot = device.observedRoot;
  const matches = reportedRoot !== undefined && reportedRoot === baseline.root;
  const recomputedOk = tree && observed?.root ? tree.root === observed.root : undefined;

  return (
    <>
      <Section title="Root comparison" aside={<Source kind="observed" />}>
        <div className={cn("rounded-xl border-2 px-3.5 py-3", matches ? "border-trusted/50 bg-trusted/5" : "border-quarantined/60 bg-quarantined/5")}>
          <div className={cn("flex items-center gap-2 text-[15px] font-bold", matches ? "text-trusted" : "text-quarantined")}>
            {matches ? <CheckCircle2 className="size-5" /> : <TriangleAlert className="size-5" />}
            {reportedRoot === undefined
              ? "The agent has not reported a root"
              : matches
                ? "Observed root equals the approved baseline"
                : "Observed root differs from the approved baseline"}
          </div>
          <dl className="mt-2.5 grid grid-cols-[8.5rem_1fr] gap-y-1 text-[13px]">
            <dt className="text-fg-subtle">Approved (v{baseline.version})</dt>
            <dd>
              <Mono className="text-fg">{baseline.root.slice(0, 24)}…</Mono>
            </dd>
            <dt className="text-fg-subtle">Observed by agent</dt>
            <dd>{reportedRoot ? <Mono className={matches ? "text-fg" : "font-bold text-quarantined"}>{reportedRoot.slice(0, 24)}…</Mono> : <Unknown />}</dd>
          </dl>
        </div>
      </Section>

      <Section
        title={observed ? "Merkle tree of the directory now" : "Merkle tree of the approved baseline"}
        aside={<Source kind="observed" />}
        className="border-t border-line"
      >
        {!observed && <Note className="mb-3">The agent did not answer, so its current manifest is unavailable. Showing the approved baseline instead.</Note>}
        {!tree ? (
          <Note>Computing…</Note>
        ) : tree.leaves.length === 0 ? (
          <Note>The directory is empty.</Note>
        ) : tree.leaves.length <= MAX_DRAWN_LEAVES ? (
          <Tree tree={tree} status={status} />
        ) : (
          <ul className="space-y-1 text-[13px]">
            {tree.leaves.map((l) => (
              <li key={l.path} className="flex justify-between gap-3">
                <Mono className={status.get(l.path) && status.get(l.path) !== "same" ? "font-bold text-quarantined" : ""}>{l.path}</Mono>
                <Mono>{h8(l.fileHash)}</Mono>
              </li>
            ))}
          </ul>
        )}
        {removed.length > 0 && (
          <p className="mt-3 text-[13px] font-semibold text-quarantined">
            Missing from disk: {removed.map((r) => r.path).join(", ")}
          </p>
        )}
        {tree && (
          <p className="mt-3 text-xs leading-relaxed text-fg-subtle">
            <FolderTree className="mr-1.5 inline size-3.5" />
            Recomputed in this browser from {tree.leaves.length} file entr{tree.leaves.length === 1 ? "y" : "ies"}:{" "}
            {recomputedOk === undefined ? (
              `root ${h8(tree.root)}…`
            ) : recomputedOk ? (
              <b className="text-trusted">matches the root reported by the agent</b>
            ) : (
              <b className="text-suspicious">differs from the agent's root (a scan may be in progress)</b>
            )}
            {baselineTree && baselineTree.root === baseline.root && " · the baseline manifest also recomputes to the approved root"}
          </p>
        )}
      </Section>

      <Section title="How a change reaches the root" aside={<Source kind="explained" />} className="border-t border-line">
        <Note>
          Each file is a leaf: a hash of its path, size and content hash. Parents hash their two children, up to a single root. Changing one byte
          changes that leaf{changed.length ? " (marked above)" : ""} and every node on the way up, so comparing two roots is enough to detect any change.
        </Note>
      </Section>

      <Section title="Baseline" className="border-t border-line">
        <Note>
          v{baseline.version} · {baseline.entries.length} files · {bytes(baseline.totalSize)} · approved {clock(baseline.approvedAt)} by{" "}
          <Mono>{baseline.approvedBy}</Mono>. Baselines are approved explicitly; they never update on their own.
        </Note>
        <div className="mt-3 flex flex-wrap gap-2">
          <ActionButton request={{ action: "tamper", device: device.name }} icon={<FileDiff />} variant="danger" />
          <ActionButton request={{ action: "add_file", device: device.name }} icon={<FilePlus2 />} variant="danger" />
          <ActionButton request={{ action: "snapshot", device: device.name }} />
        </div>
        <LastResult target={device.name} />
      </Section>
    </>
  );
}
