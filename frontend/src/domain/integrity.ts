import type { LeafStatus, MerkleTree } from "./merkle";
import type { DeviceDetail, EndpointDevice, FileVerdict, IncidentView } from "./types";

export type IntegrityTone = "normal" | "new" | "warn" | "alert";

export function fileTone(status: LeafStatus, verdict?: FileVerdict): IntegrityTone {
  if (status === "same") return "normal";
  if (status !== "added" || verdict === "malicious") return "alert";
  if (verdict === "suspicious") return "warn";
  return "new";
}

/** Parents inherit the highest severity of their children, up to the root. */
export function integrityTones(tree: MerkleTree, statuses: Map<string, LeafStatus>, verdicts: Map<string, FileVerdict>): IntegrityTone[][] {
  const tones: IntegrityTone[][] = [tree.leaves.map((leaf) => fileTone(statuses.get(leaf.path) ?? "same", verdicts.get(leaf.path)))];
  for (let level = 1; level < tree.levels.length; level++) {
    tones.push(tree.levels[level].map((_, i) => {
      const children = tones[level - 1].slice(2 * i, 2 * i + 2);
      return children.includes("alert") ? "alert" : children.includes("warn") ? "warn" : "normal";
    }));
  }
  return tones;
}

/** Quarantined/recovering require restore; suspicious needs it only for an actual directory difference. */
export function needsBaselineRestore(device: EndpointDevice, detail: DeviceDetail, incident: IncidentView): boolean {
  if (device.state === "quarantined" || device.state === "recovering") return true;
  const fileIncident =
    ["unapproved_change", "unsafe_entry", "malware_detected", "suspicious_file", "usb_malicious"].includes(incident.kind) || incident.kind.startsWith("behavior_");
  const root = detail.observed?.root ?? device.observedRoot;
  const baseline = detail.baseline?.root ?? device.baseline?.root;
  return fileIncident && root !== undefined && baseline !== undefined && root !== baseline;
}

export function baselineVerified(device: EndpointDevice, detail: DeviceDetail): boolean {
  const root = detail.observed?.root ?? device.observedRoot;
  const baseline = detail.baseline?.root ?? device.baseline?.root;
  return root !== undefined && root === baseline && detail.reintegrationBlockers !== undefined
    && !detail.reintegrationBlockers.some((b) => b.includes("verification scan") || b.includes("observed root") || b.includes("no approved baseline"));
}
