// Partea hardware din fila Integrity: inventarul USB ca arbore Merkle, lockdown-ul
// USB si stick-urile simulate. Doua alegeri la simulare: un dispozitiv cunoscut
// (din stocul de incredere al agentului: configuratia lui plus ce a adaugat un
// administrator pe nod) sau unul nou (fixture-uri fixe). Browserul trimite numai
// identificatori din lista inchisa; `securityctl` verifica un dispozitiv "cunoscut".

import { Ban, Loader2, LockOpen, Plug, Plus, Usb } from "lucide-react";
import { useState, type ReactNode } from "react";
import { Mono } from "@/components/status";
import { Button } from "@/components/ui/button";
import { Segmented } from "@/components/ui/segmented";
import { Tip } from "@/components/ui/tooltip";
import { STICKS, USB_CONTENTS, type ActionRequest, type StickId, type StickInfo, type UsbContent } from "@/domain/scenarios";
import type { DeviceDetail, EndpointDevice, FileVerdict, HardwareDeviceView, UsbLockdownView } from "@/domain/types";
import { clock } from "@/lib/format";
import { actionKey, useConsole } from "@/store/console";
import { ActionButton } from "../inspector/ActionButton";
import { h6, MAX_DRAWN, TreeView, useTree } from "./TreeView";

const VERDICT_TEXT: Record<FileVerdict, string> = { clean: "text-trusted", suspicious: "text-suspicious", malicious: "text-quarantined" };

const LOCKDOWN_TIP =
  "Simulated USB lockdown: the agent keeps it in its local state (it survives a restart) and reports it to the node in every heartbeat. On a real host this is deauthorizing the USB ports (sysfs authorized=0) or a USBGuard block rule. While it lasts, every new device is refused and only identified, never mounted or read. Only the node can lift it, after the malicious USB incident is remediated; Repair problem does it as one of its steps.";

const isStick = (id: string): id is StickId => STICKS.some((s) => s.id === id);

/** Un rand din „Simulate”: eticheta in stanga, butoanele in dreapta. */
export function SampleRow({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="flex items-start gap-3">
      <span className="w-[92px] shrink-0 pt-1.5 text-xs text-fg-subtle">{label}</span>
      <div className="flex flex-wrap gap-2">{children}</div>
    </div>
  );
}

/** Un stick simulat: un click il "conecteaza"; tooltip-ul spune ce contine si ce urmeaza. */
function StickButton({ request, label, about, bad, cli }: { request: ActionRequest; label: string; about: string; bad: boolean; cli: string }) {
  const busy = useConsole((s) => !!s.busy[actionKey(request)]);
  const act = useConsole((s) => s.act);
  return (
    <Tip
      content={
        <span className="block space-y-1">
          <span className="block">{about}</span>
          <span className="block font-mono text-[11px] opacity-70">{cli}</span>
        </span>
      }
    >
      <span className="inline-flex">
        <Button variant={bad ? "danger" : "secondary"} size="sm" disabled={busy} onClick={() => void act(request)}>
          {busy ? <Loader2 className="animate-spin" /> : <Usb />}
          {label}
        </Button>
      </span>
    </Tip>
  );
}

/** Lockdown-ul aplicat de agent; daca numai nodul il are (reimpunere in curs), cel al nodului. */
function lockdownOf(detail: DeviceDetail): (UsbLockdownView & { agent: boolean }) | undefined {
  const agent = detail.hardware?.lockdown;
  if (agent) return { ...agent, agent: true };
  const node = detail.usbLockdown;
  return node ? { since: node.since, eventId: node.eventId, device: "a malicious device", reason: "", agent: false } : undefined;
}

/**
 * Randurile „Simulate” pentru hardware: un dispozitiv cunoscut (reconectat cu
 * continutul ales) sau unul nou, niciodata vazut ca de incredere.
 */
export function HardwareSimulate({ device, detail }: { device: EndpointDevice; detail: DeviceDetail }) {
  const [content, setContent] = useState<UsbContent>("same");
  const attached = new Set(detail.hardware?.devices.map((d) => d.id) ?? []);
  const known = (detail.hardware?.known ?? []).filter((k) => isStick(k.stick) && !attached.has(k.stick));
  const knownIds = new Set(detail.hardware?.known?.map((k) => k.stick) ?? []);
  const fresh = STICKS.filter((x) => !knownIds.has(x.id) && !attached.has(x.id));
  const variant = USB_CONTENTS.find((c) => c.value === content)!;
  const blocked = !!lockdownOf(detail);
  const note = blocked ? " USB is blocked on this endpoint: the agent will only identify the device and refuse it." : "";
  return (
    <>
      <SampleRow label="Known device">
        {known.length === 0 ? (
          <span className="pt-1.5 text-xs text-fg-faint">{detail.hardware ? "None available: known devices are attached or not reported." : "Not reported: the agent does not answer."}</span>
        ) : (
          known.map((k) => (
            <StickButton
              key={k.stick}
              request={{ action: "usb_insert", device: device.name, stick: k.stick as StickId, content }}
              label={k.label}
              bad={content === "infected"}
              about={`${k.vendorId}:${k.productId} · serial ${k.serial} · trusted by ${k.approvedBy}${k.approvedAt ? ` at ${clock(k.approvedAt)}` : ""}. ${variant.about}${note}`}
              cli={`securityctl lab usb-reconnect --agent ${device.name} --stick ${k.stick} --content ${content}`}
            />
          ))
        )}
      </SampleRow>
      {known.length > 0 && (
        <SampleRow label="Its content">
          <Segmented
            size="sm"
            value={content}
            onChange={setContent}
            options={USB_CONTENTS.map((c) => ({
              value: c.value,
              label: (
                <Tip content={c.about}>
                  <span>{c.label}</span>
                </Tip>
              ),
            }))}
          />
        </SampleRow>
      )}
      <SampleRow label="New device">
        {fresh.map((x: StickInfo) => (
          <StickButton
            key={x.id}
            request={{ action: "usb_insert", device: device.name, stick: x.id }}
            label={x.label}
            bad={x.expected === "malicious"}
            about={`${x.about}${note}`}
            cli={`securityctl lab usb-insert --agent ${device.name} --stick ${x.id}`}
          />
        ))}
      </SampleRow>
    </>
  );
}

/** „USB blocked”: lockdown-ul in vigoare, cu ridicarea ceruta nodului. */
function Lockdown({ device, detail, lock }: { device: EndpointDevice; detail: DeviceDetail; lock: UsbLockdownView & { agent: boolean } }) {
  const open = detail.incidents.some((i) => i.kind === "usb_malicious" && !i.resolvedAt);
  const tryStick = STICKS.find((s) => s.expected === "clean" && !detail.hardware?.devices.some((d) => d.id === s.id));
  return (
    <div className="mb-3 rounded-md border border-quarantined/40 bg-quarantined/5 px-3 py-2.5 text-xs">
      <div className="flex items-center justify-between gap-2">
        <Tip content={LOCKDOWN_TIP}>
          <span className="inline-flex cursor-help items-center gap-1.5 font-semibold text-quarantined">
            <Ban className="size-3.5" /> USB blocked
            <span className="font-normal text-fg-subtle">· since {clock(lock.since)}</span>
          </span>
        </Tip>
        <span className="flex gap-1.5">
          {tryStick && (
            <StickButton
              request={{ action: "usb_insert", device: device.name, stick: tryStick.id }}
              label="Try a stick"
              bad={false}
              about={`Plugs in the ${tryStick.label}: while USB is blocked the agent only reads what it declares about itself, refuses it and reports the refusal to the node.`}
              cli={`securityctl lab usb-insert --agent ${device.name} --stick ${tryStick.id}`}
            />
          )}
          <ActionButton
            request={{ action: "usb_unlock", device: device.name }}
            icon={<LockOpen />}
            variant="outline"
            disabledReason={open ? "The node lifts the USB lockdown only after the malicious USB incident is remediated. Repair problem does it as one of its steps." : undefined}
          >
            Unblock USB
          </ActionButton>
        </span>
      </div>
      <p className="mt-1.5 leading-relaxed text-fg-muted">
        {lock.agent ? (
          <>
            {lock.device} was malicious and was ejected automatically{lock.reason ? <> ({lock.reason})</> : null}. New devices are refused and only identified.
          </>
        ) : (
          "Recorded by the node; the agent does not report it yet. The node sends it again."
        )}
        {detail.usbLockdown?.unlockPending && " Lift requested: waiting for the agent."}
      </p>
    </div>
  );
}

/** Starea unui dispozitiv conectat, pe scurt. */
function status(d: HardwareDeviceView): ReactNode {
  if (d.known) return <span className="text-fg-subtle"> · known</span>;
  if (d.verdict === "clean") return <span className="text-fg-subtle"> · new · clean · not trusted yet</span>;
  return <span className={VERDICT_TEXT[d.verdict]}> · new · {d.verdict}</span>;
}

/** Inventarul hardware: fiecare dispozitiv conectat este o frunza; radacina se schimba la orice conectare sau scoatere. */
export function HardwareInventory({ device, detail }: { device: EndpointDevice; detail: DeviceDetail }) {
  const hw = detail.hardware;
  const tree = useTree(hw?.entries);
  const lock = lockdownOf(detail);
  if (!hw)
    return (
      <section className="border-t border-line px-5 py-4">
        <h3 className="label-caps mb-3">Hardware inventory · Merkle tree</h3>
        {lock && <Lockdown device={device} detail={detail} lock={lock} />}
        <p className="text-xs leading-relaxed text-fg-muted">Hardware inventory is not available. The agent may be offline.</p>
      </section>
    );
  const byLeaf = new Map(hw.devices.map((d) => [d.leafPath, d]));
  return (
    <section className="border-t border-line px-5 pt-4 pb-5">
      <h3 className="label-caps mb-3">Hardware inventory · Merkle tree</h3>
      {lock && <Lockdown device={device} detail={detail} lock={lock} />}
      {hw.devices.length === 0 ? (
        <p className="text-xs text-fg-subtle">
          No removable media attached · empty tree, root <Mono className="text-[11px]">{h6(hw.root)}</Mono>
        </p>
      ) : (
        <>
          {tree && tree.leaves.length <= MAX_DRAWN && (
            <TreeView
              tree={tree}
              tone={(level, i) => {
                if (level > 0) return "normal";
                const d = byLeaf.get(tree.leaves[i].path);
                return d?.verdict === "malicious" ? "alert" : d?.verdict === "suspicious" ? "warn" : d && !d.known ? "new" : "normal";
              }}
              leafTitle={(i) => byLeaf.get(tree.leaves[i].path)?.label}
              leafSub={(i) => {
                const d = byLeaf.get(tree.leaves[i].path);
                return d ? `${d.vendorId}:${d.productId} · ${d.known ? "known" : d.verdict === "clean" ? "new" : d.verdict}` : undefined;
              }}
            />
          )}
          <p className="mt-2 text-[11px] text-fg-faint">
            Inventory root {h6(hw.root)} · {hw.devices.length} device{hw.devices.length > 1 ? "s" : ""}
          </p>
          <ul className="mt-3 space-y-1.5">
            {hw.devices.map((d) => (
              <li key={d.id} className="flex items-center justify-between gap-2 text-xs">
                <Tip content={`${d.manufacturer} · ${d.product}${d.serial ? ` · serial ${d.serial}` : ""} · ${d.files} files · interfaces ${d.interfaces.join(" ")} · content root ${h6(d.contentRoot)}`}>
                  <span className="min-w-0 cursor-help">
                    <span className={VERDICT_TEXT[d.verdict]}>●</span> {d.label} <Mono className="text-[11px] text-fg-muted">{`${d.vendorId}:${d.productId}`}</Mono>
                    {status(d)}
                  </span>
                </Tip>
                <span className="flex shrink-0 gap-1.5">
                  {!d.known && d.verdict === "clean" && isStick(d.id) && (
                    <ActionButton request={{ action: "usb_trust", device: device.name, stick: d.id }} icon={<Plus />} variant="outline">
                      Add device
                    </ActionButton>
                  )}
                  <ActionButton request={{ action: "usb_eject", device: device.name, stick: d.id as StickId }} icon={<Plug />} variant="outline">
                    Eject
                  </ActionButton>
                </span>
              </li>
            ))}
          </ul>
        </>
      )}
    </section>
  );
}
