// Modul manual: prezentatorul injecteaza un singur incident inofensiv sau cere
// o singura operatie pe dispozitivul selectat. Toate tintele sunt in laborator.

import { FileDiff, FilePlus2, Globe, KeyRound, Lock, Power, RefreshCw, RotateCcw, Usb, Zap } from "lucide-react";
import { useState } from "react";
import { Note, Section } from "@/components/section";
import { URL_PRESETS } from "@/domain/scenarios";
import type { EndpointDevice } from "@/domain/types";
import { ActionButton, LastResult } from "./ActionButton";

export function ActionsPanel({ device }: { device: EndpointDevice }) {
  const [url, setUrl] = useState<string>(URL_PRESETS[0].url);
  const t = device.name;
  const agentDown = device.agentProcess === "stopped" ? "The agent process is not running." : undefined;
  const noSession = device.session.online ? undefined : "No session: connect this endpoint first (Channel tab).";
  return (
    <>
      <Section title="Inject a harmless incident">
        <div className="flex flex-wrap gap-2">
          <ActionButton request={{ action: "tamper", device: t }} icon={<FileDiff />} variant="danger" />
          <ActionButton request={{ action: "add_file", device: t }} icon={<FilePlus2 />} variant="danger" />
          <ActionButton request={{ action: "usb", device: t, fixture: "unknown" }} icon={<Usb />} variant="danger" disabledReason={agentDown}>
            USB · unknown device
          </ActionButton>
          <ActionButton request={{ action: "usb", device: t, fixture: "allowed" }} icon={<Usb />} disabledReason={agentDown}>
            USB · allowlisted device
          </ActionButton>
        </div>
        <Note className="mt-3">
          File changes touch only this agent's demo directory. USB fixtures are recorded udev events replayed through the agent's normal parsing; the
          agent reports identifiers and does not scan device content.
        </Note>
      </Section>

      <Section title="Submit a URL for checking" className="border-t border-line">
        <div className="flex gap-2">
          <input
            value={url}
            onChange={(e) => setUrl(e.target.value)}
            maxLength={2048}
            spellCheck={false}
            aria-label="URL to check"
            className="h-8 min-w-0 flex-1 rounded-md border border-line-strong bg-surface px-2.5 font-mono text-[13px] text-fg outline-none focus:border-crypto"
          />
          <ActionButton
            request={{ action: "url", device: t, url }}
            icon={<Globe />}
            variant="default"
            disabledReason={agentDown ?? (url.trim() ? undefined : "Enter a URL.")}
          >
            Check
          </ActionButton>
        </div>
        <div className="mt-2 flex flex-wrap gap-1.5">
          {URL_PRESETS.map((p) => (
            <button
              key={p.url}
              type="button"
              onClick={() => setUrl(p.url)}
              className="rounded-full border border-line-strong px-2.5 py-0.5 text-xs font-medium text-fg-muted hover:bg-surface-3"
            >
              {p.label}
            </button>
          ))}
        </div>
        <Note className="mt-3">The agent matches the host against a local list. Nothing is resolved or downloaded, and browser traffic is not intercepted.</Note>
      </Section>

      <Section title="Channel" className="border-t border-line">
        <div className="flex flex-wrap gap-2">
          <ActionButton request={{ action: "rekey", device: t }} icon={<KeyRound />} disabledReason={noSession} />
          <ActionButton request={{ action: "reconnect", device: t }} icon={<RefreshCw />} disabledReason={noSession} />
          <ActionButton request={{ action: "access", device: t }} icon={<Lock />} />
        </div>
      </Section>

      <Section title="Recovery" className="border-t border-line">
        <div className="flex flex-wrap gap-2">
          <ActionButton request={{ action: "snapshot", device: t }} />
          <ActionButton request={{ action: "restore", device: t }} icon={<RotateCcw />} />
          <ActionButton request={{ action: "resolve", device: t }} />
          <ActionButton request={{ action: "reintegrate", device: t }} variant="go" />
        </div>
        <Note className="mt-3">The node checks every request and refuses what is not allowed in the device's current state.</Note>
      </Section>

      <Section title="Fault injection · agent process" className="border-t border-line">
        <div className="flex flex-wrap gap-2">
          <ActionButton request={{ action: "arm_restore_fault", device: t }} icon={<Zap />} variant="danger" />
          <ActionButton request={{ action: "restart_agent", device: t }} icon={<Power />} />
        </div>
        <Note className="mt-3">
          Interrupted restore: arm the crash, tamper with a file, request the restore, watch the agent stop after the first file, then restart it to
          resume from its journal.
        </Note>
        <LastResult target={t} />
      </Section>
    </>
  );
}
