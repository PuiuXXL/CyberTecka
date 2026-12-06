-- Politica v4: dispozitive USB cunoscute si noi, eject automat si lockdown USB.
--
-- Un stick nou nu mai este suspect prin el insusi: identitatea este informativa,
-- iar verdictul vine din interfete, structura si continut. Un stick nou analizat
-- `clean` poate fi adaugat de administrator in stocul de incredere al endpoint-ului
-- (`usb_trusted`, auditat); agentul primeste lista prin AHPQ. Un stick `malicious`
-- este scos automat de agent, iar endpoint-ul intra in lockdown USB; nodul
-- inregistreaza lockdown-ul si este singurul care il poate ridica, dupa remedierea
-- incidentului USB.
INSERT INTO policies (version, description) VALUES (4,
 'MVP v4: v3, plus: a new USB device is not suspicious by itself (identity is informative); '
 'malicious USB device -> incident + quarantined, ejected by the agent and USB lockdown (further devices refused, only identified); '
 'the lockdown is lifted only by the node, after the USB incident is remediated; '
 'a clean new device may be trusted by an administrator (identity and verified content root, audited, pushed to the agent).')
ON CONFLICT (version) DO NOTHING;

ALTER TABLE devices ALTER COLUMN policy_version SET DEFAULT 4;
UPDATE devices SET policy_version = 4 WHERE policy_version < 4;

ALTER TABLE devices
    ADD COLUMN usb_lockdown_at       TIMESTAMPTZ,
    ADD COLUMN usb_lockdown_event    UUID,
    ADD COLUMN usb_lockdown_reported BOOLEAN,
    ADD CONSTRAINT devices_usb_lockdown_pair CHECK ((usb_lockdown_at IS NULL) = (usb_lockdown_event IS NULL));

-- Stocul de incredere USB al fiecarui endpoint: decizii ale administratorului.
CREATE TABLE usb_trusted (
    device_id    UUID NOT NULL REFERENCES devices (device_id),
    vendor_id    TEXT NOT NULL CHECK (vendor_id ~ '^[0-9a-f]{4}$'),
    product_id   TEXT NOT NULL CHECK (product_id ~ '^[0-9a-f]{4}$'),
    serial       TEXT NOT NULL CHECK (length(serial) BETWEEN 1 AND 64),
    stick        TEXT NOT NULL CHECK (stick ~ '^[a-z0-9_]{1,32}$'),
    label        TEXT NOT NULL,
    content_root BYTEA NOT NULL CHECK (length(content_root) = 32),
    event_id     UUID NOT NULL,
    approved_by  TEXT NOT NULL,
    approved_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (device_id, vendor_id, product_id, serial)
);
