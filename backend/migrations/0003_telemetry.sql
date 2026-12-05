-- Telemetrie structurata, numai-citire, pentru consola de prezentare.
-- Contine doar metadate publice ale operatiilor reale (antete de control
-- AHPQ, evenimente de securitate primite, decizii de acces). Niciodata
-- chei, secrete de trafic, MAC-uri sau continut de fisiere.
CREATE TABLE telemetry (
    id            BIGSERIAL PRIMARY KEY,
    at            TIMESTAMPTZ NOT NULL DEFAULT now(),
    node          TEXT NOT NULL,
    device_id     UUID,
    connection_id UUID,
    kind          TEXT NOT NULL,
    detail        JSONB NOT NULL DEFAULT '{}'
);
CREATE INDEX telemetry_device ON telemetry (device_id, id);

-- Metadate publice ale conexiunii curente. Generatiile ratchet-ului sunt
-- separate pe directii si distincte de generatia lease-ului si de epoca AHPQ.
ALTER TABLE connections
    ADD COLUMN ahpq_session      TEXT,
    ADD COLUMN tls_suite         TEXT,
    ADD COLUMN tls_group         TEXT,
    ADD COLUMN gen_agent_to_node BIGINT,
    ADD COLUMN gen_node_to_agent BIGINT;
