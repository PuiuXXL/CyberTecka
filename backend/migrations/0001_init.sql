-- Enterprise Security Overlay MVP: schema comuna celor doua Security Nodes.
-- PostgreSQL este sursa de adevar: dispozitive, conexiuni, evenimente,
-- incidente, politici, comenzi, manifesturi, versiuni de backup si audit.
-- Nu exista date de securitate exclusiv in memorie.

CREATE TABLE policies (
    version     INTEGER PRIMARY KEY,
    description TEXT NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

INSERT INTO policies (version, description) VALUES (1,
 'MVP v1: approved+validated baseline -> trusted (no open incident); unapproved change in protected dir -> incident + quarantined; '
 'unknown USB or blocklisted URL -> incident + suspicious; informative events never lower the state; '
 'verified restore stays blocked until administrative reintegration.');

CREATE TABLE devices (
    device_id           UUID PRIMARY KEY,
    name                TEXT NOT NULL UNIQUE,
    enrollment          TEXT NOT NULL DEFAULT 'active' CHECK (enrollment IN ('active', 'revoked')),
    security_state      TEXT NOT NULL DEFAULT 'pending'
                        CHECK (security_state IN ('pending', 'trusted', 'suspicious', 'quarantined', 'recovering')),
    policy_version      INTEGER NOT NULL DEFAULT 1 REFERENCES policies (version),
    last_heartbeat_at   TIMESTAMPTZ,
    observed_root       BYTEA CHECK (observed_root IS NULL OR length(observed_root) = 32),
    verified_root_at    TIMESTAMPTZ,
    restore_verified_at TIMESTAMPTZ,
    queue_depth         BIGINT,
    dropped_events      BIGINT,
    enrolled_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    state_changed_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Allowlist: un certificat valid emis de CA nu inseamna enrollment.
CREATE TABLE device_certificates (
    fingerprint BYTEA PRIMARY KEY CHECK (length(fingerprint) = 32),
    device_id   UUID NOT NULL REFERENCES devices (device_id),
    active      BOOLEAN NOT NULL DEFAULT TRUE,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    revoked_at  TIMESTAMPTZ
);
CREATE UNIQUE INDEX device_certificates_one_active ON device_certificates (device_id) WHERE active;

-- Un singur proprietar activ per dispozitiv; timpul este al bazei de date.
CREATE TABLE device_leases (
    device_id          UUID PRIMARY KEY REFERENCES devices (device_id),
    owner_node         TEXT NOT NULL,
    generation         BIGINT NOT NULL CHECK (generation > 0),
    connection_id      UUID NOT NULL,
    session_started_at TIMESTAMPTZ NOT NULL,
    expires_at         TIMESTAMPTZ NOT NULL
);

CREATE TABLE connections (
    connection_id UUID PRIMARY KEY,
    device_id     UUID NOT NULL REFERENCES devices (device_id),
    node          TEXT NOT NULL,
    generation    BIGINT NOT NULL,
    started_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    ended_at      TIMESTAMPTZ,
    end_reason    TEXT,
    ahpq_epoch    BIGINT NOT NULL DEFAULT 0,
    UNIQUE (device_id, generation)
);

-- Livrare at least once; deduplicare pe (device_id, event_id).
CREATE TABLE events (
    device_id   UUID NOT NULL REFERENCES devices (device_id),
    event_id    UUID NOT NULL,
    kind        TEXT NOT NULL,
    payload     JSONB NOT NULL,
    occurred_at TIMESTAMPTZ NOT NULL,
    received_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    node        TEXT NOT NULL,
    generation  BIGINT NOT NULL,
    PRIMARY KEY (device_id, event_id)
);

CREATE TABLE incidents (
    incident_id UUID PRIMARY KEY,
    device_id   UUID NOT NULL REFERENCES devices (device_id),
    event_id    UUID NOT NULL,
    kind        TEXT NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    resolved_at TIMESTAMPTZ,
    resolved_by TEXT,
    UNIQUE (device_id, event_id),
    FOREIGN KEY (device_id, event_id) REFERENCES events (device_id, event_id)
);

-- Persistate inainte de dispatch; retransmise cu acelasi ID.
CREATE TABLE commands (
    command_id     UUID PRIMARY KEY,
    device_id      UUID NOT NULL REFERENCES devices (device_id),
    action         JSONB NOT NULL,
    status         TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'sent', 'acked', 'failed', 'expired')),
    policy_version INTEGER NOT NULL REFERENCES policies (version),
    generation     BIGINT,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at     TIMESTAMPTZ NOT NULL,
    sent_at        TIMESTAMPTZ,
    completed_at   TIMESTAMPTZ,
    detail         TEXT,
    created_by     TEXT NOT NULL
);
CREATE INDEX commands_open ON commands (device_id, created_at) WHERE status IN ('pending', 'sent');

-- Bloburi de backup adresate prin hash, separate logic de manifeste.
CREATE TABLE blobs (
    file_hash BYTEA PRIMARY KEY CHECK (length(file_hash) = 32),
    size      BIGINT NOT NULL CHECK (size >= 0 AND size <= 10485760),
    content   BYTEA NOT NULL,
    CHECK (length(content) = size)
);

CREATE TABLE snapshots (
    snapshot_id  UUID PRIMARY KEY,
    device_id    UUID NOT NULL REFERENCES devices (device_id),
    command_id   UUID REFERENCES commands (command_id),
    status       TEXT NOT NULL CHECK (status IN ('uploading', 'complete', 'failed')),
    root         BYTEA NOT NULL CHECK (length(root) = 32),
    file_count   INTEGER NOT NULL CHECK (file_count >= 0 AND file_count <= 1000),
    total_size   BIGINT NOT NULL CHECK (total_size >= 0 AND total_size <= 104857600),
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    completed_at TIMESTAMPTZ,
    failure      TEXT
);

CREATE TABLE snapshot_files (
    snapshot_id UUID NOT NULL REFERENCES snapshots (snapshot_id),
    path        TEXT NOT NULL,
    size        BIGINT NOT NULL,
    file_hash   BYTEA NOT NULL REFERENCES blobs (file_hash),
    PRIMARY KEY (snapshot_id, path)
);

-- Staging: transferurile incomplete nu sunt restaurabile.
CREATE TABLE upload_chunks (
    snapshot_id  UUID NOT NULL REFERENCES snapshots (snapshot_id),
    path         TEXT NOT NULL,
    file_size    BIGINT NOT NULL,
    file_hash    BYTEA NOT NULL CHECK (length(file_hash) = 32),
    chunk_offset BIGINT NOT NULL CHECK (chunk_offset >= 0),
    data         BYTEA NOT NULL CHECK (length(data) <= 32768),
    PRIMARY KEY (snapshot_id, path, chunk_offset)
);

-- Baseline-uri versionate, aprobate explicit; nu se actualizeaza automat.
CREATE TABLE baselines (
    device_id   UUID NOT NULL REFERENCES devices (device_id),
    version     INTEGER NOT NULL CHECK (version > 0),
    snapshot_id UUID NOT NULL UNIQUE REFERENCES snapshots (snapshot_id),
    root        BYTEA NOT NULL CHECK (length(root) = 32),
    approved_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    approved_by TEXT NOT NULL,
    PRIMARY KEY (device_id, version)
);

CREATE TABLE audit_log (
    id        BIGSERIAL PRIMARY KEY,
    at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    actor     TEXT NOT NULL,
    device_id UUID,
    action    TEXT NOT NULL,
    detail    JSONB NOT NULL DEFAULT '{}'
);
CREATE INDEX audit_log_device ON audit_log (device_id, at);
