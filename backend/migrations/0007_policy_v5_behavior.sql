-- Politica v5 (EDR-lite, faza 1): detectii comportamentale mapate MITRE ATT&CK.
--
-- Evenimentul generic `behavior` (regula, tehnici, verdict, dovezi, fisiere,
-- proces, raspunsul local al agentului) se stocheaza in `events` ca orice alt
-- eveniment (payload JSONB); incidentul este `behavior_<regula>`. Prima regula:
-- `ransomware`, T1486 (un val de fisiere existente rescrise sau redenumite cu
-- continut criptat, in fereastra agentului). Nu e nevoie de tabele noi.
INSERT INTO policies (version, description) VALUES (5,
 'MVP v5: v4, plus: behavior detection (EDR-lite, MITRE ATT&CK-mapped rules) malicious -> incident behavior_<rule> + quarantined, '
 'suspicious -> incident behavior_<rule> + suspicious; file analyses and integrity changes of files named by an open malicious '
 'behavior incident are recorded under it (one attack, one incident); files named by a behavior detection are never approved '
 'into the baseline automatically.')
ON CONFLICT (version) DO NOTHING;

ALTER TABLE devices ALTER COLUMN policy_version SET DEFAULT 5;
UPDATE devices SET policy_version = 5 WHERE policy_version < 5;

-- Corelarea si garda aprobarii automate cauta evenimentele `behavior` ale unui dispozitiv.
CREATE INDEX IF NOT EXISTS events_behavior_idx ON events (device_id, received_at) WHERE kind = 'behavior';
