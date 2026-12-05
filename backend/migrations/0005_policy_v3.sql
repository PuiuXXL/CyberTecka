-- Politica v3: un fisier nou analizat `clean` pe un dispozitiv trusted intra
-- automat in baseline, ca versiune noua aprobata de politica, dupa ce nodul
-- primeste snapshot-ul si verifica diferenta. Fisierele aprobate modificate sau
-- sterse nu se aproba niciodata automat.
INSERT INTO policies (version, description) VALUES (3,
 'MVP v3: v2, plus: a snapshot that differs from the approved baseline only by new files analysed clean '
 '(same path and SHA-256 as the agent reported) is approved automatically as a new baseline version by the policy; '
 'approved files modified or removed are never approved automatically.')
ON CONFLICT (version) DO NOTHING;

ALTER TABLE devices ALTER COLUMN policy_version SET DEFAULT 3;
UPDATE devices SET policy_version = 3 WHERE policy_version < 3;
