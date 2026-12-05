-- Politica v2: fisierele noi sunt judecate de analiza agentului (OWASP, reputatia
-- hash-ului, YARA), nu tratate automat ca modificare neaprobata.
INSERT INTO policies (version, description) VALUES (2,
 'MVP v2: approved+validated baseline -> trusted (no open incident); approved file modified or removed -> incident + quarantined; '
 'new file outside the baseline -> recorded, judged by its analysis: suspicious -> incident + suspicious, malicious -> incident + quarantined; '
 'unknown USB or blocklisted URL -> incident + suspicious; informative events never lower the state; '
 'verified restore stays blocked until administrative reintegration.')
ON CONFLICT (version) DO NOTHING;

ALTER TABLE devices ALTER COLUMN policy_version SET DEFAULT 2;
UPDATE devices SET policy_version = 2 WHERE policy_version < 2;
