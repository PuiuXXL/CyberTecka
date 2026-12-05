-- Adresa TCP a agentului pentru fiecare conexiune (audit si teste de
-- schimbare a adresei). Identitatea ramane `device_id`, nu adresa.
ALTER TABLE connections ADD COLUMN peer_addr TEXT;
