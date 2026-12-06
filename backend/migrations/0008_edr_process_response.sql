-- EDR-lite, faza 2 (tot politica v5): senzorul de procese al agentului si raspunsul
-- la procese. Regulile noi (`exec_from_writable`, `shell_from_document`,
-- `persistence`) deschid incidente `behavior_<regula>` fara schimbari de politica.
-- Comenzile noi (`kill_process`, `remove_persistence`) folosesc tabelul `commands`
-- existent (actiunea este JSONB), deci nu cer coloane noi.
--
-- Ultimul heartbeat raporteaza cate procese semnalate inca ruleaza si cate
-- artefacte de persistenta nu au fost indepartate; reintegrarea le cere pe zero.
-- `NULL` = agent mai vechi sau inca nimic raportat.
ALTER TABLE devices ADD COLUMN IF NOT EXISTS edr_flagged_processes INTEGER;
ALTER TABLE devices ADD COLUMN IF NOT EXISTS edr_persistence_pending INTEGER;

-- Ordinul de oprire se autorizeaza dupa procesele numite de evenimentele `behavior`.
CREATE INDEX IF NOT EXISTS events_behavior_process_idx ON events (device_id, ((payload->'process'->>'pid')))
    WHERE kind = 'behavior';
