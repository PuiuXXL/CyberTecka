-- EDR-lite, faza 3 (tot politica v5): senzorul de retea al agentului, regulile
-- `c2_connection` (o destinatie din lista de threat intel a laboratorului) si
-- `beaconing` (conexiuni repetate, la interval regulat, catre aceeasi destinatie)
-- si izolarea de retea simulata a gazdei. Regulile noi deschid incidente
-- `behavior_<regula>` fara schimbari de politica.
--
-- Un verdict `malicious` al unei reguli de retea izoleaza gazda: agentul o aplica
-- imediat (fail-closed) si o persista; nodul o inregistreaza aici, o reimpune
-- (`net_isolate`) daca heartbeat-ul spune ca agentul nu o aplica si este singurul
-- care o ridica (`net_release`), numai dupa remedierea incidentului care a
-- declansat-o. Reintegrarea este refuzata cat timp izolarea este inregistrata sau
-- raportata de agent. Simulare: agentul opreste procesele din perimetru care
-- deschid alte conexiuni decat catre noduri; firewall-ul sistemului nu se atinge.
ALTER TABLE devices
    ADD COLUMN IF NOT EXISTS net_isolation_at       TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS net_isolation_event    UUID,
    ADD COLUMN IF NOT EXISTS net_isolation_rule     TEXT,
    ADD COLUMN IF NOT EXISTS net_isolation_reported BOOLEAN;
ALTER TABLE devices
    ADD CONSTRAINT devices_net_isolation_pair CHECK ((net_isolation_at IS NULL) = (net_isolation_event IS NULL));

UPDATE policies SET description = description ||
 ' Phase 3 (same version): a malicious network detection (c2_connection, or beaconing to a threat-intel address) '
 'also isolates the host from the network (simulated by the agent: lab processes may reach only the Security Nodes); '
 'the node records the isolation, reimposes it from heartbeats and is the only one to lift it, after the incident '
 'that engaged it is remediated; connections refused during isolation are recorded without a new incident; '
 'an isolated device is never reintegrated.'
WHERE version = 5 AND description NOT LIKE '%Phase 3%';

-- Conexiunile refuzate in izolare se citesc dupa dispozitiv (detaliul consolei).
CREATE INDEX IF NOT EXISTS events_net_refused_idx ON events (device_id, received_at) WHERE kind = 'net_refused';
