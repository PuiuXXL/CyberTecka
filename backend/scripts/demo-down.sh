#!/usr/bin/env bash
# Opreste procesele laboratorului (numai cele proprii, dupa PID verificat) si
# containerul PostgreSQL, pastrand datele pentru inspectie.
source "$(dirname "$0")/lib.sh"

for a in "${AGENTS[@]}"; do
    stop_proc "agent-$a"
done
stop_proc demo-resource
for n in "${NODES[@]}"; do
    stop_proc "$n"
done
stop_db
log "lab stopped; data kept in $DEMO_DIR and volume $DB_VOLUME"
