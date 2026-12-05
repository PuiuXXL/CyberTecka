#!/usr/bin/env bash
# PostgreSQL local + CA/certificate demo + migratii + doua noduri + trei agenti
# + serviciul protejat. A doua rulare pastreaza identitatile si datele.
# Succes numai cand migratiile, nodurile, agentii si resursa sunt ready.
source "$(dirname "$0")/lib.sh"

mkdir -p "$DEMO_DIR" "$RUN_DIR" "$LOG_DIR"
chmod 700 "$DEMO_DIR"

start_db

log "building workspace binaries (cargo build --locked)"
(cd "$BACKEND_DIR" && cargo build --locked --workspace --bins --quiet) || die "build failed"

ctl demo init || die "demo init failed"

# Nodurile ruleaza migratiile la pornire (sqlx, cu blocare in DB).
for n in "${NODES[@]}"; do
    start_node "$n"
done

ctl demo enroll-all || die "enrollment failed"

start_proc demo-resource "$BIN/demo-resource" --config config/demo/demo-resource.json
for a in "${AGENTS[@]}"; do
    start_agent "$a"
done

ctl demo wait-ready --timeout 120 || die "lab not ready; see $LOG_DIR"

ctl demo status
log "lab ready. Logs: $LOG_DIR. Next: cargo run --locked -p securityctl -- demo approve-clean-baselines"
