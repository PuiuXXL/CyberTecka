#!/usr/bin/env bash
# Verifica Rust, accesul la registry si disponibilitatea DB (container sau extern).
# Exit code nenul daca lipseste ceva necesar; nu instaleaza nimic.
source "$(dirname "$0")/lib.sh"

fail=0
check() { if "$@" >/dev/null 2>&1; then log "ok: $*"; else log "MISSING: $*"; fail=1; fi; }

check cargo --version
check rustc --version
log "rust: $(rustc --version 2>/dev/null || echo none)"

if (cd "$BACKEND_DIR" && timeout 300 cargo fetch --locked >/dev/null 2>&1); then
    log "ok: crates.io registry reachable / dependencies cached (cargo fetch --locked)"
else
    log "MISSING: cargo fetch --locked failed (no registry access and no cache?)"
    fail=1
fi

if [ -n "${AHPQ_EXTERNAL_DATABASE_URL:-}" ]; then
    log "ok: external PostgreSQL configured (AHPQ_EXTERNAL_DATABASE_URL)"
else
    rt="$(container_runtime)"
    if [ -n "$rt" ]; then
        log "ok: container runtime $rt"
        if "$rt" image inspect "$DB_IMAGE" >/dev/null 2>&1 || timeout 300 "$rt" pull "$DB_IMAGE" >/dev/null 2>&1; then
            log "ok: image $DB_IMAGE available"
        else
            log "MISSING: cannot pull $DB_IMAGE"
            fail=1
        fi
    else
        log "MISSING: no working docker daemon or podman${AHPQ_CONTAINER_RUNTIME:+ (requested: $AHPQ_CONTAINER_RUNTIME)}."
        log "  options: sudo systemctl start docker (user in group 'docker'), rootless podman,"
        log "  or export AHPQ_EXTERNAL_DATABASE_URL=postgres://user:pass@127.0.0.1:5432/db"
        fail=1
    fi
fi

for port in 7401 7402 7443 "$DB_PORT"; do
    if (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null; then
        log "note: 127.0.0.1:$port is already in use (ok if the demo is already running)"
    fi
done

if [ "$fail" -ne 0 ]; then
    die "prerequisites missing"
fi
log "prerequisites ok"
