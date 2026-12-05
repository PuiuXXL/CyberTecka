# shellcheck shell=bash
# Functii comune ale scripturilor demo. Se include cu `source`.
#
# Variabile (toate optionale):
#   AHPQ_LAB_ROOT              directorul cu config/ si .demo/ (implicit: backend/)
#   AHPQ_EXTERNAL_DATABASE_URL PostgreSQL existent (altfel: container local)
#   AHPQ_CONTAINER_RUNTIME     docker | podman (implicit: Docker daca daemon-ul raspunde, altfel Podman)
#   AHPQ_DB_CONTAINER, AHPQ_DB_VOLUME, AHPQ_DB_PORT
#
# Reguli: fara root, fara killall, fara stergeri globale; se opresc numai
# procesele demo proprii (PID-ul si linia de comanda se verifica).

set -euo pipefail

BACKEND_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LAB_ROOT="${AHPQ_LAB_ROOT:-$BACKEND_DIR}"
DEMO_DIR="$LAB_ROOT/.demo"
RUN_DIR="$DEMO_DIR/run"
LOG_DIR="$DEMO_DIR/logs"
DB_CONTAINER="${AHPQ_DB_CONTAINER:-ahpq-mvp-postgres}"
DB_VOLUME="${AHPQ_DB_VOLUME:-ahpq-mvp-pgdata}"
DB_PORT="${AHPQ_DB_PORT:-55432}"
DB_IMAGE="docker.io/library/postgres:17-alpine"
BIN="${CARGO_TARGET_DIR:-$BACKEND_DIR/target}/debug"
AGENTS=(a1 a2 a3)
NODES=(node-a node-b)

# rustup adauga ~/.cargo/bin numai in profilul shell-urilor interactive.
if ! command -v cargo >/dev/null 2>&1 && [ -x "$HOME/.cargo/bin/cargo" ]; then
    PATH="$HOME/.cargo/bin:$PATH"
fi

log() { printf '[%s] %s\n' "$(date +%H:%M:%S)" "$*"; }
die() { log "ERROR: $*" >&2; exit 1; }

if [ "$(id -u)" = "0" ]; then
    die "do not run the demo as root"
fi

# Runtime-ul containerului PostgreSQL: Docker preferat, Podman ca rezerva, sau
# cel cerut explicit prin AHPQ_CONTAINER_RUNTIME. Gol daca niciunul nu merge.
container_runtime() {
    local candidates=(docker podman)
    case "${AHPQ_CONTAINER_RUNTIME:-}" in
        "") ;;
        docker | podman) candidates=("$AHPQ_CONTAINER_RUNTIME") ;;
        *) die "AHPQ_CONTAINER_RUNTIME must be docker or podman" ;;
    esac
    local rt
    for rt in "${candidates[@]}"; do
        if command -v "$rt" >/dev/null 2>&1 && "$rt" info >/dev/null 2>&1; then
            echo "$rt"
            return
        fi
    done
}

ctl() { (cd "$LAB_ROOT" && "$BIN/securityctl" "$@"); }

# PostgreSQL: extern (AHPQ_EXTERNAL_DATABASE_URL) sau container local pe loopback.
start_db() {
    mkdir -p "$DEMO_DIR/db"
    chmod 700 "$DEMO_DIR" "$DEMO_DIR/db"
    if [ -n "${AHPQ_EXTERNAL_DATABASE_URL:-}" ]; then
        export AHPQ_DATABASE_URL="$AHPQ_EXTERNAL_DATABASE_URL"
        log "using external PostgreSQL"
        return
    fi
    local rt
    rt="$(container_runtime)"
    [ -n "$rt" ] || die "no working podman/docker; start one or set AHPQ_EXTERNAL_DATABASE_URL (see scripts/check-prereqs.sh)"
    local envfile="$DEMO_DIR/db/env"
    if [ ! -f "$envfile" ]; then
        (umask 077; printf 'POSTGRES_PASSWORD=%s\nPOSTGRES_DB=ahpq\n' "$(od -An -tx1 -N16 /dev/urandom | tr -d ' \n')" >"$envfile")
    fi
    if "$rt" container inspect "$DB_CONTAINER" >/dev/null 2>&1; then
        "$rt" start "$DB_CONTAINER" >/dev/null
    else
        "$rt" run -d --name "$DB_CONTAINER" --env-file "$envfile" -p "127.0.0.1:$DB_PORT:5432" \
            -v "$DB_VOLUME:/var/lib/postgresql/data" "$DB_IMAGE" >/dev/null
    fi
    local i
    for i in $(seq 1 60); do
        if "$rt" exec "$DB_CONTAINER" pg_isready -U postgres -d ahpq >/dev/null 2>&1; then
            break
        fi
        [ "$i" -lt 60 ] || die "PostgreSQL did not become ready"
        sleep 1
    done
    local pw
    pw="$(sed -n 's/^POSTGRES_PASSWORD=//p' "$envfile")"
    export AHPQ_DATABASE_URL="postgres://postgres:$pw@127.0.0.1:$DB_PORT/ahpq"
    log "PostgreSQL ready ($rt container $DB_CONTAINER on 127.0.0.1:$DB_PORT)"
}

stop_db() {
    [ -z "${AHPQ_EXTERNAL_DATABASE_URL:-}" ] || return 0
    local rt
    rt="$(container_runtime)"
    if [ -n "$rt" ] && "$rt" container inspect "$DB_CONTAINER" >/dev/null 2>&1; then
        "$rt" stop -t 10 "$DB_CONTAINER" >/dev/null
        log "PostgreSQL container $DB_CONTAINER stopped (data volume kept)"
    fi
}

# Procesul demo "$1" ruleaza si este chiar binarul nostru cu configuratia lui?
is_running() {
    local pidfile="$RUN_DIR/$1.pid" pid
    [ -f "$pidfile" ] || return 1
    pid="$(cat "$pidfile")"
    [ -r "/proc/$pid/cmdline" ] || return 1
    tr '\0' ' ' <"/proc/$pid/cmdline" | grep -q -- "$BIN/" && tr '\0' ' ' <"/proc/$pid/cmdline" | grep -q -- "$1"
}

start_proc() {
    local name="$1"
    shift
    mkdir -p "$RUN_DIR" "$LOG_DIR"
    if is_running "$name"; then
        log "$name already running"
        return
    fi
    (cd "$LAB_ROOT" && exec nohup "$@" >>"$LOG_DIR/$name.log" 2>&1) &
    echo $! >"$RUN_DIR/$name.pid"
    log "started $name (pid $!)"
}

stop_proc() {
    local name="$1" pid i
    if ! is_running "$name"; then
        rm -f "$RUN_DIR/$name.pid"
        return
    fi
    pid="$(cat "$RUN_DIR/$name.pid")"
    kill -TERM "$pid" 2>/dev/null || true
    for i in $(seq 1 20); do
        [ -d "/proc/$pid" ] || break
        sleep 0.5
    done
    [ ! -d "/proc/$pid" ] || kill -KILL "$pid" 2>/dev/null || true
    rm -f "$RUN_DIR/$name.pid"
    log "stopped $name"
}

# Asteapta o linie in logul unui proces, scrisa dupa pozitia data.
wait_log() {
    local name="$1" from="$2" pattern="$3" timeout="$4" i
    for i in $(seq 1 "$timeout"); do
        if tail -c +"$((from + 1))" "$LOG_DIR/$name.log" 2>/dev/null | grep -q -- "$pattern"; then
            return 0
        fi
        # Dupa pauza: imediat dupa pornire, PID-ul poate fi inca subshell-ul dinainte de `exec`.
        sleep 1
        is_running "$name" || tail -c +"$((from + 1))" "$LOG_DIR/$name.log" 2>/dev/null | grep -q -- "$pattern" ||
            die "$name exited; see $LOG_DIR/$name.log"
    done
    die "$name not ready after ${timeout}s; see $LOG_DIR/$name.log"
}

log_size() { stat -c %s "$LOG_DIR/$1.log" 2>/dev/null || echo 0; }

start_node() {
    local n="$1" from
    if is_running "$n"; then
        log "$n already running"
        return
    fi
    from="$(log_size "$n")"
    start_proc "$n" "$BIN/security-node" --config "config/demo/$n.json"
    wait_log "$n" "$from" "ready" 90
}

# Cu AHPQ_AGENT_STANDBY=1 agentul porneste neconectat (`--standby`) si asteapta
# `connect` pe socket-ul local. Fara ea, reia modul retinut la ultima rulare
# (implicit: se conecteaza singur).
start_agent() {
    local a="$1" extra=()
    [ "${AHPQ_AGENT_STANDBY:-0}" = "1" ] && extra=(--standby)
    start_proc "agent-$a" "$BIN/endpoint-agent" --config "config/demo/agent-$a.json" "${extra[@]}"
}
