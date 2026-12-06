#!/usr/bin/env bash
# Harness automat al MVP-ului: baza de date izolata, procese reale, fault
# injection si raport (`.demo-test/report.md`). Exit code nenul daca vreun
# pas esueaza. Nu atinge laboratorul demo obisnuit (alt director, alte
# porturi, alt container PostgreSQL).
set -uo pipefail

BACKEND="$(cd "$(dirname "$0")/.." && pwd)"
T="$BACKEND/.demo-test"
export AHPQ_LAB_ROOT="$T"
export AHPQ_DB_CONTAINER="ahpq-mvp-test-postgres"
export AHPQ_DB_VOLUME="ahpq-mvp-test-pgdata"
export AHPQ_DB_PORT="${AHPQ_TEST_DB_PORT:-55433}"
# shellcheck source=lib.sh
source "$BACKEND/scripts/lib.sh"
set +e

# --- Mediu izolat, curat ------------------------------------------------------
for a in "${AGENTS[@]}"; do stop_proc "agent-$a" >/dev/null 2>&1; done
stop_proc demo-resource >/dev/null 2>&1
for n in "${NODES[@]}"; do stop_proc "$n" >/dev/null 2>&1; done
RT="$(container_runtime)"
if [ -n "$RT" ] && [ -z "${AHPQ_EXTERNAL_DATABASE_URL:-}" ]; then
    "$RT" rm -f "$AHPQ_DB_CONTAINER" >/dev/null 2>&1
    "$RT" volume rm -f "$AHPQ_DB_VOLUME" >/dev/null 2>&1
fi
case "$T" in "$BACKEND"/.demo-test) rm -rf "$T" ;; *) die "unexpected test directory $T" ;; esac
mkdir -p "$T/config" "$T/steps" "$LOG_DIR"
cp -r "$BACKEND/config/demo" "$T/config/demo"
sed -i -e 's/127\.0\.0\.1:7401/127.0.0.1:7501/g' -e 's/127\.0\.0\.1:7402/127.0.0.1:7502/g' -e 's/127\.0\.0\.1:7443/127.0.0.1:7543/g' \
    "$T"/config/demo/*.json

REPORT="$T/report.md"
PASSED=0
FAILED=0
step_no=0
{
    echo "# MVP harness report"
    echo
    echo "Started: $(date -Is). Host: $(uname -srm). Rust: $(rustc --version)."
    echo
    echo "| # | category | step | result | exit | seconds | log |"
    echo "|---:|---|---|---|---:|---:|---|"
} >"$REPORT"

record() {
    local cat="$1" name="$2" rc="$3" secs="$4" logf="$5" res="PASS"
    if [ "$rc" -ne 0 ]; then res="FAIL"; FAILED=$((FAILED + 1)); else PASSED=$((PASSED + 1)); fi
    echo "| $step_no | $cat | $name | $res | $rc | $secs | ${logf#"$T"/} |" >>"$REPORT"
    log "$res [$cat] $name (exit $rc, ${secs}s)"
}

# step <categorie> <nume> <comanda...>
step() {
    local cat="$1" name="$2"
    shift 2
    step_no=$((step_no + 1))
    local logf="$T/steps/$(printf '%02d' "$step_no")-${name//[^A-Za-z0-9]/-}.log" start rc
    start=$(date +%s)
    log "RUN  [$cat] $name"
    # Subshell: un `die` intr-un pas nu opreste harness-ul.
    ("$@") >"$logf" 2>&1
    rc=$?
    record "$cat" "$name" "$rc" "$(($(date +%s) - start))" "$logf"
    return "$rc"
}

note() { echo "| - | $1 | $2 | $3 | - | - | $4 |" >>"$REPORT"; log "$3 [$1] $2: $4"; }

in_backend() { (cd "$BACKEND" && "$@"); }
expect_fail() { if "$@"; then return 1; else return 0; fi; }

# --- 1. Verificari statice si teste fara DB ----------------------------------
step static "cargo fmt check" in_backend cargo fmt --all -- --check
step static "cargo clippy -D warnings" in_backend cargo clippy --locked --workspace --all-targets -- -D warnings
step unit+integration "cargo test (no DB)" in_backend cargo test --locked --workspace
UNIT_LOG="$T/steps/$(printf '%02d' "$step_no")-cargo-test--no-DB-.log"
UNIT_COUNTS="$(grep -E '^test result' "$UNIT_LOG" | awk '{p+=$4; f+=$6; i+=$8} END {printf "%d passed, %d failed, %d ignored", p, f, i}')"
note unit+integration "test counts (no DB)" INFO "$UNIT_COUNTS"

# --- 2. Baza de date izolata si testele DB ----------------------------------
start_db >"$T/steps/db.log" 2>&1 || die "isolated PostgreSQL failed; see $T/steps/db.log"
"$RT" exec "$AHPQ_DB_CONTAINER" psql -U postgres -d ahpq -qc "CREATE DATABASE ahpq_it" >/dev/null 2>&1
IT_URL="${AHPQ_DATABASE_URL%/ahpq}/ahpq_it"
step integration "DB tests: lease, dedup, commands, snapshots, policy, identity, oversize" \
    env AHPQ_TEST_DATABASE_URL="$IT_URL" bash -c "cd '$BACKEND' && cargo test --locked -p security-node --test db_integration -- --ignored"

# --- 3. Laborator cu procese reale --------------------------------------------
step e2e "demo-up (2 nodes, 3 agents in standby, resource)" "$BACKEND/scripts/demo-up.sh"

# Agentii pornesc neconectati: nicio sesiune pana la `connect`. Dupa `connect`
# modul se retine, deci repornirile de mai jos reconecteaza singure.
standby_then_connect() {
    sleep 4
    ctl demo status | tee /dev/stderr | grep -E '^a[123] ' | grep -vq -- ' offline ' && return 1
    ctl lab connect --agent all || return 1
    ctl demo wait-ready --timeout 90
}
step e2e "standby: no session until connect; connect -> all online" standby_then_connect
step e2e "approve clean baselines" ctl demo approve-clean-baselines
step e2e "rekey with traffic before/after (a1)" ctl demo rekey --agent a1
step e2e "three concurrent agents online" ctl demo wait-ready --timeout 60

# Deconectare la cerere: CLOSE AHPQ, lease eliberat, resursa refuza; standby
# supravietuieste repornirii; `connect` deschide o sesiune noua.
disconnect_connect() {
    ctl lab disconnect --agent a1 || return 1
    sleep 2
    local out
    out="$(ctl access --agent a1 2>&1)"
    echo "$out"
    echo "$out" | grep -- "no active lease" >/dev/null || return 1
    grep -- "agent closed the session" "$LOG_DIR/node-a.log" "$LOG_DIR/node-b.log" >/dev/null || return 1
    stop_proc agent-a1 && start_agent a1 || return 1
    sleep 4
    ctl demo status | grep -E '^a1 ' | tee /dev/stderr | grep -- ' offline ' >/dev/null || return 1
    ctl lab connect --agent a1 && ctl demo wait-ready --timeout 90
}
step e2e "disconnect -> lease released, access denied, standby kept on restart, reconnect" disconnect_connect

# Persistenta: restart agent si nod, aceeasi identitate.
restart_agent_keeps_identity() {
    local before after
    before="$(cat "$T/.demo/agents/a2/private/device_id")"
    stop_proc agent-a2 && start_agent a2 && ctl demo wait-ready --timeout 90 || return 1
    after="$(cat "$T/.demo/agents/a2/private/device_id")"
    echo "device_id before=$before after=$after"
    [ "$before" = "$after" ] && ctl admin status | grep -- "$before" >/dev/null
}
step e2e "agent restart keeps UUID and enrollment" restart_agent_keeps_identity
restart_node_b() { stop_proc node-b && start_node node-b && ctl demo wait-ready --timeout 90; }
step e2e "node restart keeps data" restart_node_b

# Schimbarea adresei: agentul se conecteaza de pe 127.0.0.2, aceeasi identitate.
address_change() {
    local cfg="$T/config/demo/agent-a3.json" rc=0
    stop_proc agent-a3 || return 1
    sed -i 's/^  "name": "a3",$/  "name": "a3",\n  "source_ip": "127.0.0.2",/' "$cfg"
    grep -- '"source_ip"' "$cfg" >/dev/null || return 1
    start_agent a3 || return 1
    ctl demo address-change --agent a3 --source-ip 127.0.0.2 || rc=1
    stop_proc agent-a3
    sed -i '/"source_ip": "127.0.0.2",/d' "$cfg"
    start_agent a3 && ctl demo wait-ready --timeout 90 || rc=1
    return "$rc"
}
step e2e "agent address change keeps UUID and enrollment" address_change

step e2e "integrity: tamper -> quarantine -> restore -> new session -> reintegrate" ctl demo integrity --agent a1
# Restaurare intrerupta: agentul cade (fault injection) dupa primul fisier,
# apoi este repornit si reia restaurarea din jurnal.
restore_interrupted() {
    stop_proc agent-a2 || return 1
    (export AHPQ_FAULT_INJECT=restore-after-first-file && start_agent a2) || return 1
    ctl demo wait-ready --timeout 90 || return 1
    ctl demo restore-interrupted --agent a2 --phase crash || return 1
    sleep 1
    if is_running agent-a2; then
        echo "agent-a2 is still running after the injected crash"
        return 1
    fi
    grep -- "fault injection: simulated crash" "$LOG_DIR/agent-a2.log" >/dev/null || return 1
    start_agent a2 || return 1
    ctl demo restore-interrupted --agent a2 --phase resume
}
step fault-injection "restore interrupted by agent crash, resumed from journal" restore_interrupted
step e2e "USB simulated unknown -> incident, access denied" ctl demo usb --agent a2 --fixture unknown
step e2e "USB simulated allowed -> no incident" ctl demo usb --agent a1 --fixture allowed
step e2e "URL blocked -> suspicious" ctl demo url-check --agent a3 --url https://login-demo.invalid/
url_verdicts() {
    ctl demo url-check --agent a1 --url https://example.com/ | grep -- "verdict Allowed" >/dev/null &&
        ctl demo url-check --agent a1 --url https://login-demo.invalid.evil.example/ | grep -- "verdict Unknown" >/dev/null &&
        ctl demo url-check --agent a1 --url "not a url" | grep -- "verdict Malformed" >/dev/null &&
        ctl demo url-check --agent a1 --url "https://user:pw@sub.login-demo.invalid/?t=1" | grep -- "verdict Blocked" >/dev/null
}
step e2e "URL allow/unknown/malformed/subdomain verdicts" url_verdicts
step e2e "access denied for suspicious a2/a3" bash -c "cd '$T' && ! '$BIN/securityctl' access --agent a2 && ! '$BIN/securityctl' access --agent a3"
step e2e "failover node-a -> node-b (state, identity, queues)" ctl demo failover --stop-node node-a
step e2e "old owner returns: node-a restarted, no takeover" bash -c "source '$BACKEND/scripts/lib.sh' && start_node node-a && sleep 6 && cd '$T' && '$BIN/securityctl' admin status | grep -c '\"owner_node\": \"node-b\"' | grep -qx 3"

# Fara DB: refuz de acces si de administrare; agentii continua local.
db_down() {
    "$RT" stop -t 5 "$AHPQ_DB_CONTAINER" >/dev/null || return 1
    sleep 3
    local ok=0
    expect_fail ctl access --agent a1 || ok=1
    expect_fail ctl admin status || ok=1
    ctl demo url-check --agent a1 --url https://example.com/during-outage | grep -- "verdict Allowed" >/dev/null || ok=1
    "$RT" start "$AHPQ_DB_CONTAINER" >/dev/null || ok=1
    ctl demo wait-ready --timeout 120 || ok=1
    return "$ok"
}
step fault-injection "DB unavailable: access/admin refused, agents keep queueing, recovery" db_down

# Heartbeat expirat si revocare: resursa refuza din PostgreSQL, independent de agent.
heartbeat_expired() {
    stop_proc agent-a1 || return 1
    sleep 22
    local out
    out="$(ctl access --agent a1 2>&1)"
    echo "$out"
    start_agent a1
    echo "$out" | grep -- "no recent heartbeat" >/dev/null && ctl demo wait-ready --timeout 90
}
step fault-injection "heartbeat expired -> access refused" heartbeat_expired
revoked() {
    ctl admin revoke --device a3 || return 1
    local out
    out="$(ctl access --agent a3 2>&1)"
    echo "$out"
    echo "$out" | grep -- "device revoked" >/dev/null || return 1
    # Sesiunea existenta se inchide si agentul nu mai obtine un lease.
    sleep 8
    ctl demo status | grep -E '^a3 ' | tee /dev/stderr | grep -- ' offline ' >/dev/null
}
step fault-injection "revocation -> access refused, session closed, no reconnect" revoked

# Reset de laborator: procesele lipsa pornesc (agentul armat se reporneste normal),
# fisierele revin la fixture, incidentele se inchid, toti agentii in standby si
# `pending`; `trusted` numai dupa connect. Revocarea nu se anuleaza.
lab_reset() {
    bash "$BACKEND/scripts/lab-proc.sh" restart-agent a2 --fault || return 1
    ctl lab add-file --agent a1 || return 1
    ctl lab stop-node --node node-b || return 1
    bash "$BACKEND/scripts/lab-proc.sh" reset || return 1
    is_running node-b || return 1
    if tr '\0' '\n' <"/proc/$(cat "$RUN_DIR/agent-a2.pid")/environ" | grep -q '^AHPQ_FAULT_INJECT='; then return 1; fi
    [ ! -e "$T/.demo/agents/a1/monitored/dropper.sh" ] || return 1
    local st a i
    st="$(ctl demo status)"
    echo "$st"
    for a in a1 a2 a3; do
        echo "$st" | grep -E "^$a " | grep -E ' pending +offline ' >/dev/null || return 1
    done
    ctl lab connect --agent a1 >/dev/null || return 1
    ctl lab connect --agent a2 >/dev/null || return 1
    for i in $(seq 1 30); do
        st="$(ctl demo status)"
        if echo "$st" | grep -E '^a1 .* trusted ' >/dev/null && echo "$st" | grep -E '^a2 .* trusted ' >/dev/null; then break; fi
        sleep 1
    done
    echo "$st"
    ctl access --agent a1 && ctl access --agent a2 && expect_fail ctl access --agent a3
}
step e2e "lab reset: clean files, incidents closed, pending until connect, revocation kept" lab_reset

# Analiza fisierelor (politica v2): un fisier normal nu schimba starea; EICAR este
# izolat de agent si duce la carantina; un binar mascat ca .csv este suspect.
wait_device() {
    local agent="$1" state="$2" i
    for i in $(seq 1 30); do
        ctl demo status | grep -E "^$agent .* $state " >/dev/null && return 0
        sleep 1
    done
    ctl demo status
    return 1
}
file_analysis() {
    ctl lab inject-file --agent a1 --sample report || return 1
    sleep 8
    ctl demo status | grep -E '^a1 .* trusted ' >/dev/null || return 1
    ctl access --agent a1 || return 1
    ctl lab inject-file --agent a2 --sample eicar || return 1
    wait_device a2 quarantined || return 1
    [ ! -e "$T/.demo/agents/a2/monitored/data/eicar-test.txt" ] || return 1
    ls "$T/.demo/agents/a2/state/quarantine/" | grep -- 'eicar-test.txt' >/dev/null || return 1
    expect_fail ctl access --agent a2 || return 1
    ctl lab inject-file --agent a1 --sample masqueraded_binary || return 1
    wait_device a1 suspicious || return 1
    [ ! -e "$T/.demo/agents/a1/monitored/data/records-backup.csv" ] || return 1
    ls "$T/.demo/agents/a1/state/quarantine/" | grep -- 'records-backup.csv' >/dev/null || return 1
    expect_fail ctl access --agent a1 || return 1
    grep -h 'file analysed' "$LOG_DIR"/agent-a1.log "$LOG_DIR"/agent-a2.log | tail -3
    # Urma pentru consola: EICAR vazut, analizat, izolat (radacina revine la cea anterioara).
    # Cale relativa: calea absoluta a socket-ului depaseste limita AF_UNIX (108 octeti).
    (cd "$T/.demo/agents/a2/state" && python3 - <<'PY') || return 1
import json, socket
s = socket.socket(socket.AF_UNIX)
s.settimeout(5)
s.connect("agent.sock")
s.sendall(b'{"op":"scan_traces"}\n')
buf = b""
while b"\n" not in buf:
    chunk = s.recv(65536)
    if not chunk:
        break
    buf += chunk
t = json.loads(buf.split(b"\n")[0])["traces"][0]
a = t["analyses"][0]
assert a["path"] == "data/eicar-test.txt" and a["verdict"] == "malicious" and a["contained"], a
assert t["after_containment"]["root"] == t["previous"]["root"] != t["observed"]["root"], t
print("trace:", t["previous"]["root"][:12], "->", t["observed"]["root"][:12], "-> contained ->", t["after_containment"]["root"][:12])
PY
}
step e2e "file analysis: clean stays trusted, malicious and suspicious isolated with distinct verdicts" file_analysis

# Repair problem: o singura comanda parcurge restaurarea, sesiunea noua, remedierea si reintegrarea.
repair_both() {
    local repaired
    repaired="$(ctl lab repair --agent a1)" || return 1
    echo "$repaired"
    # A new suspicious file was isolated: the baseline is intact, so no restore is needed.
    echo "$repaired" | grep -q '^\[PASS\] verify:' || return 1
    if echo "$repaired" | grep -q '^\[PASS\] restore:'; then return 1; fi
    ctl lab repair --agent a2 || return 1
    wait_device a1 trusted && wait_device a2 trusted && ctl access --agent a1 && ctl access --agent a2
}
step e2e "repair problem: restore, fresh session, remediation and reintegration in one command" repair_both

# Politica v3: un fisier nou curat intra automat in baseline, ca versiune noua.
baseline_policy() {
    local before i st
    before="$(ctl demo status | awk '$1=="a1" {print substr($7, 2)}')"
    ctl lab inject-file --agent a1 --sample notes || return 1
    for i in $(seq 1 30); do
        st="$(ctl demo status)"
        if echo "$st" | awk -v want="v$((before + 1))" '$1=="a1" && $3=="trusted" && $7==want && $8==$9 {ok=1} END {exit !ok}'; then
            echo "$st"
            grep -h 'baseline approved by policy' "$LOG_DIR"/node-*.log | tail -1
            return 0
        fi
        sleep 1
    done
    echo "$st"
    return 1
}
step e2e "baseline v3 policy: a clean new file becomes a new approved baseline version" baseline_policy

# USB simulat: dispozitive noi si cunoscute, eject automat, lockdown USB, reparare.
hw() { ctl lab hardware --agent "$1"; }
has() { echo "$1" | grep -q -- "$2"; }
wait_online() {
    local i
    for i in $(seq 1 40); do
        ctl demo status | grep -E "^$1 .* online " >/dev/null && return 0
        sleep 1
    done
    return 1
}
# Ultima urma USB a agentului (cale relativa: limita AF_UNIX de 108 octeti).
last_usb_trace() {
    (cd "$T/.demo/agents/$1/state" && python3 -c '
import json, socket, sys
s = socket.socket(socket.AF_UNIX); s.settimeout(5); s.connect("agent.sock")
s.sendall(b"{\"op\":\"scan_traces\"}\n")
buf = b""
while b"\n" not in buf:
    chunk = s.recv(65536)
    if not chunk: break
    buf += chunk
t = [t for t in json.loads(buf.split(b"\n")[0])["traces"] if t.get("media")][0]
print(json.dumps(t))')
}

# Un stick nou si curat: fara incident; administratorul il adauga (nodul, auditat),
# apoi reconectat este recunoscut ca dispozitiv cunoscut, cu acelasi continut.
usb_new_clean_trusted() {
    local out
    out="$(ctl lab usb-insert --agent a1 --stick unknown_stick)" && echo "$out" || return 1
    has "$out" '"verdict":"clean"' && has "$out" '"outcome":"attached"' && has "$out" '"known":false' || return 1
    sleep 6
    ctl demo status | grep -E '^a1 .* trusted ' >/dev/null || return 1
    # Inca necunoscut: nu poate fi "reconectat" ca dispozitiv cunoscut.
    expect_fail ctl lab usb-reconnect --agent a1 --stick unknown_stick || return 1
    ctl lab usb-trust --agent a1 --stick unknown_stick || return 1
    hw a1 | grep -q '"stick":"unknown_stick"' || return 1
    ctl lab usb-eject --agent a1 --stick unknown_stick || return 1
    out="$(ctl lab usb-reconnect --agent a1 --stick unknown_stick)" && echo "$out" || return 1
    has "$out" '"known":true' && has "$out" '"fast_path":true' && has "$out" '"verdict":"clean"' || return 1
    ctl lab usb-eject --agent a1 --stick unknown_stick
}
step e2e "USB new clean stick: no incident; added on the node; reconnected as known (fast path)" usb_new_clean_trusted

# Un dispozitiv cunoscut cu alt continut: analiza completa, ca unul nou.
usb_known_changed() {
    local out
    out="$(ctl lab usb-reconnect --agent a1 --stick company_stick)" && echo "$out" || return 1
    has "$out" '"known":true' && has "$out" '"verdict":"clean"' || return 1
    ctl lab usb-eject --agent a1 --stick company_stick || return 1
    out="$(ctl lab usb-reconnect --agent a1 --stick company_stick)" && echo "$out" || return 1
    has "$out" '"fast_path":true' || return 1
    ctl lab usb-eject --agent a1 --stick company_stick || return 1
    out="$(ctl lab usb-reconnect --agent a1 --stick company_stick --content changed)" && echo "$out" || return 1
    has "$out" '"known":true' && has "$out" '"fast_path":false' && has "$out" '"verdict":"clean"' || return 1
    last_usb_trace a1 | python3 -c '
import json, sys
t = json.load(sys.stdin); m = t["media"]
assert m["known"] and not m["fast_path"] and len(t["analyses"]) == 3, t
c = [c for c in m["device_checks"] if c["id"] == "usb.content"][0]
assert c["detail"].startswith("changed since the copy verified"), c
print("rescanned:", [a["path"] for a in t["analyses"]])' || return 1
    ctl lab usb-eject --agent a1 --stick company_stick || return 1
    sleep 6
    ctl demo status | grep -E '^a1 .* trusted ' >/dev/null
}
step e2e "USB known device with changed content: analysed again, stays trusted" usb_known_changed

# Un stick nou malitios: incident, eject automat, lockdown USB persistat; urmatoarea
# conectare este refuzata; nodul refuza ridicarea cu incidentul deschis; repair o ridica.
usb_malicious_lockdown() {
    local out
    out="$(ctl lab usb-insert --agent a2 --stick infected_stick)" && echo "$out" || return 1
    has "$out" '"verdict":"malicious"' && has "$out" '"outcome":"ejected"' || return 1
    wait_device a2 quarantined || return 1
    [ ! -e "$T/.demo/agents/a2/media/infected_stick" ] || return 1
    hw a2 | python3 -c 'import json,sys; h=json.load(sys.stdin); assert h["devices"]==[] and h["lockdown"], h; print("lockdown:", h["lockdown"])' || return 1
    last_usb_trace a2 | python3 -c '
import json, sys
t = json.load(sys.stdin); m = t["media"]
assert m["ejected"] and m["lockdown"] and t["after_containment"]["root"] == t["previous"]["root"] != t["observed"]["root"], t
print("auto-ejected: inventory", t["observed"]["root"][:12], "->", t["after_containment"]["root"][:12])' || return 1
    out="$(ctl lab usb-insert --agent a2 --stick partner_stick)" && echo "$out" || return 1
    has "$out" '"outcome":"refused"' && has "$out" '"verdict":null' || return 1
    [ ! -e "$T/.demo/agents/a2/media/partner_stick" ] || return 1
    # Lockdown-ul supravietuieste repornirii agentului.
    bash "$BACKEND/scripts/lab-proc.sh" restart-agent a2 || return 1
    wait_online a2 || return 1
    hw a2 | python3 -c 'import json,sys; assert json.load(sys.stdin)["lockdown"]' || return 1
    # Numai nodul il ridica, si nu cu incidentul USB deschis.
    expect_fail ctl lab usb-unlock --agent a2 || return 1
    out="$(ctl lab repair --agent a2)" && echo "$out" || return 1
    has "$out" '^\[PASS\] usb:' || return 1
    hw a2 | grep -q '"lockdown":null' || return 1
    out="$(ctl lab usb-insert --agent a2 --stick partner_stick)" && echo "$out" || return 1
    has "$out" '"outcome":"attached"' && has "$out" '"verdict":"clean"' || return 1
    ctl lab usb-eject --agent a2 --stick partner_stick || return 1
    ctl access --agent a2
}
step e2e "USB malicious stick: incident, auto-eject, lockdown, next attach refused, repair lifts it" usb_malicious_lockdown

# BadUSB: o tastatura declarata langa stocare; aceeasi reactie.
usb_badusb() {
    local out
    out="$(ctl lab usb-insert --agent a1 --stick badusb)" && echo "$out" || return 1
    has "$out" '"verdict":"malicious"' && has "$out" '"outcome":"ejected"' || return 1
    wait_device a1 quarantined || return 1
    # Iesirea se captureaza intai: `grep -q` ar inchide pipe-ul si ar opri repararea la jumatate.
    out="$(ctl lab repair --agent a1)" && echo "$out" || return 1
    has "$out" '^\[PASS\] usb:' || return 1
    ctl access --agent a1
}
step e2e "USB BadUSB stick: malicious, ejected, repair restores access and USB" usb_badusb

# USB real (udev/uevent): adaptorul ruleaza; testul cu hardware fizic este separat.
if usb_line="$(grep "USB uevent monitor listening" "$LOG_DIR/agent-a1.log" | tail -1)" && [ -n "$usb_line" ]; then
    usb_source="$(echo "$usb_line" | grep -o 'source="[^"]*"' | head -1)"
    note manual "USB real udev adapter" INFO "netlink monitor opened by agents (${usb_source:-source unknown}); physical device plug test NOT RUN (no hardware interaction in automated harness)"
else
    note manual "USB real udev adapter" "NOT RUN" "netlink uevent socket unavailable in this environment"
fi
note manual "ClamAV scan (optional)" "NOT RUN" "optional; clamscan not installed"

step e2e "demo-down" "$BACKEND/scripts/demo-down.sh"

{
    echo
    echo "Finished: $(date -Is). Steps passed: $PASSED, failed: $FAILED."
    echo "Unit/integration (no DB): $UNIT_COUNTS."
    echo "Process logs: .demo-test/.demo/logs/. Step logs: .demo-test/steps/."
} >>"$REPORT"
log "report: $REPORT"
[ "$FAILED" -eq 0 ]
