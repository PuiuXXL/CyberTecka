#!/usr/bin/env bash
# Operatii pe procesele laboratorului, pentru consola de prezentare. Fiecare
# tinta trebuie sa fie una dintre cele cunoscute (NODES / AGENTS din lib.sh);
# nu se accepta alte nume, cai sau comenzi.
#
#   lab-proc.sh start-node node-a|node-b        porneste nodul daca nu ruleaza
#   lab-proc.sh restart-agent a1|a2|a3          reporneste agentul normal
#   lab-proc.sh restart-agent a2 --fault        reporneste agentul cu
#       AHPQ_FAULT_INJECT=restore-after-first-file (cade dupa primul fisier restaurat)
#   lab-proc.sh start-agent a2                  porneste agentul daca nu ruleaza
#   lab-proc.sh state                           ce procese ruleaza (JSON)
#   lab-proc.sh reset                           laboratorul ca dupa demo-up: nodurile, resursa si
#       agentii pornesc daca lipsesc (un agent armat cu fault injection se reporneste normal),
#       apoi `securityctl lab reset`: agenti neconectati, fisiere curate, cozi goale,
#       incidente inchise, comenzi expirate, dispozitive `pending` pana la urmatorul connect
source "$(dirname "$0")/lib.sh"

known() {
    local want="$1" x
    shift
    for x in "$@"; do
        [ "$x" = "$want" ] && return 0
    done
    return 1
}

# Agentul ruleaza cu AHPQ_FAULT_INJECT (armat de `restart-agent --fault`)?
fault_armed() {
    local pid
    pid="$(cat "$RUN_DIR/agent-$1.pid" 2>/dev/null)" || return 1
    tr '\0' '\n' <"/proc/$pid/environ" 2>/dev/null | grep -q '^AHPQ_FAULT_INJECT='
}

op="${1:-}"
target="${2:-}"
case "$op" in
    start-node)
        known "$target" "${NODES[@]}" || die "unknown node"
        start_db >/dev/null
        start_node "$target"
        ;;
    restart-agent)
        known "$target" "${AGENTS[@]}" || die "unknown agent"
        stop_proc "agent-$target"
        if [ "${3:-}" = "--fault" ]; then
            (export AHPQ_FAULT_INJECT=restore-after-first-file && start_agent "$target")
            log "agent-$target armed: it will stop abruptly after the first restored file"
        elif [ -n "${3:-}" ]; then
            die "unknown option"
        else
            start_agent "$target"
        fi
        ;;
    start-agent)
        known "$target" "${AGENTS[@]}" || die "unknown agent"
        start_agent "$target"
        ;;
    reset)
        [ -z "$target" ] || die "reset takes no target"
        start_db >/dev/null
        for n in "${NODES[@]}"; do
            start_node "$n" >/dev/null
        done
        start_proc demo-resource "$BIN/demo-resource" --config config/demo/demo-resource.json >/dev/null
        for a in "${AGENTS[@]}"; do
            if ! is_running "agent-$a" || fault_armed "$a"; then
                stop_proc "agent-$a" >/dev/null
                AHPQ_AGENT_STANDBY=1 start_agent "$a" >/dev/null
            fi
        done
        ctl demo wait-ready --standby --timeout 60 >/dev/null
        ctl lab reset >/dev/null
        log "lab reset: ${#AGENTS[@]} agents in standby with clean files; incidents closed; trusted again after Connect"
        ;;
    state)
        out="{"
        sep=""
        for p in "${NODES[@]}" demo-resource; do
            if is_running "$p"; then s=true; else s=false; fi
            out="$out$sep\"$p\":$s"
            sep=","
        done
        for a in "${AGENTS[@]}"; do
            if is_running "agent-$a"; then s=true; else s=false; fi
            out="$out$sep\"agent-$a\":$s"
        done
        echo "$out}"
        ;;
    *)
        die "usage: lab-proc.sh start-node|restart-agent|start-agent|state|reset [target] [--fault]"
        ;;
esac
