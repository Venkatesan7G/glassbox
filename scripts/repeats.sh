#!/bin/bash
# Runs timing-dependent e2e scripts N times each, inside the dev VM, from the
# copied tree. Usage: bash scripts/repeats.sh <commit> [N]
# Run it again for the same commit to continue: finished runs are not repeated.
set -u
commit=${1:?usage: repeats.sh <commit> [N]}
want=${2:-100}
[ -f /etc/glassbox-dev-vm ] || { echo "dev VM only" >&2; exit 1; }
cd "$(dirname "$0")/.." || exit 1
out=/srv/glassbox/repeat/$commit
mkdir -p "$out" || exit 1
make build </dev/null || exit 1

# order: the one with a known unexplained failure, the wiring test, then the rest
for name in 44_local_proxy 32_wiring 49_listens_access 51_backstop 46_firewall \
    45_release 42_revoke 36_egress 39_agents 47_egress_rules 50_cut_and_release \
    33_admission 34_plugin_health 35_detach 31_plugin_socket 37_terminal \
    38_setting_trust 48_listens 40_network_module 41_module_protocol 43_local_access; do
    t=tests/e2e/test_$name.sh
    [ -f "$t" ] || { echo "MISSING $t" | tee -a "$out/summary"; continue; }
    done_runs=$(grep -c "^$name " "$out/summary" 2>/dev/null)
    for ((i = ${done_runs:-0} + 1; i <= want; i++)); do
        start=$SECONDS
        if timeout 900 bash "$t" </dev/null >"$out/last.log" 2>&1; then
            result=pass
        else
            result=FAIL
            cp "$out/last.log" "$out/fail_${name}_$i.log"
        fi
        echo "$name $i $result $((SECONDS - start))s $(date -u +%FT%TZ)" | tee -a "$out/summary"
    done
done
echo "== all done $(date -u)" | tee -a "$out/summary"
