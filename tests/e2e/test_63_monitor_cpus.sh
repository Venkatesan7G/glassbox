#!/bin/bash
# C12 (owner decision 2026-11-30, "Monitor processor limit"): `glassboxd
# --monitor-cpus N` sets every box monitor's processor limit; without it a
# monitor keeps its box's limit (RT1-2), so the default is unchanged. A value
# outside 0.01..4096 stops the core from starting (fail closed).
. "$(dirname "$0")/lib.sh"

# The monitor group of a running box: the one holding a process whose
# command is the monitor (`glassboxd shim`).
monitor_max() {
    for g in "$CG"/monitors/*; do
        [ -n "$(cat "$g/cgroup.procs" 2>/dev/null)" ] && cat "$g/cpu.max" && return 0
    done
    return 1
}

# --- default: the box's own limit (RT1-2) ---------------------------------------------------
start_daemon
p=$(project busy)
echo 'import time; time.sleep(600)' >"$p/main.py"
check "a box held to 0.5 processor starts" gb run "$p" -d --restart never --cpus 0.5
check "its monitor's group exists" wait_for 20 monitor_max
equals "without --monitor-cpus its monitor has the box's limit" "$(monitor_max)" "50000 100000"
gb rm busy >/dev/null
check "a box without a limit starts" gb run "$p" -d --restart never
check "its monitor's group exists" wait_for 20 monitor_max
equals "and its monitor has none either" "$(monitor_max)" "max 100000"
gb rm busy >/dev/null
stop_daemon

# --- the switch: the administrator's limit for every monitor (C12) ----------------------------
start_daemon --monitor-cpus 0.25
check "a box held to 2 processors starts" gb run "$p" -d --restart never --cpus 2
check "its monitor's group exists" wait_for 20 monitor_max
equals "its monitor is held to --monitor-cpus, not to the box's 2" "$(monitor_max)" "25000 100000"
gb rm busy >/dev/null
check "a box without a limit starts" gb run "$p" -d --restart never
check "its monitor's group exists" wait_for 20 monitor_max
equals "its monitor is held to --monitor-cpus too" "$(monitor_max)" "25000 100000"
gb rm busy >/dev/null
stop_daemon

# --- refused values stop the core before it starts (FAIL-2) -----------------------------------
for bad in 0 0.001 5000 NaN x; do
    out=$(timeout 10 "$BIN/glassboxd" --data-dir "$T/data" --runtime-dir "$T/run" --socket "$SOCK" \
        --cgroup-root "$CG" --monitor-cpus "$bad" 2>&1)
    rc=$?
    if [ "$rc" != 0 ] && [ "$rc" != 124 ]; then
        pass "--monitor-cpus $bad is refused ($(printf '%s' "$out" | head -1))"
    else
        fail "--monitor-cpus $bad is refused" "rc=$rc $out"
    fi
done

finish
