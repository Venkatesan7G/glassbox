#!/bin/bash
# red-team phase 1 (2026-11-29), finding RT1-2: every denied system call is
# answered by the box's monitor (`glassboxd shim`), which ran in glassbox's
# shared `shims` group, outside the box's cgroup and without limits. A box held
# to 0.1 processor by --cpus that loops on a denied call made its monitor use
# more processor time than the box itself is allowed, so its real share of the
# machine was several times its limit, and the load slowed every other box's
# monitor (DESIGN §4.3 step 3 "cgroup limits", §5 "Resource limits: cgroup
# v2"; FAIL-2 keeps calls denied, which is fine).
# Report: docs/reviews/red-team-phase-1-2026-11-29.md
#
# builder-core, bringing it into main: the red-team's Python loop no longer
# showed it (monitor 0.8-0.9 of the box's time after the TRN-1 batching), so
# the attacker is a C loop, which spends less of the box's time per call; it
# made the monitor use 690-730 ms for the box's 500 ms before the fix. The
# check compares with the box's limit (500 ms over 5 s), which the box itself
# reaches. Fix: each monitor has its own group with its box's processor limit.
#
# Bounded: 16 processes, 6 seconds, inside the box's own cgroup; removed after.
. "$(dirname "$0")/lib.sh"
start_daemon

command -v gcc >/dev/null || { fail "gcc is needed to build the attacker"; finish; exit; }
p=$(project flood)
cat >"$T/flood.c" <<'EOF'
#include <sys/syscall.h>
#include <unistd.h>
int main(void) {
    for (int i = 0; i < 15; i++)
        if (fork() == 0)
            break;
    for (;;)
        syscall(250, 0, 0, 0, 0, 0); /* keyctl, denied (SEC-4) */
}
EOF
check "build the attacker" gcc -O2 -o "$p/flood" "$T/flood.c"
check "start a box held to 0.1 processor that loops on a denied call" \
    gb run "$p" -d --restart never --cpus 0.1 -- /app/flood
check "the denial is reported" wait_for 20 why_has flood "tried to use keyctl"
sleep 1
monitor=$(monitors | head -1)
check "the monitor has a group of its own, not the shared one" \
    sh -c "! grep -qx '$monitor' '$CG/shims/cgroup.procs'"
ticks() { awk '{ print $14 + $15 }' "/proc/$monitor/stat"; }
box_us() { awk '$1 == "usage_usec" { print $2 }' "$CG"/boxes/*/cpu.stat; }
hz=$(getconf CLK_TCK)
t0=$(ticks); b0=$(box_us)
sleep 5
t1=$(ticks); b1=$(box_us)
monitor_ms=$(((t1 - t0) * 1000 / hz))
box_ms=$(((b1 - b0) / 1000))
echo "  over 5 s: monitor ${monitor_ms} ms, box ${box_ms} ms (limit 500 ms)"
check "the box itself stays within its limit" [ "$box_ms" -le 750 ]
# 10% for the kernel's accounting periods and tick resolution.
check "the monitor does not spend more processor time for the box than the box may use" \
    [ "$monitor_ms" -le 550 ]
gb rm flood >/dev/null

# The group of an ended monitor is removed once it is old enough not to be one
# a new monitor is about to join (aged here instead of waiting a minute).
no_monitor_groups() { [ -z "$(find "$CG/monitors" -mindepth 1 -maxdepth 1 -type d)" ]; }
wait_for 10 sh -c "! grep -q . $CG/monitors/*/cgroup.procs 2>/dev/null"
touch -d '2 minutes ago' "$CG"/monitors/*
check "the ended monitor's group is removed" wait_for 10 no_monitor_groups

finish
