#!/bin/bash
# Coordinator review CR-C (2026-11-29): since RT1-2 a box's monitor is held to
# a processor limit tied to the box's own, and its watchdog (FAIL-2) stops a
# box whose monitor's loop stands still for 20 s. A box with the smallest
# allowed limit (--cpus 0.01) that keeps its monitor busy (many different
# refused file calls, a lot of output) must not be stopped as stalled.
# Bounded: one box, about 50 s.
. "$(dirname "$0")/lib.sh"
start_daemon

p=$(project tiny)
cat >"$p/main.py" <<'EOF'
import os, sys
i = 0
while True:
    i += 1
    for place in ("/usr", "/etc", "/opt"):
        try:
            open(f"{place}/refused-{i}", "w")
        except OSError:
            pass
    sys.stdout.write(("line %d " % i) * 100 + "\n")
    sys.stdout.flush()
EOF
check "start a box held to 0.01 processor that keeps its monitor busy" \
    gb run "$p" -d --restart never --cpus 0.01 -- python3 /app/main.py
check "it writes" wait_for 60 logs_have tiny "line 1 "
sleep 45
check "it is still running after 45 s" state_is tiny running
lacks "it was not stopped as stalled" "$(gb why tiny 2>&1)" "stopped responding"
gb rm tiny >/dev/null

finish
