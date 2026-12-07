#!/bin/bash
# SEC-8, FAIL-2: each step of building a box fails closed. Runs the ignored
# driver tests of paddock-isolation-ns.
#
# A box whose reported system calls nobody answers waits for ever, so the run
# has a time limit: a hang is a failure, never a blocked e2e run. `timeout`
# signals its whole process group, which includes the test boxes' init.
. "$(dirname "$0")/lib.sh"

LIMIT=600
mkdir -p "$T"
chmod 755 /srv/glassbox-e2e "$T"
out=$(GLASSBOX_DRIVER_DIR="$T/driver" GLASSBOX_DRIVER_CGROUP="$CG" GLASSBOX_INIT="$BIN/paddock-init" \
    timeout -k 10 "$LIMIT" \
    cargo test -q -p paddock-isolation-ns --test driver -- --ignored --test-threads=1 2>&1)
status=$?
count=$(printf '%s\n' "$out" | sed -n 's/^test result: [a-zA-Z]*\. \([0-9]*\) passed.*/\1/p')
# Every test must have run and passed, none skipped.
expected=$(grep -c '^#\[test\]' "$(dirname "$0")/../../crates/paddock-isolation-ns/tests/driver.rs")
if [ $status -eq 124 ] || [ $status -eq 137 ]; then
    fail "driver tests did not finish within $LIMIT s (a box hangs)" "$(printf '%s\n' "$out" | tail -30)"
elif [ $status -eq 0 ] && [ "${count:-0}" -eq "$expected" ]; then
    PASSED=$count
    echo "  PASS $count driver tests"
else
    fail "driver tests (status $status, ${count:-0} of $expected passed)" "$(printf '%s\n' "$out" | tail -30)"
fi
finish
