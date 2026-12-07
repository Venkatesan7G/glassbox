#!/bin/bash
# Measurement, not a test (not run by run.sh): the cost of TRN-1 observation
# on a file-heavy app with its files inside /app (STATUS.md, Measurements).
# Every open and unlink in a box is reported to its monitor and let through;
# stat is not watched. The same program runs on the machine as the control.
#
#   sh scripts/vm.sh 'cargo build -q --workspace && bash tests/e2e/bench_files.sh'
#
# CPUS=0.1 runs the boxes with that processor limit (coordinator CR-C), which
# also limits their monitor; the log flood then shows how far log draining
# keeps up (lines stored and lost, FAIL-4).
. "$(dirname "$0")/lib.sh"
start_daemon

p=$(project files)
cat >"$p/bench.py" <<'EOF'
import os, sys, time
d, n, rounds = sys.argv[1], 2000, 5
os.makedirs(d, exist_ok=True)
for i in range(n):
    with open(f"{d}/f{i}", "w") as f:
        f.write("x" * 100)
def per_op(fn, ops):
    t = time.perf_counter(); fn(); return (time.perf_counter() - t) / ops * 1e6
def opens():
    for _ in range(rounds):
        for i in range(n):
            with open(f"{d}/f{i}") as f:
                f.read()
def stats():
    for _ in range(rounds):
        for i in range(n):
            os.stat(f"{d}/f{i}")
def creates():
    for i in range(n):
        q = f"{d}/n{i}"
        open(q, "w").close()
        os.unlink(q)
print("open+read+close %.2f us, stat %.2f us, create+unlink %.2f us" % (
    per_op(opens, rounds * n), per_op(stats, rounds * n), per_op(creates, n)), flush=True)
EOF

for run in 1 2 3; do
    echo "  machine (control), run $run: $(python3 "$p/bench.py" "$T/control-$run")"
done
for run in 1 2 3; do
    gb rm files >/dev/null 2>&1
    gb run "$p" -d --name files --restart never ${CPUS:+--cpus "$CPUS"} -- python3 /app/bench.py /app/data >/dev/null
    if wait_for 120 logs_have files "create+unlink"; then
        echo "  box, run $run: $(gb logs files | grep -o 'open+read+close.*')"
        pass "box run $run"
    else
        fail "box run $run did not finish" "$(gb logs files 2>&1 | tail -5)"
    fi
done

# Log flood: 200000 short lines as fast as the box can write them.
gb rm files >/dev/null 2>&1
began=$SECONDS
gb run "$p" -d --name flood --restart never ${CPUS:+--cpus "$CPUS"} -- python3 -c 'for i in range(200000): print(i)' >/dev/null
if wait_for 300 state_is flood exited; then
    stored=$(gb logs flood 2>/dev/null | wc -l)
    lost=$(gb ps | awk '$1 == "flood" { print }')
    echo "  log flood: ended after $((SECONDS - began)) s; $stored lines shown; ps: $lost"
    pass "log flood"
else
    fail "the log flood did not end"
fi

finish
