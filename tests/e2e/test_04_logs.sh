#!/bin/bash
# The log pipeline: never blocks the app (FST-2), counts every lost line
# (FAIL-4) and fails visibly when storage fails (FAIL-3).
. "$(dirname "$0")/lib.sh"

# A small buffer makes overflow certain.
start_daemon --buffer-lines 2000

# The app writes N numbered lines as fast as it can, then says how long it took.
writer='import sys, time
n = int(sys.argv[1])
start = time.time()
out = sys.stdout
for i in range(n):
    out.write("line %d\n" % i)
out.flush()
sys.stderr.write("wrote %d in %.2f s\n" % (n, time.time() - start))'

app() {
    d=$(project "$1")
    printf '%s\n' "$writer" >"$d/main.py"
    echo "$d"
}
# Reads "lines written: N, lost: M" from why. A project is named after its
# folder (owner decision F8), here the box's.
counts() { gb why "$1" --project "${2:-$1}" | sed -n 's/.*lines written: \([0-9]*\), lost: \([0-9]*\).*/\1 \2/p'; }
# The app's lines on both streams; messages of glassbox itself are left out.
output() { gb logs "$1" --project "${2:-$1}" 2>&1; }
stored() { output "$@" | grep -cE '^(line|wrote|tick) '; }

d=$(app fast)
check "run an app that writes 300000 lines" gb run "$d" -d --restart never -- python3 main.py 300000
check "it ends" wait_for 60 state_is fast exited
read -r total lost <<<"$(counts fast)"
equals "every written line is counted" "$total" 300001
have=$(stored fast)
equals "FAIL-4 stored + lost = written ($have + $lost)" "$((have + lost))" 300001
if [ "$lost" -gt 0 ]; then
    pass "the small buffer overflowed ($lost lost), so the loss path ran"
    has "FAIL-4 a logs.lost event says so" "$(gb why fast)" "[logs.lost]"
    has "FAIL-4 logs shows the count" "$(gb logs fast --tail 1 2>&1)" "$lost log lines of this box were lost"
    equals "FAIL-4 ps shows the count" "$(gb ps | awk '$1 == "fast" { print $6 }')" "$lost"
else
    fail "no line was lost: the loss path was not exercised"
fi
dupes=$(output fast | sort | uniq -d | wc -l)
equals "no line is stored twice" "$dupes" 0

# FST-2: the service is frozen, so nothing is stored; the app must still finish.
d=$(app frozen)
echo 'import time; time.sleep(1.5); exec(open("main.py").read()); open("/tmp/x","w")' >"$d/late.py"
check "run an app that will write while the service is frozen" \
    gb run "$d" -d --restart never -- python3 late.py 200000
init=$(box_init frozen)
kill -STOP "$DAEMON"
check "FST-2 the app finishes although nothing reads its logs" wait_for 30 test ! -e "/proc/$init"
kill -CONT "$DAEMON"
check "the end is recorded afterwards" wait_for 60 state_is frozen exited
read -r total lost <<<"$(counts frozen)"
equals "all lines are counted" "$total" 200001
equals "FAIL-4 stored + lost = written after a freeze" "$(($(stored frozen) + lost))" 200001
has "the app's last line survived" "$(output frozen)" "wrote 200000 in"

# Running again shows only the new output.
d=$(project again)
echo 'print("old words")' >"$d/main.py"
gb run "$d" --restart never >/dev/null 2>&1
echo 'print("new words")' >"$d/main.py"
out=$(gb run "$d" --restart never 2>/dev/null)
equals "run shows only the output of this start" "$out" "new words"
has "logs still has both" "$(gb logs again)" "old words"

# FAIL-3: storage fails for one project; apps keep running, and it is visible.
today=$(date -u +%F)
mkdir -p "$T/data/projects/0/broken/$today.db"
d=$(app blocked)
cat >"$d/slow.py" <<'EOF'
import time
for i in range(100):
    print("tick", i, flush=True)
    time.sleep(0.1)
EOF
check "run a box while its history cannot be stored" \
    gb run "$d" -d --project broken --restart never -- python3 slow.py
visible() { gb ps 2>&1 | grep -q "History storage is unavailable since"; }
check "FAIL-3 ps shows that storage is unavailable, and since when" wait_for 20 visible
equals "FAIL-3 the app keeps running" "$(state blocked)" running
has "FAIL-3 an event is raised" "$(cat "$T/daemon.log")" "History storage became unavailable"
d=$(app healthy)
check "run another project's box during the outage" \
    gb run "$d" -d --restart never -- python3 main.py 10
check "its end is recorded although another project cannot be stored" \
    wait_for 20 state_is healthy exited
rmdir "$T/data/projects/0/broken/$today.db"
check "storage recovers" wait_for 30 sh -c "! '$BIN/glassbox' ps --socket '$SOCK' 2>&1 | grep -q 'History storage is unavailable'"
check "the box ends" wait_for 40 state_is blocked exited
read -r total lost <<<"$(counts blocked broken)"
equals "FAIL-4 no line vanished during the outage" "$(($(stored blocked broken) + lost))" 100
has "recovery is recorded" "$(cat "$T/daemon.log")" "History storage works again"

# Live output, search, tail and /dev/stderr.
d=$(project live)
cat >"$d/main.py" <<'EOF'
import time
print("first", flush=True)
time.sleep(1)
print("needle in the haystack", flush=True)
open("/dev/stderr", "w").write("through dev stderr\n")
print("no newline at the end", end="")
EOF
out=$(gb run "$d" --restart never 2>&1)
has "run shows live output" "$out" "needle in the haystack"
has "output written through /dev/stderr arrives" "$out" "through dev stderr"
has "an unfinished last line is kept" "$out" "no newline at the end"
equals "search finds only matches" "$(gb logs live --search needle 2>/dev/null)" "needle in the haystack"
equals "tail limits the output" "$(gb logs live --tail 2 2>&1 | wc -l)" 2
d=$(project follow)
cp "$T/projects/blocked/slow.py" "$d/main.py"
check "start a ticking box" gb run "$d" -d --restart never
out=$(gb logs follow -f 2>/dev/null)
equals "logs -f follows to the end without gaps or repeats" \
    "$(printf '%s\n' "$out" | grep -c '^tick')" 100
equals "in order" "$(printf '%s\n' "$out" | grep '^tick' | awk '{ print $2 }' | paste -sd, -)" \
    "$(seq 0 99 | paste -sd, -)"

# Output with terminal control codes cannot drive the user's terminal.
d=$(project escapes)
echo 'print("\x1b[2Jcleared")' >"$d/main.py"
out=$(gb run "$d" --restart never 2>/dev/null)
equals "control characters are neutralised" "$out" "?[2Jcleared"

finish
