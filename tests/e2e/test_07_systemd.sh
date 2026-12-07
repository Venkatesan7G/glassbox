#!/bin/bash
# The shipped service unit: boxes survive a restart and an upgrade of the
# service under systemd (REL-1), and the idle service is small (FST-3). Also
# records start times (FST-1).
. "$(dirname "$0")/lib.sh"
here=$(cd "$(dirname "$0")" && pwd)

UNIT=glassbox-e2e-systemd
unit_file=/run/systemd/system/$UNIT.service
CG=/sys/fs/cgroup/system.slice/$UNIT.service
mkdir -p "$T/bin"
chmod 755 /srv/glassbox-e2e "$T"
cp "$BIN/glassboxd" "$BIN/paddock-init" "$T/bin/"
# The shipped unit, with only the program and its folders changed.
sed "s|^ExecStart=.*|ExecStart=$T/bin/glassboxd --data-dir $T/data --runtime-dir $T/run --socket $SOCK|" \
    "$here/../../crates/paddock-core/dist/glassbox.service" >"$unit_file"
remove_unit() {
    for b in $(gb ps 2>/dev/null | awk 'NR > 1 && NF > 4 { print $1 }'); do
        gb rm "$b" >/dev/null 2>&1
    done
    systemctl stop $UNIT 2>/dev/null
    rm -f /run/systemd/system/glassbox-e2e-systemd.service
    systemctl daemon-reload
}
trap 'remove_unit; cleanup' EXIT

systemctl daemon-reload
check "the service starts" systemctl start $UNIT
up() { gb ps >/dev/null 2>&1; }
main_pid() { systemctl show -p MainPID --value $UNIT; }
check "it answers" wait_for 20 up
check "it uses its own delegated resource group" test -d "$CG/boxes"
check "the daemon sits in the core subgroup" grep -qx "$(main_pid)" "$CG/core/cgroup.procs"

rss() { awk '/^VmRSS:/ { print $2 }' "/proc/$(main_pid)/status"; }
sleep_s() { python3 -c "import time; time.sleep($1)"; }
sleep_s 5
idle=$(rss)
echo "  MEASURE FST-3 core idle RSS, fresh: $idle KB"

p=$(project steady)
cat >"$p/main.py" <<'PY'
import time
i = 0
while True:
    print("tick", i, flush=True)
    i += 1
    time.sleep(0.05)
PY
ticks() { gb logs steady 2>/dev/null | awk '/^tick/ { print $2 }'; }
more_than() { [ "$(ticks | wc -l)" -gt "$1" ]; }
check "start a box" gb run "$p" -d
init=$(box_init steady)
first_pid=$(main_pid)
check "restart the service" systemctl restart $UNIT
check "it answers again" wait_for 20 up
refute "the daemon is a new process" test "$(main_pid)" = "$first_pid"
check "REL-1 the box survived the restart" test -e "/proc/$init"
equals "and is the same process" "$(box_init steady)" "$init"
check "and is running" wait_for 10 state_is steady running

# An upgrade: new program files, then a restart.
for f in glassboxd paddock-init; do
    cp "$BIN/$f" "$T/bin/$f.new" && mv "$T/bin/$f.new" "$T/bin/$f"
done
check "restart after replacing the programs" systemctl restart $UNIT
check "it answers after the upgrade" wait_for 20 up
check "REL-1 the box survived the upgrade" test -e "/proc/$init"
n=$(ticks | wc -l)
check "its output still arrives" wait_for 20 more_than $((n + 10))
check "a new box starts with the new programs" gb run "$(project steady)" -d --name fresh
all=$(ticks)
if [ -n "$all" ] && printf '%s\n' "$all" | awk '$1 != NR - 1 { bad = 1 } END { exit bad }'; then
    pass "no line lost or repeated over restart and upgrade"
else
    fail "lines are missing or repeated"
fi
check "remove the second box" gb rm fresh
check "stop the service" systemctl stop $UNIT
check "REL-1 the box survives a stopped service" test -e "/proc/$init"
check "start it again" systemctl start $UNIT
check "the box is found" wait_for 20 state_is steady running
check "stop the box" gb stop steady
check "remove it" gb rm steady

# FST-1: start times of a small Python program.
p=$(project quick)
echo 'pass' >"$p/main.py"
python3 "$here/measure.py" "$SOCK" "$p" >"$T/timings" 2>&1
equals "21 timed starts succeed" "$?" 0
sed 's/^/  MEASURE FST-1 /' "$T/timings"
sleep_s 5
after=$(rss)
echo "  MEASURE FST-3 core idle RSS, after the starts: $after KB"
if [ -n "$idle" ] && [ -n "$after" ] && [ "$idle" -lt 51200 ] && [ "$after" -lt 51200 ]; then
    pass "FST-3 idle memory is below 50 MB"
else
    fail "FST-3 idle memory" "$idle KB then $after KB"
fi
check "remove it" gb rm quick

finish
