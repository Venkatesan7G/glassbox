#!/bin/bash
# The core: boxes survive it (REL-1), it converges (REL-2), operations can be
# repeated (REL-3), it listens only locally (SEC-6), it checks who is asking
# (SEC-6, SEC-7), and deleting cleans up.
. "$(dirname "$0")/lib.sh"
here=$(cd "$(dirname "$0")" && pwd)
start_daemon

ticker='import time
i = 0
while True:
    print("tick", i, flush=True)
    i += 1
    time.sleep(0.05)'
app() {
    d=$(project "$1")
    printf '%s\n' "${2:-$ticker}" >"$d/main.py"
    echo "$d"
}
ticks() { gb logs "$1" 2>/dev/null | awk '/^tick/ { print $2 }'; }
more_ticks_than() { [ "$(ticks "$1" | wc -l)" -gt "$2" ]; }
unbroken() {
    ticks "$1" | awk 'NR == 1 { first = $1 } $1 != NR - 1 + first { bad = 1 } END { exit bad || NR == 0 }'
}
shim_of() {
    init=$(box_init "$1") && awk '/^PPid:/ { print $2 }' "/proc/$init/status"
}
sleep_s() { python3 -c "import time; time.sleep($1)"; }

check "start a ticking box" gb run "$(app survivor)" -d
check "it produces output" wait_for 20 more_ticks_than survivor 10
check "start a box that will end while the service is away" \
    gb run "$(app shortlived 'import time; time.sleep(2); print("bye"); raise SystemExit(4)')" -d --restart never
init=$(box_init survivor)

# SEC-6: no network socket in the service or the monitors.
inodes() { awk 'FNR > 1 { print $10 }' /proc/net/tcp /proc/net/tcp6 /proc/net/udp /proc/net/udp6 /proc/net/raw /proc/net/raw6 2>/dev/null; }
sockets_of() { ls -l "/proc/$1/fd" | sed -n 's/.*socket:\[\([0-9]*\)\]/\1/p'; }
for pid in $DAEMON $(shim_of survivor); do
    mine=$(sockets_of $pid)
    if [ -z "$mine" ]; then
        fail "SEC-6 could not list the sockets of $pid"
    elif printf '%s\n' "$mine" | grep -qxF -f <(inodes); then
        fail "SEC-6 process $pid has a network socket"
    else
        pass "SEC-6 process $pid has only local sockets"
    fi
done
equals "SEC-6 the socket is only for root" "$(stat -c '%a %U %F' "$SOCK")" "600 root socket"

# REL-1: the service is killed outright.
kill -9 "$DAEMON"
wait "$DAEMON" 2>/dev/null
DAEMON=
before=$init
sleep_s 3
check "REL-1 the box keeps running without the service" test -e "/proc/$before"
start_daemon
check "REL-1 after the restart it is still running" wait_for 20 state_is survivor running
equals "REL-1 it is the same process" "$(box_init survivor)" "$before"
equals "REL-1 it was not restarted" "$(gb ps | awk '$1 == "survivor" { print $5 }')" 0
n=$(ticks survivor | wc -l)
check "its output keeps arriving" wait_for 20 more_ticks_than survivor $((n + 20))
check "REL-1 no line lost or repeated across the service restart" unbroken survivor
check "REL-2 an exit that happened meanwhile is recorded" wait_for 30 state_is shortlived exited
has "with its code" "$(gb why shortlived)" "exit code 4"
has "and its last words" "$(gb why shortlived)" "| bye"

# A clean stop of the service, then start.
stop_daemon
check "the box survives a normal service stop" test -e "/proc/$before"
start_daemon
check "and is found again" wait_for 20 state_is survivor running

# A second service on the same data refuses to start.
out=$(timeout 20 "$BIN/glassboxd" --data-dir "$T/data" --runtime-dir "$T/run3" \
    --socket "$T/run3/s.sock" --cgroup-root "$CG" 2>&1)
equals "two services never share the data" "$?" 1
has "and the reason is given" "$out" "already using"

# The monitor is killed: the box must not continue unsupervised (FAIL-2).
shim=$(shim_of survivor)
kill -9 "$shim"
check "FAIL-2 without its monitor the box dies" wait_for 10 sh -c "! test -e /proc/$before"
check "REL-2 the box is started again" wait_for 30 why_has survivor "[restarted]"
check "and runs" wait_for 30 state_is survivor running
why=$(gb why survivor)
has "FAIL-1 the loss is an event" "$why" "while glassbox was not watching"
has "FAIL-4 unknown lost output is stated" "$why" "how many lines cannot be known"

# As after a reboot: service, monitor, box and runtime files all gone.
shim=$(shim_of survivor)
init=$(box_init survivor)
stop_daemon -9
kill -9 "$shim"
check "the box is gone" wait_for 10 sh -c "! test -e /proc/$init"
# A fresh runtime folder, as /run is after a reboot.
mv "${T:?}/run" "${T:?}/run.before-reboot"
for g in "$CG"/boxes/*/; do wait_for 5 rmdir "$g"; done
start_daemon
check "REL-2 after a 'reboot' the wanted box is running again" wait_for 30 state_is survivor running
refute "REL-2 a finished box is not started again" state_is shortlived running

# FAIL-2: with nobody to end it from outside, a box still dies with its
# monitor. The app prints nothing, so a closed output pipe cannot end it.
check "start a silent box" gb run "$(app silent 'import time; time.sleep(600)')" -d --restart never
shim=$(shim_of silent)
init=$(box_init silent)
stop_daemon
check "it runs on without the service" test -e "/proc/${init:?}"
kill -9 "${shim:?}"
check "FAIL-2 a box dies with its monitor while the service is stopped" \
    wait_for 10 sh -c "! test -e /proc/$init"
start_daemon
check "remove the silent box" gb rm silent

# REL-3: repeating operations.
check "stop" gb stop survivor
out=$(gb stop survivor)
equals "REL-3 stop again succeeds" "$?" 0
has "and says so" "$out" "was not running"
sleep_s 2
equals "a stopped box stays stopped" "$(state survivor)" stopped
check "run again" gb run "$T/projects/survivor" -d
first=$(box_init survivor)
check "run once more replaces the box" gb run "$T/projects/survivor" -d
equals "REL-3 there is one box of that name" "$(gb ps | grep -c '^survivor ')" 1
refute "the replaced process is gone" test -e "/proc/$first"
has "the user is told that box-saved files were discarded" "$(gb why survivor)" "fresh copy"
out=$(python3 "$here/api.py" "$SOCK" replay "$(app replay)")
has "REL-3 a repeated request id does not start twice" "$out" "same_start=True"

# SEC-7 and the agent role.
refute "SEC-7 an agent cannot stop a box" gb stop survivor --agent
refute "SEC-7 an agent cannot remove a box" gb rm survivor --agent
equals "the box still runs" "$(state survivor)" running
refute "an agent cannot replace a person's box" gb run "$T/projects/survivor" -d --agent
equals "the box is untouched" "$(state survivor)" running
check "an agent may run its own box" gb run "$(app agentbox)" -d --agent
check "an agent may read" gb why agentbox --agent
for class in sensitive isolation-breaking; do
    out=$(python3 "$here/api.py" "$SOCK" approve survivor $class agent)
    has "SEC-7 an agent cannot approve a $class grant" "$out" "Agents cannot approve"
done
has "SEC-7 the attempts are events" "$(gb why survivor)" "[denied.api]"
out=$(python3 "$here/api.py" "$SOCK" forge survivor)
has "the API refuses unknown requests" "$out" "could not be understood"
out=$(python3 "$here/api.py" "$SOCK" nohello survivor)
has "the API requires an introduction" "$out" "did not introduce itself"

# An app that ignores the request to end is killed after the grace period.
stop_daemon
start_daemon --stop-grace-ms 1000
check "start an app that ignores SIGTERM" gb run "$(app stubborn 'import signal, time
signal.signal(signal.SIGTERM, signal.SIG_IGN)
print("ready", flush=True)
time.sleep(600)')" -d
check "it is ready" wait_for 20 logs_have stubborn ready
stubborn=$(box_init stubborn)
check "stop it" gb stop stubborn
refute "no process of the box remains" test -e "/proc/${stubborn:-self}"
equals "it is stopped" "$(state stubborn)" stopped
has "the record shows it was killed" "$(gb why stubborn)" "signal 9"

# FAIL-1: why a monitor failed is recorded for its box. A folder in the place
# of its socket makes its clean-up fail after the box has ended.
before=$(ls "$T/run/shims")
check "start a box whose monitor will fail" gb run "$(app faulty)" -d --restart never
sock=$(ls "$T/run/shims" | grep -vxF "$before" | grep '\.sock$')
check "it produces output" wait_for 20 more_ticks_than faulty 1
rm "$T/run/shims/${sock:?}" && mkdir "$T/run/shims/$sock"
check "stop it" gb stop faulty
check "FAIL-1 the monitor's reason is an event of the box" \
    wait_for 15 why_has faulty "removing its socket failed"
has "FAIL-1 so is how its process ended" "$(gb why faulty)" "process watching this box ended"
rmdir "$T/run/shims/$sock"
equals "the failure report is consumed" "$(ls "$T/run/shims" | grep -c fault)" 0

# A user listed as agent stays one whatever it claims.
stop_daemon
start_daemon --agent-uid 0
out=$(python3 "$here/api.py" "$SOCK" approve survivor sensitive human)
has "SEC-7 a listed agent cannot claim to be a person" "$out" "Agents cannot approve"
refute "SEC-7 nor remove a box" gb rm survivor
stop_daemon

# Peer credentials with a socket group.
start_daemon --socket-group 4242
chmod 755 "$T/projects"
# The programs and the socket must be reachable by that user.
as() {
    u=$1
    c=$2
    shift 2
    setpriv --reuid "$u" --regid "$u" --clear-groups -- \
        timeout 60 "$BIN/glassbox" "$c" --socket "$SOCK" "$@"
}
out=$(as 5555 ps 2>&1)
equals "SEC-6 a user outside the group cannot connect" "$?" 1
has "and is told what to do" "$out" "socket group"
check "a group member can connect" as 4242 ps
lacks "SEC-6 other users' boxes are hidden" "$(as 4242 ps 2>&1)" survivor
refute "another user's box cannot be read" as 4242 logs survivor
refute "nor stopped" as 4242 stop survivor
refute "nor removed" as 4242 rm survivor
equals "it still runs" "$(state survivor)" running
out=$(as 4242 run "$T/projects/survivor" -d --name stolen 2>&1)
equals "another user's folder is refused" "$?" 1
has "as a sensitive grant" "$out" "belongs to another user"
own=$(project mine)
echo 'import time; print("own box"); time.sleep(30)' >"$own/main.py"
chown -R 4242:4242 "$own"
check "a user runs their own project" as 4242 run "$own" -d
has "and sees it" "$(as 4242 ps 2>&1)" mine
# The project is read with the caller's rights, not the service's.
half=$(project half)
echo 'print("x")' >"$half/main.py"
echo "root only" >"$half/private"
chown 4242:4242 "$half" "$half/main.py"
chmod 600 "$half/private"
out=$(as 4242 run "$half" -d 2>&1)
equals "a file the user cannot read is not copied by the service" "$?" 1
has "and the reason is shown" "$out" "could not be copied"
refute "the content reached no box" grep -rqs "root only" "$T/data/boxes"
for f in "$T/data/state.db" "$T/data/projects"; do
    refute "history is private: $f" setpriv --reuid 4242 --regid 4242 --clear-groups -- head -c1 "$f"
done

# Deleting.
dirs=$(ls "$T/data/boxes" | wc -l)
check "remove a running box" gb rm survivor
out=$(gb rm survivor)
equals "REL-3 removing again succeeds" "$?" 0
has "and says so" "$out" "already removed"
lacks "it is gone from ps" "$(gb ps)" "survivor "
equals "its files are deleted" "$(ls "$T/data/boxes" | wc -l)" $((dirs - 1))
refute "its logs are deleted" gb logs survivor
has "the last run record is kept" "$(gb why survivor)" "was removed"
# --user and --yes: "mine" is user 4242's, and deleting another user's box needs a
# confirmation naming that user (owner decisions 2026-11-30, RT3-4; test_23).
# The user id is the column after LOST LINES (a weaker tier is two words).
for e in $(gb ps | awk 'NR > 1 { o = ($5 ~ /^[(]/) ? 1 : 0; print $1 ":" $(7 + o) }'); do
    check "remove ${e%%:*}" gb rm "${e%%:*}" --user "${e#*:}" --yes
done
equals "no box files remain" "$(ls "$T/data/boxes" | wc -l)" 0
equals "no unused software copy remains" "$(ls "$T/data/closures" | wc -l)" 0
check "no monitor or socket remains" wait_for 10 sh -c \
    "[ \$(ls '$T/run/shims' | wc -l) -eq 0 ] && [ \$(cat '$CG'/shims/cgroup.procs '$CG'/monitors/*/cgroup.procs 2>/dev/null | wc -l) -eq 0 ]"
equals "no resource group remains" "$(find "$CG/boxes" -mindepth 1 -type d | wc -l)" 0
equals "no mount was left on the machine" "$(grep -c "$T" /proc/mounts)" 0

# Run records expire.
stop_daemon
start_daemon --keep-records-seconds 0
refute "an expired record is gone" gb why survivor

finish
