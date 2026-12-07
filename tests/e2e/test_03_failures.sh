#!/bin/bash
# Nothing fails silently (FAIL-1), a box that cannot be fully built does not
# start (SEC-8, FAIL-2), limits are enforced and reported, sensitive folders
# are refused (DESIGN §6.2) and warnings carry a fix (USE-3).
. "$(dirname "$0")/lib.sh"
start_daemon

app() { # app <name> <python code>
    d=$(project "$1")
    printf '%s\n' "$2" >"$d/main.py"
    echo "$d"
}
run_app() { # run_app <name> <python code> [options]
    d=$(app "$1" "$2")
    shift 2
    gb run "$d" -d "$@"
}

# A command that does not exist.
d=$(app nocmd 'pass')
out=$(gb run "$d" -d -- no-such-program 2>&1)
equals "run fails for a missing command" "$?" 1
has "the error is shown with a fix (USE-3)" "$out" "Fix:"
why=$(gb why nocmd)
has "FAIL-1 an event explains it" "$why" "[box.start_failed]"
equals "SEC-8 the box is failed, not running" "$(state nocmd)" failed
refute "SEC-8 no resource group remains" sh -c "[ \$(ls -d $CG/boxes/*/ 2>/dev/null | wc -l) -gt 0 ]"
d=$(app badbin 'pass')
printf '#!/no/such/interpreter\n' >"$d/script"
chmod +x "$d/script"
out=$(gb run "$d" -d -- /app/script 2>&1)
has "SEC-8 a program that cannot be executed stops the start" "$out" 'step "start the app"'

# A package that is not installed.
d=$(app nopkg 'pass')
out=$(gb run "$d" -d -- definitely-missing-program 2>&1)
has "an unavailable program is explained" "$out" "Fix:"

# Crashes, restarts and their reasons.
check "start an app that fails" run_app crasher 'import sys; print("about to fail"); sys.exit(3)'
check "it is restarted with backoff" wait_for 20 why_has crasher "[restarted]"
why=$(gb why crasher)
has "the exit is an event with the code" "$why" "exit code 3"
has "why shows the last output" "$why" "about to fail"
check "a successful app is not restarted" run_app once 'print("done")'
check "it ends" wait_for 20 state_is once exited
sleep_s() { python3 -c "import time; time.sleep($1)"; }
sleep_s 2.5
lacks "no restart after success" "$(gb why once)" "[restarted]"
check "start an app that segfaults" run_app segv 'import ctypes; ctypes.string_at(0)' --restart never
check "it ends" wait_for 20 state_is segv exited
why=$(gb why segv)
has "a crash names the signal" "$why" "signal 11"
has "the runtime's crash report is in the output" "$why" "Fatal Python error"

# Node writes a report file when it runs out of its own heap.
d=$(project nodecrash)
echo 'const a = []; for (;;) a.push(new Array(1e5).fill(1));' >"$d/index.js"
check "start a Node app that exhausts its heap" gb run "$d" -d --restart never \
    --env 'NODE_OPTIONS=--max-old-space-size=20 --report-on-fatalerror --report-directory=/var/crash'
check "it ends" wait_for 60 state_is nodecrash exited
has "DESIGN 7.4 the crash report file is collected" "$(gb why nodecrash)" "Crash report report."

check "start an app that leaves seven crash files" run_app manyreports 'for n in range(7):
    open("/var/crash/r%d" % n, "w").write("x")
raise SystemExit(1)' --restart never
check "it ends" wait_for 30 state_is manyreports exited
check "FAIL-4 crash files left out are counted"     wait_for 10 why_has manyreports "2 were not added to the crash record"

refute "an unknown command fails" gb frobnicate
check "FAIL-1 a command that is not understood is recorded" \
    wait_for 10 grep -q 'cli.usage_error .*no command "frobnicate"' "$T/daemon.log"
refute "an unknown option fails" gb ps --frobnicate
check "FAIL-1 so is an unknown option" \
    wait_for 10 grep -q 'cli.usage_error .*unknown option --frobnicate' "$T/daemon.log"

# Memory limit (negative test: the box cannot exceed memory.max unnoticed).
check "start a memory hog with 64M" run_app hog 'x = []
while True: x.append(bytearray(8 * 1024 * 1024))' --memory 64M --restart never
check "it ends" wait_for 30 state_is hog exited
why=$(gb why hog)
has "oom_killed event" "$why" "[oom_killed]"
has "why says out of memory" "$why" "out of memory: yes"
has "the summary suggests more memory" "$why" "--memory"
peak=$(printf '%s' "$why" | sed -n 's/.*peak memory \([0-9]*\) MB.*/\1/p' | head -1)
if [ "${peak:-999}" -le 64 ]; then pass "memory stayed within the limit (${peak} MB)"; else fail "peak memory" "$peak"; fi

# Processor limit.
check "start a busy loop with a small processor share" run_app spin 'while True: pass' --cpus 0.1
check "cpu_throttled event" wait_for 30 why_has spin "[cpu_throttled]"
g=$(grep -l . "$CG"/boxes/*/cgroup.procs | head -1)
has "the limit is set on the box" "$(cat "$CG"/boxes/*/cpu.max)" "10000 100000"
check "stop it" gb stop spin

# Process limit.
check "start a fork storm with --pids 10" run_app forks 'import os, time
n = 0
try:
    for i in range(100):
        if os.fork() == 0:
            time.sleep(30); os._exit(0)
        n += 1
except OSError as e:
    print("refused after", n, flush=True)
time.sleep(30)' --pids 10
check "the extra processes are refused" wait_for 20 logs_have forks "refused after"
made=$(gb logs forks | awk '/refused after/ { print $3 }')
if [ "${made:-100}" -lt 10 ]; then pass "only $made processes were created"; else fail "process limit" "$made"; fi
check "pids.limit event" wait_for 20 why_has forks "[pids.limit]"
check "stop it" gb stop forks

# Temporary space.
check "start an app that fills /tmp" run_app tmpfill 'import time
f = open("/tmp/big", "wb")
try:
    while True: f.write(b"x" * 1048576); f.flush()
except OSError as e:
    print("write failed", e.errno, flush=True)
time.sleep(30)'
check "the write fails inside the box" wait_for 30 logs_have tmpfill "write failed 28"
check "disk_quota event" wait_for 20 why_has tmpfill "[disk_quota]"
check "stop it" gb stop tmpfill

# The other temporary spaces are watched too.
check "start an app that fills its home folder" run_app homefill 'import time
f = open("/home/app/big", "wb")
try:
    while True: f.write(b"x" * 1048576); f.flush()
except OSError as e:
    print("write failed", e.errno, flush=True)
time.sleep(30)'
check "disk_quota event for /home/app" wait_for 30 why_has homefill "temporary space /home/app"
check "stop it" gb stop homefill

# Repeated denied calls are all accounted for.
check "start an app repeating a denied call" run_app noisy 'import ctypes
libc = ctypes.CDLL(None)
for i in range(500): libc.ptrace(0, 0, 0, 0)
print("done", flush=True)'
check "it ends" wait_for 20 state_is noisy exited
why=$(gb why noisy)
has "the first denial is reported at once" "$why" "tried to use ptrace"
has "TRN-1 the 499 repeats are counted" "$why" "Blocked ptrace 499 more times"

# Sensitive and isolation-breaking sources.
for path in /etc / /root /home /proc /var/lib /var/log /root/.bashrc; do
    out=$(gb run "$path" -d --name sensitive -- true 2>&1)
    equals "running $path is refused" "$?" 1
done
mkdir -p "$T/withkeys/.ssh"
echo key >"$T/withkeys/.ssh/id_rsa"
out=$(gb run "$T/withkeys" -d -- true 2>&1)
has "a project containing .ssh is refused" "$out" "keys or passwords"
mkdir -p "$T/deepkeys/src/vendor/.aws"
echo key >"$T/deepkeys/src/vendor/.aws/credentials"
out=$(gb run "$T/deepkeys" -d -- true 2>&1)
has "a key folder deep inside a project is refused" "$out" "src/vendor/.aws"
out=$(gb run "$T/data" -d -- true 2>&1)
has "glassbox's own folder is refused" "$out" "glassbox's own folder"
events=$(grep denied.file "$T/daemon.log")
has "TRN-1 refusals are denied.file events" "$events" "denied.file"
for b in sensitive withkeys; do
    refute "no box runs for $b" state_is "$b" running
done
refute "the key was not copied anywhere" grep -rqs "^key$" "$T/data/boxes"
ln -s /etc "$T/projects/etc-link"
refute "a link to /etc is resolved and refused" gb run "$T/projects/etc-link" -d -- true

# Messages for the user.
out=$(gb why ghost 2>&1)
has "an unknown box is explained with a fix" "$out" "Fix:"
has "FAIL-1 a failed request is recorded" "$(cat "$T/daemon.log")" "core.warning"
out=$(gb run "$d" -d --memory 1M 2>&1)
has "an impossible limit is refused with a fix" "$out" "Fix:"
out=$("$BIN/glassbox" ps --socket "$T/run/none.sock" 2>&1)
equals "an unreachable service is an error" "$?" 1
has "with a suggested action" "$out" "systemctl start glassbox"

# SEC-8 with a broken installation: nothing may run.
stop_daemon
for broken in "--init /nonexistent/paddock-init" "--init /bin/false"; do
    start_daemon $broken
    d=$(app "broken" 'print("THE APP RAN")')
    out=$(gb run "$d" -d 2>&1)
    equals "SEC-8 $broken: run fails" "$?" 1
    lacks "SEC-8 $broken: the app never ran" "$(gb why broken)" "| THE APP RAN"
    equals "SEC-8 $broken: state" "$(state broken)" failed
    has "SEC-8 $broken: an event explains" "$(gb why broken)" "Nothing of the app ran"
    gb rm broken >/dev/null
    stop_daemon
done

# A failure of glassbox itself is visible in the command line (FAIL-1).
start_daemon
mkdir -p "$CG/boxes/stray"
shows_failure() { gb ps 2>&1 | grep -q 'leftover box (stray)'; }
check "FAIL-1 ps shows a failure of glassbox itself" wait_for 10 shows_failure
refute "the leftover group is removed" test -d "$CG/boxes/stray"
stop_daemon

# Resource limits that cannot be set up: the group's parent gives no
# controllers.
mkdir -p "$CG/nocontrol/inner"
real=$CG
"$BIN/glassboxd" --data-dir "$T/data2" --runtime-dir "$T/run2" --socket "$T/run2/s.sock" \
    --cgroup-root "$real/nocontrol/inner" >>"$T/daemon2.log" 2>&1 &
second=$!
wait_for 20 "$BIN/glassbox" ps --socket "$T/run2/s.sock"
has "the service reports unusable resource limits" "$(cat "$T/daemon2.log")" "core.error"
d=$(app nolimits 'print("THE APP RAN")')
out=$(timeout 60 "$BIN/glassbox" run --socket "$T/run2/s.sock" "$d" -d 2>&1)
equals "SEC-8 without resource limits run fails" "$?" 1
has "SEC-8 it names the step" "$out" "resource limits"
lacks "SEC-8 nothing ran" "$(timeout 20 "$BIN/glassbox" why --socket "$T/run2/s.sock" nolimits)" "| THE APP RAN"
kill $second
wait $second 2>/dev/null
rmdir "$real/nocontrol/inner/shims" "$real/nocontrol/inner/monitors" "$real/nocontrol/inner/boxes" 2>/dev/null
rmdir "$real/nocontrol/inner" "$real/nocontrol"

finish
