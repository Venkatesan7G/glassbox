#!/bin/bash
# FAIL-2, FAIL-1: the kernel holds every call a box's filter reports until the
# box's monitor answers it. If the monitor's working loop stands still, the
# box must not wait for ever without a word: it is stopped, the reason is an
# event, and no held call is let through.
#
# The loop is stopped by itself with a ptrace interrupt of the monitor's main
# thread only (the watching thread keeps running), as a fault in glassbox
# would. Bounded: one box, one tracer process, removed by the exit trap.
. "$(dirname "$0")/lib.sh"
start_daemon --monitor-stall-ms 2000

tracer=
stop_tracer() { [ -n "$tracer" ] && kill "$tracer" 2>/dev/null; tracer=; }
trap 'stop_tracer; cleanup' EXIT

p=$(project stall)
echo 'web: while :; do cat /app/Procfile >/dev/null; echo tick; sleep 0.2; done' >"$p/Procfile"
check "start a box that opens files all the time" gb run "$p" -d --name stall --restart never
check "it runs" wait_for 20 logs_have stall tick
monitor=$(monitors | head -1)
check "its monitor is found" [ -n "$monitor" ]

cat >"$T/hold.py" <<'EOF'
import ctypes, sys, time
libc = ctypes.CDLL(None, use_errno=True)
libc.ptrace.argtypes = [ctypes.c_long, ctypes.c_long, ctypes.c_void_p, ctypes.c_void_p]
pid = int(sys.argv[1])
# PTRACE_SEIZE then PTRACE_INTERRUPT: stops this one thread, not the process.
if libc.ptrace(0x4206, pid, None, None) != 0 or libc.ptrace(0x4207, pid, None, None) != 0:
    sys.exit("ptrace failed: errno %d" % ctypes.get_errno())
print("held", flush=True)
time.sleep(120)
EOF
python3 "$T/hold.py" "$monitor" >"$T/hold.out" 2>&1 &
tracer=$!
check "the monitor's working thread is stopped" wait_for 5 grep -q held "$T/hold.out"
sleep 0.5
check "the box still stands right after (the stall is what ends it)" box_init stall

# Ended: gone, or a zombie (a traced process waits for its tracer).
gone() { ! [ -d "/proc/$1" ] || [ "$(awk '{ print $3 }' "/proc/$1/stat" 2>/dev/null)" = Z ]; }
box_empty() { ! cat "$CG"/boxes/*/cgroup.procs 2>/dev/null | grep -q .; }
check "the monitor ends once it stood still past its limit" wait_for 15 gone "$monitor"
check "nothing of the box is left running" wait_for 5 box_empty
stop_tracer
check "the reason is an event of the box" wait_for 15 why_has stall "stopped responding to the box"
check "the box ends up exited" wait_for 15 state_is stall exited

finish
