#!/bin/bash
# Phase 2, slice 4, platform half: a machine port forwarded to a box by address
# translation (NET-6) and the refusal over a port the machine already uses
# (phase-2-design.md §8 T17), with the network engine driven by the netlab
# fixture and an outside peer in the pretend internet.
#  - a connection from outside to the machine's port reaches the box, and is
#    counted as a way in with the port as its other end (NET-8);
#  - a port a program of the machine already receives on is not forwarded, and
#    that is said with what to do (FAIL-3); the program keeps its port;
#  - a port nobody asked for reaches nothing (default deny);
#  - a withdrawn forward stops at once.
. "$(dirname "$0")/netns_env.sh"
netns_env_enter "$@"
. "$(dirname "$0")/lib.sh"

HERE=$(cd "$(dirname "$0")" && pwd)
for tool in conntrack cargo python3; do
    command -v "$tool" >/dev/null || netns_fatal "$tool is not installed; test not run"
done
(cd "$HERE/../.." && cargo build -q -p paddock-network --example netlab) ||
    netns_fatal "the test fixture does not build"
LAB=$BIN/examples/netlab
mkdir -p "$T/lab" "$T/push" "$T/ns" && chmod -R 755 "$T" && chmod 755 /srv/glassbox-e2e
netns_internet || netns_fatal "the pretend internet does not start"

lab_start() {
    rm -f "$T/cmd" "$T/rep" && mkfifo "$T/cmd" "$T/rep"
    as_module "$LAB" --forbid-netns "$(printf '%s' "$NETNS_OUTER" | tr -dc 0-9)" \
        --upstream 192.0.2.1:53 <"$T/cmd" >"$T/rep" 2>>"$T/lab.err" &
    LAB_PID=$!
    exec 8>"$T/cmd" 9<"$T/rep"
}
lab() {
    printf '%s\n' "$*" >&8
    IFS= read -r -t 30 ANSWER <&9 || { fail "the fixture answers $1"; ANSWER=; return 1; }
    case $ANSWER in *'"ok":true'*) ;; *) fail "$* failed: $ANSWER" ;; esac
}
desired() { # desired <forward port>...
    _in=
    for p in "$@"; do
        _in="$_in${_in:+,}{\"project\":\"shop\",\"box\":\"web\",\"port\":8000,\"route\":{\"type\":\"forward\",\"host_port\":$p,\"protocol\":\"tcp\",\"addresses\":[\"$NETNS_HOST_ADDR\"]}}"
    done
    echo "{\"projects\":[{\"name\":\"shop\",\"boxes\":[{\"name\":\"web\"}]}],\"ingress\":[$_in]}" >"$T/desired.json"
    chmod 644 "$T/desired.json"
    lab sync "$T/desired.json"
}
from_outside() { in_internet timeout 20 python3 -I "$HERE/net_probe.py" connect "$NETNS_HOST_ADDR" "$1"; }

lab_start
desired 9090
setpriv --reuid=65501 --regid=65501 --clear-groups \
    unshare --user --map-root-user --net sleep 300 </dev/null >/dev/null 2>&1 8>&- 9<&- &
NS=$!
check "a namespace for web exists" wait_for 10 eval \
    "[ -n \"\$(readlink /proc/$NS/ns/net)\" ] && [ \"\$(readlink /proc/$NS/ns/net)\" != \"\$(readlink /proc/self/ns/net)\" ]"
: >"$T/ns/web" && mount --bind "/proc/$NS/ns/net" "$T/ns/web"
lab attach shop web 0 "$T/ns/web"
printf '%s' "$ANSWER" | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["commands"])' |
    nsenter --net="$T/ns/web" ip -batch - || fail "settings of web failed"
nsenter --net="$T/ns/web" timeout 200 python3 -I "$HERE/net_probe.py" serve web "$T/push/udp" 8000 \
    </dev/null >"$T/push/serve" 2>&1 8>&- 9<&- &
check "web serves" wait_for 10 grep -qs ready "$T/push/serve"
lab reconcile

has "a connection from outside to the forwarded port reaches the box (NET-6)" \
    "$(from_outside 9090)" "ok web"
has "a port nobody forwarded reaches nothing (default deny)" "$(from_outside 9099)" blocked
lab reconcile
lab activity
has "the forward is counted as a way in, with its port as the other end (NET-8)" "$ANSWER" '"peer":"port 9090/tcp"'
check "with packets" test "$(printf '%s' "$ANSWER" | python3 -I -c '
import json, sys
f = [f for f in json.load(sys.stdin)["activity"]["flows"] if f["kind"] == "ingress"][0]
print(f["packets"])')" -gt 0

# --- a port the machine already uses (T17) -------------------------------------------------
python3 -I -c '
import socket, time
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("0.0.0.0", 9091))
s.listen()
time.sleep(100)' </dev/null >/dev/null 2>&1 8>&- 9<&- &
USED=$!
check "control: a program of the machine listens on 9091" wait_for 5 eval "ss -ltn | grep -q ':9091 '"
desired 9090 9091
lab reconcile
lab status
has "the forward over a used port is refused, with the reason" "$ANSWER" 'a program of this machine already uses it'
has "and what to do" "$ANSWER" 'Choose another port, or stop that program'
has "the program keeps its port: a connection is not sent to the box" "$(from_outside 9091 | tr -d '\n')" "blocked"
has "the other forward still works" "$(from_outside 9090)" "ok web"

# --- taken away ----------------------------------------------------------------------------
desired
has "a withdrawn forward stops (T25)" "$(from_outside 9090)" blocked

kill "$USED" 2>/dev/null
lab teardown
exec 8>&- 9<&-
wait "$LAB_PID" || fail "the fixture ended with an error"
if [ "$FAILED" -gt 0 ]; then
    sed 's/^/       | /' "$T/lab.err" | tail -30
fi
umount "$T/ns/web" || fail "the namespace is let go"
kill "$NS" 2>/dev/null
finish
