#!/bin/bash
# Phase 2, slice 4, platform half: what boxes did, counted by the kernel
# (phase-2-design.md §7 "in use"; NET-8, A4) with the network engine driven by
# the netlab fixture.
#  - before any traffic a `needs` edge exists with zero packets and an unknown
#    (null, never 0) last-seen time;
#  - traffic along the edge shows packets, bytes and a last-seen time, and the
#    box's own interface counters grow;
#  - what no `needs` line allows is counted as refused, for that box only;
#  - the reverse proxy's connection to a way in is counted as ingress with the
#    host name;
#  - after the box goes the rows of it go.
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
PROXY=65520
mkdir -p "$T/lab" "$T/push" "$T/ns" && chmod -R 755 "$T" && chmod 755 /srv/glassbox-e2e
chown "$NETNS_MODULE_UID" "$T/lab"

lab_start() {
    rm -f "$T/cmd" "$T/rep" && mkfifo "$T/cmd" "$T/rep"
    as_module "$LAB" --forbid-netns "$(printf '%s' "$NETNS_OUTER" | tr -dc 0-9)" \
        --upstream 192.0.2.1:53 --ingress-file "$T/lab/proposed.caddy" --proxy-uid $PROXY \
        <"$T/cmd" >"$T/rep" 2>>"$T/lab.err" &
    LAB_PID=$!
    exec 8>"$T/cmd" 9<"$T/rep"
}
lab() {
    printf '%s\n' "$*" >&8
    IFS= read -r -t 30 ANSWER <&9 || { fail "the fixture answers $1"; ANSWER=; return 1; }
    case $ANSWER in *'"ok":true'*) ;; *) fail "$* failed: $ANSWER" ;; esac
}
cat >"$T/desired.json" <<'EOF'
{"projects":[{"name":"shop","boxes":[{"name":"web","needs":[{"box":"api","ports":[8000]}]},{"name":"api"}]}],
 "ingress":[{"project":"shop","box":"api","port":8000,"route":{"type":"http","hostname":"api.example.com"}}]}
EOF
chmod 644 "$T/desired.json"

declare -A NS ADDR
box() {
    setpriv --reuid=65501 --regid=65501 --clear-groups \
        unshare --user --map-root-user --net sleep 300 </dev/null >/dev/null 2>&1 8>&- 9<&- &
    NS[$1]=$!
    check "a namespace for $1 exists" wait_for 10 eval \
        "[ -n \"\$(readlink /proc/${NS[$1]}/ns/net)\" ] &&
         [ \"\$(readlink /proc/${NS[$1]}/ns/net)\" != \"\$(readlink /proc/self/ns/net)\" ]"
    : >"$T/ns/$1" && mount --bind "/proc/${NS[$1]}/ns/net" "$T/ns/$1"
    lab attach shop "$1" 0 "$T/ns/$1"
    ADDR[$1]=$(printf '%s' "$ANSWER" | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["config"]["address"])')
    printf '%s' "$ANSWER" | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["commands"])' |
        nsenter --net="$T/ns/$1" ip -batch - || fail "settings of $1 failed"
}
in_box() { _b=$1; shift; nsenter --net="$T/ns/$_b" -- "$@"; }
PROBE="timeout 20 python3 -I $HERE/net_probe.py"
# flow KIND FROM TO: one number of the flow row, "-" when there is none
activity() { lab reconcile; lab activity; }
row() { # row <kind> <field>: of the first flow of that kind
    printf '%s' "$ANSWER" | python3 -I -c '
import json, sys
a = json.load(sys.stdin)["activity"]
f = [f for f in a["flows"] if f["kind"] == sys.argv[1]]
print(json.dumps(f[0].get(sys.argv[2], "-")) if f else "-")' "$1" "$2"
}
boxrow() { # boxrow <net_box> <field>
    printf '%s' "$ANSWER" | python3 -I -c '
import json, sys
a = json.load(sys.stdin)["activity"]
b = [b for b in a["boxes"] if b["key"]["net_box"] == int(sys.argv[1])]
print(json.dumps(b[0].get(sys.argv[2], "-")) if b else "-")' "$1" "$2"
}

lab_start
lab sync "$T/desired.json"
box web
box api
in_box api timeout 200 python3 -I "$HERE/net_probe.py" serve api "$T/push/udp.api" 8000 \
    </dev/null >"$T/push/serve.api" 2>&1 8>&- 9<&- &
check "api serves" wait_for 10 grep -qs ready "$T/push/serve.api"

# --- before any traffic: unknown, not zero (A4) ---------------------------------------------
activity
equals "the needs edge exists with no packets" "$(row needs packets)" 0
equals "and its last-seen time is unknown (null), not 0" "$(row needs last_seen_ms)" null
equals "the edge names the one port the need lists" "$(row needs port)" 8000

# --- traffic along the edge -----------------------------------------------------------------
out=$(in_box web $PROBE tcp "${ADDR[api]}" 8000)
equals "control: web reaches api on the declared port" "$out" ok
activity
check "the edge counts packets" test "$(row needs packets)" -gt 0
check "and bytes" test "$(row needs bytes)" -gt 0
check "and says when it last saw traffic" test "$(row needs last_seen_ms)" != null
check "web's own interface counts what it sent" test "$(boxrow 1 sent_packets)" -gt 0
check "and what it received" test "$(boxrow 1 received_packets)" -gt 0

# --- what no line allows is counted as refused, for that box (T11) --------------------------
refused_before=$(boxrow 2 refused)
has "api to web is refused (nothing declares it)" "$(in_box api $PROBE tcp "${ADDR[web]}" 8000)" blocked
activity
check "api's refused count grows" test "$(boxrow 2 refused)" -gt "$refused_before"
equals "web's does not" "$(boxrow 1 refused)" 0
equals "the refused edge is a row of its own, from api" \
    "$(printf '%s' "$ANSWER" | python3 -I -c '
import json, sys
a = json.load(sys.stdin)["activity"]
print([f for f in a["flows"] if f["kind"] == "undeclared"][0]["from"])')" 2

# --- the reverse proxy's way in -------------------------------------------------------------
equals "no way in has been used yet" "$(row ingress packets)" 0
out=$(setpriv --reuid=$PROXY --regid=$PROXY --clear-groups -- $PROBE tcp "${ADDR[api]}" 8000)
equals "control: the proxy's user reaches the way in" "$out" ok
activity
check "the proxy's connection is counted as ingress" test "$(row ingress packets)" -gt 0
equals "with the host name as the other end" "$(row ingress peer)" '"api.example.com"'
equals "and the port inside the box" "$(row ingress port)" 8000

# --- a box that is gone leaves no row ---------------------------------------------------------
lab detach shop web 0
activity
equals "web's interface row is gone" "$(boxrow 1 sent_packets)" "-"
equals "and so is its edge" "$(row needs packets)" "-"

lab teardown
exec 8>&- 9<&-
wait "$LAB_PID" || fail "the fixture ended with an error"
if [ "$FAILED" -gt 0 ]; then
    sed 's/^/       | /' "$T/lab.err" | tail -30
fi
umount "$T/ns/web" "$T/ns/api" || fail "the namespaces are let go"
kill "${NS[web]}" "${NS[api]}" 2>/dev/null
finish
