#!/bin/bash
# Phase 2, slice 2, step 4: from the machine to a box (phase-2-design.md §3 I9;
# threats T19, T33, T34) [NET-1, NET-4, SEC-5, FAIL-1, FAIL-2, TRN-1], with the
# real core and the real network module. Root, user 65534 (the boxes' owner)
# and user 65533 (somebody else).
#  - root reaches a box, and its closed connections are not counted as refused;
#  - other users of the machine reach no box, by TCP or UDP;
#  - the owner reaches no port the box does not declare;
#  - nobody but root sends to a box network's name server, and nothing of that
#    is in the owner's history;
#  - what is refused is an event in the box owner's history only;
#  - a connection made while the rules were not there does not go on (no
#    "established" accept, L2), root's does (REL-1).
# The proxy's way in: test_44_local_proxy.sh.
. "$(dirname "$0")/netns_env.sh"
netns_env_enter "$@"
. "$(dirname "$0")/lib.sh"

HERE=$(cd "$(dirname "$0")" && pwd)
command -v conntrack >/dev/null || netns_fatal "conntrack is not installed; test not run"
start_daemon $(netns_core_options) --socket-group 65534 --stop-grace-ms 1000
MODLOG=$T/module.log
start_module() {
    module_start "$BIN/glassbox-network" --plugin-dir "$NETNS_PLUGIN_DIR" \
        --upstream "192.0.2.1:53" 2>>"$MODLOG"
}
connections() { grep -c 'connected to glassbox' "$MODLOG"; }
start_module
check "the module connects" wait_for 10 eval '[ $(connections) -ge 1 ]'

as() { _u=$1; shift; setpriv --reuid="$_u" --regid="$_u" --groups=65534 -- "$@"; }
ugb() { _c=$1; shift; as 65534 timeout 90 "$BIN/glassbox" "$_c" --socket "$SOCK" "$@"; }
shop=$T/projects/shop
mkdir -p "$shop"
printf '%s\n' 'format: 1
boxes:
  web:
    needs: [api]
  api: {}' >"$shop/glassbox.yaml"
cp "$HERE/netmod_app.py" "$shop/app.py"
echo 'web: exec python3 -u app.py' >"$shop/Procfile"
chown -R 65534:65534 "$T/projects" && chmod -R a+rX "$T/projects"
for b in api web; do
    check "user 65534 starts box $b" ugb run "$shop" --project shop --name $b -d --restart never
done
logs() { ugb logs "$1" --project shop 2>&1; }
log_has() { logs "$1" | grep -qF -- "$2"; }
for b in api web; do check "$b runs" wait_for 20 log_has $b started; done
addr() {
    ip -j link show | python3 -I -c 'import json,sys
for l in json.load(sys.stdin):
    p = l.get("ifalias", "").split(":")
    if p[:2] == ["glassbox", "box"] and p[3] == sys.argv[1]: print(p[5])' "$1"
}
api=$(addr api)
gw=${api%.*}.1
check "api has an address" test -n "$api"
ns_of_api() {
    for g in "$CG"/boxes/*; do
        for p in $(cat "$g/cgroup.procs" 2>/dev/null); do
            nsenter --net="/proc/$p/ns/net" ip -4 -o addr show dev eth0 2>/dev/null |
                grep -qF " $api/32 " && { echo "$p"; return 0; }
        done
    done
    return 1
}
apins=$(ns_of_api)
# a server in api on a port nothing declares; it speaks when told
mkdir -p "$T/push" && chmod 777 "$T/push"
nsenter --net="/proc/${apins:-0}/ns/net" -- timeout 300 python3 -I "$HERE/net_probe.py" \
    push 9100 "$T/push" >"$T/push.out" 2>&1 </dev/null &
check "a server in api listens" wait_for 10 test -e "$T/push/ready"

PROBE="timeout 20 python3 -I $HERE/net_probe.py"
from() { _u=$1; shift; if [ "$_u" = 0 ]; then $PROBE "$@"; else as "$_u" $PROBE "$@"; fi; }
events() { if [ "$1" = 0 ]; then timeout 60 python3 "$HERE/api.py" "$SOCK" allevents; else
    as "$1" timeout 60 python3 "$HERE/api.py" "$SOCK" allevents; fi; }

# --- root (T19) ------------------------------------------------------------------------------
for i in 1 2 3 4 5; do last=$(from 0 connect "$api" 8000); done
has "root reaches the box (T19)" "$last" "ok api peer=$gw"
from 0 udp "$api" 8000 from-root >/dev/null
check "also by datagram" wait_for 10 log_has api "from-root"
sleep 1
# packets refused so far, by every rule that refuses something from the machine
refused() {
    nft -j list table inet glassbox | python3 -I -c 'import json,sys
n = found = 0
for o in json.load(sys.stdin)["nftables"]:
    r = o.get("rule", {})
    if r.get("comment", "").startswith("local"):
        found += 1
        n += sum(e["counter"]["packets"] for e in r["expr"] if "counter" in e)
print(n if found else "no such rules")'
}
equals "nothing of root's connections, closed ones included, was refused" "$(refused)" 0

# --- the name server (T34, L3) -----------------------------------------------------------------
for port in 53 5353; do
    has "another user cannot send to the box network's port $port (T34)" \
        "$(from 65533 dns "$gw" api 1 $port)" "blocked Operation not permitted"
    has "nor the owner (L3)" "$(from 65534 dns "$gw" api 1 $port)" "blocked Operation not permitted"
done
lacks "root is not stopped there" "$(from 0 dns "$gw" api 1 5353)" "Operation not permitted"
has "control: a box is still answered" \
    "$(nsenter --net="/proc/${apins:-0}/ns/net" -- $PROBE dns "$gw" web)" "rcode=0"
check "it is an event (TRN-1)" wait_for 20 eval \
    "events 0 | grep -qF 'to the name server of a box network'"
lacks "nothing of it is in the owner's history (T34)" "$(events 65534)" "name server of a box network"
lacks "nor an event about box api" "$(events 65534)" "to box api"

# --- other users and the owner (T19) ----------------------------------------------------------
has "control: root connects to the undeclared port" "$(from 0 tcp "$api" 9100)" ok
has "another user cannot connect to the box (T19)" "$(from 65533 tcp "$api" 8000)" blocked
has "nor to its other port" "$(from 65533 tcp "$api" 9100)" blocked
has "nor send a datagram" "$(from 65533 udp "$api" 8000 from-stranger)" "blocked Operation not permitted"
sleep 1
lacks "which never arrives" "$(logs api)" "from-stranger"
has "the owner cannot reach a port the box does not declare (FAIL-2)" \
    "$(from 65534 tcp "$api" 9100)" blocked
check "refusals are counted" test "$(refused)" != 0
check "and are denied.network events of the box owner (TRN-1)" wait_for 20 eval \
    "events 65534 | grep -F 'denied.network|' | grep -qF 'on this machine to box api'"
lacks "not of the user who tried (L5)" "$(events 65533)" "box api"

# --- no "established" accept (T33, L2), and a module restart (REL-1) -------------------------
watch() { # watch <uid> <log>
    if [ "$1" = 0 ]; then
        timeout 200 python3 -I "$HERE/net_probe.py" watch "$api" 9100 "$T/push/$2" </dev/null >/dev/null 2>&1 &
    else
        as "$1" timeout 200 python3 -I "$HERE/net_probe.py" watch "$api" 9100 "$T/push/$2" </dev/null >/dev/null 2>&1 &
    fi
}
arrived() { grep -qsx "pushed $2" "$T/push/$1"; }
watch 0 root
check "root holds a silent connection" wait_for 10 grep -qs connected "$T/push/root"
module_stop
# as if the connection had been made before these rules existed
check "the rules for the machine's own packets are taken away" \
    nft flush chain inet glassbox machine_out
watch 65533 stranger
check "meanwhile another user connects" wait_for 10 grep -qs connected "$T/push/stranger"
: >"$T/push/push1"
check "control: root's connection carries" wait_for 10 arrived root 1
check "control: so does the other user's" wait_for 10 arrived stranger 1
before=$(connections)
start_module
check "the module reconnects" wait_for 15 eval "[ \$(connections) -gt $before ]"
unmarked() { conntrack -L -f ipv4 -d "$api" -p tcp --dport 9100 2>/dev/null | grep -c ' mark=0 '; }
check "the connection the rules would not have allowed is deleted (I9, T33)" \
    wait_for 10 eval '[ "$(unmarked)" = 0 ]'
: >"$T/push/push2"
check "root's connection goes on across the restart (REL-1)" wait_for 10 arrived root 2
sleep 2
refute "nothing arrives for the other user" arrived stranger 2

if [ "$FAILED" -gt 0 ]; then
    sed 's/^/       | /' "$MODLOG" | tail -30
    nft list table inet glassbox | tail -40
fi
module_stop
finish
