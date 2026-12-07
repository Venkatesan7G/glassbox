#!/bin/bash
# Phase 2, API request N11, module half (phase-2-design.md §3 I9; threats T19,
# T25, T33) [NET-4, SEC-5, FAIL-1, FAIL-2, TRN-1, REL-1], with the real core and
# the real network module. Root, user 65534 (the boxes' owner) and user 65533.
#  - the owner reaches a box's `listens` ports, by their protocol, and nothing
#    else of that box or of a box without `listens`; other users reach nothing;
#  - the owner's closed connections are not counted as refused;
#  - the owner's open connection goes on across a module restart;
#  - a port removed from the file is closed, its open connections deleted
#    within 2 s, root's and the other ports' left alone.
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
file() { # file <the listens line of api, or empty>
    printf '%s\n' 'format: 1
boxes:
  web:
    needs: [api]
  api:' "    ${1:-needs: []}" >"$shop/glassbox.yaml"
    chown 65534:65534 "$shop/glassbox.yaml"
}
file 'listens: [8000, 8000/udp, 9100]'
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
web=$(addr web)
gw=${api%.*}.1
check "api has an address" test -n "$api"
check "web has an address" test -n "$web"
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
mkdir -p "$T/push" && chmod 777 "$T/push"
nsenter --net="/proc/${apins:-0}/ns/net" -- timeout 300 python3 -I "$HERE/net_probe.py" \
    push 9100 "$T/push" >"$T/push.out" 2>&1 </dev/null &
check "a server in api listens on 9100" wait_for 10 test -e "$T/push/ready"

PROBE="timeout 20 python3 -I $HERE/net_probe.py"
from() { _u=$1; shift; if [ "$_u" = 0 ]; then $PROBE "$@"; else as "$_u" $PROBE "$@"; fi; }
events() { as 65534 timeout 60 python3 "$HERE/api.py" "$SOCK" events api; }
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

# --- the owner reaches the listed ports (T19) ----------------------------------------------
for i in 1 2 3 4 5; do last=$(from 65534 connect "$api" 8000); done
has "the owner reaches a listens port of its box (T19)" "$last" "ok api peer=$gw"
has "and the other listed port" "$(from 65534 tcp "$api" 9100)" ok
has "and the listed UDP port" "$(from 65534 udp "$api" 8000 from-owner)" sent
check "whose datagram arrives" wait_for 10 log_has api "from-owner"
sleep 1
equals "nothing of the owner's connections, closed ones included, was refused" "$(refused)" 0

# --- and nothing else ----------------------------------------------------------------------
has "control: root reaches the unlisted port" "$(from 0 tcp "$api" 8001)" ok
has "the owner does not (FAIL-2)" "$(from 65534 tcp "$api" 8001)" blocked
has "nor by datagram" "$(from 65534 udp "$api" 8001 owner-8001)" "blocked Operation not permitted"
has "a TCP line does not open the UDP port of the number" \
    "$(from 65534 udp "$api" 9100 owner-9100)" "blocked Operation not permitted"
has "control: root reaches web" "$(from 0 tcp "$web" 8000)" ok
has "api's lines open nothing of web" "$(from 65534 tcp "$web" 8000)" blocked
has "another user is refused on a listed port (T19)" "$(from 65533 tcp "$api" 8000)" blocked
has "and on the other" "$(from 65533 tcp "$api" 9100)" blocked
has "and by datagram" "$(from 65533 udp "$api" 8000 from-stranger)" "blocked Operation not permitted"
check "the owner is told, with the way to open a port (TRN-1, USE-3)" wait_for 20 eval \
    "events | grep -F 'denied.network|' | grep -F 'on this machine to box api' |
     grep -qF 'add the port under listens'"

# --- open connections, and a module restart (REL-1) ----------------------------------------
watch() { # watch <uid> <log>
    if [ "$1" = 0 ]; then
        timeout 200 python3 -I "$HERE/net_probe.py" watch "$api" 9100 "$T/push/$2" </dev/null >/dev/null 2>&1 &
    else
        as "$1" timeout 200 python3 -I "$HERE/net_probe.py" watch "$api" 9100 "$T/push/$2" </dev/null >/dev/null 2>&1 &
    fi
}
arrived() { grep -qsx "pushed $2" "$T/push/$1"; }
watch 0 root
watch 65534 owner
check "root holds a silent connection" wait_for 10 grep -qs connected "$T/push/root"
check "so does the owner" wait_for 10 grep -qs connected "$T/push/owner"
before=$(connections)
module_stop
start_module
check "the module reconnects" wait_for 15 eval "[ \$(connections) -gt $before ]"
sleep 2
: >"$T/push/push1"
check "the owner's connection goes on across the restart (REL-1)" wait_for 10 arrived owner 1
check "so does root's" wait_for 10 arrived root 1

# --- a port leaves the file (T25, T33) -----------------------------------------------------
established() {
    conntrack -L -f ipv4 -d "$api" -p tcp --dport 9100 2>/dev/null | grep -c ESTABLISHED
}
equals "control: both connections are tracked" "$(established)" 2
file 'listens: [8000]'
began=$(date +%s%N)
has "the narrowed file is applied" "$(ugb apply "$shop" --project shop 2>&1)" applied
check "the owner's connection entry to the removed port is deleted (T25)" wait_for 2 eval \
    '[ "$(established)" = 1 ]'
check "within 2 s of the change" test $((($(date +%s%N) - began) / 1000000)) -lt 2000
: >"$T/push/push2"
check "root's connection goes on" wait_for 10 arrived root 2
sleep 2
refute "nothing arrives for the owner, although the box speaks (T33)" arrived owner 2
has "nor can the owner connect again" "$(from 65534 tcp "$api" 9100)" blocked
has "the removed UDP port is closed" "$(from 65534 udp "$api" 8000 later)" \
    "blocked Operation not permitted"
has "the port still listed stays open" "$(from 65534 connect "$api" 8000)" "ok api"

file ''
has "the file without listens is applied" "$(ugb apply "$shop" --project shop 2>&1)" applied
has "then the owner reaches no port of the box (FAIL-2)" "$(from 65534 tcp "$api" 8000)" blocked

if [ "$FAILED" -gt 0 ]; then
    sed 's/^/       | /' "$MODLOG" | tail -30
    nft list table inet glassbox | tail -40
fi
module_stop
finish
