#!/bin/bash
# Phase 2, slice 2: the routing backstop (phase-2-design.md §5; SEC-5 decision D
# as widened by the owner 2026-12-04: two rules limited to 10.213.0.0/16, the
# second leading to a dummy interface glassbox creates)
# [NET-4, NET-6, SEC-5, FAIL-1, FAIL-2, FAIL-3; T11], with the real network
# module and a stand-in core (revoke_core.py), inside a network namespace of its
# own. Every rp_filter value written here is that namespace's.
#  - with rp_filter 2, allowed traffic passes: box to box, and what the outside
#    answers a box;
#  - the machine's own packets from a bridge address still route;
#  - with the module killed and glassbox's table removed, nothing a box sends is
#    forwarded; it goes into the dummy interface and ends there;
#  - rules, route or interface removed by another program are put back, as an
#    event; what cannot be put back cuts every box, also an interface of the same
#    name that is not glassbox's;
#  - where rp_filter is strict (1) the rules and the interface are left out, that
#    is said, allowed traffic passes, and rp_filter is never written;
#  - a conflict (the mark bit used elsewhere, the address range used by another
#    network) is said.
# Timing-dependent: the 2 s "nothing arrives" waits, the restore waits.
# Not covered: the 100-run measurement of §5; teardown (unit test).
. "$(dirname "$0")/netns_env.sh"
netns_env_enter "$@"
. "$(dirname "$0")/lib.sh"

HERE=$(cd "$(dirname "$0")" && pwd)
for tool in conntrack python3; do
    command -v "$tool" >/dev/null || netns_fatal "$tool is not installed; test not run"
done
D=$T/core
mkdir -p "$D" "$T/fake/network" && chmod -R 755 "$T"
chmod 755 /srv/glassbox-e2e

CONF=/proc/sys/net/ipv4/conf
rp() { cat "$CONF/$1/rp_filter"; }
set_rp() { echo "$2" >"$CONF/$1/rp_filter" || netns_fatal "cannot set rp_filter of $1 here"; }
# the case of this distribution; set before any interface is made
set_rp all 2

netns_internet || { fail "the pretend internet starts"; finish; exit 1; }
ALLOWED=93.184.0.10 # allowed.test
in_internet ip address add $ALLOWED/24 dev eth0
: >"$T/udp.outside"
: >"$T/upstream.log"
outside() {
    in_internet timeout 500 python3 -I "$HERE/net_probe.py" "$@" </dev/null &
}
outside serve outside "$T/udp.outside" 443 9000 >"$T/server.outside" 2>&1
outside upstream "$T/upstream.log" "$NETNS_INTERNET_ADDR" >"$T/upstream.out" 2>&1
check "the outside server listens" wait_for 10 grep -q ready "$T/server.outside"
check "the pretend resolver is ready" wait_for 10 grep -q ready "$T/upstream.out"
# so that a box's datagram would be seen to arrive even without masquerading
in_internet ip route add 10.213.0.0/16 via "$NETNS_HOST_ADDR"

timeout 500 python3 -I "$HERE/revoke_core.py" "$T/fake/network/network.sock" "$D" \
    >"$T/core.out" 2>&1 </dev/null &
CORE=$!
: >"$D/events"
start_module() {
    module_start "$BIN/glassbox-network" --plugin-dir "$T/fake" \
        --upstream "$NETNS_INTERNET_ADDR:53" 2>>"$T/module.log"
}
kill_module() { kill -9 "$NETNS_MODULE_PID" && wait "$NETNS_MODULE_PID" 2>/dev/null; }
start_module

N=0
ask() {
    N=$((N + 1))
    echo "$1" >"$D/tmp.req" && mv -f "$D/tmp.req" "$D/req$N"
    wait_for 20 test -e "$D/answer$N" || { fail "the module answers request $N"; return 1; }
    ANSWER=$(cat "$D/answer$N")
}
PROJECT='{"net_id":1,"owner":65534,"box_ids":{"web":1,"db":2},"project":
    {"name":"shop","boxes":[{"name":"web","needs":[{"box":"db"}],
    "egress":[{"domain":"allowed.test","ports":[443]}]},{"name":"db"}]}}'
DESIRED="{\"type\":\"Desired\",\"generation\":1,\"reserved_subnets\":[],\"projects\":[$PROJECT]}"
ask "$DESIRED"
has "the state is applied" "$ANSWER" '"outcome": "applied"'

declare -A NS ADDR
in_box() { _b=$1; shift; nsenter --net="/proc/${NS[$_b]}/ns/net" -- "$@"; }
number=0
for box in web db; do
    number=$((number + 1))
    setpriv --reuid=65501 --regid=65501 --clear-groups \
        unshare --user --map-root-user --net sleep 500 </dev/null >/dev/null 2>&1 &
    NS[$box]=$!
    check "a namespace for $box exists" wait_for 10 eval \
        "[ -n \"\$(readlink /proc/${NS[$box]}/ns/net)\" ] &&
         [ \"\$(readlink /proc/${NS[$box]}/ns/net)\" != \"\$(readlink /proc/self/ns/net)\" ]"
    ask "{\"type\":\"Attach\",\"req\":$number,\"netns\":\"/proc/${NS[$box]}/ns/net\",
        \"key\":{\"net_id\":1,\"net_box\":$number,\"instance\":0}}"
    has "$box is attached" "$ANSWER" '"outcome": "attached"'
    ADDR[$box]=$(echo "$ANSWER" | grep -o '"address": "[0-9.]*"' | head -1 | cut -d'"' -f4)
    check "$box has eth0" in_box $box ip link show eth0
    in_box $box ip address add "${ADDR[$box]}/32" dev eth0
    in_box $box ip link set eth0 up
    in_box $box ip route add "${ADDR[$box]%.*}.1/32" dev eth0 scope link
    in_box $box ip route add default via "${ADDR[$box]%.*}.1"
done
GW=${ADDR[web]%.*}.1
: >"$T/udp.db"
in_box db timeout 500 python3 -I "$HERE/net_probe.py" serve db "$T/udp.db" 8000 \
    </dev/null >"$T/server.db" 2>&1 &
check "the db server listens" wait_for 10 grep -q ready "$T/server.db"

probe() { in_box web timeout 20 python3 -I "$HERE/net_probe.py" "$@"; }
box_connect() { probe connect "${ADDR[db]}" 8000; }
out_connect() { probe connect $ALLOWED 443; }
root_connect() { timeout 20 python3 -I "$HERE/net_probe.py" connect "${ADDR[db]}" 8000; }
send() { probe udp "$1" "$2" "$3" >/dev/null; }
arrived() { grep -q "$2" "$T/udp.$1"; }
# arrives TEXT: a datagram of web reaches db and the outside server
arrives() {
    send "${ADDR[db]}" 8000 "$1-box"
    send "$NETNS_INTERNET_ADDR" 9000 "$1-out"
    wait_for 2 arrived db "$1-box"
    BOX=$?
    wait_for 2 arrived outside "$1-out"
    OUT=$?
}
SINK=glassbox-sink
rules() { ip -4 rule show; }
sink() { ip -d -o link show "$SINK" 2>/dev/null; }
sunk() { cat "/sys/class/net/$SINK/statistics/tx_packets"; }
routes() { ip -4 route show table all | grep -c 'table 10213'; }
sink_route() { ip -4 route show table 10213 2>/dev/null | grep -c "^default dev $SINK "; }
LOCAL_RULE='10212:	from 10.213.0.0/16 iif lo lookup main'
DROP_RULE='10213:	from 10.213.0.0/16 fwmark 0/0x40000000 lookup 10213'
in_place() {
    rules | grep -qF "$LOCAL_RULE" && rules | grep -qF "$DROP_RULE" &&
        [ "$(sink_route)" = 1 ] && sink | grep -q '[<,]UP[,>]'
}
gone() { ! rules | grep -q '10\.213\.' && [ "$(routes)" = 0 ] && ! ip link show "$SINK" >/dev/null 2>&1; }

# --- in place -------------------------------------------------------------------------------------
has "the rule for the machine's own packets" "$(rules)" "$LOCAL_RULE"
has "the backstop rule" "$(rules)" "$DROP_RULE"
equals "and no other rule of glassbox's" "$(rules | grep -c '10\.213\.')" 2
equals "its table holds the default to the dummy interface" "$(sink_route)" 1
equals "and nothing else" "$(routes)" 1
has "which is a dummy interface" "$(sink)" " dummy "
has "labelled as glassbox's" "$(sink)" "alias glassbox:sink"
has "without ARP" "$(sink)" "NOARP"
lacks "without multicast" "$(sink)" "MULTICAST"
lacks "in no bridge" "$(sink)" " master "
equals "without any address, IPv4 or IPv6" "$(ip -o address show dev $SINK)" ""

# --- with rp_filter 2: allowed traffic passes -------------------------------------------------------
equals "control: rp_filter of this namespace is 2" "$(rp all)" 2
has "the declared edge works" "$(box_connect)" "ok db"
has "name-server replies from the bridge address reach a box" \
    "$(probe dns "$GW" db)" "rcode=0 addresses=${ADDR[db]} "
has "the allowed name resolves" "$(probe dns "$GW" allowed.test)" "rcode=0 addresses=$ALLOWED "
has "and what the outside answers reaches the box" "$(out_connect)" "ok outside"
has "root's connection to a box works, from the bridge address" "$(root_connect)" "ok db peer=$GW"
arrives one
equals "a box's datagram reaches the box it needs" "$BOX" 0
equals "(and not outside, which it did not declare)" "$OUT" 1

# a new desired state removes old interfaces, never the dummy: made again, it
# would have another number, and the backstop would be open meanwhile
index() { cat "/sys/class/net/$SINK/ifindex"; }
made=$(index)
ask "$(echo "$DESIRED" | sed 's/{"name":"db"}\]/{"name":"db","listens":[{"port":8000,"protocol":"tcp"}]}]/')"
has "a changed state is applied" "$ANSWER" '"outcome": "applied"'
equals "and the dummy interface is the one made before" "$(index)" "$made"
ask "$DESIRED"
equals "also after changing back" "$(index)" "$made"

# --- module killed, table gone (FAIL-2, T11) --------------------------------------------------------
kill_module
has "control: with the module dead the table still lets the edge work" "$(box_connect)" "ok db"
check "the table is removed" nft delete table inet glassbox
check "the routing rules are still there" in_place
before=$(sunk)
arrives two
equals "nothing is forwarded to another box" "$BOX" 1
equals "nothing is forwarded outside" "$OUT" 1
has "nor by TCP to the other box" "$(box_connect)" "blocked"
has "nor by TCP outside" "$(out_connect)" "blocked"
check "it went into the dummy interface" test "$(sunk)" -gt "$before"
has "root's connection still works" "$(root_connect)" "ok db peer=$GW"
check "the machine still has a route from the bridge address" \
    ip route get "${ADDR[db]}" from "$GW"
# controls: each rule is what makes the difference
ip -4 rule del priority 10212
has "without the first rule root's connection does not work" "$(root_connect)" "blocked"
ip -4 rule del priority 10213
arrives three
equals "without the backstop the box's datagram reaches the other box" "$BOX" 0
equals "and the outside" "$OUT" 0

# --- the module again: rules back (REL-2) -----------------------------------------------------------
start_module
check "the restarted module puts the rules back" wait_for 20 in_place
check "and the declared edge works" wait_for 45 eval 'box_connect | grep -q "ok db"'

# --- removed while the module runs: put back, and said (FAIL-1) -------------------------------------
told() { grep -c "now put back" "$D/events"; }
removed() { # removed <description> <command...>
    _what=$1
    shift
    _told=$(told)
    check "$_what: done" "$@"
    check "$_what: put back" wait_for 10 in_place
    check "$_what: said" wait_for 10 eval "[ \$(grep -c 'now put back' '$D/events') -gt $_told ]"
}
sleep 2
removed "the backstop rule removed" ip -4 rule del priority 10213
removed "the first rule removed" ip -4 rule del priority 10212
removed "the route removed" ip -4 route del default dev $SINK table 10213
removed "the interface switched off" ip link set $SINK down
removed "the interface removed" ip link delete $SINK
equals "none of that cut the boxes: the table stood" "$(grep -c '|Network cut' "$D/events")" 0

# --- cannot be put back: cut (FAIL-2) ---------------------------------------------------------------
up() { ip -o link show | grep -E ': gb[pv]' | grep -c '[<,]UP[,>]'; }
equals "the bridge and both boxes are up" "$(up)" 3
ip -4 route add 10.213.99.0/24 dev lo table 10213
check "another program's route in the backstop's table cuts every box" wait_for 10 eval \
    '[ "$(up)" = 0 ]'
check "the owner is told" wait_for 10 grep -q '|Network cut' "$D/events"
check "and why, in the module's log" wait_for 10 grep -q "10.213.99.0/24" "$T/module.log"
ip -4 route del 10.213.99.0/24 table 10213
check "removed: every link is up again" wait_for 45 eval '[ "$(up)" = 3 ]'
has "and the declared edge works" "$(box_connect)" "ok db"

# --- an interface of that name that is not glassbox's (FAIL-2) --------------------------------------
module_stop
ip link delete $SINK
ip link add $SINK type dummy && ip link set $SINK alias "somebody else's" && ip link set $SINK up
: >"$D/events"
start_module
check "a foreign interface of the same name: no box keeps its network" wait_for 20 eval \
    '[ "$(ip -o link show | grep ": gbv" | grep -c "[<,]UP[,>]")" = 0 ]'
check "and it is said in the module's log" wait_for 10 grep -q "$SINK" "$T/module.log"
sleep 3
has "the foreign interface keeps its label" "$(sink)" "alias somebody else's"
equals "and no route is put on it" "$(routes)" 0
ip link delete $SINK
check "removed: glassbox makes its own" wait_for 45 in_place
check "and every link is up again" wait_for 45 eval '[ "$(up)" = 3 ]'

# --- strict reverse-path filter: left out, said, never changed (SEC-5, FAIL-3) ----------------------
: >"$D/events"
# the kernel takes the larger of `all` and the interface's own: every value
for c in "$CONF"/*; do
    set_rp "${c##*/}" 1
done
check "rp_filter 1: rules, route and interface are taken away" wait_for 10 gone
check "and that is said" wait_for 10 grep -q "rp_filter" "$D/events"
has "the declared edge works" "$(box_connect)" "ok db"
has "name lookups work" "$(probe dns "$GW" allowed.test)" "rcode=0 addresses=$ALLOWED "
has "what the outside answers reaches the box" "$(out_connect)" "ok outside"
equals "no box was cut" "$(grep -c '|Network cut' "$D/events")" 0
equals "rp_filter was not written" "$(rp all)" 1
module_stop
start_module
ask "$DESIRED"
has "started with rp_filter 1: the state is applied" "$ANSWER" '"outcome": "applied"'
check "and the declared edge works" wait_for 45 eval 'box_connect | grep -q "ok db"'
check "without rules or interface" gone
equals "rp_filter was not written" "$(rp all)" 1

# strict through one interface only: the effective value is the larger one
set_rp all 0
for c in "$CONF"/*; do
    set_rp "${c##*/}" 0
done
set_rp all 0
check "rp_filter 0: the rules are put in" wait_for 10 in_place
set_rp gbp00000001 1
check "strict on one bridge: left out again" wait_for 10 gone
equals "that value was not written" "$(rp gbp00000001)" 1
set_rp all 2
check "'all' at 2 outweighs the interface's 1: put back" wait_for 10 in_place
has "and the declared edge works" "$(box_connect)" "ok db"
has "and what the outside answers" "$(out_connect)" "ok outside"

# --- conflicts are said -----------------------------------------------------------------------------
ip -4 rule add priority 20000 fwmark 0x40000000/0x40000000 lookup main
ask "$DESIRED"
check "another rule using glassbox's mark bit is reported" wait_for 15 grep -q \
    "mark bit" "$D/events"
ip -4 rule del priority 20000

module_stop
ip -4 rule del priority 10212
ip -4 rule del priority 10213
ip link delete $SINK
ip link add d0 type dummy && ip link set d0 up && ip address add 10.213.200.1/24 dev d0
: >"$D/events"
start_module
check "a network of the machine inside the range is reported" wait_for 20 grep -q \
    "10.213.200.0/24" "$T/module.log"
lacks "and the rules are not added over it" "$(rules)" "10213:"

if [ "$FAILED" -gt 0 ]; then
    sed 's/^/       | /' "$T/module.log" "$D/events" | tail -40
    rules
fi
module_stop
kill $CORE "${NS[web]}" "${NS[db]}" 2>/dev/null
finish
