#!/bin/bash
# Phase 2, slice 2, step 6: the firewall removed or changed by another program
# (phase-2-design.md §5; threats T11, T37, T38) [NET-4, NET-6, FAIL-1, FAIL-2,
# FAIL-3, REL-2], with the real network module and a stand-in core
# (revoke_core.py), inside a network namespace of its own.
#  - every change to glassbox's table cuts every box, each owner is told, the
#    table is written again, open connections end, then the links come back;
#  - while it cannot be restored everything stays off and nothing is attached;
#  - the change is watched for (nft monitor), and a dead watch is an event;
#  - a box that ends during the cut does not keep the others on.
# Not covered here: the routing backstop and the module stopped (test_51); the
# 100-run measurement of §5.
. "$(dirname "$0")/netns_env.sh"
netns_env_enter "$@"
. "$(dirname "$0")/lib.sh"

HERE=$(cd "$(dirname "$0")" && pwd)
for tool in conntrack python3 pgrep; do
    command -v "$tool" >/dev/null || netns_fatal "$tool is not installed; test not run"
done
D=$T/core
mkdir -p "$D" "$T/fake/network" && chmod -R 755 "$T"
chmod 755 /srv/glassbox-e2e

timeout 400 python3 -I "$HERE/revoke_core.py" "$T/fake/network/network.sock" "$D" \
    >"$T/core.out" 2>&1 </dev/null &
CORE=$!
: >"$D/events"
module_start "$BIN/glassbox-network" --plugin-dir "$T/fake" --upstream 192.0.2.1:53 \
    2>>"$T/module.log"

N=0
ask() {
    N=$((N + 1))
    echo "$1" >"$D/tmp.req" && mv -f "$D/tmp.req" "$D/req$N"
    wait_for 20 test -e "$D/answer$N" || { fail "the module answers request $N"; return 1; }
    ANSWER=$(cat "$D/answer$N")
}
PROJECT='{"net_id":1,"owner":65534,"box_ids":{"web":1,"db":2,"api":3},"project":
    {"name":"shop","boxes":[{"name":"web","needs":[{"box":"db"}]},{"name":"db"},{"name":"api"}]}}'
ask "{\"type\":\"Desired\",\"generation\":1,\"reserved_subnets\":[],\"projects\":[$PROJECT]}"
has "the state is applied" "$ANSWER" '"outcome": "applied"'

declare -A NS ADDR
in_box() { _b=$1; shift; nsenter --net="/proc/${NS[$_b]}/ns/net" -- "$@"; }
number=0
for box in web db api; do
    number=$((number + 1))
    setpriv --reuid=65501 --regid=65501 --clear-groups \
        unshare --user --map-root-user --net sleep 400 </dev/null >/dev/null 2>&1 &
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
for box in db api; do
    in_box $box timeout 400 python3 -I "$HERE/net_probe.py" serve $box "$T/udp.$box" 8000 \
        </dev/null >"$T/server.$box" 2>&1 &
    check "the $box server listens" wait_for 10 grep -q ready "$T/server.$box"
done
connect() { in_box web timeout 20 python3 -I "$HERE/net_probe.py" connect "${ADDR[$1]}" 8000; }
has "control: the declared edge works" "$(connect db)" "ok db"
has "control: the undeclared one does not" "$(connect api)" "blocked"

links() { ip -o link show | grep -E ': gb[pv]'; }
up() { links | grep -c '[<,]UP[,>]'; }
total() { links | grep -c .; }
all_up() { [ "$(up)" = "$(total)" ] && [ "$(total)" -ge 3 ]; }
events() { grep -c "|$1" "$D/events"; }
# the rules that decide, without their packet counts
rules() {
    { nft list chain inet glassbox from_box; nft list set inet glassbox bridges; } 2>&1 |
        sed 's/counter packets [0-9]* bytes [0-9]*/counter/'
}
PRISTINE=$(rules)
equals "the bridge and three boxes are up" "$(up)" 4

# --- the watch (design §5) ----------------------------------------------------------------------
watcher() { pgrep -P "$NETNS_MODULE_PID" -f 'nft -j monitor'; }
check "the module watches the firewall (nft monitor)" wait_for 5 watcher

# --- cut, and cut as long as it cannot be restored (FAIL-2) --------------------------------------
in_box web timeout 400 python3 -I "$HERE/net_probe.py" hold "${ADDR[db]}" 8000 "$T" \
    </dev/null >"$T/hold.err" 2>&1 &
check "web holds a connection to db" wait_for 10 test -e "$T/connected"
tracked() { conntrack -L -f ipv4 -s "${ADDR[web]}" -d "${ADDR[db]}" 2>/dev/null | grep -c .; }
check "control: it is tracked" test "$(tracked)" -gt 0
printf '#!/bin/sh\necho broken >&2\nexit 2\n' >"$T/broken" && chmod 755 "$T/broken"
tool=$(readlink -f "$(command -v conntrack)")
mount --bind "$T/broken" "$tool" || netns_fatal "cannot cover conntrack"
statuses() { grep -c . "$D/status"; }
before_cut=$(statuses) # no Desired is sent from here on
nft delete table inet glassbox
check "every box link and the bridge are switched off" wait_for 3 eval '[ "$(up)" = 0 ]'
check "the owner is told, naming the boxes (FAIL-1)" wait_for 10 grep -q \
    '|Network cut.*web of project shop' "$D/events"
has "and that it is a machine-wide error" "$(cat "$D/events")" "core.error|glassbox's firewall rules"
has "the owner's event is network.cut (N12)" "$(cat "$D/events")" "network.cut|Network cut off"
# how many boxes the newest Status calls connected (true) or not (false); `ps`
# shows a cut from this (§1.5), and nothing asks the module for it
said() { tail -1 "$D/status" | grep -o "\"connected\": $1" | grep -c .; }
check "the core is told unasked that no box is connected while cut" wait_for 10 eval \
    '[ "$(statuses)" -gt "$before_cut" ] && [ "$(said false)" = 3 ]'
sleep 4
equals "still off while it cannot be restored" "$(up)" 0
equals "said once" "$(events 'Network cut')" 1
has "nothing passes on the declared edge" "$(connect db)" "blocked"
ask "{\"type\":\"Attach\",\"req\":10,\"netns\":\"/proc/${NS[web]}/ns/net\",
    \"key\":{\"net_id\":1,\"net_box\":1,\"instance\":0}}"
has "nothing is attached meanwhile (SEC-8)" "$ANSWER" '"outcome": "refused"'
check "the tool works again" umount -l "$tool"
check "restored: every link is up again" wait_for 45 all_up
check "the owner is told" wait_for 10 grep -q '|Network restored' "$D/events"
has "as network.restored (N12)" "$(cat "$D/events")" "network.restored|Network restored"
check "and the core, that all three are connected again" wait_for 10 eval '[ "$(said true)" = 3 ]'
equals "the connection open before the cut has no entry left" "$(tracked)" 0
equals "the rules are as before" "$(rules)" "$PRISTINE"
has "the declared edge works" "$(connect db)" "ok db"
has "the undeclared one is still blocked" "$(connect api)" "blocked"

# --- each kind of change (T11, T38) -------------------------------------------------------------
nft list table inet glassbox >"$T/saved"
change() { # change <description> <command...>
    _what=$1
    shift
    _cut=$(events 'Network cut')
    _restored=$(events 'Network restored')
    _began=$(date +%s%N)
    check "$_what: done" "$@"
    check "$_what: boxes are cut" wait_for 10 eval "[ \$(events 'Network cut') -gt $_cut ]"
    check "$_what: and restored" wait_for 45 eval \
        "[ \$(events 'Network restored') -gt $_restored ]"
    echo "       $_what: restored after at most $((($(date +%s%N) - _began) / 1000000)) ms"
    check "$_what: every link is up" wait_for 10 all_up
    equals "$_what: the rules are as before" "$(rules)" "$PRISTINE"
    has "$_what: the declared edge works" "$(connect db)" "ok db"
    has "$_what: the undeclared one is blocked" "$(connect api)" "blocked"
}
change "table deleted" nft delete table inet glassbox
change "whole ruleset flushed" nft flush ruleset
change "a chain emptied" nft flush chain inet glassbox from_box
change "a set emptied" nft flush set inet glassbox bridges
change "an accept rule inserted" nft insert rule inet glassbox from_box accept
change "a saved table loaded again (L8)" nft -f "$T/saved"

# --- the watch dies -----------------------------------------------------------------------------
old=$(watcher)
check "the watch is ended" kill "${old:-999999999}" # never "kill 0"
check "that is an event (FAIL-3)" wait_for 10 grep -q 'watch' "$D/events"
check "and it is started again" wait_for 10 eval \
    "[ -n \"\$(watcher)\" ] && [ \"\$(watcher)\" != \"$old\" ]"

# --- a box ends during the cut (L7, T37) --------------------------------------------------------
mount --bind "$T/broken" "$tool" || netns_fatal "cannot cover conntrack"
kill "${NS[api]}" 2>/dev/null
check "api's server is ended" pkill -f "net_probe.py serve api"
nft delete table inet glassbox
check "every link that is left is switched off" wait_for 5 eval '[ "$(up)" = 0 ]'
sleep 2
equals "and stays off" "$(up)" 0
check "the tool works again" umount -l "$tool"
check "the others come back" wait_for 45 eval '[ "$(up)" = 3 ]'
has "the declared edge works" "$(connect db)" "ok db"

if [ "$FAILED" -gt 0 ]; then
    sed 's/^/       | /' "$T/module.log" "$D/events" | tail -40
    nft list table inet glassbox | tail -40
fi
module_stop
kill $CORE "${NS[web]}" "${NS[db]}" 2>/dev/null
finish
