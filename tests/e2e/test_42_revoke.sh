#!/bin/bash
# Phase 2, slice 2, step 3: access that is taken away takes its open
# connections with it (phase-2-design.md §4.3, T25) [NET-4, NET-5, FAIL-1,
# FAIL-2, REL-2], with the real network module and a stand-in core
# (revoke_core.py), because the real core sends no egress yet (slice 3).
#  - box to box, box to outside, machine to box: an open TCP connection carries
#    nothing more within 2 s, also when the other end speaks first;
#  - an edge the other way round does not keep it alive;
#  - what is still allowed stays;
#  - when the connections cannot be removed the box is cut off, that is an
#    event, and it is tried again;
#  - what was taken away while the module was down is closed when it returns.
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

netns_internet || { fail "the pretend internet starts"; finish; exit 1; }
KEPT=93.184.0.11 # other.test
GONE=93.184.0.10 # allowed.test
in_internet ip address add $GONE/24 dev eth0
in_internet ip address add $KEPT/24 dev eth0
in_internet timeout 300 python3 -I "$HERE/net_probe.py" upstream "$T/upstream.log" \
    "$NETNS_INTERNET_ADDR" >"$T/upstream.out" 2>&1 </dev/null &
check "the pretend resolver is ready" wait_for 10 grep -q ready "$T/upstream.out"

timeout 300 python3 -I "$HERE/revoke_core.py" "$T/fake/network/network.sock" "$D" \
    >"$T/core.out" 2>&1 </dev/null &
CORE=$!
start_module() {
    module_start "$BIN/glassbox-network" --plugin-dir "$T/fake" \
        --upstream "$NETNS_INTERNET_ADDR:53" 2>>"$T/module.log"
}
start_module

N=0
# ask <json>: sends it and leaves the module's answer in $ANSWER
ask() {
    N=$((N + 1))
    echo "$1" >"$D/tmp.req" && mv "$D/tmp.req" "$D/req$N"
    wait_for 20 test -e "$D/answer$N" || { fail "the module answers request $N"; return 1; }
    ANSWER=$(cat "$D/answer$N")
}
GEN=0
# desired <web's needs> <web's egress domains>
desired() {
    GEN=$((GEN + 1))
    _egress=
    for d in $2; do _egress="$_egress${_egress:+,}{\"domain\":\"$d\",\"ports\":[443]}"; done
    ask "{\"type\":\"Desired\",\"generation\":$GEN,\"reserved_subnets\":[],\"projects\":[
        {\"net_id\":1,\"owner\":65534,\"box_ids\":{\"web\":1,\"db\":2,\"api\":3},\"project\":
        {\"name\":\"shop\",\"boxes\":[
          {\"name\":\"web\",\"needs\":[$1],\"egress\":[$_egress]},
          {\"name\":\"db\",\"needs\":[{\"box\":\"web\",\"ports\":[]}]},
          {\"name\":\"api\",\"needs\":[]}]}}]}"
    has "generation $GEN is applied" "$(echo "$ANSWER" | tr -d '\n')" '"outcome": "applied"'
}
DB_EDGE='{"box":"db","ports":[]}'
API_EDGE='{"box":"api","ports":[9000]}'

declare -A NS ADDR
number=0
desired "$DB_EDGE,$API_EDGE" "allowed.test other.test"
for box in web db api; do
    number=$((number + 1))
    setpriv --reuid=65501 --regid=65501 --clear-groups \
        unshare --user --map-root-user --net sleep 300 </dev/null >/dev/null 2>&1 &
    NS[$box]=$!
    check "a namespace for $box exists" wait_for 10 eval \
        "[ -n \"\$(readlink /proc/${NS[$box]}/ns/net)\" ] &&
         [ \"\$(readlink /proc/${NS[$box]}/ns/net)\" != \"\$(readlink /proc/self/ns/net)\" ]"
    ask "{\"type\":\"Attach\",\"req\":$number,\"netns\":\"/proc/${NS[$box]}/ns/net\",
        \"key\":{\"net_id\":1,\"net_box\":$number,\"instance\":0}}"
    ADDR[$box]=$(echo "$ANSWER" | grep -o '"address": "[0-9.]*"' | head -1 | cut -d'"' -f4)
    has "$box is attached" "$ANSWER" '"outcome": "attached"'
    check "$box has eth0" nsenter --net="/proc/${NS[$box]}/ns/net" ip link show eth0
    echo "$ANSWER" >>"$T/attached"
done
GW=${ADDR[web]%.*}.1
in_box() { _b=$1; shift; nsenter --net="/proc/${NS[$_b]}/ns/net" -- "$@"; }
for box in web db api; do
    in_box $box ip address add "${ADDR[$box]}/32" dev eth0
    in_box $box ip link set eth0 up
    in_box $box ip route add "$GW/32" dev eth0 scope link
    in_box $box ip route add default via "$GW"
done
veth_of_web() { ip -o link show | grep ": gbv0000000100@"; }

# the servers, which speak first when told
mkdir -p "$T/srv/web" "$T/srv/db" "$T/srv/api" "$T/srv/gone"
PUSH="timeout 300 python3 -I $HERE/net_probe.py push"
for box in web db api; do
    in_box $box $PUSH 9000 "$T/srv/$box" </dev/null >"$T/srv/$box/out" 2>&1 &
done
nsenter --net="/proc/$NETNS_INTERNET_PID/ns/net" -- sh -c \
    "$PUSH 443 $T/srv/gone </dev/null >$T/srv/gone/out 2>&1 &"
# one server for both outside addresses: "push gone" speaks on both
for s in web db api gone; do
    check "the $s server listens" wait_for 10 test -e "$T/srv/$s/ready"
done

for name in allowed.test other.test; do
    has "web looks up $name" \
        "$(in_box web timeout 20 python3 -I "$HERE/net_probe.py" dns "$GW" $name)" "rcode=0"
done
WATCH="timeout 300 python3 -I $HERE/net_probe.py watch"
watch_from() { # watch_from <box|machine> <log> <address> <port>
    if [ "$1" = machine ]; then
        $WATCH "$3" "$4" "$T/$2" </dev/null >"$T/$2.err" 2>&1 &
    else
        in_box "$1" $WATCH "$3" "$4" "$T/$2" </dev/null >"$T/$2.err" 2>&1 &
    fi
    check "the connection $2 is open" wait_for 10 grep -qs connected "$T/$2"
}
watch_from web to_db "${ADDR[db]}" 9000
watch_from web to_api "${ADDR[api]}" 9000
watch_from web to_gone $GONE 443
watch_from web to_kept $KEPT 443
watch_from machine to_web "${ADDR[web]}" 9000

push() { : >"$T/srv/$1/push$2"; }
arrived() { grep -qsx "pushed $2" "$T/$1"; }
# the server on 443 holds both outside connections
for s in web db api gone; do push $s 1; done
for flow in to_db to_api to_gone to_kept to_web; do
    check "control: $flow carries what the server sends" wait_for 10 arrived $flow 1
done
entries() { conntrack -L -f ipv4 -s "$1" -d "$2" 2>/dev/null | grep -c .; }
check "control: the connections are tracked" \
    test "$(entries "${ADDR[web]}" "${ADDR[db]}")" -gt 0 -a "$(entries "${ADDR[web]}" $GONE)" -gt 0

# --- take away web -> db and allowed.test (T25) -----------------------------
began=$(date +%s%N)
desired "$API_EDGE" "other.test"
closed() { [ "$(entries "${ADDR[web]}" "${ADDR[db]}")" = 0 ] && [ "$(entries "${ADDR[web]}" $GONE)" = 0 ]; }
check "their connection entries are deleted" wait_for 2 closed
check "within 2 s of the change" test $((($(date +%s%N) - began) / 1000000)) -lt 2000
for s in db gone api; do push $s 2; done
check "control: the edge that stays carries on" wait_for 10 arrived to_api 2
check "control: the allowed domain that stays carries on" wait_for 10 arrived to_kept 2
sleep 2
refute "box to box: nothing arrives, although db may still call web (T25)" arrived to_db 2
refute "box to outside: nothing arrives (T25)" arrived to_gone 2

# --- the connections cannot be removed (FAIL-2) -----------------------------
printf '#!/bin/sh\necho broken >&2\nexit 2\n' >"$T/broken" && chmod 755 "$T/broken"
tool=$(readlink -f "$(command -v conntrack)")
mount --bind "$T/broken" "$tool" || netns_fatal "cannot cover conntrack"
desired "" "other.test"
check "the box whose connections cannot be removed is cut off (FAIL-2)" \
    wait_for 5 eval '! veth_of_web | grep -q "[<,]UP[,>]"'
push api 3
push gone 3
sleep 2
refute "nothing arrives on the removed edge meanwhile" arrived to_api 3
check "it is an event (FAIL-1)" wait_for 10 grep -q "could not be closed" "$D/events"
sleep 3
refute "it stays cut off while the tool fails" eval 'veth_of_web | grep -q "[<,]UP[,>]"'
# lazy: a retry may be running the stand-in right now ("target is busy")
check "the tool works again" umount -l "$tool"
check "tried again: the box is connected again" \
    wait_for 10 eval 'veth_of_web | grep -q "[<,]UP[,>]"'
equals "and the connection entries are gone" "$(entries "${ADDR[web]}" "${ADDR[api]}")" 0
refute "the removed edge's connection stays closed" arrived to_api 3
push gone 4
check "control: the allowed connection carries on after the cut" wait_for 40 arrived to_kept 4

# --- taken away while the module is down (REL-2) ----------------------------
module_stop
GEN=$((GEN + 1))
N=$((N + 1))
check "control: still tracked while the module is down" test "$(entries "${ADDR[web]}" $KEPT)" -gt 0
# the stand-in core sends this to the module that comes back, as its first state
echo "{\"type\":\"Desired\",\"generation\":$GEN,\"reserved_subnets\":[],\"projects\":[
    {\"net_id\":1,\"owner\":65534,\"box_ids\":{\"web\":1,\"db\":2,\"api\":3},\"project\":
    {\"name\":\"shop\",\"boxes\":[{\"name\":\"web\",\"needs\":[]},{\"name\":\"db\",\"needs\":[]},
    {\"name\":\"api\",\"needs\":[]}]}}]}" >"$D/tmp.req" && mv "$D/tmp.req" "$D/req$N"
start_module
check "the returned module is told the new state" wait_for 20 test -e "$D/answer$N"
check "it closes what was taken away meanwhile (REL-2)" \
    wait_for 2 eval '[ $(entries "${ADDR[web]}" $KEPT) = 0 ]'
push gone 5
sleep 2
refute "nothing arrives on it" arrived to_kept 5

# --- machine to box: removal ------------------------------------------------
push web 2
check "control: the machine's connection to web still carries" wait_for 10 arrived to_web 2
check "control: and is tracked" test "$(conntrack -L -f ipv4 -d "${ADDR[web]}" 2>/dev/null | grep -c .)" -gt 0
ask '{"type":"Detach","req":50,"key":{"net_id":1,"net_box":1,"instance":0}}'
has "web is removed" "$ANSWER" '"applied"'
push web 3
sleep 2
refute "machine to box: nothing arrives (T25)" arrived to_web 3
equals "and no connection entry to it is left" \
    "$(conntrack -L -f ipv4 -d "${ADDR[web]}" 2>/dev/null | grep -c .)" 0

if [ "$FAILED" -gt 0 ]; then
    sed 's/^/       | /' "$T/core.out" "$T/module.log" "$D/events" | tail -40
fi
module_stop
kill $CORE "${NS[web]}" "${NS[db]}" "${NS[api]}" 2>/dev/null
finish
