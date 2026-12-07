#!/bin/bash
# Phase 2, slice 2, step 5: an address goes to another box only when nothing of
# the old one can reach it (phase-2-design.md §3 I6, threats T5, T24, T28)
# [NET-1, FAIL-1, FAIL-2, REL-2, REL-3], with the real network module and a
# stand-in core (revoke_core.py), which here does what the real core must not:
# it gives a removed box's address to a new box at once.
#  - connections that cannot be deleted keep the address from the new box;
#  - once they are deleted, late packets of the old box's TCP and UDP
#    connections do not reach the new holder;
#  - a restarted module makes no rule twice.
# Not covered: the 1 h 5 s hold (the core's) and the proxy's reload (slice 4).
. "$(dirname "$0")/netns_env.sh"
netns_env_enter "$@"
. "$(dirname "$0")/lib.sh"

HERE=$(cd "$(dirname "$0")" && pwd)
for tool in conntrack python3; do
    command -v "$tool" >/dev/null || netns_fatal "$tool is not installed; test not run"
done
D=$T/core
mkdir -p "$D" "$T/fake/network" "$T/gone" "$T/udp" && chmod -R 755 "$T"
chmod 755 /srv/glassbox-e2e

netns_internet || { fail "the pretend internet starts"; finish; exit 1; }
KEPT=93.184.0.11 # other.test
in_internet ip address add $KEPT/24 dev eth0
in_internet timeout 300 python3 -I "$HERE/net_probe.py" upstream "$T/upstream.log" \
    "$NETNS_INTERNET_ADDR" >"$T/upstream.out" 2>&1 </dev/null &
check "the pretend resolver is ready" wait_for 10 grep -q ready "$T/upstream.out"

# udp <bind address> <port> <log> [<to> <port>]: logs every datagram; with a
# target it sends one first. For each file <log>.late<N> it sends "late N" to
# whoever it heard from last.
cat >"$T/udp.py" <<'EOF'
import os, socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind((sys.argv[1], int(sys.argv[2])))
s.settimeout(0.05)
log, n, peer = sys.argv[3], 1, None
if len(sys.argv) > 4:
    s.sendto(b"hello", (sys.argv[4], int(sys.argv[5])))
open(log, "a").close()
open(log + ".ready", "w").close()
while True:
    try:
        data, peer = s.recvfrom(2000)
        with open(log, "a") as f:
            f.write(data.decode(errors="replace") + "\n")
    except socket.timeout:
        pass
    if peer and os.path.exists(f"{log}.late{n}"):
        s.sendto(f"late {n}".encode(), peer)
        n += 1
EOF

timeout 300 python3 -I "$HERE/revoke_core.py" "$T/fake/network/network.sock" "$D" \
    >"$T/core.out" 2>&1 </dev/null &
CORE=$!
start_module() {
    module_start "$BIN/glassbox-network" --plugin-dir "$T/fake" \
        --upstream "$NETNS_INTERNET_ADDR:53" 2>>"$T/module.log"
}
start_module

N=0
ask() {
    N=$((N + 1))
    echo "$1" >"$D/tmp.req" && mv -f "$D/tmp.req" "$D/req$N"
    wait_for 20 test -e "$D/answer$N" || { fail "the module answers request $N"; return 1; }
    ANSWER=$(cat "$D/answer$N")
}
GEN=0
desired() { # desired <box_ids json> <boxes json>
    GEN=$((GEN + 1))
    ask "{\"type\":\"Desired\",\"generation\":$GEN,\"reserved_subnets\":[],\"projects\":[
        {\"net_id\":1,\"owner\":65534,\"box_ids\":$1,\"project\":{\"name\":\"shop\",\"boxes\":$2}}]}"
}

declare -A NS
for box in web next; do
    setpriv --reuid=65501 --regid=65501 --clear-groups \
        unshare --user --map-root-user --net sleep 300 </dev/null >/dev/null 2>&1 &
    NS[$box]=$!
    check "a namespace for $box exists" wait_for 10 eval \
        "[ -n \"\$(readlink /proc/${NS[$box]}/ns/net)\" ] &&
         [ \"\$(readlink /proc/${NS[$box]}/ns/net)\" != \"\$(readlink /proc/self/ns/net)\" ]"
done
in_box() { _b=$1; shift; nsenter --net="/proc/${NS[$_b]}/ns/net" -- "$@"; }
attach() { # attach <box> <number>
    ask "{\"type\":\"Attach\",\"req\":$N,\"netns\":\"/proc/${NS[$1]}/ns/net\",
        \"key\":{\"net_id\":1,\"net_box\":$2,\"instance\":0}}"
}
configure() { # configure <box> <address>
    check "$1 has eth0" in_box "$1" ip link show eth0
    in_box "$1" ip address add "$2/32" dev eth0
    in_box "$1" ip link set eth0 up
    in_box "$1" ip route add "${2%.*}.1/32" dev eth0 scope link
    in_box "$1" ip route add default via "${2%.*}.1"
}

EGRESS='[{"domain":"other.test","ports":[443]},{"domain":"other.test","ports":[443],"protocol":"udp"}]'
desired '{"web":1}' "[{\"name\":\"web\",\"egress\":$EGRESS}]"
has "the first state is applied" "$ANSWER" '"outcome": "applied"'
attach web 1
has "web is attached" "$ANSWER" '"outcome": "attached"'
ADDR=$(echo "$ANSWER" | grep -o '"address": "[0-9.]*"' | head -1 | cut -d'"' -f4)
check "web has an address" test -n "$ADDR"
configure web "$ADDR"
GW=${ADDR%.*}.1
has "web looks up other.test" \
    "$(in_box web timeout 20 python3 -I "$HERE/net_probe.py" dns "$GW" other.test)" "rcode=0"

# --- web holds a TCP and a UDP connection to the outside --------------------------------------
nsenter --net="/proc/$NETNS_INTERNET_PID/ns/net" -- timeout 300 python3 -I "$HERE/net_probe.py" \
    push 443 "$T/gone" </dev/null >"$T/gone/out" 2>&1 &
nsenter --net="/proc/$NETNS_INTERNET_PID/ns/net" -- timeout 300 python3 -I "$T/udp.py" \
    $KEPT 443 "$T/udp/server" </dev/null >"$T/udp/server.err" 2>&1 &
check "the TCP server listens" wait_for 10 test -e "$T/gone/ready"
check "the UDP server listens" wait_for 10 test -e "$T/udp/server.ready"
in_box web timeout 300 python3 -I "$HERE/net_probe.py" watch $KEPT 443 "$T/tcp.web" \
    </dev/null >"$T/tcp.err" 2>&1 &
in_box web timeout 300 python3 -I "$T/udp.py" 0.0.0.0 5555 "$T/udp/web" $KEPT 443 \
    </dev/null >"$T/udp/web.err" 2>&1 &
WEB_UDP=$!
check "web's TCP connection is open" wait_for 10 grep -qs connected "$T/tcp.web"
check "web's datagram arrives outside" wait_for 10 grep -qs hello "$T/udp/server"
: >"$T/udp/server.late1"
check "control: the outside's datagram reaches web" wait_for 10 grep -qs "late 1" "$T/udp/web"
entries() { conntrack -L -f ipv4 2>/dev/null | grep -c "=$ADDR "; }
check "control: web's connections are tracked" test "$(entries)" -ge 2

# --- the connections cannot be deleted: the address stays with nobody (I6 b) ------------------
printf '#!/bin/sh\necho broken >&2\nexit 2\n' >"$T/broken" && chmod 755 "$T/broken"
tool=$(readlink -f "$(command -v conntrack)")
mount --bind "$T/broken" "$tool" || netns_fatal "cannot cover conntrack"
ask '{"type":"Detach","req":90,"key":{"net_id":1,"net_box":1,"instance":0}}'
has "web is not called removed while its connections stay" "$ANSWER" '"refused"'
kill "$WEB_UDP" "${NS[web]}" 2>/dev/null
desired '{"next":2}' "[{\"name\":\"next\",\"address\":\"$ADDR\"}]"
attach next 2
has "no other box gets the address meanwhile (I6 b)" "$ANSWER" '"outcome": "refused"'
has "and the reason says why" "$ANSWER" "open connections"
refute "it has no interface" in_box next ip link show eth0

# --- deleted: the new holder gets nothing of the old box (T28) --------------------------------
check "the tool works again" umount -l "$tool"
check "the entries are deleted when tried again" wait_for 10 eval '[ "$(entries)" = 0 ]'
attach next 2
has "now the new box is attached" "$ANSWER" '"outcome": "attached"'
has "at the old address" "$ANSWER" "\"address\": \"$ADDR\""
configure next "$ADDR"
in_box next timeout 200 python3 -I "$T/udp.py" 0.0.0.0 5555 "$T/udp/next" \
    </dev/null >"$T/udp/next.err" 2>&1 &
check "the new box listens on the old port" wait_for 10 test -e "$T/udp/next.ready"
: >"$T/udp/server.late2"
: >"$T/gone/push1"
sleep 2
refute "a late datagram of web's connection does not reach it (T28)" grep -qs late "$T/udp/next"
equals "no connection entry names the address" "$(entries)" 0
timeout 20 python3 -I "$HERE/net_probe.py" udp "$ADDR" 5555 control >/dev/null
check "control: the new box does receive datagrams" wait_for 10 grep -qs control "$T/udp/next"

# --- a restarted module makes nothing twice (T24, REL-3) --------------------------------------
rules() { nft list table inet glassbox | grep -cE 'accept|drop|reject|jump|goto'; }
before=$(rules)
connections() { grep -c 'connected to glassbox' "$T/module.log"; }
seen=$(connections)
module_stop
start_module
check "the module reconnects" wait_for 15 eval "[ \$(connections) -gt $seen ]"
sleep 5
equals "the same number of rules after a restart (T24)" "$(rules)" "$before"
equals "and one interface for the box" "$(ip -o link show | grep -c ': gbv')" 1

if [ "$FAILED" -gt 0 ]; then
    sed 's/^/       | /' "$T/core.out" "$T/module.log" "$D/events" | tail -40
fi
module_stop
kill $CORE "${NS[next]}" 2>/dev/null
finish
