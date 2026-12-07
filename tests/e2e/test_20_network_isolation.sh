#!/bin/sh
# Project networks, names, needs: edges and anti-spoofing [NET-1, NET-2, NET-3,
# NET-4, NET-6, TRN-1, FAIL-2, SEC-5], against the real kernel inside
# namespaces of this test (see net_lib.sh).
. "$(dirname "$0")/net_lib.sh"
net_enter "$@"

cat >"$WORK/desired.json" <<'EOF'
{"projects": [
  {"name": "shop", "boxes": [
    {"name": "web", "needs": [{"box": "api", "ports": [8000]}]},
    {"name": "api", "needs": [{"box": "db"}]},
    {"name": "db"},
    {"name": "db", "instance": 1}]},
  {"name": "other", "boxes": [{"name": "spy"}]}]}
EOF
for b in web api db db1 spy; do new_netns "$b" userns; done

# another program's firewall table, which must stay as it is (SEC-5)
nft 'add table inet theirs; add chain inet theirs c { type filter hook forward priority 0; }; add rule inet theirs c counter'
theirs_before=$(nft list table inet theirs | sed 's/packets [0-9]* bytes [0-9]*//')

lab_start
lab attach shop web 0 "$WORK/ns/web"
expect "nothing is connected before the policy is known" '"ok":false' "$REPLY_LINE"
# after the first answer the fixture is certainly running
expect "the module holds CAP_NET_ADMIN only" "^CapEff:.0000000000001000$" \
    "$(grep CapEff "/proc/$LAB_PID/status")"
expect "the module is not root" "^Uid:.65500" "$(grep '^Uid' "/proc/$LAB_PID/status")"

lab_ok sync "$WORK/desired.json"
expect "no problems after the first sync" "^\[\]$" "$(json "r['status']['problems']")"
expect "all machine checks pass" "^\[\]$" \
    "$(json "[c for c in r['status']['checks'] if not c['ok']]")"

lab attach shop web 0 /proc/self/ns/net
expect "the machine's own network is refused as a box" 'not of a box.*"ok":false' "$REPLY_LINE"
lab attach shop web 0 "$WORK/desired.json"
expect "a file that is no namespace is refused" '"ok":false' "$REPLY_LINE"
lab attach shop ghost 0 "$WORK/ns/web"
expect "an undeclared box is refused" '"ok":false' "$REPLY_LINE"

attach shop web 0 web
attach shop api 0 api
attach shop db 0 db
attach shop db 1 db1
attach other spy 0 spy
events >/dev/null
GATEWAY_MAC=$(ip -o link show "$(ip -j link show | python3 -I -c "import json,sys
print([l['ifname'] for l in json.load(sys.stdin) if l.get('ifalias','').startswith('glassbox:bridge:shop:')][0])")" |
    sed -n 's/.*link\/ether \([0-9a-f:]*\).*/\1/p')

# --- NET-1, NET-2 ------------------------------------------------------------
bridges=$(ip -j link show type bridge | python3 -I -c "import json,sys
print(len([l for l in json.load(sys.stdin) if l.get('ifalias','').startswith('glassbox:bridge:')]))")
expect "one bridge per project" "^2$" "$bridges"
expect "projects have different subnets" "^2$" \
    "$(for b in web spy; do ip_of $b | cut -d. -f1-3; done | sort -u | wc -l)"
expect "every box has its own address" "^5$" \
    "$(for b in web api db db1 spy; do ip_of $b; done | sort -u | wc -l)"
for b in web api db db1 spy; do start_server "$b" "$b" 8000 8001; done
ok "five boxes listen on the same ports"
start_server host machine 2222
for b in web api db spy; do
    expect "the machine (reverse proxy) reaches $b" "^ok $b peer=" \
        "$(probe connect "$(ip_of $b)" 8001)"
done

# --- NET-3 -------------------------------------------------------------------
db_both=$(printf '%s\n%s\n' "$(ip_of db)" "$(ip_of db1)" | sort | paste -sd, -)
for name in db db.shop.box DB.Shop.box; do
    expect "web resolves $name to both replicas" "^rcode=0 addresses=$db_both " \
        "$(box_probe web dns "$(gw_of web)" "$name")"
done
expect "web resolves api" "^rcode=0 addresses=$(ip_of api) " \
    "$(box_probe web dns "$(gw_of web)" api)"
expect "web cannot resolve another project's box" "^rcode=3 addresses= " \
    "$(box_probe web dns "$(gw_of web)" spy.other.box)"
expect "spy cannot resolve this project's boxes" "^rcode=3 addresses= " \
    "$(box_probe spy dns "$(gw_of spy)" db)"
expect "a box cannot ask the other project's name server" "^blocked" \
    "$(box_probe spy dns "$(gw_of web)" db)"
expect "an unknown name raises dns.nxdomain" '"kind": "dns.nxdomain"' "$(events)"
# the normal resolver of the system, with the settings the module returned
resolved=$(nsenter --net="$WORK/ns/web" unshare --mount sh -c "
    mount --bind $WORK/resolv.web /etc/resolv.conf &&
    python3 -I -c 'import socket; print(socket.gethostbyname(\"api\"))'" 2>&1)
expect "the system resolver finds a box by its short name" "^$(ip_of api)$" "$resolved"

# --- NET-4 -------------------------------------------------------------------
reaches web "$(ip_of api)" 8000 "api peer=$(ip_of web)" "declared edge"
reaches api "$(ip_of db)" 8000 "db peer=" "declared edge without ports"
reaches api "$(ip_of db1)" 8001 "db1 peer=" "edge covers every replica"
blocked web "$(ip_of api)" 8001 "port not declared"
blocked web "$(ip_of db)" 8000 "not declared"
blocked api "$(ip_of web)" 8000 "edges have a direction"
blocked db "$(ip_of api)" 8000 "no edge"
blocked db "$(ip_of db1)" 8000 "replicas do not need each other"
blocked spy "$(ip_of api)" 8000 "other project"
blocked web "$(ip_of spy)" 8000 "other project"
box_probe db udp "$(ip_of api)" 8000 undeclared-udp >/dev/null
box_probe web udp "$(ip_of api)" 8000 declared-udp >/dev/null
wait_for "udp" grep -q declared-udp "$WORK/udp.api"
ok "UDP follows a declared edge"
refute "undeclared UDP does not arrive" undeclared-udp "$(cat "$WORK/udp.api")"
expect "ping between boxes is blocked" "100% packet loss|0 received" \
    "$(in_box web ping -c1 -W1 "$(ip_of db)" 2>&1)"

# the machine itself is not reachable from a box (names only)
blocked web "$(gw_of web)" 2222 "service of the machine on the bridge address"
blocked web 93.184.0.1 2222 "service of the machine on its other address"
blocked web "$(gw_of spy)" 2222 "other bridge's address"

lab_ok reconcile
seen=$(events)
expect "a refused connection to a box is reported by name" \
    'Box web was refused a connection to box db .*port 8000/tcp' "$seen"
expect "with the box and a suggested action" \
    '"box": "web".*"kind": "denied.network".*add it to the needs' "$seen"
expect "a refused connection to the machine is reported" \
    'refused a connection to this machine' "$seen"

# --- NET-4: going around the router at layer 2 -------------------------------
# A box with every network capability (more than a real box has) addresses its
# neighbour directly.
direct() {
    in_box web ip route replace "$(ip_of db)/32" dev eth0 scope link
    in_box web ip neigh replace "$(ip_of db)" lladdr "$(mac_of db)" dev eth0 nud permanent
    in_box db ip route replace "$(ip_of web)/32" dev eth0 scope link
    in_box db ip neigh replace "$(ip_of web)" lladdr "$(mac_of web)" dev eth0 nud permanent
}
direct
blocked web "$(ip_of db)" 8000 "directly by hardware address"
# control: without port isolation the same attempt succeeds, so the test can tell
web_if=$(veth_of shop web 0)
db_if=$(veth_of shop db 0)
for i in "$web_if" "$db_if"; do
    ip link set dev "$i" type bridge_slave isolated off learning on flood on
done
nft_br=$(cat /proc/sys/net/bridge/bridge-nf-call-iptables 2>/dev/null || echo 0)
echo 0 >/proc/sys/net/bridge/bridge-nf-call-iptables 2>/dev/null || true
reaches web "$(ip_of db)" 8000 "db peer=" "control: isolation switched off by hand"
[ "$nft_br" = 0 ] || echo "$nft_br" >/proc/sys/net/bridge/bridge-nf-call-iptables
lab_ok reconcile
expect "the change is noticed and undone" 'network settings of box web had changed' "$(events)"
blocked web "$(ip_of db)" 8000 "after the repair"
in_box web ip neigh del "$(ip_of db)" dev eth0
in_box web ip route del "$(ip_of db)/32" dev eth0
in_box db ip neigh del "$(ip_of web)" dev eth0
in_box db ip route del "$(ip_of web)/32" dev eth0
reaches web "$(ip_of api)" 8000 "api" "declared edge still works"

# --- NET-6: spoofing ----------------------------------------------------------
# forge NS KIND SRCMAC SRCIP DSTIP PORT TEXT [ARPMAC]
forge() {
    ns=$1
    shift
    box_probe "$ns" frame "$@" >/dev/null || fail_hard "could not send a frame from $ns"
}
settle() { python3 -c 'import time; time.sleep(0.7)'; }
forge web udp "$(mac_of web)" "$(ip_of web)" "$(ip_of api)" 8000 honest-frame
wait_for "hand-made frame" grep -q honest-frame "$WORK/udp.api"
ok "control: web's own hand-made frame arrives"
lab_ok reconcile
events >/dev/null
forge db udp "$(mac_of db)" "$(ip_of web)" "$(ip_of api)" 8000 forged-ip
forge db udp "$(mac_of web)" "$(ip_of web)" "$(ip_of api)" 8000 forged-ip-and-mac
forge db udp "$(mac_of web)" "$(ip_of db)" "$(ip_of api)" 8000 forged-mac
forge spy udp "$(mac_of web)" "$(ip_of web)" "$(ip_of api)" 8000 forged-from-other-project
forge db arp "$(mac_of db)" "$(gw_of web)" "$(ip_of web)" 0 x
forge db arp "$(mac_of db)" "$(ip_of web)" "$(gw_of web)" 0 x
forge db arp "$(mac_of db)" "$(ip_of db)" "$(gw_of web)" 0 x "$(mac_of web)"
forge db ipv6 "$(mac_of db)" "$(ip_of db)" "$(ip_of api)" 0 x
forge db short "$(mac_of db)" "$(ip_of db)" "$(ip_of api)" 0 x
settle
refute "no forged datagram arrives" forged "$(cat "$WORK/udp.api")"
expect "the machine's neighbour entry of web is unchanged" "$(mac_of web)" \
    "$(ip neigh show "$(ip_of web)")"
drops=$(tc -s -j qdisc show dev "$db_if" ingress | python3 -I -c "import json,sys
print([q['drops'] for q in json.load(sys.stdin) if q['kind']=='clsact'][0])")
expect "the filter on db's port counted its forged frames" "^([89]|[1-9][0-9]+)$" "$drops"
lab_ok reconcile
seen=$(events)
expect "forged frames are reported for the sending box" \
    '"box": "db".*"kind": "denied.network".*frames that were blocked' "$seen"

# taking over another box's identity completely
db_mac=$(mac_of db)
in_box db sh -ec "
    ip link set eth0 down
    ip link set eth0 address $(mac_of web)
    ip address flush dev eth0
    ip address add $(ip_of web)/32 dev eth0
    ip link set eth0 up
    ip route add $(gw_of web)/32 dev eth0 scope link
    ip route add default via $(gw_of web)"
blocked db "$(ip_of api)" 8000 "wearing web's addresses"
blocked db "$(gw_of web)" 2222 "wearing web's addresses, towards the machine"
expect "wearing web's addresses, no names either" "^blocked" \
    "$(box_probe db dns "$(gw_of web)" api)"
reaches web "$(ip_of api)" 8000 "api" "web is unaffected"

# control: the port filter is what stops this. Without it the frame arrives.
ip link set dev "$db_if" type bridge_slave learning off
tc filter delete dev "$db_if" ingress
forge db udp "$(mac_of web)" "$(ip_of web)" "$(ip_of api)" 8000 control-without-filter
wait_for "control frame" grep -q control-without-filter "$WORK/udp.api"
ok "control: with the filter removed by hand the forged frame arrives"
lab_ok reconcile
forge db udp "$(mac_of web)" "$(ip_of web)" "$(ip_of api)" 8000 forged-after-repair
settle
refute "the filter is back" forged-after-repair "$(cat "$WORK/udp.api")"
events >/dev/null

# the second layer: nftables refuses a sender whose pair of addresses is wrong
tc filter delete dev "$db_if" ingress
forge db udp "$db_mac" "$(ip_of web)" "$(ip_of api)" 8000 forged-second-layer
settle
refute "without the filter, a wrong pair of addresses is still refused" \
    forged-second-layer "$(cat "$WORK/udp.api")"
lab_ok reconcile

# somebody outside claiming to be a box
in_box wan sh -ec "ip route add $(ip_of api | cut -d. -f1-3).0/24 via 93.184.0.1; ip address add $(ip_of web)/32 dev lo"
expect "an outsider with a box's address gets nowhere" "^blocked" "$(in_box wan python3 -I -c "
import socket
s = socket.socket(); s.settimeout(1.5)
s.bind(('$(ip_of web)', 0))
try:
    s.connect(('$(ip_of api)', 8000)); print('ok')
except OSError as e:
    print('blocked', e)")"
blocked wan "$(ip_of api)" 8000 "outsider without ingress"
expect "an outsider cannot ask a project's name server" "^blocked" \
    "$(box_probe wan dns "$(gw_of web)" api)"

# --- hostile lookups ----------------------------------------------------------
box_probe web junk "$(gw_of web)" 3000 >/dev/null
python3 -c 'import time; time.sleep(3)'
expect "the name server still answers after 3000 malformed packets" \
    "^rcode=0 addresses=$(ip_of api) " "$(box_probe web dns "$(gw_of web)" api)"
count=$(events | wc -l)
expect "and the flood did not flood the events ($count)" "^([1-9]|[1-9][0-9])$" "$count"

expect "the other firewall table is untouched" "^same$" \
    "$([ "$(nft list table inet theirs | sed 's/packets [0-9]* bytes [0-9]*//')" = "$theirs_before" ] && echo same)"
lab_ok teardown
expect "teardown removes every interface" "^0$" \
    "$(ip -o link show | grep -Ec ': (gb-|gbv|gbp)')"
refute "teardown removes the table" glassbox "$(nft list tables)"
lab_stop
net_done
