#!/bin/bash
# Phase 2, slice 1b: the thin path with the real core and the real network
# module (phase-2-design.md §1-§3) [NET-1, NET-2, NET-3, NET-4, NET-6, SEC-3,
# SEC-5, SEC-8, PLG-1, PLG-2, PLG-3, PLG-6, REL-1, REL-3, TRN-1, I1, I2, I3,
# L9, L10, N7; threats T1, T2, T4, T5, T6, T39].
#  - glassbox-network connects as its own user with CAP_NET_ADMIN only, and
#    glassbox-dns runs with no capability, confined;
#  - boxes of one project connect where declared, and nowhere else (T1);
#  - boxes of other owners, same project name included, are out of reach and
#    their names do not exist (T2, T4);
#  - a box cannot change its address, and cannot use another's (T6);
#  - refused traffic and names are events in the owner's history only;
#  - a stopped box leaves no interface, rule, name, open connection or held
#    namespace (T39); a new box does not get a removed box's address (T5);
#  - core and module restarts leave running boxes their network (REL-1).
. "$(dirname "$0")/netns_env.sh"
netns_env_enter "$@"
. "$(dirname "$0")/lib.sh"

HERE=$(cd "$(dirname "$0")" && pwd)
start_daemon $(netns_core_options) --socket-group 65534 --stop-grace-ms 1000
netns_internet || { fail "the pretend internet starts"; finish; exit 1; }
UPLOG=$T/upstream.log
: >"$UPLOG"
in_internet timeout 600 python3 -I "$HERE/net_probe.py" upstream "$UPLOG" "$NETNS_INTERNET_ADDR" \
    >"$T/upstream.out" 2>&1 </dev/null &
check "the pretend resolver is ready" wait_for 10 grep -q ready "$T/upstream.out"

MODLOG=$T/module.log
start_module() {
    module_start "$BIN/glassbox-network" --plugin-dir "$NETNS_PLUGIN_DIR" \
        --upstream "$NETNS_INTERNET_ADDR:53" 2>>"$MODLOG"
}
connections() { grep -c 'connected to glassbox' "$MODLOG"; }
dns_child() {
    for t in /proc/"$NETNS_MODULE_PID"/task/*/children; do
        for p in $(cat "$t" 2>/dev/null); do
            [ "$(cat "/proc/$p/comm" 2>/dev/null)" = glassbox-dns ] && echo "$p"
        done
    done | head -1
}
status_of() { awk -v k="$2:" '$1 == k { print $2 }' "/proc/$1/status"; }
veths() { ip -o link show | grep -c ': gbv'; }
bridges() { ip -o link show | grep -c ': gbp'; }

start_module
check "the real module connects to the core (PLG-3)" wait_for 10 eval '[ $(connections) -ge 1 ]'
if [ "$FAILED" -gt 0 ]; then
    sed 's/^/       | /' "$MODLOG"
    module_stop
    finish
    exit 1
fi
equals "it runs as its own user, never root (PLG-6)" \
    "$(awk '/^Uid:/ {print $2, $3, $4, $5}' "/proc/$NETNS_MODULE_PID/status")" \
    "65510 65510 65510 65510"
for set in CapEff CapPrm CapBnd CapAmb; do
    equals "its $set is CAP_NET_ADMIN only" "$(status_of "$NETNS_MODULE_PID" $set)" \
        0000000000001000
done

# --- projects --------------------------------------------------------------------------
as() { _u=$1; shift; setpriv --reuid="$_u" --regid="$_u" --groups=65534 -- "$@"; }
ugb() { _u=$1; _c=$2; shift 2; as "$_u" timeout 90 "$BIN/glassbox" "$_c" --socket "$SOCK" "$@"; }
mkdir -p "$T/projects" && chmod 755 "$T/projects"
mkproject() { # mkproject <uid> <name> <yaml>
    _d=$T/projects/$1/$2
    mkdir -p "$_d"
    printf '%s\n' "$3" >"$_d/glassbox.yaml"
    cp "$HERE/netmod_app.py" "$_d/app.py"
    echo 'web: exec python3 -u app.py' >"$_d/Procfile"
    chown -R "$1:$1" "$T/projects/$1"
    chmod -R a+rX "$T/projects/$1"
    echo "$_d"
}
shopfile='format: 1
boxes:
  web:
    needs: [{ box: api, ports: [8000] }]
  api: {}
  db:
    needs: [api]'
pair='format: 1
boxes:
  web:
    needs: [api]
  api: {}'
other='format: 1
boxes:
  spy:
    needs: [bait]
  bait: {}'
shop=$(mkproject 0 shop "$shopfile")
spyp=$(mkproject 0 other "$other")
shop_a=$(mkproject 65534 shop "$pair")
shop_b=$(mkproject 65533 shop "$pair")

# owner project box
start_box() {
    if [ "$1" = 0 ]; then _dir=$T/projects/0/$2; else _dir=$T/projects/$1/$2; fi
    ugb "$1" run "$_dir" --project "$2" --name "$3" -d --restart never
}
# The same box and project names exist for several owners. The labels the
# module puts on its interfaces say which is whose: a bridge's label holds the
# project's number and owner, a box's its name, address and project number.
addr() { # addr <owner> <box> [project]
    ip -j link show | python3 -I -c '
import json, sys
owner, box, project = sys.argv[1:4]
labels = [l.get("ifalias", "").split(":") for l in json.load(sys.stdin)]
ours = {p[4] for p in labels if p[:2] == ["glassbox", "bridge"] and p[5] == owner}
for p in labels:
    if p[:2] == ["glassbox", "box"] and p[3] == box and p[6] in ours \
            and project in ("", p[2]):
        print(p[5])
' "$1" "$2" "${3:-}"
}
# The first process of the box whose eth0 really has that address.
ns_of() { # ns_of <owner> <box> [project]
    _a=$(addr "$@")
    [ -n "$_a" ] || return 1
    for g in "$CG"/boxes/*; do
        for p in $(cat "$g/cgroup.procs" 2>/dev/null); do
            [ "$(tr '\0' ' ' <"/proc/$p/cmdline" 2>/dev/null)" = "paddock-init " ] || continue
            if nsenter --net="/proc/$p/ns/net" ip -4 -o addr show dev eth0 2>/dev/null |
                grep -qF " $_a/32 "; then
                echo "$p"
                return 0
            fi
        done
    done
    return 1
}
# A box's project is named where an owner has the same box name twice.
project_of() { case $1 in bait | spy) echo other ;; *) echo shop ;; esac; }
in_box() { _p=$(ns_of "$1" "$2" "$(project_of "$2")"); shift 2; nsenter --net="/proc/${_p:-0}/ns/net" -- "$@"; }
probe() { _o=$1; _b=$2; shift 2; in_box "$_o" "$_b" env GATEWAY_MAC="${GATEWAY_MAC:-}" timeout 20 python3 -I "$HERE/net_probe.py" "$@"; }
gw() { addr "$1" "$2" "$(project_of "$2")" | sed 's/\.[0-9]*$/.1/'; }
mac_of_ip() { echo "$1" | awk -F. '{ printf "02:67:%02x:%02x:%02x:%02x", $1, $2, $3, $4 }'; }
logs() { ugb "$1" logs "$2" --project "$3" 2>&1; }
log_has() { logs "$1" "$2" "$3" | grep -qF -- "$4"; }
events() { as "$1" timeout 60 python3 "$HERE/api.py" "$SOCK" allevents; }
event_has() { events "$1" | grep -qF -- "$2"; }

for b in "0 shop api" "0 shop db" "0 shop web" "0 other bait" "0 other spy" \
    "65534 shop api" "65534 shop web" "65533 shop api" "65533 shop web"; do
    # shellcheck disable=SC2086
    set -- $b
    check "user $1 starts box $3 of project $2 wired (SEC-8)" start_box "$1" "$2" "$3"
done
for b in "0 api shop" "0 db shop" "0 web shop" "0 bait other" "0 spy other" \
    "65534 api shop" "65534 web shop" "65533 api shop" "65533 web shop"; do
    # shellcheck disable=SC2086
    set -- $b
    check "user $1's $2 runs its app" wait_for 20 log_has "$1" "$2" "$3" started
done
equals "one veth per wired box" "$(veths)" 9
equals "one bridge per network project, per owner (NET-1, I2)" "$(bridges)" 4
names() { ip -o link show | awk -F': ' '{ sub(/@.*/, "", $2); print $2 }' | grep '^gb' | grep -v '^gbwan0$'; }
equals "interface names come from the core's numbers (I1)" \
    "$(names | grep -vE '^(gbp[0-9a-f]{8}|gbv[0-9a-f]{10})$')" ""
equals "thirteen of them" "$(names | wc -l)" 13
equals "only glassbox's own nftables table exists (SEC-5)" "$(nft list tables)" "table inet glassbox"
equals "no bridge or veth has an IPv6 address" "$(ip -6 -o addr show | grep -cE ' gb[pv]')" 0

api=$(addr 0 api shop)
web=$(addr 0 web shop)
db=$(addr 0 db shop)
spy=$(addr 0 spy other)
bait=$(addr 0 bait other)
a_api=$(addr 65534 api)
a_web=$(addr 65534 web)
b_api=$(addr 65533 api)
b_web=$(addr 65533 web)
equals "nine boxes have nine addresses" \
    "$(printf '%s\n' "$api" "$web" "$db" "$spy" "$bait" "$a_api" "$a_web" "$b_api" "$b_web" |
        grep '^10\.213\.' | sort -u | wc -l)" 9
found=0
for b in "0 api shop" "0 db shop" "0 web shop" "0 bait other" "0 spy other" \
    "65534 api shop" "65534 web shop" "65533 api shop" "65533 web shop"; do
    # shellcheck disable=SC2086
    ns_of $b >/dev/null && found=$((found + 1))
done
equals "and each is on eth0 inside a box" "$found" 9

# --- glassbox-dns (L10) and the module's descriptors (L9) ---------------------------------
child=$(dns_child)
check "the name server is its own process, started by the module" test -n "$child"
for set in CapEff CapPrm CapAmb CapInh; do
    equals "glassbox-dns has no capability in $set" "$(status_of "${child:-0}" $set)" 0000000000000000
done
equals "glassbox-dns may gain no privilege" "$(status_of "${child:-0}" NoNewPrivs)" 1
equals "glassbox-dns runs under a system call filter" "$(status_of "${child:-0}" Seccomp)" 2
equals "the module holds no box's network namespace (L9)" \
    "$(ls -l "/proc/$NETNS_MODULE_PID/fd" "/proc/${child:-0}/fd" 2>/dev/null | grep -c 'net:\[')" 0

# --- the name server's process ending (FAIL-1, FAIL-2) --------------------------------------
kill -KILL "${child:-0}" 2>/dev/null
check "a new name server runs after the old one is killed" \
    wait_for 20 eval 'n=$(dns_child); [ -n "$n" ] && [ "$n" != "$child" ]'
child=$(dns_child)
check "and answers again" wait_for 20 eval \
    "probe 0 web dns $(gw 0 web) api | grep -qF 'addresses=$api '"
check "its end is an event" wait_for 20 eval \
    "events 0 | grep -qF 'The name server of the network module stopped'"
equals "the new one has no capability either" "$(status_of "${child:-0}" CapEff)" 0000000000000000

# --- NET-3, NET-4: declared connections, by name, from the app itself ------------------------
check "web reaches api by its short name on the declared port" \
    wait_for 20 log_has 0 web shop "try api 8000 ok api peer=$web"
check "and by api.shop.box" wait_for 10 log_has 0 web shop "try api.shop.box 8000 ok api"
check "web tried the other port" wait_for 10 log_has 0 web shop "try api 8001 "
out=$(logs 0 web shop)
has "an undeclared port is blocked (T1)" "$out" "try api 8001 blocked"
lacks "and never answered" "$out" "try api 8001 ok"
has "a box web does not need is blocked (T1)" "$out" "try db 8000 blocked"
lacks "and never answered" "$out" "try db 8000 ok"
for b in api db web spy bait; do
    in_box 0 $b true || fail "the namespace of $b can be entered"
done
has "control: db reaches api, which it needs" "$(probe 0 db connect "$api" 8001)" "ok api peer=$db"
has "an edge has a direction: api cannot reach web" "$(probe 0 api connect "$web" 8000)" blocked
has "api cannot reach db" "$(probe 0 api connect "$db" 8000)" blocked
has "web cannot reach db by address" "$(probe 0 web connect "$db" 8000)" blocked
has "a box of another project of the same owner is out of reach" \
    "$(probe 0 web connect "$bait" 8000)" blocked
has "control: that box is reachable by its own project" "$(probe 0 spy connect "$bait" 8000)" "ok bait"
has "ping between boxes is blocked" \
    "$(in_box 0 api ping -c1 -W1 "$db" 2>&1)" "100% packet loss"
probe 0 api udp "$web" 8000 undeclared-udp >/dev/null
probe 0 web udp "$api" 8000 declared-udp >/dev/null
check "a datagram along a declared edge arrives" wait_for 10 log_has 0 api shop "declared-udp"
lacks "an undeclared one does not" "$(logs 0 web shop)" "undeclared-udp"
has "a box cannot reach the machine itself" "$(probe 0 web connect "$(gw 0 web)" 22)" blocked

# --- T2: other owners --------------------------------------------------------------------
check "user 65534's web reaches its own api" \
    wait_for 20 log_has 65534 web shop "try api 8000 ok api peer=$a_web"
check "user 65533's web reaches its own api" \
    wait_for 20 log_has 65533 web shop "try api 8000 ok api peer=$b_web"
for pair_ in "65534 web $b_api 65533" "65533 web $a_api 65534" "65534 web $api root" \
    "65533 web $api root" "0 web $a_api 65534" "0 web $b_api 65533"; do
    # shellcheck disable=SC2086
    set -- $pair_
    has "user $1's $2 cannot reach $4's api (T2)" "$(probe "$1" "$2" connect "$3" 8000)" blocked
    has "nor by datagram or ping" "$(in_box "$1" "$2" ping -c1 -W1 "$3" 2>&1)" "100% packet loss"
done

# --- T4, I2: names -------------------------------------------------------------------------
has "web resolves api to its own project's box" "$(probe 0 web dns "$(gw 0 web)" api)" \
    "rcode=0 addresses=$api "
has "user 65534's web resolves api to its own" "$(probe 65534 web dns "$(gw 65534 web)" api.shop.box)" \
    "rcode=0 addresses=$a_api "
has "user 65533's web likewise" "$(probe 65533 web dns "$(gw 65533 web)" api.shop.box)" \
    "rcode=0 addresses=$b_api "
for name in spy spy.other.box bait.other.box nosuchbox nosuchbox.nowhere.box; do
    has "another project's name is answered as a missing one: $name" \
        "$(probe 0 web dns "$(gw 0 web)" "$name")" "rcode=3 addresses= "
    has "also to another owner: $name" "$(probe 65534 web dns "$(gw 65534 web)" "$name")" \
        "rcode=3 addresses= "
done
has "a box that only root has does not exist for user 65534" \
    "$(probe 65534 web dns "$(gw 65534 web)" db)" "rcode=3 addresses= "
has "another owner's name server cannot be asked" \
    "$(probe 65534 web dns "$(gw 65533 web)" api)" blocked
check "the app sees no outside name" wait_for 10 log_has 0 web shop "name refused.example.com noname"
equals "a name that is not allowed never leaves the machine (NET-5)" \
    "$(grep -c example.com "$UPLOG")" 0

# --- T6, NET-6: addresses --------------------------------------------------------------------
check "the box cannot change its address (T6, SEC-3)" \
    wait_for 10 log_has 0 db shop "address-change refused"
check "nor open a raw socket" wait_for 10 log_has 0 db shop "raw-socket refused"
GATEWAY_MAC=$(mac_of_ip "$(gw 0 db)")
probe 0 web frame udp "$(mac_of_ip "$web")" "$web" "$api" 8000 honest-frame >/dev/null
check "control: web's hand-made frame arrives" wait_for 10 log_has 0 api shop "honest-frame"
probe 0 db frame udp "$(mac_of_ip "$db")" "$web" "$api" 8000 forged-ip >/dev/null
probe 0 db frame udp "$(mac_of_ip "$web")" "$web" "$api" 8000 forged-ip-and-mac >/dev/null
probe 65534 web frame udp "$(mac_of_ip "$web")" "$web" "$api" 8000 forged-from-other-owner >/dev/null
# with every right in its namespace, far more than a box has: take web's place
dbns=$(ns_of 0 db)
as_web="ip link set eth0 down &&
    ip link set eth0 address $(mac_of_ip "$web") && ip address flush dev eth0 &&
    ip address add $web/32 dev eth0 && ip link set eth0 up &&
    ip route add $(gw 0 web)/32 dev eth0 scope link && ip route add default via $(gw 0 web)"
check "db's namespace is given web's addresses by hand" \
    nsenter --net="/proc/${dbns:-0}/ns/net" -- sh -c "$as_web"
has "wearing web's addresses, db reaches nothing" \
    "$(nsenter --net="/proc/${dbns:-0}/ns/net" -- timeout 20 python3 -I "$HERE/net_probe.py" connect "$api" 8000)" \
    blocked
has "and gets no names" \
    "$(nsenter --net="/proc/${dbns:-0}/ns/net" -- timeout 20 python3 -I "$HERE/net_probe.py" dns "$(gw 0 web)" api)" \
    blocked
sleep_ms() { python3 -c "import time; time.sleep($1 / 1000)"; }
sleep_ms 1500
lacks "no forged datagram arrived (T6)" "$(logs 0 api shop)" "forged"
# db gets its own addresses back: a namespace is told apart by its address
own_again="ip link set eth0 down &&
    ip link set eth0 address $(mac_of_ip "$db") && ip address flush dev eth0 &&
    ip address add $db/32 dev eth0 && ip link set eth0 up &&
    ip route add $(gw 0 web)/32 dev eth0 scope link && ip route add default via $(gw 0 web)"
check "db's namespace gets its own addresses back" \
    nsenter --net="/proc/${dbns:-0}/ns/net" -- sh -c "$own_again"
has "control: db reaches api again" "$(probe 0 db connect "$api" 8000)" "ok api peer=$db"
has "web is unaffected" "$(probe 0 web connect "$api" 8000)" "ok api peer=$web"

# --- events: the owner's history, nobody else's (TRN-1, H7) ----------------------------------
check "a refused connection is an event naming the box" \
    wait_for 20 event_has 0 "Box web was refused a connection to box db"
check "forged frames are reported" wait_for 20 event_has 0 "frames that were blocked"
check "an unknown box name is dns.nxdomain" wait_for 20 event_has 0 'dns.nxdomain|Box web looked up "nosuchbox"'
check "an outside name is dns.blocked" \
    wait_for 20 event_has 0 "dns.blocked|Box web tried to look up refused.example.com"
check "user 65534 has its own" \
    wait_for 20 event_has 65534 "dns.blocked|Box web tried to look up refused.example.com"
mine=$(events 65534)
lacks "user 65534 sees nothing about root's boxes (L5)" "$mine" "box db"
lacks "nor about root's other boxes by name" "$mine" "Box spy"
lacks "nor their addresses" "$mine" "$bait"
lacks "nor the other one's" "$mine" "$spy"
lacks "the module's events were all placed" "$(events 0)" "does not know"
lacks "the module's events are all of kinds it lists" "$(events 0)" "manifest does not list"

# --- revoking a needs line takes effect on an open connection ---------------------------------
mkdir -p "$T/hold" && chmod 777 "$T/hold"
dbns=$(ns_of 0 web)
nsenter --net="/proc/${dbns:-0}/ns/net" -- timeout 600 python3 -I "$HERE/net_probe.py" \
    hold "$api" 8000 "$T/hold" >"$T/hold.out" 2>&1 </dev/null &
HOLD=$!
check "a connection from web to api is held open" wait_for 10 test -e "$T/hold/connected"
say() { : >"$T/hold/send$1"; wait_for 15 test -e "$T/hold/reply$1" && cat "$T/hold/reply$1"; }
equals "it carries data" "$(say 1)" "echo line 1"

# --- REL-1: module restart -------------------------------------------------------------------
old_child=$(dns_child)
module_stop
check "the name server ends with the module" wait_for 10 test ! -e "/proc/${old_child:-0}/exe"
equals "the open connection survives the module stopping (REL-1, PLG-5)" "$(say 2)" "echo line 2"
has "and what was refused stays refused (FAIL-2)" "$(probe 0 web connect "$db" 8000)" blocked
has "names stop with the module" "$(probe 0 web dns "$(gw 0 web)" api)" blocked
late=$(mkproject 0 late 'format: 1
boxes:
  web:
    needs: [api]
  api: {}')
out=$(start_box 0 late api 2>&1)
has "a box that needs the network does not start without the module (SEC-8)" "$out" "network module"
gb rm api --project late >/dev/null 2>&1
before=$(connections)
start_module
check "the module reconnects" wait_for 15 eval "[ \$(connections) -gt $before ]"
check "names are answered again" wait_for 20 eval \
    "probe 0 web dns $(gw 0 web) api | grep -qF 'addresses=$api '"
equals "no interface was made twice (REL-3)" "$(veths)" 9
equals "the open connection survived the restart" "$(say 3)" "echo line 3"

# --- REL-1: core restart ---------------------------------------------------------------------
before=$(connections)
stop_daemon
equals "the open connection survives the core stopping" "$(say 4)" "echo line 4"
start_daemon $(netns_core_options) --socket-group 65534 --stop-grace-ms 1000
check "the module connects to the restarted core" wait_for 20 eval "[ \$(connections) -gt $before ]"
equals "the open connection survived the core restart" "$(say 5)" "echo line 5"
check "a new wired box starts after the restart" start_box 0 late api
check "and runs" wait_for 20 log_has 0 api late started
check "it is stopped again" gb stop api --project late
check "its interface goes" wait_for 15 eval '[ $(veths) = 9 ]'

# --- apply: a removed needs line ---------------------------------------------------------------
printf '%s\n' 'format: 1
boxes:
  web:
    needs: [db]
  api: {}
  db:
    needs: [api]' >"$shop/glassbox.yaml"
out=$(gb apply "$shop" --project shop 2>&1)
has "the change is applied" "$out" "is applied"
equals "the open connection carries nothing more" "$(say 6)" blocked
has "nor does a new one" "$(probe 0 web connect "$api" 8000)" blocked
has "the new line is open" "$(probe 0 web connect "$db" 8000)" "ok db peer=$web"
kill "$HOLD" 2>/dev/null

# --- T25: apply takes a port away from a silent connection ----------------------------------------
mkdir -p "$T/push" && chmod 777 "$T/push"
apins=$(ns_of 0 api shop)
dbns=$(ns_of 0 db shop)
nsenter --net="/proc/${apins:-0}/ns/net" -- timeout 120 python3 -I "$HERE/net_probe.py" \
    push 9100 "$T/push" >"$T/push.out" 2>&1 </dev/null &
PUSHER=$!
check "a server in api listens" wait_for 10 test -e "$T/push/ready"
nsenter --net="/proc/${dbns:-0}/ns/net" -- timeout 120 python3 -I "$HERE/net_probe.py" \
    watch "$api" 9100 "$T/push/db" >"$T/watch.out" 2>&1 </dev/null &
WATCHER=$!
check "db holds a silent connection to api" wait_for 10 grep -qs connected "$T/push/db"
: >"$T/push/push1"
check "control: it carries what api says" wait_for 10 grep -qx "pushed 1" "$T/push/db"
cp "$shop/glassbox.yaml" "$T/push/yaml"
printf '%s\n' 'format: 1
boxes:
  web:
    needs: [db]
  api: {}
  db:
    needs: [{ box: api, ports: [8000] }]' >"$shop/glassbox.yaml"
has "db's needs line is narrowed to another port" \
    "$(gb apply "$shop" --project shop 2>&1)" "is applied"
check "its connection entry is deleted within 2 s (T25)" wait_for 2 eval \
    '[ "$(conntrack -L -s $db -d $api -p tcp --dport 9100 2>/dev/null | grep -c .)" = 0 ]'
: >"$T/push/push2"
sleep 2
refute "and nothing api says arrives" grep -qx "pushed 2" "$T/push/db"
cp "$T/push/yaml" "$shop/glassbox.yaml"
has "the port is given back" "$(gb apply "$shop" --project shop 2>&1)" "is applied"
kill "$PUSHER" "$WATCHER" 2>/dev/null

# --- T39: a stopped box leaves nothing ------------------------------------------------------------
probe 0 db connect "$api" 8000 >/dev/null
box_veth=$(ip -j link show | python3 -I -c "import json,sys
print(' '.join(l['ifname'] for l in json.load(sys.stdin) if ':db:0:$db:' in l.get('ifalias', '')))")
check "control: db's interface is found" test -n "$box_veth"
chain=box_${box_veth#gbv}
check "control: db has rules" nft list chain inet glassbox "$chain"
tracked() { conntrack -L "$1" "$db" 2>/dev/null | grep -c .; }
check "control: db has open connection entries" test "$(tracked -s)" -gt 0
check "db is stopped" gb stop db --project shop
check "its interface is gone" wait_for 15 eval '[ $(veths) = 8 ]'
refute "its rules are gone" nft list chain inet glassbox "$chain"
lacks "and its sets" "$(nft list table inet glassbox)" "e_${box_veth#gbv}"
check "its connection entries are deleted, as sender (I6, N7)" wait_for 10 eval '[ $(tracked -s) = 0 ]'
equals "and as receiver" "$(tracked -d)" 0
has "its name has no address any more" "$(probe 0 web dns "$(gw 0 web)" db)" "rcode=0 addresses= "
equals "the module holds no namespace of it (L9)" \
    "$(ls -l "/proc/$NETNS_MODULE_PID/fd" | grep -c 'net:\[')" 0
lacks "no warning about a lost interface for a box that stopped" "$(events 0)" \
    "lost its network connection"
check "db starts again" start_box 0 shop db
check "with the address it had (I5)" wait_for 15 eval '[ "$(addr 0 db shop)" = "$db" ]'
check "and connects as before" wait_for 10 eval "probe 0 db connect $api 8000 | grep -q '^ok api'"

# --- T5: a removed box's address goes to nobody else --------------------------------------------
check "db is removed" gb rm db --project shop
printf '%s\n' 'format: 1
boxes:
  web:
    needs: [cache]
  api: {}
  cache: {}' >"$shop/glassbox.yaml"
check "a new box of the project starts" start_box 0 shop cache
cache=$(addr 0 cache shop)
check "it has an address" test -n "$cache"
check "not the removed box's (T5)" test "$cache" != "$db"

# --- nothing complained that should not have ---------------------------------------------------
# the only failure is the one made above
equals "the module reported no failure of its own" \
    "$(events 0 | grep '^core.error|' | grep -v 'The name server of the network module stopped')" ""
module_stop
finish
