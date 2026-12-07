#!/bin/bash
# Phase 2, slice 3, network half: egress through the real core and the real
# network module (phase-2-design.md §8) [NET-5, FAIL-1, FAIL-2, TRN-1, REL-2;
# T12, T13, T14, T25 egress]. The asking and approving side is test_36 to
# test_39.
#  T12 an allowed name that resolves to the machine, a private or a link-local
#      address opens nothing;
#  T13 a name not allowed is refused, never sent upstream, and is a
#      dns.blocked event; so is a name below an allowed one;
#  T14 a bare address is blocked, also one allowed to another box or one not
#      yet looked up, and is a denied.network event;
#  T25 a line taken away closes open connections, also what the outside sends,
#      and UDP; other boxes keep theirs; also when taken away while the module
#      was not running.
# Timing-dependent: the 2 s waits of T25, the box starts.
. "$(dirname "$0")/netns_env.sh"
netns_env_enter "$@"
. "$(dirname "$0")/lib.sh"

HERE=$(cd "$(dirname "$0")" && pwd)
for tool in conntrack python3; do
    command -v "$tool" >/dev/null || netns_fatal "$tool is not installed; test not run"
done
start_daemon $(netns_core_options) --socket-group 65534 --stop-grace-ms 1000
netns_internet || { fail "the pretend internet starts"; finish; exit 1; }
ALLOWED=93.184.0.10 # allowed.test
OTHER=93.184.0.11   # other.test
META=169.254.169.254
in_internet ip address add $ALLOWED/24 dev eth0
in_internet ip address add $OTHER/24 dev eth0
# one of the addresses inside.test resolves to really answers, so that
# "blocked" means something
in_internet ip address add $META/32 dev eth0
ip route add $META/32 dev gbwan0
in_internet ip route add default via "$NETNS_HOST_ADDR"
: >"$T/upstream.log"
: >"$T/outside.log"
mkdir -p "$T/push" && chmod 755 "$T/push"
outside() {
    in_internet timeout 600 python3 -I "$HERE/net_probe.py" "$@" </dev/null &
}
outside upstream "$T/upstream.log" "$NETNS_INTERNET_ADDR" >"$T/upstream.out" 2>&1
outside serve outside "$T/outside.log" 443 9000 >"$T/outside.out" 2>&1
outside push 8443 "$T/push" >"$T/push.out" 2>&1
check "the pretend resolver is ready" wait_for 10 grep -q ready "$T/upstream.out"
check "the outside server is ready" wait_for 10 grep -q ready "$T/outside.out"
check "the pushing server is ready" wait_for 10 test -e "$T/push/ready"
has "control: the machine itself reaches the link-local address" \
    "$(timeout 20 python3 -I "$HERE/net_probe.py" connect $META 443)" "ok outside"

MODLOG=$T/module.log
start_module() {
    module_start "$BIN/glassbox-network" --plugin-dir "$NETNS_PLUGIN_DIR" \
        --upstream "$NETNS_INTERNET_ADDR:53" 2>>"$MODLOG"
}
connections() { grep -c 'connected to glassbox' "$MODLOG"; }
start_module
check "the real module connects to the core" wait_for 10 eval '[ $(connections) -ge 1 ]'

as() { _u=$1; shift; setpriv --reuid="$_u" --regid="$_u" --groups=65534 -- "$@"; }
ugb() { _c=$1; shift; as 65534 timeout 90 "$BIN/glassbox" "$_c" --socket "$SOCK" "$@" </dev/null; }
events() { as 65534 timeout 60 python3 "$HERE/api.py" "$SOCK" allevents; }
event() { events | grep -F "$1|" | grep -qF -- "$2"; }
P=$T/projects/shop
mkdir -p "$P"
printf '%s\n' 'import time' 'print("started", flush=True)' 'time.sleep(100000)' >"$P/app.py"
echo 'web: exec python3 -u app.py' >"$P/Procfile"
write_file() { # write_file <web's egress list>
    printf 'format: 1\nboxes:\n  web:\n    egress: [%s]\n  api:\n    egress: [other.test, allowed.test:8443]\n' \
        "$1" >"$P/glassbox.yaml"
    chown -R 65534:65534 "$T/projects"
}
write_file 'allowed.test, "allowed.test:8443", "allowed.test:9000/udp", rebind.test, inside.test'
chmod -R a+rX "$T/projects"

for b in web api; do
    ugb run "$P" --project shop --name $b -d --restart never >"$T/run.$b" 2>&1
    check "box $b runs" wait_for 20 eval "ugb logs $b --project shop | grep -q started"
done
approve() { ugb approve "$1" egress "$2" --project shop; }
for line in allowed.test allowed.test:8443 allowed.test:9000/udp rebind.test inside.test; do
    has "web's $line is approved" "$(approve web $line 2>&1)" "open"
done
for line in other.test allowed.test:8443; do
    has "api's $line is approved" "$(approve api $line 2>&1)" "open"
done

web=$(box_init web)
api=$(box_init api)
check "both boxes' first processes are found" test -n "$web" -a -n "$api"
in_web() { nsenter --net="/proc/${web:-0}/ns/net" -- "$@"; }
in_api() { nsenter --net="/proc/${api:-0}/ns/net" -- "$@"; }
probe() { in_web timeout 20 python3 -I "$HERE/net_probe.py" "$@"; }
probe_api() { in_api timeout 20 python3 -I "$HERE/net_probe.py" "$@"; }
GW=$(awk '/^nameserver/ { print $2 }' "/proc/${web:-0}/root/etc/resolv.conf")
check "web has a name server" test -n "$GW"
arrived() { grep -qF -- "$1" "$T/outside.log"; }

# --- T14, first part: an allowed address nobody looked up yet --------------------------------------
has "an allowed destination is closed until its name was looked up" \
    "$(probe connect $ALLOWED 443)" blocked

# --- the controls (NET-5) --------------------------------------------------------------------------
has "the allowed name resolves" "$(probe dns "$GW" allowed.test)" "rcode=0 addresses=$ALLOWED "
has "and is reachable, seen as the machine's address" "$(probe connect $ALLOWED 443)" \
    "ok outside peer=$NETNS_HOST_ADDR"
probe udp $ALLOWED 9000 udp-open >/dev/null
check "its UDP line carries a datagram" wait_for 5 arrived udp-open

# --- T13 -------------------------------------------------------------------------------------------
has "a name that is not allowed is refused" "$(probe dns "$GW" other.test)" "rcode=5"
has "so is a name below an allowed one" "$(probe dns "$GW" secret.allowed.test)" "rcode=5"
equals "neither left the machine" "$(grep -cE 'other\.test|secret\.' "$T/upstream.log")" 0
check "the domain not allowed is a dns.blocked event of the owner" wait_for 10 \
    event dns.blocked other.test
check "naming the box" wait_for 10 eval "events | grep -F 'dns.blocked|' | grep other.test | grep -q web"
has "its address is unreachable" "$(probe connect $OTHER 443)" blocked

# --- T14 -------------------------------------------------------------------------------------------
has "api resolves what web may not" "$(probe_api dns "$GW" other.test)" "rcode=0 addresses=$OTHER "
has "and reaches it" "$(probe_api connect $OTHER 443)" "ok outside"
has "which opens nothing for web: a bare address stays blocked" \
    "$(probe connect $OTHER 443)" blocked
probe udp $OTHER 9000 udp-bare >/dev/null
sleep 1
refute "nor does a datagram to it arrive" arrived udp-bare
has "only the declared port of the allowed address" "$(probe connect $ALLOWED 9000)" blocked
check "it is a denied.network event naming the destination" wait_for 15 \
    event denied.network "$OTHER port 443"

# --- T12 -------------------------------------------------------------------------------------------
out=$(probe dns "$GW" rebind.test)
lacks "an allowed name resolving to loopback gives no such address" "$out" 127.0.0.1
out=$(probe dns "$GW" inside.test)
lacks "nor a private one" "$out" "10.213.0.1"
lacks "nor a link-local one" "$out" "$META"
has "and the link-local address stays unreachable" "$(probe connect $META 443)" blocked
lacks "no such address is in the firewall's sets" "$(nft list table inet glassbox |
    grep -E 'comment "(rebind|inside)\.test"')" "comment"

# --- T25: a line taken away closes what is open -----------------------------------------------------
mkdir -p "$T/hold.web" "$T/hold.api" && chmod 777 "$T/hold.web" "$T/hold.api"
: >"$T/watch.web" && : >"$T/watch.api"
chmod 666 "$T/watch.web" "$T/watch.api"
in_web timeout 400 python3 -I "$HERE/net_probe.py" watch $ALLOWED 8443 "$T/watch.web" \
    >"$T/watch.web.out" 2>&1 </dev/null &
has "api looks the shared name up" "$(probe_api dns "$GW" allowed.test)" "addresses=$ALLOWED "
in_api timeout 400 python3 -I "$HERE/net_probe.py" watch $ALLOWED 8443 "$T/watch.api" \
    >"$T/watch.api.out" 2>&1 </dev/null &
in_web timeout 400 python3 -I "$HERE/net_probe.py" hold $ALLOWED 443 "$T/hold.web" \
    >"$T/hold.web.out" 2>&1 </dev/null &
check "web holds a connection to allowed.test" wait_for 10 test -e "$T/hold.web/connected"
check "web listens to the pushing server" wait_for 10 grep -q connected "$T/watch.web"
check "so does api" wait_for 10 grep -q connected "$T/watch.api"
say() { # say <hold directory> <number>
    : >"$1/send$2"
    wait_for 15 test -e "$1/reply$2" && cat "$1/reply$2"
}
equals "it carries data" "$(say "$T/hold.web" 1)" "echo line 1"
push() { : >"$T/push/push$1"; }
push 1
check "what the outside sends arrives at web" wait_for 5 grep -q "pushed 1" "$T/watch.web"
check "and at api" wait_for 5 grep -q "pushed 1" "$T/watch.api"

entries() { # entries <box address> <port>
    conntrack -L -f ipv4 -s "$1" -d $ALLOWED -p tcp --dport "$2" 2>/dev/null | grep -c .
}
WEB_ADDR=$(in_web ip -4 -o addr show dev eth0 | awk '{ sub(/\/.*/, "", $4); print $4 }')
check "control: web's two connections are tracked" eval \
    "[ \$(entries $WEB_ADDR 443) -gt 0 ] && [ \$(entries $WEB_ADDR 8443) -gt 0 ]"
write_file 'rebind.test'
out=$(ugb apply "$P" --project shop 2>&1)
has "the file without the lines is applied" "$out" "is applied"
check "web's connections are deleted within 2 s (T25)" wait_for 2 eval \
    "[ \$(entries $WEB_ADDR 443) = 0 ] && [ \$(entries $WEB_ADDR 8443) = 0 ]"
push 2
check "api, whose line stayed, still gets what is sent" wait_for 5 grep -q "pushed 2" "$T/watch.api"
refute "web gets nothing more of what the outside sends" grep -q "pushed 2" "$T/watch.web"
equals "nor an answer on the held connection" "$(say "$T/hold.web" 2)" blocked
probe udp $ALLOWED 9000 udp-closed >/dev/null
sleep 1
refute "no datagram arrives on the withdrawn UDP line" arrived udp-closed
has "a new connection is blocked" "$(probe connect $ALLOWED 443)" blocked
has "and the name is refused" "$(probe dns "$GW" allowed.test)" "rcode=5"

# --- T25, REL-2: taken away while the module was not running ----------------------------------------
write_file 'allowed.test'
out=$(ugb apply "$P" --project shop 2>&1)
has "the line given back is applied" "$out" "is applied"
has "it opens again (approved before)" "$(probe dns "$GW" allowed.test)" "addresses=$ALLOWED "
mkdir -p "$T/hold.down" && chmod 777 "$T/hold.down"
in_web timeout 400 python3 -I "$HERE/net_probe.py" hold $ALLOWED 443 "$T/hold.down" \
    >"$T/hold.down.out" 2>&1 </dev/null &
check "web holds a new connection" wait_for 10 test -e "$T/hold.down/connected"
equals "it carries data" "$(say "$T/hold.down" 1)" "echo line 1"
module_stop
write_file 'rebind.test'
ugb apply "$P" --project shop >"$T/apply.down" 2>&1
before=$(connections)
start_module
check "the module is back" wait_for 20 eval "[ \$(connections) -gt $before ]"
check "and deletes the connection of the line taken away meanwhile" wait_for 10 eval \
    "[ \$(entries $WEB_ADDR 443) = 0 ]"
equals "which carries nothing more" "$(say "$T/hold.down" 2)" blocked
push 3
check "api's connection outlived all of it" wait_for 10 grep -q "pushed 3" "$T/watch.api"

equals "the owner's history holds no error" "$(events | grep -c '^core\.error|')" 0
if [ "$FAILED" -gt 0 ]; then
    tail -30 "$MODLOG" | sed 's/^/       | /'
    events | tail -20 | sed 's/^/       | /'
fi
module_stop
finish
