#!/bin/bash
# Phase 2, slice 1b (phase-2-design.md §2, §4.1, §1.5) [SEC-8, FAIL-1, FAIL-2,
# NET-1, NET-2, N2, N3, OD-E]: wiring a box through the network module.
#  - a box its project file does not mention keeps loopback only (OD-E);
#  - a box the file mentions gets eth0 with its address, a default route and
#    a resolv.conf naming the bridge, before the app's first instruction;
#  T7  the box does not start when wiring fails: module not connected,
#      module refuses, module too slow, wrong config, forwarding off. Each
#      time: box.start_failed naming the network, no process, no veth left,
#      and the module is told to detach;
#  T32 a network namespace of the machine is refused by the monitor's check
#      (glassboxd netns-check runs the same code), nothing changed in it.
# The stand-in module is tests/e2e/fake_netmod.py.
. "$(dirname "$0")/netns_env.sh"
netns_env_enter "$@"
. "$(dirname "$0")/lib.sh"

FAKE=$(cd "$(dirname "$0")" && pwd)/fake_netmod.py
start_daemon $(netns_core_options) --stop-grace-ms 1000
sock=$NETNS_PLUGIN_DIR/network/network.sock
mkdir -p "$T/mod" && chown "$NETNS_MODULE_UID" "$T/mod"
LOG=$T/mod/log
MODE=$T/mod/mode
events() { timeout 60 python3 "$(dirname "$0")/api.py" "$SOCK" events "$1"; }
# Not inside check: the module must be a child of this shell, not of a
# command substitution that would wait for it.
start_module() {
    rm -f "$LOG" # the module's own file, written as its user
    module_start timeout 600 python3 "$FAKE" --socket "$sock" --log "$LOG" \
        --mode-file "$MODE" 2>>"$T/module.err"
}
veths() { ip -o link show | grep -c 'gbv' ; }
in_box() { nsenter --net="/proc/$1/ns/net" -- "${@:2}"; }
box_procs() { cat "$CG"/boxes/*/cgroup.procs 2>/dev/null | wc -l; }

# A project of two boxes; web needs api, quiet is not mentioned.
shop=$(project shop)
cat >"$shop/glassbox.yaml" <<'EOF'
format: 1
boxes:
  web:
    needs: [api]
  api: {}
EOF
echo 'web: echo started; exec sleep 600' >"$shop/Procfile"
chmod -R a+rX "$T/projects"
run_box() { gb run "$shop" --project shop --name "$1" -d --restart never; }

# --- a box the file does not mention: loopback only (OD-E) ------------------------
check "a box its project file does not mention starts without the module" run_box quiet
check "and runs" wait_for 20 logs_have quiet started
init=$(box_init quiet)
equals "its namespace holds loopback only" \
    "$(in_box "$init" ip -o link show | awk -F': ' '{print $2}' | paste -sd ' ')" "lo"
has "its resolv.conf says it has no network" "$(cat "/proc/$init/root/etc/resolv.conf")" \
    "no network"

# --- T7: module not connected --------------------------------------------------------
out=$(run_box web 2>&1)
check "with no module, a box that needs the network does not start" test "$(state web)" = failed
has "and says it is the network" "$out" "network"
has "the start failure is an event" "$(events web)" "box.start_failed|"
has "naming the network module" "$(events web)" "network module"
equals "no process of web runs" "$(box_init web)" ""

# --- wired ------------------------------------------------------------------------
start_module
check "the stand-in module connects" wait_for 10 grep -q '"type": "welcome"' "$LOG"
check "api starts wired" run_box api
check "web starts wired" run_box web
check "web runs" wait_for 20 logs_have web started
api_init=$(box_init api)
web_init=$(box_init web)
check "web's first process is found" test -n "$web_init"
addr=$(in_box "$web_init" ip -4 -o addr show dev eth0 2>&1 | awk '{print $4}')
has "web has an address of the pool on eth0" "$addr" "10.213."
has "as a /32" "$addr" "/32"
web_ip=${addr%/32}
api_ip=$(in_box "$api_init" ip -4 -o addr show dev eth0 2>&1 | awk '{print $4}')
api_ip=${api_ip%/32}
last_detach() { grep '"type": "Detach"' "$LOG" | tail -1; }
gw=$(in_box "$web_init" ip -4 route show default 2>&1)
has "web's default route goes through the bridge address" "$gw" "default via 10.213."
has "through eth0" "$gw" "dev eth0"
resolv=$(cat "/proc/$web_init/root/etc/resolv.conf" 2>&1)
has "web's resolv.conf names the bridge address" "$resolv" "nameserver 10.213."
has "and its project's search domain" "$resolv" "search shop.box"
check "the module was handed exactly one descriptor per attach" \
    grep -q '"type": "Attach", "req": [0-9]*, "key": .*"fds": 1' "$LOG"
equals "two veths exist, one per wired box" "$(veths)" 2
has "the start event says the box is connected" "$(events web)" "connected"
app=$(awk '{print $1}' "/proc/$web_init/task/$web_init/children" 2>/dev/null)
equals "web's app holds no capability after wiring (SEC-3)" \
    "$(awk '/^CapEff/ {print $2}' "/proc/${app:-0}/status" 2>&1)" 0000000000000000
# --- T7: refusing, slow, wrong config, forwarding off --------------------------------
fail_case() {
    _what=$1
    _want=$2
    gb stop web >/dev/null 2>&1
    wait_for 20 state_is web exited || wait_for 20 state_is web stopped
    _before=$(grep -c '"type": "Detach"' "$LOG")
    _began=$SECONDS
    _out=$(run_box web 2>&1)
    equals "$_what: web does not start" "$(state web)" failed
    has "$_what: the reason is given" "$_out" "$_want"
    has "$_what: box.start_failed is recorded" "$(events web | grep '^box.start_failed' | tail -1)" \
        "$_want"
    equals "$_what: no process of web runs" "$(box_init web)" ""
    check "$_what: web's veth is gone" wait_for 10 test "$(veths)" = 1
    check "$_what: the module was told to detach" \
        wait_for 10 test "$(grep -c '"type": "Detach"' "$LOG")" -gt "$_before"
    # N10: the detach carries the address the core stored for web.
    has "$_what: the detach names web's stored address" "$(last_detach)" \
        "\"address\": \"$web_ip\""
    check "$_what: within the time limit" test $((SECONDS - _began)) -lt 40
}
echo refuse >"$MODE"
fail_case "module refuses" "the test module refuses this box"
echo slow >"$MODE"
fail_case "module too slow" "in time"
echo wrongaddr >"$MODE"
fail_case "wrong config" "address"
echo refuseproject >"$MODE"
fail_case "module refuses the project (no room)" "the test module has no room"
echo ok >"$MODE"
echo 0 >/proc/sys/net/ipv4/ip_forward
fail_case "forwarding off" "forward"
has "forwarding off: the fix names the setting" "$(events web | grep '^box.start_failed' | tail -1)" \
    "net.ipv4.ip_forward"
equals "glassbox did not turn forwarding on (SEC-5)" "$(cat /proc/sys/net/ipv4/ip_forward)" 0
echo 1 >/proc/sys/net/ipv4/ip_forward
gb stop web >/dev/null 2>&1
check "with all fixed, web starts wired again" run_box web
check "and runs" wait_for 20 logs_have web started

# --- T32: the machine's network namespace is refused ------------------------------------
links_before=$(ip -o link show | awk -F': ' '{print $2}' | sort)
for ns in /proc/self/ns/net /proc/1/ns/net; do
    out=$(timeout 20 "$BIN/glassboxd" netns-check "$ns" 2>&1)
    has "the monitor's check refuses $ns" "$out" "refused"
done
unshare --net sleep 300 </dev/null >/dev/null 2>&1 &
plain=$!
wait_for 5 test "$(readlink /proc/$plain/ns/net)" != "$(readlink /proc/self/ns/net)"
out=$(timeout 20 "$BIN/glassboxd" netns-check "/proc/$plain/ns/net" 2>&1)
has "a namespace of the machine's user namespace is refused" "$out" "refused"
# N9: as the module's user, who cannot read process 1's namespaces. The
# namespace is handed over as a descriptor, as the core does.
nscheck_module() { as_module timeout 20 "$BIN/glassboxd" netns-check --without-process-1-access "$@" 2>&1; }
equals "the module's user cannot read process 1's namespace (the case of N9)" \
    "$(as_module readlink /proc/1/ns/net 2>/dev/null)" ""
out=$(nscheck_module /dev/fd/3 3<"/proc/$plain/ns/net")
has "the module's variant refuses a namespace of the machine's user namespace" "$out" "refused"
out=$(nscheck_module /proc/self/ns/net)
has "the module's variant refuses its caller's own namespace" "$out" "refused"
out=$(nscheck_module /dev/fd/3 3</proc/1/ns/net)
has "the module's variant refuses process 1's namespace" "$out" "refused"
kill "$plain" 2>/dev/null
api_init=$(box_init api)
out=$(timeout 20 "$BIN/glassboxd" netns-check "/proc/$api_init/ns/net" 2>&1)
has "a box's own namespace passes the check" "$out" "accepted"
out=$(as_module timeout 20 "$BIN/glassboxd" netns-check /dev/fd/3 3<"/proc/$api_init/ns/net" 2>&1)
has "the core's check, run where process 1 cannot be read, refuses even a box's namespace" \
    "$out" "refused"
has "and says process 1 could not be read" "$out" "process 1"
out=$(nscheck_module /dev/fd/3 3<"/proc/$api_init/ns/net")
has "the module's variant accepts a box's own namespace" "$out" "accepted"
equals "nothing changed in the test's namespace" \
    "$(ip -o link show | awk -F': ' '{print $2}' | sort)" "$links_before"

# --- detach when a box stops --------------------------------------------------------------
before=$(grep -c '"type": "Detach"' "$LOG")
gb stop api >/dev/null 2>&1
check "stopping a wired box detaches it" \
    wait_for 15 test "$(grep -c '"type": "Detach"' "$LOG")" -gt "$before"
check "api's address was read" test -n "$api_ip"
has "the detach names api's stored address (N10)" "$(last_detach)" "\"address\": \"$api_ip\""
check "and its veth is gone" wait_for 10 test "$(veths)" = 1
module_stop

finish
