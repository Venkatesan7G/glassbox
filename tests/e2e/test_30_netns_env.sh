#!/bin/bash
# Phase 2, slice 1a (phase-2-design.md §9.1) [SEC-5, SEC-6, PLG-3, PLG-6]:
# the core, a stand-in for the network module and boxes run wholly inside a
# network namespace of this test, with a pretend internet beside it; the
# core takes --plugin-dir and --plugin-uid; and the VM's shared network
# namespace is the same afterwards (checked by netns_env.sh outside).
#
# What is done inside would change the shared namespace if it were not
# isolated: a bridge, an nftables table named glassbox, the routing rule of
# priority 10213, forwarding on, a veth to the pretend internet. Each is shown
# present inside, so its absence outside means something.
. "$(dirname "$0")/netns_env.sh"
netns_env_enter "$@"
. "$(dirname "$0")/lib.sh"

# --- the world of this test ----------------------------------------------------
inner=$(readlink /proc/self/ns/net)
check "the test runs in a network namespace of its own" test "$inner" != "$NETNS_OUTER"
equals "it starts with loopback only" "$(ls /sys/class/net | paste -sd ' ')" "lo"
equals "forwarding is on in this namespace" "$(cat /proc/sys/net/ipv4/ip_forward)" 1
check "/run/glassbox is a private tmpfs" findmnt -n -t tmpfs /run/glassbox
check "the test's folders are on a private tmpfs" findmnt -n -t tmpfs /srv/glassbox-e2e

# --- core options [PLG-6, phase 2 design §1.2] ---------------------------------
# refused before anything is created: never root, only shipped plugins
for bad in network=0 my-plugin=65510 network=x; do
    out=$(timeout 20 "$BIN/glassboxd" --data-dir "$T/bad" --runtime-dir "$T/bad" \
        --socket "$T/bad/s.sock" --cgroup-root "$CG" --plugin-uid "$bad" 2>&1)
    status=$?
    check "the core refuses --plugin-uid $bad" test "$status" -ne 0
    has "and names the option ($bad)" "$out" "--plugin-uid"
    lacks "as an option it knows ($bad)" "$out" "unknown option"
done
has "root is refused as a plugin's user" \
    "$(timeout 20 "$BIN/glassboxd" --cgroup-root "$CG" --data-dir "$T/bad" \
        --plugin-uid network=0 2>&1)" "never runs as root"
has "only shipped plugins have a user" \
    "$(timeout 20 "$BIN/glassboxd" --cgroup-root "$CG" --data-dir "$T/bad" \
        --plugin-uid my-plugin=65510 2>&1)" "not a plugin shipped with glassbox"
out=$(timeout 20 "$BIN/glassboxd" --data-dir "$T/bad" --runtime-dir "$T/bad" \
    --socket "$T/bad/s.sock" --cgroup-root "$CG" --plugin-dir relative 2>&1)
has "the core refuses a relative --plugin-dir" "$out" "must be an absolute path"
check "nothing was created for the refused starts" test ! -e "$T/bad"

start_daemon $(netns_core_options)
equals "the core runs in the test namespace" "$(readlink "/proc/$DAEMON/ns/net")" "$inner"
equals "the core made the plugin folder, root's, not writable by others" \
    "$(stat -c '%a %u' "$NETNS_PLUGIN_DIR" 2>&1)" "755 0"
lacks "the core listens on no network port (SEC-6)" \
    "$(ss -Hlntup 2>&1 | grep -F "pid=$DAEMON,")" "glassboxd"

# --- a box inside ---------------------------------------------------------------
web=$(project web)
echo 'web: echo started; exec sleep 600' >"$web/Procfile"
chmod -R a+rX "$T/projects"
check "a box runs" gb run "$web" -d --restart never
check "and writes" wait_for 20 logs_have web started
init=$(box_init web)
check "its first process is found" test -n "$init"
boxnet=$(readlink "/proc/$init/ns/net" 2>&1)
check "the box has a network namespace of its own" \
    test -n "$init" -a "$boxnet" != "$inner" -a "$boxnet" != "$NETNS_OUTER"
for m in $(monitors); do
    equals "its monitor runs in the test namespace" "$(readlink "/proc/$m/ns/net")" "$inner"
done

# --- where the network module will run [phase 2 design §9.1 step 3] -----------
equals "the module's user holds CAP_NET_ADMIN only" \
    "$(as_module grep '^CapEff' /proc/self/status | awk '{print $2}')" 0000000000001000
equals "and nothing it could pass on" \
    "$(as_module grep -E '^Cap(Prm|Amb|Bnd)' /proc/self/status | awk '{print $2}' | sort -u)" \
    0000000000001000
equals "as the test's module user" "$(as_module id -u)" "$NETNS_MODULE_UID"
check "the module's user makes a bridge here" as_module ip link add gbtest0 type bridge
check "and the routing rule of the design" \
    as_module ip rule add priority 10213 from 10.213.0.0/16 blackhole
check "and the glassbox nftables table" as_module nft add table inet glassbox
check "the bridge is here" ip link show gbtest0
has "the rule is here" "$(ip rule show)" "10213:"
has "the table is here" "$(nft list tables)" "table inet glassbox"

# --- the pretend internet [phase 2 design §9.1 step 4] --------------------------
# not through check: it keeps a process and a variable in this shell
if netns_internet; then pass "a pretend internet is joined by a veth"; else
    fail "a pretend internet is joined by a veth"; fi
check "the test namespace reaches it" ping -c1 -W2 "$NETNS_INTERNET_ADDR"
check "and it reaches the test namespace" in_internet ping -c1 -W2 "$NETNS_HOST_ADDR"
check "its namespace is neither this one nor the shared one" test \
    "$(in_internet readlink /proc/self/ns/net)" != "$inner" -a \
    "$(in_internet readlink /proc/self/ns/net)" != "$NETNS_OUTER"

finish
