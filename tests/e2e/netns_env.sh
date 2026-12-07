# A world of its own for a phase 2 test (phase-2-design.md §9.1). Not a test
# itself. Written by builder-core (slice 1a); builder-platform reviews it.
#
# SAFETY. The dev VM shares its kernel and network namespace with every other
# WSL distribution. A test that sources this file runs wholly inside new
# network, mount and pid namespaces: the core, the network module, boxes,
# bridges, veths, nftables tables, routing rules and forwarding all live and
# die there. Afterwards the outer half checks that the shared namespace has no
# new interface, table or rule and that forwarding is as it was.
#
# Use, in a test script (bash), before lib.sh:
#
#   . "$(dirname "$0")/netns_env.sh"
#   netns_env_enter "$@"        # outer half: runs the script again inside, exits
#   . "$(dirname "$0")/lib.sh"  # inner half from here on
#   start_daemon $(netns_core_options)
#
# Inside, the script has:
#   NETNS_OUTER          the shared namespace (as readlink /proc/self/ns/net)
#   NETNS_PLUGIN_DIR     the core's --plugin-dir
#   NETNS_MODULE_UID     the user the network module runs as (--plugin-uid)
#   netns_core_options   the core's options for both
#   as_module CMD...     runs CMD as that user with CAP_NET_ADMIN only
#   module_start CMD...  the same in the background; NETNS_MODULE_PID is it
#   module_stop          ends it
#   netns_internet       makes the pretend internet, joined by a veth
#                        (NETNS_HOST_ADDR here, NETNS_INTERNET_ADDR there)
#   in_internet CMD...   runs CMD in the pretend internet
#
# Inside: lo is up, forwarding is on in this namespace only, /run/glassbox and
# /srv/glassbox-e2e are private tmpfs, /proc and /sys are this namespace's.
# Every run has a time limit (NETNS_TIMEOUT seconds, default 600).

NETNS_MODULE_UID=65510
NETNS_HOST_ADDR=93.184.0.1
NETNS_INTERNET_ADDR=93.184.0.2

netns_fatal() {
    echo "FATAL: $*" >&2
    exit 1
}

# What must be the same before and after, in the shared namespace.
netns_shared_state() {
    echo "ip_forward=$(cat /proc/sys/net/ipv4/ip_forward)"
    echo "interfaces:"
    ip -o link show | awk -F': ' '{ sub(/@.*/, "", $2); print $2 }' | sort
    echo "rules:"
    ip rule show
    echo "rules6:"
    ip -6 rule show
    echo "tables:"
    nft list tables | sort
}

netns_env_enter() {
    [ -f /etc/glassbox-dev-vm ] || netns_fatal "dev VM only"
    [ "$(id -u)" = 0 ] || netns_fatal "needs root in the dev VM"
    for tool in unshare nsenter setpriv ip nft ss findmnt ping timeout; do
        command -v "$tool" >/dev/null || netns_fatal "$tool is not installed; test not run"
    done
    if [ "${1:-}" = netns-inner ]; then
        netns_inner "$2"
        return 0
    fi
    _script=$(cd "$(dirname "$0")" && pwd)/$(basename "$0")
    _name=$(basename "$0" .sh)
    NETNS_OUTER=$(readlink /proc/self/ns/net)
    # Mount points the inner half covers with tmpfs; made only if missing and
    # removed again afterwards.
    _made=
    for d in /run/glassbox /srv/glassbox-e2e; do
        if [ ! -d "$d" ]; then
            mkdir -p "$d" || netns_fatal "cannot make $d"
            _made="$_made $d"
        fi
    done
    _before=$(netns_shared_state) || netns_fatal "cannot read the shared namespace"
    _status=0
    # No terminal input: nothing in a test may wait for an answer (a test that
    # needs a terminal makes its own with `script`).
    timeout --kill-after=10 "${NETNS_TIMEOUT:-600}" \
        unshare --net --mount --pid --fork --mount-proc --kill-child --propagation private \
        bash "$_script" netns-inner "$NETNS_OUTER" </dev/null || _status=$?
    [ "$_status" = 124 ] && echo "FAIL the test ran longer than ${NETNS_TIMEOUT:-600} s" >&2
    _after=$(netns_shared_state) || netns_fatal "cannot read the shared namespace"
    _passed=0
    _failed=0
    if [ "$_before" = "$_after" ]; then
        echo "  PASS nothing changed in the shared network namespace"
        _passed=$((_passed + 1))
    else
        echo "  FAIL the shared network namespace changed:"
        diff <(printf '%s\n' "$_before") <(printf '%s\n' "$_after") | sed 's/^/       | /'
        _failed=$((_failed + 1))
    fi
    for leftover in gbtest0 gbwan0; do
        if ip link show "$leftover" >/dev/null 2>&1; then
            echo "  FAIL $leftover is in the shared namespace"
            _failed=$((_failed + 1))
        fi
    done
    if [ -e "/sys/fs/cgroup/glassbox-e2e-$_name" ]; then
        echo "  FAIL the test's resource group is left behind"
        _failed=$((_failed + 1))
    else
        echo "  PASS the test's resource group is gone"
        _passed=$((_passed + 1))
    fi
    for d in $_made; do
        rmdir "$d" 2>/dev/null || echo "  note: $d is not empty, left in place"
    done
    echo "$_passed $_failed" >>"${E2E_COUNTS:-/dev/null}"
    [ "$_failed" = 0 ] || _status=1
    exit "$_status"
}

netns_inner() {
    NETNS_OUTER=$1
    [ "$(readlink /proc/self/ns/net)" != "$NETNS_OUTER" ] ||
        netns_fatal "refusing to run in the shared network namespace"
    [ "$(ip -o link show | wc -l)" = 1 ] ||
        netns_fatal "refusing to run: this network namespace is not a fresh one"
    # This namespace's view of the network and of resource groups.
    mount -t sysfs sysfs /sys || netns_fatal "cannot mount /sys for this namespace"
    mount -t cgroup2 cgroup2 /sys/fs/cgroup || netns_fatal "cannot mount /sys/fs/cgroup again"
    for d in /run/glassbox /srv/glassbox-e2e; do
        mount -t tmpfs -o mode=0755 tmpfs "$d" || netns_fatal "cannot cover $d"
    done
    ip link set lo up || netns_fatal "cannot bring up lo"
    # The pretend machine's administrator has enabled forwarding; this setting
    # belongs to this namespace alone.
    echo 1 >/proc/sys/net/ipv4/ip_forward || netns_fatal "cannot enable forwarding here"
    NETNS_PLUGIN_DIR=/srv/glassbox-e2e/$(basename "$0" .sh)/plugins
    export NETNS_OUTER NETNS_PLUGIN_DIR
}

netns_core_options() {
    echo "--plugin-dir $NETNS_PLUGIN_DIR --plugin-uid network=$NETNS_MODULE_UID"
}

as_module() {
    setpriv --reuid="$NETNS_MODULE_UID" --regid="$NETNS_MODULE_UID" --clear-groups \
        --inh-caps=-all,+net_admin --ambient-caps=-all,+net_admin \
        --bounding-set=-all,+net_admin -- "$@"
}

# As as_module, in the background, without a shell in between: afterwards
# NETNS_MODULE_PID is the module's own process (builder-platform's review of
# slice 1a, point 1), so that a test can stop and restart it.
module_start() {
    setpriv --reuid="$NETNS_MODULE_UID" --regid="$NETNS_MODULE_UID" --clear-groups \
        --inh-caps=-all,+net_admin --ambient-caps=-all,+net_admin \
        --bounding-set=-all,+net_admin -- "$@" </dev/null &
    NETNS_MODULE_PID=$!
}

module_stop() {
    [ -n "${NETNS_MODULE_PID:-}" ] || return 0
    kill "$NETNS_MODULE_PID" 2>/dev/null
    wait "$NETNS_MODULE_PID" 2>/dev/null
    NETNS_MODULE_PID=
}

# The pretend internet: a namespace held by a sleeping process (it ends with
# this test's pid namespace), joined to this one by gbwan0.
netns_internet() {
    unshare --net sleep 3600 </dev/null >/dev/null 2>&1 &
    NETNS_INTERNET_PID=$!
    _end=$((SECONDS + 10))
    while [ "$(readlink "/proc/$NETNS_INTERNET_PID/ns/net" 2>/dev/null)" = "$(readlink /proc/self/ns/net)" ] ||
        [ -z "$(readlink "/proc/$NETNS_INTERNET_PID/ns/net" 2>/dev/null)" ]; do
        [ $SECONDS -lt $_end ] || { echo "the pretend internet did not start" >&2; return 1; }
        sleep 0.05
    done
    ip link add gbwan0 type veth peer name eth0 netns "$NETNS_INTERNET_PID" &&
        ip address add "$NETNS_HOST_ADDR/24" dev gbwan0 &&
        ip link set gbwan0 up &&
        in_internet ip link set lo up &&
        in_internet ip address add "$NETNS_INTERNET_ADDR/24" dev eth0 &&
        in_internet ip link set eth0 up
}

in_internet() {
    nsenter --net="/proc/$NETNS_INTERNET_PID/ns/net" -- "$@"
}
