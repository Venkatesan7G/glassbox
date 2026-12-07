# Shared by tests/e2e/test_2*_network_*.sh. Not a test itself.
#
# SAFETY. The dev VM shares its kernel and network namespace with other WSL
# distributions. A network test therefore runs entirely inside namespaces it
# creates: a pretend machine ("host"), a pretend Internet ("wan") and one per
# box. net_enter refuses to continue in the namespace it was started from.
#
# The tests play the part of the core and the isolation driver: they make each
# box's namespaces, hand them to the engine (through the netlab fixture) and
# apply the returned settings inside the box.

NET_DIR=$(cd "$(dirname "$0")" && pwd)

fail_hard() {
    echo "FATAL: $*" >&2
    exit 1
}

# Outer half: check the machine, build the fixture, run the inner half in new
# namespaces, then check that nothing was left behind.
net_enter() {
    [ -f /etc/glassbox-dev-vm ] || fail_hard "dev VM only"
    [ "$(id -u)" = 0 ] || fail_hard "needs root in the dev VM"
    for tool in ip tc bridge nft nsenter unshare setpriv python3 cargo; do
        command -v "$tool" >/dev/null || fail_hard "$tool is not installed; test not run"
    done
    if [ "${1:-}" = inner ]; then
        OUTER=$2
        LAB=$3
        WORK=$4
        [ "$(readlink /proc/self/ns/net)" != "$OUTER" ] ||
            fail_hard "refusing to run in the initial network namespace"
        [ "$(ip -o link | wc -l)" = 1 ] ||
            fail_hard "refusing to run: this network namespace is not a fresh one"
        net_setup
        return 0
    fi
    OUTER=$(readlink /proc/self/ns/net)
    root=$(cd "$NET_DIR/../.." && pwd)
    (cd "$root" && cargo build -q -p paddock-network --example netlab) ||
        fail_hard "the test fixture does not build"
    LAB=${CARGO_TARGET_DIR:-$root/target}/debug/examples/netlab
    [ -x "$LAB" ] || fail_hard "$LAB is missing"
    WORK=$(mktemp -d /tmp/glassbox-net.XXXXXX) || fail_hard "no temporary folder"
    chmod 755 "$WORK"
    before=$(net_shared_state)
    status=0
    unshare --net --mount --pid --fork --mount-proc --kill-child \
        sh "$0" inner "$OUTER" "$LAB" "$WORK" || status=$?
    after=$(net_shared_state)
    if [ "$before" != "$after" ]; then
        echo "FAIL the shared network changed:" >&2
        printf 'before:\n%s\nafter:\n%s\n' "$before" "$after" >&2
        status=1
    else
        echo "ok   nothing changed in the shared network namespace"
    fi
    if pgrep -f "$WORK" >/dev/null; then
        echo "FAIL processes of this test are still running" >&2
        status=1
    fi
    rm -rf "$WORK"
    exit "$status"
}

# What must be the same before and after: nothing of ours in the shared
# namespace, and forwarding untouched.
net_shared_state() {
    echo "ip_forward=$(cat /proc/sys/net/ipv4/ip_forward)"
    ip -o link | awk -F': ' '{print $2}' | grep -E '^(gb|wan0)' || true
    nft list tables | grep -i glassbox || true
}

CHECKS=0
FAILS=0
ok() {
    CHECKS=$((CHECKS + 1))
    echo "ok   $*"
}
bad() {
    CHECKS=$((CHECKS + 1))
    FAILS=$((FAILS + 1))
    echo "FAIL $*"
}
# check DESCRIPTION COMMAND...
check() {
    what=$1
    shift
    if "$@" >"$WORK/check.out" 2>&1; then
        ok "$what"
    else
        bad "$what"
        sed 's/^/     | /' "$WORK/check.out" | head -20
    fi
}
# expect DESCRIPTION PATTERN TEXT
expect() {
    if printf '%s\n' "$3" | grep -Eq -- "$2"; then
        ok "$1"
    else
        bad "$1 (wanted /$2/, got: $(printf '%s' "$3" | head -c 600))"
    fi
}
refute() {
    if printf '%s\n' "$3" | grep -Eq -- "$2"; then
        bad "$1 (did not want /$2/, got: $(printf '%s' "$3" | head -c 600))"
    else
        ok "$1"
    fi
}

net_done() {
    echo "$CHECKS checks, $FAILS failed"
    [ "$FAILS" = 0 ] && [ "$CHECKS" -gt 0 ]
    exit $?
}

wait_for() {
    # wait_for DESCRIPTION COMMAND...
    what=$1
    shift
    i=0
    until "$@" >/dev/null 2>&1; do
        i=$((i + 1))
        [ "$i" -lt 100 ] || fail_hard "timed out waiting for $what"
        python3 -c 'import time; time.sleep(0.1)'
    done
}

# in_box NAME COMMAND... : run inside a box's network (or wan)
in_box() {
    ns=$1
    shift
    nsenter --net="$WORK/ns/$ns" "$@"
}

probe() {
    python3 -I "$NET_DIR/net_probe.py" "$@"
}

box_probe() {
    ns=$1
    shift
    nsenter --net="$WORK/ns/$ns" env GATEWAY_MAC="${GATEWAY_MAC:-}" \
        python3 -I "$NET_DIR/net_probe.py" "$@"
}

# new_netns NAME [userns]: a namespace held by a sleeping process, reachable as
# a file. "userns": owned by an unprivileged user's user namespace, as a real
# box's is.
new_netns() {
    if [ "${2:-}" = userns ]; then
        setpriv --reuid=65501 --regid=65501 --clear-groups \
            unshare --user --map-root-user --net sleep 3600 8>&- 9<&- &
    else
        unshare --net sleep 3600 8>&- 9<&- &
    fi
    pid=$!
    echo "$pid" >"$WORK/pid.$1"
    wait_for "namespace $1" sh -c \
        "[ \"\$(readlink /proc/$pid/ns/net)\" != \"\$(readlink /proc/self/ns/net)\" ]"
    : >"$WORK/ns/$1"
    mount --bind "/proc/$pid/ns/net" "$WORK/ns/$1" || fail_hard "cannot keep namespace $1"
}

# start_server NS NAME PORT... (NS "host" is the pretend machine)
start_server() {
    ns=$1
    name=$2
    shift 2
    : >"$WORK/udp.$name"
    chmod 666 "$WORK/udp.$name"
    if [ "$ns" = host ]; then
        python3 -I "$NET_DIR/net_probe.py" serve "$name" "$WORK/udp.$name" "$@" \
            >"$WORK/server.$name" 2>&1 8>&- 9<&- &
    else
        nsenter --net="$WORK/ns/$ns" python3 -I "$NET_DIR/net_probe.py" \
            serve "$name" "$WORK/udp.$name" "$@" >"$WORK/server.$name" 2>&1 8>&- 9<&- &
    fi
    wait_for "server $name" grep -q ready "$WORK/server.$name"
}

net_setup() {
    mkdir -p "$WORK/ns" "$WORK/lab"
    chmod 755 "$WORK/ns"
    chown 65500:65500 "$WORK/lab"
    ip link set lo up
    # The pretend machine's administrator has enabled forwarding. This setting
    # belongs to this namespace alone.
    echo 1 >/proc/sys/net/ipv4/ip_forward || fail_hard "cannot prepare forwarding"

    # the pretend Internet, in a public address range
    new_netns wan
    ip link add wan0 type veth peer name eth0 netns "$(cat "$WORK/pid.wan")"
    ip address add 93.184.0.1/24 dev wan0
    ip link set wan0 up
    in_box wan sh -ec '
        ip link set lo up
        ip link set eth0 up
        for a in 2 10 11 12; do ip address add 93.184.0.$a/24 dev eth0; done'
    : >"$WORK/upstream.log"
    in_box wan python3 -I "$NET_DIR/net_probe.py" upstream "$WORK/upstream.log" \
        93.184.0.2 >"$WORK/server.upstream" 2>&1 8>&- 9<&- &
    wait_for "resolver" grep -q ready "$WORK/server.upstream"
    start_server wan internet 80 81
}

# Starts the fixture as an unprivileged user that holds CAP_NET_ADMIN and
# nothing else (DESIGN 4.1).
lab_start() {
    rm -f "$WORK/cmd" "$WORK/rep"
    mkfifo "$WORK/cmd" "$WORK/rep"
    setpriv --reuid=65500 --regid=65500 --clear-groups \
        --inh-caps=-all,+net_admin --ambient-caps=-all,+net_admin \
        --bounding-set=-all,+net_admin \
        "$LAB" --forbid-netns "$(printf '%s' "$OUTER" | tr -dc 0-9)" \
        --upstream 93.184.0.2:53 --ingress-file "$WORK/lab/Caddyfile" \
        <"$WORK/cmd" >"$WORK/rep" 2>"$WORK/lab.err" &
    LAB_PID=$!
    exec 8>"$WORK/cmd" 9<"$WORK/rep"
}

lab_stop() {
    exec 8>&- 9<&-
    wait "$LAB_PID" || bad "the fixture ended with an error: $(cat "$WORK/lab.err")"
}

# lab COMMAND... : one command; the answer is in $REPLY_LINE
lab() {
    printf '%s\n' "$*" >&8
    IFS= read -r REPLY_LINE <&9 || fail_hard "the fixture died: $(cat "$WORK/lab.err")"
}
lab_ok() {
    lab "$@"
    case $REPLY_LINE in
        *'"ok":true'*) ;;
        *) fail_hard "$* failed: $REPLY_LINE" ;;
    esac
}
# json EXPRESSION : a value from the last answer, as Python
json() {
    printf '%s' "$REPLY_LINE" | python3 -I -c \
        "import json,sys; r=json.load(sys.stdin); print($1)"
}
# new events since the last call, one JSON object per line
events() {
    lab_ok events
    json "'\n'.join(json.dumps(e, sort_keys=True) for e in r['events'])"
}

# attach PROJECT BOX INSTANCE NS : connect a box and apply its settings inside
attach() {
    lab_ok attach "$1" "$2" "$3" "$WORK/ns/$4"
    json "r['commands']" | in_box "$4" ip -batch - || fail_hard "settings of $4 failed"
    json "r['resolv']" >"$WORK/resolv.$4"
    json "r['config']['address']" >"$WORK/ip.$4"
    json "r['config']['gateway']" >"$WORK/gw.$4"
}
ip_of() { cat "$WORK/ip.$1"; }
gw_of() { cat "$WORK/gw.$1"; }
mac_of() { in_box "$1" cat /proc/net/dev >/dev/null; in_box "$1" ip -o link show eth0 | sed -n 's/.*link\/ether \([0-9a-f:]*\).*/\1/p'; }
# the machine's interface that belongs to a box, by its label
veth_of() {
    ip -j link show | python3 -I -c "import json,sys
for l in json.load(sys.stdin):
    if l.get('ifalias','').startswith('glassbox:box:$1:$2:$3:'): print(l['ifname'])"
}

# reaches FROM HOST PORT PATTERN / blocked FROM HOST PORT
reaches() {
    expect "$1 reaches $2:$3 ($5)" "^ok $4" "$(box_probe "$1" connect "$2" "$3")"
}
blocked() {
    expect "$1 cannot reach $2:$3 ($4)" "^blocked" "$(box_probe "$1" connect "$2" "$3")"
}
