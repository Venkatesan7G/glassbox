# Shared helpers for the phase 1 end-to-end tests. Sourced by test_*.sh.
# Dev VM only. Every test uses its own folder, socket and resource group and
# removes them afterwards. No kernel-wide setting is changed (SEC-5).

if [ ! -f /etc/glassbox-dev-vm ]; then
    echo "e2e: refusing to run outside the dev VM" >&2
    exit 1
fi
set -u

BIN=${CARGO_TARGET_DIR:-target}/debug
case $BIN in /*) ;; *) BIN=$PWD/$BIN ;; esac
TEST_NAME=$(basename "$0" .sh)
# Short, outside /tmp, and passable by box users.
T=/srv/glassbox-e2e/$TEST_NAME
CG=/sys/fs/cgroup/glassbox-e2e-$TEST_NAME
SOCK=$T/run/s.sock
DAEMON=
PASSED=0
FAILED=0

pass() { PASSED=$((PASSED + 1)); echo "  PASS $1"; }
fail() {
    FAILED=$((FAILED + 1))
    echo "  FAIL $1"
    [ $# -gt 1 ] && printf '%s\n' "$2" | head -30 | sed 's/^/       | /'
}
# check "description" command...   passes when the command succeeds
check() {
    _d=$1
    shift
    if _out=$("$@" 2>&1); then pass "$_d"; else fail "$_d" "$_out"; fi
}
# refute "description" command...  passes when the command fails
refute() {
    _d=$1
    shift
    if _out=$("$@" 2>&1); then fail "$_d" "$_out"; else pass "$_d"; fi
}
# has "description" "text" "fixed string"
has() {
    case $2 in *"$3"*) pass "$1" ;; *) fail "$1 (missing: $3)" "$2" ;; esac
}
lacks() {
    case $2 in *"$3"*) fail "$1 (found: $3)" "$2" ;; *) pass "$1" ;; esac
}
equals() {
    if [ "$2" = "$3" ]; then pass "$1"; else fail "$1" "got '$2', wanted '$3'"; fi
}
# wait_for seconds command...
wait_for() {
    _end=$((SECONDS + $1 + 1))
    shift
    while [ $SECONDS -lt $_end ]; do
        "$@" >/dev/null 2>&1 && return 0
        sleep 0.05
    done
    return 1
}

kill_group() {
    [ -d "$CG" ] || return 0
    for g in "$CG"/boxes/* "$CG"/monitors/* "$CG"/shims "$CG"/monitors "$CG"/boxes "$CG"; do
        [ -d "$g" ] || continue
        echo 1 >"$g/cgroup.kill" 2>/dev/null
        wait_for 5 rmdir "$g" || echo "cleanup: could not remove $g" >&2
    done
}

start_daemon() {
    mkdir -p "$T"
    chmod 755 /srv/glassbox-e2e "$T"
    "$BIN/glassboxd" --data-dir "$T/data" --runtime-dir "$T/run" --socket "$SOCK" \
        --cgroup-root "$CG" "$@" >>"$T/daemon.log" 2>&1 &
    DAEMON=$!
    if ! wait_for 20 "$BIN/glassbox" ps --socket "$SOCK"; then
        echo "the service did not start" >&2
        cat "$T/daemon.log" >&2
        exit 1
    fi
}

stop_daemon() {
    [ -n "$DAEMON" ] || return 0
    kill "${1:--TERM}" "$DAEMON" 2>/dev/null
    wait "$DAEMON" 2>/dev/null
    DAEMON=
}

# gb <command> [arguments]
gb() {
    _c=$1
    shift
    timeout 90 "$BIN/glassbox" "$_c" --socket "$SOCK" "$@"
}

# Box state as shown by ps.
state() { gb ps | awk -v b="$1" '$1 == b { print $3 }'; }
state_is() { [ "$(state "$1")" = "$2" ]; }
logs_have() { gb logs "$1" 2>&1 | grep -qF -- "$2"; }
why_has() { gb why "$1" 2>&1 | grep -qF -- "$2"; }

# Process id (outside the box) of PID 1 of a box.
box_init() {
    for g in "$CG"/boxes/*; do
        for p in $(cat "$g/cgroup.procs" 2>/dev/null); do
            if [ "$(tr '\0' ' ' <"/proc/$p/cmdline" 2>/dev/null)" = "paddock-init " ] &&
                [ "$(cat "/proc/$p/root/etc/hostname" 2>/dev/null)" = "$1" ]; then
                echo "$p"
                return 0
            fi
        done
    done
    return 1
}

# Process ids of the running box monitors.
monitors() { cat "$CG"/monitors/*/cgroup.procs "$CG"/shims/cgroup.procs 2>/dev/null; }

project() { mkdir -p "$T/projects/$1" && echo "$T/projects/$1"; }

cleanup() {
    if [ -n "$DAEMON" ]; then
        # --yes: other users' boxes too (deleting one needs a confirmation).
        for b in $(gb ps 2>/dev/null | awk 'NR > 1 && NF > 4 { print $1 }'); do
            gb rm "$b" --yes >/dev/null 2>&1
        done
    fi
    stop_daemon
    kill_group
    rm -rf "${T:?}"
}

finish() {
    echo "  $TEST_NAME: $PASSED checks passed, $FAILED failed"
    echo "$PASSED $FAILED" >>"${E2E_COUNTS:-/dev/null}"
    # A script that checked nothing is a failure, not a pass.
    [ "$FAILED" -eq 0 ] && [ "$PASSED" -gt 0 ]
}

trap cleanup EXIT
trap 'exit 130' INT TERM
# Leftovers of an interrupted earlier run.
if [ -d "$CG" ]; then kill_group; fi
rm -rf "${T:?}"
