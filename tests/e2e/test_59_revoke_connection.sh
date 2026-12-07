#!/bin/bash
# `glassbox revoke` with the real network module (review 2026-12-06, FAIL
# item 3; audit item 2) [TRN-3, NET-5, FAIL-2; T25, O9]: a person takes back
# the approval of an outside line; its open connection's entry is deleted
# within 2 s and it carries nothing more, a new connection is refused, and
# the next run asks again. As test_39 does for `glassbox agent revoke`.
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
in_internet ip address add $ALLOWED/24 dev eth0
in_internet timeout 900 python3 -I "$HERE/net_probe.py" upstream "$T/upstream.log" \
    "$NETNS_INTERNET_ADDR" >"$T/upstream.out" 2>&1 </dev/null &
in_internet timeout 900 python3 -I "$HERE/net_probe.py" serve outside "$T/outside.log" 443 \
    >"$T/outside.out" 2>&1 </dev/null &
check "the pretend resolver is ready" wait_for 10 grep -q ready "$T/upstream.out"
check "the outside server is ready" wait_for 10 grep -q ready "$T/outside.out"
module_start "$BIN/glassbox-network" --plugin-dir "$NETNS_PLUGIN_DIR" \
    --upstream "$NETNS_INTERNET_ADDR:53" 2>>"$T/module.log"
check "the real module connects to the core" wait_for 10 grep -q 'connected to glassbox' "$T/module.log"

U=65534
as() { setpriv --reuid=$U --regid=$U --groups=65534 -- "$@"; }
ugb() { _c=$1; shift; as timeout 90 "$BIN/glassbox" "$_c" --socket "$SOCK" "$@" </dev/null; }
events() { as timeout 60 python3 "$HERE/api.py" "$SOCK" allevents; }
mkdir -p "$T/projects/$U" && chmod 755 "$T/projects" "$T/projects/$U"
P=$T/projects/$U/shop
mkdir -p "$P"
printf '%s\n' 'import time' 'print("started", flush=True)' 'time.sleep(100000)' >"$P/app.py"
echo 'web: exec python3 -u app.py' >"$P/Procfile"
printf '%s\n' 'format: 1' 'boxes:' '  web:' '    egress: [allowed.test]' >"$P/glassbox.yaml"
chown -R $U:$U "$P" && chmod -R a+rX "$P"
run_web() { ugb run "$P" --name web -d --restart never 2>&1; }
reach() { # reach <name> <address>: open or closed, from inside web
    _i=$(box_init web)
    _gw=$(awk '/^nameserver/ { print $2 }' "/proc/${_i:-0}/root/etc/resolv.conf")
    _dns=$(nsenter --net="/proc/${_i:-0}/ns/net" -- timeout 20 python3 -I "$HERE/net_probe.py" dns "$_gw" "$1")
    _tcp=$(nsenter --net="/proc/${_i:-0}/ns/net" -- timeout 20 python3 -I "$HERE/net_probe.py" connect "$2" 443)
    case "$_dns $_tcp" in
        "rcode=0 addresses=$2 "*"ok outside"*) echo open ;;
        "rcode=5 "*blocked*) echo closed ;;
        *) echo "unclear: $_dns / $_tcp" ;;
    esac
}

has "without a terminal the line waits" "$(run_web)" "closed until approved"
check "web runs" wait_for 20 eval '[ "$(state web)" = running ]'
equals "closed before the approval" "$(reach allowed.test $ALLOWED)" closed
has "the person approves it" "$(ugb approve web egress allowed.test --project shop 2>&1)" "approved and open"
equals "open" "$(reach allowed.test $ALLOWED)" open

mkdir -p "$T/hold" && chmod 777 "$T/hold"
nsenter --net="/proc/$(box_init web)/ns/net" -- timeout 300 python3 -I "$HERE/net_probe.py" \
    hold $ALLOWED 443 "$T/hold" >"$T/hold.out" 2>&1 </dev/null &
HOLD=$!
check "a connection to allowed.test is held open" wait_for 10 test -e "$T/hold/connected"
say() { : >"$T/hold/send$1"; wait_for 15 test -e "$T/hold/reply$1" && cat "$T/hold/reply$1"; }
equals "it carries data" "$(say 1)" "echo line 1"
has "the person takes the approval back" "$(ugb revoke web egress allowed.test --project shop 2>&1)" \
    "is taken back"
check "the open connection's entry is deleted within 2 s (T25, O9)" wait_for 2 eval \
    "[ \"\$(conntrack -L -d $ALLOWED -p tcp --dport 443 2>/dev/null | grep -c .)\" = 0 ]"
equals "and it carries nothing more" "$(say 2)" blocked
kill "$HOLD" 2>/dev/null
equals "a new connection is refused" "$(reach allowed.test $ALLOWED)" closed
check "logged as taken back (TRN-3)" wait_for 10 eval \
    "events | grep -F 'grant.revoked|' | grep -qF 'taken back by user $U'"
has "the next run asks again, saying why" "$(run_web)" "asked again: its approval was taken back"
check "web runs again" wait_for 20 eval '[ "$(state web)" = running ]'
equals "and the line stays closed" "$(reach allowed.test $ALLOWED)" closed

lacks "the core reported no failure of its own" "$(python3 "$HERE/api.py" "$SOCK" allevents | grep '^core.error|')" "core.error"
module_stop
finish
