#!/bin/bash
# Phase 2, slice 2, step 4: the reverse proxy's way into a box, and taking it
# away (phase-2-design.md §3 I9; threats T19, T25, T33) [NET-6, FAIL-2,
# FAIL-3, T25], with the network engine driven by the netlab fixture, because
# the core sends no ingress before slice 4.
#  - the proxy's user reaches the ingress port of a box and nothing else;
#  - when the host name is taken away, its open connection carries nothing
#    more, also when the box speaks first; root's goes on;
#  - without a configured proxy user nobody is let in, and that is said.
. "$(dirname "$0")/netns_env.sh"
netns_env_enter "$@"
. "$(dirname "$0")/lib.sh"

HERE=$(cd "$(dirname "$0")" && pwd)
for tool in conntrack cargo python3; do
    command -v "$tool" >/dev/null || netns_fatal "$tool is not installed; test not run"
done
(cd "$HERE/../.." && cargo build -q -p paddock-network --example netlab) ||
    netns_fatal "the test fixture does not build"
LAB=$BIN/examples/netlab
PROXY=65520
mkdir -p "$T/lab" "$T/push" "$T/ns" && chmod -R 755 "$T" && chmod 755 /srv/glassbox-e2e
chown "$NETNS_MODULE_UID" "$T/lab" && chmod 777 "$T/push"

lab_start() { # lab_start [options]
    rm -f "$T/cmd" "$T/rep" && mkfifo "$T/cmd" "$T/rep"
    as_module "$LAB" --forbid-netns "$(printf '%s' "$NETNS_OUTER" | tr -dc 0-9)" \
        --upstream 192.0.2.1:53 --ingress-file "$T/lab/Caddyfile" "$@" \
        <"$T/cmd" >"$T/rep" 2>>"$T/lab.err" &
    LAB_PID=$!
    exec 8>"$T/cmd" 9<"$T/rep"
}
lab() {
    printf '%s\n' "$*" >&8
    IFS= read -r -t 30 ANSWER <&9 || { fail "the fixture answers $1"; ANSWER=; return 1; }
    case $ANSWER in *'"ok":true'*) ;; *) fail "$* failed: $ANSWER" ;; esac
}
desired() { # desired <with ingress: yes|no>
    _in=
    [ "$1" = yes ] && _in='{"project":"shop","box":"web","port":8001,"route":{"type":"http","hostname":"shop.example.com"}}'
    echo "{\"projects\":[{\"name\":\"shop\",\"boxes\":[{\"name\":\"web\"},{\"name\":\"api\"}]}],\"ingress\":[$_in]}" \
        >"$T/desired.json"
    chmod 644 "$T/desired.json"
    lab sync "$T/desired.json"
}

declare -A NS ADDR
box() { # box <name>: a namespace, attached and configured
    setpriv --reuid=65501 --regid=65501 --clear-groups \
        unshare --user --map-root-user --net sleep 300 </dev/null >/dev/null 2>&1 8>&- 9<&- &
    NS[$1]=$!
    check "a namespace for $1 exists" wait_for 10 eval \
        "[ -n \"\$(readlink /proc/${NS[$1]}/ns/net)\" ] &&
         [ \"\$(readlink /proc/${NS[$1]}/ns/net)\" != \"\$(readlink /proc/self/ns/net)\" ]"
    : >"$T/ns/$1" && mount --bind "/proc/${NS[$1]}/ns/net" "$T/ns/$1"
    lab attach shop "$1" 0 "$T/ns/$1"
    ADDR[$1]=$(printf '%s' "$ANSWER" | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["config"]["address"])')
    printf '%s' "$ANSWER" | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["commands"])' |
        nsenter --net="$T/ns/$1" ip -batch - || fail "settings of $1 failed"
}
in_box() { _b=$1; shift; nsenter --net="$T/ns/$_b" -- "$@"; }
PROBE="timeout 20 python3 -I $HERE/net_probe.py"
as_uid() { _u=$1; shift; if [ "$_u" = 0 ]; then "$@"; else
    setpriv --reuid="$_u" --regid="$_u" --clear-groups -- "$@"; fi; }
from() { _u=$1; shift; as_uid "$_u" $PROBE "$@"; }

# --- the proxy's user is let in (T19) ------------------------------------------------------
lab_start --proxy-uid $PROXY
desired yes
box web
box api
for b in web api; do
    in_box $b timeout 200 python3 -I "$HERE/net_probe.py" serve $b "$T/push/udp.$b" 8000 \
        </dev/null >"$T/push/serve.$b" 2>&1 8>&- 9<&- &
    check "$b serves" wait_for 10 grep -qs ready "$T/push/serve.$b"
done
mkdir -p "$T/push/web" "$T/push/api" && chmod 777 "$T/push/web" "$T/push/api"
for b in web api; do
    in_box $b timeout 200 python3 -I "$HERE/net_probe.py" push 8001 "$T/push/$b" \
        </dev/null >/dev/null 2>&1 8>&- 9<&- &
    check "$b's other server listens" wait_for 10 test -e "$T/push/$b/ready"
done
watch() { # watch <uid> <log> <address>
    as_uid "$1" timeout 150 python3 -I "$HERE/net_probe.py" watch "$3" 8001 "$T/push/$2" \
        </dev/null >"$T/push/$2.err" 2>&1 8>&- 9<&- &
}
watch $PROXY proxy "${ADDR[web]}"
watch 0 root "${ADDR[web]}"
check "the proxy's user reaches the ingress port (NET-6)" wait_for 10 grep -qs connected "$T/push/proxy"
check "so does root" wait_for 10 grep -qs connected "$T/push/root"
has "not another port of that box (T19)" "$(from $PROXY tcp "${ADDR[web]}" 8000)" blocked
has "control: root reaches that port" "$(from 0 connect "${ADDR[web]}" 8000)" "ok web"
has "not a box without a host name" "$(from $PROXY tcp "${ADDR[api]}" 8001)" blocked
has "control: root reaches that one" "$(from 0 tcp "${ADDR[api]}" 8001)" ok
has "another user does not get the proxy's way in" "$(from 65533 tcp "${ADDR[web]}" 8001)" blocked
: >"$T/push/web/push1"
arrived() { grep -qsx "pushed $2" "$T/push/$1"; }
check "control: the proxy's connection carries" wait_for 10 arrived proxy 1
check "control: root's carries" wait_for 10 arrived root 1

# --- the host name is taken away (T25, T33) ------------------------------------------------
entries() { conntrack -L -f ipv4 -d "${ADDR[web]}" -p tcp --dport 8001 2>/dev/null | grep -c .; }
check "control: both are tracked" test "$(entries)" -ge 2
began=$(date +%s%N)
desired no
check "the proxy's connection entry is deleted within 2 s (T25)" wait_for 2 eval \
    '[ "$(conntrack -L -f ipv4 -d ${ADDR[web]} -p tcp --dport 8001 2>/dev/null | grep -c ESTABLISHED)" = 1 ]'
check "within 2 s of the change" test $((($(date +%s%N) - began) / 1000000)) -lt 2000
: >"$T/push/web/push2"
check "root's connection goes on" wait_for 10 arrived root 2
sleep 2
refute "nothing arrives for the proxy, although the box speaks (T33)" arrived proxy 2
has "nor can it connect again" "$(from $PROXY tcp "${ADDR[web]}" 8001)" blocked

# --- no proxy user configured: fail closed and say so (FAIL-2, FAIL-3) ---------------------
lab teardown
exec 8>&- 9<&-
wait "$LAB_PID" || fail "the fixture ended with an error"
lab_start
desired yes
lab attach shop web 0 "$T/ns/web"
ADDR[web]=$(printf '%s' "$ANSWER" | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["config"]["address"])')
printf '%s' "$ANSWER" | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["commands"])' |
    in_box web ip -batch - || fail "settings of web failed"
has "control: root reaches web again" "$(from 0 tcp "${ADDR[web]}" 8001)" ok
has "without a proxy user the would-be proxy is refused" \
    "$(from $PROXY tcp "${ADDR[web]}" 8001)" blocked
lab status
has "and that is said, with what to do (FAIL-3)" "$ANSWER" "--proxy-uid"
lab teardown
exec 8>&- 9<&-

if [ "$FAILED" -gt 0 ]; then
    sed 's/^/       | /' "$T/lab.err" | tail -30
fi
umount "$T/ns/web" "$T/ns/api" || fail "the namespaces are let go"
kill "${NS[web]}" "${NS[api]}" 2>/dev/null
finish
