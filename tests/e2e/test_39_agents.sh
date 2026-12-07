#!/bin/bash
# Phase 2, slice 3, step 5: agents with their own user, and the
# administrator's approval of an agent (phase-2-design.md §4.5, §4.8)
# [NET-4, NET-5, SEC-7, TRN-3, FAIL-1, FAIL-2; T15, T50 without registries,
# T51, T52, T53, O2, O9, O11].
#  - an agent user's `needs` work without asking; its outside access waits
#    for the administrator (root), who can approve a line (O2) (T50);
#  - the agent user cannot approve, change its setting or trust (T15, T52);
#  - only root, as a person, approves an agent; nobody else, not the agent
#    itself; refusals are denied.api and leave no record (T53);
#  - while approved, its outside lines open without asking, shown and logged
#    with the administrator's name; still nothing beyond that (T52);
#  - revoking closes them at once, open connections included, and the next
#    run asks again (T51, O9).
. "$(dirname "$0")/netns_env.sh"
netns_env_enter "$@"
. "$(dirname "$0")/lib.sh"

HERE=$(cd "$(dirname "$0")" && pwd)
for tool in conntrack python3; do
    command -v "$tool" >/dev/null || netns_fatal "$tool is not installed; test not run"
done
AGENT=65533
start_daemon $(netns_core_options) --socket-group 65534 --stop-grace-ms 1000 --agent-uid $AGENT
netns_internet || { fail "the pretend internet starts"; finish; exit 1; }
ALLOWED=93.184.0.10 # allowed.test
OTHER=93.184.0.11   # other.test
in_internet ip address add $ALLOWED/24 dev eth0
in_internet ip address add $OTHER/24 dev eth0
in_internet timeout 900 python3 -I "$HERE/net_probe.py" upstream "$T/upstream.log" \
    "$NETNS_INTERNET_ADDR" >"$T/upstream.out" 2>&1 </dev/null &
in_internet timeout 900 python3 -I "$HERE/net_probe.py" serve outside "$T/outside.log" 443 \
    >"$T/outside.out" 2>&1 </dev/null &
check "the pretend resolver is ready" wait_for 10 grep -q ready "$T/upstream.out"
check "the outside server is ready" wait_for 10 grep -q ready "$T/outside.out"
module_start "$BIN/glassbox-network" --plugin-dir "$NETNS_PLUGIN_DIR" \
    --upstream "$NETNS_INTERNET_ADDR:53" 2>>"$T/module.log"
check "the real module connects to the core" wait_for 10 grep -q 'connected to glassbox' "$T/module.log"

as() { _u=$1; shift; setpriv --reuid="$_u" --regid="$_u" --groups=65534 -- "$@"; }
ugb() { _u=$1; _c=$2; shift 2; as "$_u" timeout 90 "$BIN/glassbox" "$_c" --socket "$SOCK" "$@"; }
events() { as "$1" timeout 60 python3 "$HERE/api.py" "$SOCK" allevents; }
mkdir -p "$T/projects/$AGENT" && chmod 755 "$T/projects" "$T/projects/$AGENT"
P=$T/projects/$AGENT/ap
mkdir -p "$P"
cp "$HERE/netmod_app.py" "$P/app.py"
echo 'web: exec python3 -u app.py' >"$P/Procfile"
printf '%s\n' 'format: 1' 'boxes:' '  aweb:' '    needs: [aapi]' \
    '    egress: [allowed.test, other.test]' '  aapi: {}' >"$P/glassbox.yaml"
chown -R $AGENT:$AGENT "$P" && chmod -R a+rX "$P"
run_agent() { # run_agent <box>
    as $AGENT timeout 90 "$BIN/glassbox" run "$P" --project ap --name "$1" -d \
        --restart never --socket "$SOCK" </dev/null 2>&1
}
runs() { wait_for 30 eval "gb ps | awk -v b=$1 '\$1 == b && \$3 == \"running\"' | grep -q ."; }
reach() { # reach <name> <address>: open or closed, from inside aweb
    _i=$(box_init aweb)
    _gw=$(awk '/^nameserver/ { print $2 }' "/proc/${_i:-0}/root/etc/resolv.conf")
    _dns=$(nsenter --net="/proc/${_i:-0}/ns/net" -- timeout 20 python3 -I "$HERE/net_probe.py" dns "$_gw" "$1")
    _tcp=$(nsenter --net="/proc/${_i:-0}/ns/net" -- timeout 20 python3 -I "$HERE/net_probe.py" connect "$2" 443)
    case "$_dns $_tcp" in
        "rcode=0 addresses=$2 "*"ok outside"*) echo open ;;
        "rcode=5 "*blocked*) echo closed ;;
        *) echo "unclear: $_dns / $_tcp" ;;
    esac
}

# --- without the administrator's approval (T50, O2) ----------------------------------------------
run_agent aapi >/dev/null
out=$(run_agent aweb)
has "the agent's outside lines wait for the administrator" "$out" "waits for the administrator"
check "both boxes run" eval 'runs aapi && runs aweb'
api_ip=$(nsenter --net="/proc/$(box_init aapi)/ns/net" ip -4 -o addr show eth0 | awk '{ sub(/\/.*/, "", $4); print $4 }')
has "its own boxes connect without asking (needs, §4.8)" \
    "$(nsenter --net="/proc/$(box_init aweb)/ns/net" -- timeout 20 python3 -I "$HERE/net_probe.py" connect "$api_ip" 8000)" \
    "ok aapi"
equals "its outside access is closed" "$(reach allowed.test $ALLOWED)" closed
check "one requires_human event per line, addressed to root (T50)" wait_for 10 eval \
    "events 0 | grep -F 'denied.network|' | grep -F 'egress allowed.test:443/tcp' | grep -qF 'waits for the administrator'"

# --- the agent user cannot approve, set or trust (T15, T52) --------------------------------------
has "the agent cannot approve its own line" "$(ugb $AGENT approve aweb egress allowed.test --project ap 2>&1)" \
    "only a person"
has "nor change its setting" "$(ugb $AGENT setting ask-me-first 2>&1)" "Agents cannot change the setting"
has "nor trust its app (O11)" "$(ugb $AGENT trust ap "$P" 2>&1)" "Agents cannot mark apps trusted"
has "a person other than root cannot approve the agent's line" \
    "$(ugb 65534 approve aweb egress allowed.test --project ap --user $AGENT 2>&1)" "your own projects only"

# --- who approves an agent (T53) --------------------------------------------------------------
has "a user other than root cannot approve an agent (T53)" \
    "$(ugb 65534 agent approve $AGENT 2>&1)" "Only the administrator"
has "nor can the agent approve itself" "$(ugb $AGENT agent approve $AGENT 2>&1)" "Only the administrator"
has "nor root in the agent role" "$(gb agent approve $AGENT --agent 2>&1)" "Only the administrator"
check "each refusal is a denied.api event" wait_for 10 eval \
    "[ \$(events 0 | grep -F 'denied.api|' | grep -cF 'approve agent user $AGENT') -ge 3 ]"
out=$(run_agent aweb)
check "aweb runs again" runs aweb
equals "no approval was recorded: still closed" "$(reach allowed.test $ALLOWED)" closed
has "root cannot approve a user that is not an agent" "$(gb agent approve 65534 2>&1)" "not an agent user"

# --- root approves one line of the agent's (O2) ------------------------------------------------
has "root approves one line for the agent user" \
    "$(gb approve aweb egress other.test --project ap --user $AGENT 2>&1)" "approved and open"
equals "that line is open" "$(reach other.test $OTHER)" open
equals "the other is not" "$(reach allowed.test $ALLOWED)" closed

# --- the administrator approves the agent (§4.8) -------------------------------------------------
has "root approves the agent" "$(gb agent approve $AGENT 2>&1)" "approved"
check "logged in the agent's history and glassbox's own (TRN-3)" wait_for 10 eval \
    "[ \$(events 0 | grep -F 'grant.approved|' | grep -cF 'agent user $AGENT is approved') -ge 2 ]"
has "ps shows the approved agent" "$(gb ps 2>&1)" "User $AGENT is an approved agent"
out=$(run_agent aweb)
has "the agent's run shows the line open because the agent is approved" "$out" \
    "open because the administrator (user 0) approved this agent"
check "aweb runs again" runs aweb
equals "its outside line opens without asking" "$(reach allowed.test $ALLOWED)" open
check "logged with how and who" wait_for 10 eval \
    "events 0 | grep -F 'grant.approved|' | grep -F 'allowed.test' | grep -qF 'approved this agent'"
has "approved, it still cannot approve lines itself (T52)" \
    "$(ugb $AGENT approve aweb egress allowed.test --project ap 2>&1)" "only a person"
has "nor change its setting (T52)" "$(ugb $AGENT setting allow-as-written 2>&1)" "Agents cannot change the setting"
has "nor trust (T52)" "$(ugb $AGENT trust ap "$P" 2>&1)" "Agents cannot mark apps trusted"
has "nor approve agents (T52)" "$(ugb $AGENT agent approve $AGENT 2>&1)" "Only the administrator"

# --- revoked: closed at once, open connection included (T51, O9) --------------------------------
mkdir -p "$T/hold" && chmod 777 "$T/hold"
nsenter --net="/proc/$(box_init aweb)/ns/net" -- timeout 300 python3 -I "$HERE/net_probe.py" \
    hold $ALLOWED 443 "$T/hold" >"$T/hold.out" 2>&1 </dev/null &
HOLD=$!
check "a connection to allowed.test is held open" wait_for 10 test -e "$T/hold/connected"
say() { : >"$T/hold/send$1"; wait_for 15 test -e "$T/hold/reply$1" && cat "$T/hold/reply$1"; }
equals "it carries data" "$(say 1)" "echo line 1"
has "root revokes the agent" "$(gb agent revoke $AGENT 2>&1)" "revoked"
check "the open connection's entry is deleted within 2 s (T51, O9)" wait_for 2 eval \
    "[ \"\$(conntrack -L -d $ALLOWED -p tcp --dport 443 2>/dev/null | grep -c .)\" = 0 ]"
equals "and it carries nothing more" "$(say 2)" blocked
kill "$HOLD" 2>/dev/null
equals "a new connection is refused" "$(reach allowed.test $ALLOWED)" closed
equals "the line root approved by itself stays open" "$(reach other.test $OTHER)" open
check "the revocation is logged" wait_for 10 eval \
    "events 0 | grep -F 'grant.revoked|' | grep -qF 'agent user $AGENT'"
lacks "ps no longer shows it" "$(gb ps 2>&1)" "User $AGENT is an approved agent"
out=$(run_agent aweb)
has "the agent's next run asks again, saying why" "$out" "revoked this agent's approval"
check "aweb runs again" runs aweb
equals "and the line stays closed" "$(reach allowed.test $ALLOWED)" closed

lacks "the core reported no failure of its own" "$(events 0 | grep '^core.error|')" "core.error"
module_stop
finish
