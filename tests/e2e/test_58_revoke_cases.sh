#!/bin/bash
# Taking an approval back, the cases the design promised tests for (review
# 2026-12-06, FAIL item 3; audit item 2 design) [TRN-3, FAIL-2, FAIL-3, REL-1,
# SEC-7, O9]:
#  - a line open as written, by trust, or by the administrator's approval of
#    an agent cannot be taken back; each refusal names the fix that works;
#  - with the network module down a revoke closes the line in the store at
#    once (fail closed), says it is not confirmed and suggests stopping the
#    box; `why` says "not yet in force";
#  - it survives a core restart while the module is down (REL-1), and once
#    the module is back the line is not in what it is told.
# The stand-in module is tests/e2e/fake_netmod.py.
. "$(dirname "$0")/netns_env.sh"
netns_env_enter "$@"
. "$(dirname "$0")/lib.sh"

HERE=$(cd "$(dirname "$0")" && pwd)
FAKE=$HERE/fake_netmod.py
AGENT=65533
OPTS="$(netns_core_options) --socket-group 65534 --stop-grace-ms 1000 --agent-uid $AGENT"
start_daemon $OPTS
sock=$NETNS_PLUGIN_DIR/network/network.sock
mkdir -p "$T/mod" && chown "$NETNS_MODULE_UID" "$T/mod"
LOG=$T/mod/log
module_start timeout 900 python3 "$FAKE" --socket "$sock" --log "$LOG"
check "the stand-in module connects" wait_for 10 grep -q '"type": "welcome"' "$LOG"

U=65534
as() { _u=$1; shift; setpriv --reuid="$_u" --regid="$_u" --groups=65534 -- "$@"; }
ugb() { _u=$1; _c=$2; shift 2; as "$_u" timeout 90 "$BIN/glassbox" "$_c" --socket "$SOCK" "$@" </dev/null; }
egress() { # the egress lines of box <name> of project <project> in the last Desired
    grep '"type": "Desired"' "$LOG" | tail -1 | python3 -c '
import json, sys
m = json.load(sys.stdin)
for p in m["projects"]:
    if p["project"]["name"] == sys.argv[1]:
        for b in p["project"]["boxes"]:
            if b["name"] == sys.argv[2]:
                print(" ".join(e["domain"] for e in b.get("egress", [])) or "none")
                sys.exit(0)
print("no box")' "$1" "$2"
}
mkdir -p "$T/projects/$U" "$T/projects/$AGENT" && chmod 755 "$T/projects" "$T/projects/$U" "$T/projects/$AGENT"
mk() { # mk <uid> <folder>: an app named web with an outside line and a need
    mkdir -p "$2"
    echo 'web: echo started; exec sleep 600' >"$2/Procfile"
    printf '%s\n' 'format: 1' 'boxes:' '  web:' '    needs: [api]' '    egress: [allowed.test]' \
        '  api: {}' >"$2/glassbox.yaml"
    chown -R "$1:$1" "$2" && chmod -R a+rX "$2"
}
W=$T/projects/$U/web; TT=$T/projects/$U/tt; AP=$T/projects/$AGENT/ap
mk $U "$W"; mk $U "$TT"; mk $AGENT "$AP"

# --- lines not opened by an approval cannot be taken back, each with its fix ------------------
check "web runs" ugb $U run "$W" -d --restart never
out=$(ugb $U revoke web needs api --project web 2>&1)
has "a line open as written is refused" "$out" "open as written in glassbox.yaml"
has "with the fix: remove it from the file" "$out" "Remove the line from glassbox.yaml"
check "tt runs" ugb $U run "$TT" --name web -d --restart never
check "the person trusts tt" ugb $U trust tt "$TT"
check "tt runs again, trusted" ugb $U run "$TT" --name web -d --restart never
check "its line is open by trust" wait_for 10 eval '[ "$(egress tt web)" = allowed.test ]'
out=$(ugb $U revoke web egress allowed.test --project tt 2>&1)
has "a line open by trust is refused" "$out" "open because the app is trusted"
has "with the fix: untrust" "$out" "glassbox untrust tt"
equals "it stays open" "$(egress tt web)" allowed.test
check "root approves the agent" gb agent approve $AGENT
check "the agent's app runs" ugb $AGENT run "$AP" --name web -d --restart never
check "its line is open by the administrator's approval" wait_for 10 eval '[ "$(egress ap web)" = allowed.test ]'
out=$(gb revoke web egress allowed.test --project ap --user $AGENT 2>&1)
has "a line open by an approved agent is refused" "$out" "administrator approved this agent"
has "with the fix: agent revoke" "$out" "glassbox agent revoke $AGENT"
equals "it stays open" "$(egress ap web)" allowed.test

# --- module down: closed in the store at once, said not confirmed (FAIL-2, FAIL-3) -------------
check "the person approves web's line" ugb $U approve web egress allowed.test --project web
check "in force" wait_for 10 eval '[ "$(egress web web)" = allowed.test ]'
module_stop
check "the core sees the module gone" wait_for 15 eval "gb ps 2>&1 | grep -qF 'module is not connected'"
out=$(ugb $U revoke web egress allowed.test --project web 2>&1)
has "revoke with the module down: not confirmed" "$out" "not confirmed"
has "and suggests stopping the box" "$out" "glassbox stop"
w=$(ugb $U why web --project web 2>&1)
has "why: taken back" "$w" "taken back"
has "why: not yet in force" "$w" "not yet in force"
equals "nothing was told meanwhile: the module is down" "$(egress web web)" allowed.test

# --- a core restart while the module is down (REL-1), then the module back --------------------
stop_daemon
start_daemon $OPTS
has "after a restart it is still taken back" "$(ugb $U why web --project web 2>&1)" "taken back"
module_start timeout 900 python3 "$FAKE" --socket "$sock" --log "$LOG"
check "the module is back" wait_for 10 eval "[ \$(grep -c '\"type\": \"welcome\"' '$LOG') -ge 2 ]"
check "and is told the line is closed" wait_for 15 eval '[ "$(egress web web)" = none ]'
lacks "why: in force now" "$(ugb $U why web --project web 2>&1)" "not yet in force"
equals "the trusted line stays open" "$(egress tt web)" allowed.test
has "again: it was not approved (REL-3)" "$(ugb $U revoke web egress allowed.test --project web 2>&1)" \
    "was not approved"

lacks "the core reported no failure of its own" "$(python3 "$HERE/api.py" "$SOCK" allevents | grep '^core.error|')" "core.error"
module_stop
finish
