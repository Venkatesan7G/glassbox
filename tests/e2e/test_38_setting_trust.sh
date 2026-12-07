#!/bin/bash
# Phase 2, slice 3, steps 3 and 4: the setting "ask me first / allow as
# written" and trust per app (phase-2-design.md §4.4, §4.7) [NET-4, NET-5,
# SEC-7, TRN-3, FAIL-2; T15 part, T46, T47, T48, T49, O6, O7, O8].
#  - only a person changes their own setting; "ask me first" also asks about
#    `needs` between own boxes;
#  - only a person trusts or untrusts their own app (T46); root cannot trust
#    an app in another user's folder;
#  - a trusted app's lines open without a question, logged with who trusted
#    it, also a line someone else added (T48); a folder with the same project
#    name, or the folder replaced at the same path, is not trusted (T47, O6);
#  - root running a trusted user's folder is asked every line (T49, O7);
#  - untrusting closes its lines at once (owner answer 6, 2026-12-06, which
#    changed O8); the next run asks again, saying why (O8).
. "$(dirname "$0")/netns_env.sh"
netns_env_enter "$@"
. "$(dirname "$0")/lib.sh"

HERE=$(cd "$(dirname "$0")" && pwd)
command -v python3 >/dev/null || netns_fatal "python3 is not installed; test not run"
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
mkdir -p "$T/projects/65534" && chmod 755 "$T/projects" "$T/projects/65534"
# mkapp <folder> <yaml lines...>: a project folder of user 65534 that others may write
mkapp() {
    _d=$1; shift
    mkdir -p "$_d"
    cp "$HERE/netmod_app.py" "$_d/app.py"
    echo 'web: exec python3 -u app.py' >"$_d/Procfile"
    printf '%s\n' "$@" >"$_d/glassbox.yaml"
    chown -R 65534:65534 "$_d" && chmod 777 "$_d" && chmod a+r "$_d"/*
}
run_as() { # run_as <uid> <folder> <project> <box>
    as "$1" timeout 90 "$BIN/glassbox" run "$2" --project "$3" --name "$4" -d \
        --restart never --socket "$SOCK" </dev/null 2>&1
}
reach() { # reach <box> <name> <address>: open or closed, from inside the box
    _i=$(box_init "$1")
    _gw=$(awk '/^nameserver/ { print $2 }' "/proc/${_i:-0}/root/etc/resolv.conf")
    _dns=$(nsenter --net="/proc/${_i:-0}/ns/net" -- timeout 20 python3 -I "$HERE/net_probe.py" dns "$_gw" "$2")
    _tcp=$(nsenter --net="/proc/${_i:-0}/ns/net" -- timeout 20 python3 -I "$HERE/net_probe.py" connect "$3" 443)
    case "$_dns $_tcp" in
        "rcode=0 addresses=$3 "*"ok outside"*) echo open ;;
        "rcode=5 "*blocked*) echo closed ;;
        *) echo "unclear: $_dns / $_tcp" ;;
    esac
}
runs() { wait_for 20 eval "gb ps | awk -v b=$1 '\$1 == b && \$3 == \"running\"' | grep -q ."; }

# --- the setting (§4.4, T15 part) --------------------------------------------------------------
has "a user who never chose has allow as written" "$(ugb 65534 setting 2>&1)" "allow as written"
out=$(ugb 65534 setting ask-me-first --agent 2>&1)
has "an agent-role client cannot change it (SEC-7)" "$out" "Agents cannot change the setting"
has "nor can the agent user" "$(ugb $AGENT setting ask-me-first 2>&1)" "Agents cannot change the setting"
check "both are denied.api events" wait_for 10 eval \
    "[ \$(events 0 | grep -F 'denied.api|' | grep -cF 'ask me first') -ge 2 ]"
has "unchanged" "$(ugb 65534 setting 2>&1)" "allow as written"
has "the person sets ask me first" "$(ugb 65534 setting ask-me-first 2>&1)" "ask me first"
PAIR=$T/projects/65534/pair
mkapp "$PAIR" 'format: 1' 'boxes:' '  pweb:' '    needs: [papi]' '  papi: {}'
run_as 65534 "$PAIR" pair papi >/dev/null
out=$(run_as 65534 "$PAIR" pair pweb)
has "under ask me first a needs line is asked too" "$out" "pweb: needs papi"
check "both boxes run" eval 'runs papi && runs pweb'
papi_ip=$(nsenter --net="/proc/$(box_init papi)/ns/net" ip -4 -o addr show eth0 | awk '{ sub(/\/.*/, "", $4); print $4 }')
link() { nsenter --net="/proc/$(box_init pweb)/ns/net" -- timeout 20 python3 -I "$HERE/net_probe.py" connect "$papi_ip" 8000; }
has "the needs line waits: pweb cannot reach papi" "$(link)" blocked
has "the person approves it" "$(ugb 65534 approve pweb needs papi --project pair 2>&1)" "approved and open"
has "now pweb reaches papi (NET-4)" "$(link)" "ok papi"
has "back to allow as written" "$(ugb 65534 setting allow-as-written 2>&1)" "allow as written"

# --- trust: who may set it (T46) -----------------------------------------------------------------
A=$T/projects/65534/a
mkapp "$A" 'format: 1' 'boxes:' '  web:' '    egress: [allowed.test]' \
    '    ingress: [shop.example.com]'
out=$(ugb 65534 trust shop "$A" --agent 2>&1)
has "an agent-role client cannot trust an app (T46)" "$out" "Agents cannot mark apps trusted"
has "nor can the agent user" "$(ugb $AGENT trust shop "$A" 2>&1)" "Agents cannot mark apps trusted"
has "root cannot trust an app in a user's folder (L6, O7)" "$(gb trust shop "$A" 2>&1)" \
    "belongs to user 65534"
check "the refusals are denied.api events" wait_for 10 eval \
    "[ \$(events 0 | grep -F 'denied.api|' | grep -cF 'trust project shop') -ge 2 ]"
has "the person trusts it" "$(ugb 65534 trust shop "$A" 2>&1)" "is trusted"
check "recorded with who and the folder (TRN-3)" wait_for 10 eval \
    "events 65534 | grep -F 'grant.approved|' | grep -F 'trusted app' | grep -qF '$A'"

# --- a trusted app opens its lines without asking (§4.7) --------------------------------------
out=$(run_as 65534 "$A" shop web)
has "the run shows the line open because the app is trusted" "$out" "open because you trust this app"
lacks "nothing waits" "$out" "closed until approved"
check "web runs" runs web
equals "allowed.test is open without a question" "$(reach web allowed.test $ALLOWED)" open
check "logged as opened by trust, with who trusted it" wait_for 10 eval \
    "events 65534 | grep -F 'grant.approved|' | grep -F 'allowed.test' | grep -qF 'trusted by user 65534'"
check "ingress stays closed whatever trust says (T49, I7)" wait_for 10 eval \
    "events 65534 | grep -qF 'keeps them closed'"
# T48: someone else adds a line; it opens, visibly
as $AGENT sh -c "printf '%s\n' 'format: 1' 'boxes:' '  web:' '    egress: [allowed.test, other.test]' \
    >'$A/glassbox.yaml.new' && mv '$A/glassbox.yaml.new' '$A/glassbox.yaml'"
out=$(run_as 65534 "$A" shop web)
check "web runs again" runs web
equals "a line another user added opens without a question (T48, accepted)" \
    "$(reach web other.test $OTHER)" open
check "and is logged as opened by trust" wait_for 10 eval \
    "events 65534 | grep -F 'grant.approved|' | grep -F 'other.test' | grep -qF 'trust this app'"

# --- another folder with the same project name, a replaced folder (T47, O6) -------------------
B=$T/projects/65534/b
mkapp "$B" 'format: 1' 'boxes:' '  web2:' '    egress: [allowed.test]'
out=$(run_as 65534 "$B" shop web2)
has "the same project name in another folder is not trusted (T47)" "$out" "closed until approved"
has "it is a project of its own (audit item 1)" "$out" "this folder is project shop-2"
check "web2 runs" runs web2
equals "its line is closed" "$(reach web2 allowed.test $ALLOWED)" closed
gb stop web2 --user 65534 --project shop-2 >/dev/null 2>&1
mv "$A" "$A.old"
mkapp "$A" 'format: 1' 'boxes:' '  web:' '    egress: [allowed.test, other.test]'
# The replaced folder is a project of its own (audit item 1): its web is
# another box, so the trusted one stops meanwhile.
check "the trusted web is stopped for a moment" gb stop web --user 65534 --project shop
out=$(run_as 65534 "$A" shop web)
has "a folder replaced at the same path is asked again (T47)" "$out" "closed until approved"
has "and is a project of its own (audit item 1)" "$out" "this folder is project shop-3"
check "web runs again" runs web
equals "its lines are closed" "$(reach web other.test $OTHER)" closed
gb stop web --user 65534 --project shop-3 >/dev/null 2>&1
rm -rf "$A" && mv "$A.old" "$A"
out=$(run_as 65534 "$A" shop web)
check "web runs again" runs web
equals "the trusted folder itself opens them again" "$(reach web other.test $OTHER)" open

# --- root running the trusted user's folder is asked every line (T49, rule 4) -------------------
# root's box takes the name the file gives, web; the user's web pauses meanwhile
check "the user's web is stopped for a moment" gb stop web --user 65534 --project shop
out=$(run_as 0 "$A" shop web)
has "root's run of the user's folder asks about every line" "$out" "you run a folder of user 65534"
check "root's web runs" runs web
equals "and opens nothing on its own" "$(reach web allowed.test $ALLOWED)" closed
check "root's web is removed" gb rm web --project shop
out=$(run_as 65534 "$A" shop web)
check "the user's web runs again" runs web
equals "with its trusted lines open" "$(reach web allowed.test $ALLOWED)" open

# --- untrust (O8, owner answer 6) --------------------------------------------------------------
has "an agent-role client cannot untrust it either (T46)" "$(ugb 65534 untrust shop --agent 2>&1)" \
    "Agents cannot mark apps trusted"
has "the person untrusts it" "$(ugb 65534 untrust shop 2>&1)" "no longer trusted"
equals "its lines close at that moment (owner answer 6)" "$(reach web allowed.test $ALLOWED)" closed
out=$(run_as 65534 "$A" shop web)
has "the next run asks again, saying why (O8)" "$out" "asked again: you no longer trust this app"
check "web runs again" runs web
equals "the lines are closed until a person answers" "$(reach web allowed.test $ALLOWED)" closed

lacks "the core reported no failure of its own" "$(events 0 | grep '^core.error|')" "core.error"
module_stop
finish
