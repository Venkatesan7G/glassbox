#!/bin/bash
# Phase 2, slice 3, step 2: asking a person on a terminal, and lines an agent
# adds (phase-2-design.md §4.4) [NET-5, SEC-7, TRN-3, USE-3; T31, H4, O10].
#  - on a terminal `run` shows the lines not yet approved and asks per line:
#    "always" keeps the approval, "once" holds for this run only (O10);
#  - a line an agent user adds to a person's file stays closed at the
#    person's next run without a terminal (requires_human); on a terminal it
#    is shown as new and asked, with the file's owner named (T31, H4);
#  - an agent-role client is never asked and opens nothing (rule 3, SEC-7).
. "$(dirname "$0")/netns_env.sh"
netns_env_enter "$@"
. "$(dirname "$0")/lib.sh"

HERE=$(cd "$(dirname "$0")" && pwd)
for tool in script python3; do
    command -v "$tool" >/dev/null || netns_fatal "$tool is not installed; test not run"
done
AGENT=65533
start_daemon $(netns_core_options) --socket-group 65534 --stop-grace-ms 1000 --agent-uid $AGENT
netns_internet || { fail "the pretend internet starts"; finish; exit 1; }
ALLOWED=93.184.0.10 # allowed.test
OTHER=93.184.0.11   # other.test
in_internet ip address add $ALLOWED/24 dev eth0
in_internet ip address add $OTHER/24 dev eth0
in_internet timeout 600 python3 -I "$HERE/net_probe.py" upstream "$T/upstream.log" \
    "$NETNS_INTERNET_ADDR" >"$T/upstream.out" 2>&1 </dev/null &
in_internet timeout 600 python3 -I "$HERE/net_probe.py" serve outside "$T/outside.log" 443 \
    >"$T/outside.out" 2>&1 </dev/null &
check "the pretend resolver is ready" wait_for 10 grep -q ready "$T/upstream.out"
check "the outside server is ready" wait_for 10 grep -q ready "$T/outside.out"
module_start "$BIN/glassbox-network" --plugin-dir "$NETNS_PLUGIN_DIR" \
    --upstream "$NETNS_INTERNET_ADDR:53" 2>>"$T/module.log"
check "the real module connects to the core" wait_for 10 grep -q 'connected to glassbox' "$T/module.log"

as() { _u=$1; shift; setpriv --reuid="$_u" --regid="$_u" --groups=65534 -- "$@"; }
ugb() { _u=$1; _c=$2; shift 2; as "$_u" timeout 90 "$BIN/glassbox" "$_c" --socket "$SOCK" "$@"; }
# on_terminal <uid> <answers> <glassbox arguments...>: a terminal of its own
on_terminal() {
    _u=$1; _a=$2; shift 2
    printf '%b' "$_a" | as "$_u" timeout 90 script -qec \
        "$BIN/glassbox $* --socket $SOCK" /dev/null 2>&1 | tr -d '\r'
}
events() { as "$1" timeout 60 python3 "$HERE/api.py" "$SOCK" allevents; }
mkdir -p "$T/projects/65534/shop" && chmod 755 "$T/projects" "$T/projects/65534"
P=$T/projects/65534/shop
chmod 777 "$P" # the agent user may write the person's project
printf '%s\n' 'import time' 'print("started", flush=True)' 'time.sleep(100000)' >"$P/app.py"
echo 'web: exec python3 -u app.py' >"$P/Procfile"
printf '%s\n' 'format: 1' 'boxes:' '  web:' '    egress: [allowed.test]' >"$P/glassbox.yaml"
chown -R 65534:65534 "$P" && chmod 777 "$P" && chmod a+r "$P"/*

reach() { # reach <name> <address>: "open" or "closed" from inside web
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
run_web() { as 65534 timeout 90 "$BIN/glassbox" run "$P" --project shop --name web -d \
    --restart never --socket "$SOCK" </dev/null 2>&1; }

# --- a person on a terminal: "always" (§4.4 rule 1) ---------------------------------------------
out=$(on_terminal 65534 'a\n' run "$P" --project shop --name web -d --restart never)
has "the line is shown as new" "$out" "web: egress allowed.test:443/tcp  (new since you last approved)"
has "and asked" "$out" "open it? [a]lways, [o]nce (this run only), [N]o"
check "the box runs" wait_for 20 eval '[ "$(state web)" = running ]'
equals "the answered line is open" "$(reach allowed.test $ALLOWED)" open
check "recorded as answered on a terminal (TRN-3)" wait_for 10 eval \
    "events 65534 | grep -F 'grant.approved|' | grep -F 'allowed.test' | grep -qF 'terminal question'"

# --- an agent user adds a line to the person's file (T31, H4) --------------------------------------
as $AGENT sh -c "printf '%s\n' 'format: 1' 'boxes:' '  web:' '    egress: [allowed.test, other.test]' \
    >'$P/glassbox.yaml.new' && mv '$P/glassbox.yaml.new' '$P/glassbox.yaml'"
equals "the agent user wrote the file" "$(stat -c %u "$P/glassbox.yaml")" $AGENT
out=$(run_web)
has "without a terminal the new line is not opened" "$out" "closed until approved"
has "the file's owner is named, as information" "$out" "belongs to user $AGENT, not to you"
check "the box runs again" wait_for 20 eval '[ "$(state web)" = running ]'
equals "the agent's line is closed (T31)" "$(reach other.test $OTHER)" closed
equals "the line approved before stays open" "$(reach allowed.test $ALLOWED)" open
check "the waiting line is a requires_human event" wait_for 10 eval \
    "events 65534 | grep -F 'denied.network|' | grep -qF 'egress other.test:443/tcp'"

# --- an agent-role client of the person: never asked, opens nothing (rule 3) ---------------------
out=$(on_terminal 65534 'a\n' apply "$P" --project shop --agent)
lacks "an agent-role client is not asked" "$out" "open it?"
has "the line waits for a person" "$out" "waits for a person"
equals "still closed" "$(reach other.test $OTHER)" closed

# --- on a terminal the agent's line is asked; "once" (O10) -------------------------------------------
out=$(on_terminal 65534 'o\n' run "$P" --project shop --name web -d --restart never)
has "the open line is shown as open, not asked" "$out" "outside access open in project shop"
has "the agent's line is asked" "$out" "web: egress other.test:443/tcp"
equals "and only it" "$(echo "$out" | grep -c 'open it?')" 1
check "the box runs again" wait_for 20 eval '[ "$(state web)" = running ]'
equals "answered once: open for this run" "$(reach other.test $OTHER)" open
out=$(run_web)
check "the box runs again" wait_for 20 eval '[ "$(state web)" = running ]'
equals "the next run without a terminal closes it again (O10)" "$(reach other.test $OTHER)" closed
equals "the line approved always stays open" "$(reach allowed.test $ALLOWED)" open
check "the event says why it is asked again" wait_for 10 eval \
    "events 65534 | grep -F 'other.test' | grep -qF 'one run only'"

# --- "no" keeps it closed -----------------------------------------------------------------------
out=$(on_terminal 65534 '\n' run "$P" --project shop --name web -d --restart never)
has "no answer keeps it closed and says how to open it later" "$out" "kept closed; later: glassbox approve web egress other.test:443/tcp"
check "the box runs again" wait_for 20 eval '[ "$(state web)" = running ]'
equals "closed" "$(reach other.test $OTHER)" closed

# --- root runs the user's folder: asked every line, every time (rule 4, I4, H3; T30) -------------
check "the user's web is stopped for a moment" gb stop web --user 65534 --project shop
out=$(on_terminal 0 'y\ny\n' run "$P" --project shop --name web -d --restart never)
has "root is asked about each line, for this run only" "$out" "open it for this run? [y]es, [N]o"
has "and told why" "$out" "you run a folder of user 65534"
lacks "keeping the answer is never offered" "$out" "[a]lways"
check "root's web runs" wait_for 20 eval '[ "$(gb ps | awk '\''$1 == "web" && $3 == "running"'\'' | wc -l)" = 1 ]'
equals "root's answer opens it for this run" "$(reach allowed.test $ALLOWED)" open
out=$(gb run "$P" --project shop --name web -d --restart never </dev/null 2>&1)
has "without a terminal nothing is asked" "$out" "run it on a terminal to be asked (every time)"
check "root's web runs again" wait_for 20 eval '[ "$(gb ps | awk '\''$1 == "web" && $3 == "running"'\'' | wc -l)" = 1 ]'
equals "and nothing earlier counts: closed" "$(reach allowed.test $ALLOWED)" closed
check "root's web is removed" gb rm web --project shop
# a second name of a file only root may read, and a link to a secret (H3)
mv "$P/glassbox.yaml" "$T/kept.yaml"
printf '%s\n' 'format: 1' 'boxes:' '  web:' '    egress: [secretname.test]' >"$T/root-only.yaml"
chmod 600 "$T/root-only.yaml"
ln "$T/root-only.yaml" "$P/glassbox.yaml"
out=$(gb run "$P" --project shop --name web -d --restart never </dev/null 2>&1)
has "root reads the user's file as the user: a root-only file is not read (H3)" "$out" "cannot be read"
lacks "its content is not shown" "$out" "secretname"
rm -f "$P/glassbox.yaml"
ln -s /etc/shadow "$P/glassbox.yaml"
out=$(gb run "$P" --project shop --name web -d --restart never </dev/null 2>&1)
has "a link to /etc/shadow is refused (T30)" "$out" "is a link"
lacks "nothing of it is shown" "$out" "root:"
equals "no box of root was made from either" "$(gb ps --user 0 | awk '$1 == "web"' | wc -l)" 0
rm -f "$P/glassbox.yaml" && mv "$T/kept.yaml" "$P/glassbox.yaml"

lacks "the core reported no failure of its own" "$(events 0 | grep '^core.error|')" "core.error"
module_stop
finish
