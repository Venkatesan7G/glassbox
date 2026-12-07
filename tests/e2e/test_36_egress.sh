#!/bin/bash
# Phase 2, slice 3, step 1: outside access through the real core and the real
# network module (phase-2-design.md §4.3, §4.4) [NET-5, SEC-7, TRN-3, FAIL-1,
# FAIL-2, USE-3; T13, T15 part, T25 egress].
#  - an egress line nobody approved stays closed: the name is refused and the
#    address unreachable, and one requires_human event says how to approve;
#  - `glassbox approve <box> egress <domain>` by the owner (a person) opens it
#    at once: the name resolves and the address is reachable; a name the file
#    does not declare stays blocked (T13);
#  - an agent-role client, another user and root (for a user other than an
#    agent) cannot approve it (SEC-7, L6);
#  - removing the line at `apply` closes it, open connections included (T25);
#    the line given back re-opens without a question (approved before).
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
OTHER=93.184.0.11   # other.test
in_internet ip address add $ALLOWED/24 dev eth0
in_internet ip address add $OTHER/24 dev eth0
: >"$T/upstream.log"
in_internet timeout 600 python3 -I "$HERE/net_probe.py" upstream "$T/upstream.log" \
    "$NETNS_INTERNET_ADDR" >"$T/upstream.out" 2>&1 </dev/null &
in_internet timeout 600 python3 -I "$HERE/net_probe.py" serve outside "$T/outside.log" 443 \
    >"$T/outside.out" 2>&1 </dev/null &
check "the pretend resolver is ready" wait_for 10 grep -q ready "$T/upstream.out"
check "the outside server is ready" wait_for 10 grep -q ready "$T/outside.out"

MODLOG=$T/module.log
module_start "$BIN/glassbox-network" --plugin-dir "$NETNS_PLUGIN_DIR" \
    --upstream "$NETNS_INTERNET_ADDR:53" 2>>"$MODLOG"
check "the real module connects to the core" wait_for 10 grep -q 'connected to glassbox' "$MODLOG"

as() { _u=$1; shift; setpriv --reuid="$_u" --regid="$_u" --groups=65534 -- "$@"; }
ugb() { _u=$1; _c=$2; shift 2; as "$_u" timeout 90 "$BIN/glassbox" "$_c" --socket "$SOCK" "$@"; }
events() { as "$1" timeout 60 python3 "$HERE/api.py" "$SOCK" allevents; }
mkdir -p "$T/projects" && chmod 755 "$T/projects"
P=$T/projects/65534/shop
mkdir -p "$P"
printf '%s\n' 'import time' 'print("started", flush=True)' 'time.sleep(100000)' >"$P/app.py"
echo 'web: exec python3 -u app.py' >"$P/Procfile"
write_file() { printf '%s\n' "$1" >"$P/glassbox.yaml"; chown -R 65534:65534 "$T/projects/65534"; }
write_file 'format: 1
boxes:
  web:
    egress: [allowed.test]'
chmod -R a+rX "$T/projects/65534"

out=$(ugb 65534 run "$P" --project shop --name web -d --restart never </dev/null 2>&1)
check "a box with an egress line starts without a terminal" test "$(state web)" = running
init=$(box_init web)
check "its first process is found" test -n "$init"
GW=$(awk '/^nameserver/ { print $2 }' "/proc/${init:-0}/root/etc/resolv.conf")
check "it has a name server" test -n "$GW"
probe() { nsenter --net="/proc/${init:-0}/ns/net" -- timeout 20 python3 -I "$HERE/net_probe.py" "$@"; }

# --- not approved: closed (§4.4 rule 1, FAIL-2) ---------------------------------------------
has "the run says the line waits for a person" "$out" "glassbox approve web egress allowed.test"
check "one requires_human event names the line and how to approve" wait_for 10 eval \
    "events 65534 | grep -F 'denied.network|' | grep -F 'allowed.test:443/tcp' | grep -qF 'not approved'"
has "an unapproved name is refused" "$(probe dns "$GW" allowed.test)" "rcode=5"
has "and its address is unreachable" "$(probe connect $ALLOWED 443)" blocked
equals "it never left the machine" "$(grep -c allowed.test "$T/upstream.log")" 0

# --- who may approve (SEC-7, L6) -------------------------------------------------------------
out=$(ugb 65534 approve web egress allowed.test --project shop --agent 2>&1)
has "an agent-role client cannot approve it (SEC-7)" "$out" "only a person"
check "that is a denied.api event" wait_for 10 eval \
    "events 65534 | grep -F 'denied.api|' | grep -qF 'allowed.test'"
out=$(ugb 65533 approve web egress allowed.test --project shop 2>&1)
has "another user cannot approve it" "$out" "There is no box called web"
out=$(gb approve web egress allowed.test --project shop --user 65534 2>&1)
has "root cannot approve another user's line (L6)" "$out" "only user 65534"
has "still closed" "$(probe dns "$GW" allowed.test)" "rcode=5"
out=$(ugb 65534 approve web egress other.test --project shop 2>&1)
has "a line the file does not have cannot be approved" "$out" "does not declare"

# --- approved: open (NET-5) ---------------------------------------------------------------------
out=$(ugb 65534 approve web egress allowed.test --project shop 2>&1)
has "the owner approves it" "$out" "open"
has "the name now resolves" "$(probe dns "$GW" allowed.test)" "rcode=0 addresses=$ALLOWED "
has "and the address is reachable" "$(probe connect $ALLOWED 443)" "ok outside"
has "only on the declared port" "$(probe connect $ALLOWED 8443)" blocked
has "a name the file does not declare is refused (T13)" "$(probe dns "$GW" other.test)" "rcode=5"
has "and its address unreachable" "$(probe connect $OTHER 443)" blocked
check "the approval is a grant.approved event with who approved it (TRN-3)" wait_for 10 eval \
    "events 65534 | grep -F 'grant.approved|' | grep -F 'allowed.test:443/tcp' | grep -qF 'user 65534'"
out=$(ugb 65534 approve web egress allowed.test --project shop 2>&1)
has "approving again changes nothing (REL-3)" "$out" "already open"
out=$(ugb 65534 why web --project shop 2>&1)
has "why shows the line open and who approved it (TRN-3)" "$out" \
    "open   egress allowed.test:443/tcp  (approved by user 65534"
has "as all glassbox can know: a client that said it was a person (T43, §4.5)" "$out" \
    "a client that said it was a person) with the approve command"
check "the event says so too" wait_for 10 eval \
    "events 65534 | grep -F 'grant.approved|' | grep -qF 'said it was a person'"

# --- withdrawn: closed at apply, open connection included (T25, O9) ------------------------------
mkdir -p "$T/hold" && chmod 777 "$T/hold"
nsenter --net="/proc/${init:-0}/ns/net" -- timeout 300 python3 -I "$HERE/net_probe.py" \
    hold $ALLOWED 443 "$T/hold" >"$T/hold.out" 2>&1 </dev/null &
HOLD=$!
check "a connection to allowed.test is held open" wait_for 10 test -e "$T/hold/connected"
say() { : >"$T/hold/send$1"; wait_for 15 test -e "$T/hold/reply$1" && cat "$T/hold/reply$1"; }
equals "it carries data" "$(say 1)" "echo line 1"
write_file 'format: 1
boxes:
  web:
    egress: [other.test]'
out=$(ugb 65534 apply "$P" --project shop </dev/null 2>&1)
has "the file without the line is applied" "$out" "is applied"
check "the open connection's entry is deleted within 2 s (T25)" wait_for 2 eval \
    "[ \"\$(conntrack -L -d $ALLOWED -p tcp --dport 443 2>/dev/null | grep -c .)\" = 0 ]"
equals "and it carries nothing more" "$(say 2)" blocked
has "a new connection is blocked" "$(probe connect $ALLOWED 443)" blocked
has "the new line waits for a person, not opened by the earlier approval" \
    "$(probe dns "$GW" other.test)" "rcode=5"
check "the closed line is a grant.revoked event" wait_for 10 eval \
    "events 65534 | grep -F 'grant.revoked|' | grep -qF 'allowed.test:443/tcp'"
kill "$HOLD" 2>/dev/null
write_file 'format: 1
boxes:
  web:
    egress: [allowed.test, other.test]'
out=$(ugb 65534 apply "$P" --project shop </dev/null 2>&1)
has "the line given back is applied" "$out" "is applied"
has "it re-opens without a question: it was approved before (§4.4 rule 2)" \
    "$(probe dns "$GW" allowed.test)" "rcode=0 addresses=$ALLOWED "
has "the other line still waits" "$(probe dns "$GW" other.test)" "rcode=5"

# --- glassbox grant <box> egress <host>[:port] writes the file as the caller (§4.3, N5) -----------
write_file '# the shop
format: 1
boxes:
  web:   # the front end
    egress:
      - allowed.test   # payments
      - other.test'
in_project() { _u=$1; shift; as "$_u" sh -c "cd '$P' && $BIN/glassbox $* --socket $SOCK" </dev/null 2>&1; }
out=$(in_project 65534 grant web egress short.test:8443 --project shop)
has "grant adds the line" "$(cat "$P/glassbox.yaml")" "short.test:8443"
has "and keeps the comments" "$(cat "$P/glassbox.yaml")" "# payments"
equals "the file is still the user's" "$(stat -c %U "$P/glassbox.yaml")" "$(id -nu 65534 2>/dev/null || echo 65534)"
has "and applies it: the new line waits for a person" "$out" "web: egress short.test:8443/tcp"
has "approved lines stay open" "$(probe dns "$GW" allowed.test)" "rcode=0 addresses=$ALLOWED "
has "granting it again says so" "$(in_project 65534 grant web egress short.test:8443 --project shop)" \
    "already"
sum=$(cksum <"$P/glassbox.yaml")
has "root never writes another user's project file (H3)" \
    "$(cd "$P" && gb grant web egress root.test --project shop 2>&1)" "never writes"
equals "the file is unchanged" "$(cksum <"$P/glassbox.yaml")" "$sum"
out=$(in_project 65534 grant web egress 10.0.0.1 --project shop)
has "an address is refused, as in the file" "$out" "never to addresses"
equals "the file is unchanged" "$(cksum <"$P/glassbox.yaml")" "$sum"
mv "$P/glassbox.yaml" "$T/kept.yaml" && ln -s "$T/kept.yaml" "$P/glassbox.yaml"
has "a project file that is a link is not written through (H3)" \
    "$(in_project 65534 grant web egress third.test --project shop)" "is a link"
equals "the linked file is unchanged" "$(cksum <"$T/kept.yaml")" "$sum"
rm -f "$P/glassbox.yaml" && mv "$T/kept.yaml" "$P/glassbox.yaml"

lacks "the core reported no failure of its own" "$(events 0 | grep '^core.error|')" "core.error"
module_stop
finish
