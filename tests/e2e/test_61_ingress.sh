#!/bin/bash
# Phase 2, slice 4, core half (phase-2-design.md §3 I7, §4.1, §4.4, §6, §7)
# [NET-6, NET-8, SEC-7, TRN-3, FAIL-1, FAIL-2, USE-3; T17, T36, T41, T52 part,
# C13]: ways in from outside, assigned by the administrator, and the network
# view.
#  - an ingress line of glassbox.yaml stays closed until the administrator
#    assigned its host name or port to the project's owner, whatever is
#    approved (T17); one assigned to another user is closed too, and its
#    approval refused; a host name needs a TCP `listens` port (§4.1);
#  - only root as a person assigns (`glassbox ingress assign`); a user, an
#    agent user and an agent-role client are refused with denied.api (T52
#    part, SEC-7); assignments are logged as grant.approved/revoked (TRN-3);
#  - names are taken only in canonical form (T41, L11);
#  - once assigned and approved the way in reaches the module in Desired, to
#    the box's first TCP listens port; taking the assignment back removes it
#    at once;
#  - `glassbox network` shows address, lines, the ports the box listens on
#    (inside the box only, or reachable) and unknown counters as unknown
#    (A4); "changed since applied" (§4.3);
#  - another user's Network and Activity are refused (T36, L5).
# The stand-in module is tests/e2e/fake_netmod.py; the module half (DNAT,
# Caddy, counters) is builder-platform's.
. "$(dirname "$0")/netns_env.sh"
netns_env_enter "$@"
. "$(dirname "$0")/lib.sh"

HERE=$(cd "$(dirname "$0")" && pwd)
FAKE=$HERE/fake_netmod.py
U=65534
AGENT=65533
start_daemon $(netns_core_options) --socket-group 65534 --stop-grace-ms 1000 --agent-uid $AGENT
sock=$NETNS_PLUGIN_DIR/network/network.sock
mkdir -p "$T/mod" && chown "$NETNS_MODULE_UID" "$T/mod"
LOG=$T/mod/log
module_start timeout 900 python3 "$FAKE" --socket "$sock" --log "$LOG"
check "the stand-in module connects" wait_for 10 grep -q '"type": "welcome"' "$LOG"

as() { _u=$1; shift; setpriv --reuid="$_u" --regid="$_u" --groups=65534 -- "$@"; }
ugb() { _u=$1; _c=$2; shift 2; as "$_u" timeout 90 "$BIN/glassbox" "$_c" --socket "$SOCK" "$@" </dev/null; }
events() { as "$1" timeout 60 python3 "$HERE/api.py" "$SOCK" allevents; }
# raw <uid> <role> <json request>: one request, the answer as JSON.
cat >"$T/raw.py" <<'EOF'
import json, socket, sys
path, role, request = sys.argv[1:4]
s = socket.socket(socket.AF_UNIX)
s.settimeout(60)
s.connect(path)
f = s.makefile("rwb")
def call(r):
    f.write(json.dumps(r).encode() + b"\n")
    f.flush()
    return json.loads(f.readline())
call({"op": "hello", "version": 1, "role": role})
print(json.dumps(call(json.loads(request))))
EOF
chmod 644 "$T/raw.py"
raw() { as "$1" timeout 60 python3 "$T/raw.py" "$SOCK" "$2" "$3"; }
# The ways in of the last Desired, as "host-or-port>box:port" words.
ways() {
    grep '"type": "Desired"' "$LOG" | tail -1 | python3 -c '
import json, sys
m = json.load(sys.stdin)
out = []
for w in m.get("ingress", []):
    i = w["ingress"]; r = i["route"]
    what = r["hostname"] if r["type"] == "http" else "%s/%s" % (r["host_port"], r.get("protocol", "tcp"))
    out.append("%s>%s:%s" % (what, i["box"], i["port"]))
print(" ".join(out) or "none")'
}

mkdir -p "$T/projects/$U" && chmod 755 "$T/projects" "$T/projects/$U"
D=$T/projects/$U/shop
mkdir -p "$D"
cat >"$D/serve.py" <<'EOF'
import socket, time
a = socket.socket(); a.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
a.bind(("0.0.0.0", 5000)); a.listen()
b = socket.socket(); b.bind(("127.0.0.1", 7000)); b.listen()
print("listening", flush=True)
time.sleep(600)
EOF
echo 'web: exec python3 -u serve.py
bare: echo started; exec sleep 600' >"$D/Procfile"
write() { printf '%s\n' "$@" >"$D/glassbox.yaml"; chown -R $U:$U "$D"; chmod -R a+rX "$D"; }
write 'format: 1' 'boxes:' '  web:' '    listens: [5000]' \
    '    ingress: [shop.example.com, { port: 2222, to: 22 }]' \
    '  bare:' '    ingress: [bare.example.com]'

# --- nothing assigned: closed, and said (T17, FAIL-2, USE-3) ------------------------------------
out=$(ugb $U run "$D" --project shop --name web -d --restart never 2>&1)
check "web starts" wait_for 20 eval "ugb $U ps | grep -q '^web .*running'"
check "the unassigned way in is said closed, with whom to ask" wait_for 10 eval \
    "events $U | grep -F 'core.warning|' | grep -F 'web: ingress shop.example.com' | grep -qF 'not assigned to user $U'"
check "and so is the host name of a box without a listens port (§4.1)" wait_for 10 eval \
    "events $U | grep -F 'core.warning|' | grep -qF 'bare: ingress bare.example.com (the box lists no TCP port'"
lacks "the run does not offer an approval that would change nothing" "$out" \
    "closed until approved: glassbox approve web ingress"
check "in the words the trust test knows: glassbox keeps them closed" wait_for 10 eval \
    "events $U | grep -qF 'keeps them closed'"
equals "no way in reaches the module" "$(ways)" none
out=$(ugb $U approve web ingress shop.example.com --project shop 2>&1)
has "the person's approval of an unassigned way in is refused" "$out" "not assigned to user $U"
has "with the administrator's command" "$out" "glassbox ingress assign shop.example.com --user $U"
equals "still no way in" "$(ways)" none

# --- only root, as a person, assigns (SEC-7, T52 part, OD-B) -------------------------------------
out=$(ugb $U ingress assign shop.example.com --user $U 2>&1)
has "a user cannot assign a host name to itself" "$out" "Only the administrator"
out=$(ugb $AGENT ingress assign shop.example.com --user $AGENT 2>&1)
has "nor can an agent user" "$out" "Only the administrator"
out=$(gb ingress assign shop.example.com --user $U --agent 2>&1)
has "nor root in the agent role" "$out" "Only the administrator"
check "each refusal is a denied.api event in the caller's history" wait_for 10 eval \
    "events $U | grep -F 'denied.api|' | grep -qF 'assign a public host name' &&
     events $AGENT | grep -F 'denied.api|' | grep -qF 'assign a public host name' &&
     events 0 | grep -F 'denied.api|' | grep -qF 'agent role) tried to assign'"
equals "nothing is assigned" "$(gb ingress list | tail -n +2)" ""

# --- canonical names only (T41, L11) ------------------------------------------------------------
for bad in Shop.example.com shop.example.com. '*.example.com' "b$(printf '\303\274')cher.example" \
    shop 10.0.0.1 0 02222 65536 2222/sctp; do
    out=$(gb ingress assign "$bad" --user $U 2>&1)
    has "$bad is refused" "$out" "cannot be assigned"
done
equals "still nothing is assigned" "$(gb ingress list | tail -n +2)" ""

# --- assigned to another user: still closed (T17) -----------------------------------------------
has "root assigns the name to user $AGENT" "$(gb ingress assign shop.example.com --user $AGENT 2>&1)" \
    "assigned to user $AGENT"
has "the same again changes nothing (REL-3)" "$(gb ingress assign shop.example.com --user $AGENT 2>&1)" \
    "already assigned"
out=$(ugb $U approve web ingress shop.example.com --project shop 2>&1)
has "a name assigned to another user cannot be approved" "$out" "not assigned to user $U"
equals "and reaches no module" "$(ways)" none
check "the assignment is logged with who did it (TRN-3)" wait_for 10 eval \
    "events $AGENT | grep -F 'grant.approved|' | grep -qF 'assigned shop.example.com to user $AGENT'"

# --- assigned to the owner and approved: in force, to the first TCP listens port --------------
has "root gives it to user $U" "$(gb ingress assign shop.example.com --user $U 2>&1)" "assigned to user $U"
check "the earlier holder is told it was taken back" wait_for 10 eval \
    "events $AGENT | grep -F 'grant.revoked|' | grep -qF 'took shop.example.com back'"
listing=$(ugb $U ingress list 2>&1)
has "the owner sees its own assignment" "$listing" "shop.example.com"
listing=$(ugb $AGENT ingress list 2>&1)
lacks "another user does not see it (L5)" "$listing" "shop.example.com"
out=$(ugb $U approve web ingress shop.example.com --project shop 2>&1)
has "now the person approves the way in" "$out" "open"
equals "the module gets it, to web's listens port 5000 (§4.1, NET-6)" "$(ways)" \
    "shop.example.com>web:5000"
out=$(ugb $U approve web ingress 2222:22 --project shop 2>&1)
has "the forwarded port is not assigned: refused" "$out" "2222/tcp is not assigned"
out=$(ugb $U approve bare ingress bare.example.com --project shop 2>&1)
has "a host name of a box without a listens port cannot open (§4.1)" "$out" "listens"

# --- the network view (§7, C13) -----------------------------------------------------------------
check "web's monitor saw its ports" wait_for 20 eval \
    "(cd '$D' && ugb $U network) | grep -qF 'listening: 5000/tcp, 7000/tcp (inside the box only)'"
view=$(cd "$D" && ugb $U network 2>&1)
has "the view names the project" "$view" "Project shop of user $U"
has "web has its address" "$view" "address 10.213."
has "web is wired" "$view" "network: wired"
has "the way in shows open, by whom" "$view" "open   ingress shop.example.com"
has "the unassigned port shows closed" "$view" "closed ingress 2222:22/tcp"
has "counters the module did not report are unknown, never 0 (A4)" "$view" "sent unknown packets"
lacks "the file is unchanged since applied" "$view" "changed since applied"
write 'format: 1' 'boxes:' '  web:' '    listens: [5000]' '    ingress: [shop.example.com]'
view=$(cd "$D" && ugb $U network 2>&1)
has "an edited file is said changed since applied (§4.3)" "$view" "changed since applied"
ps=$(raw $U human '{"op": "ps"}')
equals "ps gives web's address and network (§7)" "$(echo "$ps" | python3 -c '
import json, sys
for b in json.load(sys.stdin)["boxes"]:
    if b["name"] == "web":
        print(b["network"], b["address"].startswith("10.213."))')" "wired True"

# --- another user's reads are refused (T36, L5) ------------------------------------------------
out=$(raw $AGENT human "{\"op\": \"network\", \"project\": \"shop\", \"owner\": $U}")
has "another user's network view is refused" "$out" "your own projects only"
lacks "and names nothing of it" "$out" "shop.example.com"
out=$(raw $AGENT human "{\"op\": \"activity\", \"project\": \"shop\", \"owner\": $U}")
has "another user's activity is refused" "$out" "your own projects only"
check "both refusals are denied.api in the reader's history" wait_for 10 eval \
    "[ \$(events $AGENT | grep -F 'denied.api|' | grep -cF 'of a project of user $U') -ge 2 ]"
out=$(raw $AGENT human '{"op": "network", "project": "shop"}')
lacks "the same project name of another user shows nothing of $U's (L5)" "$out" "shop.example.com"
out=$(raw $U human '{"op": "activity", "project": "shop"}')
has "without counters from the module the activity is empty, its time unknown (A4)" "$out" \
    '"at_ms": null'
has "root may read the user's view" "$(raw 0 human "{\"op\": \"network\", \"project\": \"shop\", \"owner\": $U}")" \
    "shop.example.com"

# --- taken back: out of force at once ---------------------------------------------------------
has "root takes the name back" "$(gb ingress unassign shop.example.com 2>&1)" "no longer assigned"
equals "the module no longer gets the way in" "$(ways)" none
check "the owner is told (TRN-3)" wait_for 10 eval \
    "events $U | grep -F 'grant.revoked|' | grep -qF 'took shop.example.com back from user $U'"
has "unassigning again changes nothing (REL-3)" "$(gb ingress unassign shop.example.com 2>&1)" \
    "not assigned to anyone"

module_stop
finish
