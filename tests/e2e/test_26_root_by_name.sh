#!/bin/bash
# Owner decision 2026-11-30 ("Root's by-name commands"), SEC-7, REL-3, USE-3,
# FAIL-1: root reaches another user's box only with --user <uid>, for every
# command that names a box (logs, why, events, stop, rm). Without --user a
# name means the caller's own box, live or removed; the core enforces it for
# raw requests too. When only other users have a box of that name, root is
# told how to add --user, and the refusal is an event in root's history.
# Before the fix: once root removed its own web, root's logs/why/events/stop
# of web reached a user's running web.
. "$(dirname "$0")/lib.sh"
start_daemon --socket-group 65534 --stop-grace-ms 1000

as_a() { setpriv --reuid=65534 --regid=65534 --clear-groups -- "$@"; }
as_b() { setpriv --reuid=4242 --regid=65534 --clear-groups -- "$@"; }
agb() { _c=$1; shift; as_a timeout 90 "$BIN/glassbox" "$_c" --socket "$SOCK" "$@"; }
bgb() { _c=$1; shift; as_b timeout 90 "$BIN/glassbox" "$_c" --socket "$SOCK" "$@"; }
astate() { agb ps | awk -v b="$1" '$1 == b { print $3 }'; }
raw() { # op, owner (or "none"): prints the answer's type
    python3 - "$SOCK" "$1" "$2" <<'EOF'
import json, socket, sys
s = socket.socket(socket.AF_UNIX); s.settimeout(30); s.connect(sys.argv[1])
f = s.makefile("rwb")
def call(req):
    f.write(json.dumps(req).encode() + b"\n"); f.flush(); return json.loads(f.readline())
call({"op": "hello", "version": 1, "role": "human"})
target = {"name": "web", "project": None}
if sys.argv[3] != "none":
    target["owner"] = int(sys.argv[3])
req = {"op": sys.argv[2], "target": target}
if sys.argv[2] == "events":
    req["limit"] = 100
a = call(req)
print(a["type"], *(e["kind"] for e in a.get("events", [])))
EOF
}

mkdir -p "$T/projects" && chmod 755 "$T/projects"
u=$T/projects/a/web
mkdir -p "$u" && echo 'web: echo a-line; exec sleep 600' >"$u/Procfile" && chown -R 65534:65534 "$T/projects/a"
check "user A runs web" agb run "$u" -d --restart never
check "A's box writes" wait_for 20 sh -c "setpriv --reuid=65534 --regid=65534 --clear-groups -- '$BIN/glassbox' logs web --socket '$SOCK' | grep -q a-line"
ainit=$(box_init web)
check "A's box has a process" test -n "$ainit"

# Root never had a box called web: it is told how to reach A's, nothing more.
out=$(gb logs web 2>&1)
lacks "root's plain logs do not show A's box" "$out" "a-line"
has "USE-3 root is told that user 65534 has one" "$out" "user 65534 has one"
has "USE-3 and how to add --user" "$out" "--user 65534"

# Root's own web, then removed: the name now means that removed box.
r=$(project rootweb)
echo 'web: echo root-line; exec sleep 600' >"$r/Procfile"
check "root runs its own web" gb run "$r" -d --name web --restart never
check "root's box writes" wait_for 20 logs_have web root-line
check "root removes its own web" gb rm web
out=$(gb logs web 2>&1)
lacks "logs after root's own web is removed do not show A's box" "$out" "a-line"
has "USE-3 and say how to add --user" "$out" "--user 65534"
out=$(gb why web 2>&1)
has "why shows root's own removed box" "$out" "was removed"
lacks "not A's running box" "$out" "is running"
lacks "nor A's output" "$out" "a-line"
out=$(raw events none)
has "events of web are root's own removed box" "$out" "box.removed"
lacks "events are answered (not refused)" "$out" "error"
out=$(timeout 20 "$BIN/glassbox" logs web --follow --socket "$SOCK" 2>&1)
lacks "a follow does not attach to A's box" "$out" "a-line"
has "and says how to add --user" "$out" "--user 65534"
out=$(gb stop web 2>&1)
has "stop does not reach A's box" "$out" "--user 65534"
equals "A's box still runs after root's stop" "$(astate web)" running
check "the same process" test -d "/proc/$ainit"
has "rm again is about root's own box" "$(gb rm web --yes 2>&1)" "already removed"
equals "A's box still runs after root's rm --yes" "$(astate web)" running

# The core enforces it for raw requests, not only the command line.
equals "a raw stop without an owner does not reach A's box" "$(raw stop none)" error
equals "A's box still runs after the raw stop" "$(astate web)" running
check "the same process still" test -d "/proc/$ainit"
has "FAIL-1 the refusals are in root's history" \
    "$(python3 "$(dirname "$0")/api.py" "$SOCK" allevents)" "You have no box called web"

# A user other than root is never told about anyone else's box.
out=$(bgb logs web 2>&1)
has "user B is told there is no such box" "$out" "There is no box called web"
lacks "and nothing about A" "$out" "65534"

# Naming the user reaches A's box.
has "root reads A's box with --user" "$(gb logs web --user 65534 2>&1)" "a-line"
has "why with --user shows A's box" "$(gb why web --user 65534 2>&1)" "running"
lacks "events with --user are A's box" "$(raw events 65534)" "box.removed"
has "ps still lists A's box for root" "$(gb ps)" "65534"
out=$(gb rm web --user 65534 </dev/null 2>&1)
has "RT3-4 rm with --user still needs a confirmation" "$out" "needs a confirmation"
check "root stops A's box with --user" gb stop web --user 65534
equals "A's box is stopped" "$(astate web)" stopped

agb rm web >/dev/null 2>&1 || fail "A removes web"
finish
