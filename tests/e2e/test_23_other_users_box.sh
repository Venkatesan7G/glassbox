#!/bin/bash
# Owner decisions of 2026-11-30 (docs/STATUS.md "Owner answers"), FAIL-1,
# FAIL-2, USE-3, SEC-7:
#  (a) Root may not replace another user's box. Since RT3-1 boxes are named
#      per owner (as history is): root's `run` with a name held by another
#      user's box is root's own, separate box; that box, its files and
#      history stay as they are. Root's by-name commands find only root's own
#      box, and reach the user's only with --user (owner decision
#      2026-11-30, "Root's by-name commands").
#  (b) Root may stop another user's box. Deleting it needs a confirmation the
#      core enforces (not only the command line); without one nothing is
#      stopped or deleted and the refusal is an event. An agent never
#      confirms. The owner sees in their history that root deleted it.
#      Users removing their own boxes are unaffected.
. "$(dirname "$0")/lib.sh"
start_daemon --socket-group 65534 --stop-grace-ms 1000

as_user() { setpriv --reuid=65534 --regid=65534 --clear-groups -- "$@"; }
ugb() { _c=$1; shift; as_user timeout 90 "$BIN/glassbox" "$_c" --socket "$SOCK" "$@"; }
api() { python3 "$(dirname "$0")/api.py" "$SOCK" "$@"; }
ustate() { ugb ps | awk -v b="$1" '$1 == b { print $3 }'; }
# A removal of site naming its owner (root reaches another user's box only
# with --user, owner decision 2026-11-30): role, owner, [confirm_owner].
raw_remove() {
    python3 - "$SOCK" "$@" <<'EOF'
import json, socket, sys
s = socket.socket(socket.AF_UNIX); s.settimeout(30); s.connect(sys.argv[1])
f = s.makefile("rwb")
def call(req):
    f.write(json.dumps(req).encode() + b"\n"); f.flush(); return json.loads(f.readline())
call({"op": "hello", "version": 1, "role": sys.argv[2]})
req = {"op": "remove", "target": {"name": "site", "project": None, "owner": int(sys.argv[3])}}
if len(sys.argv) > 4:
    req["confirm_owner"] = int(sys.argv[4])
print(call(req))
EOF
}

u=$T/projects/usersite
mkdir -p "$u"
echo 'web: echo user-line; exec sleep 600' >"$u/Procfile"
chown -R 65534:65534 "$u"
check "the user starts site" ugb run "$u" -d --name site --restart never
check "it runs" wait_for 20 sh -c "[ \"\$(setpriv --reuid=65534 --regid=65534 --clear-groups -- '$BIN/glassbox' ps --socket '$SOCK' | awk '\$1 == \"site\" { print \$3 }')\" = running ]"
check "it wrote" wait_for 20 sh -c "'$BIN/glassbox' logs site --user 65534 --socket '$SOCK' 2>&1 | grep -q user-line"
id=$(ls "$T/data/boxes")
equals "one box folder" "$(echo "$id" | wc -w)" 1
init=$(box_init site)
check "the user's box has a process" test -n "$init"

# --- (a) root does not replace it ----------------------------------------
# Since RT3-1 boxes are named per owner, as history is: root's run with the
# user's box name (same project) is root's own, separate box. It is not
# refused, and it never touches the user's box.
r=$(project rootsite)
echo 'web: echo root-line; exec sleep 600' >"$r/Procfile"
out=$(gb run "$r" -d --name site --restart never 2>&1)
has "RT3-1 root's run with the user's box name makes root's own box" "$out" "started in"
lacks "root is not told about the user's box" "$out" "65534"
check "the user's box still runs" test "$(ustate site)" = running
check "the same process" test -d "/proc/$init"
check "its files are still there" test -d "$T/data/boxes/$id"
equals "root's box is a separate box with its own folder" "$(ls "$T/data/boxes" | wc -w)" 2
check "root's box writes" wait_for 20 sh -c "'$BIN/glassbox' logs site --socket '$SOCK' 2>&1 | grep -q root-line"
lacks "root's plain logs show root's own box" "$(gb logs site 2>&1)" "user-line"
has "root reaches the user's box by naming the user" "$(gb logs site --user 65534 2>&1)" "user-line"
lacks "and gets only the user's" "$(gb logs site --user 65534 2>&1)" "root-line"
has "ps tells the two apart by user" "$(gb ps)" "65534"
has "its history is untouched" "$(ugb logs site 2>&1)" "user-line"
lacks "nothing of root's is in it" "$(ugb logs site 2>&1)" "root-line"
uwhy=$(ugb why site 2>&1)
lacks "the user's box was not removed" "$uwhy" "Removed by"
lacks "nor replaced" "$uwhy" "Replaced"
equals "nothing of root's box is in the user's history (one start: the user's)" \
    "$(as_user python3 "$(dirname "$0")/api.py" "$SOCK" allevents | grep -c '^box.started|')" 1
check "root removes its own box of that name without a confirmation" sh -c "'$BIN/glassbox' rm site --socket '$SOCK' </dev/null"
check "the user's box still runs after that" test "$(ustate site)" = running
check "the same process still" test -d "/proc/$init"
check "root can run it under another name" gb run "$r" -d --name rootsite --restart never
gb rm rootsite >/dev/null 2>&1

# --- (b) stop is allowed; delete needs a confirmation --------------------
check "root may stop the user's box" gb stop site --user 65534
check "it is stopped" wait_for 10 sh -c "[ \"\$(setpriv --reuid=65534 --regid=65534 --clear-groups -- '$BIN/glassbox' ps --socket '$SOCK' | awk '\$1 == \"site\" { print \$3 }')\" = stopped ]"
check "the user starts it again" ugb run "$u" -d --name site --restart never
check "it runs again" wait_for 20 test "$(ustate site)" = running
init=$(box_init site)

out=$(gb rm site --user 65534 </dev/null 2>&1)
refute "root's rm without a confirmation is refused" \
    sh -c "printf '%s' \"\$1\" | grep -q 'is removed'" sh "$out"
has "USE-3 it says a confirmation is needed" "$out" "needs a confirmation"
has "USE-3 and that nothing was done" "$out" "Nothing was stopped or deleted"
check "the box still runs" test "$(ustate site)" = running
check "the same process" test -d "/proc/$init"
check "its files are still there" test -d "$T/data/boxes/$id"

# The core enforces it, whatever the client: no confirmation, a wrong owner,
# and an agent (which may never confirm) are all refused.
has "a client sending no confirmation is refused" "$(raw_remove human 65534)" "error"
has "a confirmation naming another owner is refused" "$(raw_remove human 65534 4242)" "error"
has "an agent's confirmation is refused" "$(raw_remove agent 65534 65534)" "error"
has "a client not naming the owner does not reach the user's box" "$(api remove site human 65534)" "already removed"
refute "SEC-7 the command line as agent cannot delete it either" gb rm site --yes --agent
check "the box still runs after all of them" test "$(ustate site)" = running
check "the same process still" test -d "/proc/$init"
has "FAIL-1 the refusals are in root's history" "$(api allevents)" "rm was refused: The box site in project usersite belongs to user 65534"

# Asked on a terminal: anything but yes deletes nothing.
if command -v script >/dev/null; then
    asked=$(printf 'n\n' | script -qec "timeout 30 '$BIN/glassbox' rm site --user 65534 --socket '$SOCK'" /dev/null 2>&1)
    has "on a terminal root is asked" "$asked" "belongs to user 65534. Delete it"
    check "answering no deletes nothing" test "$(ustate site)" = running
else
    fail "script (util-linux) is needed for the terminal question"
fi

check "root deletes it with --user and --yes" gb rm site --user 65534 --yes
check "its files are gone" sh -c "! test -e '$T/data/boxes/$id'"
has "the owner sees in their history that root deleted it" \
    "$(ugb why site 2>&1)" "Removed by user 0, who confirmed deleting a box of another user"

# Users' own boxes: unaffected, no question.
check "the user starts another box" ugb run "$u" -d --name mine --restart never
check "the user removes their own box without a confirmation" sh -c "setpriv --reuid=65534 --regid=65534 --clear-groups -- '$BIN/glassbox' rm mine --socket '$SOCK' </dev/null"
check "root removes its own box without a confirmation" sh -c "'$BIN/glassbox' run '$r' -d --name rootown --restart never --socket '$SOCK' && '$BIN/glassbox' rm rootown --socket '$SOCK' </dev/null"

finish
