#!/bin/bash
# RT3-1 and RT3-3 (red-team round 3), beyond tests/redteam/test_99 and 9b.
# RT3-1: boxes are named per owner, as history is (owner answer 2026-11-30,
#   "same project name, different users: separate projects"). Each user's
#   box of one name is a separate box; a user's commands find only their own;
#   root's find only root's own and reach another user's only with --user
#   (owner decision 2026-11-30); when users have one and root has none, root
#   is told to name the user and nothing is done. A user other than root can never use --user to reach another's.
# RT3-3: a user other than root has at most 8 project histories besides
#   _clients (Decisions "Limits per user"). Refused runs before a box exists
#   are kept in the user's _clients, still as events (FAIL-1) and held to
#   the budget; a new box in a new project takes the history of the user's
#   least recently written project without a box, which is said (FAIL-4).
. "$(dirname "$0")/lib.sh"
start_daemon --socket-group 65534 --stop-grace-ms 1000

as_a() { setpriv --reuid=65534 --regid=65534 --clear-groups -- "$@"; }
as_b() { setpriv --reuid=4242 --regid=65534 --clear-groups -- "$@"; }
agb() { _c=$1; shift; as_a timeout 90 "$BIN/glassbox" "$_c" --socket "$SOCK" "$@"; }
bgb() { _c=$1; shift; as_b timeout 90 "$BIN/glassbox" "$_c" --socket "$SOCK" "$@"; }
procfile() { mkdir -p "$1" && echo "web: echo $2; exec sleep 600" >"$1/Procfile" && chown -R "$3" "$1"; }
state_of() { # ps output, box name
    printf '%s\n' "$1" | awk -v b="$2" '$1 == b { print $3 }'
}

mkdir -p "$T/projects" && chmod 755 "$T/projects"
procfile "$T/projects/a/web" a-line 65534:65534
procfile "$T/projects/b/web" b-line 4242:65534

# --- RT3-1 -----------------------------------------------------------------
check "user A runs web in project web (named after its folder)" agb run "$T/projects/a/web" -d --restart never
check "A's box writes" wait_for 20 sh -c "setpriv --reuid=65534 --regid=65534 --clear-groups -- '$BIN/glassbox' logs web --socket '$SOCK' | grep -q a-line"
# Both boxes will have the host name web: A's init is found while it is the
# only one.
ainit=$(box_init web)
check "A's box has a process" test -n "$ainit"
check "user B runs web in project web too" bgb run "$T/projects/b/web" -d --restart never
check "B's box writes" wait_for 20 sh -c "setpriv --reuid=4242 --regid=65534 --clear-groups -- '$BIN/glassbox' logs web --socket '$SOCK' | grep -q b-line"
lacks "A sees only A's output" "$(agb logs web 2>&1)" "b-line"
lacks "B sees only B's output" "$(bgb logs web 2>&1)" "a-line"

# A user other than root cannot reach another user's box with --user.
out=$(agb logs web --user 4242 2>&1)
lacks "A cannot read B's box by naming B" "$out" "b-line"
has "and is told there is no such box" "$out" "There is no box called web"
refute "A cannot stop B's box by naming B" agb stop web --user 4242
refute "A cannot remove B's box by naming B" agb rm web --user 4242 --yes
equals "B's box still runs" "$(state_of "$(bgb ps)" web)" running

check "B stops its own box" bgb stop web
equals "B's box is stopped" "$(state_of "$(bgb ps)" web)" stopped
equals "A's box still runs" "$(state_of "$(agb ps)" web)" running
check "the same process" test -d "/proc/$ainit"
check "B starts its box again" bgb run "$T/projects/b/web" -d --restart never

# Root, with no box of that name: several users have one.
out=$(gb logs web 2>&1)
has "root is asked whose box it means" "$out" "several users have one"
has "with the fix" "$out" "--user"
out=$(gb stop web 2>&1)
has "an unclear stop stops nothing" "$out" "several users have one"
equals "A's box still runs after it" "$(state_of "$(agb ps)" web)" running
out=$(gb rm web --yes 2>&1)
has "an unclear rm deletes nothing" "$out" "several users have one"
equals "both boxes are still there" "$(ls "$T/data/boxes" | wc -w)" 2
has "root reads A's box by naming A" "$(gb logs web --user 65534 2>&1)" "a-line"
lacks "and only A's" "$(gb logs web --user 65534 2>&1)" "b-line"
check "root stops B's box by naming B" gb stop web --user 4242
equals "B's box is stopped" "$(state_of "$(bgb ps)" web)" stopped
equals "A's box was not stopped" "$(state_of "$(agb ps)" web)" running
out=$(gb rm web --user 4242 </dev/null 2>&1)
has "root's rm of B's box still needs a confirmation" "$out" "needs a confirmation"
check "root deletes B's box, confirmed, naming B" gb rm web --user 4242 --yes
has "B is told root deleted it" "$(bgb why web 2>&1)" "Removed by user 0, who confirmed"
equals "A's box still runs" "$(state_of "$(agb ps)" web)" running
check "and A's process is the same" test -d "/proc/$ainit"

# --- RT3-4: a confirmation deletes another user's box only when --user names
# that user; the core enforces it, whatever the client sends.
r=$(project rootweb)
echo 'web: echo root-line; exec sleep 600' >"$r/Procfile"
check "root runs its own web beside A's" gb run "$r" -d --name web --restart never
check "root removes its own web with --yes" gb rm web --yes
out=$(gb rm web --yes 2>&1)
# Since the owner decision of 2026-11-30 ("Root's by-name commands") the name
# means root's own removed web; A's box is reached only with --user.
has "RT3-4 the same rm again is about root's own removed web" "$out" "already removed"
has "USE-3 a name only A has now says how to name the user" "$(gb logs web 2>&1)" "--user 65534"
equals "A's box still runs after the repeated rm" "$(state_of "$(agb ps)" web)" running
check "the same process" test -d "/proc/$ainit"
raw_remove() { # confirm_owner, owner (or "none")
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
print(call({"op": "remove", "target": target, "confirm_owner": int(sys.argv[2])})["type"])
EOF
}
equals "a client confirming A without naming A reaches only root's own removed web" "$(raw_remove 65534 none)" ok
equals "a client naming A and confirming another user is refused" "$(raw_remove 4242 65534)" error
equals "A's box still runs after both" "$(state_of "$(agb ps)" web)" running
has "FAIL-1 the refusals are in root's history" "$(python3 "$(dirname "$0")/api.py" "$SOCK" allevents)" \
    "rm was refused: The box web in project web belongs to user 65534"

# --- RT3-3 -----------------------------------------------------------------
# Refused runs naming new projects: no project history, events kept.
for i in $(seq 1 12); do
    agb run /etc -d --name "probe$i" --project "refused$i" -- true >/dev/null 2>&1
done
sleep 2
n=$(find "$T/data/projects/65534" -mindepth 1 -maxdepth 1 -type d -name 'refused*' | wc -l)
equals "refused runs naming new projects make no project history" "$n" 0
events=$(as_a python3 "$(dirname "$0")/api.py" "$SOCK" allevents)
has "FAIL-1 the refusals are events the user sees, naming the project" "$events" "(box probe3 in project refused3)"
n=$(printf '%s\n' "$events" | grep -c 'belongs to the system')
check "held to the user's budget (at most 20 a minute)" sh -c '[ "$1" -ge 1 ] && [ "$1" -le 20 ]' sh "$n"

# Boxes in new projects, one after the other, each removed: at most 8
# project histories, and each one deleted for room is said.
for i in $(seq 1 10); do
    agb run "$T/projects/a/web" -d --name "cycle$i" --project "cycle$i" --restart never >/dev/null 2>&1 ||
        fail "box cycle$i starts"
    agb rm "cycle$i" >/dev/null 2>&1 || fail "box cycle$i is removed"
done
sleep 2
n=$(find "$T/data/projects/65534" -mindepth 1 -maxdepth 1 -type d ! -name '_*' | wc -l)
echo "  user 65534 has $n project histories after boxes in 11 projects"
check "a user never has more than 8 project histories" [ "$n" -le 8 ]
check "the project of the running box keeps its history" test -d "$T/data/projects/65534/web"
events=$(as_a python3 "$(dirname "$0")/api.py" "$SOCK" allevents)
has "FAIL-4 a history deleted for room is said to its user" "$events" "logs.lost|User 65534 has no box in project cycle1"
has "with what it held" "$events" "the history of project cycle1 was deleted"
check "the last box's history is there" test -d "$T/data/projects/65534/cycle10"
check "a box in a new project still has its own logs" agb run "$T/projects/a/web" -d --name fresh --project fresh --restart never
check "its output is in its own history" wait_for 20 sh -c "setpriv --reuid=65534 --regid=65534 --clear-groups -- '$BIN/glassbox' logs fresh --socket '$SOCK' | grep -q a-line"
equals "A's web box was never touched" "$(state_of "$(agb ps)" web)" running

# lib.sh's cleanup removes boxes by name as root; A's boxes go here.
for b in web fresh; do agb rm "$b" >/dev/null 2>&1 || fail "A removes $b"; done
finish
