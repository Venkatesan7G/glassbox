#!/bin/bash
# The "same app?" question on a terminal (review 2026-12-06, FAIL items 1, 2
# and part of 3; owner: "Numbered project names: re-ask built", owner answers
# 1 and 3 of 2026-12-05; red-team F4, F12) [SEC-7, USE-3, FAIL-1, FAIL-2].
#  - every hint for a folder that is project web-2 names web-2, never web,
#    the other folder's project;
#  - on a terminal a person running a web-2 folder (nothing of its own) is
#    asked again "same app?": "no" keeps web-2, "yes" makes it web and web-2
#    lets go; not asked again once web-N has an approval of its own; an
#    agent-role run is never asked and runs web-N as it is;
#  - a folder without glassbox.yaml is asked too, "yes" and "no";
#  - a symlink to the bound folder is that folder (not asked); a chown makes
#    it another folder; a folder others may write into is warned about; a
#    "yes" for another user's folder is refused (F4);
#  - a refused apply binds no numbered project;
#  - upgrade: approvals without a folder record: the agent role is refused,
#    a person is asked with what would carry over, no answer imports nothing.
# The stand-in module is tests/e2e/fake_netmod.py.
. "$(dirname "$0")/netns_env.sh"
netns_env_enter "$@"
. "$(dirname "$0")/lib.sh"

HERE=$(cd "$(dirname "$0")" && pwd)
FAKE=$HERE/fake_netmod.py
for tool in script python3; do
    command -v "$tool" >/dev/null || netns_fatal "$tool is not installed; test not run"
done
AGENT=65533
OPTS="$(netns_core_options) --socket-group 65534 --stop-grace-ms 1000 --agent-uid $AGENT"
start_daemon $OPTS
sock=$NETNS_PLUGIN_DIR/network/network.sock
mkdir -p "$T/mod" && chown "$NETNS_MODULE_UID" "$T/mod"
LOG=$T/mod/log
module_start timeout 900 python3 "$FAKE" --socket "$sock" --log "$LOG"
check "the stand-in module connects" wait_for 10 grep -q '"type": "welcome"' "$LOG"

U=65534
as() { setpriv --reuid=$U --regid=$U --groups=65534 -- "$@"; }
ugb() { _c=$1; shift; as timeout 90 "$BIN/glassbox" "$_c" --socket "$SOCK" "$@" </dev/null; }
# on_terminal <answers> <glassbox arguments...>: a terminal of its own, as test_37
on_terminal() {
    _a=$1; shift
    printf '%b' "$_a" | as timeout 90 script -qec "$BIN/glassbox $* --socket $SOCK" /dev/null 2>&1 |
        tr -d '\r'
}
events() { as timeout 60 python3 "$HERE/api.py" "$SOCK" allevents; }
raw() { # raw <role> <request as JSON>: one request as user U; prints the answer
    as timeout 60 python3 -I -c '
import json, socket, sys
s = socket.socket(socket.AF_UNIX); s.settimeout(50); s.connect(sys.argv[1])
f = s.makefile("rwb")
def call(r):
    f.write(json.dumps(r).encode() + b"\n"); f.flush()
    return json.loads(f.readline())
call({"op": "hello", "version": 1, "role": sys.argv[2]})
print(json.dumps(call(json.loads(sys.argv[3]))))' "$SOCK" "$1" "$2"
}
field() { python3 -c 'import json, sys; v = json.loads(sys.stdin.read())
for k in sys.argv[1].split("."): v = v.get(k) if isinstance(v, dict) else None
print(v if v is not None else "")' "$1"; }
place() { # place <project> <folder>: where the folder stands, asked without a file
    raw human "{\"op\": \"access\", \"project\": \"$1\", \"content\": \"\", \"folder\": \"$2\"}"
}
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

P=$T/projects/$U
mkdir -p "$P" && chmod 755 "$T/projects" "$P"
FILE='format: 1
boxes:
  web:
    egress: [allowed.test]'
mk() { # mk <dir> [file]: a folder with an app named web, with glassbox.yaml or not
    mkdir -p "$P/$1/web"
    echo 'web: echo started; exec sleep 600' >"$P/$1/web/Procfile"
    [ "${2:-}" = file ] && printf '%s\n' "$FILE" >"$P/$1/web/glassbox.yaml"
    chown -R $U:$U "$P/$1" && chmod -R a+rX "$P/$1"
}
mk a file; mk b file; mk c; mk d; mk e; mk s file; mk v file; mk w file; mk o file
A=$P/a/web B=$P/b/web C=$P/c/web D=$P/d/web E=$P/e/web S=$P/s/web V=$P/v/web W=$P/w/web O=$P/o/web

check "folder a runs: project web" ugb run "$A" -d --restart never
check "its line is approved" ugb approve web egress allowed.test --project web
check "and in force" wait_for 10 eval '[ "$(egress web web)" = allowed.test ]'
has "a script's run of folder b makes project web-2 (owner answer 1)" \
    "$(ugb run "$B" -d --restart never 2>&1)" "this folder is project web-2"

# --- FAIL 1: every hint names web-2 ------------------------------------------------------------
out=$(ugb run "$B" -d --restart never 2>&1)
has "b's lines are shown for project web-2" "$out" "not approved yet in project web-2:"
has "the approve hint names web-2" "$out" \
    "closed until approved: glassbox approve web egress allowed.test:443/tcp --project web-2"
equals "no line points at project web, folder a's app" \
    "$(printf '%s\n' "$out" | grep -cE -- '--project web( |$)|in project web:')" 0
ev=$(raw human '{"op": "events", "target": null, "limit": 1000}')
has "the event's fix is one that works: a terminal run naming web" "$ev" \
    "run glassbox run $B --project web on a terminal and answer yes"
lacks "and no longer 'name the project' (it changes nothing)" "$ev" "or name the project"

# --- the question again, on a terminal (F12 second half) ---------------------------------------
lacks "without a terminal b is not asked" "$out" "same app?"
out=$(on_terminal 'n\n\n' run "$B" -d --restart never)
has "on a terminal b is asked again (F12, second half)" "$out" "is this folder the same app?"
has "it says which project b is now" "$out" "($B) is project web-2."
has "and what would carry over" "$out" "web: egress allowed.test:443/tcp"
lacks "a folder only its owner may write into has no warning" "$out" "Other users may write"
has "no: it stays web-2" "$out" "this folder stays project web-2"
lacks "no new number is taken" "$out" "web-3"
has "the line question then names web-2" "$out" "kept closed; later: glassbox approve web egress allowed.test:443/tcp --project web-2"
check "web-2's line stays closed" wait_for 10 eval '[ "$(egress web-2 web)" = none ]'
out=$(on_terminal 'y\n' run "$B" -d --restart never)
has "asked again" "$out" "is this folder the same app?"
lacks "yes: b is project web now" "$out" "this folder is project web-"
lacks "its line is not asked: web's approval holds" "$out" "open it?"
check "and the line is in force for web" wait_for 10 eval '[ "$(egress web web)" = allowed.test ]'
check "logged, naming the project b was" wait_for 10 eval \
    "events | grep -F 'grant.approved|' | grep -qF 'this folder was project web-2 until now'"
equals "web-2 let go of b" "$(place web-2 "$B" | field place.state)" new
equals "b is web" "$(place web "$B" | field place.state)" here
out=$(ugb run "$B" -d --restart never 2>&1)
lacks "b's next run is not asked" "$out" "not this folder"
lacks "nor renamed" "$out" "this folder is project"
has "folder a is no longer web" "$(ugb run "$A" -d --restart never 2>&1)" "this folder is project web-3"
check "web-3 gets an approval of its own" ugb approve web egress allowed.test --project web-3
out=$(on_terminal 'y\n' run "$A" -d --restart never)
lacks "web-3 has its own approval now: not asked again" "$out" "same app?"
has "and stays web-3" "$out" "this folder is project web-3"
ugb rm web --project web-3 >/dev/null 2>&1

# --- an agent-role run of a web-N folder: never asked, runs as it is (SEC-7) ---------------------
has "a script's run of d under web makes web-4" \
    "$(ugb run "$D" --project web -d --restart never 2>&1)" "this folder is project web-4"
out=$(on_terminal 'y\n' run "$D" --project web --name dagent -d --restart never --agent)
lacks "the agent role is not asked" "$out" "same app?"
has "it runs web-4 as it is" "$out" "this folder is project web-4"
equals "d is still web-4" "$(place web-4 "$D" | field place.state)" here
ugb rm web --project web-4 >/dev/null 2>&1
ugb rm dagent --project web-4 >/dev/null 2>&1

# --- FAIL 2: a folder without glassbox.yaml is asked too -----------------------------------------
out=$(on_terminal 'n\n' run "$E" --project web -d --restart never)
has "a folder without glassbox.yaml is asked on a terminal (owner answer 1)" "$out" \
    "is this folder the same app?"
has "no: a new project" "$out" "this folder becomes project web-5"
ugb rm web --project web-5 >/dev/null 2>&1
out=$(on_terminal 'y\n' run "$C" --project web -d --restart never)
has "asked" "$out" "is this folder the same app?"
lacks "yes: it is web" "$out" "this folder is project web-"
equals "c is web now" "$(place web "$C" | field place.state)" here

# --- folder cases: symlink, chown, shared (F4) ------------------------------------------------
ln -s "$P/c" "$P/clink"
out=$(ugb run "$P/clink/web" --project web -d --restart never 2>&1)
lacks "a symlink to the bound folder is that folder: not renamed" "$out" "this folder is project"
equals "and not asked" "$(place web "$P/clink/web" | field place.state)" here
chmod 777 "$S"
out=$(ugb run "$S" --project web -d --restart never 2>&1)
has "a folder others may write into is warned about (F4)" "$out" \
    "Other users may write into this folder"
ugb rm web --project "$(printf '%s\n' "$out" | sed -n 's/.*this folder is project \(web-[0-9]*\).*/\1/p' | head -1)" >/dev/null 2>&1
chown -R 4242:4242 "$P/c"
equals "after chown the bound folder is another folder: asked" \
    "$(place web "$C" | field place.state)" elsewhere

# --- a "yes" for another user's folder (F4) ----------------------------------------------------
chown -R 4242:4242 "$P/o"
a=$(raw human "{\"op\": \"access\", \"project\": \"web\", \"content\": \"\", \"folder\": \"$O\"}")
equals "another user's folder is asked about" "$(echo "$a" | field place.state)" elsewhere
equals "but no yes is offered for it" "$(echo "$a" | field place.confirm)" ""
token=$(place web "$P/clink/web" | field place.confirm)
has "a yes for another user's folder is refused (F4)" \
    "$(raw human "{\"op\": \"apply_project\", \"project\": \"web\", \"content\": $(printf '%s' "$FILE" | python3 -c 'import json, sys; print(json.dumps(sys.stdin.read()))'), \"folder\": \"$O\", \"same_as\": \"${token:-x}\"}")" \
    "belongs to user 4242"

# --- a refused apply binds no numbered project (review 2026-12-06) ------------------------------
next=$(place web "$V" | field place.project)
has "an invalid file is refused" \
    "$(raw human "{\"op\": \"apply_project\", \"project\": \"web\", \"content\": \"boxes: [\", \"folder\": \"$V\"}")" \
    "was refused"
equals "the numbered name it would have had is still free" "$(place web "$W" | field place.project)" "$next"

# --- upgrade: approvals from before folders were recorded (owner answer 3) ------------------------
module_stop
stop_daemon
python3 -c 'import sqlite3, sys; c = sqlite3.connect(sys.argv[1]); c.execute("DELETE FROM project_folders"); c.commit()' \
    "$T/data/state.db"
start_daemon $OPTS
module_start timeout 900 python3 "$FAKE" --socket "$sock" --log "$LOG"
check "the stand-in module is back" wait_for 10 eval "[ \$(grep -c '\"type\": \"welcome\"' '$LOG') -ge 2 ]"
has "an agent-role run under web is refused: approved before folders were recorded" \
    "$(ugb run "$A" -d --restart never --agent 2>&1)" "approved before folders were recorded"
out=$(on_terminal '\n\n' run "$A" -d --restart never)
has "a person is asked" "$out" "is this folder the same app?"
has "saying it was approved before folders were recorded" "$out" "before glassbox recorded folders"
has "with what would carry over" "$out" "web: egress allowed.test:443/tcp"
name=$(printf '%s\n' "$out" | sed -n 's/.*this folder becomes project \(web-[0-9]*\).*/\1/p' | head -1)
refute "no answer: a new numbered project" test -z "$name"
check "into which nothing was imported" wait_for 10 eval "[ \"\$(egress $name web)\" = none ]"

lacks "the core reported no failure of its own" "$(python3 "$HERE/api.py" "$SOCK" allevents | grep '^core.error|')" "core.error"
module_stop
finish
