#!/bin/bash
# F12 (owner, 2026-12-06; red-team design review F12) [SEC-7, H6, FAIL-1, FAIL-2]:
# an agent-role run of a folder that is not the project it names is refused;
# only a person creates a numbered project or rebinds a name.
#  - an agent-role run of another folder, or of the bound folder moved, is
#    refused with a clear message and a denied.api event; it creates no
#    project, no box and no history;
#  - nine agent-role runs of copies leave all 8 project slots free: a person
#    still fills them afterwards (H6);
#  - a person's run of the moved folder still becomes a new project (owner
#    answer 1), which the agent may then run;
#  - a folder bound to its name, and a brand-new name, still run as agent.
. "$(dirname "$0")/lib.sh"
start_daemon --socket-group 65534

U=65534
as() { setpriv --reuid=$U --regid=$U --clear-groups -- "$@"; }
ugb() { _c=$1; shift; as timeout 90 "$BIN/glassbox" "$_c" --socket "$SOCK" "$@" </dev/null; }
events() { as timeout 60 python3 "$(dirname "$0")/api.py" "$SOCK" allevents; }
H=$T/data/projects/$U
P=$T/projects/$U
mkdir -p "$P" && chmod 755 "$T/projects" "$P"
mk() { # mk <dir>: a folder with an app named web
    mkdir -p "$P/$1/web"
    echo 'web: echo started; exec sleep 600' >"$P/$1/web/Procfile"
    chown -R $U:$U "$P/$1" && chmod -R a+rX "$P/$1"
}
nbox() { ugb ps 2>/dev/null | awk 'NR > 1 && NF > 4' | wc -l; }
for d in a b; do mk $d; done

check "a person runs folder a: project web" ugb run "$P/a/web" -d --restart never
check "the agent role runs the bound folder" ugb run "$P/a/web" --name aweb -d --restart never --agent

out=$(ugb run "$P/b/web" -d --restart never --agent 2>&1)
has "an agent-role run of another folder named web is refused (F12)" "$out" "Only a person can say"
has "the message names the folder of project web" "$out" "$P/a/web"
refute "no project web-2 is made" test -e "$H/web-2"
equals "no box is made" "$(nbox)" 2
check "the refusal is a denied.api event (FAIL-1)" wait_for 10 eval \
    "events | grep -F 'denied.api|' | grep -qF '$P/b/web'"

ugb stop web >/dev/null 2>&1
ugb stop aweb --agent >/dev/null 2>&1
mv "$P/a" "$P/moved"
out=$(ugb run "$P/moved/web" -d --restart never --agent 2>&1)
has "an agent-role run of the moved folder is refused (F12)" "$out" "Only a person can say"
refute "it makes no project" test -e "$H/web-2"

# H6: copies run by the agent role never take a project slot.
for i in $(seq 9); do
    mk "copy$i"
    out=$(ugb run "$P/copy$i/web" -d --restart never --agent 2>&1)
    has "agent-role run of copy $i is refused" "$out" "Only a person can say"
done
equals "no numbered project exists" "$(ls "$H" | grep -c '^web-')" 0
equals "still two boxes" "$(nbox)" 2

out=$(ugb run "$P/moved/web" -d --restart never 2>&1)
has "a person's run of the moved folder becomes a new project (owner answer 1)" "$out" \
    "this folder is project web-2"
check "the agent role may now run it: it is bound to web-2" \
    ugb run "$P/moved/web" --name aweb2 -d --restart never --agent
check "a brand-new name still runs as agent" eval \
    "mk fresh1 && ugb run '$P/fresh1/web' --name f1 --project fresh1 -d --restart never --agent"
# web, web-2 and fresh1 are 3 projects: a person fills the other 5.
for i in $(seq 2 6); do
    mk "fresh$i"
    check "a person still has a slot for project fresh$i" \
        ugb run "$P/fresh$i/web" --name "f$i" --project "fresh$i" -d --restart never
done
mk over
refute "the ninth project is refused: the limit itself still holds" \
    ugb run "$P/over/web" --name over --project over -d --restart never
# Review 2026-12-06: a refused run binds no project to its folder.
place=$(as timeout 60 python3 -I -c '
import json, socket, sys
s = socket.socket(socket.AF_UNIX); s.settimeout(50); s.connect(sys.argv[1])
f = s.makefile("rwb")
def call(r):
    f.write(json.dumps(r).encode() + b"\n"); f.flush()
    return json.loads(f.readline())
call({"op": "hello", "version": 1, "role": "human"})
a = call({"op": "access", "project": "over", "content": "", "folder": sys.argv[2]})
print((a.get("place") or {}).get("state", a))' "$SOCK" "$P/over/web")
equals "the refused run left its folder unbound" "$place" new

lacks "the core reported no failure of its own" "$(python3 "$(dirname "$0")/api.py" "$SOCK" allevents | grep '^core.error|')" "core.error"
finish
