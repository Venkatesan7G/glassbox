#!/bin/bash
# Audit items 1 and 2 (owner answers 2026-12-05 and 2026-12-06; red-team
# design review reviews/red-team-design-audit-items-2026-12-06.md)
# [SEC-7, NET-5, TRN-3, FAIL-1, FAIL-2, REL-3, USE-3].
# Item 1, one folder per project:
#  - without --project a folder is the project of its own name (F8);
#  - another folder under a known name gets a numbered project and none of
#    the approvals, with or without glassbox.yaml (F1), asked or not;
#  - only a person's "yes" naming the binding and folder it saw moves the
#    name (F4, F10); an agent-role "yes" is refused (SEC-7); a stale one is
#    refused and nothing moves;
#  - apply without a folder, and glassbox.yaml with a single file, are
#    refused (F1).
# Item 2, taking an approval back:
#  - revoke closes the line at once in the desired state, also typed
#    without the default port (F6), and the next run asks again saying why;
#    again: "was not approved" (REL-3); a typo lists the approved lines;
#  - agent-role clients and other users are refused with denied.api; root
#    may, and it is in the owner's history (owner answer 4, F11);
#  - the approvals read: own projects, and root's (F7).
# The stand-in module is tests/e2e/fake_netmod.py.
. "$(dirname "$0")/netns_env.sh"
netns_env_enter "$@"
. "$(dirname "$0")/lib.sh"

HERE=$(cd "$(dirname "$0")" && pwd)
FAKE=$HERE/fake_netmod.py
AGENT=65533
start_daemon $(netns_core_options) --socket-group 65534 --stop-grace-ms 1000 --agent-uid $AGENT
sock=$NETNS_PLUGIN_DIR/network/network.sock
mkdir -p "$T/mod" && chown "$NETNS_MODULE_UID" "$T/mod"
LOG=$T/mod/log
module_start timeout 600 python3 "$FAKE" --socket "$sock" --log "$LOG"
check "the stand-in module connects" wait_for 10 grep -q '"type": "welcome"' "$LOG"

as() { _u=$1; shift; setpriv --reuid="$_u" --regid="$_u" --groups=65534 -- "$@"; }
ugb() { _u=$1; _c=$2; shift 2; as "$_u" timeout 90 "$BIN/glassbox" "$_c" --socket "$SOCK" "$@" </dev/null; }
events() { as "$1" timeout 60 python3 "$HERE/api.py" "$SOCK" allevents; }
# raw <uid> <role> <request as JSON>: one request; a string "@path" is the
# content of that file. Prints the answer as JSON.
raw() {
    as "$1" timeout 60 python3 -I -c '
import json, socket, sys
def fill(v):
    if isinstance(v, str) and v.startswith("@"):
        return open(v[1:]).read()
    if isinstance(v, dict):
        return {k: fill(x) for k, x in v.items()}
    return v
s = socket.socket(socket.AF_UNIX); s.settimeout(50); s.connect(sys.argv[1])
f = s.makefile("rwb")
def call(r):
    f.write(json.dumps(r).encode() + b"\n"); f.flush()
    return json.loads(f.readline())
call({"op": "hello", "version": 1, "role": sys.argv[2]})
print(json.dumps(call(fill(json.loads(sys.argv[3])))))' "$SOCK" "$2" "$3"
}
field() { python3 -c 'import json, sys; v = json.loads(sys.stdin.read())
for k in sys.argv[1].split("."): v = v.get(k) if isinstance(v, dict) else None
print(v if v is not None else "")' "$1"; }
# The egress lines of box <name> of project <project> in the last Desired.
egress() {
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

U=65534
mkdir -p "$T/projects/$U" && chmod 755 "$T/projects" "$T/projects/$U"
for d in a b c d; do
    mkdir -p "$T/projects/$U/$d/web"
    echo 'web: echo started; exec sleep 600' >"$T/projects/$U/$d/web/Procfile"
done
FILE='format: 1
boxes:
  web:
    egress: [allowed.test]'
for d in a b d; do printf '%s\n' "$FILE" >"$T/projects/$U/$d/web/glassbox.yaml"; done
printf 'print(1)\n' >"$T/projects/$U/one.py"
cp "$T/projects/$U/a/web/glassbox.yaml" "$T/file.yaml"
chown -R $U:$U "$T/projects/$U" && chmod -R a+rX "$T/projects/$U"
A=$T/projects/$U/a/web B=$T/projects/$U/b/web C=$T/projects/$U/c/web D=$T/projects/$U/d/web

# --- item 1: the project of a folder (F8, F1) ----------------------------------------------------
check "folder a runs, named after its folder" ugb $U run "$A" -d --restart never
has "it is project web" "$(ugb $U ps 2>&1)" "web"
has "the person approves its line" "$(ugb $U approve web egress allowed.test --project web 2>&1)" \
    "is the app in $A"
check "the line is in force" wait_for 10 eval '[ "$(egress web web)" = allowed.test ]'
out=$(ugb $U run "$B" -d --restart never 2>&1)
has "folder b of the same name is asked about, showing what would carry over (F8)" "$out" \
    "web: egress allowed.test:443/tcp"
has "without an answer it is a new project (owner, 2026-12-05)" "$out" "this folder is project web-2"
check "web-2's line is not open: nothing was imported" wait_for 10 eval '[ "$(egress web-2 web)" = none ]'
equals "web's line stays open" "$(egress web web)" allowed.test
has "the new project is said in the user's history" "$(events $U)" "is project web-2"
out=$(ugb $U run "$C" --project web -d --restart never 2>&1)
has "a folder without glassbox.yaml gets none of web's approvals either (F1)" "$out" \
    "this folder is project web-3"
has "a second run of b finds web-2 without asking" "$(ugb $U run "$B" -d --restart never 2>&1)" \
    "this folder is project web-2"
lacks "and is not asked" "$(ugb $U run "$B" -d --restart never 2>&1)" "not this folder"

# --- item 2: taking an approval back -----------------------------------------------------------
has "a typo is not a silent success: the approved lines are listed (F6)" \
    "$(ugb $U revoke web egress alowed.test --project web 2>&1)" \
    "Approved lines of the box: egress allowed.test:443/tcp"
has "an agent-role client cannot take it back (owner answer 5)" \
    "$(ugb $U revoke web egress allowed.test --project web --agent 2>&1)" "Agents cannot take back"
has "another user cannot (SEC-7)" \
    "$(ugb 4242 revoke web egress allowed.test --project web --user $U 2>&1)" "your own projects only"
has "nor can the agent user (SEC-7)" \
    "$(ugb $AGENT revoke web egress allowed.test --project web --user $U 2>&1)" "Agents cannot take back"
check "both refusals are denied.api" wait_for 10 eval \
    "events $U | grep -F 'denied.api|' | grep -qF 'take back' && events 4242 | grep -F 'denied.api|' | grep -qF 'take back'"
equals "still open" "$(egress web web)" allowed.test
has "the person takes it back, typed with the default port (F6)" \
    "$(ugb $U revoke web egress allowed.test:443 --project web 2>&1)" "is taken back"
equals "closed in what the module is told, at once" "$(egress web web)" none
has "again: it was not approved (REL-3)" "$(ugb $U revoke web egress allowed.test --project web 2>&1)" \
    "was not approved"
has "why says it was taken back" "$(ugb $U why web --project web 2>&1)" "taken back by user $U"
out=$(ugb $U run "$A" -d --restart never 2>&1)
has "the next run asks again, saying why" "$out" "asked again: its approval was taken back"
check "and keeps it closed" wait_for 10 eval '[ "$(egress web web)" = none ]'
check "approved again" ugb $U approve web egress allowed.test --project web
has "root takes back a line of the user's project (owner answer 4)" \
    "$(gb revoke web egress allowed.test --project web --user $U 2>&1)" "is taken back"
equals "closed" "$(egress web web)" none
check "it is in the owner's history (F11)" wait_for 10 eval \
    "events $U | grep -F 'grant.revoked|' | grep -qF 'taken back by user 0'"
a=$(raw $U human '{"op": "approvals", "project": "web"}')
has "the owner reads the project's approvals, taken back ones with who" "$a" '"revoked_by": 0'
has "another user cannot read them (F7)" \
    "$(raw $AGENT human "{\"op\": \"approvals\", \"project\": \"web\", \"owner\": $U}")" \
    "your own projects only"
has "root can" "$(raw 0 human "{\"op\": \"approvals\", \"project\": \"web\", \"owner\": $U}")" \
    '"type": "approvals"'

# --- item 1: a person's yes, and only that (F4, F10, SEC-7) --------------------------------------
access="{\"op\": \"access\", \"project\": \"web\", \"content\": \"@$T/file.yaml\", \"folder\": \"$D\"}"
a=$(raw $U human "$access")
equals "folder d is asked about project web" "$(echo "$a" | field place.state)" elsewhere
equals "the question names web's folder" "$(echo "$a" | field place.bound_folder)" "$A"
token=$(echo "$a" | field place.confirm)
refute "a yes is offered to the person" test -z "$token"
equals "an agent-role client is offered none" "$(raw $U agent "$access" | field place.confirm)" ""
apply() { # apply <role> <folder> <same_as or empty>
    _s=${3:+, \"same_as\": \"$3\"}
    raw $U "$1" "{\"op\": \"apply_project\", \"project\": \"web\", \"content\": \"@$T/file.yaml\", \"folder\": \"$2\"$_s}"
}
has "an agent-role yes is refused (SEC-7)" "$(apply agent "$D" "$token")" "Agents cannot say"
has "a yes for another folder is refused (F4)" "$(apply human "$C" "$token")" "another folder"
has "the person's yes moves the name" "$(apply human "$D" "$token")" "The project file of web"
check "logged with what carried over" wait_for 10 eval \
    "events $U | grep -F 'grant.approved|' | grep -qF 'confirmed that folder $D is project web'"
equals "a is no longer project web" "$(raw $U human "${access/$D/$A}" | field place.state)" elsewhere
has "the earlier yes, used again after the name moved back, is refused (F10)" \
    "$(apply human "$A" "$(raw $U human "${access/$D/$A}" | field place.confirm)" >/dev/null; apply human "$D" "$token")" \
    "changed since the question"
has "an apply without a folder is refused (F1)" \
    "$(raw $U human "{\"op\": \"apply_project\", \"project\": \"web\", \"content\": \"@$T/file.yaml\"}")" \
    "must name the project folder"
run_one='{"op": "run", "request_id": "one-file-1", "spec": {"name": "one", "project": "web",
  "source": "'$T/projects/$U/one.py'", "command": ["python3", "one.py"], "programs": [],
  "packages": [], "port": null, "restart": "never", "libraries": [],
  "limits": {"memory_bytes": 536870912, "cpus": null, "pids": 64, "tmp_bytes": 67108864},
  "project_file": "@'$T/file.yaml'"}}'
has "glassbox.yaml with a single file is refused (F1)" "$(raw $U human "$run_one")" \
    "belongs to a project folder"

lacks "the core reported no failure of its own" "$(events 0 | grep '^core.error|')" "core.error"
module_stop
finish
