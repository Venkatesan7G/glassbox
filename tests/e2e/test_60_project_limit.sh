#!/bin/bash
# RT5-1 (red-team 2026-12-06) and its residuals R2, R3 [SEC-7, FAIL-1, FAIL-2,
# REL-3, USE-3; Decisions "Limits per user"]:
#  - a user other than root keeps at most 8 projects with stored state
#    (folder binding, project file, lines, trust, standing approvals, boxes);
#    beyond, the least recently used one without a box, approval or trust is
#    let go (said in an event); with none such, a new one is refused at apply
#    and at run, for a person and for the agent role, with a denied.api
#    event; root has no limit;
#  - `glassbox forget` frees one: never an agent-role client, never another
#    user's (but root's), never one with a box; idempotent;
#  - R3: a run refused by network admission, or a raw client's invalid file,
#    binds nothing;
#  - R2: approve without --project in a folder that is a numbered project
#    approves there; in a folder that is not the project of its name it is
#    refused instead of changing the other folder's project.
# The stand-in module is tests/e2e/fake_netmod.py.
. "$(dirname "$0")/netns_env.sh"
netns_env_enter "$@"
. "$(dirname "$0")/lib.sh"

HERE=$(cd "$(dirname "$0")" && pwd)
start_daemon $(netns_core_options) --socket-group 65534 --stop-grace-ms 1000
sock=$NETNS_PLUGIN_DIR/network/network.sock
mkdir -p "$T/mod" && chown "$NETNS_MODULE_UID" "$T/mod"
module_start timeout 600 python3 "$HERE/fake_netmod.py" --socket "$sock" --log "$T/mod/log"
check "the stand-in module connects" wait_for 10 grep -q '"type": "welcome"' "$T/mod/log"

U=65534
as() { _u=$1; shift; setpriv --reuid="$_u" --regid="$_u" --groups=65534 -- "$@"; }
ugb() { _c=$1; shift; as $U timeout 90 "$BIN/glassbox" "$_c" --socket "$SOCK" "$@" </dev/null; }
# raw <uid> <role> <json request>: one request after hello; prints the answer
# as JSON.
raw() {
    as "$1" timeout 60 python3 -I -c '
import json, socket, sys
s = socket.socket(socket.AF_UNIX); s.settimeout(50); s.connect(sys.argv[1])
f = s.makefile("rwb")
def call(r):
    f.write(json.dumps(r).encode() + b"\n"); f.flush()
    return json.loads(f.readline())
call({"op": "hello", "version": 1, "role": sys.argv[2]})
a = call(json.loads(sys.argv[3]))
print(json.dumps(a))' "$SOCK" "$2" "$3"
}
# state_of <project> <folder>: where the folder stands with that name.
state_of() {
    raw $U human '{"op": "access", "project": "'$1'", "content": "", "folder": "'$2'"}' |
        sed -n 's/.*"state": "\([a-z]*\)".*/\1/p'
}
events() { as "$1" timeout 60 python3 "$HERE/api.py" "$SOCK" allevents; }
kept() { python3 -c 'import sqlite3, sys
c = sqlite3.connect("file:" + sys.argv[1] + "?mode=ro", uri=True)
u = int(sys.argv[2])
print(c.execute("""SELECT COUNT(*) FROM (SELECT project FROM project_folders WHERE owner=?
  UNION SELECT project FROM net_declarations WHERE owner=?
  UNION SELECT project FROM net_lines WHERE owner=?)""", (u, u, u)).fetchone()[0])' \
    "$T/data/state.db" "$1"; }

P=$T/projects/$U
mkdir -p "$P" && chmod 755 "$T/projects" "$P"
WIRED='format: 1
boxes:
  web:
    listens: [7000]'
mk() { # mk <folder>: an app whose box web is on the project's network
    mkdir -p "$P/$1"
    echo 'web: echo started; exec sleep 600' >"$P/$1/Procfile"
    printf '%s\n' "$WIRED" >"$P/$1/glassbox.yaml"
    chown -R $U:$U "$P/$1"
}

# --- eight projects, each with a wired box --------------------------------------------------
for i in $(seq 8); do
    mk "f$i"
    check "project f$i runs" ugb run "$P/f$i" --name web -d --restart never
done
mk f9
equals "eight projects are kept" "$(kept $U)" 8
out=$(cd "$P/f9" && ugb apply "$P/f9" 2>&1)
has "a ninth project is refused at apply (RT5-1)" "$out" "You already keep 8 projects"
has "the refusal names the projects" "$out" "f1, f2, f3"
has "and how a person frees one" "$out" "glassbox forget <project>"
out=$(raw $U agent '{"op": "apply_project", "project": "brand-new", "content": "format: 1\nboxes:\n  web: {}\n", "folder": "'$P/f9'"}')
has "the agent role is refused too" "$out" "You already keep 8 projects"
has "and told a person frees one" "$out" "A person frees one"
refute "a ninth project is refused at run" ugb run "$P/f9" --name web -d --restart never
equals "nothing was kept for them" "$(kept $U)" 8
equals "folder f9 is still no project" "$(state_of f9 "$P/f9")" new
check "each refusal is a denied.api event (FAIL-1)" wait_for 10 eval \
    "events $U | grep -F 'denied.api|' | grep -qF 'You already keep 8 projects'"

# --- forget: who may, and not with a box ----------------------------------------------------
out=$(ugb forget f1 2>&1)
has "a project with a box is not forgotten" "$out" "still has boxes"
out=$(ugb forget f1 --agent 2>&1)
has "an agent-role client cannot forget (SEC-7)" "$out" "Agents cannot forget projects"
check "that refusal is a denied.api event" wait_for 10 eval \
    "events $U | grep -F 'denied.api|' | grep -qF 'tried to forget project f1'"
out=$(as 65533 timeout 60 "$BIN/glassbox" forget f1 --user $U --socket "$SOCK" </dev/null 2>&1)
has "another user cannot forget a user's project" "$out" "your own projects only"
for i in $(seq 8); do
    ugb rm web --project "f$i" >/dev/null 2>&1
done
for i in $(seq 4); do
    out=$(ugb forget "f$i" 2>&1)
    has "f$i is forgotten once its box is removed" "$out" "Project f$i is forgotten"
done
has "forgetting again changes nothing (REL-3)" "$(ugb forget f1 2>&1)" "nothing to forget"
equals "four are kept now" "$(kept $U)" 4
check "forgetting is said in the user's history" wait_for 10 eval \
    "events $U | grep -F 'grant.revoked|' | grep -qF 'Project f1 of user $U was forgotten'"

# --- an idle project makes room, as an unused history does (RT3-3) --------------------------
for i in $(seq 5); do
    mk "g$i"
    check "project g$i is applied" eval "ugb apply '$P/g$i' >/dev/null 2>&1"
done
equals "still eight kept" "$(kept $U)" 8
check "the least recently used idle project was let go, said to its user" wait_for 10 eval \
    "events $U | grep -F 'core.warning|' | grep -qF 'Project f5 (the app in $P/f5) was let go to make room for a new project (g5)'"
equals "f5's folder is no project now" "$(state_of f5 "$P/f5")" new

# --- R3: refused runs bind nothing ----------------------------------------------------------
# The eight removed projects still hold their network for a while (H6).
out=$(ugb run "$P/f9" --name web -d --restart never 2>&1)
has "a wired box beyond the network limit is refused" "$out" "cannot have it"
equals "and its folder is still no project (R3)" "$(state_of f9 "$P/f9")" new
equals "and nothing was let go for it" "$(state_of f6 "$P/f6")" here
mkdir -p "$P/bad" && echo 'web: exec sleep 600' >"$P/bad/Procfile" && chown -R $U:$U "$P/bad"
out=$(raw $U human '{"op": "run", "request_id": "bad-file-1", "spec": {"name": "web",
  "project": "bad", "source": "'$P/bad'", "command": ["sh", "-c", "exec sleep 600"],
  "programs": [], "packages": [], "port": null, "restart": "never", "libraries": [],
  "limits": {"memory_bytes": 536870912, "cpus": null, "pids": 64, "tmp_bytes": 67108864},
  "project_file": "format: 1\nnot-a-key: 1\n"}}')
has "a raw client's invalid file is refused" "$out" "The project file was refused"
equals "and binds nothing (R3)" "$(state_of bad "$P/bad")" new
equals "still eight kept" "$(kept $U)" 8

# --- a trusted project is never let go, even the least recently used --------------------------
# f6 is now the oldest idle project (no box, no approval); trust alone keeps it.
has "the person trusts f6" "$(ugb trust f6 "$P/f6" 2>&1)" "is trusted"
mk g6
check "project g6 is applied" eval "ugb apply '$P/g6' >/dev/null 2>&1"
equals "the trusted project was not let go" "$(state_of f6 "$P/f6")" here
check "the next idle project went instead" wait_for 10 eval \
    "events $U | grep -F 'core.warning|' | grep -qF 'Project f7 (the app in $P/f7) was let go to make room for a new project (g6)'"
equals "still eight kept" "$(kept $U)" 8

# --- R2: approve without --project follows the folder, not its name -------------------------
R=$T/projects/0
LINE='format: 1
boxes:
  web:
    egress: [allowed.test]'
for d in a b c; do
    mkdir -p "$R/$d/web" && printf '%s\n' "$LINE" >"$R/$d/web/glassbox.yaml"
done
check "root applies folder a: project web" eval "gb apply '$R/a/web' </dev/null >/dev/null 2>&1"
out=$(gb apply "$R/b/web" </dev/null 2>&1)
has "folder b, not answered, is project web-2" "$out" "web-2"
out=$(cd "$R/b/web" && timeout 60 "$BIN/glassbox" approve web egress allowed.test --socket "$SOCK" </dev/null 2>&1)
has "approve in folder b approves in web-2, its own project (R2)" "$out" \
    "Project web-2 is the app in $R/b/web"
out=$(cd "$R/c/web" && timeout 60 "$BIN/glassbox" approve web egress allowed.test --socket "$SOCK" </dev/null 2>&1)
has "approve in folder c, which is not project web, is refused (R2)" "$out" \
    "is not project web: it is the app in $R/a/web"
has "it names how to approve there on purpose" "$out" "--project web"
equals "nothing was approved in web itself" "$(raw 0 human '{"op": "approvals", "project": "web"}' |
    python3 -c 'import json, sys; print(len(json.load(sys.stdin)["approvals"]))')" 0

lacks "the core reported no failure of its own" "$(events 0 | grep '^core.error|')" "core.error"
module_stop
finish
