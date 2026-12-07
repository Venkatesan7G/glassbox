#!/bin/bash
# Audit item 3 (2026-12-05): under "ask me first" a `needs` line of a new
# project file must never reach the network module open before a person
# decided it (phase-2-design.md §4.4) [NET-4, NET-5, SEC-7, FAIL-2, REL-3].
# The file used to be stored before its lines were decided; a `needs` line
# without a decision counts as open, so a run refused in between (an
# agent-role client sending answers) left the new file stored, undecided,
# and the next desired state sent its `needs` open.
#  - an agent-role run with answers is refused and keeps nothing (SEC-7);
#  - the next desired state still has no link the person did not approve.
# The stand-in module is tests/e2e/fake_netmod.py.
. "$(dirname "$0")/netns_env.sh"
netns_env_enter "$@"
. "$(dirname "$0")/lib.sh"

FAKE=$(cd "$(dirname "$0")" && pwd)/fake_netmod.py
start_daemon $(netns_core_options) --socket-group 65534 --stop-grace-ms 1000
sock=$NETNS_PLUGIN_DIR/network/network.sock
mkdir -p "$T/mod" && chown "$NETNS_MODULE_UID" "$T/mod"
LOG=$T/mod/log
module_start timeout 600 python3 "$FAKE" --socket "$sock" --log "$LOG"
check "the stand-in module connects" wait_for 10 grep -q '"type": "welcome"' "$LOG"

as() { _u=$1; shift; setpriv --reuid="$_u" --regid="$_u" --groups=65534 -- "$@"; }
ugb() { _u=$1; _c=$2; shift 2; as "$_u" timeout 90 "$BIN/glassbox" "$_c" --socket "$SOCK" "$@"; }
last_desired() { grep '"type": "Desired"' "$LOG" | tail -1; }
desireds() { grep -c '"type": "Desired"' "$LOG"; }
# The `needs` of box `name` in the last Desired, as JSON; "no box" when absent.
box_needs() {
    last_desired | python3 -c '
import json, sys
m = json.load(sys.stdin)
for p in m["projects"]:
    for b in p["project"]["boxes"]:
        if b["name"] == sys.argv[1]:
            print(json.dumps(b.get("needs", [])))
            sys.exit(0)
print("no box")' "$1"
}

mkdir -p "$T/projects/65534/pair" "$T/projects/65534/other" && chmod 755 "$T/projects"
d=$T/projects/65534/pair
o=$T/projects/65534/other
echo 'web: echo started; exec sleep 600' >"$d/Procfile"
echo 'web: echo started; exec sleep 600' >"$o/Procfile"
printf '%s\n' 'format: 1' 'boxes:' '  solo:' '    listens: [7000]' >"$o/glassbox.yaml"
V1='format: 1
boxes:
  pweb:
    listens: [9000]
  papi:
    listens: [8000]'
printf '%s\n' "$V1" >"$d/glassbox.yaml"
chown -R 65534:65534 "$T/projects/65534"

has "the person sets ask me first" "$(ugb 65534 setting ask-me-first 2>&1)" "ask me first"
check "papi starts wired" ugb 65534 run "$d" --project pair --name papi -d --restart never
check "pweb starts wired" ugb 65534 run "$d" --project pair --name pweb -d --restart never
equals "pweb has no link to papi" "$(box_needs pweb)" "[]"

# --- an agent-role client sends the file with a new needs line and an answer for it --------
V2='format: 1
boxes:
  pweb:
    listens: [9000]
    needs: [papi]
  papi:
    listens: [8000]'
out=$(as 65534 timeout 60 python3 -c '
import json, socket, sys
sock, folder, content = sys.argv[1:4]
s = socket.socket(socket.AF_UNIX); s.settimeout(50); s.connect(sock)
f = s.makefile("rwb")
def call(r):
    f.write(json.dumps(r).encode() + b"\n"); f.flush()
    return json.loads(f.readline())
call({"op": "hello", "version": 1, "role": "agent"})
spec = {"name": "pagent", "project": "pair", "source": folder,
        "command": ["sh", "-c", "exec sleep 600"], "programs": [], "packages": [],
        "port": None, "restart": "never", "libraries": [],
        "limits": {"memory_bytes": 1 << 29, "cpus": None, "pids": 64, "tmp_bytes": 1 << 26},
        "project_file": content,
        "answers": [{"box": "pweb", "line": "needs papi", "always": True}]}
a = call({"op": "run", "request_id": "agent-answers-1", "spec": spec})
print(a["type"], a.get("message", ""))' "$SOCK" "$d" "$V2" 2>&1)
has "an agent-role run with answers is refused (SEC-7)" "$out" "Agents cannot approve"

# --- anything that sends the desired state again ----------------------------------------------
sent=$(desireds)
check "a box of another project starts wired" ugb 65534 run "$o" --project other --name solo -d --restart never
check "the desired state is sent again" wait_for 10 eval "[ \$(desireds) -gt $sent ]"
has "it holds the other project" "$(last_desired)" '"name": "solo"'
equals "pweb still has no link to papi: nobody approved it (§4.4, FAIL-2)" "$(box_needs pweb)" "[]"

module_stop
finish
