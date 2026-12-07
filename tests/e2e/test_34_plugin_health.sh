#!/bin/bash
# Phase 2, slice 2 (phase-2-design.md §1.4, §9.2 "Module removal") [PLG-4,
# PLG-5, REL-1, SEC-8, FAIL-2, FAIL-3, L5]: the network module's health, core
# side. T10 with the stand-in module:
#  - not connected 15 s after the core started, the socket closing, silence
#    (SIGSTOP), and pings no longer answered while other messages still come:
#    each is one plugin.down, in glassbox's own history and in the history of
#    each owner with a wired box, never in another owner's; shown by ps while
#    it lasts;
#  - once per outage: no second plugin.down while the same outage lasts;
#  - reconnecting is plugin.up with the outage's length;
#  - the module stopping and coming back restarts no box (PLG-5, REL-1): the
#    boxes' first processes are the same ones throughout;
#  - while it is down a box that needs the network does not start (SEC-8);
#  - the module's events and problems about a whole project reach that
#    project's owner only; problems about the machine root only (H7, L5).
# Rules staying in the kernel is the module's (test_40). The stand-in module
# is tests/e2e/fake_netmod.py.
. "$(dirname "$0")/netns_env.sh"
netns_env_enter "$@"
. "$(dirname "$0")/lib.sh"

FAKE=$(cd "$(dirname "$0")" && pwd)/fake_netmod.py
start_daemon $(netns_core_options) --socket-group 65534 --stop-grace-ms 1000
sock=$NETNS_PLUGIN_DIR/network/network.sock
mkdir -p "$T/mod" && chown "$NETNS_MODULE_UID" "$T/mod"
LOG=$T/mod/log
MODE=$T/mod/mode
start_module() {
    rm -f "$LOG"
    module_start python3 "$FAKE" --socket "$sock" --log "$LOG" --mode-file "$MODE" \
        2>>"$T/module.err"
}
as() { _u=$1; shift; setpriv --reuid="$_u" --regid="$_u" --groups=65534 -- "$@"; }
ugb() { _u=$1; _c=$2; shift 2; as "$_u" timeout 90 "$BIN/glassbox" "$_c" --socket "$SOCK" "$@"; }
seen_by() { # kind|reason lines user $1 may see
    if [ "$1" = 0 ]; then
        timeout 60 python3 "$(dirname "$0")/api.py" "$SOCK" allevents 2>&1
    else
        as "$1" timeout 60 python3 "$(dirname "$0")/api.py" "$SOCK" allevents 2>&1
    fi
}
count() { seen_by "$1" | grep -c "^$2|"; }
count_is() { [ "$(count "$1" "$2")" = "$3" ]; }
# ps's warnings only (standard error), not the table.
ps_warnings() { gb ps 2>&1 >/dev/null; }

mkdir -p "$T/projects/65534/shop"
shop=$T/projects/65534/shop
cat >"$shop/glassbox.yaml" <<'EOF'
format: 1
boxes:
  web:
    needs: [api]
  api: {}
  worker:
    needs: [api]
EOF
echo 'web: echo started; exec sleep 600' >"$shop/Procfile"
chown -R 65534:65534 "$T/projects/65534"
chmod 755 "$T/projects" "$T/projects/65534"
run_box() { ugb 65534 run "$shop" --project shop --name "$1" -d --restart never; }

# --- not connected since the core started ------------------------------------------
check "no module 15 s after the core started is plugin.down in glassbox's history" \
    wait_for 25 count_is 0 plugin.down 1
has "which says it has not connected since glassbox started" \
    "$(seen_by 0 | grep '^plugin.down|')" "since glassbox started"
has "ps shows that the network module is not connected" "$(ps_warnings)" "network module"
start_module
check "the stand-in module connects" wait_for 10 grep -q '"type": "welcome"' "$LOG"
check "connecting after that is plugin.up" wait_for 10 count_is 0 plugin.up 1
has "with how long it was down" "$(seen_by 0 | grep '^plugin.up|')" "after"
lacks "ps no longer says the module is not connected" "$(ps_warnings)" "network module"

# --- wired boxes of user 65534 ------------------------------------------------------
check "api starts wired" run_box api
check "web starts wired" run_box web
web_started() { ugb 65534 logs web 2>&1 | grep -qF started; }
check "web runs" wait_for 20 web_started
api_init=$(box_init api)
web_init=$(box_init web)
check "the boxes' first processes are found" test -n "$api_init" -a -n "$web_init"

# --- the connection closes ------------------------------------------------------------
module_stop
check "the module's connection closing is plugin.down in glassbox's history" \
    wait_for 10 count_is 0 plugin.down 3
check "and in the history of the owner of the wired boxes" \
    wait_for 10 count_is 65534 plugin.down 1
equals "never in the history of an owner without a wired box (L5)" "$(count 65533 plugin.down)" 0
has "ps says the network module is not connected" "$(ps_warnings)" "network module"
has "ps says it to the owner too" "$(ugb 65534 ps 2>&1 >/dev/null)" "network module"
has "the event says running boxes keep their connections" \
    "$(seen_by 65534 | grep '^plugin.down|')" "Running boxes keep"
out=$(run_box worker 2>&1)
equals "while it is down a box that needs the network does not start (SEC-8)" \
    "$(state worker)" failed
has "and says it is the network module" "$out" "network module"
equals "no process of worker runs" "$(box_init worker)" ""
sleep 20
equals "once per outage: still one plugin.down for this outage, 20 s later" \
    "$(count 65534 plugin.down)" 1
equals "api still runs, the same process (PLG-5, REL-1)" "$(box_init api)" "$api_init"
equals "web still runs, the same process (PLG-5, REL-1)" "$(box_init web)" "$web_init"
equals "web's state is still running" "$(state web)" running

start_module
check "the module connects again" wait_for 10 grep -q '"type": "welcome"' "$LOG"
check "it gets the whole desired state again" wait_for 10 grep -q '"type": "Desired"' "$LOG"
check "reconnecting is plugin.up in the owner's history" wait_for 10 count_is 65534 plugin.up 1
has "with the outage's length" "$(seen_by 65534 | grep '^plugin.up|')" "after"
equals "plugin.up is not in another owner's history" "$(count 65533 plugin.up)" 0
lacks "ps no longer says the module is not connected" "$(ps_warnings)" "network module"
equals "api is the same process after the module came back" "$(box_init api)" "$api_init"
equals "web is the same process after the module came back" "$(box_init web)" "$web_init"

# --- silence: the module is stopped (SIGSTOP) -----------------------------------------------
kill -STOP "$NETNS_MODULE_PID"
check "a module that is silent for 15 s is plugin.down" wait_for 30 count_is 65534 plugin.down 2
has "which says it stopped answering" "$(seen_by 65534 | grep '^plugin.down|' | tail -1)" \
    "stopped answering"
equals "web is the same process while the module is stopped" "$(box_init web)" "$web_init"
kill -CONT "$NETNS_MODULE_PID"
module_stop
start_module
check "a new module connects" wait_for 10 grep -q '"type": "welcome"' "$LOG"
check "and that is plugin.up" wait_for 10 count_is 65534 plugin.up 2

# --- pings no longer answered, other messages still sent -------------------------------------
echo nopong >"$MODE"
check "a module that sends messages but answers no ping for 15 s is plugin.down" \
    wait_for 35 count_is 65534 plugin.down 3
echo ok >"$MODE"
module_stop
start_module
check "a new module connects after that" wait_for 10 grep -q '"type": "welcome"' "$LOG"
check "and that is plugin.up" wait_for 10 count_is 65534 plugin.up 3
equals "api is still the process it was before the three outages" "$(box_init api)" "$api_init"
equals "web is still the process it was before the three outages" "$(box_init web)" "$web_init"

# --- about a whole project: its owner only (H7, L5; owner decision 2026-12-02) ----------------
# One request as user $1 after hello; prints the answer.
ask() {
    _py='import json, socket, sys
s = socket.socket(socket.AF_UNIX); s.settimeout(60); s.connect(sys.argv[1])
f = s.makefile("rwb")
for r in ({"op": "hello", "version": 1, "role": "human"}, json.loads(sys.argv[2])):
    f.write(json.dumps(r).encode() + b"\n"); f.flush(); a = f.readline()
print(a.decode().strip())'
    if [ "$1" = 0 ]; then
        timeout 60 python3 -c "$_py" "$SOCK" "$2"
    else
        as "$1" timeout 60 python3 -c "$_py" "$SOCK" "$2"
    fi
}
problems_of() { ask "$1" '{"op":"status"}'; }
event_projects() { # the project of each event user $1 may see about the project
    ask "$1" '{"op":"events","target":null,"limit":1000}' | python3 -c '
import json, sys
for e in json.load(sys.stdin)["events"]:
    if "project-event-test" in e["reason"]:
        print(e["project"])'
}
owner_sees_event() { seen_by 65534 | grep -q project-event-test; }
owner_has_problem() { problems_of 65534 | grep -q project-problem-test; }
echo projectproblem >"$MODE"
check "the module's event about the project, no box, reaches the project's owner" \
    wait_for 30 owner_sees_event
equals "stored in the owner's history of that project, named" "$(event_projects 65534)" shop
has "root sees it too" "$(seen_by 0)" project-event-test
check "another owner's events can be read" seen_by 65533
lacks "another owner does not see it (L5)" "$(seen_by 65533)" project-event-test
check "the module's problem about the project is in its owner's status" \
    wait_for 20 owner_has_problem
has "another owner's status can be read" "$(problems_of 65533)" '"type":"status"'
lacks "but the problem is not in another owner's status (L5)" "$(problems_of 65533)" \
    project-problem-test
lacks "nor in root's: only its own owner's (L5)" "$(problems_of 0)" project-problem-test
has "a problem about the machine is root's" "$(problems_of 0)" machine-problem-test
lacks "and not the project's owner's" "$(problems_of 65534)" machine-problem-test
lacks "nor another owner's" "$(problems_of 65533)" machine-problem-test
echo ok >"$MODE"
module_stop

finish
