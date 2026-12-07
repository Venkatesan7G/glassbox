#!/bin/bash
# RT2-1 beyond test_96 (DESIGN §7.2 with §6.2, FAIL-1, Decisions "Limits per
# user"): every event path a user other than root can trigger goes into that
# user's own history and is held to their budget:
#   - an agent's refused stop/remove (was: glassbox's own history, no budget);
#   - refused connections (was: glassbox's own history);
#   - refused runs naming another user's project (test_96 covers `default`);
#   - client reports (_clients is per user: one user's reports never push
#     out another's).
. "$(dirname "$0")/lib.sh"
start_daemon --socket-group 65534

as_user() { setpriv --reuid=65534 --regid=65534 --clear-groups -- "$@"; }
ugb() { _c=$1; shift; as_user timeout 90 "$BIN/glassbox" "$_c" --socket "$SOCK" "$@"; }
# Events stored in the given owner's history whose text matches.
stored() { # owner, pattern, [project]
    python3 - "$T/data/projects/$1" "$2" "${3:-*}" <<'EOF'
import glob, sqlite3, sys
n = 0
for f in glob.glob(sys.argv[1] + "/" + sys.argv[3] + "/*.db"):
    c = sqlite3.connect("file:%s?mode=ro" % f, uri=True)
    n += c.execute("SELECT COUNT(*) FROM events WHERE reason LIKE ?", ("%" + sys.argv[2] + "%",)).fetchone()[0]
print(n)
EOF
}

r=$(project rootapp)
echo 'print("root here", flush=True); import time; time.sleep(600)' >"$r/main.py"
check "root starts a box in its project shop" \
    gb run "$r" -d --name rootapp --project shop --restart never -- python3 main.py
check "it runs" wait_for 20 logs_have rootapp "root here"

# An agent's refused stops, 60 of them.
for i in $(seq 60); do
    ugb stop "nothing$i" --agent >/dev/null 2>&1
done
sleep 2
equals "an agent's refusals are not in glassbox's own history" "$(stored 0 'An agent (user 65534)')" 0
n=$(stored 65534 'An agent (user 65534)')
echo "  60 refused agent stops stored $n events in the agent's own history"
check "they are held to the agent's budget" sh -c '[ "$1" -ge 1 ] && [ "$1" -le 20 ]' sh "$n"
has "root still sees them" "$(python3 "$(dirname "$0")/api.py" "$SOCK" allevents)" "an agent (user 65534)"

# Refused runs naming root's project.
for i in $(seq 40); do
    ugb run /etc -d --name "probe$((i % 5))" --project shop -- true >/dev/null 2>&1
done
sleep 2
equals "a user's refused runs naming root's project store nothing in root's history" \
    "$(stored 0 'belongs to the system')" 0
n=$(stored 65534 'belongs to the system')
check "and at most the budget in their own" [ "$n" -le 20 ]

# Client reports go to the user's own _clients.
python3 "$(dirname "$0")/api.py" "$SOCK" report shop 5 >/dev/null 2>&1
as_user python3 "$(dirname "$0")/api.py" "$SOCK" report shop 5 >/dev/null 2>&1
check "the user's reports are in their own history" test -d "$T/data/projects/65534/_clients"
check "root's are in root's" test -d "$T/data/projects/0/_clients"

# Nothing of the user reached root's project.
equals "root's project shop holds no event of the user" "$(stored 0 '65534' shop)" 0
has "root's box keeps its start event" "$(gb why rootapp)" "[box.started]"

finish
