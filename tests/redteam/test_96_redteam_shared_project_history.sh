#!/bin/bash
# red-team phase 1, round 2 (2026-11-29), finding RT2-1: a project's history
# (log lines and events, DESIGN §7.2 "one DB file per project per day; size
# cap per project") is keyed by the project *name* only, and every user's
# boxes go into the project `default` unless --project is given. Any socket
# user can therefore put a box into another user's project (by default, or by
# naming it) and log until that project reaches its size limit, which deletes
# the oldest history of the project: root's log lines and events. Code review
# 5 / 10 (Decisions 2026-11-29 "Limits per user") closed the report path and
# the "one limit per project name" path, not this one.
# Violates: DESIGN §4.2 / §6.2 (another user's data), FAIL-1 / TRN-1 (the
# events are the audit history and an unprivileged user erases them), REL-4.
# Report: docs/reviews/red-team-phase-1-2026-11-29-b.md
#
# Bounded: a 1 MB project limit, a user box that writes about 200000 short
# lines for at most 60 s inside its own cgroup; everything removed after.
. "$(dirname "$0")/lib.sh"
start_daemon --socket-group 65534 --project-cap-mb 1

as_user() { setpriv --reuid=65534 --regid=65534 --clear-groups -- "$@"; }
ugb() { _c=$1; shift; as_user timeout 90 "$BIN/glassbox" "$_c" --socket "$SOCK" "$@"; }

r=$(project rootapp)
cat >"$r/Procfile" <<'EOF'
web: i=0; while [ $i -lt 300 ]; do i=$((i+1)); echo "root-audit-line-$i"; done; while :; do sleep 1; done
EOF
check "root starts a box in the project default" \
    gb run "$r" -d --name rootapp --restart never
check "root's lines are stored" wait_for 20 logs_have rootapp "root-audit-line-300"
check "root's box has its start event" why_has rootapp "[box.started]"

u=$T/projects/flood
mkdir -p "$u"
cat >"$u/main.py" <<'EOF'
import sys, time
for i in range(200000):
    print("flood line %07d xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx" % i)
    if i % 2000 == 0:
        sys.stdout.flush()
        time.sleep(0.005)
sys.stdout.flush()
time.sleep(600)
EOF
chown -R 65534:65534 "$u"
# The user does not name a project: their box goes into `default`, like root's.
ugb run "$u" -d --name flood --restart never -- python3 main.py >/dev/null 2>&1
# Retention runs every 10 s; give it two rounds after the flood is stored.
sleep 30

out=$(gb logs rootapp 2>&1)
check "another user's flood leaves root's first log line" \
    sh -c "printf '%s\n' \"\$1\" | grep -qE 'root-audit-line-1\$'" sh "$out"
has "another user's flood leaves root's last log line" "$out" "root-audit-line-300"
check "another user's flood leaves root's start event" why_has rootapp "[box.started]"
echo "  root's box now has $(printf '%s\n' "$out" | grep -c root-audit-line) of its 300 lines"
lacks "root's box is not told its history was removed by someone else's box" \
    "$(gb why rootapp 2>&1)" "reached its history limit"

ugb rm flood >/dev/null 2>&1

# The same with events alone, and past the per-user budget of 20 recorded
# failures a minute (Decisions 2026-11-29 "Limits per user"): a refused source
# is recorded as an event in the project the request names, without budget.
for i in $(seq 150); do
    ugb run /etc -d --name "probe$((i % 5))" --project default -- true >/dev/null 2>&1
done
sleep 3
count=$(python3 - "$T/data" <<'EOF'
import glob, sqlite3, sys
n = 0
# Every history of every user (kept per user since RT2-1; refusals before a
# box exists are kept in the user's _clients since RT3-3), and the old layout.
for f in glob.glob(sys.argv[1] + "/projects/*/*/*.db") + glob.glob(sys.argv[1] + "/projects/*/*.db"):
    c = sqlite3.connect("file:%s?mode=ro" % f, uri=True)
    n += c.execute("SELECT COUNT(*) FROM events WHERE reason LIKE '%belongs to the system%'").fetchone()[0]
print(n)
EOF
)
echo "  150 refused runs by the user stored $count events (all histories)"
check "FAIL-1 the user's refused runs are recorded" [ "${count:-0}" -ge 1 ]
check "a user's refused runs are held to the per-user budget of recorded failures" \
    [ "${count:-999}" -le 21 ]
finish
