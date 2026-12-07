#!/bin/bash
# red-team phase 1 (2026-11-29), finding RT1-6: the core serves at most 64
# connections in total (daemon.rs MAX_CONNECTIONS) with no share per user,
# and a `logs --follow` connection stays open for as long as the box runs.
# Any user allowed on the socket (here: the socket group, as an agent) can
# hold all 64 and lock root out: root cannot list, stop or remove boxes, so
# the human cannot stop an agent's box (SEC-7: agents may not stop or remove
# boxes, which only means something if the human still can; FAIL-1/USE-3:
# the human gets only "The service is busy").
# Report: docs/reviews/red-team-phase-1-2026-11-29.md
#
# Expected today: FAIL. Passes once root (or each user) keeps a share of
# connections, or idle/follow connections of one user are limited.
# Bounded: 70 client processes, killed at the end and by the exit trap.
. "$(dirname "$0")/lib.sh"
start_daemon --socket-group 65534

followers=
stop_followers() { [ -n "$followers" ] && kill $followers 2>/dev/null; followers=; }
trap 'stop_followers; cleanup' EXIT

as_user() { setpriv --reuid=65534 --regid=65534 --clear-groups -- "$@"; }
p=$T/projects/agentapp
mkdir -p "$p"
echo 'web: while :; do echo tick; sleep 1; done' >"$p/Procfile"
chown -R 65534:65534 "$p"
check "an agent starts its own box" \
    as_user timeout 60 "$BIN/glassbox" run "$p" -d --name agentbox --socket "$SOCK" --agent

for _ in $(seq 70); do
    as_user "$BIN/glassbox" logs agentbox --follow --socket "$SOCK" --agent >/dev/null 2>&1 &
    followers="$followers $!"
done
sleep 3
out=$(gb ps 2>&1)
lacks "root can still list boxes while an agent follows its logs" "$out" "busy"
# builder-core additions: the agent is told why, and the refusals do not
# each become an event (they could flood the history).
out=$(as_user "$BIN/glassbox" ps --socket "$SOCK" --agent 2>&1)
has "the agent is told it holds too many connections" "$out" "connections open"
refused=$(python3 "$(dirname "$0")/api.py" "$SOCK" allevents | grep -c "Refused a connection of user 65534")
check "refusals of one user are one event, the rest counted" [ "$refused" -eq 1 ]
# Root reaches the user's box only with --user (owner decision 2026-11-30).
out=$(gb stop agentbox --user 65534 2>&1)
lacks "root can still stop the agent's box" "$out" "busy"
has "and it is stopped" "$out" "is stopped"
stop_followers

finish
