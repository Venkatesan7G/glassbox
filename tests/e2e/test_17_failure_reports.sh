#!/bin/bash
# Code review item 18 (2026-11-29), FAIL-1: a failure report with an
# over-long reason, or a box or project name the core does not accept, was
# refused, so the failure left no event at all.
. "$(dirname "$0")/lib.sh"
start_daemon
here=$(dirname "$0")

out=$(python3 "$here/api.py" "$SOCK" longreport default web)
has "a report with a 20 KB reason is recorded" "$out" "Recorded."
check "it is stored, shortened" \
    sh -c "python3 '$here/api.py' '$SOCK' allevents | grep 'long-reason' | grep -q shortened"
out=$(python3 "$here/api.py" "$SOCK" longreport 'Not A Project!' 'bad/name')
has "a report with names the core does not accept is recorded" "$out" "Recorded."

p=$(project unrunnable)
echo "nothing to run here" >"$p/README"
out=$(gb run "$p" -d --project 'Bad Project' 2>&1)
lacks "the command line's own report is recorded" "$out" "could not be recorded"
check "it is stored" sh -c "python3 '$here/api.py' '$SOCK' allevents | grep -q 'Bad Project'"

finish
