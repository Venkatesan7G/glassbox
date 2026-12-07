#!/bin/bash
# Code review item 5 (2026-11-29): any socket user (an agent included) could
# send failure reports for any project, without limit. Flooding a project
# made its size limit delete the history of the boxes in it, and each new
# project name got a limit of its own (FAIL-4, authorization).
# Reports of clients are now kept apart from box projects and glassbox's own
# history, and one user gets a limited number recorded one by one per minute;
# the rest are counted.
. "$(dirname "$0")/lib.sh"
start_daemon --socket-group 65534
here=$(dirname "$0")

as_user() { setpriv --reuid=65534 --regid=65534 --clear-groups -- "$@"; }
out=$(as_user python3 "$here/api.py" "$SOCK" report victim 100 2>&1)
echo "  $out"
check "the reports are answered" sh -c "echo '$out' | grep -q recorded="
recorded=$(echo "$out" | sed -n 's/^recorded=\([0-9]*\).*/\1/p')
check "only a limited number are recorded one by one" [ "${recorded:-100}" -le 20 ]
has "the user is told the rest were counted" "$out" "counted"
# History is kept per user (RT2-1): neither the user's nor anyone's project
# called victim may exist.
refute "a report creates no history in the project it names" \
    sh -c 'ls -d "$1"/data/projects/*/victim' sh "$T"
check "the reports are in the user's own history" test -d "$T/data/projects/65534/_clients"
stored=$(python3 "$here/api.py" "$SOCK" allevents | grep -c "flood ")
check "the stored reports match those recorded" [ "$stored" -eq "${recorded:-x}" ]
check "the user's flood is itself one event" \
    sh -c "python3 '$here/api.py' '$SOCK' allevents | grep -q 'more than 20'"

finish
