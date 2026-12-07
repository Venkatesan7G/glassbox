#!/bin/bash
# Code review items 10 and 5 (2026-11-29): one user could take all 4096 box
# user ids, and put boxes into any number of projects, each with a history
# limit of its own. A user other than root now has at most 64 boxes in at
# most 8 projects. Bounded: 65 short runs of `true`, all removed.
. "$(dirname "$0")/lib.sh"
start_daemon --socket-group 65534

as_user() { setpriv --reuid=65534 --regid=65534 --clear-groups -- "$@"; }
ugb() { _c=$1; shift; as_user timeout 90 "$BIN/glassbox" "$_c" --socket "$SOCK" "$@"; }
p=$T/projects/many
mkdir -p "$p"
echo 'web: true' >"$p/Procfile"
chown -R 65534:65534 "$p"

ok=0
for n in $(seq 8); do
    ugb run "$p" -d --name "b$n" --project "p$n" --restart never >/dev/null 2>&1 && ok=$((ok + 1))
done
equals "a user's boxes in 8 projects start" "$ok" 8
out=$(ugb run "$p" -d --name b9 --project p9 --restart never 2>&1)
has "a ninth project is refused" "$out" "already in 8 projects"
ok=0
for n in $(seq 9 64); do
    ugb run "$p" -d --name "b$n" --project p1 --restart never >/dev/null 2>&1 && ok=$((ok + 1))
done
equals "up to 64 boxes start" "$ok" 56
out=$(ugb run "$p" -d --name b65 --project p1 --restart never 2>&1)
has "a 65th box is refused" "$out" "already have 64 boxes"
check "an existing box can still be started again" \
    ugb run "$p" -d --name b1 --project p1 --restart never
check "root is not limited by a user's boxes" gb run "$p" -d --name rootbox --restart never

finish
