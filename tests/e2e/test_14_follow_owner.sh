#!/bin/bash
# Code review item 8 (2026-11-29): a user following the logs of their box
# kept receiving output after root replaced that box (the box then kept its
# id), so the user saw root's output. Access was checked again only when the
# stream was idle, and root's box writes all the time. Since 2026-11-30 root
# cannot replace another user's box at all (owner decision); since RT3-1 its
# run of that name is its own box beside the user's, with an id of its own,
# and it can delete the user's box after confirming (--user names it). The
# follower must still never see root's output. The paged
# history read is covered by test_19.
. "$(dirname "$0")/lib.sh"
start_daemon --socket-group 65534 --stop-grace-ms 1000

as_user() { setpriv --reuid=65534 --regid=65534 --clear-groups -- "$@"; }
follower=
stop_follower() { [ -n "$follower" ] && kill "$follower" 2>/dev/null; follower=; }
trap 'stop_follower; cleanup' EXIT

p=$T/projects/usersite
mkdir -p "$p"
echo 'web: while :; do echo user-line; sleep 0.05; done' >"$p/Procfile"
chown -R 65534:65534 "$p"
check "the user starts site" \
    as_user timeout 60 "$BIN/glassbox" run "$p" -d --name site --socket "$SOCK"
check "it writes" wait_for 20 sh -c "'$BIN/glassbox' logs site --user 65534 --socket '$SOCK' 2>&1 | grep -q user-line"
as_user "$BIN/glassbox" logs site --follow --socket "$SOCK" >"$T/follow.out" 2>&1 &
follower=$!
sleep 1
r=$(project rootsite)
echo 'web: while :; do echo root-secret-line; sleep 0.02; done' >"$r/Procfile"
# RT3-1: root's run of that name is root's own box, a separate box with an
# id of its own, running beside the user's; the follower must not see it.
check "root's run of that name makes root's own box" gb run "$r" -d --name site
check "root's box writes" wait_for 20 logs_have site root-secret-line
check "the user's box still runs beside it" sh -c "setpriv --reuid=65534 --regid=65534 --clear-groups -- '$BIN/glassbox' ps --socket '$SOCK' | grep -q '^site .* running '"
sleep 1
check "root deletes the user's box, confirmed" gb rm site --user 65534 --yes
check "root starts its own box of that name again" gb run "$r" -d --name site
check "root's box writes again" wait_for 20 logs_have site root-secret-line
sleep 2
stop_follower
has "the user saw their own output" "$(cat "$T/follow.out")" "user-line"
lacks "the user never sees root's output" "$(cat "$T/follow.out")" "root-secret-line"

finish
