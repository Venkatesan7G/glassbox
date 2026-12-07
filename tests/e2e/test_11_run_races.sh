#!/bin/bash
# Code review items 3 and 4 (2026-11-29), authorization and cross-user denial
# of service in `run`:
#  3. A `run` that waits while another user's box of the same name is being
#     removed must not take over the removed box's identity (its events and
#     run records), and `stop`/`rm` decide on ownership under the box's lock.
#  4. One user's slow start or stop must not hold up other users' runs.
# The waits are made long and certain with apps that ignore SIGTERM, so the
# core uses the whole stop grace period.
. "$(dirname "$0")/lib.sh"
start_daemon --socket-group 65534 --stop-grace-ms 6000

as_user() { setpriv --reuid=65534 --regid=65534 --clear-groups -- "$@"; }
ugb() { _c=$1; shift; as_user timeout 90 "$BIN/glassbox" "$_c" --socket "$SOCK" "$@"; }

# --- item 3 -------------------------------------------------------------
p=$(project rootweb)
echo "web: trap '' TERM; echo root-marker; while :; do sleep 1; done" >"$p/Procfile"
check "root starts web" gb run "$p" -d --name web --restart never
check "it runs" wait_for 20 logs_have web root-marker
gb rm web >"$T/rm.out" 2>&1 &
remover=$!
sleep 1
u=$T/projects/userweb
mkdir -p "$u"
echo "web: echo user-box; sleep 600" >"$u/Procfile"
chown -R 65534:65534 "$u"
out=$(ugb run "$u" -d --name web --restart never 2>&1)
wait $remover
has "root's removal finished" "$(cat "$T/rm.out")" "removed"
has "the other user's run then starts its own box" "$out" "started"
why=$(ugb why web 2>&1)
lacks "the user does not get root's box history (removal)" "$why" "Removed by user 0"
lacks "the user does not get root's box history (output)" "$why" "root-marker"
ugb rm web >/dev/null 2>&1

# A stop or removal decides on the box as it is when it is carried out. Root
# can no longer replace another user's box (owner decision 2026-11-30), so
# the name changes hands only by root deleting the user's box (confirmed) and
# starting its own: a `rm` of the user waiting meanwhile must not remove
# root's new box.
p=$(project usersite)
echo "web: trap '' TERM; while :; do sleep 1; done" >"$p/Procfile"
chown -R 65534:65534 "$p"
check "the user starts site" ugb run "$p" -d --name site --restart never
gb rm site --user 65534 --yes >"$T/rootrm.out" 2>&1 &
remover=$!
sleep 1
ugb rm site >"$T/userrm.out" 2>&1 &
user_rm=$!
wait $remover
has "root deleted the user's box" "$(cat "$T/rootrm.out")" "removed"
r=$(project rootsite)
echo "web: echo root-site; sleep 600" >"$r/Procfile"
check "root starts its own box of that name" gb run "$r" -d --name site --restart never
wait $user_rm
has "the user's waiting rm found their box already removed" "$(cat "$T/userrm.out")" "removed"
check "root's box is not removed by the user's waiting rm" wait_for 10 state_is site running
gb rm site >/dev/null 2>&1

# --- item 4 -------------------------------------------------------------
p=$(project slow)
echo "web: trap '' TERM; while :; do sleep 1; done" >"$p/Procfile"
check "root starts a box that is slow to stop" gb run "$p" -d --name slow --restart never
gb run "$p" -d --name slow --restart never >/dev/null 2>&1 &
again=$!
sleep 1
o=$T/projects/other
mkdir -p "$o"
echo "web: echo other; sleep 600" >"$o/Procfile"
chown -R 65534:65534 "$o"
began=$SECONDS
check "another user's unrelated run" ugb run "$o" -d --name other --restart never
took=$((SECONDS - began))
echo "  the unrelated run took ${took} s while the slow box stopped (grace 6 s)"
check "it is not held up by the slow box" [ "$took" -le 3 ]
wait $again

finish
