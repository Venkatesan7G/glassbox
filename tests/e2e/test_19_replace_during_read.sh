#!/bin/bash
# Second review of phase 1, FAIL item 1 (code review 8, coordinator CR-B;
# DESIGN §4.2, §6.2): a user reading the history of their box with a slow
# reader still received root's output when root replaced the box meanwhile.
# The history is read in pages, each written before the next is read, and the
# replaced box kept its id, so later pages held the new owner's lines. Plain
# `logs` and the catch-up of `logs --follow` were both affected.
# Since 2026-11-30 root cannot replace another user's box (owner decision);
# since RT3-1 root's run of that name is root's own box beside the user's.
# The way left to the same end: root runs its own box of that name, deletes
# the user's box (confirmed, naming the user) and starts its own again while
# the user's slow read is going on.
# The new box has an id of its own; nothing of root's is ever stored under
# the old id, so the reader must still never receive root's output.
. "$(dirname "$0")/lib.sh"
start_daemon --socket-group 65534 --stop-grace-ms 1000

as_user() { setpriv --reuid=65534 --regid=65534 --clear-groups -- "$@"; }
readers=
trap 'for p in $readers; do kill "$p" 2>/dev/null; done; cleanup' EXIT

user_project() {
    p=$T/projects/user-$1
    mkdir -p "$p"
    # Enough stored lines that the read is still going when root acts: the
    # reader pauses, the socket fills, the core waits to write a page.
    echo 'web: i=0; while [ $i -lt 40000 ]; do echo user-line-$i; i=$((i+1)); done; echo user-done; exec sleep 1000' >"$p/Procfile"
    chown -R 65534:65534 "$p"
    echo "$p"
}

r=$(project rootsite)
echo 'web: while :; do echo root-secret-line; sleep 0.01; done' >"$r/Procfile"

# $1: plain | follow
round() {
    mode=$1
    extra=
    [ "$mode" = follow ] && extra=--follow
    p=$(user_project "$mode")
    check "$mode: the user starts site" \
        as_user timeout 60 "$BIN/glassbox" run "$p" -d --name site --socket "$SOCK"
    check "$mode: the user's box has written its lines" wait_for 60 sh -c "timeout 20 '$BIN/glassbox' logs site --user 65534 --search user-done --socket '$SOCK' | grep -q user-done"
    sleep 1
    # A slow reader: nothing is taken from the socket for 10 s.
    (as_user timeout 120 "$BIN/glassbox" logs site $extra --socket "$SOCK" 2>&1 |
        { sleep 10; cat; } >"$T/$mode.out") &
    reader=$!
    readers="$readers $reader"
    sleep 1
    # RT3-1: root's run of that name is root's own box, a separate box with
    # an id of its own; the user's box is not touched by it.
    check "$mode: root's run of that name makes root's own box" gb run "$r" -d --name site
    check "$mode: the user's box still runs beside it" sh -c "setpriv --reuid=65534 --regid=65534 --clear-groups -- '$BIN/glassbox' ps --socket '$SOCK' | grep -q '^site .* running '"
    check "$mode: root deletes the user's box while the user reads (confirmed)" gb rm site --user 65534 --yes
    check "$mode: root starts its own box of that name again" gb run "$r" -d --name site
    check "$mode: root's box writes" wait_for 20 sh -c "timeout 20 '$BIN/glassbox' logs site --tail 5 --socket '$SOCK' | grep -q root-secret-line"
    # Wait for the reader: plain logs ends by itself; a follower ends once
    # its box (the user's, now removed) has ended.
    if wait_for 90 sh -c "! kill -0 $reader 2>/dev/null"; then
        pass "$mode: the user's reader ended by itself"
    else
        fail "$mode: the user's reader ended by itself"
        kill "$reader" 2>/dev/null
    fi
    wait "$reader" 2>/dev/null
    out=$(cat "$T/$mode.out")
    seen=$(grep -c user-line <"$T/$mode.out")
    secret=$(grep -c root-secret-line <"$T/$mode.out")
    echo "  ($mode: the user received $seen of their own lines and $secret of root's)"
    if [ "$seen" -gt 1000 ]; then
        pass "$mode: the user read much of their own history"
    else
        fail "$mode: the user read much of their own history" "$(tail -5 "$T/$mode.out")"
    fi
    lacks "$mode: the user never receives root's output" "$out" "root-secret-line"
    # The user still finds their own box, removed, with what happened to it;
    # nothing of root's box.
    why=$(as_user "$BIN/glassbox" why site --socket "$SOCK" 2>&1)
    has "$mode: the user's box says root deleted it" "$why" "Removed by user 0, who confirmed"
    lacks "$mode: the user's view holds nothing of root's project" "$why" "rootsite"
    lacks "$mode: nor of root's output" "$why" "root-secret-line"
    # The new box has a history of its own.
    lacks "$mode: root's new box does not carry the user's lines" "$(gb logs site 2>&1)" "user-line"
    gb rm site >/dev/null 2>&1
}

round plain
round follow

# After root removed its own box too: the user's record is still theirs and
# still holds nothing of root's.
why=$(as_user "$BIN/glassbox" why site --socket "$SOCK" 2>&1)
has "after root removed its box too, the user still sees their own" "$why" "Removed by user 0, who confirmed"
lacks "and nothing of root's" "$why" "rootsite"

finish
