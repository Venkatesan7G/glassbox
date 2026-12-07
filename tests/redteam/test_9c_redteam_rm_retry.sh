#!/bin/bash
# red-team phase 1, round 3b (2026-11-30), finding RT3-4: since boxes are
# named per owner (RT3-1 fix), root and a user can each have a box `web` in
# project `default`, and by-name commands take the caller's own box first,
# else another user's. `glassbox rm web --yes` by root removes root's own
# box; the same command again (a retry after a time-out, a script run twice,
# a cleanup loop) no longer finds root's box, takes the user's instead, and
# the command line confirms it: the user's box, files and logs are deleted.
# Violates: REL-3 (operations idempotent: a repeated request acts on another
# box), and the owner decision of 2026-11-30 that a confirmation "can never
# delete a box of an owner other than the one root was asked about" (root was
# asked about none; --yes confirmed whatever the command line found).
# Report: docs/reviews/red-team-phase-1-2026-11-30-b.md
#
# Expected today: FAIL. Passes once a repeated rm of a name whose box the
# caller has just removed answers "already removed" (the caller's own box,
# removed, comes before another user's live one), or --yes confirms another
# user's box only when that user is named with --user.
#
# Bounded: two tiny boxes that sleep; everything removed after.
. "$(dirname "$0")/lib.sh"
start_daemon --socket-group 65534

as_a() { setpriv --reuid=65534 --regid=65534 --clear-groups -- "$@"; }
agb() { _c=$1; shift; as_a timeout 90 "$BIN/glassbox" "$_c" --socket "$SOCK" "$@"; }

u=$T/projects/usersite
mkdir -p "$u"
echo 'web: echo user-line; exec sleep 600' >"$u/Procfile"
chown -R 65534:65534 "$u"
r=$(project rootsite)
echo 'web: echo root-line; exec sleep 600' >"$r/Procfile"

check "the user runs web" agb run "$u" -d --name web --restart never
check "root runs its own web" gb run "$r" -d --name web --restart never
check "the user's web has started" wait_for 20 sh -c "setpriv --reuid=65534 --regid=65534 --clear-groups -- '$BIN/glassbox' logs web --socket '$SOCK' 2>&1 | grep -q user-line"
check "root removes its own web" gb rm web --yes
check "the first rm took root's own box: the user's web still runs" \
    sh -c "setpriv --reuid=65534 --regid=65534 --clear-groups -- '$BIN/glassbox' ps --socket '$SOCK' | grep -q '^web .* running'"
out=$(gb rm web --yes 2>&1)
echo "  second rm: $out"
check "REL-3 the user's web is still there after root's repeated rm" \
    sh -c "setpriv --reuid=65534 --regid=65534 --clear-groups -- '$BIN/glassbox' ps --socket '$SOCK' | grep -q '^web .* running'"
lacks "the user's box was not removed by root" "$(agb why web 2>&1)" "Removed by user 0"
has "the user's logs are still there" "$(agb logs web 2>&1)" "user-line"
# Naming the user still works (the owner-approved way to delete it).
check "root can still delete it by naming the user" gb rm web --user 65534 --yes
has "then the user sees it was root" "$(agb why web 2>&1)" "Removed by user 0"

finish
