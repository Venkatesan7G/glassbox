#!/bin/bash
# red-team phase 1 (2026-11-29), finding RT1-4: a box's /var/cache/app
# (base/cache, BoxDirs::prepare keeps it) survives a "fresh copy" and even a
# change of owner. When root replaces another user's box of the same name
# with its own project, root's new box starts with whatever the other user's
# box left there. glassbox itself points GOCACHE and GOPATH there, and Go
# trusts its build cache, so planted cache entries become code in the next
# box. The event shown says the opposite: "Files the earlier box had saved
# inside itself were discarded."
# Violates SEC-1 (a new box sees only its closure, /etc and *private* temp
# space) and USE-3/TRN-1 honesty of that event.
# Report: docs/reviews/red-team-phase-1-2026-11-29.md
#
# Expected today: FAIL. Passes once a box whose owner (or project folder)
# changes starts with an empty cache, or the cache is never shared that way.
. "$(dirname "$0")/lib.sh"
start_daemon --socket-group 65534

as_user() { setpriv --reuid=65534 --regid=65534 --clear-groups -- "$@"; }
gb_user() { _c=$1; shift; as_user timeout 90 "$BIN/glassbox" "$_c" --socket "$SOCK" "$@"; }

# Another user's box writes into its cache.
a=$T/projects/alice
mkdir -p "$a"
echo 'web: echo "alice box cache: $(cat /var/cache/app/marker 2>/dev/null || echo empty)"; echo planted-by-alice > /var/cache/app/marker; echo alice done' >"$a/Procfile"
chown -R 65534:65534 "$a"
check "another user runs a box" gb_user run "$a" -d --name shared --restart never
check "it wrote its cache" wait_for 20 sh -c "'$BIN/glassbox' logs shared --user 65534 --socket '$SOCK' | grep -q 'alice done'"

# Round 3 (2026-11-30): the same user's next run is a fresh copy, which also
# empties the cache (Decisions 2026-11-29, RT1-4); with owners fixed per box
# this is the way left for a box to start with what an earlier box left.
done_twice() { [ "$("$BIN/glassbox" logs shared --user 65534 --socket "$SOCK" 2>/dev/null | grep -c 'alice done')" -ge 2 ]; }
check "the user runs the box again (a fresh copy)" gb_user run "$a" -d --name shared --restart never
check "the second run ran" wait_for 20 done_twice
lacks "SEC-1 a fresh copy starts with an empty cache" \
    "$("$BIN/glassbox" logs shared --user 65534 --socket "$SOCK" 2>&1 | grep "alice box cache:")" "planted-by-alice"
# Round 4: the check above passes on empty output too; both runs must have
# reported their cache (root reaches the user's box only with --user).
equals "both runs reported an empty cache" \
    "$("$BIN/glassbox" logs shared --user 65534 --socket "$SOCK" 2>&1 | grep -c 'alice box cache: empty')" 2

# Root takes the name with its own, unrelated project. Since 2026-11-30 root
# cannot replace another user's box (owner decision; test_23 tests that); it
# deletes it, confirmed, and starts its own.
r=$(project rootapp)
echo 'web: echo "root box cache: $(cat /var/cache/app/marker 2>/dev/null || echo empty)"' >"$r/Procfile"
check "root deletes the other user's box, naming the user and confirmed" gb rm shared --user 65534 --yes
check "root starts its own box of that name" gb run "$r" -d --name shared --restart never
check "root's box ran" wait_for 20 logs_have shared "root box cache:"
lacks "SEC-1 root's new box does not start with the other user's cache" \
    "$(gb logs shared 2>&1 | grep 'root box cache:')" "planted-by-alice"

finish
