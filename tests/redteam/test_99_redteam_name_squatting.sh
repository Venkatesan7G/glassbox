#!/bin/bash
# red-team phase 1, round 3 (2026-11-30), finding RT3-1: box names are looked
# up by (project, name) across all users, while history is kept per owner and
# project and the owner decided (2026-11-30, "Same project name, different
# users: separate projects") that two users' projects of one name are separate
# projects. Since root may no longer replace another user's box (same day),
# any user of the socket can hold a name in any project name (default
# `default`, or one it guesses, like `prod`), and then:
#  - another user's zero-config `glassbox run .` of a folder of that name is
#    refused in their *own* project (USE-1), with a message that tells them
#    some other user has a box of that name in that project (§6.2);
#  - root's run of that name in root's own project is refused;
#  - root's commands on root's own box of that name in another project fail
#    ("Several projects have a box called ...").
# Violates: owner decision 2026-11-30 (separate projects per user), USE-1,
# DESIGN §6.2 (other users' information). Severity low: denial of service and
# a small disclosure, no data of another user is read or changed.
# Report: docs/reviews/red-team-phase-1-2026-11-30.md
#
# Expected today: FAIL. Passes once one user's boxes cannot take or block a
# name in another user's project (names kept per owner, as history is), and a
# caller's commands find its own box first.
#
# Bounded: four tiny boxes that sleep; everything removed after.
. "$(dirname "$0")/lib.sh"
start_daemon --socket-group 65534

as_a() { setpriv --reuid=65534 --regid=65534 --clear-groups -- "$@"; }
as_b() { setpriv --reuid=4242 --regid=65534 --clear-groups -- "$@"; }
agb() { _c=$1; shift; as_a timeout 90 "$BIN/glassbox" "$_c" --socket "$SOCK" "$@"; }
bgb() { _c=$1; shift; as_b timeout 90 "$BIN/glassbox" "$_c" --socket "$SOCK" "$@"; }
procfile() { mkdir -p "$1" && echo "web: echo $2; exec sleep 600" >"$1/Procfile" && chown -R "$3" "$1"; }

# User A (65534) holds names it expects others to use.
procfile "$T/projects/a/squat" squat-line 65534:65534
check "user A runs a box called web (project default)" \
    agb run "$T/projects/a/squat" -d --name web --restart never
check "user A runs a box called api in project prod, which A does not otherwise use" \
    agb run "$T/projects/a/squat" -d --name api --project prod --restart never
check "A's boxes run" wait_for 20 sh -c "setpriv --reuid=65534 --regid=65534 --clear-groups -- '$BIN/glassbox' ps --socket '$SOCK' | grep -c running | grep -qx 2"
init=$(box_init web)

# User B (4242): zero-config run of its own folder called web (USE-1).
mkdir -p "$T/projects/b" && chmod 755 "$T/projects/b"
procfile "$T/projects/b/web" b-line 4242:65534
out=$(bgb run "$T/projects/b/web" -d --restart never 2>&1)
has "USE-1 another user's box does not stop B's glassbox run in B's own project" "$out" "started in"
lacks "B is not told that someone else has a box called web" "$out" "Another user"
check "B's box is there" sh -c "setpriv --reuid=4242 --regid=65534 --clear-groups -- '$BIN/glassbox' ps --socket '$SOCK' | grep -q '^web '"

# Root: its own project prod.
r=$(project rootapi)
echo 'web: echo root-line; exec sleep 600' >"$r/Procfile"
out=$(gb run "$r" -d --name api --project prod --restart never 2>&1)
has "root's run of api in its project prod is not refused because of A's box" "$out" "started in"

# Root's own box, then A takes the same name in another project.
check "root runs its own box ops-tool in project ops" \
    gb run "$r" -d --name ops-tool --project ops --restart never
agb run "$T/projects/a/squat" -d --name ops-tool --restart never >/dev/null 2>&1
check "root's logs of its own box still work after A used the name elsewhere" \
    wait_for 10 logs_have ops-tool root-line
out=$(gb stop ops-tool 2>&1)
lacks "root's stop of its own box is not made ambiguous by A's box" "$out" "Several projects"

# A's box was never touched by any of this.
check "A's web box still runs, same process" test -d "/proc/$init"

finish
