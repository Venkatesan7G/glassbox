#!/bin/bash
# Code review item 2 (2026-11-29), DESIGN §6.2, FAIL-2, REL-2: a start that
# is interrupted (the service killed) while the project is being copied and
# checked must never leave a box that the next service starts from an
# unchecked copy, or that runs the new start command on the old copy.
# Bounded: one box; about 100 MB of small files in this test's own folder.
. "$(dirname "$0")/lib.sh"
start_daemon

old=$(project oldcopy)
echo "web: echo old-copy-runs; sleep 600" >"$old/Procfile"
check "a box runs from the first project" gb run "$old" -d --name web
check "it runs" wait_for 20 logs_have web old-copy-runs
id=$(ls "$T/data/boxes")

# The replacement holds a key folder deep inside (refused once checked), and
# enough files that copying them takes a while. It is the same folder changed:
# another folder is another project (owner decision F8, audit item 1).
new=$old
echo "web: echo new-command-runs; ls -a /app/deep/er; sleep 600" >"$new/Procfile"
mkdir -p "$new/deep/er/.ssh"
echo "not a real key" >"$new/deep/er/.ssh/id_ed25519"
for d in $(seq 40); do
    mkdir -p "$new/bulk/$d"
    for f in $(seq 500); do echo "$d $f" >"$new/bulk/$d/$f"; done
done
gb run "$new" -d --name web >/dev/null 2>&1 &
copying() { [ -d "$T/data/boxes/$id/app.new" ]; }
check "the replacement copy has begun" wait_for 30 copying
kill -KILL "$DAEMON"
wait "$DAEMON" 2>/dev/null
DAEMON=
start_daemon
sleep 4
lacks "the old copy does not run the new command" "$(gb logs web 2>&1)" "new-command-runs"
lacks "the unchecked copy never runs" "$(gb logs web 2>&1)" ".ssh"
refute "the box is not running" state_is web running
check "the reason is shown" wait_for 10 why_has web "glassbox run"
refute "nothing of the box is running" box_init web

finish
