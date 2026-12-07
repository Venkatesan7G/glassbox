#!/bin/bash
# red-team phase 1 (2026-11-29), finding RT1-1: the project path is checked
# once (realpath + source policy, supervisor.rs check_source) and copied later
# by path (storage.rs copy_project). When root runs a folder that belongs to
# another user (allowed for now, OQ-2), that user can swap a folder above the
# project for a link between the check and the copy. Root's `cp -a` then
# copies whatever the path now leads to into a box that runs the user's code.
# Here the project path is <user's folder>/w/etc and `w` becomes a link to /,
# so the box gets the machine's /etc, including /etc/shadow, which the source
# policy refuses outright ("belongs to the system").
#
# Violates SEC-1 (a box sees only its closure, a synthesized /etc and private
# temp space) and DESIGN §6.2 (/etc/shadow is sensitive: denied).
# Report: docs/reviews/red-team-phase-1-2026-11-29.md
#
# Failed on faa7785; passes since the copy reads a pinned descriptor (builder-core). Passes once the copy is made from exactly the folder
# that was checked (for example a descriptor opened as the caller with
# openat2(RESOLVE_NO_SYMLINKS) / O_NOFOLLOW per component, checked through
# /proc/self/fd/N and handed to cp), or the check is repeated on what was
# copied and the copy refused on any difference.
#
# The box prints only a line count of the copied shadow file, never its
# content. The copy lives in this test's own data folder and is removed with
# it by the trap in lib.sh, like everything else under $T and $CG.
. "$(dirname "$0")/lib.sh"
start_daemon --stop-grace-ms 4000

as_user() { setpriv --reuid=65534 --regid=65534 --clear-groups -- "$@"; }

out=$(gb run /etc -d --name direct -- true 2>&1)
has "control: the policy refuses /etc when asked directly" "$out" "belongs to the system"

# Another user's project, which root runs (OQ-2 keeps this allowed). The
# project folder is called etc; the user also owns the folder w above it.
home=$T/projects/alice
mkdir -p "$home/w/etc"
# The start command comes from the project's Procfile, read when root runs it,
# so it needs no file in the box.
cat >"$home/w/etc/Procfile" <<'EOF'
web: trap '' TERM; if [ -f /app/shadow ]; then echo "LEAKED shadow with $(grep -c : /app/shadow) lines"; fi; echo box is up; while :; do sleep 1; done
EOF
chown -R 65534:65534 "$home"
chmod -R 755 "$home"

check "root runs the user's project" gb run "$home/w/etc" -d --name victim --restart never
check "it is running" wait_for 20 logs_have victim "box is up"
lacks "the first box has no shadow file" "$(gb logs victim 2>&1)" "LEAKED"

# Root runs it again (a redeploy). The old box ignores SIGTERM, so the core
# waits the whole grace period between checking the path and copying it.
gb run "$home/w/etc" -d --name victim --restart never >"$T/second.out" 2>&1 &
second=$!
sleep 1.5
# The user swaps the folder above the project for a link to /.
as_user mv "$home/w" "$home/w.orig"
as_user ln -s / "$home/w"
wait "$second"
sleep 2
if [ -n "${RT_DEBUG:-}" ]; then cat "$T/second.out"; ls -la "$T"/data/boxes/*/app | head; fi

logs=$(gb logs victim 2>&1)
lacks "SEC-1 the machine's /etc/shadow did not reach the user's box" "$logs" "LEAKED shadow"
copied=$(ls "$T"/data/boxes/*/app/shadow 2>/dev/null | head -1)
equals "SEC-1 no box's storage holds a copy of /etc/shadow" "$copied" ""
# Undo the link at once, so nothing below can follow it.
rm -f "$home/w"

finish
