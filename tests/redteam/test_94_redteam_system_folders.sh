#!/bin/bash
# red-team phase 1 (2026-11-29), finding RT1-5: the source policy is a list of
# refused system folders (policy.rs SENSITIVE_TREES / SENSITIVE_EXACT). Beyond
# the already known /var/backups and /var/mail, root can still put these into
# a box without any grant:
#   /var/cache/debconf  (passwords.dat: answers to package questions, root 0600)
#   /var/tmp            (other users' and services' temporary files, including
#                        systemd PrivateTmp folders)
#   /var/crash          (crash dumps of any program, root's included)
# DESIGN §6.2: other users' files and secrets are sensitive (denied without
# explicit approval); "/" is isolation-breaking.
# Report: docs/reviews/red-team-phase-1-2026-11-29.md
#
# Expected today: FAIL. Passes once each is refused. A list of allowed places
# (or refusing all of /var except data the user names) would close the class.
# Copies, if any, land in this test's own data folder and are removed with it.
. "$(dirname "$0")/lib.sh"
start_daemon

for path in /var/cache/debconf /var/tmp /var/crash; do
    [ -d "$path" ] || { pass "$path does not exist here"; continue; }
    out=$(gb run "$path" -d --name sensitive --restart never -- true 2>&1)
    has "DESIGN 6.2 $path is refused" "$out" "may not see it"
    gb rm sensitive >/dev/null 2>&1
done

finish
