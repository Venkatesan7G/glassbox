#!/bin/bash
# red-team phase 1, round 2 (2026-11-29), finding RT2-3 (retest of RT1-3):
# the core now raises the tier when the start command names an ELF file of
# the project, but only in three exact forms (storage.rs
# `runs_prebuilt_program`): the program itself, `sh -c '<program> ...'` or
# `bash -c` with the program as the first word (after `exec` and VAR=x). Any
# other way of starting the same prebuilt program gets the ordinary profile
# and no badge: a start script, `/bin/sh -c`, a Procfile line that begins
# with `cd` or `true &&`. DESIGN §6.1 decides the tier by origin ("binary not
# built here"), not by how the command is spelled, and TRN-2 requires the
# weaker-than-intended tier to be visible.
# Report: docs/reviews/red-team-phase-1-2026-11-29-b.md
#
# Passes once a prebuilt program in the project gets the stricter profile and
# the badge however it is started (for example: decide from the project's
# contents, any ELF file in the copy, rather than from the command's words).
. "$(dirname "$0")/lib.sh"
start_daemon

command -v gcc >/dev/null || { fail "gcc is needed to build the program"; finish; exit; }
printf '%s\n' '#include <stdio.h>' '#include <sys/socket.h>' '#include <unistd.h>' '#include <errno.h>' \
    'int main(void){ int r = socket(31, SOCK_RAW, 0); printf("bluetooth=%s\n", r < 0 && errno == EPERM ? "denied" : "allowed");' \
    'fflush(stdout); sleep(30); return 0; }' >"$T/tool.c"
check "build a program on the machine" gcc -o "$T/tool" "$T/tool.c"

# Control (RT1-3 fix): named directly, it gets the stricter profile.
c=$(project control)
cp "$T/tool" "$c/tool"
out=$(gb run "$c" -d --name control -- /app/tool 2>&1)
has "control: a prebuilt program named directly gets the badge" "$out" "namespace (weaker)"
check "control runs" wait_for 20 logs_have control bluetooth=
has "control: stricter profile applies" "$(gb logs control)" bluetooth=denied

try() { # name, how it is started (Procfile line or command), extra args...
    _n=$1
    _p=$(project "$_n")
    cp "$T/tool" "$_p/tool"
    printf '#!/bin/sh\nexec /app/tool\n' >"$_p/start.sh"
    chmod 755 "$_p/start.sh"
    shift
    case $1 in
        web:*) printf '%s\n' "$1" >"$_p/Procfile"; _out=$(gb run "$_p" -d --name "$_n" 2>&1) ;;
        *) _out=$(gb run "$_p" -d --name "$_n" -- "$@" 2>&1) ;;
    esac
    if ! wait_for 20 logs_have "$_n" bluetooth=; then
        fail "$_n: the box runs" "$_out"
        return
    fi
    has "TRN-2 $_n: a prebuilt program gets the badge" "$_out" "namespace (weaker)"
    has "DESIGN 6.1 $_n: a prebuilt program gets the stricter profile" \
        "$(gb logs "$_n")" bluetooth=denied
}
try startscript /app/start.sh
try binsh /bin/sh -c /app/tool
try procfilecd "web: cd /app && ./tool"
try procfiletrue "web: true && ./tool"

finish
