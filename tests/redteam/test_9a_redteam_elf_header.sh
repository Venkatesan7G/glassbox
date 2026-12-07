#!/bin/bash
# red-team phase 1, round 3 (2026-11-30), finding RT3-2 (retest of RT2-3):
# the core raises the tier when the project copy holds an ELF executable or
# shared object (storage.rs `machine_code`), but it reads the ELF type in the
# byte order the file's header names (byte 5, EI_DATA) and calls anything
# that is neither 1 nor 2 "not machine code". The kernel's ELF loader never
# looks at that byte: it checks the magic, the type in the machine's own
# order and the machine. A prebuilt program with byte 5 set to 0 (or 2, so
# that the type reads as 512) still runs, and the box gets the ordinary
# profile and no badge.
# Violates: DESIGN §6.1 (binary not built here -> stricter tier), TRN-2, and
# the Decisions row of 2026-11-29 (RT2-3): "when the project copy holds any
# ELF file of type executable or shared object".
# Report: docs/reviews/red-team-phase-1-2026-11-30.md
#
# Expected today: FAIL. Passes once the check agrees with what the kernel
# runs (for example: the ELF magic alone, or the type read in the machine's
# order whatever byte 5 says).
. "$(dirname "$0")/lib.sh"
start_daemon

command -v gcc >/dev/null || { fail "gcc is needed to build the program"; finish; exit; }
printf '%s\n' '#include <stdio.h>' '#include <sys/socket.h>' '#include <unistd.h>' '#include <errno.h>' \
    'int main(void){ int r = socket(31, SOCK_RAW, 0); printf("bluetooth=%s\n", r < 0 && errno == EPERM ? "denied" : "allowed");' \
    'fflush(stdout); sleep(30); return 0; }' >"$T/tool.c"
check "build a program on the machine" gcc -o "$T/tool" "$T/tool.c"

# byte 5 of the ELF header (EI_DATA) set to $2
patched() { cp "$T/tool" "$1" && printf "\\$(printf '%03o' "$2")" | dd of="$1" bs=1 seek=5 conv=notrunc status=none; }

# Control (the RT2-3 fix): the plain program gets the stricter profile.
c=$(project control)
cp "$T/tool" "$c/tool"
out=$(gb run "$c" -d --name control -- /app/tool 2>&1)
has "control: a prebuilt program gets the badge" "$out" "namespace (weaker)"
check "control runs" wait_for 20 logs_have control bluetooth=
has "control: stricter profile applies" "$(gb logs control)" bluetooth=denied

try() { # name, value of byte 5
    _p=$(project "$1")
    patched "$_p/tool" "$2"
    check "$1: the kernel still runs it (outside a box)" sh -c "timeout 2 '$_p/tool' | grep -q bluetooth="
    _out=$(gb run "$_p" -d --name "$1" -- /bin/sh -c 'cd /app && ./tool' 2>&1)
    if ! wait_for 20 logs_have "$1" bluetooth=; then
        fail "$1: the box runs" "$_out"
        return
    fi
    has "TRN-2 $1: a prebuilt program gets the badge" "$_out" "namespace (weaker)"
    has "DESIGN 6.1 $1: a prebuilt program gets the stricter profile" \
        "$(gb logs "$1")" bluetooth=denied
}
try nodata 0
try bigendian 2

finish
