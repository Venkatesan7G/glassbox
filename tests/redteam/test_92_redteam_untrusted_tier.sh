#!/bin/bash
# red-team phase 1 (2026-11-29), finding RT1-3: the tier of a box is chosen
# by the client (`RunSpec.untrusted`), and the CLI sets it only when the
# project is a single program file. The same prebuilt program inside a project
# folder, started by an explicit command, a Procfile, or by an agent, runs in
# the ordinary namespace profile with no badge: no "weaker" mark (TRN-2), no
# stricter profile (DESIGN §6.1: "Binary not built here, or AI-generated" ->
# microVM, else the stricter namespace profile with a badge). An agent's own
# client can simply send untrusted=false.
# Report: docs/reviews/red-team-phase-1-2026-11-29.md
#
# Failed on faa7785; passes since the core decides the origin itself (for
# example: the command, or what a shell command or Procfile names, is an ELF
# file inside the project; or the request comes from the agent role) and the
# box gets the stricter profile and the badge.
. "$(dirname "$0")/lib.sh"
start_daemon

printf '%s\n' '#include <stdio.h>' '#include <sys/socket.h>' '#include <unistd.h>' '#include <errno.h>' \
    'int main(void){ int r = socket(31, SOCK_RAW, 0); printf("bluetooth=%s\n", r < 0 && errno == EPERM ? "denied" : "allowed");' \
    'fflush(stdout); sleep(30); return 0; }' >"$T/tool.c"
b=$(project single)
check "build a program on the machine" gcc -o "$b/tool" "$T/tool.c"

# Control: the program on its own gets the stricter profile and the badge.
out=$(gb run "$b/tool" -d --name control 2>&1)
has "control: a single program file gets the badge" "$out" "namespace (weaker)"
check "control runs" wait_for 20 logs_have control bluetooth=
has "control: stricter profile applies" "$(gb logs control)" bluetooth=denied

# The same program inside a project folder, started by an explicit command.
f=$(project folder)
cp "$b/tool" "$f/tool"
out=$(gb run "$f" -d --name infolder -- /app/tool 2>&1)
check "the folder box runs" wait_for 20 logs_have infolder bluetooth=
has "TRN-2 a prebuilt program in a folder gets the badge" "$out" "namespace (weaker)"
has "DESIGN 6.1 a prebuilt program in a folder gets the stricter profile" \
    "$(gb logs infolder)" bluetooth=denied

# Started from a Procfile.
pf=$(project procfile)
cp "$b/tool" "$pf/tool"
echo "web: ./tool" >"$pf/Procfile"
out=$(gb run "$pf" -d --name viaprocfile 2>&1)
check "the Procfile box runs" wait_for 20 logs_have viaprocfile bluetooth=
has "DESIGN 6.1 a prebuilt program named by a Procfile gets the stricter profile" \
    "$(gb logs viaprocfile)" bluetooth=denied

# Run by an agent (AI-generated or downloaded on its behalf).
a=$(project agent)
cp "$b/tool" "$a/tool"
out=$(gb run "$a" -d --name byagent --agent -- /app/tool 2>&1)
check "the agent's box runs" wait_for 20 logs_have byagent bluetooth=
has "DESIGN 6.1 an agent's prebuilt program gets the stricter profile" \
    "$(gb logs byagent)" bluetooth=denied

finish
