#!/bin/bash
# Code review item 11 (2026-11-29): a box could make itself impossible to
# remove by nesting folders deeper than the core can hold open at once (each
# level took a descriptor while deleting). Removal must still work, and leave
# nothing behind.
. "$(dirname "$0")/lib.sh"
start_daemon

echo "  open file limit of the service: $(awk '$1 == "Max" && $2 == "open" { print $4 }' /proc/$DAEMON/limits)"
p=$(project deep)
cat >"$p/main.py" <<'EOF'
import os
for top in ("/app/nest", "/var/cache/app/nest"):
    os.makedirs(top, exist_ok=True)
    os.chdir(top)
    for _ in range(5000):
        os.mkdir("d")
        os.chdir("d")
print("nested", flush=True)
EOF
check "a box nests 5000 folders in its copy and its cache" \
    gb run "$p" -d --restart never -- python3 /app/main.py
check "it is done" wait_for 60 logs_have deep nested
id=$(ls "$T/data/boxes")
check "the box can be removed" gb rm deep
refute "nothing of its files is left" test -e "$T/data/boxes/$id"

finish
