#!/bin/bash
# red-team phase 1, round 3 (2026-11-30), finding RT3-3: what a refused or
# failed request of a user causes is kept in that user's history of the
# project the request names (RT2-1 fix), and each project history is its own
# set of day files with its own size cap. The limit of 8 projects per user
# applies only to boxes, so a user with no box at all makes a new project
# history (a ~45 KB SQLite day file and a folder) with every refused run that
# names a new project: 20 a minute within the per-user budget, about 28800
# histories and 1.3 GB a day, kept for the 30 retention days (about 39 GB per
# user), against the recorded "storage per user is about 9 times the cap at
# most (8 projects and _clients)". Every history is also opened by root's
# `events` and walked by the writer's retention pass (cost not measured).
# Violates: Decisions 2026-11-29 "History ... per owner and project" (its
# bound) and "Limits per user" (8 projects), DESIGN §7.2 (size cap per
# project as the bound on storage), FAIL-1 once the disk is full.
# Report: docs/reviews/red-team-phase-1-2026-11-30.md
#
# Expected today: FAIL. Passes once a user's requests cannot make more
# project histories than the per-user limits allow (for example: a refusal
# naming a project the user has no box in is kept in the user's `_clients`).
#
# Bounded: 20 refused requests (one user's budget for a minute), no box.
. "$(dirname "$0")/lib.sh"
start_daemon --socket-group 65534

cat >"$T/refused.py" <<'EOF'
import json, socket, sys
path, count = sys.argv[1], int(sys.argv[2])
for i in range(count):
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(60)
    s.connect(path)
    f = s.makefile("rwb")
    def call(req):
        f.write(json.dumps(req).encode() + b"\n")
        f.flush()
        return json.loads(f.readline())
    call({"op": "hello", "version": 1, "role": "human"})
    spec = {"name": "x", "project": "p%d" % i, "source": "/nonexistent/p%d" % i,
            "command": ["true"], "programs": [], "packages": [], "port": None,
            "restart": "never", "libraries": [],
            "limits": {"memory_bytes": 1 << 29, "cpus": None, "pids": 64, "tmp_bytes": 1 << 26}}
    print(call({"op": "run", "request_id": "refused-%d" % i, "spec": spec})["type"])
    s.close()
EOF
out=$(setpriv --reuid=65534 --regid=65534 --clear-groups -- python3 "$T/refused.py" "$SOCK" 20 2>&1)
equals "20 refused runs, each naming a new project, are all refused" "$(printf '%s\n' "$out" | grep -c '^error$')" 20
check "the core has stored them" wait_for 10 sh -c "ls -d '$T'/data/projects/65534/*/ >/dev/null 2>&1"
sleep 2
n=$(find "$T/data/projects/65534" -mindepth 1 -maxdepth 1 -type d 2>/dev/null | wc -l)
echo "  user 65534, who has no box, now has $n project histories ($(du -sb "$T/data/projects/65534" | cut -f1) bytes)"
check "a user without boxes cannot make more project histories than the per-user limits (8 projects and _clients)" \
    [ "$n" -le 9 ]

finish
