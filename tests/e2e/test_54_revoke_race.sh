#!/bin/bash
# Red-team F2 (reviews/red-team-design-audit-items-2026-12-06.md): a revoke
# must not be undone by a run or apply in flight [TRN-3, NET-5, FAIL-2, O9].
# An apply of an approved agent's project read the approval, the
# administrator revoked it (lines closed, desired state sent), and then the
# apply committed its earlier decision: `net_lines` open again, and the next
# desired state (or the apply's own, built before the revoke and sent after
# it) reopened the line.
#  - rounds of: approve the agent, apply (line open), then one apply and the
#    revoke at the same time, the revoke at a varying delay;
#  - after each round the line is closed in `why` and in the last desired
#    state the module got.
# The stand-in module is tests/e2e/fake_netmod.py.
. "$(dirname "$0")/netns_env.sh"
netns_env_enter "$@"
. "$(dirname "$0")/lib.sh"

FAKE=$(cd "$(dirname "$0")" && pwd)/fake_netmod.py
AGENT=65533
start_daemon $(netns_core_options) --socket-group 65534 --stop-grace-ms 1000 --agent-uid $AGENT
sock=$NETNS_PLUGIN_DIR/network/network.sock
mkdir -p "$T/mod" && chown "$NETNS_MODULE_UID" "$T/mod"
LOG=$T/mod/log
module_start timeout 600 python3 "$FAKE" --socket "$sock" --log "$LOG"
check "the stand-in module connects" wait_for 10 grep -q '"type": "welcome"' "$LOG"

mkdir -p "$T/projects/$AGENT/ap" && chmod 755 "$T/projects" "$T/projects/$AGENT"
P=$T/projects/$AGENT/ap
echo 'web: echo started; exec sleep 600' >"$P/Procfile"
FILE='format: 1
boxes:
  aweb:
    egress: [allowed.test]'
printf '%s\n' "$FILE" >"$P/glassbox.yaml"
chown -R $AGENT:$AGENT "$P" && chmod -R a+rX "$P"
check "the agent's box starts wired" setpriv --reuid=$AGENT --regid=$AGENT --groups=65534 -- \
    timeout 90 "$BIN/glassbox" run "$P" --project ap --name aweb -d --restart never --socket "$SOCK"

# The driver runs as root (administrator, a person); a forked child is the
# agent user and applies on request. Prints "rounds N stale_why S stale_desired D".
out=$(timeout 600 python3 -I - "$SOCK" "$LOG" "$AGENT" "$FILE" "$P" <<'EOF' 2>&1
import json, os, random, socket, sys, threading, time
sock, log, agent, content, folder = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4], sys.argv[5]
ROUNDS = int(os.environ.get("RACE_ROUNDS", "300"))
APPLIES = 4

def connect(role):
    s = socket.socket(socket.AF_UNIX); s.settimeout(60); s.connect(sock)
    f = s.makefile("rwb")
    def call(r):
        f.write(json.dumps(r).encode() + b"\n"); f.flush()
        return json.loads(f.readline())
    a = call({"op": "hello", "version": 1, "role": role})
    assert a["type"] != "error", a
    return call

apply_msg = {"op": "apply_project", "project": "ap", "content": content, "folder": folder}
to_child_r, to_child_w = os.pipe()
from_child_r, from_child_w = os.pipe()
pid = os.fork()
if pid == 0:
    os.close(to_child_w); os.close(from_child_r)
    os.setgroups([65534]); os.setgid(agent); os.setuid(agent)
    # Several applies at once: a revoke between their reads and the last
    # commit is then more likely.
    calls = [connect("agent") for _ in range(APPLIES)]
    r = os.fdopen(to_child_r, "rb", 0); w = os.fdopen(from_child_w, "wb", 0)
    while r.read(1):
        types = []
        ts = [threading.Thread(target=lambda c=c: types.append(c(apply_msg)["type"])) for c in calls]
        for t in ts: t.start()
        for t in ts: t.join()
        w.write((",".join(types) + "\n").encode())
    os._exit(0)
os.close(to_child_r); os.close(from_child_w)
child_in = os.fdopen(to_child_w, "wb", 0)
child_out = os.fdopen(from_child_r, "rb", 0)
def apply():
    child_in.write(b"a"); return child_out.readline().decode().strip()

root = connect("human")
def line_state():
    a = root({"op": "why", "target": {"name": "aweb", "project": "ap", "owner": agent}})
    assert a["type"] == "why", a
    return [l["state"] for l in a["report"]["access"] if l["line"].startswith("egress allowed.test")]
def desired_egress():
    last = None
    with open(log) as f:
        for l in f:
            if '"type": "Desired"' in l:
                last = l
    m = json.loads(last)
    return [b.get("egress", []) for p in m["projects"] for b in p["project"]["boxes"] if b["name"] == "aweb"]

stale_why = stale_desired = 0
began = time.monotonic()
took = 0.01
for n in range(ROUNDS):
    assert root({"op": "agent", "uid": agent, "approved": True})["type"] != "error"
    apply()
    assert line_state() == ["open"], ("approved, not open", line_state())
    delay = random.uniform(0, took)
    t = threading.Thread(target=lambda: (time.sleep(delay), root({"op": "agent", "uid": agent, "approved": False})))
    t0 = time.monotonic(); t.start(); apply(); t.join()
    took = 0.8 * took + 0.2 * (time.monotonic() - t0)
    if line_state() != ["waits"]:
        stale_why += 1
    if any(desired_egress()):
        stale_desired += 1
    # Put the round's end state right for the next round either way.
    root({"op": "agent", "uid": agent, "approved": False}); apply()
    print(f"round {n} {time.monotonic() - began:.1f} s, applies {took * 1000:.1f} ms, stale {stale_why}/{stale_desired}", file=sys.stderr, flush=True)
child_in.close(); os.waitpid(pid, 0)
print(f"rounds {ROUNDS} stale_why {stale_why} stale_desired {stale_desired}")
EOF
)
printf '%s
' "$out" | tail -3
has "the rounds ran" "$out" "rounds ${RACE_ROUNDS:-300}"
has "no apply in flight reopened a revoked line in what is in force (F2)" "$out" "stale_why 0 "
has "no desired state sent after a revoke reopened it (F2)" "$out" "stale_desired 0"

# The same race for a person's `revoke` and `untrust` (review 2026-12-06):
# the person approves (or trusts), applies, then applies and takes it back
# at the same time; afterwards the line is not open anywhere.
U=65534
mkdir -p "$T/projects/$U" && chmod 755 "$T/projects/$U"
for b in pweb tweb; do
    mkdir -p "$T/projects/$U/$b"
    echo 'web: echo started; exec sleep 600' >"$T/projects/$U/$b/Procfile"
    printf '%s\n' 'format: 1' 'boxes:' "  $b:" '    egress: [allowed.test]' >"$T/projects/$U/$b/glassbox.yaml"
    chown -R $U:$U "$T/projects/$U/$b" && chmod -R a+rX "$T/projects/$U/$b"
    check "the person's box $b starts wired" setpriv --reuid=$U --regid=$U --groups=65534 -- \
        timeout 90 "$BIN/glassbox" run "$T/projects/$U/$b" --name $b -d --restart never --socket "$SOCK"
done
for mode in revoke untrust; do
out=$(setpriv --reuid=$U --regid=$U --groups=65534 -- timeout 600 python3 -I - "$SOCK" "$LOG" "$T/projects/$U" "$mode" <<'EOF' 2>&1
import json, os, random, socket, sys, threading, time
sock, log, base, mode = sys.argv[1:5]
ROUNDS = int(os.environ.get("RACE_ROUNDS", "300"))
APPLIES = 4
box = "pweb" if mode == "revoke" else "tweb"
folder = os.path.join(base, box)
content = open(os.path.join(folder, "glassbox.yaml")).read()

def connect():
    s = socket.socket(socket.AF_UNIX); s.settimeout(60); s.connect(sock)
    f = s.makefile("rwb")
    def call(r):
        f.write(json.dumps(r).encode() + b"\n"); f.flush()
        return json.loads(f.readline())
    assert call({"op": "hello", "version": 1, "role": "human"})["type"] != "error"
    return call

apply_msg = {"op": "apply_project", "project": box, "content": content, "folder": folder}
calls = [connect() for _ in range(APPLIES)]
me = connect()
def apply():
    ts = [threading.Thread(target=lambda c=c: c(apply_msg)) for c in calls]
    for t in ts: t.start()
    for t in ts: t.join()
def grant():
    if mode == "revoke":
        a = me({"op": "approve_line", "project": box, "box": box, "line": "egress allowed.test"})
    else:
        a = me({"op": "trust", "project": box, "folder": folder, "trusted": True})
    assert a["type"] != "error", a
def take_back():
    if mode == "revoke":
        me2({"op": "revoke", "project": box, "box": box, "line": "egress allowed.test"})
    else:
        me2({"op": "trust", "project": box, "folder": folder, "trusted": False})
me2 = connect()
def line_state():
    a = me({"op": "why", "target": {"name": box, "project": box}})
    assert a["type"] == "why", a
    return [l["state"] for l in a["report"]["access"] if l["line"].startswith("egress allowed.test")]
def desired_egress():
    last = None
    with open(log) as f:
        for l in f:
            if '"type": "Desired"' in l:
                last = l
    m = json.loads(last)
    return [b.get("egress", []) for p in m["projects"] for b in p["project"]["boxes"] if b["name"] == box]

stale_why = stale_desired = 0
took = 0.01
for n in range(ROUNDS):
    grant()
    apply()
    assert line_state() == ["open"], ("granted, not open", line_state())
    delay = random.uniform(0, took)
    t = threading.Thread(target=lambda: (time.sleep(delay), take_back()))
    t0 = time.monotonic(); t.start(); apply(); t.join()
    took = 0.8 * took + 0.2 * (time.monotonic() - t0)
    if line_state() == ["open"]:
        stale_why += 1
    if any(desired_egress()):
        stale_desired += 1
    take_back(); apply()
print(f"rounds {ROUNDS} stale_why {stale_why} stale_desired {stale_desired}")
EOF
)
printf '%s\n' "$out" | tail -3
has "$mode: the rounds ran" "$out" "rounds ${RACE_ROUNDS:-300}"
has "$mode: no apply in flight reopened the line in what is in force (F2)" "$out" "stale_why 0 "
has "$mode: no desired state sent after it reopened it (F2)" "$out" "stale_desired 0"
done

module_stop
finish
