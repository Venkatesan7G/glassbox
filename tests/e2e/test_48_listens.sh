#!/bin/bash
# Phase 2, API request N11, core half (phase-2-design.md I9, T19, §4.1)
# [NET-4, FAIL-2, REL-3, USE-3]: `listens:` in glassbox.yaml.
#  - a box's `listens` ports reach the network module in Desired (TCP unless
#    /udp is written), in the order written; a box with only `listens` is
#    wired (the owner reaches it over the project's network);
#  - `why` lists them;
#  - bad lines refuse the whole file (port 0 or beyond 65535, a leading zero,
#    another protocol, a port twice, more than 64), never reaching the module;
#  - a port removed from the file leaves Desired at the next apply.
# The module half (the owner's uid reaching those ports) is builder-platform's.
# The stand-in module is tests/e2e/fake_netmod.py.
. "$(dirname "$0")/netns_env.sh"
netns_env_enter "$@"
. "$(dirname "$0")/lib.sh"

FAKE=$(cd "$(dirname "$0")" && pwd)/fake_netmod.py
start_daemon $(netns_core_options) --socket-group 65534 --stop-grace-ms 1000
sock=$NETNS_PLUGIN_DIR/network/network.sock
mkdir -p "$T/mod" && chown "$NETNS_MODULE_UID" "$T/mod"
LOG=$T/mod/log
module_start timeout 600 python3 "$FAKE" --socket "$sock" --log "$LOG"
check "the stand-in module connects" wait_for 10 grep -q '"type": "welcome"' "$LOG"

as() { _u=$1; shift; setpriv --reuid="$_u" --regid="$_u" --groups=65534 -- "$@"; }
ugb() { _u=$1; _c=$2; shift 2; as "$_u" timeout 90 "$BIN/glassbox" "$_c" --socket "$SOCK" "$@"; }
last_desired() { grep '"type": "Desired"' "$LOG" | tail -1; }
desireds() { grep -c '"type": "Desired"' "$LOG"; }
# The `listens` list of box `name` in the last Desired, as JSON; empty when
# the box has none on the wire, "no box" when it is not there.
box_listens() {
    last_desired | python3 -c '
import json, sys
m = json.load(sys.stdin)
for p in m["projects"]:
    for b in p["project"]["boxes"]:
        if b["name"] == sys.argv[1]:
            print(json.dumps(b["listens"]) if "listens" in b else "")
            sys.exit(0)
print("no box")' "$1"
}

mkdir -p "$T/projects/65534/shop" && chmod 755 "$T/projects"
d=$T/projects/65534/shop
write() { printf '%s\n' "$1" >"$d/glassbox.yaml"; chown 65534:65534 "$d/glassbox.yaml"; }
echo 'web: echo started; exec sleep 600
solo: echo started; exec sleep 600' >"$d/Procfile"
chown -R 65534:65534 "$T/projects/65534"

write 'format: 1
boxes:
  web:
    needs: [api]
    listens: [5000, 53/udp, 8080/tcp]
  api: {}
  solo:
    listens: [9000]'
check "web starts wired" ugb 65534 run "$d" --project shop --name web -d --restart never
check "solo, with only listens, starts" ugb 65534 run "$d" --project shop --name solo -d --restart never
equals "web's listens reach the module in the order written, TCP unless /udp (I9, N11)" \
    "$(box_listens web)" \
    '[{"port": 5000, "protocol": "tcp"}, {"port": 53, "protocol": "udp"}, {"port": 8080, "protocol": "tcp"}]'
equals "a box with only listens is wired and its port sent" \
    "$(box_listens solo)" '[{"port": 9000, "protocol": "tcp"}]'
out=$(ugb 65534 why web --project shop 2>&1)
has "why lists web's listens ports" "$out" "listens 5000/tcp"
has "with udp written as udp" "$out" "listens 53/udp"

# --- strict at the trust boundary (FAIL-2): the whole file is refused ----------------
many=$(seq -s, 1 65)
for bad in '[0]' '[65536]' '[05000]' '[5000/sctp]' '[5000, 5000]' '[5000/tcp, 5000]' \
    '[{ port: 5000 }]' '5000' "[$many]"; do
    write "format: 1
boxes:
  web:
    needs: [api]
    listens: $bad
  api: {}"
    sent=$(desireds)
    out=$(ugb 65534 apply "$d" --project shop 2>&1)
    has "listens: $bad is refused with its line" "$out" "line 5"
    lacks "and is not reported applied" "$out" "applied"
    equals "and nothing is sent to the module" "$(desireds)" "$sent"
done
equals "web's listens are unchanged after the refusals" "$(box_listens web)" \
    '[{"port": 5000, "protocol": "tcp"}, {"port": 53, "protocol": "udp"}, {"port": 8080, "protocol": "tcp"}]'

# --- a removed port leaves Desired at the next apply ---------------------------------
write 'format: 1
boxes:
  web:
    needs: [api]
    listens: [5000]
  api: {}
  solo:
    listens: [9000]'
out=$(ugb 65534 apply "$d" --project shop 2>&1)
has "the narrowed file is applied" "$out" "applied"
equals "53/udp and 8080 are gone from what the module was sent" "$(box_listens web)" \
    '[{"port": 5000, "protocol": "tcp"}]'
write 'format: 1
boxes:
  web:
    needs: [api]
  api: {}
  solo:
    listens: [9000]'
out=$(ugb 65534 apply "$d" --project shop 2>&1)
has "the file without web's listens is applied" "$out" "applied"
equals "web has no listens in what the module was sent" "$(box_listens web)" ""
has "web stays in the desired state" "$(last_desired)" '"name": "web"'
out=$(ugb 65534 why web --project shop 2>&1)
lacks "why no longer lists a listens port" "$out" "listens 5000"
module_stop

finish
