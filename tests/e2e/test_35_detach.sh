#!/bin/bash
# Phase 2, slice 2, step 2 (phase-2-design.md §1.5 "Detach keys of boxes not
# live", §2 "Detach", I6 b) [REL-1, REL-2, REL-3, REL-4, FAIL-1, N10]: the core
# brings the network module back in line with what really runs.
#  - a box that stops while the module is away is detached once it is back,
#    with the address glassbox stored for it (N10);
#  - a box found dead when the core starts is detached once the module
#    connects, with its stored address;
#  - a Detach the module refuses is tried again until it succeeds, with one
#    warning in the owner's history, not one per try, and no more tries after;
#  - negative: a running box is never detached by any of this, and keeps its
#    process throughout.
# The stand-in module is tests/e2e/fake_netmod.py.
. "$(dirname "$0")/netns_env.sh"
netns_env_enter "$@"
. "$(dirname "$0")/lib.sh"

FAKE=$(cd "$(dirname "$0")" && pwd)/fake_netmod.py
core() { start_daemon $(netns_core_options) --socket-group 65534 --stop-grace-ms 1000; }
core
sock=$NETNS_PLUGIN_DIR/network/network.sock
mkdir -p "$T/mod" && chown "$NETNS_MODULE_UID" "$T/mod"
MODE=$T/mod/mode
starts=0
# Each start of the module logs to its own file; all of them are read.
start_module() {
    starts=$((starts + 1))
    LOG=$T/mod/log.$starts
    module_start python3 "$FAKE" --socket "$sock" --log "$LOG" --mode-file "$MODE" \
        2>>"$T/module.err"
}
welcomed() { grep -q '"type": "welcome"' "$LOG"; }
as() { _u=$1; shift; setpriv --reuid="$_u" --regid="$_u" --groups=65534 -- "$@"; }
ugb() { _u=$1; _c=$2; shift 2; as "$_u" timeout 90 "$BIN/glassbox" "$_c" --socket "$SOCK" "$@"; }
shim_of() { _i=$(box_init "$1") && awk '/^PPid:/ { print $2 }' "/proc/$_i/status"; }
warnings() { # warnings about disconnecting in user 65534's history
    as 65534 timeout 60 python3 "$(dirname "$0")/api.py" "$SOCK" allevents 2>&1 |
        grep -c '^core.warning|.*disconnect'
}
# What the module was told, over all its starts.
told() { cat "$T"/mod/log.* 2>/dev/null; }
# From the newest desired state: the number (net_box) or address of box $1.
of() {
    told | python3 -c '
import json, sys
found = ""
for line in sys.stdin:
    m = json.loads(line)
    if m.get("type") != "Desired":
        continue
    for p in m["projects"]:
        if sys.argv[1] not in p["box_ids"]:
            continue
        if sys.argv[2] == "number":
            found = p["box_ids"][sys.argv[1]]
        for b in p["project"]["boxes"]:
            if sys.argv[2] == "address" and b["name"] == sys.argv[1] and b.get("address"):
                found = b["address"]
print(found)' "$1" "$2"
}
# The address each Detach of number $1 carried, one line each ("-": none).
detaches() {
    told | python3 -c '
import json, sys
for line in sys.stdin:
    m = json.loads(line)
    if m.get("type") == "Detach" and m["key"]["net_box"] == int(sys.argv[1]):
        print(m.get("address") or "-")' "$1"
}
tries() { detaches "$1" | grep -c .; }
applied() { told | grep -c "\"type\": \"detached\", \"net_box\": $1, \"outcome\": \"applied\""; }
detached_with() { detaches "$1" | grep -qxF "$2"; }
at_least() { [ "$("$1" "$2")" -ge "$3" ]; }

mkdir -p "$T/projects/65534/shop"
shop=$T/projects/65534/shop
cat >"$shop/glassbox.yaml" <<'EOF'
format: 1
boxes:
  api: {}
  web:
    needs: [api]
  worker:
    needs: [api]
  cron:
    needs: [api]
EOF
echo 'web: echo started; exec sleep 600' >"$shop/Procfile"
chown -R 65534:65534 "$T/projects/65534"
chmod 755 "$T/projects" "$T/projects/65534"
run_box() { ugb 65534 run "$shop" --project shop --name "$1" -d --restart never; }

start_module
check "the stand-in module connects" wait_for 10 welcomed
for b in api web worker cron; do
    check "$b starts wired" run_box "$b"
done
api_init=$(box_init api)
check "api's first process is found" test -n "$api_init"
api=$(of api number)
web=$(of web number)
worker=$(of worker number)
cron=$(of cron number)
web_addr=$(of web address)
worker_addr=$(of worker address)
check "each box has a number and the stopped ones an address" \
    test -n "$api" -a -n "$web" -a -n "$worker" -a -n "$cron" -a -n "$web_addr" -a -n "$worker_addr"

# --- a box stops while the module is away -------------------------------------------------
module_stop
check "web stops while the module is away" ugb 65534 stop web
equals "web is stopped" "$(state web)" stopped
start_module
check "the module connects again" wait_for 10 welcomed
check "web is detached once the module is back" wait_for 20 at_least applied "$web" 1
check "with the address glassbox stored for it (N10)" detached_with "$web" "$web_addr"

# --- a box found dead when the core starts --------------------------------------------------
module_stop
stop_daemon
worker_init=$(box_init worker)
kill -9 "$(shim_of worker)"
check "worker dies with its monitor while glassbox is stopped" \
    wait_for 10 sh -c "! test -e /proc/${worker_init:-0}"
core
check "glassbox finds worker dead when it starts" wait_for 30 state_is worker exited
start_module
check "the module connects to the new glassbox" wait_for 10 welcomed
check "worker is detached once the module connects" wait_for 20 at_least applied "$worker" 1
check "with the address glassbox stored for it (N10)" detached_with "$worker" "$worker_addr"
equals "api, still running, is the same process after glassbox restarted (REL-1)" \
    "$(box_init api)" "$api_init"

# --- a refused Detach is tried again ----------------------------------------------------------
echo refusedetach >"$MODE"
check "cron stops" ugb 65534 stop cron
check "the module refuses to detach cron" wait_for 15 at_least tries "$cron" 1
check "glassbox tries again: three tries within 20 s" wait_for 20 at_least tries "$cron" 3
sleep 5
equals "one warning in the owner's history, not one per try" "$(warnings)" 1
echo ok >"$MODE"
check "once the module accepts, cron is detached" wait_for 70 at_least applied "$cron" 1
n=$(tries "$cron")
sleep 15
equals "and no more tries after that" "$(tries "$cron")" "$n"
equals "still one warning" "$(warnings)" 1

# --- negative: what runs is never detached ---------------------------------------------------
equals "api was never detached" "$(tries "$api")" 0
equals "web was detached once, not again and again" "$(tries "$web")" 1
equals "api is still the same process (REL-1)" "$(box_init api)" "$api_init"
equals "api is still running" "$(state api)" running
module_stop

finish
