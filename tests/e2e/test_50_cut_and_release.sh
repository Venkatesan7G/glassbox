#!/bin/bash
# Phase 2, API requests N12 and N13 (phase-2-design.md §1.5, §3 I6, §5)
# [FAIL-1, FAIL-2, FAIL-3, REL-2, REL-4; H5, H6, I6, N12, N13], core side,
# with the stand-in module tests/e2e/fake_netmod.py.
# N12:
#  - the module's `network.cut` and `network.restored` reach the box owner's
#    history with their own kind, and no event of the module is dropped;
#  - a running wired box the module reports not connected shows
#    `network: cut` in ps, with the module's reason about it; it goes when the
#    module reports it connected again; another user sees nothing of it.
# N13 (glassbox started with a short hold instead of I6's 1 h 5 s):
#  - a removed box's address stays held until the hold is over (I6 a), and
#    goes back to the pool after it;
#  - a user's eight quarantined projects count until the hold is over, then
#    no longer: a ninth project starts (H6);
#  - a subnet whose project file names ingress stays held past the hold,
#    since a proxy reload cannot be confirmed yet (I6 c, slice 4: closed);
#  - an address whose Detach the module refused stays held past the hold,
#    and goes back only once the Detach succeeded (I6 b).
. "$(dirname "$0")/netns_env.sh"
netns_env_enter "$@"
. "$(dirname "$0")/lib.sh"

FAKE=$(cd "$(dirname "$0")" && pwd)/fake_netmod.py
HOLD=40
core() { start_daemon $(netns_core_options) --socket-group 65534 --stop-grace-ms 1000 "$@"; }
sock=$NETNS_PLUGIN_DIR/network/network.sock
mkdir -p "$T/mod" && chown "$NETNS_MODULE_UID" "$T/mod"
MODE=$T/mod/mode
starts=0
start_module() {
    starts=$((starts + 1))
    LOG=$T/mod/log.$starts
    module_start python3 "$FAKE" --socket "$sock" --log "$LOG" --mode-file "$MODE" \
        2>>"$T/module.err"
}
welcomed() { grep -q '"type": "welcome"' "$LOG"; }
as() { _u=$1; shift; setpriv --reuid="$_u" --regid="$_u" --groups=65534 -- "$@"; }
ugb() { _u=$1; _c=$2; shift 2; as "$_u" timeout 90 "$BIN/glassbox" "$_c" --socket "$SOCK" "$@"; }
events_of() { as "$1" timeout 60 python3 "$(dirname "$0")/api.py" "$SOCK" allevents 2>&1; }
count() { events_of "$1" | grep -c "^$2|"; }
count_is() { [ "$(count "$1" "$2")" -eq "$3" ]; }
told() { cat "$T"/mod/log.* 2>/dev/null; }
# From the newest desired state: the subnet of project $2 ("subnet"), or the
# reserved subnets ("subnets") or reserved addresses of every project
# ("addresses"), space separated.
newest() {
    told | python3 -c '
import json, sys
last = None
for line in sys.stdin:
    m = json.loads(line)
    if m.get("type") == "Desired":
        last = m
if last is None:
    sys.exit(1)
if sys.argv[1] == "subnets":
    print(" ".join(last.get("reserved_subnets", [])))
elif sys.argv[1] == "addresses":
    print(" ".join(a for p in last["projects"] for a in p.get("reserved_addresses", [])))
else:
    for p in last["projects"]:
        if p["project"]["name"] == sys.argv[2]:
            print(p["project"].get("subnet") or "")' "$@"
}
# The address box $2 of project $1 was given, from any desired state.
address_of() {
    told | python3 -c '
import json, sys
found = ""
for line in sys.stdin:
    m = json.loads(line)
    if m.get("type") != "Desired":
        continue
    for p in m["projects"]:
        for b in p["project"]["boxes"]:
            if p["project"]["name"] == sys.argv[1] and b["name"] == sys.argv[2] and b.get("address"):
                found = b["address"]
print(found)' "$1" "$2"
}
held() { _l=$(newest addresses) || return 1; case " $_l " in *" $1 "*) return 0 ;; esac; return 1; }
not_held() { _l=$(newest addresses) || return 1; case " $_l " in *" $1 "*) return 1 ;; esac; return 0; }
subnets_are() { _l=$(newest subnets) || return 1; [ "$_l" = "$1" ]; }
subnet_count_is() { _l=$(newest subnets) || return 1; [ "$(echo $_l | wc -w)" -eq "$1" ]; }
ps_line() { ugb "$1" ps | awk -v b="$2" -v p="$3" '$1 == b && $2 == p'; }
shows_cut() { ps_line "$1" "$2" "$3" | grep -q "network: cut"; }
shows_no_cut() { _p=$(ps_line "$1" "$2" "$3") && [ -n "$_p" ] && ! echo "$_p" | grep -q "network: cut"; }

mkdir -p "$T/projects" && chmod 755 "$T/projects"
mkproject() { # mkproject <uid> <name> <yaml>
    _d=$T/projects/$1/$2
    mkdir -p "$_d"
    printf '%s\n' "$3" >"$_d/glassbox.yaml"
    echo 'web: echo started; exec sleep 600' >"$_d/Procfile"
    chown -R "$1:$1" "$T/projects/$1"
    echo "$_d"
}
shop=$(mkproject 65534 shop 'format: 1
boxes:
  api: {}
  web:
    needs: [api]
  cron:
    needs: [api]')
run_shop() { ugb 65534 run "$shop" --project shop --name "$1" -d --restart never; }

# === N12: cut and restored ===================================================================
core
start_module
check "the stand-in module connects" wait_for 10 welcomed
for b in api web cron; do
    check "$b starts wired" run_shop "$b"
done
check "api is not shown cut while the module reports it connected" shows_no_cut 65534 api shop

echo cut >"$MODE"
check "a new desired state is sent and reported on" ugb 65534 apply "$shop" --project shop
check "api, running and reported not connected, shows network: cut in ps (§1.5)" \
    wait_for 15 shows_cut 65534 api shop
check "with the module's reason about it" \
    wait_for 15 eval 'ps_line 65534 api shop | grep -q firewall-cut-test'
check "web, reported not connected too, shows network: cut" shows_cut 65534 web shop
check "the module's network.cut reaches the owner's history as network.cut (N12)" \
    wait_for 15 count_is 65534 network.cut 1
has "with the module's words" "$(events_of 65534 | grep '^network.cut|')" "cut-event-test"
equals "another user's history has no network.cut" "$(count 65533 network.cut)" 0
equals "another user's ps does not show the box" "$(ps_line 65533 api shop | wc -l)" 0

echo ok >"$MODE"
check "a new desired state is sent and reported on" ugb 65534 apply "$shop" --project shop
check "api no longer shows network: cut once reported connected" \
    wait_for 15 shows_no_cut 65534 api shop
check "nor does web" shows_no_cut 65534 web shop
check "the module's network.restored reaches the owner's history as network.restored" \
    wait_for 15 count_is 65534 network.restored 1
has "with the module's words" "$(events_of 65534 | grep '^network.restored|')" \
    "restored-event-test"
equals "no event of the module was dropped for its kind" \
    "$(events_of 0 | grep -c 'manifest does not list')" 0
module_stop

# === N13: release after the hold, only under I6 ============================================
stop_daemon
core --release-hold-seconds "$HOLD"
start_module
check "the module connects to glassbox with a short hold" wait_for 10 welcomed
web_addr=$(address_of shop web)
cron_addr=$(address_of shop cron)
check "web and cron have addresses" test -n "$web_addr" -a -n "$cron_addr"

check "web is removed" ugb 65534 rm web
check "web's address is held at once (I6 a)" wait_for 10 held "$web_addr"

one='format: 1
boxes:
  a:
    needs: [b]
  b: {}'
for i in 1 2 3 4 5 6 7 8; do
    p=$(mkproject 65533 "p$i" "$one")
    check "65533's wired box in project p$i starts" \
        ugb 65533 run "$p" --project "p$i" --name a -d --restart never
done
pub=$(mkproject 65534 pub 'format: 1
boxes:
  site:
    ingress: [pub.example.com]')
check "65534's box with an ingress line starts" \
    ugb 65534 run "$pub" --project pub --name site -d --restart never
for i in 1 2 3 4 5 6 7 8; do
    check "65533 removes its box of p$i" ugb 65533 rm a --project "p$i"
done
pub_subnet=$(newest subnet pub)
check "pub has a subnet" test -n "$pub_subnet"
check "65534 removes pub's last box" ugb 65534 rm site --project pub
check "nine quarantined subnets are held back from the module (I6)" \
    wait_for 10 subnet_count_is 9
p9=$(mkproject 65533 p9 "$one")
out=$(ugb 65533 run "$p9" --project p9 --name a -d --restart never 2>&1)
has "within the hold a ninth network project of 65533 is refused (H6)" "$out" \
    "8 network projects"

echo refusedetach >"$MODE"
check "cron is removed while the module refuses to detach it" ugb 65534 rm cron
cron_removed=$SECONDS
check "cron's address is held" wait_for 10 held "$cron_addr"

check "after the hold, web's address goes back to the pool" \
    wait_for $((HOLD + 30)) not_held "$web_addr"
check "after the hold, 65533's eight subnets go back; pub's stays: its file names ingress (I6 c)" \
    wait_for $((HOLD + 30)) subnets_are "$pub_subnet"
check "and a ninth network project of 65533 now starts (H6)" \
    ugb 65533 run "$p9" --project p9 --name a -d --restart never

while [ $SECONDS -lt $((cron_removed + HOLD + 5)) ]; do sleep 1; done
check "a new desired state is sent" ugb 65534 apply "$shop" --project shop
check "cron's address is still held after the hold, its Detach not done (I6 b)" \
    held "$cron_addr"
echo ok >"$MODE"
check "once the module detaches cron, its address goes back to the pool" \
    wait_for 90 not_held "$cron_addr"
check "a new desired state is sent" ugb 65534 apply "$shop" --project shop
check "pub's subnet is still held" subnets_are "$pub_subnet"
equals "api still runs throughout" "$(ps_line 65534 api shop | awk '{ print $3 }')" running
module_stop

finish
