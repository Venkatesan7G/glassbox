#!/bin/bash
# Phase 2, slice 1b (phase-2-design.md §1.5, §4.1, §4.3) [NET-1, NET-4, REL-4,
# FAIL-2, H1, H6]: admission per network project and per user, core side of
# T27. Two users other than root (65533, 65534).
#  - user 65533 fills its limit of network projects (8, counting a project
#    whose boxes were removed: its subnet is held in quarantine) and is
#    refused a ninth; it sends a project file the shared rules refuse:
#    refused to it with the line, never sent to the module;
#  - meanwhile user 65534's apply that removes a `needs` line is applied (the
#    module's Status says so) and its new box starts wired;
#  - glassbox.yaml is read as the caller; a file that is a link is refused
#    without its content echoed;
#  - root's reserve: at the core, unit tests (supervisor/netstate).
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

mkproject() { # mkproject <uid> <name> <yaml>
    _d=$T/projects/$1/$2
    mkdir -p "$_d"
    printf '%s\n' "$3" >"$_d/glassbox.yaml"
    echo 'web: echo started; exec sleep 600' >"$_d/Procfile"
    chown -R "$1:$1" "$T/projects/$1"
    echo "$_d"
}
mkdir -p "$T/projects" && chmod 755 "$T/projects"

# --- user 65534: shop, web needs api ---------------------------------------------------
pair='format: 1
boxes:
  web:
    needs: [api]
  api: {}
  db: {}'
shop=$(mkproject 65534 shop "$pair")
check "65534's api starts wired" ugb 65534 run "$shop" --project shop --name api -d --restart never
check "65534's web starts wired" ugb 65534 run "$shop" --project shop --name web -d --restart never
has "the module was sent web's needs" "$(last_desired)" '"needs": [{"box": "api"'

# --- user 65533: fills its network projects --------------------------------------------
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
check "65533 removes its box of p8" ugb 65533 rm a --project p8
p9=$(mkproject 65533 p9 "$one")
out=$(ugb 65533 run "$p9" --project p9 --name a -d --restart never 2>&1)
has "a ninth network project of 65533 is refused, the quarantined one counted (H6)" "$out" \
    "8 network projects"
equals "and no box of it runs" "$(as 65533 timeout 60 "$BIN/glassbox" ps --socket "$SOCK" |
    awk '$1 == "a" && $2 == "p9"' | wc -l)" 0

# --- one user's invalid project and another's revocation together (T27, H1) -----------
bad=$(mkproject 65533 p1 "format: 1
boxes:
  a:
    needs: [{ box: b, ports: [1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17] }]
  b: {}")
sent=$(desireds)
out=$(ugb 65533 apply "$bad" --project p1 2>&1)
has "65533's project file beyond the rules is refused" "$out" "line 4"
lacks "it is not reported applied" "$out" "applied"
gone='format: 1
boxes:
  web: {}
  api: {}
  db:
    needs: [api]'
printf '%s\n' "$gone" >"$shop/glassbox.yaml"
out=$(ugb 65534 apply "$shop" --project shop 2>&1)
has "65534's removal of web's needs is applied after the module's Status" "$out" "applied"
check "the module got a new desired state" test "$(desireds)" -gt "$sent"
for d in $(grep -n '"type": "Desired"' "$LOG" | tail -n +"$((sent + 1))" | cut -d: -f1); do
    lacks "65533's refused project file never reaches the module (Desired $d)" \
        "$(sed -n "${d}p" "$LOG")" '"ports": [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17]'
done
lacks "web no longer needs api in what the module was sent" \
    "$(last_desired | grep -o '"name": "web"[^}]*')" '"box": "api"'
check "65534's new box db starts wired" ugb 65534 run "$shop" --project shop --name db -d --restart never
check "and runs" wait_for 20 eval "ugb 65534 logs db | grep -q started"

# --- the file is read as the caller, never followed (H3) --------------------------------
mkdir -p "$T/projects/65534/link"
ln -s /etc/shadow "$T/projects/65534/link/glassbox.yaml"
echo 'web: echo started; exec sleep 600' >"$T/projects/65534/link/Procfile"
chown -h -R 65534:65534 "$T/projects/65534/link"
out=$(gb run "$T/projects/65534/link" --project link --name x -d --restart never 2>&1)
has "a glassbox.yaml that is a link is refused" "$out" "glassbox.yaml"
lacks "and nothing of what it points at is shown" "$out" "root:"
module_stop

finish
