#!/bin/bash
# Phase 2, slice 1b (phase-2-design.md §1.2, §1.3) [PLG-2, PLG-3, PLG-6, SEC-6,
# FAIL-1, FAIL-2]: the core's socket for the network module, and who may
# speak on it.
#  T8  a fake plugin connects: a user outside the module's group cannot reach
#      the socket; a process of another uid that can reach it, and root, are
#      refused with denied.api.
#  T35 a peer of the module's uid holding capabilities beyond the manifest
#      (in CapPrm, CapAmb or CapBnd) is refused.
#  PLG-2/PLG-6: wrong API version, a capability the plugin may not hold, an
#      event kind it may not emit: refused. A second module is refused while
#      the first answers.
# The stand-in module is tests/e2e/fake_netmod.py; the real one is
# builder-platform's (slice 1b).
. "$(dirname "$0")/netns_env.sh"
netns_env_enter "$@"
. "$(dirname "$0")/lib.sh"

FAKE=$(cd "$(dirname "$0")" && pwd)/fake_netmod.py
start_daemon $(netns_core_options)
sock=$NETNS_PLUGIN_DIR/network/network.sock
mod=$NETNS_MODULE_UID
probe() { timeout 40 python3 "$FAKE" --probe --socket "$sock" "$@"; }
core_events() { timeout 60 python3 "$(dirname "$0")/api.py" "$SOCK" allevents 2>&1; }

# --- the socket [§1.2] -----------------------------------------------------------
check "the network module's socket exists" test -S "$sock"
equals "its folder: root's, the module's group, closed to others" \
    "$(stat -c '%a %u %g' "$NETNS_PLUGIN_DIR/network" 2>&1)" "750 0 $mod"
equals "the socket: read and write for root and the module's group only" \
    "$(stat -c '%a %u %g' "$sock" 2>&1)" "660 0 $mod"
lacks "the core still listens on no network port (SEC-6)" \
    "$(ss -Hlntup 2>&1 | grep -F "pid=$DAEMON,")" "glassboxd"

# --- T8: fake plugins ------------------------------------------------------------
out=$(setpriv --reuid=65534 --regid=65534 --clear-groups -- \
    timeout 40 python3 "$FAKE" --probe --socket "$sock" 2>&1)
has "a user outside the module's group cannot even connect" "$out" "connect: Permission denied"
out=$(setpriv --reuid=65511 --regid="$mod" --clear-groups -- \
    timeout 40 python3 "$FAKE" --probe --socket "$sock" 2>&1)
lacks "a process of another uid in the module's group is not welcomed" "$out" "welcome"
out=$(probe 2>&1)
lacks "root is not welcomed as a plugin" "$out" "welcome"
ev=$(core_events)
has "the other uid's attempt is a denied.api event" "$ev" "plugin connection of user 65511"
has "root's attempt is a denied.api event" "$ev" "plugin connection of user 0"
has "the events are denied.api" "$ev" "denied.api|A plugin connection of user 65511"

# --- T35: hidden capabilities ------------------------------------------------------
extra() {
    setpriv --reuid="$mod" --regid="$mod" --clear-groups "$@" -- \
        timeout 40 python3 "$FAKE" --probe --socket "$sock" 2>&1
}
out=$(extra --inh-caps=-all,+net_admin,+net_raw --ambient-caps=-all,+net_admin,+net_raw \
    --bounding-set=-all,+net_admin,+net_raw)
lacks "the module's uid with CAP_NET_RAW in CapAmb is not welcomed" "$out" "welcome"
out=$(extra --inh-caps=-all,+net_admin --ambient-caps=-all,+net_admin \
    --bounding-set=-all,+net_admin,+sys_admin)
lacks "the module's uid with CAP_SYS_ADMIN left in CapBnd is not welcomed" "$out" "welcome"
ev=$(core_events)
has "a capability beyond the manifest is named in the event" "$ev" "CAP_NET_RAW"
has "a bounding set beyond the manifest is named in the event" "$ev" "CAP_SYS_ADMIN"

# --- PLG-2 and PLG-6: manifests --------------------------------------------------
manifest() {
    printf '{"name":"network","version":"1","api_version":%s,"capabilities":%s,"events":%s}' \
        "$1" "$2" "$3"
}
out=$(as_module timeout 40 python3 "$FAKE" --probe --socket "$sock" \
    --manifest "$(manifest 2 '["CAP_NET_ADMIN"]' '[]')" 2>&1)
has "a manifest of another API version is refused" "$out" "refused:"
has "and says which version" "$out" "version"
out=$(as_module timeout 40 python3 "$FAKE" --probe --socket "$sock" \
    --manifest "$(manifest 1 '["CAP_NET_ADMIN","CAP_SYS_ADMIN"]' '[]')" 2>&1)
has "a manifest asking for a capability the plugin may not hold is refused" "$out" "CAP_SYS_ADMIN"
out=$(as_module timeout 40 python3 "$FAKE" --probe --socket "$sock" \
    --manifest "$(manifest 1 '["CAP_NET_ADMIN"]' '["denied.file"]')" 2>&1)
has "a manifest with an event kind the plugin may not emit is refused" "$out" "denied.file"
out=$(as_module timeout 40 python3 "$FAKE" --probe --socket "$sock" \
    --manifest '{"name":"exporter","version":"1","api_version":1}' 2>&1)
has "a plugin of another name on the network socket is refused" "$out" "refused:"

# --- the real thing, once ----------------------------------------------------------
out=$(as_module timeout 40 python3 "$FAKE" --probe --socket "$sock" 2>&1)
equals "the module's uid with CAP_NET_ADMIN only is welcomed" "$out" "welcome"
mkdir -p "$T/mod" && chown "$mod" "$T/mod"
module_start timeout 300 python3 "$FAKE" --socket "$sock" --log "$T/mod/log"
check "a module stays connected" wait_for 10 grep -q '"type": "welcome"' "$T/mod/log"
out=$(as_module timeout 40 python3 "$FAKE" --probe --socket "$sock" 2>&1)
lacks "a second module is refused while the first answers" "$out" "welcome"
check "the first one got the desired state after Welcome" \
    wait_for 10 grep -q '"type": "Desired"' "$T/mod/log"
module_stop

finish
