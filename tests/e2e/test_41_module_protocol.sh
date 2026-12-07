#!/bin/bash
# Phase 2, slice 1b: the real network module's own checks, with a stand-in
# core that sends what the real one never does (phase-2-design.md §1.3, §1.5,
# §2 step 2) [PLG-2, PLG-6, SEC-5, SEC-8, FAIL-2, REL-3, H1, L1, N7, T27, T32]:
#  - one refused project does not block another; held subnets and addresses are
#    not given out;
#  - T32, module side: a namespace of the machine is refused and nothing in it
#    changed; so are other descriptors and boxes not in the desired state;
#  - a ping is answered while a box is attached; detach is idempotent;
#  - a wrong number of descriptors ends the connection, and the module returns;
#  - the module never runs as root.
# The stand-in core is tests/e2e/fake_core.py.
. "$(dirname "$0")/netns_env.sh"
netns_env_enter "$@"
. "$(dirname "$0")/lib.sh"

HERE=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$T/fake/network" && chmod -R 755 "$T"
chmod 755 /srv/glassbox-e2e

out=$(timeout 10 "$BIN/glassbox-network" --plugin-dir "$T/fake" 2>&1)
has "as root the module refuses to run (PLG-6)" "$out" "never runs as root"
out=$(timeout 10 "$BIN/glassbox-dns" </dev/null 2>&1)
has "glassbox-dns cannot be run by hand" "$out" "started by glassbox-network"

# a namespace as a box's is (owned by its own user namespace), and one of the
# machine's
setpriv --reuid=65501 --regid=65501 --clear-groups \
    unshare --user --map-root-user --net sleep 600 </dev/null >/dev/null 2>&1 &
BOXNS=$!
unshare --net sleep 600 </dev/null >/dev/null 2>&1 &
PLAIN=$!
own=$(readlink /proc/self/ns/net)
for p in $BOXNS $PLAIN; do
    check "a test namespace exists" wait_for 10 eval \
        "[ -n \"\$(readlink /proc/$p/ns/net)\" ] && [ \"\$(readlink /proc/$p/ns/net)\" != '$own' ]"
done
state_before=$(ip -o addr show; ip route show; ip rule show)

RESULT=$T/result
timeout 120 python3 "$HERE/fake_core.py" "$T/fake/network/network.sock" \
    "/proc/$BOXNS/ns/net" "/proc/$PLAIN/ns/net" >"$RESULT" 2>&1 &
CORE=$!
check "the stand-in core listens" wait_for 10 grep -q '^listening=yes' "$RESULT"
module_start "$BIN/glassbox-network" --plugin-dir "$T/fake" --upstream "192.0.2.1:53" \
    2>>"$T/module.log"
wait "$CORE"
got() { sed -n "s/^$1=//p" "$RESULT"; }
equals "the stand-in core ran to the end" "$(got done)" yes
[ "$(got done)" = yes ] || { sed 's/^/       | /' "$RESULT" "$T/module.log" | tail -60; }

has "the manifest names the capability" "$(got manifest)" '"capabilities": ["CAP_NET_ADMIN"]'
has "and the API version" "$(got manifest)" '"api_version": 1'
equals "Status answers the generation" "$(got generation)" 1
has "the good project is applied (H1)" "$(got project1)" '"applied"'
has "the project beyond the rules is refused alone" "$(got project2)" '"refused"'
has "and says why" "$(got project2)" "port 0"
has "a project on a held subnet is refused (N7)" "$(got project3)" '"refused"'
equals "only the good project has a subnet" "$(got subnets)" \
    '[{"net_id": 1, "subnet": "10.213.0.0"}]'
equals "a held address is not given out (N7)" "$(got address1)" 10.213.0.3
equals "no box of a refused project has an address" "$(got address3)" ""

for what in own first plain; do
    has "the $what namespace of the machine is refused (T32, L1)" "$(got attach_$what)" '"refused"'
    has "and said not to be a box's" "$(got attach_$what)" "not of a box"
done
has "a file is refused" "$(got attach_file)" "not a network namespace"
has "another kind of namespace is refused" "$(got attach_userns)" "not a network namespace"
equals "nothing was made for them" "$(got links_unchanged)" True
equals "a box of a refused project is not attached" "$(got attach_refused_project)" refused
equals "an unknown box is not attached" "$(got attach_unknown)" refused
has "a box's namespace is attached" "$(got attach_box)" '"attached"'
has "with the address Status gave" "$(got attach_box)" '"address": "10.213.0.3"'
has "the bridge as gateway and name server" "$(got attach_box)" \
    '"gateway": "10.213.0.1", "interface": "eth0", "nameserver": "10.213.0.1"'
has "and the project's search domain" "$(got attach_box)" '"search": "shop.box"'
equals "the ping sent during the attach is answered (PLG-4)" "$(got pong)" 7
check "well within the core's time limit (took $(got attach_ms) ms)" \
    test "$(got attach_ms)" -lt 5000
equals "its veth exists" "$(got veth_made)" True
equals "detach of a box never attached succeeds (REL-3)" "$(got detach60)" "60 applied"
equals "detach succeeds" "$(got detach61)" "61 applied"
equals "and again" "$(got detach62)" "62 applied"
equals "its veth is gone" "$(got veth_gone)" True
equals "test connections of an unknown box's address exist (N10)" "$(got ghost_entries_before)" 2
equals "detach of an unknown box without an address is applied as before (N10)" \
    "$(got detach64)" "64 applied"
equals "and has nothing to delete without the address (N10)" \
    "$(got ghost_entries_kept_without_address)" 2
equals "detach of an unknown box with its address is applied (N10, N7)" \
    "$(got detach65)" "65 applied"
equals "its connection entries are gone both ways (REL-4, N10)" \
    "$(got ghost_entries_after)" 0
equals "and again (REL-3)" "$(got detach66)" "66 applied"
has "the refusals were sent as events of the project's number" "$(got events)" \
    '[2, "core.error", "The network settings of project'
equals "an attach with two descriptors ends the connection" "$(got two_descriptors_closed)" True
equals "the module connects again" "$(got reconnected)" yes
equals "an attach without one ends it too" "$(got no_descriptor_closed)" True
equals "so does a descriptor where none belongs" "$(got descriptor_on_desired_closed)" True
equals "no interface was made by any of these" "$(got no_veth_after)" True
equals "the same project again is applied (REL-3)" "$(got again)" \
    '[{"net_id": 1, "result": {"outcome": "applied"}}]'
equals "an empty state removes every bridge" "$(got bridges_left)" 0

equals "addresses, routes and rules of the machine are as before (SEC-5)" \
    "$(ip -o addr show; ip route show; ip rule show)" "$state_before"
equals "no address or route in the plain namespace" \
    "$(nsenter --net="/proc/$PLAIN/ns/net" ip -o link show | wc -l)" 1
check "the module still runs" test -d "/proc/$NETNS_MODULE_PID"
module_stop
kill "$BOXNS" "$PLAIN" 2>/dev/null
finish
