#!/bin/bash
# Phase 2: `ps` during a firewall cut (phase-2-design.md §1.5, §5) [FAIL-1,
# FAIL-2, FAIL-3, FST-1, REL-2], with the real core and the real network module.
#  - one quick failure of an `nft` read cuts nothing: it is read again, and the
#    failure is an event;
#  - while boxes are cut, every running wired box shows `network: cut` in ps,
#    another user sees nothing of it, and it goes once the rules are restored.
. "$(dirname "$0")/netns_env.sh"
netns_env_enter "$@"
. "$(dirname "$0")/lib.sh"

HERE=$(cd "$(dirname "$0")" && pwd)
command -v conntrack >/dev/null || netns_fatal "conntrack is not installed; test not run"
start_daemon $(netns_core_options) --socket-group 65534 --stop-grace-ms 1000
MODLOG=$T/module.log
module_start "$BIN/glassbox-network" --plugin-dir "$NETNS_PLUGIN_DIR" \
    --upstream "192.0.2.1:53" 2>>"$MODLOG"
check "the module connects" wait_for 10 grep -q 'connected to glassbox' "$MODLOG"

as() { _u=$1; shift; setpriv --reuid="$_u" --regid="$_u" --groups=65534 -- "$@"; }
ugb() { _u=$1; _c=$2; shift 2; as "$_u" timeout 90 "$BIN/glassbox" "$_c" --socket "$SOCK" "$@"; }
events_of() { as "$1" timeout 60 python3 "$HERE/api.py" "$SOCK" allevents 2>&1; }
count() { events_of "$1" | grep -c "^$2|"; }
shop=$T/projects/shop
mkdir -p "$shop"
printf '%s\n' 'format: 1
boxes:
  web:
    needs: [api]
  api: {}' >"$shop/glassbox.yaml"
echo 'web: echo started; exec sleep 600' >"$shop/Procfile"
chown -R 65534:65534 "$T/projects" && chmod -R a+rX "$T/projects"
for b in api web; do
    check "user 65534 starts box $b" ugb 65534 run "$shop" --project shop --name $b -d --restart never
done

ps_line() { ugb "$1" ps | awk -v b="$2" '$1 == b && $2 == "shop"'; }
both_cut() { for _b in web api; do ps_line 65534 $_b | grep -q 'network: cut' || return 1; done; }
none_cut() {
    for _b in web api; do
        _l=$(ps_line 65534 $_b) && [ -n "$_l" ] || return 1
        case $_l in *'network: cut'*) return 1 ;; esac
    done
}
up() { ip -o link show | grep -E ': gb[pv]' | grep -c '[<,]UP[,>]'; }
check "the bridge and both boxes are up" wait_for 20 eval '[ "$(up)" = 3 ]'
check "control: ps shows no cut" wait_for 10 none_cut

# --- one quick failure of a read -------------------------------------------------------------
nft=$(readlink -f "$(command -v nft)")
cp "$nft" "$T/nft.real" && mkdir -p "$T/flaky" && chmod 777 "$T/flaky"
cat >"$T/nft.flaky" <<EOF
#!/bin/sh
case " \$* " in *" list "*)
    if rm "$T/flaky/once" 2>/dev/null; then echo "made to fail once" >&2; exit 1; fi ;;
esac
exec "$T/nft.real" "\$@"
EOF
chmod 755 "$T" "$T/nft.real" "$T/nft.flaky"
mount --bind "$T/nft.flaky" "$nft" || netns_fatal "cannot cover nft"
touch "$T/flaky/once"
check "a read of nft fails once" wait_for 10 test ! -e "$T/flaky/once"
sleep 3
equals "the owner's boxes are not cut" "$(count 65534 network.cut)" 0
has "the failure is an event of the machine (FAIL-1)" "$(events_of 0)" "failed once"
equals "every link stayed up" "$(up)" 3
check "the real nft is back" umount -l "$nft"

# --- ps during a cut -------------------------------------------------------------------------
printf '#!/bin/sh\necho broken >&2\nexit 2\n' >"$T/broken" && chmod 755 "$T/broken"
tool=$(readlink -f "$(command -v conntrack)")
mount --bind "$T/broken" "$tool" || netns_fatal "cannot cover conntrack"
cuts=$(count 65534 network.cut)
nft delete table inet glassbox
check "every box link is switched off" wait_for 5 eval '[ "$(up)" = 0 ]'
check "both running boxes show network: cut in ps" wait_for 15 both_cut
equals "and still run" "$(ps_line 65534 web | awk '{ print $3 }') $(ps_line 65534 api |
    awk '{ print $3 }')" "running running"
equals "another user's ps shows neither" "$(ps_line 65533 web; ps_line 65533 api)" ""
check "the owner is told" wait_for 10 eval '[ "$(count 65534 network.cut)" -gt "$cuts" ]'
check "the tool works again" umount -l "$tool"
check "restored: every link is up" wait_for 45 eval '[ "$(up)" = 3 ]'
check "and ps shows no cut" wait_for 15 none_cut

[ "$FAILED" -gt 0 ] && tail -40 "$MODLOG"
module_stop
finish
