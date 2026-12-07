#!/bin/bash
# Phase 2, slice 4, platform half: the reverse proxy's fragment, its validation
# and reload with a real Caddy (phase-2-design.md §6; threats T26, T40, T41,
# T45) [NET-6, L10, H2, FAIL-1, FAIL-2, FAIL-3, I6]. The network engine is
# driven by the netlab fixture because the core sends no ingress before slice 4
# is wired through; Caddy runs in the test's own network namespace as the
# proxy's user, with its admin endpoint on a socket below the test folder.
#  - the module proposes, `glassbox-proxy-reload` validates, installs, reloads;
#    the result is read back and a confirmed generation is reported (I6 c);
#  - Caddy reaches the box through I9 and serves the name;
#  - a name the administrator's own Caddyfile defines is dropped and said, and
#    the administrator's site keeps answering (T45);
#  - an open admin endpoint applies no ingress and says why; a socket others
#    may write is refused; a user cannot use the socket (T26);
#  - a crafted proposal is refused and the installed file stays (T40, T41);
#  - Caddy not running is said, with the file in place (FAIL-3).
. "$(dirname "$0")/netns_env.sh"
netns_env_enter "$@"
. "$(dirname "$0")/lib.sh"

HERE=$(cd "$(dirname "$0")" && pwd)
for tool in caddy conntrack cargo python3; do
    command -v "$tool" >/dev/null || netns_fatal "$tool is not installed; test not run"
done
(cd "$HERE/../.." && cargo build -q -p paddock-network --example netlab --bin glassbox-proxy-reload) ||
    netns_fatal "the test fixture or the reload program does not build"
LAB=$BIN/examples/netlab
RELOAD=$BIN/glassbox-proxy-reload
PROXY=65520
# the installed fragment lives in a root-only folder (L10, FAIL-2); the knob lets the
# old layout (the module's folder) be tried to show the new checks fail there
FRAGDIR=${GLASSBOX_TEST_FRAGDIR:-$T/installed}
mkdir -p "$T/lab" "$FRAGDIR" "$T/push" "$T/ns" "$T/caddy" "$T/www"
chmod -R 755 "$T" && chmod 755 /srv/glassbox-e2e
chown "$NETNS_MODULE_UID" "$T/lab" && chown "$PROXY" "$T/caddy"
echo "marker-from-the-box" >"$T/www/index.html"
chmod 644 "$T/www/index.html"
FRAGMENT=$FRAGDIR/glassbox.caddy
PROPOSED=$T/lab/proposed.caddy
RESULT=$T/lab/result
SOCKET=$T/caddy/admin.sock
ASSIGNED=$T/assigned-hosts # written by root; the core writes it in production (§6)
printf "other.example.com
shop.example.com
" >"$ASSIGNED"
chmod 644 "$ASSIGNED"

lab_start() {
    rm -f "$T/cmd" "$T/rep" && mkfifo "$T/cmd" "$T/rep"
    as_module "$LAB" --forbid-netns "$(printf '%s' "$NETNS_OUTER" | tr -dc 0-9)" \
        --upstream 192.0.2.1:53 --ingress-file "$PROPOSED" --proxy-result "$RESULT" \
        --proxy-uid $PROXY <"$T/cmd" >"$T/rep" 2>>"$T/lab.err" &
    LAB_PID=$!
    exec 8>"$T/cmd" 9<"$T/rep"
}
lab() {
    printf '%s\n' "$*" >&8
    IFS= read -r -t 30 ANSWER <&9 || { fail "the fixture answers $1"; ANSWER=; return 1; }
    case $ANSWER in *'"ok":true'*) ;; *) fail "$* failed: $ANSWER" ;; esac
}
desired() { # desired <host>...
    _in=
    for h in "$@"; do
        _in="$_in${_in:+,}{\"project\":\"shop\",\"box\":\"web\",\"port\":8001,\"route\":{\"type\":\"http\",\"hostname\":\"$h\"}}"
    done
    echo "{\"projects\":[{\"name\":\"shop\",\"boxes\":[{\"name\":\"web\"}]}],\"ingress\":[$_in]}" \
        >"$T/desired.json"
    chmod 644 "$T/desired.json"
    lab sync "$T/desired.json"
}
reload() { # reload [admin]: the oneshot, as the path unit would start it
    timeout 60 "$RELOAD" --proposed "$PROPOSED" --fragment "$FRAGMENT" --result "$RESULT" \
        --assigned "$ASSIGNED" --caddyfile "$T/caddy/Caddyfile" --admin "${1:-unix/$SOCKET}" >"$T/reload.out" 2>"$T/reload.err"
}
field() { python3 -I -c 'import json,sys; v=json.load(open(sys.argv[1]))[sys.argv[2]]; print(v if isinstance(v,str) else json.dumps(v))' "$RESULT" "$1"; }
get() { # get <host> -> "status body" as Caddy answers (internal certificates)
    _c=$(curl -sk --max-time 5 --resolve "$1:8443:127.0.0.1" -o "$T/body" -w '%{http_code}'         "https://$1:8443/") || return 1
    echo "$_c $(cat "$T/body")"
}
as_uid() { _u=$1; shift; setpriv --reuid="$_u" --regid="$_u" --clear-groups -- "$@"; }

# --- Caddy, as the proxy's user, with an admin socket ---------------------------------------
cat >"$T/caddy/admin-site.caddy" <<EOF
shop.example.com {
	respond "the administrator's own site" 200
}
EOF
cat >"$T/caddy/Caddyfile" <<EOF
{
	admin unix/$SOCKET
	local_certs
	http_port 8080
	https_port 8443
}
import $T/caddy/admin-site.caddy
import $FRAGMENT
EOF
echo "# nothing yet" >"$FRAGMENT"
chmod 644 "$T/caddy/Caddyfile" "$T/caddy/admin-site.caddy" "$FRAGMENT"
setpriv --reuid=$PROXY --regid=$PROXY --clear-groups -- env XDG_CONFIG_HOME="$T/caddy" \
    XDG_DATA_HOME="$T/caddy" caddy run --config "$T/caddy/Caddyfile" --adapter caddyfile \
    </dev/null >"$T/caddy/log" 2>&1 &
CADDY_PID=$!
check "Caddy starts with its admin socket" wait_for 15 test -S "$SOCKET"
mode=$(stat -c %a "$SOCKET")
check "control: its admin socket is not writable by others (mode $mode)" test "$((8#$mode & 2))" = 0

# --- a box that serves, and the project's ways in ------------------------------------------
lab_start
desired other.example.com shop.example.com
setpriv --reuid=65501 --regid=65501 --clear-groups \
    unshare --user --map-root-user --net sleep 300 </dev/null >/dev/null 2>&1 8>&- 9<&- &
NS=$!
check "a namespace for web exists" wait_for 10 eval \
    "[ -n \"\$(readlink /proc/$NS/ns/net)\" ] && [ \"\$(readlink /proc/$NS/ns/net)\" != \"\$(readlink /proc/self/ns/net)\" ]"
: >"$T/ns/web" && mount --bind "/proc/$NS/ns/net" "$T/ns/web"
lab attach shop web 0 "$T/ns/web"
printf '%s' "$ANSWER" | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["commands"])' |
    nsenter --net="$T/ns/web" ip -batch - || fail "settings of web failed"
nsenter --net="$T/ns/web" timeout 250 python3 -I -m http.server 8001 --directory "$T/www" \
    </dev/null >/dev/null 2>&1 8>&- 9<&- &
lab reconcile
check "the module proposes the fragment, and routes.json for other proxies (§6)" \
    test -s "$PROPOSED" -a -s "$T/lab/routes.json"
has "routes.json names the host and the box's address:port" "$(cat "$T/lab/routes.json")" ':8001'
has "the proposal is a site per name" "$(cat "$PROPOSED")" 'other.example.com {'
lab proxy
has "nothing is confirmed before the reload ran" "$ANSWER" '"confirmed":null'

# --- reload, with a name the administrator's own Caddyfile also defines (T45) ---------------
reload || true
check "the reload says ok" test "$(field result)" = ok
has "the name taken by the administrator is reported as dropped" "$(field dropped)" shop.example.com
lacks "and is not in the installed fragment" "$(cat "$FRAGMENT")" shop.example.com
has "while the other name is" "$(cat "$FRAGMENT")" other.example.com
check "the result names the proposal's generation" \
    test "$(field generation)" = "$(python3 -I -c 'import json; print(json.load(open("'"$T/lab/routes.json"'"))["generation"])')"
check "Caddy serves the glassbox name through the proxy's way into the box (I9)" \
    wait_for 10 eval "[ \"\$(get other.example.com)\" = '200 marker-from-the-box' ]"
check "the administrator's site of the other name keeps answering (T45)" \
    test "$(get shop.example.com)" = "200 the administrator's own site"
lab reconcile
lab proxy
has "the module reports the generation as confirmed (I6 c)" "$ANSWER" "$(field generation)"
lab status
has "and says that the administrator's name was left out (FAIL-3)" "$ANSWER" 'also defined in the machine'

# --- a name goes away: the next reload takes it from Caddy -----------------------------------
desired shop.example.com
reload || true
check "a withdrawn name is reloaded away" wait_for 10 eval "[ \"\$(get other.example.com)\" != '200 marker-from-the-box' ]"

# --- a crafted proposal (T40, T41) ----------------------------------------------------------
before=$(cat "$FRAGMENT")
for bad in 'x.example.com {\n\tfile_server\n}' 'A.example.com {\n\trespond "x" 200\n}' \
    'x.example.com {\n\treverse_proxy 192.0.2.1:80\n}' '*.example.com {\n\trespond "x" 200\n}' \
    'import /etc/passwd'; do
    printf "# generation bad\n$bad\n" >"$PROPOSED"
    chown "$NETNS_MODULE_UID" "$PROPOSED" # the module's file: the parser must be what refuses it
    reload && fail "a crafted proposal was taken: $bad"
    check "refused: $(printf '%s' "$bad" | head -c 38 | tr '\n\t' '  ')" test "$(field result)" = failed
    check "and the installed file stays as it was" test "$(cat "$FRAGMENT")" = "$before"
done
has "the refusal says what was wrong" "$(field message)" 'refused'

# --- the module's folder holds links (L10, FAIL-1, FAIL-2) ----------------------------------
# The module user owns the folder, root runs the oneshot: nothing may be read or
# written through what the module places there.
printf 'SECRET-FIRST-LINE-OF-A-ROOT-FILE\nmore\n' >"$T/secret" && chmod 600 "$T/secret"
printf 'victim-original\n' >"$T/victim" && chmod 644 "$T/victim"
before=$(cat "$FRAGMENT")
rm -f "$PROPOSED" "$RESULT" && ln -s "$T/secret" "$PROPOSED" && chown -h "$NETNS_MODULE_UID" "$PROPOSED"
reload && fail "a proposal that is a link to a root file was taken"
lacks "a link as proposal: nothing of the root file reaches the result file" "$(cat "$RESULT" 2>&1)" SECRET-FIRST
lacks "and none of it reaches the reload's own output" "$(cat "$T/reload.out" "$T/reload.err")" SECRET-FIRST
check "and the installed file stays as it was" test "$(cat "$FRAGMENT")" = "$before"
rm -f "$PROPOSED"
desired other.example.com
ln -s "$T/victim" "$FRAGDIR/glassbox.new" && chown -h "$NETNS_MODULE_UID" "$FRAGDIR/glassbox.new"
reload || true
check "a planted glassbox.new link: the file it points to is untouched" test "$(cat "$T/victim")" = victim-original
check "and the installed file is a plain file with the new routes" \
    test -f "$FRAGMENT" -a ! -L "$FRAGMENT" -a "$(grep -c other.example.com "$FRAGMENT")" -ge 1
rm -f "$FRAGMENT" "$FRAGDIR/glassbox.new" && ln -s "$T/secret" "$FRAGMENT"
reload || true
check "glassbox.caddy as a link to a root file: the root file is untouched" \
    test "$(cat "$T/secret")" = "$(printf 'SECRET-FIRST-LINE-OF-A-ROOT-FILE\nmore')"
lacks "and nothing of it is copied into the installed file" "$(cat "$FRAGMENT")" SECRET-FIRST
lacks "or the result file" "$(cat "$RESULT")" SECRET-FIRST
check "and the link is replaced by a plain file" test -f "$FRAGMENT" -a ! -L "$FRAGMENT"

# --- the installed fragment is out of the module's reach (L10, FAIL-2) ----------------------
# The file Caddy imports is replaced by the module user: Caddy would load it at its next
# start, bypassing the parser and the assigned-names check; or swapped for an import of a
# root file between root's install and its validation, so Caddy's error quotes the file.
MODU=$NETNS_MODULE_UID
before=$(cat "$FRAGMENT")
as_uid "$MODU" sh -c "printf 'evil.example.org { file_server }
' >'$FRAGMENT'" 2>/dev/null
check "the module user cannot overwrite the installed fragment" test "$(cat "$FRAGMENT")" = "$before"
as_uid "$MODU" rm -f "$FRAGMENT" 2>/dev/null
check "or remove it" test -f "$FRAGMENT"
as_uid "$MODU" ln -s "$T/secret" "$FRAGDIR/glassbox.new" 2>/dev/null
check "or plant a link beside it" test ! -e "$FRAGDIR/glassbox.new" -a ! -L "$FRAGDIR/glassbox.new"
setpriv --reuid="$MODU" --regid="$MODU" --clear-groups -- sh -c "while :; do printf 'import $T/secret
' >'$FRAGMENT' 2>/dev/null; ln -sf '$T/secret' '$FRAGMENT' 2>/dev/null; done" 2>/dev/null &
RACE=$!
for i in 1 2 3 4 5 6; do
    reload || true
    lacks "a swap to an import of a root file leaks nothing into the result ($i)" "$(cat "$RESULT" 2>&1)" SECRET-FIRST
done
kill "$RACE" 2>/dev/null; wait "$RACE" 2>/dev/null; true
rm -f "$FRAGMENT"; reload || true
lacks "and the fragment is not the module's" "$(cat "$FRAGMENT" 2>&1)" evil.example.org

# --- a name unassigned stops being served, though the module keeps proposing it (I7) --------
printf "other.example.com
second.example.com
shop.example.com
" >"$ASSIGNED"
desired other.example.com second.example.com
reload || true
check "control: both names are served" wait_for 10 eval "[ \"\$(get second.example.com)\" = '200 marker-from-the-box' ]"
printf "other.example.com
shop.example.com
" >"$ASSIGNED"
reload && fail "the proposal with an unassigned name was taken"
has "the proposal is refused" "$(field message)" 'second.example.com is not assigned'
lacks "and the name is out of the installed file" "$(cat "$FRAGMENT")" second.example.com
has "while the assigned one stays" "$(cat "$FRAGMENT")" other.example.com
check "and Caddy no longer serves it" wait_for 10 eval "[ \"\$(get second.example.com)\" != '200 marker-from-the-box' ]"
check "while the assigned one still answers" test "$(get other.example.com)" = "200 marker-from-the-box"
chown "$MODU" "$ASSIGNED"
reload && fail "a list owned by the module user was believed"
has "a list not owned by root is refused" "$(field message)" 'cannot be used'
chown 0 "$ASSIGNED"
printf "other.example.com
shop.example.com
" >"$ASSIGNED"
chmod 644 "$ASSIGNED"
desired other.example.com

# --- a name root did not assign (§6, L10, I7) -----------------------------------------------
before=$(cat "$FRAGMENT")
desired other.example.com unassigned.example.com
reload && fail "a name nobody assigned was installed"
check "an unassigned name is refused" test "$(field result)" = failed
has "and said, with the command that assigns it" "$(field message)" 'unassigned.example.com is not assigned'
check "and nothing of the proposal is installed" test "$(cat "$FRAGMENT")" = "$before"
rm -f "$ASSIGNED"
desired other.example.com
reload && fail "a name was installed without any list of assigned names"
check "without the administrator's list nothing is taken (fail closed)" test "$(field result)" = failed
printf "other.example.com\nshop.example.com\n" >"$ASSIGNED"
chmod 644 "$ASSIGNED"

# --- an admin endpoint any local user can write (T26, H2) -----------------------------------
lab reconcile
desired other.example.com
check "a user of the machine cannot use the admin socket (mode)" \
    test "$(as_uid 65533 python3 -I -c '
import socket
s = socket.socket(socket.AF_UNIX)
try:
    s.connect("'"$SOCKET"'")
    print("connected")
except PermissionError:
    print("refused")' )" = refused
chmod 666 "$SOCKET"
reload && fail "a socket other users may write was accepted"
has "writable by any user: no ingress is applied, with the reason" "$(field message)" 'any user'
lacks "and the routes are taken out of the fragment" "$(cat "$FRAGMENT")" other.example.com
chmod 600 "$SOCKET"
reload 'localhost:2019' && fail "a network admin endpoint was accepted"
has "the default network endpoint is refused with the line to add" "$(field message)" 'admin unix//run/caddy/admin.sock'
reload && again=yes || again=no
check "control: the socket restored to 0600, the same proposal applies" test "$again" = yes
has "and the name is back" "$(cat "$FRAGMENT")" other.example.com

# --- Caddy gone: first with its socket file left behind, then without ----------------------
kill -KILL "$CADDY_PID" 2>/dev/null
wait "$CADDY_PID" 2>/dev/null
reload && fail "a reload without Caddy said ok"
has "a reload that Caddy does not take is said, with Caddy's own words" "$(field message)" 'did not reload'
has "and the installed file is the one from before" "$(cat "$FRAGMENT")" other.example.com
rm -f "$SOCKET"
reload && fail "a reload without Caddy's socket said ok"
has "without its socket it says Caddy is not running" "$(field message)" 'not running'
has "and the file is in place for its next start" "$(cat "$FRAGMENT")" other.example.com
lab reconcile
lab status
has "the module says the proxy did not take the names, with what to do (FAIL-3)" "$ANSWER" 'did not take the host names'
lab proxy
has "and nothing is confirmed (I6 c fails closed)" "$ANSWER" '"confirmed":null'

lab teardown
exec 8>&- 9<&-
wait "$LAB_PID" || fail "the fixture ended with an error"
if [ "$FAILED" -gt 0 ]; then
    sed 's/^/       | /' "$T/lab.err" | tail -30
    sed 's/^/       | /' "$T/reload.err" | tail -10
    sed 's/^/       | /' "$T/caddy/log" | tail -15
fi
umount "$T/ns/web" || fail "the namespace is let go"
kill "$NS" 2>/dev/null
finish
