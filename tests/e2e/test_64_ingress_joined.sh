#!/bin/bash
# Phase 2, spec-checker FAIL 5 of 2026-12-07 (phase-2-design.md §3 I6 c, I7,
# §6, §7; C13) [NET-6, NET-8, SEC-7, FAIL-1, FAIL-2, L10, I6, I7]: the REAL
# core and the REAL network module together, with a real Caddy and the real
# root oneshot `glassbox-proxy-reload`, run by hand where the path unit would.
#  - the core writes the assigned host names (`<data dir>/ingress-hosts`, root,
#    0644; ports left out) at start and on every assign and unassign; a list
#    that cannot be written is a core.error and the administrator's error,
#    never swallowed; an unassigned name leaves the list;
#  - a glassbox.yaml ingress line, assigned by root and approved by the person,
#    reaches the module; the module (not root) writes the proposal; the oneshot
#    installs it; a request through Caddy reaches the box;
#  - the module's real counters show in `glassbox network` and Activity (C13);
#  - after `rm`, the box's address stays held past the hold until a real proxy
#    confirmation names a later generation, and is freed after it (I6 c).
. "$(dirname "$0")/netns_env.sh"
netns_env_enter "$@"
. "$(dirname "$0")/lib.sh"

HERE=$(cd "$(dirname "$0")" && pwd)
for tool in caddy curl python3 cargo; do
    command -v "$tool" >/dev/null || netns_fatal "$tool is not installed; test not run"
done
(cd "$HERE/../.." && cargo build -q -p paddock-network --bin glassbox-network --bin glassbox-proxy-reload) ||
    netns_fatal "the network module or the reload program does not build"
RELOAD=$BIN/glassbox-proxy-reload
U=65534
PROXY=65520
HOLD=15
core() { start_daemon $(netns_core_options) --socket-group 65534 --stop-grace-ms 1000 \
    --release-hold-seconds $HOLD; }
core
HOSTS=$T/data/ingress-hosts
mkdir -p "$T/lab" "$T/caddy" "$T/installed"
chmod 755 "$T" /srv/glassbox-e2e
chown "$NETNS_MODULE_UID" "$T/lab" && chown "$PROXY" "$T/caddy"
chmod 755 "$T/lab" "$T/caddy" "$T/installed"
PROPOSED=$T/lab/proposed.caddy
FRAGMENT=$T/installed/glassbox.caddy # root-only folder (L10)
RESULT=$T/lab/result
SOCKET=$T/caddy/admin.sock

as() { _u=$1; shift; setpriv --reuid="$_u" --regid="$_u" --groups=65534 -- "$@"; }
ugb() { _u=$1; _c=$2; shift 2; as "$_u" timeout 90 "$BIN/glassbox" "$_c" --socket "$SOCK" "$@" </dev/null; }
events() { timeout 60 python3 "$HERE/api.py" "$SOCK" allevents; }
names() { grep -v '^#' "$HOSTS" | tr '\n' ' '; }
reload() {
    timeout 60 "$RELOAD" --proposed "$PROPOSED" --fragment "$FRAGMENT" --result "$RESULT" \
        --assigned "$HOSTS" --caddyfile "$T/caddy/Caddyfile" --admin "unix/$SOCKET" \
        >"$T/reload.out" 2>"$T/reload.err"
}
field() { python3 -I -c 'import json,sys; v=json.load(open(sys.argv[1]))[sys.argv[2]]; print(v if isinstance(v,str) else json.dumps(v))' "$RESULT" "$1"; }
get() {
    _c=$(curl -sk --max-time 5 --resolve "$1:8443:127.0.0.1" -o "$T/body" -w '%{http_code}' \
        "https://$1:8443/") || return 1
    echo "$_c $(cat "$T/body")"
}
addr_state() { # the state of the net_boxes row holding address $1, from the core's own file
    python3 -I -c 'import sqlite3, sys
c = sqlite3.connect("file:" + sys.argv[1] + "?mode=ro", uri=True)
print(" ".join(r[0] for r in c.execute("SELECT state FROM net_boxes WHERE address=?", (sys.argv[2],))))' \
        "$T/data/state.db" "$1"
}

# --- the list of assigned names, written by the core at start (§6, L10) --------------------
check "the core wrote the list at start" test -f "$HOSTS" -a ! -L "$HOSTS"
equals "root's, mode 0644" "$(stat -c '%u %a' "$HOSTS")" "0 644"
equals "with no name yet" "$(names)" ""

# --- Caddy as the proxy's user, importing the installed fragment ----------------------------
cat >"$T/caddy/Caddyfile" <<EOF
{
	admin unix/$SOCKET
	local_certs
	http_port 8080
	https_port 8443
}
import $FRAGMENT
EOF
echo "# nothing yet" >"$FRAGMENT"
chmod 644 "$T/caddy/Caddyfile" "$FRAGMENT"
setpriv --reuid=$PROXY --regid=$PROXY --clear-groups -- env XDG_CONFIG_HOME="$T/caddy" \
    XDG_DATA_HOME="$T/caddy" caddy run --config "$T/caddy/Caddyfile" --adapter caddyfile \
    </dev/null >"$T/caddy/log" 2>&1 &
CADDY_PID=$!
check "Caddy starts with its admin socket" wait_for 15 test -S "$SOCKET"

# --- the real module, as its own user ---------------------------------------------------------
MODLOG=$T/module.log
module_start "$BIN/glassbox-network" --plugin-dir "$NETNS_PLUGIN_DIR" --upstream 192.0.2.1:53 \
    --ingress-file "$PROPOSED" --proxy-result "$RESULT" --proxy-uid $PROXY 2>>"$MODLOG"
check "the module connects" wait_for 15 grep -q 'connected to glassbox' "$MODLOG"

# --- a project with a way in ----------------------------------------------------------------
mkdir -p "$T/projects/$U" && chmod 755 "$T/projects" "$T/projects/$U"
D=$T/projects/$U/shop
mkdir -p "$D"
cat >"$D/app.py" <<'EOF'
import http.server
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        b = b"marker-from-the-box\n"
        self.send_response(200)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)
    def log_message(self, *a):
        print("served", flush=True)
print("started", flush=True)
http.server.HTTPServer(("0.0.0.0", 8000), H).serve_forever()
EOF
echo 'web: exec python3 -u app.py' >"$D/Procfile"
printf '%s\n' 'format: 1' 'boxes:' '  web:' '    listens: [8000]' '    ingress: [shop.example.com]' \
    >"$D/glassbox.yaml"
chown -R $U:$U "$D" && chmod -R a+rX "$D"
check "web starts" ugb $U run "$D" --project shop --name web -d --restart never
check "web runs" wait_for 20 eval "ugb $U logs web --project shop 2>&1 | grep -q started"
view() { (cd "$D" && ugb $U network 2>&1); }
web_addr=$(view | grep -o 'address 10\.213\.[0-9.]*' | head -1 | cut -d' ' -f2)
check "web has an address" test -n "$web_addr"

# --- root assigns; the list follows (I7, §6) --------------------------------------------------
has "root assigns the name" "$(gb ingress assign shop.example.com --user $U 2>&1)" "assigned to user $U"
has "and a port" "$(gb ingress assign 2222 --user $U 2>&1)" "assigned to user $U"
equals "the list holds the name, not the port" "$(names)" "shop.example.com "
equals "still root's, mode 0644, a plain file" "$(stat -c '%u %a %F' "$HOSTS")" "0 644 regular file"
has "the person approves the way in" "$(ugb $U approve web ingress shop.example.com --project shop 2>&1)" open

# --- the module proposes, the oneshot installs, Caddy reaches the box (NET-6) ----------------
check "the module proposes a site for the name" wait_for 20 grep -q 'shop.example.com {' "$PROPOSED"
equals "the proposal is the module's file, not root's" "$(stat -c %u "$PROPOSED")" "$NETNS_MODULE_UID"
reload || true
equals "the oneshot takes it" "$(field result)" ok
has "and installs the name" "$(cat "$FRAGMENT")" shop.example.com
check "a request through Caddy reaches the box (NET-6)" \
    wait_for 15 eval "[ \"\$(get shop.example.com)\" = '200 marker-from-the-box' ]"
gen1=$(field generation)
for i in 1 2 3 4 5; do get shop.example.com >/dev/null; done

# --- the module's counters in the network view and Activity (C13, NET-8) ---------------------
check "glassbox network shows the module's counters for web" wait_for 30 eval \
    "view | grep -Eq 'in use: sent [1-9][0-9]* packets'"
activity() {
    as $U timeout 60 python3 -I -c 'import json, socket, sys
s = socket.socket(socket.AF_UNIX); s.settimeout(60); s.connect(sys.argv[1]); f = s.makefile("rwb")
def call(r):
    f.write(json.dumps(r).encode() + b"\n"); f.flush(); return json.loads(f.readline())
call({"op": "hello", "version": 1, "role": "human"})
a = call({"op": "activity", "project": "shop"})
print(" ".join("%s>%s:%s=%d" % (e["peer"], e["to"], e["port"], e["packets"])
               for e in a.get("edges", []) if e["kind"] == "ingress"))' "$SOCK"
}
check "Activity shows the way in used, counted by the module (C13)" wait_for 30 eval \
    "activity | grep -Eq 'shop.example.com>web:8000=[1-9]'"

# --- a list that cannot be written is an event and an error (FAIL-1, FAIL-2) -----------------
mv "$HOSTS" "$T/hosts.kept" && mkdir "$HOSTS" && : >"$HOSTS/x"
out=$(gb ingress assign other.example.com --user $U 2>&1)
has "the assignment says the list was not written" "$out" "could not write the assigned host names"
check "and it is a core.error in glassbox's history" wait_for 10 eval \
    "events | grep -F 'core.error|' | grep -qF 'write the assigned host names'"
rm -rf "$HOSTS" && mv "$T/hosts.kept" "$HOSTS"
has "assigning the same again" "$(gb ingress assign other.example.com --user $U 2>&1)" "already assigned"
equals "writes the list again, with both names (REL-3)" "$(names)" "other.example.com shop.example.com "
has "root takes one back" "$(gb ingress unassign other.example.com 2>&1)" "no longer assigned"
equals "and it leaves the list" "$(names)" "shop.example.com "

# --- an address is freed only after a real proxy confirmation (I6 c) -------------------------
check "web is removed" ugb $U rm web --project shop
check "its address is held (I6 a)" wait_for 10 eval "[ \"\$(addr_state $web_addr)\" = released ]"
check "the module proposes the file without the name" wait_for 20 eval \
    "! grep -q 'shop.example.com {' '$PROPOSED'"
sleep $((HOLD + 5))
equals "past the hold, unconfirmed by the proxy, it is still held (I6 c)" "$(addr_state "$web_addr")" released
reload || true
equals "the oneshot takes the proposal without the name" "$(field result)" ok
check "for a later generation" test "$(field generation)" != "$gen1"
check "then the address is freed (I6 c)" wait_for 30 eval "[ \"\$(addr_state $web_addr)\" = free ]"

# --- the list is written at core start from the assignments ----------------------------------
module_stop
stop_daemon
rm -f "$HOSTS"
core
equals "a lost list is written again at start" "$(names)" "shop.example.com "

if [ "$FAILED" -gt 0 ]; then
    sed 's/^/       | /' "$MODLOG" | tail -30
    sed 's/^/       | /' "$T/reload.err" | tail -10
    sed 's/^/       | /' "$T/caddy/log" | tail -15
    tail -20 "$T/daemon.log" | sed 's/^/       | /'
fi
kill "$CADDY_PID" 2>/dev/null
wait "$CADDY_PID" 2>/dev/null
finish
