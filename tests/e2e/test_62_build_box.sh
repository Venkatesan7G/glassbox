#!/bin/bash
# Phase 2, slice 5 (C1): projects that need downloads run with `glassbox run`
# (phase-2-design.md §4.6, §4.8) [USE-1, NET-5, SEC-1, SEC-7, TRN-3, FAIL-1,
# FAIL-2; T42, T50 registry part, T54].
#  - a Go project whose modules are not vendored gets a build box first; its
#    registry lines are asked like any outside access: without a person to
#    ask nothing is downloaded and nothing of the app starts (FAIL-1, FAIL-2);
#  - once approved, the build box downloads from the pretend Go module proxy
#    (TLS, trusted through --registry-ca) and the app runs with the modules;
#  - the build box got only go.mod and go.sum: no .env, .git or source
#    (T42); the app box never reaches the registry (T42, T54);
#  - an agent user's build box downloads without asking, logged as agent
#    freedom (T50); the same registry written as its app box's egress stays
#    closed and waits for the administrator (T54);
#  - a client cannot ask to be a build box, nor take another box's name.
. "$(dirname "$0")/netns_env.sh"
netns_env_enter "$@"
. "$(dirname "$0")/lib.sh"

HERE=$(cd "$(dirname "$0")" && pwd)
for tool in conntrack python3 go openssl; do
    command -v "$tool" >/dev/null || netns_fatal "$tool is not installed; test not run"
done
AGENT=65533
REGISTRY=93.184.0.20

# --- the pretend registry: a certificate authority, a TLS server, one module -----------------
R=$T/registry
mkdir -p "$R/files" "$R/mod"
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=glassbox test registry CA" \
    -keyout "$R/ca.key" -out "$R/ca.pem" >/dev/null 2>&1
openssl req -newkey rsa:2048 -nodes -subj "/CN=proxy.golang.org" -keyout "$R/server.key" \
    -out "$R/server.csr" >/dev/null 2>&1
printf 'subjectAltName=DNS:proxy.golang.org,DNS:sum.golang.org,DNS:pypi.org,DNS:files.pythonhosted.org,DNS:registry.npmjs.org\n' \
    >"$R/san.ext"
openssl x509 -req -in "$R/server.csr" -CA "$R/ca.pem" -CAkey "$R/ca.key" -CAcreateserial \
    -days 2 -extfile "$R/san.ext" -out "$R/server.pem" >/dev/null 2>&1
[ -s "$R/server.pem" ] || netns_fatal "the test certificates could not be made"
V=$R/files/example.com/greet/@v
mkdir -p "$V"
printf 'v1.0.0\n' >"$V/list"
printf '{"Version":"v1.0.0","Time":"2026-01-01T00:00:00Z"}\n' >"$V/v1.0.0.info"
printf 'module example.com/greet\n\ngo 1.22\n' >"$V/v1.0.0.mod"
python3 -I - "$V/v1.0.0.zip" <<'EOF'
import sys, zipfile
with zipfile.ZipFile(sys.argv[1], "w") as z:
    z.writestr("example.com/greet@v1.0.0/go.mod", "module example.com/greet\n\ngo 1.22\n")
    z.writestr("example.com/greet@v1.0.0/greet.go",
               'package greet\n\nfunc Hello() string { return "hello from the registry" }\n')
EOF
# go.sum lines for it, as the real proxy's would be (computed offline).
mkdir -p "$R/sum" && printf 'module sum\n\ngo 1.22\n' >"$R/sum/go.mod"
sums=$(cd "$R/sum" && GOPROXY="file://$R/files" GOSUMDB=off GOFLAGS=-mod=mod GOTOOLCHAIN=local \
    GOMODCACHE="$R/mod" GOPATH="$R/gopath" GOCACHE="$R/gocache" \
    go mod download -json example.com/greet@v1.0.0) || netns_fatal "the test module is not usable"
h1=$(printf '%s' "$sums" | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["Sum"])')
h1mod=$(printf '%s' "$sums" | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["GoModSum"])')

start_daemon $(netns_core_options) --socket-group 65534 --stop-grace-ms 1000 --agent-uid $AGENT \
    --registry-ca "$R/ca.pem"
netns_internet || { fail "the pretend internet starts"; finish; exit 1; }
in_internet ip address add $REGISTRY/24 dev eth0
in_internet ip address add 93.184.0.10/24 dev eth0
in_internet timeout 900 python3 -I "$HERE/net_probe.py" upstream "$T/upstream.log" \
    "$NETNS_INTERNET_ADDR" >"$T/upstream.out" 2>&1 </dev/null &
in_internet timeout 900 python3 -I "$HERE/fake_registry.py" "$R/files" "$R/server.pem" \
    "$R/server.key" $REGISTRY "$T/registry.log" >"$T/registry.out" 2>&1 </dev/null &
check "the pretend resolver is ready" wait_for 10 grep -q ready "$T/upstream.out"
check "the pretend registry is ready" wait_for 10 grep -q ready "$T/registry.out"
module_start "$BIN/glassbox-network" --plugin-dir "$NETNS_PLUGIN_DIR" \
    --upstream "$NETNS_INTERNET_ADDR:53" 2>>"$T/module.log"
check "the real module connects to the core" wait_for 10 grep -q 'connected to glassbox' "$T/module.log"

as() { _u=$1; shift; setpriv --reuid="$_u" --regid="$_u" --groups=65534 -- "$@"; }
ugb() { _u=$1; _c=$2; shift 2; as "$_u" timeout 300 "$BIN/glassbox" "$_c" --socket "$SOCK" "$@"; }
events() { as "$1" timeout 60 python3 "$HERE/api.py" "$SOCK" allevents; }
runs() { wait_for 60 eval "ugb $1 ps | awk -v b=$2 '\$1 == b && \$3 == \"running\"' | grep -q ."; }
# go_project <folder> <owner>: a Go app using example.com/greet, with secrets beside it.
go_project() {
    mkdir -p "$1/.git"
    printf 'module example.com/app\n\ngo 1.22\n\nrequire example.com/greet v1.0.0\n' >"$1/go.mod"
    printf 'example.com/greet v1.0.0 %s\nexample.com/greet v1.0.0/go.mod %s\n' "$h1" "$h1mod" \
        >"$1/go.sum"
    cat >"$1/main.go" <<'EOF'
package main

import (
	"fmt"
	"time"

	"example.com/greet"
)

func main() {
	fmt.Println(greet.Hello())
	time.Sleep(300 * time.Second)
}
EOF
    echo 'API_TOKEN=do-not-send' >"$1/.env"
    echo '[remote "origin"] url = https://token@example.com/x.git' >"$1/.git/config"
    echo 'private notes' >"$1/notes.txt"
    chown -R "$2:$2" "$1" && chmod -R a+rX "$1"
}
# The copy of a box, found by what it holds: the build box's has the module
# cache but no main.go.
build_copy() {
    for d in "$T"/data/boxes/*/app; do
        [ -d "$d/.glassbox-deps" ] && [ ! -e "$d/main.go" ] &&
            grep -q "example.com/app" "$d/go.mod" 2>/dev/null && { echo "$d"; return 0; }
    done
    return 1
}
mkdir -p "$T/projects/65534" "$T/projects/$AGENT"
chmod 755 "$T/projects" "$T/projects/65534" "$T/projects/$AGENT"

# --- a person, without a terminal: asked, so nothing is downloaded (§4.6, FAIL-1) ----------------
P=$T/projects/65534/goapp
mkdir -p "$P" && go_project "$P" 65534
has "check plans the download in a build box" "$(as 65534 "$BIN/glassbox" check "$P" 2>&1)" \
    "downloaded from the Go module proxy in a build box"
out=$(ugb 65534 run "$P" -d --restart never </dev/null 2>&1)
has "the run says the build box comes first" "$out" "first its dependencies are downloaded in box goapp-build"
has "the registry lines are shown as not approved" "$out" "goapp-build: egress proxy.golang.org:443/tcp"
has "they are shown as downloads" "$out" "downloads the app's dependencies"
has "the run is refused with the approve command" "$out" \
    "glassbox approve goapp-build egress proxy.golang.org:443/tcp --project goapp"
lacks "nothing of the app started" "$(ugb 65534 ps 2>&1 | awk '$1 == "goapp"')" "running"
equals "the registry got no request" "$(cat "$T/registry.log" 2>/dev/null)" ""
check "the closed registry line is a requires_human event (FAIL-1)" wait_for 10 eval \
    "events 65534 | grep -F 'denied.network|' | grep -qF 'goapp-build of project goapp: the line \"egress proxy.golang.org:443/tcp\" (to download dependencies) is not approved'"
check "and the app's refusal is an event" wait_for 10 eval \
    "events 65534 | grep -F 'box.start_failed|' | grep -qF 'needs proxy.golang.org:443/tcp'"

# --- approved: downloaded in the build box, the app runs with it (C1, USE-1) ---------------------
has "the person approves the module proxy" \
    "$(ugb 65534 approve goapp-build egress proxy.golang.org --project goapp 2>&1)" "approved"
has "and the checksum database" \
    "$(ugb 65534 approve goapp-build egress sum.golang.org --project goapp 2>&1)" "approved"
out=$(ugb 65534 run "$P" -d --restart never </dev/null 2>&1)
has "the run starts the app" "$out" "box goapp started"
check "the app runs" runs 65534 goapp
check "it uses the downloaded module" wait_for 60 eval \
    "ugb 65534 logs goapp 2>&1 | grep -qF 'hello from the registry'"
has "the build box reached the registry over TLS" "$(cat "$T/registry.log")" "/example.com/greet/@v/v1.0.0.zip"
has "by its name, as the build box's DNS allowed it" "$(awk '{print $2}' "$T/registry.log" | sort -u)" \
    "proxy.golang.org"
has "the build box's own output is kept" "$(ugb 65534 ps 2>&1 | awk '$1 == "goapp-build"')" "exited"

# --- what the build box saw (T42, SEC-1) ----------------------------------------------------------
B=$(build_copy)
check "the build box's copy is found" test -n "$B"
equals "it got go.mod and go.sum only (plus its download and the registry authority)" \
    "$(ls -A "$B" | LC_ALL=C sort | tr '\n' ' ')" ".glassbox-deps .glassbox-registry-ca.pem go.mod go.sum "
for secret in .env .git notes.txt main.go; do
    refute "T42: the build box never had $secret" test -e "$B/$secret"
done

# --- the app box has no registry access (T42, T54) ------------------------------------------------
# Its project has no glassbox.yaml: the app box has no network at all.
I=$(box_init goapp)
check "the app box is found" test -n "$I"
equals "the app box has loopback only" \
    "$(nsenter --net="/proc/${I:-0}/ns/net" -- ip -o link show | awk -F': ' '{ print $2 }' | tr '\n' ' ')" "lo "
has "it cannot connect to the registry" \
    "$(nsenter --net="/proc/${I:-0}/ns/net" -- timeout 20 python3 -I "$HERE/net_probe.py" tcp $REGISTRY 443)" \
    "blocked"

# --- Python: requirements.txt into /app/.venv, from the pretend PyPI (C1, USE-1) -------------------
if dpkg-query -W -f '${Status}' python3-venv 2>/dev/null | grep -q 'ok installed'; then
    mkdir -p "$R/files/simple/demo" "$R/files/packages"
    python3 -I - "$R/files/packages/demo-1.0-py3-none-any.whl" <<'EOF'
import sys, zipfile
with zipfile.ZipFile(sys.argv[1], "w") as z:
    z.writestr("demo/__init__.py", 'WORD = "hello from pypi"\n')
    z.writestr("demo-1.0.dist-info/METADATA", "Metadata-Version: 2.1\nName: demo\nVersion: 1.0\n")
    z.writestr("demo-1.0.dist-info/WHEEL",
               "Wheel-Version: 1.0\nGenerator: test\nRoot-Is-Purelib: true\nTag: py3-none-any\n")
    z.writestr("demo-1.0.dist-info/RECORD", "")
EOF
    sha=$(sha256sum "$R/files/packages/demo-1.0-py3-none-any.whl" | awk '{print $1}')
    printf '<html><body><a href="https://files.pythonhosted.org/packages/demo-1.0-py3-none-any.whl#sha256=%s">demo-1.0-py3-none-any.whl</a></body></html>\n' \
        "$sha" >"$R/files/simple/demo/index.html"
    Y=$T/projects/65534/pyapp
    mkdir -p "$Y/.git"
    echo 'demo==1.0' >"$Y/requirements.txt"
    printf 'import demo, time\nprint(demo.WORD, flush=True)\ntime.sleep(300)\n' >"$Y/main.py"
    echo 'API_TOKEN=do-not-send' >"$Y/.env"
    chown -R 65534:65534 "$Y" && chmod -R a+rX "$Y"
    has "check plans the download for Python" "$(as 65534 "$BIN/glassbox" check "$Y" 2>&1)" \
        "downloaded from PyPI in a build box"
    out=$(ugb 65534 run "$Y" -d --restart never </dev/null 2>&1)
    has "without approval the Python run is refused" "$out" \
        "glassbox approve pyapp-build egress pypi.org:443/tcp --project pyapp"
    ugb 65534 approve pyapp-build egress pypi.org --project pyapp >/dev/null 2>&1
    ugb 65534 approve pyapp-build egress files.pythonhosted.org --project pyapp >/dev/null 2>&1
    out=$(ugb 65534 run "$Y" -d --restart never </dev/null 2>&1)
    has "approved, the Python app starts" "$out" "box pyapp started"
    check "it imports what pip installed in the build box" wait_for 60 eval \
        "ugb 65534 logs pyapp 2>&1 | grep -qF 'hello from pypi'"
    has "pip fetched the wheel from the pretend PyPI" "$(cat "$T/registry.log")" \
        "/packages/demo-1.0-py3-none-any.whl"
    PB=
    for d in "$T"/data/boxes/*/app; do
        [ -d "$d/.venv" ] && [ ! -e "$d/main.py" ] && PB=$d
    done
    check "the Python build box's copy is found" test -n "$PB"
    equals "it got requirements.txt only (plus its venv and the registry authority)" \
        "$(ls -A "$PB" | LC_ALL=C sort | tr '\n' ' ')" ".glassbox-registry-ca.pem .venv requirements.txt "
else
    fail "python3-venv is not installed in the dev VM: the Python build was NOT tested"
fi

# --- Node.js: package.json into node_modules, from the pretend npm registry (C1, USE-1) ------------
if command -v npm >/dev/null; then
    mkdir -p "$R/files/tarballs"
    python3 -I - "$R/files" <<'EOF'
import base64, hashlib, io, json, sys, tarfile
root = sys.argv[1]
data = io.BytesIO()
with tarfile.open(fileobj=data, mode="w:gz") as t:
    for name, text in [("package/package.json",
                        '{"name":"greetpkg","version":"1.0.0","main":"index.js"}'),
                       ("package/index.js", 'exports.hello = "hello from npm";\n')]:
        b = text.encode()
        info = tarfile.TarInfo(name); info.size = len(b); info.mode = 0o644
        t.addfile(info, io.BytesIO(b))
tgz = data.getvalue()
open(f"{root}/tarballs/greetpkg-1.0.0.tgz", "wb").write(tgz)
meta = {"name": "greetpkg", "dist-tags": {"latest": "1.0.0"},
        "versions": {"1.0.0": {"name": "greetpkg", "version": "1.0.0", "main": "index.js",
                               "dist": {"tarball": "https://registry.npmjs.org/tarballs/greetpkg-1.0.0.tgz",
                                        "shasum": hashlib.sha1(tgz).hexdigest(),
                                        "integrity": "sha512-" + base64.b64encode(hashlib.sha512(tgz).digest()).decode()}}}}
open(f"{root}/greetpkg", "w").write(json.dumps(meta))
EOF
    N=$T/projects/65534/nodeapp
    mkdir -p "$N"
    echo '{ "name": "nodeapp", "version": "1.0.0", "dependencies": { "greetpkg": "1.0.0" }, "scripts": { "start": "node server.js" } }' \
        >"$N/package.json"
    echo 'console.log(require("greetpkg").hello); setTimeout(() => {}, 300000);' >"$N/server.js"
    echo '//registry.npmjs.org/:_authToken=do-not-send' >"$N/.npmrc"
    chown -R 65534:65534 "$N" && chmod -R a+rX "$N"
    has "check plans the download for Node.js" "$(as 65534 "$BIN/glassbox" check "$N" 2>&1)" \
        "downloaded from the npm registry in a build box"
    ugb 65534 approve nodeapp-build egress registry.npmjs.org --project nodeapp >/dev/null 2>&1
    out=$(ugb 65534 run "$N" -d --restart never </dev/null 2>&1)
    has "the line can be approved only once the build box exists: the first run is refused" "$out" \
        "glassbox approve nodeapp-build egress registry.npmjs.org:443/tcp --project nodeapp"
    ugb 65534 approve nodeapp-build egress registry.npmjs.org --project nodeapp >/dev/null 2>&1
    out=$(ugb 65534 run "$N" -d --restart never </dev/null 2>&1)
    has "approved, the Node.js app starts" "$out" "box nodeapp started"
    check "it loads what npm installed in the build box" wait_for 60 eval \
        "ugb 65534 logs nodeapp 2>&1 | grep -qF 'hello from npm'"
    has "npm fetched the package from the pretend registry" "$(cat "$T/registry.log")" \
        "/tarballs/greetpkg-1.0.0.tgz"
    NB=
    for d in "$T"/data/boxes/*/app; do
        [ -d "$d/node_modules" ] && [ ! -e "$d/server.js" ] && NB=$d
    done
    check "the Node.js build box's copy is found" test -n "$NB"
    refute "T42: the build box never had the project's .npmrc (a registry token)" test -e "$NB/.npmrc"
    refute "nor the source" test -e "$NB/server.js"
else
    fail "npm is not installed in the dev VM: the Node.js build was NOT tested"
fi

# --- a box of the build box's name is never replaced ------------------------------------------------
# other-build is a box of the folder before it became a Go project.
Q=$T/projects/65534/other
mkdir -p "$Q" && chown 65534:65534 "$Q" && chmod 755 "$Q"
ugb 65534 run "$Q" --name other-build -d --restart never -- sleep 300 >/dev/null 2>&1
check "other-build runs" runs 65534 other-build
go_project "$Q" 65534
out=$(ugb 65534 run "$Q" --name other -d --restart never </dev/null 2>&1)
has "a run whose build box name is taken is refused" "$out" "exists already and is not the build box of other"
check "and the other box still runs" runs 65534 other-build

# --- a client cannot be a build box (SEC-7) -----------------------------------------------------
raw=$(as 65534 python3 -I - "$SOCK" "$P" <<'EOF'
import json, socket, sys
s = socket.socket(socket.AF_UNIX); s.settimeout(60); s.connect(sys.argv[1]); f = s.makefile("rwb")
def call(r):
    f.write(json.dumps(r).encode() + b"\n"); f.flush(); return json.loads(f.readline())
call({"op": "hello", "version": 1, "role": "human"})
spec = {"name": "fake-build", "project": "goapp", "source": sys.argv[2], "command": ["true"],
        "port": None, "restart": "never", "builds_for": "goapp",
        "build": {"ecosystem": "go", "packages": []}}
print(call({"op": "run", "request_id": "raw-build-1", "spec": spec}))
EOF
)
has "a run that says it is a build box is refused" "$raw" "glassbox makes those itself"

# --- an agent user: downloads without asking (T50); its app box gets no registry (T54) ------------
A=$T/projects/$AGENT/agentapp
mkdir -p "$A" && go_project "$A" $AGENT
printf '%s\n' 'format: 1' 'boxes:' '  agentapp:' '    egress: [proxy.golang.org]' >"$A/glassbox.yaml"
chown $AGENT:$AGENT "$A/glassbox.yaml"
out=$(as $AGENT timeout 300 "$BIN/glassbox" run "$A" -d --restart never --socket "$SOCK" </dev/null 2>&1)
has "the agent's run starts without a question" "$out" "box agentapp started"
check "the agent's app runs with the module" wait_for 60 eval \
    "ugb $AGENT logs agentapp 2>&1 | grep -qF 'hello from the registry'"
check "the download is logged as agent freedom (TRN-3)" wait_for 10 eval \
    "events 0 | grep -F 'grant.approved|' | grep -F 'agentapp-build' | grep -qF 'agent freedom'"
check "T54: the registry written as its app box's egress waits for the administrator" wait_for 10 eval \
    "events 0 | grep -F 'denied.network|' | grep -F 'agentapp of project agentapp' | grep -F 'proxy.golang.org' | grep -qF 'waits for the administrator'"
I=$(box_init agentapp)
gw=$(awk '/^nameserver/ { print $2 }' "/proc/${I:-0}/root/etc/resolv.conf")
has "T54: the agent's app box cannot look up the registry" \
    "$(nsenter --net="/proc/${I:-0}/ns/net" -- timeout 20 python3 -I "$HERE/net_probe.py" dns "$gw" proxy.golang.org)" \
    "rcode=5"
has "nor connect to it" \
    "$(nsenter --net="/proc/${I:-0}/ns/net" -- timeout 20 python3 -I "$HERE/net_probe.py" tcp $REGISTRY 443)" \
    "blocked"
has "the agent cannot take back its freedom's line, nor anyone by revoke" \
    "$(gb revoke agentapp-build egress proxy.golang.org --project agentapp --user $AGENT 2>&1)" \
    "may download from the standard registries without asking"

lacks "the core reported no failure of its own" "$(events 0 | grep '^core.error|')" "core.error"
module_stop
finish
