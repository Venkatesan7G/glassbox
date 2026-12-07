#!/bin/bash
# `glassbox run .` on standard projects with no configuration (USE-1), and
# the compatibility check (DESIGN §11.4).
. "$(dirname "$0")/lib.sh"

for tool in python3 node go java javac jar gcc unzip nsenter; do
    command -v $tool >/dev/null || fail "required tool is missing from the VM: $tool"
done
python3 -c 'import flask' 2>/dev/null || fail "python3-flask is missing from the VM"
start_daemon

# The page served on a port inside a box, asked from inside the box's network.
page() {
    init=$(box_init "$1") || return 1
    timeout 5 nsenter -t "$init" -n python3 -c \
        'import sys,urllib.request;print(urllib.request.urlopen("http://127.0.0.1:%s/" % sys.argv[1],timeout=3).read().decode())' "$2"
}
serves() { [ "$(page "$1" "$2")" = "$3" ]; }
# run_here <folder>: `glassbox run .` with nothing else.
run_here() { (cd "$1" && gb run . -d); }

expect_service() {
    name=$1 port=$2 answer=$3 dir=$4
    check "USE-1 $name: glassbox run . with no configuration" run_here "$dir"
    check "USE-1 $name: the app answers on port $port" wait_for 90 serves "$name" "$port" "$answer"
    has "$name: detected port is shown" "$(gb why "$name")" "port $port"
    equals "$name: still running" "$(state "$name")" running
}

p=$(project flask-app)
echo flask >"$p/requirements.txt"
cat >"$p/app.py" <<'EOF'
from flask import Flask
app = Flask(__name__)

@app.get("/")
def home():
    return "hello flask"
EOF
expect_service flask-app 5000 "hello flask" "$p"
has "the Flask server's own output is recorded" "$(gb logs flask-app 2>&1)" "Running on"

p=$(project venv-app)
python3 -m venv --without-pip "$p/.venv"
site=$(echo "$p"/.venv/lib/python3*/site-packages)
echo 'WORD = "hello venv"' >"$site/localdep.py"
mkdir -p "$site/localdep-1.0.dist-info"
echo localdep >"$p/requirements.txt"
cat >"$p/main.py" <<'EOF'
import localdep, time
print(localdep.WORD, flush=True)
time.sleep(60)
EOF
check "USE-1 Python with a virtual environment" run_here "$p"
check "the virtual environment's packages are used" wait_for 30 logs_have venv-app "hello venv"

# USE-1: programs of a virtual environment, as pip writes them: the first line
# names the Python by the project's folder on this machine.
for how in path name; do
    p=$(project venv-$how)
    python3 -m venv --without-pip "$p/.venv"
    printf '#!%s\nimport sys\nprint("tool ran with", sys.prefix, flush=True)\nimport time; time.sleep(30)\n' \
        "$p/.venv/bin/python" >"$p/.venv/bin/mytool"
    chmod 755 "$p/.venv/bin/mytool"
    : >"$p/requirements.txt"
    if [ $how = path ]; then cmd=.venv/bin/mytool; else cmd=mytool; fi
    echo "web: $cmd" >"$p/Procfile"
    check "USE-1 a venv program started by $how runs" gb run "$p" -d --restart never
    check "USE-1 it uses the environment ($how)" \
        wait_for 30 logs_have venv-$how "tool ran with /app/.venv"
    has "USE-1 the user's folder is unchanged ($how)" \
        "$(head -1 "$p/.venv/bin/mytool")" "#!$p/.venv/bin/python"
    check "stop it" gb rm venv-$how
done

p=$(project node-app)
cat >"$p/package.json" <<'EOF'
{ "name": "node-app", "scripts": { "start": "node server.js" } }
EOF
cat >"$p/server.js" <<'EOF'
require('http').createServer((q, r) => r.end('hello node')).listen(3000, () => console.log('listening'));
EOF
expect_service node-app 3000 "hello node" "$p"

p=$(project go-app)
printf 'module example.com/goapp\n\ngo 1.22\n' >"$p/go.mod"
cat >"$p/main.go" <<'EOF'
package main

import (
	"fmt"
	"net/http"
)

func main() {
	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "hello go") })
	fmt.Println("listening")
	panic(http.ListenAndServe(":8080", nil))
}
EOF
expect_service go-app 8080 "hello go" "$p"
refute "the Go build wrote nothing into the project" test -e "$p/glassbox-app"

java_source() {
    cat <<EOF
import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;

public class Main {
    public static void main(String[] args) throws Exception {
        HttpServer server = HttpServer.create(new InetSocketAddress($2), 0);
        server.createContext("/", exchange -> {
            byte[] body = "$1".getBytes();
            exchange.sendResponseHeaders(200, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        server.start();
        System.out.println("listening");
    }
}
EOF
}
p=$(project java-app)
java_source "hello java" 8081 >"$p/Main.java"
expect_service java-app 8081 "hello java" "$p"

p=$(project jar-app)
mkdir -p "$T/jarbuild" "$p/target"
java_source "hello jar" 8082 >"$T/jarbuild/Main.java"
check "build a jar on the machine" sh -c "cd '$T/jarbuild' && javac -d out Main.java &&
    jar --create --file '$p/target/jar-app.jar' --main-class Main -C out ."
touch "$p/pom.xml"
mkdir -p "$p/src/main/java" && cp "$T/jarbuild/Main.java" "$p/src/main/java/"
expect_service jar-app 8082 "hello jar" "$p"

# A prebuilt program given directly.
cat >"$T/hello.c" <<'EOF'
#include <stdio.h>
int main(void) { puts("hello binary"); return 0; }
EOF
b=$(project single)
check "build a program on the machine" gcc -o "$b/hello-bin" "$T/hello.c"
echo secret >"$b/neighbour"
out=$(gb run "$b/hello-bin" --restart never 2>&1)
equals "a single program runs and its exit status is returned" "$?" 0
has "its output is shown" "$out" "hello binary"
p=$(project exit-status)
echo 'raise SystemExit(7)' >"$p/main.py"
gb run "$p" --restart never >/dev/null 2>&1
equals "run returns the app's exit status" "$?" 7
check "only the program itself is copied, not its folder" sh -c \
    "$(printf '%s' "'$BIN/glassbox' run --socket '$SOCK' --name lister '$b/hello-bin' --restart never -- sh -c 'ls /app' 2>/dev/null | grep -qx hello-bin")"
lacks "neighbouring files stay outside" "$(gb logs lister)" neighbour

p=$(project procfile)
echo 'web: echo from-procfile && sleep 30' >"$p/Procfile"
check "a Procfile is understood" run_here "$p"
check "the Procfile command runs" wait_for 20 logs_have procfile from-procfile

# check: marks and fixes, without needing the service.
out=$("$BIN/glassbox" check "$T/projects/flask-app" 2>&1)
equals "check succeeds for a runnable app" "$?" 0
has "check reports the machine" "$out" "This machine"
has "check reports cgroup support" "$out" "cgroup v2"
has "check reports Landlock" "$out" "Landlock file access rules (version 1)"
has "check reports the missing KVM with a mark" "$out" "No KVM"
has "check gives a fix" "$out" "Fix:"
has "check names the start command" "$out" "Start command:"
p=$(project unbuilt)
echo '<project/>' >"$p/pom.xml"
out=$("$BIN/glassbox" check "$p" 2>&1)
equals "check fails for an unbuilt Maven project" "$?" 1
has "and says how to fix it" "$out" "Build it first"
out=$("$BIN/glassbox" check "$T/projects/jar-app" 2>&1)
has "check reads the Java class version" "$out" "needs Java 17"
out=$("$BIN/glassbox" check "$b/hello-bin" 2>&1)
has "check reads the program's glibc need" "$out" "glibc"
out=$(gb run "$p" 2>&1)
equals "run refuses what cannot run" "$?" 1
has "FAIL-1 the refusal is recorded as an event" "$(gb why unbuilt 2>&1; "$BIN/glassbox" ps --socket "$SOCK"; grep unbuilt "$T/daemon.log")" "box.start_failed"

finish
