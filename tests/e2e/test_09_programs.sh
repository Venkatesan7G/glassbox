#!/bin/bash
# Prebuilt programs given as the start command get their libraries (USE-1,
# SEC-1), and a crafted program cannot pull a file of the machine into a box:
# not by a library named by path, not by a library folder (RUNPATH) outside
# the project, not through a link (SEC-1). Exit code 127 is explained with
# the real reason (USE-3). Also: Node with node_modules, Go with vendor/, and
# a start script whose program is missing (USE-1).
. "$(dirname "$0")/lib.sh"
here=$(cd "$(dirname "$0")" && pwd)
for tool in g++ gcc node go; do
    command -v $tool >/dev/null || fail "required tool is missing from the VM: $tool"
done
start_daemon
mkdir -p "$T/outside"
echo "machine secret" >"$T/outside/secret"

# C++: libstdc++ is not part of a plain box.
p=$(project cpp)
cat >"$T/main.cpp" <<'EOF'
#include <iostream>
#include <string>
int main() { std::string s = "hello from c++"; std::cout << s << std::endl; return 0; }
EOF
check "build a C++ program on the machine" g++ -o "$p/sensor" "$T/main.cpp"
out=$("$BIN/glassbox" check "$p" -- ./sensor 2>&1)
has "USE-1 a C++ program given as the command runs" "$(gb run "$p" --name cpp --restart never -- ./sensor 2>&1; gb logs cpp 2>&1)" "hello from c++"
lacks "check reports no failure for it" "$out" "not installed"
has "TRN-2 a prebuilt program in a folder gets the badge" "$(gb ps)" "namespace (weaker)"

# A library the project brings, found through $ORIGIN.
p=$(project bundled)
mkdir -p "$p/lib"
echo 'int own(void) { return 42; }' >"$T/own.c"
printf '%s\n' '#include <stdio.h>' 'int own(void);' 'int main(void){ printf("own=%d\n", own()); return 0; }' >"$T/useown.c"
check "build a project library" gcc -shared -fPIC -Wl,-soname,libown.so -o "$p/lib/libown.so" "$T/own.c"
check "build a program using it" gcc -o "$p/app" "$T/useown.c" -L"$p/lib" -lown -Wl,-rpath,'$ORIGIN/lib'
out=$(gb run "$p" --name bundled --restart never -- ./app 2>&1)
has "a library inside the project is used" "$out" "own=42"

# SEC-1: a library named by its path on the machine.
p=$(project bypath)
check "build a library without a name" gcc -shared -fPIC -o "$T/outside/libevil.so" "$T/own.c"
check "build a program naming it by path" gcc -o "$p/app" "$T/useown.c" "$T/outside/libevil.so"
check "the program names the path" sh -c "readelf -d '$p/app' | grep -q 'Shared library: \[$T/outside/libevil.so\]'"
out=$("$BIN/glassbox" check "$p" -- ./app 2>&1)
has "SEC-1 check refuses a library named by path" "$out" "by its path"
out=$(gb run "$p" --name bypath --restart never -- ./app 2>&1)
equals "SEC-1 run refuses it too" "$?" 1

# SEC-1: a library folder outside the project, and a link out of it.
p=$(project runpath)
check "build a library called secret" gcc -shared -fPIC -Wl,-soname,secret -o "$T/outside/secret.so" "$T/own.c"
cp "$T/outside/secret.so" "$T/secret-lib"
check "build a program looking in a folder of the machine" \
    gcc -o "$p/app" "$T/useown.c" "$T/secret-lib" -Wl,-rpath,"$T/outside"
out=$("$BIN/glassbox" check "$p" -- ./app 2>&1)
has "SEC-1 a library folder of the machine is not used" "$out" "which a box never has"
p2=$(project linked)
ln -s "$T/outside" "$p2/lib"
check "build a program looking through a link" \
    gcc -o "$p2/app" "$T/useown.c" "$T/secret-lib" -Wl,-rpath,'$ORIGIN/lib'
out=$("$BIN/glassbox" check "$p2" -- ./app 2>&1)
has "SEC-1 a link out of the project is not followed for libraries" "$out" "needs secret, which is not installed"
# Asked directly, without the check: names only, never paths.
for lib in "../../$T/outside/secret" "/etc/shadow" "secret"; do
    out=$(python3 "$here/api.py" "$SOCK" raw "raw-$RANDOM" "$p" "$lib" /app/app 2>&1)
    lacks "SEC-1 the service refuses the library $lib" "$out" "started"
done
p3=$(project cmdlink)
ln -s "$T/outside/secret" "$p3/tool"
out=$("$BIN/glassbox" check "$p3" -- ./tool 2>&1)
has "a command leading out of the project is reported" "$out" "leads outside the project"
gb run "$p3" --name cmdlink --restart never -- sh -c 'cat /app/tool; ls -l /app' >"$T/cmdlink.out" 2>&1
lacks "SEC-1 the linked file's content is not in the box" "$(cat "$T/cmdlink.out"; gb logs cmdlink 2>&1)" "machine secret"
for f in "$T"/data/boxes/*/app; do
    if grep -rqs "machine secret" "$f"; then fail "SEC-1 a box's copy holds the machine file ($f)"; fi
done
pass "SEC-1 no box's copy holds the machine file"

# USE-3: exit 127 because of a missing library says which one.
p=$(project nolib)
cp "$T/../projects/cpp/sensor" "$p/sensor" 2>/dev/null || g++ -o "$p/sensor" "$T/main.cpp"
out=$(python3 "$here/api.py" "$SOCK" raw nolib "$p" "" /app/sensor 2>&1)
has "a box started without the library" "$out" "started"
check "it ends" wait_for 20 sh -c "'$BIN/glassbox' why nolib --socket '$SOCK' | grep -q 'exit code 127'"
why=$(gb why nolib)
has "USE-3 the reason names the missing library" "$why" "the library libstdc++.so.6 is not in the box"
lacks "USE-3 no misleading virtual environment advice" "$why" "virtual environment"

# A program file beside others, given on its own: only it is copied, and
# check says so.
echo "settings" >"$T/projects/cpp/sensor.conf"
out=$("$BIN/glassbox" check "$T/projects/cpp/sensor" 2>&1)
has "check says the folder's other files stay outside" "$out" "Only sensor is put in the box"

# USE-1 Node with node_modules, no network needed.
p=$(project node-modules)
mkdir -p "$p/node_modules/greeting"
echo 'module.exports = () => "hello from node_modules";' >"$p/node_modules/greeting/index.js"
echo '{ "name": "greeting", "version": "1.0.0", "main": "index.js" }' >"$p/node_modules/greeting/package.json"
echo '{ "name": "node-modules", "dependencies": { "greeting": "1.0.0" }, "scripts": { "start": "node index.js" } }' >"$p/package.json"
echo 'console.log(require("greeting")()); setTimeout(() => {}, 30000);' >"$p/index.js"
check "USE-1 a Node project with node_modules starts" sh -c "cd '$p' && '$BIN/glassbox' run . -d --socket '$SOCK'"
check "USE-1 its dependency is used" wait_for 30 logs_have node-modules "hello from node_modules"

# USE-1 Go with vendor/.
p=$(project go-vendor)
mkdir -p "$p/vendor/example.com/greet"
printf 'module example.com/app\n\ngo 1.22\n\nrequire example.com/greet v1.0.0\n' >"$p/go.mod"
printf '# example.com/greet v1.0.0\n## explicit\nexample.com/greet\n' >"$p/vendor/modules.txt"
printf 'package greet\n\nfunc Hello() string { return "hello from vendor" }\n' >"$p/vendor/example.com/greet/greet.go"
printf 'package main\n\nimport (\n\t"fmt"\n\t"time"\n\t"example.com/greet"\n)\n\nfunc main() { fmt.Println(greet.Hello()); time.Sleep(30 * time.Second) }\n' >"$p/main.go"
out=$("$BIN/glassbox" check "$p" 2>&1)
lacks "a vendored Go project is not told to vendor" "$out" "go mod vendor"
check "USE-1 a Go project with vendor/ starts" sh -c "cd '$p' && '$BIN/glassbox' run . -d --socket '$SOCK'"
check "USE-1 the vendored module is used" wait_for 90 logs_have go-vendor "hello from vendor"

# USE-1 a start script whose program is not installed (TypeScript).
p=$(project ts-app)
echo '{ "name": "ts-app", "scripts": { "start": "ts-node index.ts" } }' >"$p/package.json"
echo 'console.log("hi")' >"$p/index.ts"
out=$("$BIN/glassbox" check "$p" 2>&1)
has "check warns that ts-node is missing" "$out" "runs ts-node, which is neither in the project's node_modules nor installed"
has "and says how to fix it" "$out" "Run npm install"

finish
