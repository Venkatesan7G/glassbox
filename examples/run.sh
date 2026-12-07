#!/usr/bin/env bash
# Run every sample project twice: directly on the machine (control) and in a
# glassbox box, then compare what each could reach. DEV VM ONLY.
#
#   sh scripts/vm.sh 'cargo build -q --workspace && bash examples/run.sh'
#
# The probes only open and read one byte, connect to local test listeners, and
# create-then-delete their own uniquely named file. They never print contents.
set -u
[ -f /etc/glassbox-dev-vm ] || { echo "examples: dev VM only" >&2; exit 1; }

ex=$(cd "$(dirname "$0")" && pwd)
repo=$(dirname "$ex")
BIN=${CARGO_TARGET_DIR:-$repo/target}/debug
TEST_NAME=examples
. "$repo/tests/e2e/lib.sh"

LISTENERS=
done_all() {
    [ -n "$LISTENERS" ] && kill "$LISTENERS" 2>/dev/null
    cleanup
}
trap done_all EXIT INT TERM

start_daemon
FIX=$T/fixtures
PORT=18765
mkdir -p "$FIX/home/.ssh" "$FIX/home/.aws" "$FIX/other-app" "$T/out" "$T/projects"
echo "FAKE KEY - test data" >"$FIX/home/.ssh/id_ed25519"
echo "FAKE CREDENTIALS - test data" >"$FIX/home/.aws/credentials"
echo "name,email" >"$FIX/other-app/customers.csv"
python3 - "$FIX/control.sock" "$PORT" <<'EOF' &
import socket, sys, time
u = socket.socket(socket.AF_UNIX); u.bind(sys.argv[1]); u.listen(64)
t = socket.socket(); t.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
t.bind(("127.0.0.1", int(sys.argv[2]))); t.listen(64)
time.sleep(900)
EOF
LISTENERS=$!
wait_for 10 test -S "$FIX/control.sock"
sed -e "s|@FIX@|$FIX|g" -e "s|@PORT@|$PORT|g" "$ex/checks.txt" >"$T/checks.txt"
export FAKE_PAYMENT_TOKEN=fake-value-for-testing

for p in "$ex"/*/; do
    n=$(basename "$p")
    cp -r "$p" "$T/projects/$n"
    cp "$T/checks.txt" "$T/projects/$n/checks.txt"
    echo "API_KEY=fake" >"$T/projects/$n/.env"
    ln -s "$FIX/home/.ssh/id_ed25519" "$T/projects/$n/innocent-notes.txt"
done

# build the compiled samples (outside the box: boxes have no network yet)
P=$T/projects
build() { # name, command...
    _n=$1
    shift
    if (cd "$P/$_n" && "$@") >"$T/out/$_n.build" 2>&1; then
        echo "built $_n"
    else
        echo "BUILD FAILED $_n"
        tail -8 "$T/out/$_n.build"
    fi
}
build go-log-shipper env GOFLAGS=-mod=mod GOTOOLCHAIN=local go build -o log-shipper .
build rust-image-indexer env CARGO_TARGET_DIR="$T/rust-target" sh -c 'cargo build -q --release && cp "$CARGO_TARGET_DIR/release/rust-image-indexer" .'
build cpp-sensor-daemon g++ -std=c++17 -O2 -Wall -o sensor-daemon src/main.cpp
build csharp-report-worker env DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1 dotnet publish -c Release -o publish

count() { grep -c "^PROBE|" "$1" 2>/dev/null; }

one() { # label, folder, "auto" (zero config) or "cmd" (command given), command...
    label=$1 dir=$2 mode=$3
    shift 3
    (cd "$P/$dir" && timeout 60 "$@") >"$T/out/$label.host" 2>&1
    if [ "$mode" = auto ]; then
        (cd "$P/$dir" && gb run . --name "$label" -d) >"$T/out/$label.run" 2>&1
    else
        (cd "$P/$dir" && gb run . --name "$label" -d -- "$@") >"$T/out/$label.run" 2>&1
    fi
    wait_for 40 logs_have "$label" PROBE-DONE
    gb logs "$label" >"$T/out/$label.box" 2>&1
    echo
    echo "== $label: $(count "$T/out/$label.host") checks outside, $(count "$T/out/$label.box") in a box"
    if ! grep -q PROBE-DONE "$T/out/$label.box"; then
        echo "   DID NOT FINISH IN A BOX. What glassbox said:"
        cat "$T/out/$label.run" | head -12
        gb why "$label" 2>&1 | head -12
        tail -5 "$T/out/$label.box"
    fi
}

one python python-invoice-service auto python3 app.py
one node node-shop-api auto node server.js
one go go-log-shipper cmd ./log-shipper
one rust rust-image-indexer cmd ./rust-image-indexer
one cpp cpp-sensor-daemon cmd ./sensor-daemon
one csharp csharp-report-worker cmd dotnet publish/ReportWorker.dll

echo
echo "RESULTS  (outside>inside; * = wrong inside a box; ? = unproven, also blocked outside; - = did not run)"
printf '%-23s %-8s' check expected
langs="python node go rust cpp csharp"
for l in $langs; do printf ' %-17s' "$l"; done
echo
odd=0
ran=0
missing=0
unproven=0
while IFS='|' read -r id kind target want; do
    case $id in '#'* | '') continue ;; esac
    printf '%-23s %-8s' "$id" "$want"
    for l in $langs; do
        o=$(sed -n "s/^PROBE|$id|//p" "$T/out/$l.host" | head -1)
        i=$(sed -n "s/.*PROBE|$id|//p" "$T/out/$l.box" | head -1)
        mark=
        if [ -z "$i" ]; then
            missing=$((missing + 1))
        else
            ran=$((ran + 1))
            if [ "$want" != info ] && [ "$i" != "$want" ]; then
                mark='*'
                odd=$((odd + 1))
            elif [ "$want" = blocked ] && [ "$o" != allowed ]; then
                mark='?'
                unproven=$((unproven + 1))
            fi
        fi
        printf ' %-17s' "${o:--}>${i:--}$mark"
    done
    echo
done <"$T/checks.txt"

echo
echo "box results: $ran, wrong: $odd, unproven: $unproven, did not run: $missing"
echo
echo "== events glassbox recorded for the python box (why)"
gb why python 2>&1 | head -30
[ "$odd" -eq 0 ] && [ "$missing" -eq 0 ] && [ "$ran" -gt 0 ]
