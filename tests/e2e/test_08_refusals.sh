#!/bin/bash
# TRN-1: refused files and connections produce denied.file / denied.network
# events with a plain-language reason and a fix: hidden files, read-only
# mounts, Landlock refusals and refused connections. Repeats are counted, not
# repeated; ordinary misses are not reported; a flood does not bury a secret.
# The refusals themselves are the kernel's (SEC-1, SEC-3): the same attempts
# are checked to fail.
. "$(dirname "$0")/lib.sh"
here=$(cd "$(dirname "$0")" && pwd)
start_daemon

events() { python3 "$here/api.py" "$SOCK" events "$1"; }
# kind_has <events> <kind> <text>: an event of that kind mentions the text
kind_has() {
    if printf '%s\n' "$2" | grep -F -- "$4" | grep -q "^$3|"; then
        pass "$1"
    else
        fail "$1 (no $3 event with: $4)" "$(printf '%s\n' "$2" | cut -c1-200)"
    fi
}
count_of() { printf '%s\n' "$1" | grep -cF -- "$2"; }

p=$(project refusals)
# Files on this machine that are not part of a Python box.
find /usr/include -maxdepth 2 -type f -name '*.h' | sort | head -300 >"$p/machine-files.txt"
check "the machine has files to look for" test "$(wc -l <"$p/machine-files.txt")" -ge 300
cat >"$p/main.py" <<'EOF'
import errno, os, socket, sys

def attempt(name, action):
    try:
        action()
        print(f"{name}=ok", flush=True)
    except OSError as e:
        print(f"{name}={errno.errorcode.get(e.errno, e.errno)}", flush=True)

def read(path):
    with open(path, "rb") as f:
        f.read(1)

def write(path):
    with open(path, "w") as f:
        f.write("x")

def connect(address, family=socket.AF_INET):
    with socket.socket(family, socket.SOCK_STREAM) as s:
        s.settimeout(3)
        s.connect(address)

attempt("hidden_secret", lambda: read("/etc/shadow"))
attempt("hidden_key", lambda: read("/root/.ssh/id_rsa"))
attempt("hidden_machine_file", lambda: read("/usr/bin/gcc"))
attempt("ordinary_miss", lambda: read("/usr/lib/glassbox-no-such-file-anywhere"))
attempt("read_only", lambda: write("/usr/glassbox-probe"))
attempt("read_only_root", lambda: os.mkdir("/glassbox-probe"))
attempt("file_rules", lambda: write("/proc/self/comm"))
attempt("network", lambda: connect(("192.0.2.1", 443)))
attempt("network_udp", lambda: socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(b"x", ("198.51.100.7", 53)))
attempt("local_network", lambda: connect(("127.0.0.1", 9)))
attempt("control_socket", lambda: connect("/var/run/docker.sock", socket.AF_UNIX))
os.makedirs("/app/a", exist_ok=True)
os.makedirs("/app/b", exist_ok=True)
write("/app/a/f")
attempt("moved", lambda: os.rename("/app/a/f", "/app/b/f"))
attempt("relative_secret", lambda: (os.chdir("/etc"), read("shadow")))
os.chdir("/app")
for _ in range(300):
    attempt("again", lambda: read("/etc/shadow"))
for path in open("/app/machine-files.txt").read().split():
    attempt("flood", lambda: read(path))
attempt("after_flood_secret", lambda: read("/etc/gshadow"))
print("refusals=done", flush=True)
EOF

check "run a box that tries refused things" gb run "$p" -d --restart never -- python3 /app/main.py
check "it finishes" wait_for 60 logs_have refusals refusals=done
out=$(gb logs refusals 2>/dev/null)
for line in hidden_secret=ENOENT hidden_key=ENOENT hidden_machine_file=ENOENT ordinary_miss=ENOENT \
    read_only=EROFS read_only_root=EROFS file_rules=EACCES network=ENETUNREACH \
    network_udp=ENETUNREACH local_network=ECONNREFUSED control_socket=ENOENT moved=EXDEV \
    relative_secret=ENOENT after_flood_secret=ENOENT; do
    has "the kernel refused it: $line" "$out" "$line"
done
check "the events are stored" wait_for 20 sh -c "python3 '$here/api.py' '$SOCK' events refusals | grep -q 'gshadow'"
ev=$(events refusals)

kind_has "TRN-1 hidden file: /etc/shadow" "$ev" denied.file "python3 in the box tried to read /etc/shadow"
kind_has "TRN-1 a secret is marked sensitive and needs a person" "$ev" "denied.file|sensitive|true" "/etc/shadow."
kind_has "TRN-1 hidden key file" "$ev" denied.file "tried to read /root/.ssh/id_rsa"
kind_has "TRN-1 a file of the machine not in the box" "$ev" "denied.file|neutral|false" \
    "tried to read /usr/bin/gcc, which is on this machine but not part of the box"
lacks "an ordinary miss is not reported" "$ev" glassbox-no-such-file-anywhere
kind_has "TRN-1 read-only mount" "$ev" denied.file "tried to create /usr/glassbox-probe, which is read-only"
kind_has "TRN-1 read-only top folder" "$ev" denied.file "tried to create /glassbox-probe, which is read-only"
kind_has "TRN-1 Landlock refusal" "$ev" denied.file "/comm. The box's file rules allow changes only in"
kind_has "TRN-1 refused connection" "$ev" denied.network "tried to connect to 192.0.2.1 port 443. Boxes have no network"
kind_has "TRN-1 refused datagram" "$ev" denied.network "connect to 198.51.100.7 port 53"
lacks "a local connection is not a refusal of glassbox" "$ev" "127.0.0.1 port 9"
kind_has "TRN-1 a machine control socket is isolation-breaking" "$ev" \
    "denied.file|isolation-breaking|true" "connect to /var/run/docker.sock"
kind_has "TRN-1 moving between folders (Landlock version 1)" "$ev" denied.file \
    "tried to rename /app/a/f to /app/b/f"
equals "TRN-1 a relative path is reported by its full name, once" \
    "$(printf '%s\n' "$ev" | grep -c '^denied.file.*in the box tried to read /etc/shadow')" 1
kind_has "repeats are counted into one event" "$ev" denied.file "more times: python3 tried to read /etc/shadow"
n=$(count_of "$ev" "which is on this machine but not part of the box")
if [ "$n" -ge 1 ] && [ "$n" -le 10 ]; then
    pass "a flood of machine files gives at most 10 single events ($n)"
else
    fail "flood events: $n"
fi
kind_has "the rest of the flood is counted with examples" "$ev" denied.file \
    "more tries to use files that are on this machine but not in the box, which are only counted here (for example /usr/"
kind_has "a secret after the flood still has its own event" "$ev" "denied.file|sensitive|true" "tried to read /etc/gshadow"
total=$(printf '%s\n' "$ev" | grep -c '^denied\.')
if [ "$total" -le 40 ]; then pass "no event flood ($total refusal events)"; else fail "event flood: $total"; fi
bad=$(printf '%s\n' "$ev" | grep '^denied\.' | awk -F'|' '$5 == "" || $4 == ""')
equals "USE-3 every refusal event has a reason and a fix" "$bad" ""
has "why shows the refusals" "$(gb why refusals 2>&1)" "[denied.file]"

# A refusal of the program's own /proc entry just before it ends is still
# explained: /proc/self names a process that is gone a moment later (TRN-1).
q=$(project quick)
printf '%s\n' 'try:' '    open("/proc/self/comm", "w").write("x")' 'except OSError as e:' \
    '    print("quick", e.errno, flush=True)' >"$q/main.py"
check "run a box that is refused its own /proc entry and ends at once" \
    gb run "$q" -d --restart never -- python3 /app/main.py
check "it ends after the refusal" wait_for 30 logs_have quick "quick 13"
check "TRN-1 that refusal still has its event" wait_for 10 sh -c \
    "python3 '$here/api.py' '$SOCK' events quick | grep '^denied.file|' | grep -qF \"/comm. The box's file rules allow changes only in\""

# A non-root program attaching to a box's control socket is refused and
# recorded (SEC-6). The socket's permissions are opened only for this test.
s=$(project sleeper)
echo 'import time; time.sleep(60)' >"$s/main.py"
check "start a box to attach to" gb run "$s" -d
shim=$(ls "$T"/run/shims/*.sock 2>/dev/null | head -1)
if [ -n "$shim" ]; then
    chmod 711 "$T/run/shims"
    chmod 666 "$shim"
    setpriv --reuid=65534 --regid=65534 --clear-groups python3 -c '
import socket, sys
s = socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); s.settimeout(2)
try: print(repr(s.recv(10)))
except OSError as e: print(e)' "$shim" >/dev/null 2>&1
    chmod 600 "$shim"
    chmod 700 "$T/run/shims"
    check "SEC-6 the refused attach is an event" wait_for 15 sh -c \
        "python3 '$here/api.py' '$SOCK' events sleeper | grep -q '^denied.api.*user 65534 tried to connect'"
else
    fail "no control socket of the box found" "$(ls -l "$T/run")"
fi
finish
