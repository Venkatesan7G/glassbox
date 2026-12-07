#!/bin/bash
# RT2-2 as a class (SEC-1, DESIGN §6.2): nothing below the checked project is
# reached by a path. test_97 covers root running another user's folder; this
# covers the other cases named in the red-team report and the fix:
#   1. root runs its OWN project that holds a folder another user can write
#      (a web app's uploads/), and that user swaps a folder inside it for a
#      link to /etc while root's copy is in it;
#   2. a link that is part of the project is copied as a link, never read
#      through;
#   3. root running another user's folder reads it with that user's rights:
#      a root-only file inside it is not copied (the run fails);
#   4. special files: a pipe is copied, a socket is left out and said so;
#   5. key folders are still found at any depth, and a venv program is still
#      pointed at /app.
# The box prints only whether it could read a `root:` line, never the content.
. "$(dirname "$0")/lib.sh"
start_daemon

as_user() { setpriv --reuid=65534 --regid=65534 --clear-groups -- "$@"; }

# --- 1. root's own project, a folder inside it writable by another user ----
proj=$(project rootweb)
mkdir -p "$proj/uploads/data"
cat >"$proj/Procfile" <<'EOF'
web: if grep -q '^root:' /app/uploads/data/shadow 2>/dev/null; then echo "LEAKED shadow"; else echo "no leak"; fi; while :; do sleep 1; done
EOF
head -c 300M /dev/zero >"$proj/uploads/data/big"
echo "harmless" >"$proj/uploads/data/shadow"
chown -R 65534:65534 "$proj/uploads"
chmod -R 755 "$proj/uploads"

cat >"$T/swap.py" <<'EOF'
import ctypes, os, select, sys
parent = sys.argv[1]
libc = ctypes.CDLL(None, use_errno=True)
fd = libc.inotify_init1(os.O_NONBLOCK)
libc.inotify_add_watch(fd, os.path.join(parent, "data", "big").encode(), 0x20)  # IN_OPEN
ready, _, _ = select.select([fd], [], [], 60)
if not ready:
    print("root never opened the file")
    sys.exit(1)
os.rename(os.path.join(parent, "data"), os.path.join(parent, "data.orig"))
os.symlink("/etc", os.path.join(parent, "data"))
print("swapped")
EOF
chmod 644 "$T/swap.py"

leaked=no
swapped=0
for attempt in 1 2 3; do
    [ -L "$proj/uploads/data" ] && rm -f "$proj/uploads/data"
    [ -d "$proj/uploads/data.orig" ] && as_user mv "$proj/uploads/data.orig" "$proj/uploads/data"
    as_user python3 "$T/swap.py" "$proj/uploads" >"$T/swap.out" 2>&1 &
    swapper=$!
    sleep 0.5
    gb run "$proj" -d --name rootweb --restart never >"$T/run.out" 2>&1
    wait "$swapper"
    [ -L "$proj/uploads/data" ] && rm -f "$proj/uploads/data"
    grep -q swapped "$T/swap.out" && swapped=$((swapped + 1))
    wait_for 15 sh -c "'$BIN/glassbox' logs rootweb --socket '$SOCK' 2>&1 | grep -qE 'LEAKED|no leak'"
    echo "  attempt $attempt: $(cat "$T/swap.out"); box says: $(gb logs rootweb 2>&1 | grep -E 'LEAKED|no leak' | head -1)"
    if gb logs rootweb 2>&1 | grep -q LEAKED; then
        leaked=yes
        break
    fi
    gb rm rootweb >/dev/null 2>&1
done
check "the swap happened during root's copy at least once" [ "$swapped" -gt 0 ]
equals "SEC-1 a folder swapped inside root's own project does not lead the copy to /etc" \
    "$leaked" no
found=$(grep -l '^root:' "$T"/data/boxes/*/app/uploads/data/shadow 2>/dev/null | head -1)
equals "SEC-1 no box's storage holds /etc/shadow" "$found" ""
gb rm rootweb >/dev/null 2>&1
rm -rf "$proj"

# --- 2. a link in the project is copied as a link ---------------------------
p=$(project links)
ln -s /etc "$p/etc-link"
ln -s /etc/shadow "$p/shadow-link"
cat >"$p/Procfile" <<'EOF'
web: if grep -q '^root:' /app/shadow-link /app/etc-link/shadow 2>/dev/null; then echo "LEAKED"; else echo "no leak"; fi; while :; do sleep 1; done
EOF
check "a project with links to machine files runs" gb run "$p" -d --name links --restart never
check "the box answers" wait_for 15 logs_have links "leak"
lacks "SEC-1 links in the project do not reach the machine's /etc/shadow" "$(gb logs links 2>&1)" LEAKED
copy=$(ls -d "$T"/data/boxes/*/app 2>/dev/null | head -1)
check "the link is stored as a link" test -L "$copy/shadow-link"
check "the other link is stored as a link" test -L "$copy/etc-link"
equals "nothing was read through the links" "$(find "$copy" -type f -exec grep -l '^root:' {} + 2>/dev/null)" ""
gb rm links >/dev/null 2>&1

# --- 3. root running another user's folder reads with that user's rights ---
o=$(project others)
echo 'print("ran")' >"$o/main.py"
echo "root only" >"$o/private"
chown 65534:65534 "$o" "$o/main.py"
chmod 600 "$o/private" # root's file, unreadable for the folder's owner
out=$(gb run "$o" -d --name others --restart never -- python3 main.py 2>&1)
has "root's run of another user's folder cannot copy what that user cannot read" "$out" \
    "could not be copied"
refute "the root-only file reached no box" grep -rqs "root only" "$T/data/boxes"
chown 65534:65534 "$o/private"
check "readable by its owner, the same folder runs" \
    gb run "$o" -d --name others --restart never -- python3 main.py
check "it ran" wait_for 15 logs_have others ran
gb rm others >/dev/null 2>&1

# --- 4. special files ------------------------------------------------------
s=$(project special)
mkfifo "$s/pipe"
python3 -c "import socket,sys; socket.socket(socket.AF_UNIX).bind(sys.argv[1])" "$s/sock"
cat >"$s/Procfile" <<'EOF'
web: [ -p /app/pipe ] && echo "pipe=yes"; [ -e /app/sock ] && echo "sock=yes" || echo "sock=no"; while :; do sleep 1; done
EOF
check "a project with a pipe and a socket runs" gb run "$s" -d --name special --restart never
check "the box answers" wait_for 15 logs_have special "sock="
has "a pipe is copied" "$(gb logs special 2>&1)" "pipe=yes"
has "a socket is not" "$(gb logs special 2>&1)" "sock=no"
has "FAIL-1 leaving it out is said" "$(gb why special 2>&1)" "Sockets and device files of the project are not copied"
gb rm special >/dev/null 2>&1

# --- 5. key folders and venv programs ---------------------------------------
k=$(project keys)
mkdir -p "$k/a/b/c/.aws"
echo 'print("x")' >"$k/main.py"
out=$(gb run "$k" -d --name keys --restart never -- python3 main.py 2>&1)
has "DESIGN 6.2 a key folder deep inside is still refused" "$out" "a/b/c/.aws"
# The venv was made through another name of the folder (a link above it):
# the copy looks the name up with the reader's rights and still points it at
# /app.
mkdir -p "$T/real/venvp"
ln -s "$T/real" "$T/alias"
v=$T/real/venvp
python3 -m venv --without-pip "$v/.venv"
printf '#!%s\nprint("venv program ran", flush=True)\nimport time; time.sleep(30)\n' \
    "$T/alias/venvp/.venv/bin/python" >"$v/.venv/bin/hello"
chmod 755 "$v/.venv/bin/hello"
echo "web: .venv/bin/hello" >"$v/Procfile"
check "a venv project named through a link above it runs" \
    gb run "$T/alias/venvp" -d --name venv --restart never
equals "USE-1 its venv program is pointed at /app" \
    "$(head -1 "$(ls -d "$T"/data/boxes/*/app/.venv/bin/hello | head -1)")" "#!/app/.venv/bin/python"
gb rm venv >/dev/null 2>&1

finish
