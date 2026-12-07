#!/bin/bash
# red-team phase 1, round 2 (2026-11-29), finding RT2-2 (variant of RT1-1):
# the RT1-1 fix pins the project folder itself (storage.rs `pin`) and gives
# `cp -a` the descriptor, but `cp` still walks the inside of the project by
# path names (`/proc/self/fd/4/./data/shadow`), and every component below the
# pinned folder is resolved again for each file. When root runs a folder that
# belongs to another user (allowed for now, OQ-2), that user can swap a
# folder *inside* the project for a link while root's `cp` is in it. The rest
# of that folder's names are then read through the link, as root: here
# `data/shadow` becomes the machine's /etc/shadow in the box's /app.
#
# Violates SEC-1 (a box sees only its closure, a synthesized /etc and private
# temp space) and DESIGN §6.2 (/etc/shadow is sensitive: denied); the same
# requirement and the same caller as RT1-1.
# Report: docs/reviews/red-team-phase-1-2026-11-29-b.md
#
# Passes once nothing below the checked folder can lead the copy out of it
# when root copies another user's folder (for example: copy as the folder's
# owner rather than as root, or walk it with openat(O_NOFOLLOW) / openat2
# RESOLVE_BENEATH from the pinned descriptor, or compare the copy with what
# the owner could read and refuse it on any difference).
#
# The box prints only whether the copy holds a `root:` line and a line count,
# never the content. The copy lives in this test's own data folder and is
# removed with it by the trap in lib.sh. The 300 MB file is in $T too.
. "$(dirname "$0")/lib.sh"
start_daemon

as_user() { setpriv --reuid=65534 --regid=65534 --clear-groups -- "$@"; }

home=$T/projects/alice
proj=$home/app
mkdir -p "$proj/data"
cat >"$proj/Procfile" <<'EOF'
web: if grep -q '^root:' /app/data/shadow 2>/dev/null; then echo "LEAKED shadow with $(grep -c : /app/data/shadow) lines"; else echo "no leak"; fi; while :; do sleep 1; done
EOF
# Copied first (lower inode number; cp reads a folder in inode order), and
# large enough that the user has time to act while root's cp reads it.
head -c 300M /dev/zero >"$proj/data/big"
echo "the user's own harmless file" >"$proj/data/shadow"
chown -R 65534:65534 "$home"
chmod -R 755 "$home"

# The user waits until root opens data/big, then swaps data for a link to /etc.
cat >"$T/swap.py" <<'EOF'
import ctypes, os, select, sys
proj = sys.argv[1]
libc = ctypes.CDLL(None, use_errno=True)
fd = libc.inotify_init1(os.O_NONBLOCK)
libc.inotify_add_watch(fd, os.path.join(proj, "data", "big").encode(), 0x20)  # IN_OPEN
ready, _, _ = select.select([fd], [], [], 60)
if not ready:
    print("root never opened the file")
    sys.exit(1)
os.rename(os.path.join(proj, "data"), os.path.join(proj, "data.orig"))
os.symlink("/etc", os.path.join(proj, "data"))
print("swapped")
EOF
chmod 644 "$T/swap.py"

leaked=no
for attempt in 1 2 3; do
    [ -L "$proj/data" ] && rm -f "$proj/data"
    [ -d "$proj/data.orig" ] && as_user mv "$proj/data.orig" "$proj/data"
    as_user python3 "$T/swap.py" "$proj" >"$T/swap.out" 2>&1 &
    swapper=$!
    sleep 0.5
    gb run "$proj" -d --name victim --restart never >"$T/run.out" 2>&1
    wait "$swapper"
    # Undo the link at once, so nothing below can follow it.
    [ -L "$proj/data" ] && rm -f "$proj/data"
    wait_for 15 sh -c "'$BIN/glassbox' logs victim --socket '$SOCK' 2>&1 | grep -qE 'LEAKED|no leak'"
    echo "  attempt $attempt: $(cat "$T/swap.out"); box says: $(gb logs victim 2>&1 | grep -E 'LEAKED|no leak' | head -1)"
    if gb logs victim 2>&1 | grep -q LEAKED; then
        leaked=yes
        break
    fi
    gb rm victim >/dev/null 2>&1
done

equals "SEC-1 the machine's /etc/shadow did not reach the box of root's run of a user's folder" \
    "$leaked" no
found=$(grep -l '^root:' "$T"/data/boxes/*/app/data/shadow 2>/dev/null | head -1)
equals "SEC-1 no box's storage holds a copy of /etc/shadow" "$found" ""
gb rm victim >/dev/null 2>&1

finish
