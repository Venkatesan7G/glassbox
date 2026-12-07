#!/bin/sh
# Run a command inside the disposable dev VM against a fresh copy of the repo.
#
#   sh scripts/vm.sh 'make test'
#   sh scripts/vm.sh 'make e2e'
#
# Run from Git Bash on the Windows host. The VM cannot see the host drives, so
# the repo is streamed in over a pipe. Build output stays in the VM. Cargo.lock
# is copied back so the resolved dependencies are kept with the source.
#
# Each checkout gets its own VM directory, /srv/<folder name>, so git worktrees
# do not overwrite each other.
set -eu

distro=${GLASSBOX_VM:-glassbox-dev}
repo=$(cd "$(dirname "$0")/.." && pwd)
name=$(basename "$repo")
export MSYS_NO_PATHCONV=1 WSL_UTF8=1

[ $# -eq 1 ] || { echo "usage: sh scripts/vm.sh '<command>'" >&2; exit 2; }
# the name is used in a path that gets deleted, so accept only plain names
case $name in
    ''|.*|*[!A-Za-z0-9._-]*) echo "vm.sh: unsupported folder name: $name" >&2; exit 2 ;;
esac
work=/srv/$name

# --exec passes arguments through without a second round of shell expansion
tar -C "$repo" --exclude=./target --exclude=./.git --exclude=./.claude -cf - . |
    wsl.exe -d "$distro" -u root --exec sh -c '
        set -eu
        test -f /etc/glassbox-dev-vm || { echo "not the dev VM" >&2; exit 1; }
        case $1 in /srv/?*) ;; *) echo "bad work directory: $1" >&2; exit 1 ;; esac
        rm -rf "$1/src"
        mkdir -p "$1/src"
        # -m: host file times can be older than the last build, which cargo would skip
        tar -C "$1/src" -xmf -' sh "$work"

status=0
wsl.exe -d "$distro" -u root --exec bash -lc \
    "cd $work/src && export CARGO_TARGET_DIR=$work/target && $1" || status=$?

lock=$(mktemp)
if wsl.exe -d "$distro" -u root --exec cat "$work/src/Cargo.lock" >"$lock" 2>/dev/null && [ -s "$lock" ]; then
    cp "$lock" "$repo/Cargo.lock"
fi
rm -f "$lock"

exit "$status"
