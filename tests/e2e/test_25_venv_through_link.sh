#!/bin/bash
# C7 (USE-1): a virtual environment whose programs name their Python through
# another name of the project folder (a link above the project) starts, and
# the box sees no more than it needs (SEC-1): the core points such programs
# at /app (test_20), and the closure has the system's Python.
# Cases: run through the link with programs naming the link; run through the
# real path with programs naming the link; run through the link with
# programs naming the real path. Control: a program naming a Python that is
# not the project's venv still gets the warning and does not run.
. "$(dirname "$0")/lib.sh"
start_daemon

mkdir -p "$T/real"
ln -s "$T/real" "$T/alias"

# $1 name, $2 folder name the venv programs name (alias|real)
venv_project() {
    v=$T/real/$1
    mkdir -p "$v"
    python3 -m venv --without-pip "$v/.venv"
    printf '#!%s\nimport sys\nprint("venv program ran", sys.prefix, flush=True)\nimport time; time.sleep(30)\n' \
        "$T/$2/$1/.venv/bin/python" >"$v/.venv/bin/hello"
    chmod 755 "$v/.venv/bin/hello"
    echo "web: .venv/bin/hello" >"$v/Procfile"
}

# name, folder the programs name, path the project is run through
case_of() {
    venv_project "$1" "$2"
    out=$(gb run "$T/$3/$1" -d --name "$1" --restart never 2>&1)
    lacks "$1: no warning that the box lacks the venv's Python" "$out" "which a box does not have"
    if wait_for 20 logs_have "$1" "venv program ran"; then
        pass "USE-1 $1: the venv program runs"
    else
        fail "USE-1 $1: the venv program runs" "$out
$(gb why "$1" 2>&1 | tail -15)"
    fi
    has "$1: inside the box the venv is /app/.venv" "$(gb logs "$1" 2>&1)" "/app/.venv"
    gb rm "$1" >/dev/null 2>&1
}
case_of viaalias alias alias
case_of realrun alias real
case_of namesreal real alias

# SEC-1: the box sees the project as /app and nothing of the folders above.
venv_project above alias
gb run "$T/alias/above" -d --name above --restart never -- \
    /bin/sh -c "ls $T 2>&1; ls /app/.venv/bin/python && echo seen-python; exec sleep 30" >/dev/null 2>&1
check "the box ran" wait_for 20 logs_have above seen-python
lacks "SEC-1 the folders above the project are not in the box" "$(gb logs above 2>&1)" "alias"
gb rm above >/dev/null 2>&1

# Control: a program naming another venv's Python (not this project's).
mkdir -p "$T/other"
python3 -m venv --without-pip "$T/other/.venv"
c=$T/real/control
mkdir -p "$c"
printf '#!%s\nprint("control ran", flush=True)\n' "$T/other/.venv/bin/python" >"$c/tool"
chmod 755 "$c/tool"
echo "web: ./tool" >"$c/Procfile"
out=$(gb run "$c" -d --name control --restart never 2>&1)
has "a Python outside the project still gets the warning" "$out" "which a box does not have"
sleep 3
lacks "and that program does not run" "$(gb logs control 2>&1)" "control ran"

finish
