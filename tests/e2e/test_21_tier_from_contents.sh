#!/bin/bash
# RT2-3 (DESIGN §6.1, TRN-2): the core decides "not built here" from what the
# project holds, not from how the start command is spelled (test_98 covers
# the spellings). Also: the core only raises a tier, never lowers it.
. "$(dirname "$0")/lib.sh"
start_daemon

if ! command -v gcc >/dev/null; then
    fail "gcc is needed to build the program"
    finish
    exit
fi
printf '%s\n' '#include <stdio.h>' 'int main(void){ puts("tool"); return 0; }' >"$T/tool.c"
check "build a program on the machine" gcc -o "$T/tool" "$T/tool.c"
printf '%s\n' 'int answer(void){ return 42; }' >"$T/lib.c"
check "build a library on the machine" gcc -shared -fPIC -o "$T/libanswer.so" "$T/lib.c"

# Prints whether the stricter profile refused an uncommon socket family.
script='import socket
try:
    socket.socket(31, socket.SOCK_RAW, 0)
    print("bluetooth=allowed", flush=True)
except PermissionError:
    print("bluetooth=denied", flush=True)
except OSError:
    print("bluetooth=allowed", flush=True)
import time; time.sleep(30)'

# A program the start command never names, deep in the project.
p=$(project unnamed)
mkdir -p "$p/vendor/bin"
cp "$T/tool" "$p/vendor/bin/helper"
printf '%s\n' "$script" >"$p/main.py"
out=$(gb run "$p" -d --name unnamed -- python3 main.py 2>&1)
has "TRN-2 a program anywhere in the project gives the badge" "$out" "namespace (weaker)"
check "it runs" wait_for 20 logs_have unnamed bluetooth=
has "DESIGN 6.1 and the stricter profile" "$(gb logs unnamed)" bluetooth=denied
has "the reason names the program" "$(gb why unnamed)" "vendor/bin/helper"

# A library alone counts too: it can be loaded or run through the loader.
l=$(project library)
cp "$T/libanswer.so" "$l/libanswer.so"
printf '%s\n' "$script" >"$l/main.py"
has "TRN-2 a library of machine code gives the badge" \
    "$(gb run "$l" -d --name library -- python3 main.py 2>&1)" "namespace (weaker)"

# RT3-2: no header field after the ELF magic changes the decision. Byte 4
# (class) and byte 5 (byte order) are not read by the kernel's ELF loader;
# the program with them changed still runs on the machine.
for at in 4 5; do
    for value in 0 2 255; do
        b=$(project "hdr$at-$value")
        cp "$T/tool" "$b/tool"
        printf "\\$(printf '%03o' "$value")" | dd of="$b/tool" bs=1 seek="$at" conv=notrunc status=none
        printf '%s\n' "$script" >"$b/main.py"
        has "TRN-2 RT3-2 an ELF file with byte $at = $value gives the badge" \
            "$(gb run "$b" -d --name "hdr$at-$value" -- python3 main.py 2>&1)" "namespace (weaker)"
        gb rm "hdr$at-$value" >/dev/null 2>&1 || fail "rm hdr$at-$value"
    done
done
b=$(project byteorder)
cp "$T/tool" "$b/tool"
printf '\000' | dd of="$b/tool" bs=1 seek=5 conv=notrunc status=none
check "RT3-2 a program with byte 5 = 0 still runs on the machine" sh -c "'$b/tool' | grep -qx tool"
# An object file (not runnable alone) counts too: only the magic decides.
o=$(project object)
check "build an object file" gcc -c -o "$o/lib.o" "$T/lib.c"
printf '%s\n' "$script" >"$o/main.py"
has "TRN-2 an ELF object file gives the badge" \
    "$(gb run "$o" -d --name object -- python3 main.py 2>&1)" "namespace (weaker)"

# Control: a project of sources only keeps the ordinary profile.
c=$(project sources)
printf '%s\n' "$script" >"$c/main.py"
out=$(gb run "$c" -d --name sources -- python3 main.py 2>&1)
lacks "a project of sources only has no badge" "$out" "weaker"
check "it runs" wait_for 20 logs_have sources bluetooth=
has "and the ordinary profile" "$(gb logs sources)" bluetooth=allowed

# Never lowered: a client asking for the stronger tier keeps it.
u=$(project asked)
printf '%s\n' "$script" >"$u/main.py"
has "a client's untrusted request keeps the stronger tier" \
    "$(gb run "$u" -d --name asked --untrusted -- python3 main.py 2>&1)" "namespace (weaker)"

finish
