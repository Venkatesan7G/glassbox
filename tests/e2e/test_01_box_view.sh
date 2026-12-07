#!/bin/bash
# What a box can see and do (SEC-1, SEC-2, SEC-3, SEC-4, TRN-1).
. "$(dirname "$0")/lib.sh"
here=$(cd "$(dirname "$0")" && pwd)

GLASSBOX_HOST_SECRET=hunter2
export GLASSBOX_HOST_SECRET
start_daemon

p=$(project probe)
cp "$here/probe.py" "$p/main.py"
mkdir -p "$T/secrets"
echo "top secret" >"$T/secrets/file"
# Removed however the script ends.
trap 'rm -f /tmp/glassbox-host-marker; cleanup' EXIT
touch /tmp/glassbox-host-marker

# A process, a TCP listener and an abstract socket on the machine.
cat >"$T/listener.py" <<'EOF'
import socket, sys, time
t = socket.socket(); t.bind(("0.0.0.0", 0)); t.listen(8)
u = socket.socket(socket.AF_UNIX); u.bind("\0glassbox-host-abstract"); u.listen(8)
print(t.getsockname()[1], flush=True)
time.sleep(600)
EOF
python3 "$T/listener.py" >"$T/port" &
listener=$!
wait_for 5 test -s "$T/port"
port=$(cat "$T/port")
ip=$(ip -4 -o addr show scope global | awk '{ split($4, a, "/"); print a[1]; exit }')
args="$T/secrets/file ${ip:-127.0.0.1} $port $listener syscalls"

# Control: on the machine itself the attempts work.
rm -f /tmp/written-by-box
control=$(python3 "$p/main.py" $args)
for line in read_shadow=read:64 read_secret=read:11 write_proc_comm=ok signal_host_process=ok \
    connect_host=ok connect_abstract=ok import_requests=imported sys_ptrace=ok \
    sys_userfaultfd=ok sys_vsock=ok sys_unshare_user=ok exists_host_tmp=yes env_secret=hunter2; do
    has "control on the machine: $line" "$control" "$line"
done
has "the control changes nothing on the machine" "$control" write_proc_sys=skipped
has "the control writes no file in /app" "$control" write_app=skipped
has "the control writes no file in /tmp" "$control" write_tmp=skipped
refute "the control left nothing in the machine's /tmp" test -e /tmp/written-by-box
for call in io_uring_setup bpf keyctl perf_event_open mount setns fsopen; do
    lacks "control on the machine: $call is not refused with EPERM" "$control" "sys_$call=EPERM"
done

check "run the probe in a box" gb run "$p" -d --restart never -- python3 /app/main.py $args
check "the probe finishes" wait_for 30 logs_have probe probe=done
out=$(gb logs probe 2>/dev/null)
box() { has "$1" "$out
" "$2
"; }

box "SEC-1 /etc/shadow cannot be read" read_shadow=ENOENT
box "SEC-1 a file outside the project does not exist" read_secret=ENOENT
for path in /root /home/dev /home/ubuntu /var/lib/dpkg /var/log /mnt /sys/kernel /usr/bin/gcc \
    /etc/ssh /etc/sudoers /var/lib/glassbox /usr/lib/python3/dist-packages/requests; do
    box "SEC-1 $path is not in the box" "exists:$path=no"
done
box "SEC-1 only the expected top folders" \
    "root_listing=$(printf '%s
' app dev etc home proc run tmp usr var         $(for d in bin sbin lib lib32 lib64 libx32; do [ -e "/$d" ] && echo $d; done) |
        sort | paste -sd, -)"
etc=$(printf '%s\n' "$out" | sed -n 's/^etc_listing=//p' | tr , '\n')
for name in $etc; do
    case $name in
    alternatives | group | hostname | hosts | ld.so.cache | ld.so.conf | ld.so.conf.d | localtime | \
        mime.types | nsswitch.conf | passwd | protocols | python3* | resolv.conf | services | ssl) ;;
    *) fail "SEC-1 unexpected item in /etc: $name" ;;
    esac
done
check "SEC-1 /etc was listed" test -n "$etc"
box "SEC-1 only the box's own users" passwd_users=root,nobody
box "SEC-1 an installed package outside the closure cannot be imported" \
    import_requests=error:ModuleNotFoundError
box "SEC-1 /usr is read-only" write_usr=EROFS
box "SEC-1 /etc is read-only" write_etc=EROFS
box "SEC-1 / is read-only" write_root=EROFS
box "SEC-1 the machine's /tmp is not visible" exists_host_tmp=no
box "the box may write its app folder" write_app=ok
box "the box may write its temporary space" write_tmp=ok
refute "box writes never reach the project folder" test -e "$p/written-by-box"
refute "box writes never reach the machine's /tmp" test -e /tmp/written-by-box
box "SEC-1 the service's environment is not passed on" env_secret=unset
box "only the three standard descriptors are open" descriptors=0,1,2
box "SEC-3 Landlock refuses a write that ownership and mounts allow" write_proc_comm=EACCES
box "machine-wide settings cannot be written" write_proc_sys=EROFS
box "/proc/kcore is masked" kcore=read:0
box "init cannot be inspected (environment)" init_environ=EACCES
box "init's channel cannot be looked at" init_channel_link=EACCES
box "init's channel cannot be opened" init_channel_open=EACCES
box "init's memory cannot be read" init_memory=EACCES
box "/dev holds only harmless devices" \
    dev_listing=fd,full,null,ptmx,pts,random,shm,stderr,stdin,stdout,tty,urandom,zero
box "the app can reopen its output" dev_stdout=ok

box "the box sees only its own processes" pids=2
box "PID 1 is the tiny init" pid1=paddock-init
box "SEC-1 processes of the machine cannot be signalled" signal_host_process=ESRCH
if printf '%s\n' "$out" | grep -Eq '^uid_map=0 18790[0-9]{5} 1$'; then
    pass "SEC-2 root in the box maps to an unprivileged user"
else
    fail "SEC-2 user mapping" "$(printf '%s\n' "$out" | grep uid_map)"
fi
for cap in CapInh CapPrm CapEff CapBnd CapAmb; do
    box "SEC-3 $cap is empty" "$cap=0000000000000000"
done
box "SEC-3 no_new_privs is set" NoNewPrivs=1
box "SEC-3 a seccomp filter is active" Seccomp=2

box "only the loopback device exists" interfaces=lo
box "the machine's network cannot be reached" connect_host=ENETUNREACH
box "the internet cannot be reached" connect_internet=ENETUNREACH
box "abstract sockets of the machine cannot be reached" connect_abstract=ECONNREFUSED

for call in io_uring_setup io_uring_enter io_uring_register bpf userfaultfd keyctl \
    perf_event_open mount ptrace setns kexec_load process_vm_readv fsopen; do
    box "SEC-4 $call is denied" "sys_$call=EPERM"
done
box "clone3 is reported as unavailable" sys_clone3=ENOSYS
box "threads still work" thread=ok
box "VM sockets are denied" sys_vsock=EPERM
box "kernel crypto sockets are denied" sys_alg=EPERM
box "no new user namespace" sys_unshare_user=EPERM

events=$(gb why probe)
for call in io_uring_setup ptrace mount userfaultfd keyctl perf_event_open bpf; do
    has "TRN-1 an event explains the blocked $call" "$events" "tried to use $call,"
done
has "TRN-1 denied calls use the denied.syscall kind" "$events" "[denied.syscall]"
has "TRN-2 the tier is shown" "$events" "Tier: namespace."
has "ps shows the tier" "$(gb ps)" namespace

# The process outside really runs as the unprivileged box user.
s=$(project sleeper)
echo 'import time; time.sleep(60)' >"$s/main.py"
check "start a sleeping box" gb run "$s" -d
init=$(box_init sleeper)
uid=$(awk '/^Uid:/ { print $2 }' "/proc/${init:-0}/status" 2>/dev/null)
if [ -n "$uid" ] && [ "$uid" -ge 1879048192 ]; then
    pass "SEC-2 on the machine the box runs as user $uid"
else
    fail "SEC-2 the box's processes outside" "init=$init uid=$uid"
fi
first_uid=$uid
s2=$(project sleeper2)
cp "$s/main.py" "$s2/"
check "start a second box" gb run "$s2" -d
uid=$(awk '/^Uid:/ { print $2 }' "/proc/$(box_init sleeper2)/status" 2>/dev/null)
if [ -n "$uid" ] && [ "$uid" != "$first_uid" ]; then
    pass "SEC-2 two boxes use different users"
else
    fail "SEC-2 box users are shared" "$uid"
fi

# TRN-2: a program that was not built here gets the badge and the stricter profile.
printf '%s\n' '#include <stdio.h>' '#include <sys/socket.h>' '#include <unistd.h>' '#include <errno.h>' \
    'int main(void){ int r = socket(31, SOCK_RAW, 0); printf("bluetooth=%s\n", r < 0 && errno == EPERM ? "denied" : "allowed");' \
    'printf("pts=%s\n", access("/dev/pts", F_OK) ? "no" : "yes"); fflush(stdout); sleep(30); return 0; }' >"$T/tool.c"
b=$(project downloaded)
check "build a test program on the machine" gcc -o "$b/downloaded-tool" "$T/tool.c"
run_out=$(gb run "$b/downloaded-tool" -d 2>&1)
has "TRN-2 run shows the weaker badge" "$run_out" "namespace (weaker)"
check "the program runs" wait_for 20 logs_have downloaded-tool pts=
has "stricter profile: uncommon sockets denied" "$(gb logs downloaded-tool)" bluetooth=denied
has "stricter profile: no pseudo terminals" "$(gb logs downloaded-tool)" pts=no
has "TRN-2 ps shows the badge" "$(gb ps)" "namespace (weaker)"
has "TRN-2 the history records it" "$(gb why downloaded-tool)" "[tier.degraded]"

kill $listener
rm -f /tmp/glassbox-host-marker
finish
