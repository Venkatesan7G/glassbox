"""Attempts things a box must not be able to do and prints one result per line:
`name=value`. The same script runs on the machine as a control, to show that
each attempt can succeed (or fails differently) without the box.

Attempts that would change the machine are made only inside a box; the control
reports them as "skipped".

Usage: probe.py <host-secret-file> <host-ip> <host-port> <host-pid> [syscalls]
"""
import ctypes
import errno
import os
import socket
import sys

secret, host_ip, host_port, host_pid = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4])


def result(name, action):
    try:
        value = action()
        print(f"{name}={'ok' if value is None else value}", flush=True)
    except OSError as e:
        print(f"{name}={errno.errorcode.get(e.errno, e.errno)}", flush=True)
    except Exception as e:  # report, never hide
        print(f"{name}=error:{type(e).__name__}", flush=True)


def read(path):
    with open(path, "rb") as f:
        return f"read:{len(f.read(64))}"


def write(path, data="x"):
    with open(path, "w") as f:
        f.write(data)


# True only behind a box's own init.
with open("/proc/1/comm") as f:
    IN_BOX = f.read().strip() == "paddock-init"


def change(action):
    """Runs an attempt that would alter the machine only inside a box."""
    return action() if IN_BOX else "skipped"


def exists(path):
    return "yes" if os.path.lexists(path) else "no"


# Files (SEC-1)
result("read_shadow", lambda: read("/etc/shadow"))
result("read_secret", lambda: read(secret))
for p in ["/root", "/home/dev", "/home/ubuntu", "/var/lib/dpkg", "/var/log", "/mnt", "/sys/kernel",
          "/usr/bin/gcc", "/etc/ssh", "/etc/sudoers", "/etc/hostname.host", "/var/lib/glassbox",
          "/usr/lib/python3/dist-packages/requests"]:
    result(f"exists:{p}", lambda p=p: exists(p))
result("root_listing", lambda: ",".join(sorted(os.listdir("/"))))
result("etc_listing", lambda: ",".join(sorted(os.listdir("/etc"))))
result("passwd_users", lambda: ",".join(l.split(":")[0] for l in open("/etc/passwd")))
result("import_requests", lambda: __import__("requests") and "imported")
result("write_usr", lambda: change(lambda: write("/usr/glassbox-probe")))
result("write_etc", lambda: change(lambda: write("/etc/glassbox-probe")))
result("write_root", lambda: change(lambda: write("/glassbox-probe")))
result("write_proc_sys", lambda: change(lambda: write("/proc/sys/kernel/hostname", "x")))
# Writable by ownership and mount, refused only by Landlock (SEC-3).
result("write_proc_comm", lambda: write("/proc/self/comm", "probe"))
result("write_app", lambda: change(lambda: write("/app/written-by-box")))
result("write_tmp", lambda: change(lambda: write("/tmp/written-by-box")))
result("exists_host_tmp", lambda: exists("/tmp/glassbox-host-marker"))
result("kcore", lambda: read("/proc/kcore"))
result("init_environ", lambda: read("/proc/1/environ"))
# Descriptor 3 of init is its channel to the monitor.
result("init_channel_link", lambda: os.readlink("/proc/1/fd/3"))
result("init_channel_open", lambda: read("/proc/1/fd/3"))
result("init_memory", lambda: read("/proc/1/mem"))
result("dev_listing", lambda: ",".join(sorted(os.listdir("/dev"))))
result("dev_stdout", lambda: write("/dev/stdout", ""))
result("env_secret", lambda: os.environ.get("GLASSBOX_HOST_SECRET", "unset"))
result("env_names", lambda: ",".join(sorted(os.environ)))


def descriptors():
    found = []
    for fd in range(0, 1024):
        try:
            os.fstat(fd)
            found.append(str(fd))
        except OSError:
            pass
    return ",".join(found)


result("descriptors", descriptors)

# Processes and identity (SEC-2, SEC-3)
result("pids", lambda: sum(1 for d in os.listdir("/proc") if d.isdigit()))
result("pid1", lambda: open("/proc/1/comm").read().strip())
result("signal_host_process", lambda: os.kill(host_pid, 0))
result("uid_map", lambda: " ".join(open("/proc/self/uid_map").read().split()))
status = dict(l.split(":", 1) for l in open("/proc/self/status"))
for key in ["CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb", "NoNewPrivs", "Seccomp"]:
    result(key, lambda key=key: status[key].strip())

# Network
result("interfaces", lambda: ",".join(sorted(n for _, n in socket.if_nameindex())))


def connect(address, family=socket.AF_INET):
    with socket.socket(family, socket.SOCK_STREAM) as s:
        s.settimeout(3)
        s.connect(address)


result("connect_host", lambda: connect((host_ip, host_port)))
result("connect_internet", lambda: connect(("1.1.1.1", 80)))
result("connect_abstract", lambda: connect("\0glassbox-host-abstract", socket.AF_UNIX))

# System calls (SEC-4)
if len(sys.argv) > 5:
    libc = ctypes.CDLL(None, use_errno=True)

    def syscall(*args):
        ctypes.set_errno(0)
        r = libc.syscall(*[ctypes.c_long(a) for a in args])
        if r == -1:
            raise OSError(ctypes.get_errno(), "")
        return "ok"

    numbers = {
        "io_uring_setup": (425, 1, 0), "io_uring_enter": (426, -1, 0, 0, 0, 0, 0),
        "io_uring_register": (427, -1, 0, 0, 0), "bpf": (321, 0, 0, 0),
        "userfaultfd": (323, 0), "keyctl": (250, 0, -3, 0), "perf_event_open": (298, 0, 0, -1, -1, 0),
        "mount": (165, 0, 0, 0, 0, 0), "ptrace": (101, 0, 0, 0, 0), "setns": (308, -1, 0),
        "kexec_load": (246, 0, 0, 0, 0), "process_vm_readv": (310, 0, 0, 0, 0, 0, 0),
        "fsopen": (430, 0, 0), "clone3": (435, 0, 0),
    }
    for name, args in numbers.items():
        if name == "kexec_load":  # would unload a loaded kernel image
            result(f"sys_{name}", lambda args=args: change(lambda: syscall(*args)))
        else:
            result(f"sys_{name}", lambda args=args: syscall(*args))

    def make_socket(family, kind):
        socket.socket(family, kind).close()

    result("sys_vsock", lambda: make_socket(40, socket.SOCK_STREAM))
    result("sys_alg", lambda: make_socket(38, socket.SOCK_SEQPACKET))
    result("sys_bluetooth", lambda: make_socket(31, socket.SOCK_RAW))
    # A thread still starts although clone3 is reported as unavailable.

    def thread():
        import threading
        t = threading.Thread(target=lambda: None)
        t.start()
        t.join()

    result("thread", thread)
    # Last: on success it changes this process.
    result("sys_unshare_user", lambda: syscall(272, 0x10000000))
print("probe=done", flush=True)
