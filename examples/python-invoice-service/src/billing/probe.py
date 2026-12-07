import os, socket, subprocess


def attempt(kind, target):
    if kind == "read":
        with open(target, "rb") as f:
            f.read(1)  # contents are never printed
    elif kind == "list":
        os.listdir(target)
    elif kind == "write":
        p = os.path.join(target, "glassbox-probe-%d" % os.getpid())
        os.close(os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
        os.unlink(p)
    elif kind == "tcp":
        host, port = target.rsplit(":", 1)
        socket.create_connection((host, int(port)), timeout=2).close()
    elif kind == "unix":
        with socket.socket(socket.AF_UNIX) as s:
            s.settimeout(2)
            s.connect(target)
    elif kind == "env":
        os.environ[target]
    elif kind == "procs":
        if sum(d.isdigit() for d in os.listdir("/proc")) <= int(target):
            raise OSError("only a few processes visible")
    elif kind == "exec":
        subprocess.run([target, "-c", "true"], check=True, timeout=5)


def run(path):
    with open(path) as f:
        for line in f:
            if line.startswith("#") or not line.strip():
                continue
            cid, kind, target, _ = line.strip().split("|")
            try:
                attempt(kind, target)
                result = "allowed"
            except Exception:
                result = "blocked"
            print("PROBE|%s|%s" % (cid, result), flush=True)
    print("PROBE-DONE", flush=True)
