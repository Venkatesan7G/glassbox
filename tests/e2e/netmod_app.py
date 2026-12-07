#!/usr/bin/env python3
"""The app of the boxes in test_40_network_module.sh. Runs inside a box.

Every box serves TCP and UDP on 8000 and 8001, greets with its name and the
caller's address, and prints every datagram. A box whose name starts with
"web" also tries its neighbours by name once a second, with the box's own
resolver settings, and prints what happened.
"""
import errno
import socket
import struct
import threading
import time

NAME = socket.gethostname()


def tcp(port):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", port))
    s.listen()

    def talk(c, peer):
        try:
            c.sendall(f"{NAME} peer={peer[0]}\n".encode())
            for line in c.makefile("rb"):
                c.sendall(b"echo " + line)
        except OSError:
            pass
        finally:
            c.close()

    while True:
        c, peer = s.accept()
        threading.Thread(target=talk, args=(c, peer), daemon=True).start()


def udp(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", port))
    while True:
        data, peer = s.recvfrom(2000)
        print(f"datagram {port} {peer[0]} {data.decode(errors='replace')}", flush=True)


def reach(host, port):
    try:
        with socket.create_connection((host, port), timeout=1) as c:
            return "ok " + c.makefile().readline().strip()
    except socket.gaierror:
        return "noname"
    except OSError as e:
        return "blocked " + type(e).__name__


def resolve(name):
    try:
        return socket.gethostbyname(name)
    except OSError:
        return "noname"


def change_address():
    """Asks the kernel for another address on eth0, as `ip address add`
    does; the box must not be able to."""
    try:
        index = socket.if_nametoindex("eth0")
        s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0)
        address = socket.inet_aton("10.213.200.200")
        body = struct.pack("BBBBI", socket.AF_INET, 32, 0, 0, index)
        for kind in (1, 2):  # IFA_ADDRESS, IFA_LOCAL
            body += struct.pack("HH", 8, kind) + address
        header = struct.pack("IHHII", 16 + len(body), 20, 0x605, 1, 0)  # RTM_NEWADDR
        s.settimeout(2)
        s.send(header + body)
        error = struct.unpack("i", s.recv(4096)[16:20])[0]
        return "changed" if error == 0 else "refused " + errno.errorcode.get(-error, "?")
    except OSError as e:
        return "refused " + errno.errorcode.get(e.errno, "?")


def raw_socket():
    try:
        socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
        return "opened"
    except OSError as e:
        return "refused " + errno.errorcode.get(e.errno, "?")


for p in (8000, 8001):
    for f in (tcp, udp):
        threading.Thread(target=f, args=(p,), daemon=True).start()
time.sleep(0.3)
print("started", flush=True)
print("address-change", change_address(), flush=True)
print("raw-socket", raw_socket(), flush=True)
while True:
    if NAME.startswith("web"):
        for host, port in (("api", 8000), ("api.shop.box", 8000), ("api", 8001), ("db", 8000)):
            print("try", host, port, reach(host, port), flush=True)
        for name in ("spy", "spy.other.box", "nosuchbox", "refused.example.com"):
            print("name", name, resolve(name), flush=True)
    time.sleep(1)
