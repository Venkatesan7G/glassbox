#!/usr/bin/env python3
"""Probes for the network end-to-end tests. Each runs inside the network
namespace the caller put it in.

  serve NAME LOG PORT...       TCP and UDP servers; greets with NAME and the
                               peer's address, logs every UDP datagram
  connect HOST PORT            prints "ok <greeting>" or "blocked <why>"
  tcp HOST PORT                connects only: prints "ok" or "blocked <why>"
  hold HOST PORT CMDDIR        keeps one TCP connection; for each file
                               CMDDIR/send<N> sends a line and writes the reply
                               (or "blocked") to CMDDIR/reply<N>
  push PORT CMDDIR             a TCP server that sends "pushed N" on every
                               connection for each file CMDDIR/push<N>
  watch HOST PORT LOG          one silent TCP connection; logs what arrives
  udp HOST PORT TEXT           sends one datagram
  dns SERVER NAME [TYPE [PORT]]  prints "rcode=N addresses=a,b ttl=T"
  junk SERVER COUNT            sends malformed lookups
  upstream LOG IP              the pretend resolver of the Internet
  frame KIND SRCMAC SRCIP DSTIP DPORT TEXT [ARPMAC]
                               sends one hand-made Ethernet frame on eth0:
                               udp | arp | ipv6 | short
"""
import os
import random
import socket
import struct
import sys
import threading
import time

ZONE = {
    "allowed.test": ["93.184.0.10"],
    "other.test": ["93.184.0.11"],
    "short.test": ["93.184.0.12"],
    "rebind.test": ["127.0.0.1"],
    "inside.test": ["10.213.0.1", "169.254.169.254"],
    "a.wild.test": ["93.184.0.11"],
    # The pretend registries of the build box tests (fake_registry.py).
    "proxy.golang.org": ["93.184.0.20"],
    "sum.golang.org": ["93.184.0.20"],
    "pypi.org": ["93.184.0.20"],
    "files.pythonhosted.org": ["93.184.0.20"],
    "registry.npmjs.org": ["93.184.0.20"],
}


def serve(name, log, *ports):
    def tcp(port):
        s = socket.socket()
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("0.0.0.0", port))
        s.listen()

        def talk(c, peer):
            try:
                c.sendall(f"{name} peer={peer[0]}\n".encode())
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
            with open(log, "a") as f:
                f.write(f"{port} {peer[0]} {data.decode(errors='replace')}\n")

    for port in ports:
        for f in (tcp, udp):
            threading.Thread(target=f, args=(int(port),), daemon=True).start()
    time.sleep(0.2)
    print("ready", flush=True)
    while True:
        time.sleep(3600)


def tcp(host, port):
    try:
        socket.create_connection((host, int(port)), timeout=2).close()
        print("ok")
    except socket.timeout:
        print("blocked timeout")
    except OSError as e:
        print("blocked", e.strerror)


def connect(host, port):
    try:
        with socket.create_connection((host, int(port)), timeout=2) as c:
            print("ok", c.makefile().readline().strip())
    except socket.timeout:
        print("blocked timeout")
    except OSError as e:
        print("blocked", e.strerror)


def hold(host, port, directory):
    c = socket.create_connection((host, int(port)), timeout=2)
    reader = c.makefile("rb")
    reader.readline()
    open(os.path.join(directory, "connected"), "w").close()
    n = 1
    while True:
        if os.path.exists(os.path.join(directory, f"send{n}")):
            try:
                c.sendall(f"line {n}\n".encode())
                answer = reader.readline().decode().strip() or "blocked"
            except OSError:
                answer = "blocked"
            with open(os.path.join(directory, f"tmp{n}"), "w") as f:
                f.write(answer + "\n")
            os.rename(os.path.join(directory, f"tmp{n}"),
                      os.path.join(directory, f"reply{n}"))
            n += 1
        time.sleep(0.1)


def push(port, directory):
    """A server that speaks first, when told: for each file DIR/push<N> it sends
    "pushed N" on every connection it holds."""
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", int(port)))
    s.listen()
    s.settimeout(0.05)
    held, n = [], 1
    open(os.path.join(directory, "ready"), "w").close()
    while True:
        try:
            held.append(s.accept()[0])
            held[-1].settimeout(0.5)
        except socket.timeout:
            pass
        if os.path.exists(os.path.join(directory, f"push{n}")):
            for c in held:
                try:
                    c.sendall(f"pushed {n}\n".encode())
                except OSError:
                    pass
            n += 1


def watch(host, port, log):
    """Keeps one TCP connection, sends nothing, and writes what arrives to LOG."""
    c = socket.create_connection((host, int(port)), timeout=2)
    c.settimeout(None)
    with open(log, "a") as f:
        f.write("connected\n")
        f.flush()
        for line in c.makefile("rb"):
            f.write(line.decode())
            f.flush()


def udp(host, port, text):
    s =socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.sendto(text.encode(), (host, int(port)))
    except OSError as e:
        print("blocked", e.strerror)
        return
    print("sent")


def name_bytes(name):
    return b"".join(bytes([len(p)]) + p.encode() for p in name.split(".") if p) + b"\0"


def read_name(data, at):
    labels = []
    while data[at]:
        labels.append(data[at + 1:at + 1 + data[at]].decode())
        at += 1 + data[at]
    return ".".join(labels), at + 1


def dns(server, name, kind="1", port="53"):
    ident = random.randrange(65536)
    query = struct.pack(">6H", ident, 0x0100, 1, 0, 0, 0) + name_bytes(name)
    query += struct.pack(">2H", int(kind), 1)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(6)
    try:
        s.connect((server, int(port)))
        s.send(query)
        data = s.recv(2000)
    except socket.timeout:
        print("blocked timeout")
        return
    except OSError as e:
        print("blocked", e.strerror)
        return
    got, flags, _, count = struct.unpack(">4H", data[:8])
    assert got == ident
    at = len(query)
    addresses, ttl = [], 0
    for _ in range(count):
        ttl, length = struct.unpack(">IH", data[at + 6:at + 12])
        addresses.append(socket.inet_ntoa(data[at + 12:at + 12 + length]))
        at += 12 + length
    print(f"rcode={flags & 15} addresses={','.join(sorted(addresses))} ttl={ttl}")


def junk(server, count):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    random.seed(1)
    good = struct.pack(">6H", 1, 0x0100, 1, 0, 0, 0) + name_bytes("db") + b"\0\1\0\1"
    for i in range(int(count)):
        if i % 2:
            data = bytes(random.randrange(256) for _ in range(random.randrange(600)))
        else:
            data = bytearray(good)
            data[random.randrange(len(data))] = random.randrange(256)
            data = bytes(data[:random.randrange(1, len(data) + 1)])
        s.sendto(data, (server, 53))
        if i % 50 == 0:
            time.sleep(0.01)
    print("sent")


def upstream(log, address):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((address, 53))
    print("ready", flush=True)
    while True:
        data, peer = s.recvfrom(2000)
        name, end = read_name(data, 12)
        with open(log, "a") as f:
            f.write(f"{peer[0]} {name}\n")
        addresses = ZONE.get(name)
        question = data[12:end + 4]
        code = 0 if addresses else 3
        answer = data[:2] + struct.pack(">5H", 0x8180 | code, 1, len(addresses or []), 0, 0)
        answer += question
        for a in addresses or []:
            ttl = 1 if name == "short.test" else 120
            answer += b"\xc0\x0c" + struct.pack(">2HIH", 1, 1, ttl, 4) + socket.inet_aton(a)
        s.sendto(answer, peer)


def checksum(data):
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack(f">{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xffff) + (total >> 16)
    return ~total & 0xffff


def frame(kind, source_mac, source_ip, target_ip, port, text, arp_mac=None):
    mac = lambda t: bytes.fromhex(t.replace(":", ""))
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
    s.bind(("eth0", 0))
    # the gateway's hardware address, learnt the normal way beforehand
    gateway_mac = mac(os.environ["GATEWAY_MAC"])
    src = mac(source_mac)
    if kind == "arp":
        body = struct.pack(">HHBBH", 1, 0x0800, 6, 4, 2) + mac(arp_mac or source_mac)
        body += socket.inet_aton(source_ip) + gateway_mac + socket.inet_aton(target_ip)
        s.send(gateway_mac + src + b"\x08\x06" + body)
    elif kind == "ipv6":
        body = b"\x60" + b"\0" * 5 + b"\x3b\x40" + b"\xfe\x80" + b"\0" * 14 + b"\xff\x02" + b"\0" * 13 + b"\x01"
        s.send(b"\x33\x33\0\0\0\x01" + src + b"\x86\xdd" + body)
    elif kind == "short":
        s.send(gateway_mac + src + b"\x08\x00" + b"\x45")
    else:
        payload = text.encode()
        datagram = struct.pack(">4H", 40000, int(port), 8 + len(payload), 0) + payload
        header = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(datagram), 1, 0, 64, 17, 0,
                             socket.inet_aton(source_ip), socket.inet_aton(target_ip))
        header = header[:10] + struct.pack(">H", checksum(header)) + header[12:]
        s.send(gateway_mac + src + b"\x08\x00" + header + datagram)
    print("sent")


if __name__ == "__main__":
    globals()[sys.argv[1]](*sys.argv[2:])
