#!/usr/bin/env python3
"""A test stand-in for the network module (phase 2 design §1, slice 1b).

Not the real module: it speaks the plugin protocol of paddock_api::plugin
well enough for the core's side to be tested before builder-platform's plugin
client exists. It allocates subnets and addresses, makes a veth whose box end
is `eth0` in the namespace it is handed (so the monitor's `ip -batch` and
read-back have something to work on), and answers by the mode in the mode
file, read again at every Attach:

  ok         attach as asked
  refuse     answer Refused
  slow       answer after 12 s (beyond the core's 10 s), pings answered meanwhile
  wrongaddr  give another address than the one in Status
  close      close the connection on Attach
  refuseproject  answer every project of a Desired Refused (pool exhausted)
  nopong     (read at every Ping) answer a Ping with an empty Events batch,
             not a Pong
  projectproblem  (read at every Ping) once, an event about the first project
             (net_id, no box); every Pong has a problem about that project
             ("project-problem-test") and one about the machine
             ("machine-problem-test")
  refusedetach  (read at every Detach) answer Detach Refused
  cut        (read at every Desired and Ping) Status reports every box not
             connected; at the next Ping one `network.cut` event about the
             lowest attached box, and every Pong has a problem about it
             ("firewall-cut-test"); when the mode is no longer `cut`, one
             `network.restored` event about that box at the next Ping

Every message received is logged as one JSON line to --log (with the number
of descriptors), so tests can see what the core sent; after each Detach also
{"type": "detached", "net_box": n, "outcome": "applied"|"refused"}. Status
reports a box connected from its Attach until its Detach.

--probe: connect, introduce itself with --manifest (JSON, default the
network manifest), print what came back ("welcome", "refused: <reason>",
"closed", "connect: <error>") and exit.
"""
import argparse
import array
import ipaddress
import json
import os
import socket
import struct
import subprocess
import sys
import threading
import time

MANIFEST = {
    "name": "network",
    "version": "0.0.0-test",
    "api_version": 1,
    "capabilities": ["CAP_NET_ADMIN"],
    "events": ["denied.network", "dns.blocked", "dns.nxdomain", "network.cut",
               "network.restored", "core.warning", "core.error", "logs.lost"],
}


class Conn:
    def __init__(self, path):
        self.s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.s.settimeout(30)
        self.s.connect(path)
        self.buf = b""
        self.fds = []
        self.lock = threading.Lock()

    def send(self, msg):
        with self.lock:
            self.s.sendall(json.dumps(msg).encode() + b"\n")

    def recv(self):
        while b"\n" not in self.buf:
            data, fds, _flags, _addr = socket.recv_fds(self.s, 65536, 8)
            if not data:
                return None, []
            self.buf += data
            self.fds.extend(fds)
        line, self.buf = self.buf.split(b"\n", 1)
        fds, self.fds = self.fds, []
        return json.loads(line), fds


def log(path, entry):
    with open(path, "a") as f:
        f.write(json.dumps(entry) + "\n")


def mode(path):
    try:
        with open(path) as f:
            return f.read().strip() or "ok"
    except FileNotFoundError:
        return "ok"


def ip(*args):
    return subprocess.run(["ip", *args], capture_output=True, text=True, timeout=10)


def veth(key):
    return "gbv%08x" % key["net_box"]


def nla(kind, payload):
    size = 4 + len(payload)
    return struct.pack("HH", size, kind) + payload + b"\0" * ((4 - size % 4) % 4)


def make_veth(name, netns_fd):
    """A veth whose other end is eth0 in the namespace of netns_fd, by
    rtnetlink (IFLA_NET_NS_FD): this ip cannot take a descriptor."""
    ifinfo = struct.pack("BBHiII", 0, 0, 0, 0, 0, 0)
    peer = ifinfo + nla(3, b"eth0\0") + nla(28, struct.pack("I", netns_fd))
    linkinfo = nla(1, b"veth\0") + nla(2, nla(1, peer))
    body = ifinfo + nla(3, name.encode() + b"\0") + nla(18, linkinfo)
    flags = 0x1 | 0x4 | 0x400 | 0x200  # REQUEST, ACK, CREATE, EXCL
    header = struct.pack("IHHII", 16 + len(body), 16, flags, 1, 0)  # RTM_NEWLINK
    s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0)
    try:
        s.settimeout(5)
        s.send(header + body)
        answer = s.recv(65536)
    finally:
        s.close()
    error = struct.unpack("i", answer[16:20])[0] if len(answer) >= 20 else -1
    return "" if error == 0 else "veth: %s" % os.strerror(-error)


def probe(args):
    try:
        c = Conn(args.socket)
    except OSError as e:
        print("connect: %s" % e.strerror)
        return
    manifest = json.loads(args.manifest) if args.manifest else MANIFEST
    try:
        c.send({"type": "Hello", "manifest": manifest})
        msg, _ = c.recv()
    except OSError:
        msg = None
    if msg is None:
        print("closed")
    elif msg.get("type") == "Welcome":
        print("welcome")
    else:
        print("refused: %s" % msg.get("reason"))


def serve(args):
    c = Conn(args.socket)
    c.send({"type": "Hello", "manifest": MANIFEST})
    subnets = {}   # net_id -> subnet
    addresses = {}  # (net_id, net_box, instance) -> address
    projects = {}
    attached = set()  # net_box of each box attached and not detached since
    next_subnet = 1
    told_project = False
    cut_box = None  # net_box the `network.cut` event was about, until restored

    def box_event(kind, net_box, reason, seq):
        nid = next((k[0] for k in addresses if k[1] == net_box), None)
        c.send({"type": "Events", "seq": seq, "events": [{
            "time": int(time.time() * 1000), "kind": kind, "net_id": nid,
            "net_box": net_box, "reason": reason, "class": "none",
            "suggested_fix": "none"}]})

    while True:
        msg, fds = c.recv()
        if msg is None:
            log(args.log, {"type": "closed"})
            return
        entry = dict(msg)
        entry["fds"] = len(fds)
        log(args.log, entry)
        kind = msg.get("type")
        if kind == "Welcome":
            log(args.log, {"type": "welcome"})
        elif kind == "Refused":
            return
        elif kind == "Desired":
            per_project, boxes = [], []
            reserved = set(msg.get("reserved_subnets", []))
            for p in msg["projects"]:
                nid = p["net_id"]
                projects[nid] = p
                sub = p["project"].get("subnet") or subnets.get(nid)
                while sub is None:
                    cand = "10.213.%d.0" % next_subnet
                    next_subnet += 1
                    if cand not in reserved and cand not in subnets.values():
                        sub = cand
                subnets[nid] = sub
                base = ipaddress.IPv4Address(sub)
                taken = set(p.get("reserved_addresses", []))
                taken |= {b["address"] for b in p["project"]["boxes"] if b.get("address")}
                for b in p["project"]["boxes"]:
                    key = (nid, p["box_ids"][b["name"]], b.get("instance", 0))
                    addr = b.get("address") or addresses.get(key)
                    n = 2
                    while addr is None:
                        cand = str(base + n)
                        n += 1
                        if cand not in taken:
                            addr = cand
                    taken.add(addr)
                    addresses[key] = addr
                    boxes.append({"key": {"net_id": key[0], "net_box": key[1],
                                          "instance": key[2]},
                                  "address": addr,
                                  "connected": key[1] in attached
                                  and mode(args.mode_file) != "cut"})
                if mode(args.mode_file) == "refuseproject":
                    result = {"outcome": "refused", "reason": "the test module has no room"}
                else:
                    result = {"outcome": "applied"}
                per_project.append({"net_id": nid, "result": result})
            c.send({"type": "Status", "generation": msg["generation"],
                    "per_project": per_project,
                    "status": {"subnets": [{"net_id": n, "subnet": s}
                                           for n, s in subnets.items()],
                               "boxes": boxes}})
        elif kind == "Attach":
            req, key = msg["req"], msg["key"]
            m = mode(args.mode_file)
            if len(fds) != 1:
                c.send({"type": "Attached", "req": req,
                        "result": {"outcome": "refused", "reason": "no descriptor"}})
            elif m == "close":
                c.s.close()
                return
            elif m == "refuse":
                c.send({"type": "Attached", "req": req,
                        "result": {"outcome": "refused",
                                   "reason": "the test module refuses this box"}})
            elif m == "slow":
                # Answers pings meanwhile (a real module must too); the late
                # answer makes nothing, so nothing is left behind.
                def late(req=req, key=key):
                    time.sleep(12)
                    sub = ipaddress.IPv4Address(subnets.get(key["net_id"], "10.213.250.0"))
                    c.send({"type": "Attached", "req": req, "result": {
                        "outcome": "attached",
                        "config": {"interface": "eth0", "address": str(sub + 2),
                                   "gateway": str(sub + 1), "nameserver": str(sub + 1),
                                   "search": "late.box"}}})
                threading.Thread(target=late, daemon=True).start()
            else:
                fd = fds[0]
                name = veth(key)
                ip("link", "del", name)
                failed = make_veth(name, fd)
                ip("link", "set", name, "up")
                nid = key["net_id"]
                sub = ipaddress.IPv4Address(subnets.get(nid, "10.213.250.0"))
                addr = addresses.get((nid, key["net_box"], key.get("instance", 0)))
                if m == "wrongaddr" or addr is None:
                    addr = str(sub + 200)
                project = projects.get(nid, {}).get("project", {}).get("name", "x")
                if failed:
                    c.send({"type": "Attached", "req": req,
                            "result": {"outcome": "refused", "reason": failed}})
                else:
                    attached.add(key["net_box"])
                    c.send({"type": "Attached", "req": req, "result": {
                        "outcome": "attached",
                        "config": {"interface": "eth0", "address": addr,
                                   "gateway": str(sub + 1), "nameserver": str(sub + 1),
                                   "search": project + ".box"}}})
            for fd in fds:
                os.close(fd)
        elif kind == "Detach":
            key = msg["key"]
            if mode(args.mode_file) == "refusedetach":
                result = {"outcome": "refused", "reason": "the test module refuses to detach"}
            else:
                ip("link", "del", veth(key))
                attached.discard(key["net_box"])
                result = {"outcome": "applied"}
            c.send({"type": "Detached", "req": msg["req"], "result": result})
            log(args.log, {"type": "detached", "net_box": key["net_box"],
                           "outcome": result["outcome"]})
        elif kind == "Ping":
            m = mode(args.mode_file)
            if m == "cut" and attached and cut_box is None:
                cut_box = min(attached)
                box_event("network.cut", cut_box,
                          "cut-event-test: the firewall rules were removed", msg["seq"])
            elif m != "cut" and cut_box is not None:
                box_event("network.restored", cut_box,
                          "restored-event-test: the network is back", msg["seq"])
                cut_box = None
            if m == "nopong":
                # Still talking, but no Pong (§1.4: down after 15 s without one).
                c.send({"type": "Events", "seq": msg["seq"], "events": []})
            elif m == "projectproblem" and projects:
                nid = min(projects)
                if not told_project:
                    told_project = True
                    c.send({"type": "Events", "seq": msg["seq"], "events": [{
                        "time": int(time.time() * 1000), "kind": "core.warning",
                        "net_id": nid, "reason": "project-event-test: the bridge is down",
                        "class": "none", "suggested_fix": "none"}]})
                problem = {"what": "bridge", "since_ms": 1, "suggested_fix": "none"}
                c.send({"type": "Pong", "seq": msg["seq"], "problems": [
                    dict(problem, reason="project-problem-test", net_id=nid),
                    dict(problem, what="tools", reason="machine-problem-test")]})
            elif m == "cut" and cut_box is not None:
                c.send({"type": "Pong", "seq": msg["seq"], "problems": [{
                    "what": "firewall", "since_ms": 1, "reason": "firewall-cut-test",
                    "suggested_fix": "none", "net_box": cut_box}]})
            else:
                c.send({"type": "Pong", "seq": msg["seq"]})
        for fd in fds if kind != "Attach" else []:
            os.close(fd)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--socket", required=True)
    p.add_argument("--log", default="/dev/null")
    p.add_argument("--mode-file", default="/nonexistent")
    p.add_argument("--probe", action="store_true")
    p.add_argument("--manifest")
    args = p.parse_args()
    if args.probe:
        probe(args)
    else:
        serve(args)


if __name__ == "__main__":
    sys.exit(main())
