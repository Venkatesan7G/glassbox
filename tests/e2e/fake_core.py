#!/usr/bin/env python3
"""A stand-in for the core, for test_41_module_protocol.sh: it listens where
the core would, and sends the real network module what the real core never
does (a namespace of the machine, a project beyond the rules, wrong numbers of
descriptors), so that the module's own checks are seen to work.

  fake_core.py SOCKET BOX_NETNS PLAIN_NETNS

BOX_NETNS is a namespace owned by a user namespace of its own, as a box's is;
PLAIN_NETNS one owned by the machine's. Prints one "name=value" line per
observation; the test script judges them.
"""
import json
import os
import socket
import subprocess
import sys
import time

path, box_ns, plain_ns = sys.argv[1:4]


def say(name, value):
    print(f"{name}={value}", flush=True)


def links():
    out = subprocess.run(["ip", "-o", "link", "show"], capture_output=True, text=True,
                         timeout=10, check=True).stdout
    return sorted(line.split(": ")[1].split("@")[0] for line in out.splitlines())


class Module:
    def __init__(self, server):
        self.s, _ = server.accept()
        self.s.settimeout(20)
        self.buf = b""
        self.events = []
        hello = self.receive()
        assert hello["type"] == "Hello", hello
        self.manifest = hello["manifest"]
        self.send({"type": "Welcome", "version": 1})

    def send(self, message, fds=()):
        data = json.dumps(message).encode() + b"\n"
        if fds:
            sent = socket.send_fds(self.s, [data], list(fds))
            data = data[sent:]
        if data:
            self.s.sendall(data)

    def receive(self):
        """The next message; events are acknowledged and kept on the way."""
        while b"\n" not in self.buf:
            data = self.s.recv(65536)
            if not data:
                return None
            self.buf += data
        line, self.buf = self.buf.split(b"\n", 1)
        message = json.loads(line)
        if message["type"] == "Events":
            self.events.extend(message["events"])
            self.send({"type": "EventsAck", "seq": message["seq"]})
        return message

    def until(self, kind):
        """The next message of this type."""
        end = time.monotonic() + 20
        while time.monotonic() < end:
            message = self.receive()
            if message is None:
                return None
            if message["type"] == kind:
                return message
        raise TimeoutError(kind)

    def closed(self):
        try:
            while True:
                if self.until("nothing") is None:
                    return True
        except (TimeoutError, socket.timeout):
            return False
        except ConnectionError:
            return True


def box(name, needs=(), ports=()):
    return {"name": name, "needs": [{"box": n, "ports": list(ports)} for n in needs]}


def project(net_id, owner, name, boxes, numbers, **extra):
    inner = {"name": name, "boxes": boxes}
    if "subnet" in extra:
        inner["subnet"] = extra.pop("subnet")
    return {"net_id": net_id, "owner": owner, "box_ids": numbers, "project": inner, **extra}


desired = {
    "type": "Desired",
    "generation": 1,
    "projects": [
        project(1, 65534, "shop", [box("web", ["api"]), box("api")], {"web": 1, "api": 2},
                reserved_addresses=["10.213.0.2"]),
        # port 0: refused by the shared rules
        project(2, 65533, "bad", [box("a", ["b"], [0]), box("b")], {"a": 3, "b": 4}),
        # a subnet that is held back
        project(3, 65532, "held", [box("c")], {"c": 5}, subnet="10.213.9.0"),
    ],
    "reserved_subnets": ["10.213.9.0"],
}
web = {"net_id": 1, "net_box": 1, "instance": 0}

server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
server.bind(path)
os.chmod(path, 0o666)
server.listen()
server.settimeout(30)
say("listening", "yes")

m = Module(server)
say("manifest", json.dumps(m.manifest, sort_keys=True))
m.send(desired)
status = m.until("Status")
say("generation", status["generation"])
for result in status["per_project"]:
    say(f"project{result['net_id']}", json.dumps(result["result"], sort_keys=True))
say("subnets", json.dumps(status["status"]["subnets"], sort_keys=True))
for b in status["status"]["boxes"]:
    say(f"address{b['key']['net_box']}", b["address"])

before = links()
req = 0
for label, target in (("own", "/proc/self/ns/net"), ("first", "/proc/1/ns/net"),
                      ("plain", plain_ns), ("file", "/proc/self/status"),
                      ("userns", "/proc/self/ns/user")):
    req += 1
    fd = os.open(target, os.O_RDONLY)
    m.send({"type": "Attach", "req": req, "key": web}, [fd])
    os.close(fd)
    say(f"attach_{label}", json.dumps(m.until("Attached")["result"], sort_keys=True))
say("links_unchanged", links() == before)

fd = os.open(box_ns, os.O_RDONLY)
began = time.monotonic()
m.send({"type": "Attach", "req": 50, "key": {"net_id": 2, "net_box": 3, "instance": 0}}, [fd])
say("attach_refused_project", m.until("Attached")["result"]["outcome"])
m.send({"type": "Attach", "req": 51, "key": {"net_id": 1, "net_box": 77, "instance": 0}}, [fd])
say("attach_unknown", m.until("Attached")["result"]["outcome"])
m.send({"type": "Attach", "req": 52, "key": web}, [fd])
m.send({"type": "Ping", "seq": 7})
seen = {}
while len(seen) < 2:
    message = m.receive()
    if message["type"] in ("Attached", "Pong"):
        seen[message["type"]] = message
say("attach_box", json.dumps(seen["Attached"]["result"], sort_keys=True))
say("attach_ms", int((time.monotonic() - began) * 1000))
say("pong", seen["Pong"]["seq"])
os.close(fd)
say("veth_made", "gbv0000000100" in links())

for req, key in ((60, {"net_id": 9, "net_box": 99, "instance": 0}), (61, web), (62, web)):
    m.send({"type": "Detach", "req": req, "key": key})
    answer = m.until("Detached")
    say(f"detach{req}", f"{answer['req']} {answer['result']['outcome']}")
say("veth_gone", "gbv0000000100" not in links())


# N10, REL-4: a Detach for a key the module never heard of. Connection entries
# of an address the core stored (one with it as sender, one as receiver) are
# deleted when the address travels with the Detach; without it, nothing is
# known to delete and the answer is the same as before.
def entries(address):
    out = subprocess.run(["conntrack", "-L", "-p", "tcp"], capture_output=True, text=True,
                         timeout=10).stdout
    return sum(1 for line in out.splitlines() if f"={address} " in line + " ")


def entry(src, dst, sport):
    subprocess.run(["conntrack", "-I", "-p", "tcp", "-s", src, "-d", dst, "--sport", str(sport),
                    "--dport", "9", "--state", "ESTABLISHED", "--timeout", "600"],
                   capture_output=True, text=True, timeout=10, check=True)


ghost_address = "10.213.0.77"
ghost = {"net_id": 9, "net_box": 98, "instance": 0}
entry(ghost_address, "10.213.0.201", 1111)
entry("10.213.0.202", ghost_address, 2222)
say("ghost_entries_before", entries(ghost_address))
m.send({"type": "Detach", "req": 64, "key": ghost})
answer = m.until("Detached")
say("detach64", f"{answer['req']} {answer['result']['outcome']}")
say("ghost_entries_kept_without_address", entries(ghost_address))
m.send({"type": "Detach", "req": 65, "key": ghost, "address": ghost_address})
answer = m.until("Detached")
say("detach65", f"{answer['req']} {answer['result']['outcome']}")
say("ghost_entries_after", entries(ghost_address))
m.send({"type": "Detach", "req": 66, "key": ghost, "address": ghost_address})
answer = m.until("Detached")
say("detach66", f"{answer['req']} {answer['result']['outcome']}")
# events travel in batches, at most one a second: wait for the refusal's
end = time.monotonic() + 10
while time.monotonic() < end and not any(
        e.get("net_id") == 2 and e["kind"] == "core.error" for e in m.events):
    m.send({"type": "Ping", "seq": 8})
    m.until("Pong")
    time.sleep(0.2)
say("events", json.dumps([[e.get("net_id"), e["kind"], e["reason"]] for e in m.events]))

# wrong numbers of descriptors: the module drops the connection, then comes back
fd = os.open(box_ns, os.O_RDONLY)
m.send({"type": "Attach", "req": 70, "key": web}, [fd, fd])
say("two_descriptors_closed", m.closed())
m = Module(server)
say("reconnected", "yes")
m.send({"type": "Attach", "req": 71, "key": web})
say("no_descriptor_closed", m.closed())
m = Module(server)
m.send({"type": "Desired", "generation": 2, "projects": [], "reserved_subnets": []}, [fd])
say("descriptor_on_desired_closed", m.closed())
os.close(fd)
say("no_veth_after", "gbv0000000100" not in links())

m = Module(server)
m.send(dict(desired, generation=3, projects=desired["projects"][:1]))
status = m.until("Status")
say("again", json.dumps(status["per_project"], sort_keys=True))
m.send({"type": "Desired", "generation": 4, "projects": [], "reserved_subnets": []})
m.until("Status")
say("bridges_left", sum(1 for name in links() if name.startswith("gbp")))
say("done", "yes")
