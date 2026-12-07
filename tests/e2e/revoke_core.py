#!/usr/bin/env python3
"""A stand-in for the core, for test_42_revoke.sh, driven by files. The real
core sends no egress lines yet (slice 3), so the module is told here.

  revoke_core.py SOCKET DIR

For each file DIR/req<N> (in order) it sends the message in it (an Attach has
"netns": a path, whose descriptor goes along) and writes the module's answer to
DIR/answer<N>. After a reconnect it sends the last Desired again, as the core
does. Events are appended to DIR/events, every Status (asked for or not) to
DIR/status.
"""
import json
import os
import socket
import sys
import time

path, directory = sys.argv[1:3]
ANSWERS = {"Desired": "Status", "Attach": "Attached", "Detach": "Detached"}

server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
server.bind(path)
os.chmod(path, 0o666)
server.listen()
server.settimeout(0.05)

n, desired = 1, None
module, buffer, waiting = None, b"", None
welcomed, pinged = False, 0.0


def send(message, fds=()):
    data = json.dumps(message).encode() + b"\n"
    if fds:
        data = data[socket.send_fds(module, [data], list(fds)):]
    if data:
        module.sendall(data)


while True:
    if module is None:
        try:
            module = server.accept()[0]
        except socket.timeout:
            continue
        module.settimeout(0.05)
        buffer, welcomed = b"", False
    request = os.path.join(directory, f"req{n}")
    # a silent core is taken for a dead one
    if welcomed and time.monotonic() - pinged > 3:
        pinged = time.monotonic()
        send({"type": "Ping", "seq": 1})
    try:
        data = module.recv(65536)
        if not data:
            module, waiting = None, None
            continue
        buffer += data
    except socket.timeout:
        pass
    while b"\n" in buffer:
        line, buffer = buffer.split(b"\n", 1)
        message = json.loads(line)
        if message["type"] == "Status":
            with open(os.path.join(directory, "status"), "a") as f:
                f.write(json.dumps(message, sort_keys=True) + "\n")
        if message["type"] == "Hello":
            send({"type": "Welcome", "version": 1})
            welcomed = True
            # a new request is the newer state
            if desired and not os.path.exists(request):
                send(desired)
        elif message["type"] == "Events":
            with open(os.path.join(directory, "events"), "a") as f:
                for event in message["events"]:
                    f.write(f"{event['kind']}|{event['reason']}\n")
            send({"type": "EventsAck", "seq": message["seq"]})
        elif message["type"] == waiting:
            with open(os.path.join(directory, "tmp"), "w") as f:
                f.write(json.dumps(message, sort_keys=True) + "\n")
            os.rename(os.path.join(directory, "tmp"), os.path.join(directory, f"answer{n}"))
            n, waiting = n + 1, None
    request = os.path.join(directory, f"req{n}")  # n may have just moved on
    if welcomed and waiting is None and os.path.exists(request):
        with open(request) as f:
            message = json.load(f)
        fds = []
        if "netns" in message:
            fds = [os.open(message.pop("netns"), os.O_RDONLY)]
        if message["type"] == "Desired":
            desired = message
        waiting = ANSWERS[message["type"]]
        send(message, fds)
        for fd in fds:
            os.close(fd)
