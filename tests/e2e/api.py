"""Raw API requests for tests that the command line cannot express.

Usage: api.py <socket> approve <box> <class> <role>
       api.py <socket> forge|nohello <box>
       api.py <socket> replay <project-folder>
       api.py <socket> events <box> [limit]
       api.py <socket> allevents
       api.py <socket> report <project> <count>
       api.py <socket> longreport <project> <box>
       api.py <socket> remove <box> <role> [confirm_owner]
"""
import json
import socket
import sys


class Core:
    def __init__(self, path, role="human", hello=True):
        self.s = socket.socket(socket.AF_UNIX)
        self.s.settimeout(60)
        self.s.connect(path)
        self.f = self.s.makefile("rwb")
        if hello:
            self.call({"op": "hello", "version": 1, "role": role})

    def call(self, request):
        self.f.write(json.dumps(request).encode() + b"\n")
        self.f.flush()
        return json.loads(self.f.readline())


path, action = sys.argv[1], sys.argv[2]
if action == "approve":
    box, cls, role = sys.argv[3:6]
    print(Core(path, role).call({"op": "approve_grant", "target": {"name": box, "project": None},
                                 "class": cls, "grant": "~/.ssh"}))
elif action == "forge":
    print(Core(path).call({"op": "emit_event", "kind": "grant.approved"}))
elif action == "nohello":
    print(Core(path, hello=False).call({"op": "ps"}))
elif action == "events":
    # One line per event of a box: kind|class|requires_human|reason|fix
    answer = Core(path).call({"op": "events", "target": {"name": sys.argv[3], "project": None},
                              "limit": int(sys.argv[4]) if len(sys.argv) > 4 else 1000})
    if answer["type"] != "events":
        sys.exit(f"events failed: {answer}")
    for e in answer["events"]:
        print("|".join([e["kind"], e["class"], str(e["requires_human"]).lower(), e["reason"],
                        e["suggested_fix"]]))
elif action == "allevents":
    # Reasons of every event the caller may see, one per line.
    answer = Core(path).call({"op": "events", "target": None, "limit": 1000})
    if answer["type"] != "events":
        sys.exit(f"events failed: {answer}")
    for e in answer["events"]:
        print(e["kind"] + "|" + e["reason"])
elif action == "report":
    # api.py <socket> report <project> <count>: failure reports for a project
    # the caller has nothing in. Prints how many were answered "Recorded.".
    core, recorded = Core(path), 0
    for n in range(int(sys.argv[4])):
        answer = core.call({"op": "report_failure", "project": sys.argv[3], "box_name": "x",
                            "reason": "flood %d" % n, "suggested_fix": "none"})
        recorded += answer.get("message") == "Recorded."
        last = answer
    print("recorded=%d last=%s" % (recorded, last.get("message", "")))
elif action == "longreport":
    # api.py <socket> longreport <project> <box>: one report with a 20 KB reason.
    answer = Core(path).call({"op": "report_failure", "project": sys.argv[3],
                              "box_name": sys.argv[4], "reason": "long-reason " + "r" * 20000,
                              "suggested_fix": "f" * 20000})
    print(answer.get("message", answer))
elif action == "remove":
    # api.py <socket> remove <box> <role> [confirm_owner]: a removal as any
    # client could send it, with or without a confirmation.
    request = {"op": "remove", "target": {"name": sys.argv[3], "project": None}}
    if len(sys.argv) > 5:
        request["confirm_owner"] = int(sys.argv[5])
    answer = Core(path, sys.argv[4]).call(request)
    print(answer["type"], answer.get("message", ""))
elif action == "raw":
    # api.py <socket> raw <name> <folder> <libraries,comma-separated> <command...>
    # A run request as any client could send it, bypassing the check.
    name, folder, libraries = sys.argv[3:6]
    spec = {"name": name, "project": "default", "source": folder, "command": sys.argv[6:],
            "programs": [], "packages": [], "port": None, "restart": "never",
            "libraries": [l for l in libraries.split(",") if l]}
    spec["limits"] = {"memory_bytes": 1 << 29, "cpus": None, "pids": 64, "tmp_bytes": 1 << 26}
    answer = Core(path).call({"op": "run", "request_id": f"raw-{name}-{libraries}", "spec": spec})
    print(answer["type"], answer.get("message", ""))
elif action == "replay":
    spec = {"name": "replay", "project": "default", "source": sys.argv[3],
            "command": ["python3", "main.py"], "programs": ["python3"], "packages": ["python3"],
            "port": None, "restart": "never"}
    spec["limits"] = {"memory_bytes": 1 << 29, "cpus": None, "pids": 64, "tmp_bytes": 1 << 26}
    request = {"op": "run", "request_id": "replay-1", "spec": spec}
    first = Core(path).call(request)
    second = Core(path).call(request)
    print("same_start=%s" % (first["type"] == "started" and second["type"] == "started" and
                             first["info"]["started_ms"] == second["info"]["started_ms"]))
    if first["type"] != "started":
        print(first)
