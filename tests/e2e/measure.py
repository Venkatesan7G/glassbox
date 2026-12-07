"""Times box starts for FST-1 using the timings the core reports.

Usage: measure.py <socket> <python-project-folder>

The first start is reported on its own: it may have to gather the box's system
files. The statistics cover the 20 starts after it.
"""
import json
import socket
import sys
import time

path, folder = sys.argv[1], sys.argv[2]


def call(stream, request):
    stream.write(json.dumps(request).encode() + b"\n")
    stream.flush()
    return json.loads(stream.readline())


rows = []
for i in range(21):
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(60)
        s.connect(path)
        stream = s.makefile("rwb")
        call(stream, {"op": "hello", "version": 1, "role": "human"})
        spec = {
            "name": "quick", "project": "default", "source": folder,
            "command": ["python3", "main.py"], "programs": ["python3"], "packages": ["python3"],
            "port": None, "restart": "never",
            "limits": {"memory_bytes": 1 << 30, "cpus": None, "pids": 512, "tmp_bytes": 1 << 28},
        }
        answer = call(stream, {"op": "run", "request_id": f"measure-{i}-{time.time()}", "spec": spec})
    if answer["type"] != "started":
        sys.exit(f"start {i} failed: {answer}")
    rows.append(answer["timings"])
    time.sleep(0.3)

print("first start: " + json.dumps(rows[0]))
for key in rows[0]:
    values = sorted(row[key] for row in rows[1:])
    print(f"{key}: median {(values[9] + values[10]) / 2:g} max {values[-1]}")
