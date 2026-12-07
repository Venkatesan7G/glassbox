#!/usr/bin/env python3
"""A pretend package registry for the build box tests (phase 2 design §4.6,
§9.1: "a fake registry in the test's pretend internet"). Serves the files of
ROOT over HTTPS on ADDRESS:443 with CERT and KEY, whatever host name was
asked for, and logs every request as "<peer> <host> <path>" to LOG.

  fake_registry.py ROOT CERT KEY ADDRESS LOG

A static folder is enough for the Go module proxy protocol (@v/list, .info,
.mod, .zip) and for a PyPI "simple" index with its files.
"""
import http.server
import os
import ssl
import sys


def main(root, cert, key, address, log):
    class Handler(http.server.SimpleHTTPRequestHandler):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, directory=root, **kwargs)

        def do_GET(self):
            with open(log, "a") as f:
                f.write(f"{self.client_address[0]} {self.headers.get('Host', '')} {self.path}\n")
            super().do_GET()

        def log_message(self, *args):
            pass

    server = http.server.ThreadingHTTPServer((address, 443), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    print("ready", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    os.umask(0o022)
    main(*sys.argv[1:])
