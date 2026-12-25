"""Carry encrypted test traffic through Docker stdin, without network access."""

import json
import socketserver
import subprocess
import sys
import threading

GUEST = """
import os, select, socket, sys
with socket.create_connection(('127.0.0.1',4646), timeout=5) as server:
    server.settimeout(30)
    while True:
        for source in select.select([0,server], [], [], 30)[0] or [None]:
            if source is None:
                sys.exit()
            data = os.read(0,65536) if source == 0 else server.recv(65536)
            if not data:
                sys.exit()
            if source == 0:
                server.sendall(data)
            else:
                sys.stdout.buffer.write(data)
                sys.stdout.buffer.flush()
"""


def rehearse(container, broker, guest):
    class Relay(socketserver.BaseRequestHandler):
        def handle(self):
            with subprocess.Popen(
                ["docker", "exec", "-i", container, "./python", "-I", "-c", GUEST],
                stdin=self.request,
                stdout=self.request,
            ) as proc:
                try:
                    proc.wait(timeout=155)
                except subprocess.TimeoutExpired:
                    proc.kill()

    with socketserver.ThreadingTCPServer(("127.0.0.1", 0), Relay) as relay:
        relay.daemon_threads = True
        threading.Thread(target=relay.serve_forever, daemon=True).start()
        broker.update(origin=f"https://localhost:{relay.server_address[1]}",
                      auth_method="fixture", audience="fixture")
        encoded = json.dumps(broker).encode()
        sys.stdout.buffer.write(len(encoded).to_bytes(4,"big") + encoded)
        sys.stdout.buffer.flush()
        if sys.stdin.buffer.read(1) == b"R":
            subprocess.run(["docker", "exec", container, "touch", "wait-running"], check=True, timeout=5)
            if guest.readline() != b"running\n":
                raise SystemExit("Disposable task did not start")
            sys.stdout.buffer.write(b"R")
            sys.stdout.buffer.flush()
            sys.stdin.buffer.read(1)
        relay.shutdown()
    # The guest can finish and --rm can remove the exec instance before this
    # call returns. The guest's own successful exit confirms delivery.
    subprocess.run(["docker", "exec", container, "touch", "done"],
                   stderr=subprocess.DEVNULL, timeout=10)
