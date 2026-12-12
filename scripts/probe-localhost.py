#!/usr/bin/env python3
"""Check whether a command inside an agent sandbox can reach localhost.

Run `serve` outside the sandbox, then `connect PORT` from inside it.
"""

import socket
import sys

HOST = "127.0.0.1"


def serve():
    with socket.socket() as server:
        server.bind((HOST, 0))
        server.listen()
        print(f"listening on port {server.getsockname()[1]} (Ctrl-C to stop)", flush=True)
        while True:
            client, _ = server.accept()
            client.close()


def connect(port):
    try:
        with socket.create_connection((HOST, port), timeout=3):
            print("connected")
            return 0
    except OSError as error:
        print(f"blocked: {error}")
        return 1


def main(argv):
    if argv[1:] == ["serve"]:
        serve()
    if len(argv) == 3 and argv[1] == "connect" and argv[2].isdigit():
        return connect(int(argv[2]))
    print("usage: probe-localhost.py serve | connect PORT", file=sys.stderr)
    return 2


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv))
    except KeyboardInterrupt:
        pass
