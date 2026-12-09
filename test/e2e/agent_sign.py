#!/usr/bin/env python3
"""Asks the local agent, as ssh would, to sign with its first key, or with the key named.

  agent_sign.py login USER [KEY]   an SSH login request as USER
  agent_sign.py other              bytes that are not a login request

Exits 0 if the agent signed and 1 if it refused. The test server would turn away a user it does
not know before ssh ever asked the agent, so this is how the test reaches the agent's own check.
"""
import os
import socket
import struct
import sys


def string(b):
    return struct.pack(">I", len(b)) + b


def call(sock, body):
    sock.sendall(struct.pack(">I", len(body)) + body)
    size = struct.unpack(">I", read(sock, 4))[0]
    return read(sock, size)


def read(sock, n):
    out = b""
    while len(out) < n:
        chunk = sock.recv(n - len(out))
        if not chunk:
            sys.exit("the agent closed the connection")
        out += chunk
    return out


def main():
    sock = socket.socket(socket.AF_UNIX)
    sock.connect(os.environ["SECONDKEY_AGENT_SOCK"])
    reply = call(sock, bytes([11]))  # SSH_AGENTC_REQUEST_IDENTITIES
    if reply[0] != 12 or struct.unpack(">I", reply[1:5])[0] == 0:
        sys.exit("the agent offers no key")
    count, at, key = struct.unpack(">I", reply[1:5])[0], 5, None
    want = sys.argv[3] if sys.argv[1] == "login" and len(sys.argv) > 3 else None
    for _ in range(count):
        size = struct.unpack(">I", reply[at:at + 4])[0]
        blob = reply[at + 4:at + 4 + size]
        at += 4 + size
        size = struct.unpack(">I", reply[at:at + 4])[0]
        comment = reply[at + 4:at + 4 + size].decode()
        at += 4 + size
        # The agent's comment names the key: "secondkey-key-NAME" or "key NAME is ...".
        if key is None and (want is None or comment == "secondkey-key-" + want or comment.startswith("key " + want + " ")):
            key = blob
    if key is None:
        sys.exit("the agent offers no key called %s" % want)
    algo = key[4:4 + struct.unpack(">I", key[:4])[0]]
    if sys.argv[1] == "login":
        # The body of SSH_MSG_USERAUTH_REQUEST, as RFC 4252 has a client sign it.
        data = (string(os.urandom(32)) + bytes([50]) + string(sys.argv[2].encode()) +
                string(b"ssh-connection") + string(b"publickey") + bytes([1]) + string(algo) + string(key))
    else:
        data = b"SSHSIG" + os.urandom(32)
    reply = call(sock, bytes([13]) + string(key) + string(data) + struct.pack(">I", 0))  # SIGN_REQUEST
    sys.exit(0 if reply[0] == 14 else 1)


if __name__ == "__main__":
    main()
