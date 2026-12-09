#!/usr/bin/env python3
"""Call one MCP tool on the agent machine, the way an MCP client would.

usage: mcp_call.py --list
       mcp_call.py TOOL '{"json": "arguments"}'

Starts `secondkey mcp` in the agent container, or the command in MCP_CMD, does the MCP
handshake over stdio, makes one call, prints the text of the result and exits non-zero if the
tool reported an error.
"""
import json
import os
import shlex
import subprocess
import sys


def main():
    command = ["docker", "compose", "exec", "-T", "agent", "secondkey", "mcp"]
    if os.environ.get("MCP_CMD"):
        command = shlex.split(os.environ["MCP_CMD"])
    proc = subprocess.Popen(
        command,
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)

    def send(msg):
        proc.stdin.write(json.dumps(msg) + "\n")
        proc.stdin.flush()

    def reply(want_id):
        for line in proc.stdout:
            msg = json.loads(line)
            if msg.get("id") == want_id:
                return msg
        sys.exit("the MCP server closed the connection")

    send({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
        "protocolVersion": "2025-06-18", "capabilities": {},
        "clientInfo": {"name": "e2e", "version": "0"}}})
    reply(1)
    send({"jsonrpc": "2.0", "method": "notifications/initialized"})

    if sys.argv[1] == "--list":
        send({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        for tool in reply(2)["result"]["tools"]:
            print(tool["name"])
        code = 0
    else:
        args = json.loads(sys.argv[2]) if len(sys.argv) > 2 else {}
        send({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
              "params": {"name": sys.argv[1], "arguments": args}})
        msg = reply(2)
        if "error" in msg:
            print(msg["error"].get("message", msg["error"]))
            code = 1
        else:
            result = msg["result"]
            text = "\n".join(c.get("text", "") for c in result.get("content", []))
            # Print the command's own output first when there is some, so callers can match it.
            if "--- stdout ---\n" in text:
                print(text.split("--- stdout ---\n", 1)[1].split("\n--- stderr ---", 1)[0])
            print(text)
            code = 1 if result.get("isError") else 0
    proc.stdin.close()
    proc.wait(timeout=10)
    sys.exit(code)


if __name__ == "__main__":
    main()
