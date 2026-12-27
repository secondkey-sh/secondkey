#!/usr/bin/env python3
"""Stands in for DigitalOcean's API in enclave.sh, on this machine only.

usage: fake_do.py PORT LOG

It knows one API token, in team 22222222-3333-4444-5555-666666666666, and one in another team,
99999999-0000-0000-0000-000000000000. Each call is appended to LOG, with whether it came with a
token it knows, never the token.
"""
import json
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer

TEAMS = {
    "dop_v1_" + "ab" * 32: "22222222-3333-4444-5555-666666666666",
    "dop_v1_" + "cd" * 32: "99999999-0000-0000-0000-000000000000",
}
port, log = int(sys.argv[1]), sys.argv[2]


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def answer(self, status, body):
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Ratelimit-Remaining", "4999")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def call(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", "0"))).decode()
        team = TEAMS.get(self.headers.get("Authorization", "").removeprefix("Bearer "))
        with open(log, "a") as f:
            f.write("%s %s %s %s\n" % (self.command, self.path, "known" if team else "unknown", body))
        if team is None:
            self.answer(401, {"id": "Unauthorized", "message": "Unable to authenticate you"})
        elif self.path == "/v2/account":
            self.answer(200, {"account": {"email": "tester@example.com", "uuid": "77777777-7777-7777-7777-777777777777",
                                          "team": {"uuid": team, "name": "Testers"}}})
        elif self.command == "POST":
            self.answer(202, {"droplet": {"id": 7, "name": json.loads(body or "{}").get("name", "")}})
        else:
            self.answer(200, {"droplets": [{"id": 7, "name": "web"}], "meta": {"total": 1}})

    do_GET = do_POST = do_DELETE = do_PUT = do_PATCH = call


HTTPServer(("127.0.0.1", port), Handler).serve_forever()
