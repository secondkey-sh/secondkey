#!/usr/bin/env python3
"""Stands in for Microsoft's sign-in service in enclave.sh, on this machine only.

usage: fake_entra.py PORT LOG

It signs one person in, tester@example.com, in tenant 11111111-2222-3333-4444-555555555555; a
sign-in asked for at the tenant other.example lands in tenant 99999999-0000-0000-0000-000000000000.
Its sign-in page asks nothing: it sends the browser straight back with a code. It takes that code
only with the secret whose hash the link carried, and gives a newer sign-in with each token, taking
only the newest. Each call is appended to LOG.
"""
import base64
import hashlib
import json
import sys
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer

HOME, OTHER = "11111111-2222-3333-4444-555555555555", "99999999-0000-0000-0000-000000000000"
PERSON = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
port, log = int(sys.argv[1]), sys.argv[2]
state = {"challenge": "", "turn": 0, "tenant": HOME}


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def note(line):
    with open(log, "a") as f:
        f.write(line + "\n")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def answer(self, status, body):
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urllib.parse.urlparse(self.path)
        q = urllib.parse.parse_qs(url.query)
        if not url.path.endswith("/oauth2/v2.0/authorize"):
            self.answer(404, {"error": "not_found"})
            return
        asked = url.path.split("/")[1]
        state["tenant"] = OTHER if asked == "other.example" else HOME
        state["challenge"] = q.get("code_challenge", [""])[0]
        note("authorize %s %s" % (asked, q.get("client_id", [""])[0]))
        back = q["redirect_uri"][0] + "/?" + urllib.parse.urlencode({"code": "a-code-from-the-sign-in-page", "state": q["state"][0]})
        self.send_response(302)
        self.send_header("Location", back)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_POST(self):
        form = urllib.parse.parse_qs(self.rfile.read(int(self.headers.get("Content-Length", "0"))).decode())
        get = lambda k: form.get(k, [""])[0]
        if not self.path.endswith("/oauth2/v2.0/token"):
            self.answer(404, {"error": "not_found"})
            return
        grant = get("grant_type")
        if grant == "authorization_code":
            seen = b64(hashlib.sha256(get("code_verifier").encode()).digest())
            if get("code") != "a-code-from-the-sign-in-page" or seen != state["challenge"]:
                self.answer(400, {"error": "invalid_grant", "error_description": "AADSTS70008: the code is wrong or was used."})
                return
            note("code %s" % self.path.split("/")[1])
        elif grant == "refresh_token":
            if get("refresh_token") != "a-sign-in-%d" % state["turn"]:
                self.answer(400, {"error": "invalid_grant", "error_description": "AADSTS70000: not the newest sign-in."})
                return
            note("refresh %s %s" % (self.path.split("/")[1], get("scope").split(" ")[0]))
        else:
            self.answer(400, {"error": "unsupported_grant_type"})
            return
        state["turn"] += 1
        claims = {"tid": state["tenant"], "oid": PERSON, "preferred_username": "tester@example.com"}
        resource = get("scope").split(" ")[0].removesuffix("/.default")
        self.answer(200, {
            "access_token": "a-token-%d-for-%s" % (state["turn"], resource), "expires_in": 3600,
            "refresh_token": "a-sign-in-%d" % state["turn"],
            "id_token": "e30." + b64(json.dumps(claims).encode()) + ".sig",
        })


HTTPServer(("127.0.0.1", port), Handler).serve_forever()
