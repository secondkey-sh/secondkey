#!/usr/bin/env python3
"""Stands in for AWS's Security Token Service in enclave.sh, on this machine only.

usage: fake_sts.py PORT LOG

It knows one access key, AKIAEXAMPLEEXAMPLE00, in account 111122223333, and one in another
account, AKIAOTHERACCOUNT0000 in 999900001111. Each call's action is appended to LOG. It does not
check the signature: the unit tests do that, against AWS's own published examples.
"""
import datetime
import sys
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer

ACCOUNTS = {"AKIAEXAMPLEEXAMPLE00": "111122223333", "AKIAOTHERACCOUNT0000": "999900001111"}
port, log = int(sys.argv[1]), sys.argv[2]


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def answer(self, status, body):
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/xml")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        form = urllib.parse.parse_qs(self.rfile.read(int(self.headers.get("Content-Length", "0"))).decode())
        action = form.get("Action", [""])[0]
        auth = self.headers.get("Authorization", "")
        key = auth.partition("Credential=")[2].partition("/")[0]
        host = self.headers.get("Host", "")
        with open(log, "a") as f:
            f.write("%s %s %s %s\n" % (action, key, host, form.get("DurationSeconds", [""])[0]))
        account = ACCOUNTS.get(key)
        if account is None or "/sts/aws4_request" not in auth or not self.headers.get("X-Amz-Date"):
            self.answer(403, "<ErrorResponse><Error><Code>InvalidClientTokenId</Code><Message>The security token included in the request is invalid.</Message></Error></ErrorResponse>")
            return
        if action == "GetCallerIdentity":
            self.answer(200, "<GetCallerIdentityResponse><GetCallerIdentityResult><Arn>arn:aws:iam::%s:user/tester</Arn>"
                        "<UserId>AIDAEXAMPLE</UserId><Account>%s</Account></GetCallerIdentityResult></GetCallerIdentityResponse>" % (account, account))
        elif action in ("GetSessionToken", "AssumeRole"):
            ends = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=int(form["DurationSeconds"][0]))
            self.answer(200, "<%sResponse><%sResult><Credentials><AccessKeyId>ASIAEXAMPLESESSION00</AccessKeyId>"
                        "<SecretAccessKey>a-session-secret</SecretAccessKey><SessionToken>a-session-token</SessionToken>"
                        "<Expiration>%s</Expiration></Credentials></%sResult></%sResponse>"
                        % (action, action, ends.strftime("%Y-%m-%dT%H:%M:%SZ"), action, action))
        else:
            self.answer(400, "<ErrorResponse><Error><Code>InvalidAction</Code><Message>no</Message></Error></ErrorResponse>")


HTTPServer(("127.0.0.1", port), Handler).serve_forever()
