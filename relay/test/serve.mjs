// The relay on this machine, for tests, with a stand-in for Apple: every notification it would
// have sent is written to a file as one line of JSON, and none leaves the machine.
//
//   node relay/test/serve.mjs PORT FILE
//
// It prints "ready PORT" once it listens. An address that starts with "dead" is one the
// stand-in no longer knows, as Apple answers for an app that was deleted.
//
// It carries calls to a Mac's mailbox too, with the same code as the real relay (fake.mjs
// stands in for what Cloudflare gives it).
import { appendFileSync } from "node:fs";
import { createServer } from "node:http";

import { handle } from "../src/relay.js";
import { mailboxes, serveSocket } from "./fake.mjs";

const [port, file] = process.argv.slice(2);
if (!port || !file) {
  console.error("usage: node relay/test/serve.mjs PORT FILE");
  process.exit(2);
}

const pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign"]);
const env = {
  APNS_KEY: Buffer.from(await crypto.subtle.exportKey("pkcs8", pair.privateKey)).toString("base64"),
  APNS_KEY_ID: "TESTKEY000",
  APNS_TEAM_ID: "TESTTEAM00",
  APNS_TOPIC: "ai.secondstack.secondkey",
  MAILBOX: mailboxes(),
};

const deps = {
  fetch: async (url, init) => {
    const address = url.split("/").pop();
    if (address.startsWith("dead")) {
      return new Response(JSON.stringify({ reason: "Unregistered" }), { status: 410 });
    }
    const aps = JSON.parse(init.body).aps;
    appendFileSync(
      file,
      JSON.stringify({
        apple: new URL(url).host,
        address,
        topic: init.headers["apns-topic"],
        title: aps.alert.title,
        body: aps.alert.body,
        collapse: init.headers["apns-collapse-id"],
        level: aps["interruption-level"] || "active",
      }) + "\n",
    );
    return new Response(null, { status: 200 });
  },
};

const server = createServer(async (req, res) => {
  const chunks = [];
  for await (const c of req) chunks.push(c);
  const request = new Request("http://127.0.0.1" + req.url, {
    method: req.method,
    headers: req.headers,
    body: req.method === "GET" || req.method === "HEAD" ? undefined : Buffer.concat(chunks),
  });
  const answer = await handle(request, env, deps);
  res.writeHead(answer.status, Object.fromEntries(answer.headers));
  res.end(Buffer.from(await answer.arrayBuffer()));
});
server.on("upgrade", async (req, socket) => {
  const request = new Request("http://127.0.0.1" + req.url, { method: req.method, headers: req.headers });
  const answer = await handle(request, env, deps);
  if (answer.status === 101) {
    serveSocket(req, socket, answer.webSocket);
    return;
  }
  const body = Buffer.from(await answer.arrayBuffer());
  socket.end(
    "HTTP/1.1 " + answer.status + " Refused\r\nContent-Type: application/json\r\nContent-Length: " + body.length + "\r\nConnection: close\r\n\r\n" + body,
  );
});
server.listen(Number(port), "127.0.0.1", () => console.log("ready " + server.address().port));
