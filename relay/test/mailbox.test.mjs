// Run with: node --test relay/test/
import assert from "node:assert/strict";
import { test } from "node:test";

import { Calls, FIRST_ANSWER_WITHIN, checkPass, mailboxOf } from "../src/mailbox.js";
import { handle } from "../src/relay.js";
import { mailboxes } from "./fake.mjs";

const NOW = 1_800_000_000;
const b64 = (x) => Buffer.from(x).toString("base64url");

// A Mac's signer, as far as the relay sees it: a key, the mailbox named after it, and passes.
async function mac() {
  const pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  const key = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));
  const id = await mailboxOf(key);
  const pass = async (claims = {}, head = { alg: "ES256", typ: "JWT" }, signer = pair.privateKey) => {
    const text = b64(JSON.stringify(head)) + "." + b64(JSON.stringify({ aud: "secondkey-mailbox", mailbox: id, exp: NOW + 300, key: b64(key), ...claims }));
    const sig = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, signer, Buffer.from(text));
    return text + "." + b64(sig);
  };
  return { id, key, pass, pair };
}

function relay(more = {}) {
  const env = { MAILBOX: mailboxes(), ...more };
  const deps = { now: () => NOW * 1000 };
  const listen = (id, pass) =>
    handle(
      new Request("https://relay.example/v1/mailbox/" + id + "/listen", {
        headers: { upgrade: "websocket", ...(pass ? { authorization: "Bearer " + pass } : {}) },
      }),
      env,
      deps,
    );
  const post = (id, frame, method = "POST") =>
    handle(new Request("https://relay.example/v1/mailbox/" + id, { method, body: method === "POST" ? frame : undefined }), env, deps);
  return { env, listen, post };
}

// The Mac's end: it answers every call with what answer makes of the frame.
function answering(socket, answer) {
  const seen = [];
  socket.onmessage = (data) => {
    const call = new Uint8Array(data);
    const frame = Buffer.from(call.subarray(8));
    seen.push(frame);
    const got = answer(frame);
    if (!got) return;
    const out = new Uint8Array(10 + got.body.length);
    out.set(call.subarray(0, 8));
    out[8] = got.status >> 8;
    out[9] = got.status & 255;
    out.set(got.body, 10);
    socket.send(out.buffer);
  };
  return seen;
}

test("a frame posted to a mailbox reaches the Mac that listens, and its answer comes back", async () => {
  const m = await mac();
  const r = relay();
  const open = await r.listen(m.id, await m.pass());
  assert.equal(open.status, 101);
  const seen = answering(open.webSocket, (frame) => ({ status: 200, body: Buffer.concat([Buffer.from("answer to "), frame]) }));

  const res = await r.post(m.id, Buffer.from("sealed frame"));
  assert.equal(res.status, 200);
  assert.equal(Buffer.from(await res.arrayBuffer()).toString(), "answer to sealed frame");
  assert.equal(seen.length, 1);
  assert.equal(seen[0].toString(), "sealed frame");
});

test("the Mac's refusal is passed on as it is", async () => {
  const m = await mac();
  const r = relay();
  const open = await r.listen(m.id, await m.pass());
  answering(open.webSocket, () => ({ status: 403, body: Buffer.from('{"error":"this iPhone is not on the list"}') }));
  const res = await r.post(m.id, Buffer.from("x"));
  assert.equal(res.status, 403);
  assert.deepEqual(await res.json(), { error: "this iPhone is not on the list" });
});

test("with no Mac listening a phone is told so at once, and nothing is kept for later", async () => {
  const m = await mac();
  const r = relay();
  assert.equal((await r.post(m.id, Buffer.from("x"))).status, 503);

  const open = await r.listen(m.id, await m.pass());
  const seen = answering(open.webSocket, () => ({ status: 200, body: Buffer.from("ok") }));
  assert.equal(seen.length, 0);
  open.webSocket.close(1000, "");
  assert.equal((await r.post(m.id, Buffer.from("x"))).status, 503);
});

test("a call waiting when the Mac goes away is answered, not left to hang", async () => {
  const m = await mac();
  const r = relay();
  const open = await r.listen(m.id, await m.pass());
  answering(open.webSocket, () => null);
  const waiting = r.post(m.id, Buffer.from("x"));
  await new Promise((done) => setTimeout(done, 10));
  open.webSocket.close(1006, "");
  assert.equal((await waiting).status, 503);
});

test("a Mac that does not answer in time is reported, and a late or unknown answer is dropped", async () => {
  const calls = new Calls(20);
  let sent;
  const got = await calls.ask((bytes) => (sent = bytes), Buffer.from("x"));
  assert.deepEqual(got, { status: 504, body: null });
  calls.answer(new Uint8Array([...sent.subarray(0, 8), 0, 200, 1]));
  calls.answer(new Uint8Array(3));
  assert.equal(calls.waiting.size, 0);
});

test("a second connection takes over, and the first is closed", async () => {
  const m = await mac();
  const r = relay();
  const first = await r.listen(m.id, await m.pass());
  const old = answering(first.webSocket, () => ({ status: 200, body: Buffer.from("old") }));
  let closed = 0;
  first.webSocket.onclose = (code) => (closed = code);
  const second = await r.listen(m.id, await m.pass());
  answering(second.webSocket, () => ({ status: 200, body: Buffer.from("new") }));
  assert.equal(closed, 4000);
  const res = await r.post(m.id, Buffer.from("x"));
  assert.equal(Buffer.from(await res.arrayBuffer()).toString(), "new");
  assert.equal(old.length, 0);
});

test("only the holder of a mailbox's key can listen on it", async () => {
  const m = await mac();
  const other = await mac();
  const r = relay();
  const refused = [
    ["no pass", ""],
    ["not a token", "abc"],
    ["another Mac's pass", await other.pass()],
    ["another Mac's key naming this mailbox", await other.pass({ mailbox: m.id })],
    ["this mailbox's key, signed by another", await m.pass({}, undefined, other.pair.privateKey)],
    ["a pass for something else", await m.pass({ aud: "secondkey" })],
    ["a pass out of date", await m.pass({ exp: NOW - 1 })],
    ["a pass that claims to last a day", await m.pass({ exp: NOW + 86400 })],
    ["a pass with no end", await m.pass({ exp: undefined })],
    ["a pass that says it is unsigned", await m.pass({}, { alg: "none" })],
  ];
  for (const [what, pass] of refused) {
    const res = await r.listen(m.id, pass);
    assert.equal(res.status, 403, what);
  }
  assert.equal(r.env.MAILBOX.all.size === 0 || [...r.env.MAILBOX.all.values()].every((b) => b.open().length === 0), true);
  assert.equal(await checkPass(m.id, await m.pass(), NOW), "");
  // And a phone that posts is not thereby a listener.
  assert.equal((await r.post(m.id, Buffer.from("x"))).status, 503);
});

test("a name that is no mailbox, a frame too long and an empty one go nowhere", async () => {
  const m = await mac();
  const r = relay();
  const open = await r.listen(m.id, await m.pass());
  const seen = answering(open.webSocket, () => ({ status: 200, body: Buffer.from("ok") }));
  assert.equal((await r.post("ABCD", Buffer.from("x"))).status, 404);
  assert.equal((await r.post(m.id.toUpperCase(), Buffer.from("x"))).status, 404);
  assert.equal((await r.post(m.id, Buffer.alloc(64 * 1024 + 1))).status, 413);
  assert.equal((await r.post(m.id, Buffer.alloc(0))).status, 400);
  assert.equal((await r.post(m.id, null, "GET")).status, 405);
  assert.equal((await handle(new Request("https://relay.example/v1/mailbox/" + m.id + "/listen"), r.env)).status, 426);
  assert.equal(seen.length, 0);
});

test("the Mac is sent the frame and nothing else of the phone's", async () => {
  const m = await mac();
  const r = relay();
  const open = await r.listen(m.id, await m.pass());
  let call;
  open.webSocket.onmessage = (data) => (call = new Uint8Array(data));
  r.post(m.id, Buffer.from("frame"));
  await new Promise((done) => setTimeout(done, 10));
  assert.equal(call.length, 8 + 5);
  assert.equal(Buffer.from(call.subarray(8)).toString(), "frame");
  open.webSocket.close(1000, "");
});

test("an answer that is no answer is not passed on", async () => {
  const m = await mac();
  const r = relay();
  const open = await r.listen(m.id, await m.pass());
  answering(open.webSocket, () => ({ status: 302, body: Buffer.from("https://evil.example") }));
  assert.equal((await r.post(m.id, Buffer.from("x"))).status, 502);
});

test("a mailbox over its limit is told to wait and the Mac is not called", async () => {
  const m = await mac();
  const asked = [];
  const limiter = (ok) => ({ limit: async ({ key }) => (asked.push(key), { success: ok }) });
  const r = relay({ PER_MAILBOX: limiter(false), PER_CALLER: limiter(true) });
  const open = await r.listen(m.id, await m.pass());
  const seen = answering(open.webSocket, () => ({ status: 200, body: Buffer.from("ok") }));
  assert.equal((await r.post(m.id, Buffer.from("x"))).status, 429);
  assert.equal(seen.length, 0);
  assert.equal(asked.includes(m.id), true);
});

test("a relay with no mailboxes says so", async () => {
  const m = await mac();
  const res = await handle(new Request("https://relay.example/v1/mailbox/" + m.id, { method: "POST", body: "x" }), {});
  assert.equal(res.status, 503);
});

test("a listener that never answered is held for less time than one that has", async () => {
  const m = await mac();
  const r = relay();
  const open = await r.listen(m.id, await m.pass());
  const box = r.env.MAILBOX.get(m.id);
  const withins = [];
  const ask = box.calls.ask.bind(box.calls);
  box.calls.ask = (send, frame, fresh) => (withins.push(fresh), ask(send, frame, fresh));
  let reply = false;
  answering(open.webSocket, () => (reply ? { status: 200, body: Buffer.from("ok") } : null));
  box.calls.within = 20;
  box.calls.first = 20;
  const first = r.post(m.id, Buffer.from("x"));
  assert.equal((await first).status, 504);
  assert.equal(withins[0], true);
  assert.equal(FIRST_ANSWER_WITHIN < 15000, true);
  reply = true;
  assert.equal((await r.post(m.id, Buffer.from("x"))).status, 200);
  await r.post(m.id, Buffer.from("x"));
  assert.equal(withins[2], false);
});

test("listening is limited for a caller before any work is done and after the pass is checked", async () => {
  const m = await mac();
  const asked = [];
  const r = relay({ LISTEN_PER_CALLER: { limit: async ({ key }) => (asked.push(key), { success: false }) } });
  assert.equal((await r.listen(m.id, await m.pass())).status, 429);
  assert.equal(asked.length, 1);
  assert.equal((await r.listen(m.id, "")).status, 403);
  assert.equal(asked.length, 1);
});

test("a frame is limited by caller and mailbox before it is read, and the whole relay's number is last", async () => {
  const m = await mac();
  const asked = [];
  const limiter = (name, ok) => ({ limit: async () => (asked.push(name), { success: ok }) });
  let r = relay({ PER_CALLER: limiter("caller", true), PER_MAILBOX: limiter("mailbox", true), GLOBAL_MAILBOX: limiter("global", false) });
  const open = await r.listen(m.id, await m.pass());
  asked.length = 0;
  const seen = answering(open.webSocket, () => ({ status: 200, body: Buffer.from("ok") }));
  assert.equal((await r.post(m.id, Buffer.from("x"))).status, 429);
  assert.deepEqual(asked, ["caller", "mailbox", "global"]);
  assert.equal(seen.length, 0);
});
