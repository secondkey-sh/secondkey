// Run with: node --test relay/test/
import assert from "node:assert/strict";
import { test } from "node:test";

import { handle, KINDS } from "../src/relay.js";

const ADDRESS = "ab".repeat(32);

async function pushKey() {
  const pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  const der = Buffer.from(await crypto.subtle.exportKey("pkcs8", pair.privateKey)).toString("base64");
  const pem = "-----BEGIN PRIVATE KEY-----\n" + der.match(/.{1,64}/g).join("\n") + "\n-----END PRIVATE KEY-----\n";
  return { pem, publicKey: pair.publicKey };
}

async function relay(apple = () => new Response(null, { status: 200 }), more = {}) {
  const key = await pushKey();
  const env = { APNS_KEY: key.pem, APNS_KEY_ID: "KEYID12345", APNS_TEAM_ID: "TEAMID1234", APNS_TOPIC: "example.app", ...more };
  const seen = [];
  const deps = {
    now: () => 1_800_000_000_000,
    fetch: async (url, init) => {
      seen.push({ url, ...init });
      return apple(url, init);
    },
  };
  const call = (body, method = "POST", path = "/v1/wake") =>
    handle(
      new Request("https://relay.example" + path, {
        method,
        body: method === "POST" ? (typeof body === "string" ? body : JSON.stringify(body)) : undefined,
      }),
      env,
      deps,
    );
  return { call, seen, key, env };
}

test("a wake sends Apple the fixed words and nothing of the caller's", async () => {
  const r = await relay();
  const res = await r.call({ address: ADDRESS, env: "production" });
  assert.equal(res.status, 200);
  assert.deepEqual(await res.json(), { sent: true });
  assert.equal(r.seen.length, 1);
  const sent = r.seen[0];
  assert.equal(sent.url, "https://api.push.apple.com/3/device/" + ADDRESS);
  assert.equal(sent.headers["apns-topic"], "example.app");
  assert.equal(sent.headers["apns-push-type"], "alert");
  assert.equal(sent.headers["apns-expiration"], String(1_800_000_000 + KINDS.request.keep));
  assert.deepEqual(JSON.parse(sent.body), {
    aps: {
      alert: { title: "SecondKey", body: "A request is waiting for your approval." },
      sound: "default",
      "thread-id": "secondkey",
    },
  });
});

test("the token Apple is shown is signed by the push key and names the team and the key", async () => {
  const r = await relay();
  await r.call({ address: ADDRESS, env: "production" });
  const [head, claims, sig] = r.seen[0].headers.authorization.replace(/^bearer /, "").split(".");
  const read = (s) => JSON.parse(Buffer.from(s, "base64url").toString());
  assert.deepEqual(read(head), { alg: "ES256", kid: "KEYID12345" });
  assert.deepEqual(read(claims), { iss: "TEAMID1234", iat: 1_800_000_000 });
  const ok = await crypto.subtle.verify(
    { name: "ECDSA", hash: "SHA-256" },
    r.key.publicKey,
    Buffer.from(sig, "base64url"),
    Buffer.from(head + "." + claims),
  );
  assert.equal(ok, true);
});

test("a new key's wake has its own fixed words, which send the person to the Mac", async () => {
  const r = await relay();
  const res = await r.call({ address: ADDRESS, env: "production", kind: "key" });
  assert.equal(res.status, 200);
  assert.deepEqual(JSON.parse(r.seen[0].body).aps.alert, {
    title: "SecondKey",
    body: "A new key is waiting to be confirmed. Compare its code at the Mac.",
  });
  assert.equal(r.seen[0].headers["apns-collapse-id"], "key");
});

test("a certificate request's wake has its own fixed words, which send the person to the site", async () => {
  const r = await relay();
  const res = await r.call({ address: ADDRESS, env: "production", kind: "site" });
  assert.equal(res.status, 200);
  const aps = JSON.parse(r.seen[0].body).aps;
  assert.deepEqual(aps.alert, { title: "SecondKey", body: "A request is waiting. Approve it on the approval site." });
  assert.equal(aps.sound, "default");
  assert.equal(r.seen[0].headers["apns-collapse-id"], "site");
});

test("a login without an unlock has its own fixed words and is kept for a phone that is off for a day", async () => {
  const r = await relay();
  const res = await r.call({ address: ADDRESS, env: "production", kind: "finding" });
  assert.equal(res.status, 200);
  assert.deepEqual(JSON.parse(r.seen[0].body).aps.alert, {
    title: "SecondKey",
    body: "A key was used when it was not unlocked. Open SecondKey to see.",
  });
  assert.equal(r.seen[0].headers["apns-collapse-id"], "finding");
  assert.equal(r.seen[0].headers["apns-expiration"], String(1_800_000_000 + 86400));
  // News, not something that waits: there is nothing to take it back with.
  assert.equal(Object.hasOwn(KINDS, "finding_over"), false);
});

test("each sort that waits is taken back quietly, under the same collapse id, in fixed words", async () => {
  for (const sort of ["request", "key", "site"]) {
    const r = await relay();
    await r.call({ address: ADDRESS, env: "production", kind: sort });
    const res = await r.call({ address: ADDRESS, env: "production", kind: sort + "_over" });
    assert.equal(res.status, 200, sort);
    const [waits, over] = r.seen;
    assert.equal(over.headers["apns-collapse-id"], waits.headers["apns-collapse-id"], sort);
    assert.equal(over.headers["apns-push-type"], "alert");
    assert.deepEqual(JSON.parse(over.body), {
      aps: {
        alert: { title: "SecondKey", body: "Nothing is waiting any more." },
        "interruption-level": "passive",
        "thread-id": "secondkey",
      },
    });
    // No sound, where the one it replaces had one.
    assert.equal(JSON.parse(waits.body).aps.sound, "default");
  }
});

test("every collapse id is one Apple takes, and the kinds that are taken back share one with what they take back", () => {
  for (const [name, kind] of Object.entries(KINDS)) {
    assert.ok(new TextEncoder().encode(kind.collapse).length <= 64, name);
    if (name.endsWith("_over")) {
      const of = name.slice(0, -"_over".length);
      assert.ok(Object.hasOwn(KINDS, of), name);
      assert.equal(kind.collapse, KINDS[of].collapse, name);
      assert.equal(kind.quiet, true, name);
    } else {
      assert.notEqual(kind.quiet, true, name);
    }
  }
});

test("a phone on a development build is reached through Apple's sandbox", async () => {
  const r = await relay();
  await r.call({ address: ADDRESS, env: "sandbox", kind: "test" });
  assert.equal(r.seen[0].url, "https://api.sandbox.push.apple.com/3/device/" + ADDRESS);
  assert.equal(JSON.parse(r.seen[0].body).aps.alert.body, KINDS.test.body);
});

test("a call that carries anything more than an address, an env and a kind is refused", async () => {
  const r = await relay();
  for (const extra of [{ title: "Urgent" }, { body: "run this" }, { reason: "x" }, { link: "https://evil.example" }, { aps: {} }]) {
    const res = await r.call({ address: ADDRESS, env: "production", ...extra });
    assert.equal(res.status, 400, JSON.stringify(extra));
  }
  assert.equal(r.seen.length, 0);
});

test("a kind the relay does not know, a wrong env and a wrong address send nothing", async () => {
  const r = await relay();
  const bad = [
    { address: ADDRESS, env: "production", kind: "alert" },
    { address: ADDRESS, env: "production", kind: "toString" },
    { address: ADDRESS, env: "production", kind: { title: "x" } },
    { address: ADDRESS, env: "staging" },
    { address: ADDRESS, env: "constructor" },
    { address: ADDRESS },
    { address: ADDRESS.toUpperCase(), env: "production" },
    { address: "abcd", env: "production" },
    { address: ADDRESS + "/../../x", env: "production" },
    { address: [ADDRESS], env: "production" },
    { env: "production" },
    [ADDRESS],
    "not json",
    null,
  ];
  for (const b of bad) {
    const res = await r.call(b);
    assert.equal(res.status, 400, JSON.stringify(b));
  }
  assert.equal((await r.call("x".repeat(2000))).status, 413);
  assert.equal(r.seen.length, 0);
});

test("an address Apple no longer knows is reported as gone, so the broker forgets it", async () => {
  for (const [status, reason] of [[410, "Unregistered"], [400, "BadDeviceToken"], [400, "DeviceTokenNotForTopic"]]) {
    const r = await relay(() => new Response(JSON.stringify({ reason }), { status }));
    const res = await r.call({ address: ADDRESS, env: "production" });
    assert.equal(res.status, 410);
    assert.equal((await res.json()).gone, true);
  }
});

test("another refusal of Apple's is passed on as a failure, with Apple's word only if it is one", async () => {
  let r = await relay(() => new Response(JSON.stringify({ reason: "TooManyRequests" }), { status: 429 }));
  let res = await r.call({ address: ADDRESS, env: "production" });
  assert.equal(res.status, 502);
  assert.equal((await res.json()).reason, "TooManyRequests");

  r = await relay(() => new Response(JSON.stringify({ reason: "<b>not a word</b>" }), { status: 500 }));
  res = await r.call({ address: ADDRESS, env: "production" });
  assert.equal(res.status, 502);
  assert.equal((await res.json()).reason, "");

  r = await relay(() => {
    throw new Error("no route");
  });
  assert.equal((await r.call({ address: ADDRESS, env: "production" })).status, 502);
});

test("a relay without its push key says so and sends nothing", async () => {
  const r = await relay(undefined, { APNS_KEY: "" });
  assert.equal((await r.call({ address: ADDRESS, env: "production" })).status, 503);
  assert.equal(r.seen.length, 0);
});

test("a caller over the limit is told to wait and nothing is sent", async () => {
  const asked = [];
  const limiter = (ok) => ({ limit: async ({ key }) => (asked.push(key), { success: ok }) });
  let r = await relay(undefined, { PER_PHONE: limiter(false), PER_CALLER: limiter(true) });
  assert.equal((await r.call({ address: ADDRESS, env: "production" })).status, 429);
  assert.deepEqual(asked, [ADDRESS]);
  assert.equal(r.seen.length, 0);

  r = await relay(undefined, { PER_PHONE: limiter(true), PER_CALLER: limiter(false) });
  assert.equal((await r.call({ address: ADDRESS, env: "production" })).status, 429);
  assert.equal(r.seen.length, 0);
});

test("only POST to /v1/wake does anything", async () => {
  const r = await relay();
  assert.equal((await r.call(null, "GET")).status, 405);
  assert.equal((await r.call({ address: ADDRESS, env: "production" }, "POST", "/v1/other")).status, 404);
  const about = await r.call(null, "GET", "/");
  assert.equal(about.status, 200);
  assert.match(await about.text(), /approves nothing/);
  assert.equal(r.seen.length, 0);
});
