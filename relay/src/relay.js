// The SecondKey relay: it wakes an iPhone that has the SecondKey app, when a broker says a
// request waits there. It runs as a Cloudflare Worker, and holds the one thing a broker on
// somebody's Mac cannot: the key Apple takes notifications for the app from.
//
// It also carries the app's sealed calls to a Mac that no address reaches, and the sealed
// answers back (mailbox.js). It can read none of them.
//
// It is not trusted, and is built so that it need not be:
//
//   - It is told nothing of a request. A call names a phone's push address and one of the kinds
//     below, and that is all it takes.
//   - Every word of a notification is written here. A caller picks a kind, never a text, so a
//     broker that was taken over cannot use the relay to tell a person anything of its own.
//   - A notification approves nothing. The app shows only what the signer sealed to it, and an
//     approval is Face ID's signature, checked by the signer and again by the Mac that asked.
//     Whoever holds this relay, or its key, can send a phone a false "a request is waiting"
//     and can hold a true one back. Neither unlocks anything.
//
// Anybody who knows a phone's push address can ask for a notification to it. The address is 32
// random bytes that only the phone and its own broker have; the limits below keep a caller who
// has one from doing more than annoy.

import { MAILBOX, MAX_FRAME, checkPass } from "./mailbox.js";

export { Mailbox } from "./mailbox.js";

// What replaces a notification once nothing of its sort waits any more. Apple lets nobody take
// a notification back, only replace it, and the replacement must say something: it says what
// became of what waited, so that it does not read as news of its own.
function over(collapse, body) {
  return { title: "SecondKey", body, collapse, keep: 600, quiet: true };
}

// KINDS is everything this relay can say. A kind that is quiet makes no sound and does not
// light the screen.
export const KINDS = {
  request: {
    title: "SecondKey",
    body: "A request is waiting for your approval.",
    collapse: "request",
    // As long as a request waits: a phone that was off is not told of one long gone.
    keep: 600,
  },
  // A new key at the Mac waits to be confirmed. The app confirms none: the words send the
  // person to the Mac, where the code to compare is.
  key: {
    title: "SecondKey",
    body: "A new key is waiting to be confirmed. Compare its code at the Mac.",
    collapse: "key",
    keep: 600,
  },
  // A certificate request waits. Only a passkey approves one, so the app leads to the site.
  site: {
    title: "SecondKey",
    body: "A request is waiting. Approve it on the approval site.",
    collapse: "site",
    keep: 600,
  },
  // A key was used for a login that no unlock accounts for. News, not something that waits:
  // nothing takes it back, and a phone that was off for a while is still told.
  finding: {
    title: "SecondKey",
    body: "A key was used when it was not unlocked. Open SecondKey to see.",
    collapse: "finding",
    keep: 86400,
  },
  // Once nothing of a sort waits any more, its notification is replaced, quietly, by one with
  // the same collapse id: no sound, and passive, so the screen does not light up. A phone that
  // was off is sent only the newest of the two (Apple keeps one notification per app).
  request_over: over("request", "The request was answered, withdrawn or expired."),
  key_over: over("key", "The new key was confirmed or deleted."),
  site_over: over("site", "The request was answered, withdrawn or expired."),
  test: {
    title: "SecondKey test",
    body: "Notifications from your Mac reach this iPhone.",
    collapse: "test",
    keep: 60,
  },
};

const APPLE = {
  production: "https://api.push.apple.com",
  sandbox: "https://api.sandbox.push.apple.com",
};

// An address Apple gives a device: 32 bytes today, and Apple says it may grow.
const ADDRESS = /^[0-9a-f]{64,200}$/;

const MAX_BODY = 1024;

// Apple wants a provider's token renewed no more often than every twenty minutes and no less
// often than every hour.
const TOKEN_FOR = 40 * 60;

let cached = { token: "", made: 0, for: "" };

function json(status, body) {
  return new Response(JSON.stringify(body) + "\n", {
    status,
    headers: { "content-type": "application/json", "cache-control": "no-store" },
  });
}

function b64url(bytes) {
  let s = "";
  for (const b of new Uint8Array(bytes)) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

// providerToken signs the token Apple asks of a sender: who it is and when it was made, under
// the push key. The key is read from the Worker's secret and never leaves it.
export async function providerToken(env, now) {
  // The key is part of the name, so a new key is never answered with the old key's token.
  const who = env.APNS_TEAM_ID + "/" + env.APNS_KEY_ID + "/" + env.APNS_KEY;
  if (cached.token && cached.for === who && now - cached.made < TOKEN_FOR && now >= cached.made) {
    return cached.token;
  }
  const pem = String(env.APNS_KEY || "").replace(/-----[A-Z ]+-----/g, "").replace(/\s+/g, "");
  const der = Uint8Array.from(atob(pem), (c) => c.charCodeAt(0));
  const key = await crypto.subtle.importKey("pkcs8", der, { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
  const text = new TextEncoder();
  const head = b64url(text.encode(JSON.stringify({ alg: "ES256", kid: env.APNS_KEY_ID })));
  const claims = b64url(text.encode(JSON.stringify({ iss: env.APNS_TEAM_ID, iat: now })));
  const sig = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key, text.encode(head + "." + claims));
  cached = { token: head + "." + claims + "." + b64url(sig), made: now, for: who };
  return cached.token;
}

function configured(env) {
  return Boolean(env.APNS_KEY && env.APNS_KEY_ID && env.APNS_TEAM_ID && env.APNS_TOPIC);
}

// Apple's reasons that mean the address will never work again, so the broker should forget it.
const GONE = new Set(["BadDeviceToken", "Unregistered", "DeviceTokenNotForTopic", "ExpiredToken"]);

// callerOf names who a call comes from, for the limits. An IPv4 address is as it is. An IPv6
// one is cut to its /64, because one person is given a whole /64 and could otherwise make
// 2^64 callers; an IPv4 address written in IPv6 is the IPv4 address.
export function callerOf(ip) {
  const text = String(ip || "").trim().toLowerCase().replace(/^\[|\]$/g, "").replace(/%.*$/, "");
  if (!text) return "unknown";
  if (!text.includes(":")) return text;
  const mapped = /^(?:0{0,4}:){2,5}(?:ffff:)?(\d{1,3}(?:\.\d{1,3}){3})$/.exec(text);
  if (mapped) return mapped[1];
  let [head, tail] = text.split("::");
  const groups = (t) => (t ? t.split(":") : []);
  let words = groups(head);
  if (tail !== undefined) {
    const rest = groups(tail);
    while (words.length + rest.length < 8) words.push("0");
    words = words.concat(rest);
  }
  if (words.length !== 8) return text;
  // ::ffff:7f00:1, the same address in hex groups.
  if (words.slice(0, 5).every((w) => /^0+$|^$/.test(w)) && /^0*ffff$/.test(words[5])) {
    const hi = parseInt(words[6], 16);
    const lo = parseInt(words[7], 16);
    return [hi >> 8, hi & 255, lo >> 8, lo & 255].join(".");
  }
  return "v6:" + words.slice(0, 4).map((w) => w.replace(/^0+(?=.)/, "")).join(":");
}

// readCapped reads a body as it arrives and stops at max bytes, so a chunked body with no
// length cannot be held whole before it is refused. It returns null for one that is too long.
export async function readCapped(request, max) {
  if (!request.body) return new Uint8Array(0);
  const reader = request.body.getReader();
  const parts = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.length;
    if (total > max) {
      try {
        await reader.cancel();
      } catch {
        // It is refused either way.
      }
      return null;
    }
    parts.push(value);
  }
  const out = new Uint8Array(total);
  let at = 0;
  for (const part of parts) {
    out.set(part, at);
    at += part.length;
  }
  return out;
}

// limited says whether a caller has asked too often. The limiter is Cloudflare's, when the
// Worker has one; without it (a test, a self-hosted copy) nothing is limited.
async function limited(limiter, key) {
  if (!limiter) return false;
  try {
    return !(await limiter.limit({ key })).success;
  } catch {
    return false;
  }
}

async function wake(request, env, deps) {
  if (!configured(env)) {
    return json(503, { error: "this relay has no push key yet" });
  }
  // Who asks is limited before the body is read, and the whole relay's number comes last: a
  // stranger who is over his own limit never spends it, so a real Mac's wake is the last thing
  // that a flood of calls from many places can hurt.
  const from = callerOf(request.headers.get("cf-connecting-ip"));
  if (await limited(env.PER_CALLER, from)) {
    return json(429, { error: "too many notifications; try again in a minute" });
  }
  const bytes = await readCapped(request, MAX_BODY);
  if (bytes === null) {
    return json(413, { error: "the call is too long" });
  }
  const raw = new TextDecoder().decode(bytes);
  let ask;
  try {
    ask = JSON.parse(raw);
  } catch {
    return json(400, { error: "the call is not JSON" });
  }
  const names = ask && typeof ask === "object" && !Array.isArray(ask) ? Object.keys(ask) : null;
  if (!names || names.some((n) => n !== "address" && n !== "env" && n !== "kind")) {
    // Nothing else is taken, so nothing else can be carried.
    return json(400, { error: "a call names an address, an env and a kind, and nothing else" });
  }
  if (typeof ask.address !== "string" || !ADDRESS.test(ask.address)) {
    return json(400, { error: "that is not a push address" });
  }
  if (typeof ask.env !== "string" || !Object.hasOwn(APPLE, ask.env)) {
    return json(400, { error: "env is production or sandbox" });
  }
  const apple = APPLE[ask.env];
  const kind = ask.kind === undefined ? "request" : ask.kind;
  if (typeof kind !== "string" || !Object.hasOwn(KINDS, kind)) {
    return json(400, { error: "kind is one of " + Object.keys(KINDS).join(", ") });
  }
  if ((await limited(env.PER_PHONE, ask.address)) || (await limited(env.GLOBAL_WAKE, "wake"))) {
    return json(429, { error: "too many notifications; try again in a minute" });
  }

  const say = KINDS[kind];
  const now = Math.floor(deps.now() / 1000);
  const payload = {
    aps: say.quiet
      ? { alert: { title: say.title, body: say.body }, "interruption-level": "passive", "thread-id": "secondkey" }
      : { alert: { title: say.title, body: say.body }, sound: "default", "thread-id": "secondkey" },
  };
  let res;
  try {
    res = await deps.fetch(apple + "/3/device/" + ask.address, {
      method: "POST",
      headers: {
        authorization: "bearer " + (await providerToken(env, now)),
        "apns-topic": env.APNS_TOPIC,
        "apns-push-type": "alert",
        "apns-priority": "10",
        "apns-expiration": String(now + say.keep),
        "apns-collapse-id": say.collapse,
        "content-type": "application/json",
      },
      body: JSON.stringify(payload),
    });
  } catch (e) {
    return json(502, { error: "Apple could not be reached: " + String((e && e.message) || e) });
  }
  if (res.status === 200) {
    return json(200, { sent: true });
  }
  let reason = "";
  try {
    reason = String((await res.json()).reason || "");
  } catch {
    // Apple answered with no reason.
  }
  // Apple's reasons are a fixed list of words; anything else is not passed on.
  if (!/^[A-Za-z]{1,64}$/.test(reason)) reason = "";
  if (res.status === 410 || GONE.has(reason)) {
    return json(410, { error: "this iPhone no longer takes notifications at that address", gone: true, reason });
  }
  if (res.status === 403 || reason === "InvalidProviderToken" || reason === "ExpiredProviderToken") {
    // The next call signs a new token.
    cached = { token: "", made: 0, for: "" };
  }
  return json(502, { error: "Apple refused the notification", reason, apple: res.status });
}

// mailbox answers a call to one Mac's mailbox: the Mac's own, to listen, or a phone's frame.
// What a mailbox does is in mailbox.js; here is who may reach it, and how often.
async function mailbox(request, env, deps, id, listen) {
  if (!MAILBOX.test(id)) {
    return json(404, { error: "nothing is here" });
  }
  if (!env.MAILBOX) {
    return json(503, { error: "this relay carries no calls" });
  }
  const from = callerOf(request.headers.get("cf-connecting-ip"));
  const box = env.MAILBOX.get(env.MAILBOX.idFromName(id));
  if (listen) {
    if (request.method !== "GET" || (request.headers.get("upgrade") || "").toLowerCase() !== "websocket") {
      return json(426, { error: "a Mac listens here over a WebSocket" });
    }
    const pass = (request.headers.get("authorization") || "").replace(/^bearer /i, "");
    const why = await checkPass(id, pass, Math.floor(deps.now() / 1000));
    if (why) {
      return json(403, { error: why });
    }
    // A Mac that listens connects once, and again after a lost network: a few a minute. A
    // caller who opens more than that is not one.
    if ((await limited(env.LISTEN_PER_CALLER, from)) || (await limited(env.PER_CALLER, from))) {
      return json(429, { error: "too many connections; try again in a minute" });
    }
    return box.fetch(request);
  }
  if (request.method !== "POST") {
    return json(405, { error: "POST a frame here" });
  }
  if (Number(request.headers.get("content-length") || 0) > MAX_FRAME) {
    return json(413, { error: "the frame is too long" });
  }
  if ((await limited(env.PER_CALLER, from)) || (await limited(env.PER_MAILBOX, id))) {
    return json(429, { error: "too many calls; try again in a minute" });
  }
  const frame = await readCapped(request, MAX_FRAME);
  if (frame === null || frame.length === 0) {
    return json(frame === null ? 413 : 400, { error: frame === null ? "the frame is too long" : "the frame is missing" });
  }
  // The whole relay's number comes last, for the reason it does in a wake.
  if (await limited(env.GLOBAL_MAILBOX, "mailbox")) {
    return json(429, { error: "too many calls; try again in a minute" });
  }
  // Nothing of the phone's goes on but the frame: not its address, not its headers.
  return box.fetch(new Request("https://mailbox/", { method: "POST", body: frame }));
}

const ABOUT = `SecondKey relay

This service tells an iPhone with the SecondKey app that a request is waiting on its owner's
Mac. It is told the phone's push address and nothing about the request, and it writes every
word of the notification itself. A notification approves nothing.

It also carries the app's calls to a Mac that the phone cannot reach by itself, and the Mac's
answers. They are sealed between the phone and the Mac, and this service can read none.

https://secondkey.secondstack.ai
`;

// handle answers one call. deps lets a test stand in for Apple and the clock.
export async function handle(request, env, deps = {}) {
  deps = { fetch: (...a) => fetch(...a), now: () => Date.now(), ...deps };
  const url = new URL(request.url);
  if (url.pathname === "/" && (request.method === "GET" || request.method === "HEAD")) {
    return new Response(ABOUT, { headers: { "content-type": "text/plain; charset=utf-8" } });
  }
  if (url.pathname === "/v1/wake") {
    if (request.method !== "POST") {
      return json(405, { error: "POST a call here" });
    }
    return wake(request, env, deps);
  }
  const box = /^\/v1\/mailbox\/([^/]+)(\/listen)?$/.exec(url.pathname);
  if (box) {
    return mailbox(request, env, deps, box[1], Boolean(box[2]));
  }
  return json(404, { error: "nothing is here" });
}

export default {
  fetch(request, env) {
    return handle(request, env);
  },
};
