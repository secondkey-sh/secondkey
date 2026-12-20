// The mailbox: how an iPhone with the SecondKey app reaches a Mac that no address reaches.
//
// A Mac's front end holds one connection open to its mailbox here. The phone posts a sealed
// frame to the mailbox; the frame goes down that connection, and the sealed answer comes back
// the same way. Nothing is stored: with no Mac listening, the phone is told so at once.
//
// The relay is a pipe that cannot read what it carries, and is trusted with nothing:
//
//   - A frame is sealed to the signer's key and signed by the phone's key, and the answer is
//     sealed to a one-time key of the phone's. The relay can read, write or change neither.
//   - The signer takes a call once, and only within a minute of when it was made, so a frame
//     kept here and sent again later gets nothing.
//   - Only a Mac can listen on its mailbox. The mailbox's name is the hash of a key the Mac's
//     signer holds, and listening takes a pass signed with that key (checkPass). Whoever runs
//     this relay can still refuse to carry, or drop, what it likes: that stops an approval from
//     the phone and causes none.
//
// What the relay does learn: that a phone and a Mac talk, when, from which addresses, and how
// long each frame is.

// The name of a mailbox: the first 16 bytes of the SHA-256 of its key, as hex.
export const MAILBOX = /^[0-9a-f]{32}$/;

// The longest frame carried. The signer has the same limit.
export const MAX_FRAME = 64 * 1024;

// How long a Mac has to answer one call. The app asks in short calls here, never one that is
// held open: a call that waits keeps the mailbox running, and running time is what is scarce.
export const ANSWER_WITHIN = 15000;

// How long to wait on a connection that has never answered anything. A Mac answers a call in a
// moment; one that never has is more likely somebody's own mailbox made to hold the relay's
// time, so it is given less to hold.
export const FIRST_ANSWER_WITHIN = 4000;

const PASS_FOR = "secondkey-mailbox";
// A pass is for one connection attempt; one that claims to last longer was not made by a signer.
const PASS_AT_MOST = 15 * 60;

function hex(bytes) {
  let s = "";
  for (const b of bytes) s += b.toString(16).padStart(2, "0");
  return s;
}

function unb64url(s) {
  const t = String(s).replace(/-/g, "+").replace(/_/g, "/");
  return Uint8Array.from(atob(t), (c) => c.charCodeAt(0));
}

// mailboxOf names the mailbox of a key: an uncompressed P-256 point, 65 bytes.
export async function mailboxOf(key) {
  return hex(new Uint8Array(await crypto.subtle.digest("SHA-256", key)).slice(0, 16));
}

// checkPass says why a pass does not let its holder listen on the mailbox id, or "" when it
// does. A pass is a token (ES256) that names the mailbox, carries the key and is signed with
// it; the key must be the one the mailbox is named after.
export async function checkPass(id, pass, now) {
  const parts = String(pass || "").split(".");
  if (parts.length !== 3) return "listening takes a pass";
  let head, claims, sig, key;
  try {
    const text = new TextDecoder();
    head = JSON.parse(text.decode(unb64url(parts[0])));
    claims = JSON.parse(text.decode(unb64url(parts[1])));
    sig = unb64url(parts[2]);
    key = unb64url(claims.key);
  } catch {
    return "the pass cannot be read";
  }
  if (!head || head.alg !== "ES256" || !claims || claims.aud !== PASS_FOR || claims.mailbox !== id) {
    return "the pass is for something else";
  }
  if (typeof claims.exp !== "number" || claims.exp < now || claims.exp > now + PASS_AT_MOST) {
    return "the pass is out of date";
  }
  if (key.length !== 65 || (await mailboxOf(key)) !== id) {
    return "the pass is signed with another key than the mailbox's";
  }
  try {
    const pub = await crypto.subtle.importKey("raw", key, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
    const signed = new TextEncoder().encode(parts[0] + "." + parts[1]);
    if (await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, pub, sig, signed)) return "";
  } catch {
    // Not a key, or not a signature.
  }
  return "the pass is not signed by the mailbox's key";
}

// Calls keeps the calls of one mailbox that wait for the Mac's answer.
//
// Down the connection a call is eight random bytes and then the frame. The Mac answers with the
// same eight bytes, a status in two bytes, and its answer. The eight bytes only pair an answer
// with its call; they are no secret.
export class Calls {
  constructor(within = ANSWER_WITHIN, first = FIRST_ANSWER_WITHIN) {
    this.within = within;
    this.first = first;
    this.waiting = new Map();
  }

  // ask sends one frame with send and resolves with the Mac's { status, body }: 503 when it
  // cannot be sent or the Mac goes away, 504 when the Mac does not answer in time.
  ask(send, frame, fresh = false) {
    const within = fresh ? this.first : this.within;
    const id = crypto.getRandomValues(new Uint8Array(8));
    const name = hex(id);
    const out = new Uint8Array(8 + frame.length);
    out.set(id);
    out.set(frame, 8);
    return new Promise((resolve) => {
      const done = (answer) => {
        clearTimeout(timer);
        this.waiting.delete(name);
        resolve(answer);
      };
      const timer = setTimeout(() => done({ status: 504, body: null }), within);
      this.waiting.set(name, done);
      try {
        send(out);
      } catch {
        done({ status: 503, body: null });
      }
    });
  }

  // answer takes what the Mac sent and says whether it answered a waiting call. An answer to
  // no waiting call is dropped.
  answer(bytes) {
    if (bytes.length < 10) return false;
    const done = this.waiting.get(hex(bytes.subarray(0, 8)));
    if (!done) return false;
    done({ status: (bytes[8] << 8) | bytes[9], body: bytes.slice(10) });
    return true;
  }

  // drop ends every waiting call: the Mac went away.
  drop() {
    for (const done of [...this.waiting.values()]) done({ status: 503, body: null });
  }
}

function json(status, body) {
  return new Response(JSON.stringify(body) + "\n", {
    status,
    headers: { "content-type": "application/json", "cache-control": "no-store" },
  });
}

export const NOT_LISTENING = "this Mac is not connected to the relay";

// carry takes a phone's frame to the Mac through send (null: no Mac listens) and makes the
// phone's answer of what comes back.
export async function carry(calls, send, frame, fresh) {
  if (!send) return json(503, { error: NOT_LISTENING });
  const { status, body } = await calls.ask(send, frame, fresh);
  if (body === null) {
    return status === 504
      ? json(504, { error: "this Mac did not answer in time" })
      : json(503, { error: NOT_LISTENING });
  }
  if (body.length > MAX_FRAME + 1024 || status < 200 || status > 599 || (status > 200 && status < 400)) {
    return json(502, { error: "this Mac answered with something that is no answer" });
  }
  return new Response(body, {
    status,
    headers: { "content-type": status === 200 ? "application/octet-stream" : "application/json", "cache-control": "no-store" },
  });
}

// Mailbox is one Mac's mailbox, as a Cloudflare Durable Object. The connection is kept by
// Cloudflare while this object sleeps (acceptWebSocket), so a Mac that only waits costs nothing.
export class Mailbox {
  constructor(state) {
    this.state = state;
    this.calls = new Calls();
    // The connections that have answered a call. Kept beside the connection too, where
    // Cloudflare allows, so that it survives the object's sleep.
    this.answered = new WeakSet();
    // How a connection is handed back to the Mac. Node, where the tests run, makes no answer
    // with this status, so a test puts its own here.
    this.accepted = (client) => new Response(null, { status: 101, webSocket: client });
  }

  open() {
    return this.state.getWebSockets().filter((s) => s.readyState === 1);
  }

  async fetch(request) {
    if ((request.headers.get("upgrade") || "").toLowerCase() === "websocket") {
      // The relay checked the pass. One Mac listens: a new connection takes over from an old
      // one, which a Mac that lost its network may never have closed.
      for (const old of this.state.getWebSockets()) {
        try {
          old.close(4000, "another connection took over");
        } catch {
          // It was gone already.
        }
      }
      this.calls.drop();
      const pair = new WebSocketPair();
      this.state.acceptWebSocket(pair[1]);
      this.current = pair[1];
      return this.accepted(pair[0]);
    }
    const frame = new Uint8Array(await request.arrayBuffer());
    // After a sleep nothing is remembered but the connections themselves.
    const open = this.open();
    const to = this.current && this.current.readyState === 1 ? this.current : open[open.length - 1];
    return carry(this.calls, to ? (bytes) => to.send(bytes) : null, frame, Boolean(to) && !this.hasAnswered(to));
  }

  hasAnswered(ws) {
    if (this.answered.has(ws)) return true;
    try {
      return Boolean(ws.deserializeAttachment && ws.deserializeAttachment()?.answered);
    } catch {
      return false;
    }
  }

  webSocketMessage(ws, message) {
    if (typeof message === "string") return;
    if (this.calls.answer(new Uint8Array(message)) && !this.answered.has(ws)) {
      this.answered.add(ws);
      try {
        if (ws.serializeAttachment) ws.serializeAttachment({ answered: true });
      } catch {
        // The answer is remembered in memory anyway.
      }
    }
  }

  webSocketClose(ws) {
    try {
      ws.close(1000, "closed");
    } catch {
      // Closed already.
    }
    if (!this.open().some((s) => s !== ws)) this.calls.drop();
  }

  webSocketError(ws) {
    this.webSocketClose(ws);
  }
}
