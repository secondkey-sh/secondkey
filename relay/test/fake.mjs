// What Cloudflare gives a Worker and Node does not, for the tests and for serve.mjs: the two
// ends of a WebSocket, the store of a Durable Object's connections, the store of mailboxes, and
// the few lines of a WebSocket server that a Mac's front end can connect to.
import { createHash } from "node:crypto";

import { Mailbox } from "../src/mailbox.js";

// One end of a pair. What is sent on one end arrives on the other.
class End {
  constructor() {
    this.readyState = 1;
    this.other = null;
    this.onmessage = () => {};
    this.onclose = () => {};
  }
  send(data) {
    if (this.readyState !== 1) throw new Error("the connection is closed");
    this.other.onmessage(data);
  }
  close(code, reason) {
    if (this.readyState !== 1) return;
    this.readyState = 3;
    this.other.readyState = 3;
    this.other.onclose(code, reason);
  }
}

export class Pair {
  constructor() {
    this[0] = new End();
    this[1] = new End();
    this[0].other = this[1];
    this[1].other = this[0];
  }
}

// mailboxes is env.MAILBOX: one Mailbox for each name, each with a store of its connections.
// A connection's client end reaches the Mailbox as Cloudflare would call it.
export function mailboxes() {
  globalThis.WebSocketPair = Pair;
  const all = new Map();
  const make = () => {
    const sockets = [];
    const state = {
      acceptWebSocket: (ws) => sockets.push(ws),
      getWebSockets: () => sockets.filter((s) => s.readyState === 1),
    };
    const box = new Mailbox(state);
    box.accepted = (client) => {
      const server = sockets[sockets.length - 1];
      // What the Mac sends reaches the object; a Mac that goes away is reported to it.
      server.onmessage = (data) => box.webSocketMessage(server, data);
      server.onclose = () => box.webSocketClose(server);
      return { status: 101, webSocket: client };
    };
    return box;
  };
  return {
    idFromName: (name) => name,
    get: (name) => {
      if (!all.has(name)) all.set(name, make());
      return all.get(name);
    },
    all,
  };
}

const GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

function frame(opcode, payload) {
  const n = payload.length;
  const head = n < 126 ? Buffer.from([0x80 | opcode, n]) : n < 65536 ? Buffer.from([0x80 | opcode, 126, n >> 8, n & 255]) : null;
  if (head) return Buffer.concat([head, payload]);
  const long = Buffer.alloc(10);
  long[0] = 0x80 | opcode;
  long[1] = 127;
  long.writeBigUInt64BE(BigInt(n), 2);
  return Buffer.concat([long, payload]);
}

// serveSocket finishes a WebSocket handshake on a raw connection and joins it to the client end
// of a pair: binary messages both ways, a pong for a ping, and a close for a close.
export function serveSocket(req, socket, end) {
  const accept = createHash("sha1").update(req.headers["sec-websocket-key"] + GUID).digest("base64");
  socket.write(
    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + accept + "\r\n\r\n",
  );
  let buf = Buffer.alloc(0);
  let parts = [];
  end.onmessage = (data) => socket.write(frame(2, Buffer.from(data)));
  end.onclose = (code) => {
    const why = Buffer.alloc(2);
    why.writeUInt16BE(code || 1000);
    socket.end(frame(8, why));
  };
  socket.on("data", (chunk) => {
    buf = Buffer.concat([buf, chunk]);
    for (;;) {
      if (buf.length < 2) return;
      let n = buf[1] & 127;
      let at = 2;
      if (n === 126) {
        if (buf.length < 4) return;
        n = buf.readUInt16BE(2);
        at = 4;
      } else if (n === 127) {
        if (buf.length < 10) return;
        n = Number(buf.readBigUInt64BE(2));
        at = 10;
      }
      if (!(buf[1] & 128) || n > 1 << 20) return socket.destroy();
      if (buf.length < at + 4 + n) return;
      const mask = buf.subarray(at, at + 4);
      const payload = Buffer.from(buf.subarray(at + 4, at + 4 + n));
      for (let i = 0; i < n; i++) payload[i] ^= mask[i & 3];
      const fin = buf[0] & 128;
      const opcode = buf[0] & 15;
      buf = buf.subarray(at + 4 + n);
      if (opcode === 9) socket.write(frame(10, payload));
      else if (opcode === 8) {
        socket.end(frame(8, payload.subarray(0, 2)));
        end.close(1000, "");
      } else if (opcode === 0 || opcode === 2) {
        parts.push(payload);
        if (fin) {
          const whole = Buffer.concat(parts);
          parts = [];
          if (end.readyState === 1) end.send(new Uint8Array(whole).buffer);
        }
      }
    }
  });
  const gone = () => end.close(1006, "");
  socket.on("close", gone);
  socket.on("error", gone);
}
