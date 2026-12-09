// Locking and opening small secrets in the browser, the same way internal/sealbox does in Go.
// Used when the broker's half of a key's password is kept only as copies locked to passkeys: the
// approver's browser opens a copy with a key derived from the passkey and locks the half again
// for the Mac. The half is useless without the Mac's own half; the page never sees a whole
// password, except once for a key from before the split.
//
// A box is: one-time X25519 public key (32 bytes) || AES-256-GCM ciphertext. The AES key comes
// from HKDF-SHA256 over the shared secret, salted with both public keys; the purpose text is
// authenticated. Works in a browser and in Node, for the test that checks it against Go.
(function (root) {
  'use strict';
  const subtle = (root.crypto || require('node:crypto').webcrypto).subtle;
  const rand = (n) => (root.crypto || require('node:crypto').webcrypto).getRandomValues(new Uint8Array(n));
  const enc = new TextEncoder();
  const PKCS8 = [0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x04, 0x22, 0x04, 0x20];

  const fromB64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
  const toB64 = (b) => { let s = ''; for (const x of new Uint8Array(b)) s += String.fromCharCode(x); return btoa(s); };
  const concat = (...parts) => { const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0)); let o = 0; for (const p of parts) { out.set(p, o); o += p.length; } return out; };

  async function privateFromBytes(raw) {
    return subtle.importKey('pkcs8', concat(new Uint8Array(PKCS8), raw), { name: 'X25519' }, true, ['deriveBits']);
  }
  // The public half of a private key is the key agreement with the curve's base point. Done
  // this way, no browser has to export a key in a particular format.
  async function publicOf(priv) {
    const base = new Uint8Array(32);
    base[0] = 9;
    return shared(priv, base);
  }
  async function hkdf(secret, salt, info, bits) {
    const ikm = await subtle.importKey('raw', secret, 'HKDF', false, ['deriveBits']);
    return new Uint8Array(await subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt, info: enc.encode(info) }, ikm, bits));
  }
  // The key pair a passkey's secret stands for. The same secret always gives the same pair.
  async function keyFromSecret(secret) {
    const priv = await privateFromBytes(await hkdf(new Uint8Array(secret), enc.encode('secondkey-prf-v1'), 'box key', 256));
    return { priv, pub: await publicOf(priv) };
  }
  async function aead(shared, ephPub, recipientPub, info) {
    const key = await hkdf(shared, concat(ephPub, recipientPub), 'secondkey-sealbox-v1\n' + info, 256);
    return subtle.importKey('raw', key, 'AES-GCM', false, ['encrypt', 'decrypt']);
  }
  async function shared(priv, pubBytes) {
    const pub = await subtle.importKey('raw', pubBytes, { name: 'X25519' }, false, []);
    return new Uint8Array(await subtle.deriveBits({ name: 'X25519', public: pub }, priv, 256));
  }
  // seal locks msg to a recipient's public key.
  async function seal(recipientPub, info, msg) {
    const eph = await privateFromBytes(rand(32));
    const ephPub = await publicOf(eph);
    const key = await aead(await shared(eph, recipientPub), ephPub, recipientPub, info);
    // The key is used once, so a fixed nonce is safe.
    const ct = await subtle.encrypt({ name: 'AES-GCM', iv: new Uint8Array(12), additionalData: enc.encode(info) }, key, msg);
    return concat(ephPub, new Uint8Array(ct));
  }
  // open unlocks a box made for the key pair with the same purpose text.
  async function open(pair, info, box) {
    const ephPub = box.slice(0, 32);
    const key = await aead(await shared(pair.priv, ephPub), ephPub, pair.pub, info);
    return new Uint8Array(await subtle.decrypt({ name: 'AES-GCM', iv: new Uint8Array(12), additionalData: enc.encode(info) }, key, box.slice(32)));
  }

  // checkChallenge refuses a challenge that is not the SHA-256 of its nonce and intent, and, for
  // an action that releases a password, one whose intent does not end by naming that key and
  // that recipient. It returns the recipient to lock to, which then comes from what the passkey
  // signs and not from data beside it. A front end that swaps the recipient alone gets refused;
  // one that also swaps the intent gets a signature the signer refuses.
  async function checkChallenge(challengeB64url, nonceB64, intent, unlock) {
    if (!intent || !nonceB64) throw new Error('The broker did not say what this passkey prompt is for. Nothing was signed.');
    const want = Uint8Array.from(atob(challengeB64url.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0));
    const got = new Uint8Array(await subtle.digest('SHA-256', concat(fromB64(nonceB64), enc.encode(intent))));
    if (got.length !== want.length || got.some((b, i) => b !== want[i])) throw new Error('This passkey prompt is not for what the page says. Nothing was signed.');
    if (!unlock) return null;
    const lines = intent.split('\n');
    const n = lines.length;
    if (n < 3 || lines[n - 3] !== 'unlock' || lines[n - 2] !== unlock.key || lines[n - 1] !== unlock.recipient) {
      throw new Error('The page was asked to send the password somewhere other than what you are signing. Nothing was signed.');
    }
    return lines[n - 1];
  }

  const api = { keyFromSecret, seal, open, checkChallenge, fromB64, toB64 };
  if (typeof module !== 'undefined' && module.exports) module.exports = api; else root.SKBox = api;
})(typeof window !== 'undefined' ? window : globalThis);
