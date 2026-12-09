package sealbox

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"os/exec"
	"strings"
	"testing"
)

// The approver's browser locks and opens boxes with internal/frontend/assets/box.js. This runs
// that same file in Node against this package, in both directions, so the two cannot drift. It
// also checks the page's refusal to sign a challenge that is not what it says, or to lock a
// password to a recipient the signed text does not name.
func TestBrowserAndGoMakeTheSameBoxes(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed; the browser side is not checked")
	}
	prf := bytes.Repeat([]byte{7}, 32) // what a passkey would derive
	pair, err := KeyFromSecret(prf)
	if err != nil {
		t.Fatal(err)
	}
	agent, _ := NewKey() // the local agent's one-time key
	half := []byte("0123456789abcdef0123456789abcdef")
	wrapped, _ := Seal(pair.PublicKey().Bytes(), "half\nfleet", half)
	b64 := base64.StdEncoding
	recipient := b64.EncodeToString(agent.PublicKey().Bytes())
	// A challenge as the signer makes one: SHA-256 of a nonce and the intent, the intent ending
	// by naming the key and the recipient.
	nonce := bytes.Repeat([]byte{3}, 32)
	intent := "secondkey-intent-v1\napprove\nr1\nabcd\n60\nunlock\nfleet\n" + recipient
	sum := sha256.Sum256(append(append([]byte{}, nonce...), intent...))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])
	other, _ := NewKey()
	otherRecipient := b64.EncodeToString(other.PublicKey().Bytes())

	script := `
const box = require(require('node:path').resolve(process.argv[1]));
(async () => {
  const [prfB, wantPub, wrapped, challenge, nonce, intent, recipient, other] = process.argv.slice(2);
  const pair = await box.keyFromSecret(box.fromB64(prfB));
  if (box.toB64(pair.pub) !== wantPub) throw new Error('the derived public key differs from Go: ' + box.toB64(pair.pub));
  const unlock = { key: 'fleet', recipient };
  const to = await box.checkChallenge(challenge, nonce, intent, unlock);
  if (to !== recipient) throw new Error('checkChallenge gave another recipient');
  const opened = await box.open(pair, 'half\nfleet', box.fromB64(wrapped));
  const sealed = await box.seal(box.fromB64(to), 'unlock\nfleet\n' + to, opened);
  const refuses = async (f) => { try { await f(); return false; } catch (e) { return true; } };
  const checks = [
    await refuses(() => box.open(pair, 'half\ncrown', box.fromB64(wrapped))),
    await refuses(() => box.checkChallenge(challenge, nonce, intent, { key: 'fleet', recipient: other })),
    await refuses(() => box.checkChallenge(challenge, nonce, intent + 'x', unlock)),
    await refuses(() => box.checkChallenge(challenge, nonce, intent, { key: 'crown', recipient })),
    await refuses(() => box.checkChallenge(challenge, '', intent, unlock)),
  ];
  console.log(box.toB64(sealed), checks.every(Boolean) ? 'refused' : 'ACCEPTED-SOMETHING-WRONG ' + checks.join(','));
})().catch((e) => { console.error(String(e)); process.exit(1); });`
	out, err := exec.Command(node, "-e", script, "../frontend/assets/box.js",
		b64.EncodeToString(prf), b64.EncodeToString(pair.PublicKey().Bytes()), b64.EncodeToString(wrapped),
		challenge, b64.EncodeToString(nonce), intent, recipient, otherRecipient).CombinedOutput()
	if err != nil {
		t.Fatalf("the browser side failed: %v\n%s", err, out)
	}
	f := strings.Fields(strings.TrimSpace(string(out)))
	if len(f) != 2 || f[1] != "refused" {
		t.Fatalf("unexpected answer from the browser side: %s", out)
	}
	sealed, _ := base64.StdEncoding.DecodeString(f[0])
	got, err := Open(agent, "unlock\nfleet\n"+recipient, sealed)
	if err != nil || !bytes.Equal(got, half) {
		t.Fatalf("Go could not open what the browser side locked: %v", err)
	}
}
