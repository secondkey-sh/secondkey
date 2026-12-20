package client

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"

	"github.com/secondkey-sh/secondkey/internal/sealbox"
	"github.com/secondkey-sh/secondkey/internal/wire"
)

func randomBytes(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}

func TestTheAgentMakesThePasswordFromTheBrokersHalfAndItsOwn(t *testing.T) {
	password := randomBytes(32)
	opens := func(p []byte) bool { return bytes.Equal(p, password) }
	broker, agent, err := newHalves(password)
	if err != nil || bytes.Equal(broker, password) || bytes.Equal(agent, password) {
		t.Fatal("a half is the password")
	}
	// The usual case: the broker's half and the agent's.
	if p, which, err := whole(broker, map[string][]byte{"half": agent}, opens); err != nil || which != "half" || !bytes.Equal(p, password) {
		t.Fatalf("with the current half: %v %s", err, which)
	}
	// New halves the broker took, with the answer lost before the agent renamed its file.
	newBroker, newAgent, _ := newHalves(password)
	if _, which, err := whole(newBroker, map[string][]byte{"half": agent, "half.new": newAgent}, opens); err != nil || which != "half.new" {
		t.Fatalf("with a new half not yet settled: %v %s", err, which)
	}
	// A key from before the split: the broker sends the whole password, and there is no half.
	if _, which, err := whole(password, map[string][]byte{}, opens); err != nil || which != "whole" {
		t.Fatalf("a key from before the split: %v %s", err, which)
	}
	// A half that leaked, from before the last change, is worth nothing with the new one.
	if _, _, err := whole(broker, map[string][]byte{"half": newAgent}, opens); err == nil {
		t.Fatal("an old broker half opened the key with the agent's new half")
	}
}

func TestTheHalfOnDiskFollowsWhatOpenedTheKey(t *testing.T) {
	c := &Client{Home: t.TempDir()}
	os.MkdirAll(filepath.Join(c.Home, "keys"), 0o700)
	write := func(which string, b []byte) { os.WriteFile(c.keyPath("k", which), b, 0o600) }
	old, fresh := randomBytes(32), randomBytes(32)
	write("half", old)
	write("half.new", fresh)
	if err := c.settleHalves("k", "half.new"); err != nil {
		t.Fatal(err)
	}
	if h := c.readHalves("k"); !bytes.Equal(h["half"], fresh) || h["half.new"] != nil {
		t.Fatal("a new half that opened the key did not replace the old one")
	}
	write("half.new", old)
	c.settleHalves("k", "half")
	if h := c.readHalves("k"); !bytes.Equal(h["half"], fresh) || h["half.new"] != nil {
		t.Fatal("a new half the broker never took was kept")
	}
	c.settleHalves("k", "whole")
	if h := c.readHalves("k"); len(h) != 0 {
		t.Fatal("a half was kept for a key whose broker holds the whole password")
	}
}

func TestNewHalvesAreLockedTheWayTheBrokerKeepsThem(t *testing.T) {
	c := &Client{Cfg: Config{Agent: "mac"}}
	half := randomBytes(32)
	signer, _ := sealbox.NewKey()
	b64 := base64.StdEncoding
	body, err := c.halvesBody(&wire.KeyView{Name: "fleet", Kept: "signer", Fingerprint: "SHA256:x"}, signer.PublicKey().Bytes(), "g1", half, nil, nil, nil)
	if err != nil || len(body.Copies) != 0 {
		t.Fatal(err)
	}
	box, _ := b64.DecodeString(body.Sealed)
	if got, err := sealbox.Open(signer, wire.HalvesInfo("mac", "fleet"), box); err != nil || !bytes.Equal(got, half) {
		t.Fatalf("the signer cannot open its new half: %v", err)
	}
	p1, _ := sealbox.NewKey()
	p2, _ := sealbox.NewKey()
	holders := map[string]string{"aaaa": b64.EncodeToString(p1.PublicKey().Bytes()), "bbbb": b64.EncodeToString(p2.PublicKey().Bytes())}
	body, err = c.halvesBody(&wire.KeyView{Name: "fleet", Kept: "passkeys", Holders: holders}, signer.PublicKey().Bytes(), "g1", half, nil, nil, nil)
	if err != nil || body.Sealed != "" || len(body.Copies) != 2 || body.Holders["aaaa"] != holders["aaaa"] {
		t.Fatalf("copies for passkeys: %v %+v", err, body)
	}
	for code, priv := range map[string]*ecdh.PrivateKey{"aaaa": p1, "bbbb": p2} {
		box, _ := b64.DecodeString(body.Copies[code])
		if got, err := sealbox.Open(priv, wire.HalfInfo("fleet"), box); err != nil || !bytes.Equal(got, half) {
			t.Fatalf("passkey %s cannot open its copy: %v", code, err)
		}
	}
	if _, err := c.halvesBody(&wire.KeyView{Name: "fleet", Kept: "passkeys"}, signer.PublicKey().Bytes(), "g1", half, nil, nil, nil); err == nil {
		t.Fatal("new halves with no passkey to hold them")
	}
}
