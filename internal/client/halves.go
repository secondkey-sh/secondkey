package client

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"os"

	"github.com/secondkey-sh/secondkey/internal/enclave"
	"github.com/secondkey-sh/secondkey/internal/sealbox"
	"github.com/secondkey-sh/secondkey/internal/wire"
)

// The chip's password is split in two halves. The local agent keeps one, keys/<name>.half, beside
// the wrapped key in its own account. The broker keeps the other: the signer, or only copies
// locked to passkeys. Neither half opens the key alone, so what the broker, its front end or the
// approval page can ever leak is half of a password.
//
// The agent holds the whole password only in memory, while the key is unlocked, and then picks
// new halves and gives the broker its new one. A broker half that leaked before is worth nothing
// afterwards, without the key being replaced on any server.
//
// keys/<name>.half.new is a new half the broker may or may not have taken yet: it is written
// before the broker is asked and renamed over the old one once it has said yes, so a crash in
// between leaves a key that still opens.

// xorHalves returns a XOR b. Both are SecretSize bytes.
func xorHalves(a, b []byte) []byte {
	out := make([]byte, len(a))
	for i := range a {
		out[i] = a[i] ^ b[i]
	}
	return out
}

// newHalves splits password into the broker's half and the agent's.
func newHalves(password []byte) (broker, agent []byte, err error) {
	if len(password) != enclave.SecretSize {
		return nil, nil, errors.New("bad password length")
	}
	broker = make([]byte, enclave.SecretSize)
	if _, err := rand.Read(broker); err != nil {
		return nil, nil, err
	}
	return broker, xorHalves(password, broker), nil
}

// whole works out the chip's password from what the broker released. got is the broker's half,
// or, for a key from before the split, the whole password. opens asks the chip whether a
// candidate is the password. It returns the password and which candidate it was: "half",
// "half.new" or "whole".
func whole(got []byte, halves map[string][]byte, opens func([]byte) bool) ([]byte, string, error) {
	if len(got) != enclave.SecretSize {
		return nil, "", errors.New("the broker sent a password of the wrong length")
	}
	for _, which := range []string{"half", "half.new"} {
		if h := halves[which]; len(h) == enclave.SecretSize {
			p := xorHalves(got, h)
			if opens(p) {
				return p, which, nil
			}
			clear(p)
		}
	}
	p := append([]byte(nil), got...)
	if opens(p) {
		return p, "whole", nil
	}
	clear(p)
	return nil, "", errors.New("the chip does not accept the password with this machine's half")
}

// readHalves reads the agent's halves of a key, the current one and a new one not yet confirmed.
func (c *Client) readHalves(name string) map[string][]byte {
	out := map[string][]byte{}
	for _, which := range []string{"half", "half.new"} {
		if b, err := os.ReadFile(c.keyPath(name, which)); err == nil && len(b) == enclave.SecretSize {
			out[which] = b
		}
	}
	return out
}

// settleHalves makes the half on disk match the one that just opened the key.
func (c *Client) settleHalves(name, which string) error {
	switch which {
	case "half.new":
		return os.Rename(c.keyPath(name, "half.new"), c.keyPath(name, "half"))
	case "whole":
		// The broker still holds the whole password: a key from before the split, or new
		// halves it never took. Whatever half is on disk does not belong to it.
		_ = os.Remove(c.keyPath(name, "half.new"))
		if err := os.Remove(c.keyPath(name, "half")); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	default:
		_ = os.Remove(c.keyPath(name, "half.new"))
	}
	return nil
}

// halvesBody locks the broker's new half the way the broker keeps it: to the signer's pinned box
// key, or to each passkey that holds the key, and then also to the Mac's Touch ID, if this
// agent's own list says a passkey allowed it (touch), to the Touch ID of each other Mac on
// that list (macs), and to the Face ID of each phone on it (phones).
func (c *Client) halvesBody(k *wire.KeyView, signerBox []byte, grant string, half []byte, touch *wire.TrustedLocal, macs []wire.TrustedMac, phones []wire.TrustedPhone) (*wire.KeyHalves, error) {
	b64 := base64.StdEncoding
	body := &wire.KeyHalves{Grant: grant, Fingerprint: k.Fingerprint}
	switch k.Kept {
	case "signer":
		box, err := sealbox.Seal(signerBox, wire.HalvesInfo(c.Cfg.Agent, k.Name), half)
		if err != nil {
			return nil, err
		}
		body.Sealed = b64.EncodeToString(box)
	case "passkeys":
		if len(k.Holders) == 0 {
			return nil, errors.New("no passkey can take a new half yet")
		}
		body.Copies, body.Holders = map[string]string{}, map[string]string{}
		for code, pubB64 := range k.Holders {
			pub, err := b64.DecodeString(pubB64)
			if err != nil || len(pub) != sealbox.PublicKeySize {
				return nil, fmt.Errorf("the broker sent a bad key for passkey %s", code)
			}
			box, err := sealbox.Seal(pub, wire.HalfInfo(k.Name), half)
			if err != nil {
				return nil, err
			}
			body.Copies[code], body.Holders[code] = b64.EncodeToString(box), pubB64
		}
		if touch != nil {
			box, err := sealbox.SealP256(touch.BoxKey, wire.TouchIDHalfInfo(c.Cfg.Agent, k.Name), half)
			if err != nil {
				return nil, err
			}
			body.TouchID, body.TouchIDKey = b64.EncodeToString(box), b64.EncodeToString(touch.BoxKey)
		}
		if err := macCopies(c.Cfg.Agent, k.Name, half, macs, body); err != nil {
			return nil, err
		}
		if err := phoneCopies(c.Cfg.Agent, k.Name, half, phones, body); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("the broker does not say who keeps the half of key %q; is it older than this agent?", k.Name)
	}
	return body, nil
}

// Resplit picks new halves for an unlocked key and gives the broker its new one. password is the
// whole password, which only an unlocked key has here. touch: the Mac's Touch ID keys, from
// this agent's own list, or nil.
func (c *Client) Resplit(name, grant string, password []byte, touch *wire.TrustedLocal, macs []wire.TrustedMac, phones []wire.TrustedPhone) error {
	list, err := c.BrokerKeys()
	if err != nil {
		return err
	}
	var k *wire.KeyView
	for i := range list.Keys {
		if list.Keys[i].Name == name {
			k = &list.Keys[i]
		}
	}
	if k == nil || k.Fingerprint == "" {
		return fmt.Errorf("the broker does not list key %q", name)
	}
	box, err := c.box(list)
	if err != nil {
		return err
	}
	broker, agent, err := newHalves(password)
	if err != nil {
		return err
	}
	defer clear(broker)
	defer clear(agent)
	body, err := c.halvesBody(k, box, grant, broker, touch, macs, phones)
	if err != nil {
		return err
	}
	if err := writeAtomic(c.keyPath(name, "half.new"), agent); err != nil {
		return err
	}
	if _, err := c.call("POST", "/v1/keys/"+name+"/halves", body, nil); err != nil {
		// Not taken: the old halves still hold. (Had the broker taken it and only the answer
		// been lost, the next unlock finds out by trying half.new.)
		var api *APIError
		if errors.As(err, &api) {
			_ = os.Remove(c.keyPath(name, "half.new"))
		}
		return err
	}
	return os.Rename(c.keyPath(name, "half.new"), c.keyPath(name, "half"))
}
