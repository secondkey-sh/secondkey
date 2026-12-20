package softkey

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"strings"

	"github.com/secondkey-sh/secondkey/internal/passkey"
	"github.com/secondkey-sh/secondkey/internal/sealbox"
	"github.com/secondkey-sh/secondkey/internal/wire"
)

// Code is the passkey's short code, as the broker shows it.
func (k *Key) Code() string {
	der, _ := x509.MarshalPKIXPublicKey(&k.Priv.PublicKey)
	return passkey.Fingerprint(&passkey.Credential{PublicKey: der})
}

// ConfirmCode reads from the first page the code it shows beside Confirm for a new key: what a
// person compares, and what the page sends with the confirmation (data-code in home.html).
func ConfirmCode(page, key string) (string, error) {
	_, rest, ok := strings.Cut(page, `data-act="confirm_key" data-id="`+key+`" data-code="`)
	code, _, end := strings.Cut(rest, `"`)
	if !ok || !end || code == "" {
		return "", errors.New("the page asks nobody to confirm key " + key)
	}
	return code, nil
}

// Signed is what the approval page sends to finish an action.
type Signed struct {
	Assertion *passkey.Assertion
	Box       string // the derived public key the challenge asked for, base64
	Sealed    string // the broker's half, locked for the local agent, base64
	Opened    []byte // what the page opened: for tests to compare, never sent
}

// Page does in Go what internal/frontend/assets/app.js does with a passkey: it checks that the
// challenge is the hash of the intent it names, signs it, derives the passkey's secret where the
// challenge asks for it, and releases a half kept with passkeys to the recipient the intent
// names and no other. noPRF behaves like a passkey that cannot derive a secret.
func (k *Key) Page(ch wire.UIChallenge, noPRF bool) (*Signed, error) {
	b64 := base64.StdEncoding
	challenge, err := base64.RawURLEncoding.DecodeString(ch.Challenge)
	if err != nil {
		return nil, err
	}
	nonce, err := b64.DecodeString(ch.Nonce)
	if err != nil || ch.Intent == "" {
		return nil, errors.New("the challenge does not say what it is for")
	}
	if sum := sha256.Sum256(append(nonce, ch.Intent...)); !bytes.Equal(sum[:], challenge) {
		return nil, errors.New("the challenge is not for what it says it is for; nothing was signed")
	}
	if u := ch.Unlock; u != nil {
		lines := strings.Split(ch.Intent, "\n")
		if n := len(lines); n < 3 || lines[n-3] != "unlock" || lines[n-2] != u.Key || lines[n-1] != u.Recipient {
			return nil, errors.New("the key or the recipient to lock the password to is not the one being signed; nothing was signed")
		}
		if _, held := u.Wrapped[b64.EncodeToString(k.ID)]; !held {
			return nil, errors.New("this passkey does not hold the password of this key")
		}
	}
	out := &Signed{Assertion: k.Assert(challenge)}
	if noPRF {
		if ch.Unlock != nil {
			return nil, errors.New("this passkey cannot derive a secret, so it cannot release this key's password")
		}
		return out, nil
	}
	if ch.Salt != "" {
		pair, err := sealbox.KeyFromSecret(k.PRF([]byte(ch.Salt)))
		if err != nil {
			return nil, err
		}
		out.Box = b64.EncodeToString(pair.PublicKey().Bytes())
	}
	if u := ch.Unlock; u != nil {
		box, _ := b64.DecodeString(u.Wrapped[b64.EncodeToString(k.ID)])
		pair, err := sealbox.KeyFromSecret(k.PRF([]byte(u.Salt)))
		if err != nil {
			return nil, err
		}
		info := wire.WrapInfo(u.Key)
		if u.Half {
			info = wire.HalfInfo(u.Key)
		}
		opened, err := sealbox.Open(pair, info, box)
		if err != nil {
			return nil, err
		}
		recipient, _ := b64.DecodeString(u.Recipient)
		sealed, err := sealbox.Seal(recipient, wire.UnlockInfo(recipient, u.Key), opened)
		if err != nil {
			return nil, err
		}
		out.Sealed, out.Opened = b64.EncodeToString(sealed), opened
	}
	return out, nil
}
