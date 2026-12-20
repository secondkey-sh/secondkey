// Package mailbox names a Mac's mailbox at the relay and signs the pass that lets its front end
// listen there. No networking, so the signer can sign.
//
// A phone that cannot reach the Mac posts its sealed frames to the Mac's mailbox at the relay,
// and the Mac's front end, which keeps a connection open there, hands them to the signer as it
// does one posted to it directly (relay/src/mailbox.js). The relay can read no frame and is
// trusted with nothing. This key does one thing: it keeps anybody else from listening on this
// Mac's mailbox, and so from swallowing the phone's calls. It approves and unlocks nothing.
package mailbox

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"strings"
	"time"
)

// PassFor is how long a pass lets its holder open a connection. The relay takes none that
// claims to last longer than a quarter of an hour.
const PassFor = 5 * time.Minute

const audience = "secondkey-mailbox"

// NewKey makes a mailbox's key, as the signer keeps it.
func NewKey() ([]byte, error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	return x509.MarshalPKCS8PrivateKey(k)
}

func parse(pkcs8 []byte) (*ecdsa.PrivateKey, []byte, error) {
	k, err := x509.ParsePKCS8PrivateKey(pkcs8)
	if err != nil {
		return nil, nil, err
	}
	ec, ok := k.(*ecdsa.PrivateKey)
	if !ok || ec.Curve != elliptic.P256() {
		return nil, nil, errors.New("the mailbox's key is not a P-256 key")
	}
	pub, err := ec.PublicKey.ECDH()
	if err != nil {
		return nil, nil, err
	}
	return ec, pub.Bytes(), nil
}

// nameOf is the mailbox of a public key: the first 16 bytes of its hash, as hex.
func nameOf(pub []byte) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:16])
}

// Name is the mailbox of a key.
func Name(pkcs8 []byte) (string, error) {
	_, pub, err := parse(pkcs8)
	if err != nil {
		return "", err
	}
	return nameOf(pub), nil
}

// ValidName says whether s has the shape of a mailbox's name. A name goes into an address, so
// one from a pairing code or a broker is checked before it is used.
func ValidName(s string) bool {
	if len(s) != 32 {
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9') && !(c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

type claims struct {
	Audience string `json:"aud"`
	Mailbox  string `json:"mailbox"`
	Expires  int64  `json:"exp"`
	Key      string `json:"key"`
}

var b64 = base64.RawURLEncoding

// Pass signs a pass for the key's own mailbox, good until exp. It carries the public key, so
// the relay needs to know nothing beforehand: the mailbox is named after the key that signs.
func Pass(pkcs8 []byte, exp time.Time) (string, error) {
	k, pub, err := parse(pkcs8)
	if err != nil {
		return "", err
	}
	head, _ := json.Marshal(map[string]string{"typ": "JWT", "alg": "ES256"})
	body, _ := json.Marshal(claims{Audience: audience, Mailbox: nameOf(pub), Expires: exp.Unix(), Key: b64.EncodeToString(pub)})
	text := b64.EncodeToString(head) + "." + b64.EncodeToString(body)
	sum := sha256.Sum256([]byte(text))
	r, s, err := ecdsa.Sign(rand.Reader, k, sum[:])
	if err != nil {
		return "", err
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return text + "." + b64.EncodeToString(sig), nil
}

// Check is the relay's check of a pass, in Go: whether pass lets its holder listen on the
// mailbox name at now. The relay's own is checkPass in relay/src/mailbox.js, and a test holds
// the two together.
func Check(name, pass string, now time.Time) error {
	parts := strings.Split(pass, ".")
	if len(parts) != 3 {
		return errors.New("listening takes a pass")
	}
	var c claims
	body, err := b64.DecodeString(parts[1])
	if err != nil || json.Unmarshal(body, &c) != nil {
		return errors.New("the pass cannot be read")
	}
	if c.Audience != audience || c.Mailbox != name {
		return errors.New("the pass is for something else")
	}
	if c.Expires < now.Unix() || c.Expires > now.Add(15*time.Minute).Unix() {
		return errors.New("the pass is out of date")
	}
	pub, err := b64.DecodeString(c.Key)
	if err != nil || len(pub) != 65 || nameOf(pub) != name {
		return errors.New("the pass is signed with another key than the mailbox's")
	}
	x, y := elliptic.Unmarshal(elliptic.P256(), pub) //nolint:staticcheck // the point is checked to be on the curve
	sig, err := b64.DecodeString(parts[2])
	if x == nil || err != nil || len(sig) != 64 {
		return errors.New("the pass is not signed by the mailbox's key")
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	key := &ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}
	if !ecdsa.Verify(key, sum[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		return errors.New("the pass is not signed by the mailbox's key")
	}
	return nil
}
