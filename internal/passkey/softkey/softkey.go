// Package softkey is a software passkey for tests. It behaves like an authenticator that always
// verifies its user, which is exactly why it must never be used as a real approver.
package softkey

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"

	"github.com/fxamacker/cbor/v2"

	"github.com/secondkey-sh/secondkey/internal/passkey"
)

type Key struct {
	Priv *ecdsa.PrivateKey
	ID   []byte
	RP   passkey.RP

	// Knobs for negative tests.
	SkipUserVerification bool
	Count                uint32
}

// PRF answers the WebAuthn PRF extension: a secret only this passkey can produce, the same
// every time for the same input. Derived from the private key, so it survives Marshal.
func (k *Key) PRF(salt []byte) []byte {
	der, _ := x509.MarshalECPrivateKey(k.Priv)
	mac := hmac.New(sha256.New, der)
	mac.Write([]byte("WebAuthn PRF\x00"))
	mac.Write(salt)
	return mac.Sum(nil)
}

func New(rp passkey.RP) *Key {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	id := make([]byte, 16)
	rand.Read(id)
	return &Key{Priv: priv, ID: id, RP: rp}
}

type stored struct {
	Key    []byte `json:"key"`
	ID     []byte `json:"id"`
	RPID   string `json:"rp_id"`
	Origin string `json:"origin"`
}

func (k *Key) Marshal() []byte {
	der, _ := x509.MarshalECPrivateKey(k.Priv)
	b, _ := json.Marshal(stored{Key: der, ID: k.ID, RPID: k.RP.ID, Origin: k.RP.Origin})
	return b
}

func Unmarshal(b []byte) (*Key, error) {
	var s stored
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, err
	}
	priv, err := x509.ParseECPrivateKey(s.Key)
	if err != nil {
		return nil, err
	}
	return &Key{Priv: priv, ID: s.ID, RP: passkey.RP{ID: s.RPID, Origin: s.Origin}}, nil
}

func (k *Key) clientData(typ string, challenge []byte) []byte {
	b, _ := json.Marshal(map[string]any{
		"type": typ, "challenge": base64.RawURLEncoding.EncodeToString(challenge),
		"origin": k.RP.Origin, "crossOrigin": false,
	})
	return b
}

func (k *Key) authData(flags byte) []byte {
	if k.SkipUserVerification {
		flags &^= 0x04
	}
	h := sha256.Sum256([]byte(k.RP.ID))
	ad := append(h[:], flags)
	return binary.BigEndian.AppendUint32(ad, k.Count)
}

// Register answers navigator.credentials.create.
func (k *Key) Register(challenge []byte) *passkey.Attestation {
	ad := k.authData(0x45)
	ad = append(ad, make([]byte, 16)...) // AAGUID
	ad = binary.BigEndian.AppendUint16(ad, uint16(len(k.ID)))
	ad = append(ad, k.ID...)
	x, y := make([]byte, 32), make([]byte, 32)
	k.Priv.X.FillBytes(x)
	k.Priv.Y.FillBytes(y)
	cose, _ := cbor.Marshal(map[int]any{1: 2, 3: -7, -1: 1, -2: x, -3: y})
	ad = append(ad, cose...)
	obj, _ := cbor.Marshal(map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": ad})
	return &passkey.Attestation{ClientDataJSON: k.clientData("webauthn.create", challenge), AttestationObject: obj}
}

// Assert answers navigator.credentials.get.
func (k *Key) Assert(challenge []byte) *passkey.Assertion {
	cd := k.clientData("webauthn.get", challenge)
	ad := k.authData(0x05)
	cdHash := sha256.Sum256(cd)
	signed := sha256.Sum256(append(append([]byte{}, ad...), cdHash[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, k.Priv, signed[:])
	if err != nil {
		panic(err)
	}
	return &passkey.Assertion{CredentialID: k.ID, ClientDataJSON: cd, AuthenticatorData: ad, Signature: sig}
}
