// Package sealbox encrypts a short secret to an X25519 public key, so that only the holder of
// the private key can read it. Whoever relays the box (the front end) learns nothing.
//
// A box is: ephemeral public key (32 bytes) || AES-256-GCM ciphertext. The key comes from
// HKDF-SHA256 over the X25519 shared secret, salted with both public keys. info names what the
// box is for and is authenticated, so a box made for one purpose does not open as another.
package sealbox

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"errors"
)

const PublicKeySize = 32

// KeyFromSecret turns a secret only its holder can produce (a passkey's PRF output) into a key
// pair to receive boxes. The same secret always gives the same key.
func KeyFromSecret(secret []byte) (*ecdh.PrivateKey, error) {
	if len(secret) < 32 {
		return nil, errors.New("secret too short")
	}
	b, err := hkdf.Key(sha256.New, secret, []byte("secondkey-prf-v1"), "box key", 32)
	if err != nil {
		return nil, err
	}
	return ecdh.X25519().NewPrivateKey(b)
}

// NewKey makes a key pair to receive boxes.
func NewKey() (*ecdh.PrivateKey, error) { return ecdh.X25519().GenerateKey(rand.Reader) }

// ParseKey loads a private key made by NewKey from its Bytes.
func ParseKey(b []byte) (*ecdh.PrivateKey, error) { return ecdh.X25519().NewPrivateKey(b) }

func aead(shared, ephPub, recipientPub []byte, info string) (cipher.AEAD, error) {
	salt := append(append([]byte{}, ephPub...), recipientPub...)
	key, err := hkdf.Key(sha256.New, shared, salt, "secondkey-sealbox-v1\n"+info, 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// Seal encrypts msg to recipient.
func Seal(recipient []byte, info string, msg []byte) ([]byte, error) {
	pub, err := ecdh.X25519().NewPublicKey(recipient)
	if err != nil {
		return nil, errors.New("bad recipient key")
	}
	eph, err := NewKey()
	if err != nil {
		return nil, err
	}
	shared, err := eph.ECDH(pub)
	if err != nil {
		return nil, errors.New("bad recipient key")
	}
	a, err := aead(shared, eph.PublicKey().Bytes(), recipient, info)
	if err != nil {
		return nil, err
	}
	// The key is used once, so a fixed nonce is safe.
	return a.Seal(eph.PublicKey().Bytes(), make([]byte, a.NonceSize()), msg, []byte(info)), nil
}

// Open decrypts a box made for priv with the same info.
func Open(priv *ecdh.PrivateKey, info string, box []byte) ([]byte, error) {
	if len(box) < PublicKeySize {
		return nil, errors.New("box too short")
	}
	eph, err := ecdh.X25519().NewPublicKey(box[:PublicKeySize])
	if err != nil {
		return nil, errors.New("bad box")
	}
	shared, err := priv.ECDH(eph)
	if err != nil {
		return nil, errors.New("bad box")
	}
	a, err := aead(shared, box[:PublicKeySize], priv.PublicKey().Bytes(), info)
	if err != nil {
		return nil, err
	}
	msg, err := a.Open(nil, make([]byte, a.NonceSize()), box[PublicKeySize:], []byte(info))
	if err != nil {
		return nil, errors.New("the box does not open: wrong key or wrong purpose")
	}
	return msg, nil
}

// The same box to a P-256 key, for the Mac's Touch ID key: the Secure Enclave does no X25519.
// The chip never hands out its private key, only the shared secret of one exchange, after Touch
// ID; so the box opens from that secret (OpenP256Shared), and the ephemeral key is read out
// first (P256Ephemeral) for the chip to compute it.
//
// A box is: ephemeral public key (65 bytes, uncompressed) || AES-256-GCM ciphertext.

// P256KeySize is the size of an uncompressed P-256 public key.
const P256KeySize = 65

// SealP256 encrypts msg to a P-256 public key, uncompressed.
func SealP256(recipient []byte, info string, msg []byte) ([]byte, error) {
	pub, err := ecdh.P256().NewPublicKey(recipient)
	if err != nil || len(recipient) != P256KeySize {
		return nil, errors.New("bad recipient key")
	}
	eph, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	shared, err := eph.ECDH(pub)
	if err != nil {
		return nil, errors.New("bad recipient key")
	}
	defer clear(shared)
	a, err := aead(shared, eph.PublicKey().Bytes(), recipient, "p256\n"+info)
	if err != nil {
		return nil, err
	}
	return a.Seal(eph.PublicKey().Bytes(), make([]byte, a.NonceSize()), msg, []byte(info)), nil
}

// P256Ephemeral is the box's ephemeral key, which the recipient's chip exchanges with.
func P256Ephemeral(box []byte) ([]byte, error) {
	if len(box) < P256KeySize+16 {
		return nil, errors.New("box too short")
	}
	if _, err := ecdh.P256().NewPublicKey(box[:P256KeySize]); err != nil {
		return nil, errors.New("bad box")
	}
	return box[:P256KeySize], nil
}

// OpenP256Shared decrypts a box made by SealP256 for recipient, given the shared secret of the
// recipient's private key and the box's ephemeral key (the x coordinate, 32 bytes).
func OpenP256Shared(shared, recipient []byte, info string, box []byte) ([]byte, error) {
	eph, err := P256Ephemeral(box)
	if err != nil {
		return nil, err
	}
	if len(shared) != 32 {
		return nil, errors.New("bad shared secret")
	}
	a, err := aead(shared, eph, recipient, "p256\n"+info)
	if err != nil {
		return nil, err
	}
	msg, err := a.Open(nil, make([]byte, a.NonceSize()), box[P256KeySize:], []byte(info))
	if err != nil {
		return nil, errors.New("the box does not open: wrong key or wrong purpose")
	}
	return msg, nil
}
