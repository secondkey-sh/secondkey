// Package channel is how a phone and the signer talk: one sealed request, one sealed reply.
//
// Whatever carries the frames (the front end, a tunnel, a relay) can read neither and can make
// neither. A request is sealed to the signer's channel key, which the phone learned from the
// pairing code a person scanned at the Mac. Inside it are the call, signed by the phone's device
// key, and a one-time key for the reply. The reply is sealed to that key: only the signer could
// read it out of the request, so a reply that opens came from the signer, though the signer
// signs nothing.
//
// There is no networking here, so the signer can use it. The Swift package in
// swift/SecondKeyProtocol does the same on the phone; a test runs the two against each other.
package channel

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"

	"github.com/secondkey-sh/secondkey/internal/sealbox"
)

const (
	requestInfo = "secondkey-phone-v1\nrequest"
	replyInfo   = "secondkey-phone-v1\nreply\n"

	// MaxFrame is the longest frame either side takes.
	MaxFrame = 64 * 1024
)

// Request is one call of a phone. Body is the call's own JSON, kept as bytes so that both sides
// hash the very same ones.
type Request struct {
	Phone string `json:"phone"`
	Op    string `json:"op"`
	Body  []byte `json:"body,omitempty"`
	Time  int64  `json:"ts"`
	Nonce string `json:"nonce"`
	// Reply: the one-time X25519 key the answer is sealed to.
	Reply []byte `json:"reply"`
	// Signature: ECDSA P-256 (ASN.1) by the phone's device key, over SHA-256 of SigningBytes.
	Signature []byte `json:"sig"`
}

// SigningBytes is what the device key signs: everything in the request, the reply key too, so
// nobody can have a phone's call answered to a key of their own. Each part is written as its
// length and then its bytes, as a request's hash is, so no text in one part passes for another.
func (r *Request) SigningBytes() []byte {
	var b bytes.Buffer
	b.WriteString("secondkey-phone-v1\n")
	part := func(p []byte) {
		fmt.Fprintf(&b, "%d:", len(p))
		b.Write(p)
		b.WriteByte('\n')
	}
	h := sha256.Sum256(r.Body)
	part([]byte(r.Phone))
	part([]byte(r.Op))
	part(h[:])
	part([]byte(strconv.FormatInt(r.Time, 10)))
	part([]byte(r.Nonce))
	part(r.Reply)
	return b.Bytes()
}

// Reply is the signer's answer: a status as HTTP numbers them, and the answer's JSON.
type Reply struct {
	Status int             `json:"status"`
	Body   json.RawMessage `json:"body,omitempty"`
}

// SealRequest seals a signed request to the signer's channel key.
func SealRequest(signerKey []byte, r *Request) ([]byte, error) {
	b, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	return sealbox.Seal(signerKey, requestInfo, b)
}

// OpenRequest opens a frame sealed to the signer's channel key. It checks the frame's shape and
// nothing else: whose it is, and whether the signature holds, is Verify's to say.
func OpenRequest(key *ecdh.PrivateKey, frame []byte) (*Request, error) {
	if len(frame) > MaxFrame {
		return nil, errors.New("the frame is too long")
	}
	b, err := sealbox.Open(key, requestInfo, frame)
	if err != nil {
		return nil, errors.New("the frame was not sealed to this signer")
	}
	var r Request
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, errors.New("the frame holds no request")
	}
	if len(r.Reply) != sealbox.PublicKeySize || len(r.Nonce) < 16 || len(r.Nonce) > 64 || r.Op == "" {
		return nil, errors.New("the frame holds no request")
	}
	if _, err := hex.DecodeString(r.Nonce); err != nil {
		return nil, errors.New("the frame holds no request")
	}
	return &r, nil
}

// Verify checks a request's signature against a device key: an uncompressed P-256 point.
func Verify(deviceKey []byte, r *Request) error {
	if len(deviceKey) != 65 || deviceKey[0] != 4 {
		return errors.New("a device key is an uncompressed P-256 point")
	}
	key, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), deviceKey)
	if err != nil {
		return errors.New("a device key is an uncompressed P-256 point")
	}
	digest := sha256.Sum256(r.SigningBytes())
	if !ecdsa.VerifyASN1(key, digest[:], r.Signature) {
		return errors.New("the request is not signed by this phone's device key")
	}
	return nil
}

// SealReply seals the answer to the request's one-time key. The request's nonce is part of what
// the seal is for, so an answer cannot be passed off as the answer to another call.
func SealReply(r *Request, reply *Reply) ([]byte, error) {
	b, err := json.Marshal(reply)
	if err != nil {
		return nil, err
	}
	return sealbox.Seal(r.Reply, replyInfo+r.Nonce, b)
}

// OpenReply opens the answer to the request that carried replyKey's public half and nonce.
func OpenReply(replyKey *ecdh.PrivateKey, nonce string, frame []byte) (*Reply, error) {
	if len(frame) > MaxFrame {
		return nil, errors.New("the answer is too long")
	}
	b, err := sealbox.Open(replyKey, replyInfo+nonce, frame)
	if err != nil {
		return nil, errors.New("the answer did not come from the signer this phone is paired with")
	}
	var out Reply
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, errors.New("the answer cannot be read")
	}
	return &out, nil
}
