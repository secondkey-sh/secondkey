// Package enclave creates and uses SSH keys held by the agent machine's Secure Enclave.
//
// The chip work is done by a small helper program (helper/enclave, `secondkey-enclave`), because
// it needs Apple's frameworks. This package only speaks its one-request protocol. The unlock
// secret is passed on the helper's standard input, never in its arguments.
package enclave

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"

	"golang.org/x/crypto/ssh"
)

const HelperName = "secondkey-enclave"

// SecretSize is the length of an unlock secret in bytes.
const SecretSize = 32

// Helper finds the helper program: SECONDKEY_ENCLAVE_HELPER, then next to this binary, then PATH.
func Helper() (string, error) {
	if p := os.Getenv("SECONDKEY_ENCLAVE_HELPER"); p != "" {
		return p, nil
	}
	if self, err := os.Executable(); err == nil {
		p := filepath.Join(filepath.Dir(self), HelperName)
		if _, err := os.Stat(p); err == nil {
			return p, nil
		}
	}
	if p, err := exec.LookPath(HelperName); err == nil {
		return p, nil
	}
	return "", fmt.Errorf("%s not found: build helper/enclave and put it next to the secondkey binary", HelperName)
}

type request struct {
	Op       string `json:"op"`
	Password []byte `json:"password,omitempty"`
	Blob     []byte `json:"blob,omitempty"`
	Data     []byte `json:"data,omitempty"`
	Public   []byte `json:"public,omitempty"`
}

type reply struct {
	OK        bool   `json:"ok"`
	Blob      []byte `json:"blob"`
	Public    []byte `json:"public"`
	Signature []byte `json:"signature"`
	Shared    []byte `json:"shared"`
	Error     string `json:"error"`
}

func call(req *request) (*reply, error) {
	helper, err := Helper()
	if err != nil {
		return nil, err
	}
	in, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	defer clear(in)
	cmd := exec.Command(helper)
	cmd.Stdin = bytes.NewReader(in)
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	runErr := cmd.Run()
	var r reply
	if err := json.Unmarshal(out.Bytes(), &r); err != nil {
		if runErr != nil {
			return nil, fmt.Errorf("%s: %v %s", HelperName, runErr, bytes.TrimSpace(errOut.Bytes()))
		}
		return nil, fmt.Errorf("%s: bad reply", HelperName)
	}
	if r.Error != "" {
		return nil, errors.New(r.Error)
	}
	return &r, nil
}

// Available reports whether this machine can hold enclave keys.
func Available() error {
	_, err := call(&request{Op: "available"})
	return err
}

// Create makes a new key that the chip will use only with secret. It returns the wrapped key,
// to keep on disk, and the SSH public key.
func Create(secret []byte) (blob []byte, pub ssh.PublicKey, err error) {
	r, err := call(&request{Op: "create", Password: secret})
	if err != nil {
		return nil, nil, err
	}
	pub, err = PublicKey(r.Public)
	return r.Blob, pub, err
}

// PublicKey turns an X9.63 P-256 point into an SSH public key.
func PublicKey(x963 []byte) (ssh.PublicKey, error) {
	pk, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), x963)
	if err != nil {
		return nil, err
	}
	return ssh.NewPublicKey(pk)
}

// Sign signs data with the key in blob. A wrong secret is refused by the chip.
func Sign(blob, secret, data []byte) (*ssh.Signature, error) {
	r, err := call(&request{Op: "sign", Blob: blob, Password: secret, Data: data})
	if err != nil {
		return nil, err
	}
	if len(r.Signature) != 64 {
		return nil, fmt.Errorf("%s: bad signature length %d", HelperName, len(r.Signature))
	}
	inner := struct{ R, S *big.Int }{new(big.Int).SetBytes(r.Signature[:32]), new(big.Int).SetBytes(r.Signature[32:])}
	return &ssh.Signature{Format: ssh.KeyAlgoECDSA256, Blob: ssh.Marshal(inner)}, nil
}

// CreateBox makes a second key under the same secret, one that never signs: what is encrypted
// to its public half (sealbox.SealP256) opens only with what Agree answers, on this machine,
// with the secret. It returns the wrapped key and the public half, an uncompressed P-256 point.
func CreateBox(secret []byte) (blob, pub []byte, err error) {
	r, err := call(&request{Op: "create-box", Password: secret})
	if err != nil {
		return nil, nil, err
	}
	if len(r.Blob) == 0 || len(r.Public) != 65 {
		return nil, nil, fmt.Errorf("%s: bad box key", HelperName)
	}
	return r.Blob, r.Public, nil
}

// Agree is the box key's shared secret with peer, the ephemeral key of a box: what opens it
// (sealbox.OpenP256Shared). A wrong secret is refused by the chip.
func Agree(blob, secret, peer []byte) ([]byte, error) {
	r, err := call(&request{Op: "agree", Blob: blob, Password: secret, Public: peer})
	if err != nil {
		return nil, err
	}
	if len(r.Shared) != 32 {
		return nil, fmt.Errorf("%s: bad shared secret length %d", HelperName, len(r.Shared))
	}
	return r.Shared, nil
}
