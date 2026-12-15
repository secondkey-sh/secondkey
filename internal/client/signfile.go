package client

import (
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/secondkey-sh/secondkey/internal/wire"
)

// Signing a file with a key that signs files (wire/signing.go), in the format of OpenSSH's
// ssh-keygen -Y sign, so that ssh-keygen -Y verify checks it anywhere with no SecondKey.
//
// The command does this and not ssh-keygen, because the local agent does not list such a key:
// listed, ssh would offer it to every server it logs in to. ssh-keygen signs through an agent
// only with a key the agent lists.

const sigHash = "sha512"

func sigString(b []byte, s string) []byte {
	b = binary.BigEndian.AppendUint32(b, uint32(len(s)))
	return append(b, s...)
}

// FileSignatureBlob is what the key signs for a file with this hash: what wire.FileSignature
// reads back.
func FileSignatureBlob(namespace string, sum []byte) []byte {
	b := []byte("SSHSIG")
	for _, f := range []string{namespace, "", sigHash, string(sum)} {
		b = sigString(b, f)
	}
	return b
}

// ArmorSignature is the .sig file ssh-keygen writes: the key, the namespace, the hash's name
// and the signature, in base64 between two lines.
func ArmorSignature(pub ssh.PublicKey, namespace string, sig *ssh.Signature) []byte {
	b := binary.BigEndian.AppendUint32([]byte("SSHSIG"), 1)
	for _, f := range []string{string(pub.Marshal()), namespace, "", sigHash, string(ssh.Marshal(sig))} {
		b = sigString(b, f)
	}
	text := base64.StdEncoding.EncodeToString(b)
	var out strings.Builder
	out.WriteString("-----BEGIN SSH SIGNATURE-----\n")
	for len(text) > 0 {
		n := min(70, len(text))
		out.WriteString(text[:n] + "\n")
		text = text[n:]
	}
	out.WriteString("-----END SSH SIGNATURE-----\n")
	return []byte(out.String())
}

// SignFile has the local agent at sock sign what r holds, as namespace, with the key whose
// public half is pub, and gives the .sig file. The agent signs only while that key is unlocked
// for this program, under an approval that names the namespace.
func SignFile(sock string, pub ssh.PublicKey, namespace string, r io.Reader) ([]byte, error) {
	if !wire.ValidSignNamespace(namespace) {
		return nil, fmt.Errorf("%q is not a namespace", namespace)
	}
	h := sha512.New()
	if _, err := io.Copy(h, r); err != nil {
		return nil, err
	}
	conn, err := net.Dial("unix", sock)
	if err != nil {
		return nil, fmt.Errorf("the local agent is not reachable at %s: %w", sock, err)
	}
	defer conn.Close()
	sig, err := agent.NewClient(conn).Sign(pub, FileSignatureBlob(namespace, h.Sum(nil)))
	if err != nil {
		// The agent protocol has no room for a reason: a refusal is one byte.
		return nil, errors.New("the local agent did not sign: the key is locked for this program, or its unlock is not for signing as " + namespace + ". See: secondkey key list")
	}
	return ArmorSignature(pub, namespace, sig), nil
}
