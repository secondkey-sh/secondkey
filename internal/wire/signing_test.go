package wire

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func sigBlob(fields ...string) []byte {
	out := []byte("SSHSIG")
	for _, f := range fields {
		out = binary.BigEndian.AppendUint32(out, uint32(len(f)))
		out = append(out, f...)
	}
	return out
}

func TestOnlyAKeyWhoseOneUserIsSignAndWhoseServersAreAllNamespacesSignsFiles(t *testing.T) {
	for _, c := range []struct {
		users, servers []string
		want           bool
	}{
		{[]string{"sign"}, []string{"sign-secondkey-release"}, true},
		{[]string{"sign"}, []string{"sign-a", "sign-b.c_d"}, true},
		{[]string{"sign"}, []string{"sign-a", "web1"}, false},
		{[]string{"sign"}, []string{"web1"}, false},
		{[]string{"sign"}, nil, false},
		{[]string{"root"}, []string{"sign-a"}, false},
		{[]string{"sign", "root"}, []string{"sign-a"}, false},
		{[]string{"sign"}, []string{"sign-"}, false},
		{[]string{"sign"}, []string{"sign-.hidden"}, false},
		{[]string{"aws"}, []string{"aws-123456789012"}, false},
	} {
		if got := SignOf(c.users, c.servers); got != c.want {
			t.Errorf("SignOf(%v, %v) = %v", c.users, c.servers, got)
		}
	}
	if SignOfKey([]string{"sign"}, []HostAddr{{Name: "sign-a", Users: []string{"root"}}}) {
		t.Error("a server with users of its own counts as a namespace")
	}
	if !SignOfText("sign", []string{"sign-a"}) || SignOfText("root", []string{"sign-a"}) {
		t.Error("an approval's text is read differently from a key")
	}
	if ns := SignNamespace(SignServer("secondkey-release")); ns != "secondkey-release" {
		t.Errorf("the namespace came back as %q", ns)
	}
	// A key for an AWS account is not one that signs, and the other way round.
	if CloudOf([]string{"sign"}, []string{"sign-a"}) != "" {
		t.Error("a signing key counts as a cloud key")
	}
	long := "a123456789012345678901234567890123456789012345678901234567"
	if !ValidSignNamespace(long+"8") || ValidSignNamespace(long+"89") || !ValidName(SignServer(long+"8")) {
		t.Error("the longest namespace is not the longest that still makes a server's name")
	}
}

func TestOnlyOpenSSHsSignatureOverAFileIsReadAsOneAndGivesItsNamespace(t *testing.T) {
	sum := string(bytes.Repeat([]byte{7}, 32))
	if ns, ok := FileSignature(sigBlob("secondkey-release", "", "sha256", sum)); !ok || ns != "secondkey-release" {
		t.Fatalf("a signature over a file: %q %v", ns, ok)
	}
	if _, ok := FileSignature(sigBlob("git", "", "sha512", string(bytes.Repeat([]byte{7}, 64)))); !ok {
		t.Error("sha512 is refused")
	}
	// An SSH login request, as the agent is asked to sign one: a session id, then type 50.
	login := binary.BigEndian.AppendUint32(nil, 32)
	login = append(append(login, bytes.Repeat([]byte{1}, 32)...), 50)
	for name, data := range map[string][]byte{
		"an SSH login":                login,
		"nothing":                     nil,
		"the magic alone":             []byte("SSHSIG"),
		"another magic":               append([]byte("SSHSIH"), sigBlob("a", "", "sha256", sum)[6:]...),
		"a hash of the wrong length":  sigBlob("a", "", "sha256", sum[:31]),
		"a hash of another kind":      sigBlob("a", "", "md5", sum[:16]),
		"a reserved field with words": sigBlob("a", "x", "sha256", sum),
		"something after the hash":    append(sigBlob("a", "", "sha256", sum), 0),
		"no namespace":                sigBlob("", "", "sha256", sum),
		"a namespace with a space":    sigBlob("a b", "", "sha256", sum),
		"a length past the end":       append([]byte("SSHSIG"), 0xff, 0xff, 0xff, 0xff, 1),
		"a field cut short":           sigBlob("a", "", "sha256", sum)[:20],
	} {
		if ns, ok := FileSignature(data); ok {
			t.Errorf("%s was read as a signature over a file, for %q", name, ns)
		}
	}
}
