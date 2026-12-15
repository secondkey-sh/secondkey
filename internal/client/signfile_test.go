package client

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/secondkey-sh/secondkey/internal/wire"
)

// signUnlock is an unlock as accept makes it from an approval to sign files as these namespaces.
func signUnlock(namespaces ...string) *heldKey {
	h := &heldKey{name: "release", users: &wire.KeyUsers{All: []string{wire.SignUser}}, signs: true}
	for _, ns := range namespaces {
		h.servers = append(h.servers, wire.SignServer(ns))
	}
	return h
}

func TestAKeyThatSignsFilesSignsOnlyAFileAndOnlyAsANamespaceItsUnlockNames(t *testing.T) {
	h := signUnlock("secondkey-release", "notes")
	file := func(ns string) []byte { return FileSignatureBlob(ns, randomBytes(64)) }
	ac := &agentConn{}
	for _, ns := range []string{"secondkey-release", "notes"} {
		if got := ac.refusal(h, file(ns)); got != "" {
			t.Errorf("a file as %s: %q", ns, got)
		}
	}
	// The namespace is read from what the chip would sign: git signs commits as "git", and
	// an approval to sign releases is not one to sign commits.
	for _, ns := range []string{"git", "file", "secondkey-release2", "sign-notes"} {
		if got := ac.refusal(h, file(ns)); !strings.Contains(got, "not for signing files as "+ns) {
			t.Errorf("a file as %s, which the unlock does not name: %q", ns, got)
		}
	}
	// No login, as any user, to any server: the key is on no server, and must stay useless there.
	for what, data := range map[string][]byte{
		"a login as sign": login(wire.SignUser),
		"a login as root": login("root"),
		"plain text":      []byte("pay the bearer"),
		"nothing":         nil,
		"a file and more": append(file("notes"), 0),
	} {
		if got := ac.refusal(h, data); !strings.Contains(got, "signs no login") {
			t.Errorf("%s: %q", what, got)
		}
	}
	// An unlock for one of the namespaces keeps to it.
	h.only = map[string]bool{wire.SignServer("notes"): true}
	if got := ac.refusal(h, file("secondkey-release")); !strings.Contains(got, "not for signing files as secondkey-release") {
		t.Errorf("a file as a namespace outside the unlock: %q", got)
	}
	if got := ac.refusal(h, file("notes")); got != "" {
		t.Errorf("a file as the namespace the unlock is for: %q", got)
	}
}

func TestAnUnlockForServersOrForACloudAccountSignsNoFile(t *testing.T) {
	file := FileSignatureBlob("secondkey-release", randomBytes(64))
	servers := &heldKey{name: "fleet", users: &wire.KeyUsers{All: []string{"root", wire.SignUser}}, servers: []string{"web1", wire.SignServer("secondkey-release")}}
	if got := (&agentConn{}).refusal(servers, file); got == "" {
		t.Error("a key for servers signed a file")
	}
	if got := (&agentConn{}).refusal(awsUnlock("g1", 0), file); !strings.Contains(got, "signs no login") {
		t.Errorf("a key for a cloud account, asked to sign a file: %q", got)
	}
}

func TestAKeyThatSignsFilesIsWrittenIntoNoSSHConfigAndAskedOfNoServer(t *testing.T) {
	m := &KeyMeta{Name: "release", Users: []string{wire.SignUser}, Hosts: []wire.HostAddr{{Name: wire.SignServer("secondkey-release"), Address: wire.SignAddress, Port: wire.SignPort}}}
	if got := m.Signs(); len(got) != 1 || got[0] != "secondkey-release" || !m.NoServers() {
		t.Fatalf("a key that signs: namespaces %v, no servers %v", got, m.NoServers())
	}
	// One server that is no namespace, or another user, and it is a key for servers.
	for what, other := range map[string]*KeyMeta{
		"with a server": {Users: []string{wire.SignUser}, Hosts: []wire.HostAddr{{Name: "sign-notes"}, {Name: "web1"}}},
		"with a user":   {Users: []string{wire.SignUser, "root"}, Hosts: []wire.HostAddr{{Name: "sign-notes"}}},
		"with no place": {Users: []string{wire.SignUser}},
	} {
		if other.Signs() != nil {
			t.Errorf("a key %s counts as one that signs files", what)
		}
	}
}

func TestWhatTheCommandWritesIsASignatureOpenSSHChecks(t *testing.T) {
	keygen, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Skip("no ssh-keygen here")
	}
	// A P-256 key behind an agent socket, as the chip's key is behind the local agent's.
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ring := agent.NewKeyring()
	if err := ring.Add(agent.AddedKey{PrivateKey: priv}); err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp("/tmp", "sk-sign")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "a.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { agent.ServeAgent(ring, c); c.Close() }()
		}
	}()
	signer, _ := ssh.NewSignerFromKey(priv)
	pub := signer.PublicKey()

	body := bytes.Repeat([]byte("a release\n"), 5000)
	sig, err := SignFile(sock, pub, "secondkey-release", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	// What the agent was asked to sign is what the agent takes for a file, as that namespace.
	if ns, ok := wire.FileSignature(FileSignatureBlob("secondkey-release", make([]byte, 64))); !ok || ns != "secondkey-release" {
		t.Fatalf("the agent would not read what the command asks it to sign: %q %v", ns, ok)
	}
	signers := filepath.Join(dir, "signers")
	line := "releases namespaces=\"secondkey-release\" " + string(ssh.MarshalAuthorizedKey(pub))
	if err := os.WriteFile(signers, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	sigFile := filepath.Join(dir, "file.sig")
	if err := os.WriteFile(sigFile, sig, 0o600); err != nil {
		t.Fatal(err)
	}
	verify := func(ns string, data []byte) error {
		cmd := exec.Command(keygen, "-Y", "verify", "-f", signers, "-I", "releases", "-n", ns, "-s", sigFile)
		cmd.Stdin = bytes.NewReader(data)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Logf("ssh-keygen (%s): %s", ns, out)
		}
		return err
	}
	if err := verify("secondkey-release", body); err != nil {
		t.Fatal("ssh-keygen does not take the signature")
	}
	if verify("secondkey-release", append(body, '!')) == nil {
		t.Error("the signature checks for a changed file")
	}
	if verify("git", body) == nil {
		t.Error("the signature checks for another namespace")
	}
	if _, err := SignFile(sock, pub, "not a namespace", bytes.NewReader(body)); err == nil {
		t.Error("signed as a namespace with a space in it")
	}
}
