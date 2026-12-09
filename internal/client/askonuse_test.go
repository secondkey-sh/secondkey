package client

import (
	"encoding/json"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/secondkey-sh/secondkey/internal/wire"
)

// loginData is what ssh asks the agent to sign for a public-key login as user.
func loginData(user string) []byte {
	return ssh.Marshal(struct {
		Session []byte
		Type    byte
		User    string
		Rest    []byte `ssh:"rest"`
	}{[]byte("session"), 50, user, []byte("ssh-connection")})
}

// describeKey writes the test agent's key "fleet" as a key for github.com with these users.
func describeKey(t *testing.T, a *KeyAgent, users []string, hostUsers []string) ssh.PublicKey {
	t.Helper()
	b, err := os.ReadFile(a.c.keyPath("fleet", "pub"))
	if err != nil {
		t.Fatal(err)
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey(b)
	if err != nil {
		t.Fatal(err)
	}
	m := KeyMeta{Name: "fleet", Users: users, Hosts: []wire.HostAddr{{Name: "github.com", Address: "github.com", Port: 22, Users: hostUsers}}}
	j, _ := json.Marshal(m)
	if err := os.WriteFile(a.c.keyPath("fleet", "json"), j, 0o600); err != nil {
		t.Fatal(err)
	}
	return pub
}

func TestOnlyALoginAsGitWithAKeyForGitHostsIsAskedForWhenLocked(t *testing.T) {
	a, _, _ := testAgent(t)
	pub := describeKey(t, a, []string{"git"}, nil)
	if m := a.askable(pub, loginData("git")); m == nil || m.Name != "fleet" {
		t.Fatalf("a login as git with a git key is not asked for: %v", m)
	}
	if a.askable(pub, loginData("root")) != nil {
		t.Error("a login as root is asked for")
	}
	if a.askable(pub, []byte("not a login")) != nil {
		t.Error("a signature that is no login is asked for")
	}
	describeKey(t, a, []string{"root"}, nil)
	if a.askable(pub, loginData("git")) != nil {
		t.Error("a server key is asked for")
	}
	describeKey(t, a, []string{"git"}, []string{"root"})
	if a.askable(pub, loginData("git")) != nil {
		t.Error("a key that is also a server's is asked for")
	}
}

func TestALockedGitKeyIsAskedForOnceAndNotAgainSoonAfterADenial(t *testing.T) {
	a, b, _ := testAgent(t)
	describeKey(t, a, []string{"git"}, nil)
	now := time.Now()
	pending := wire.RequestView{ID: "0123456789ab", Status: "pending", Mode: "key", Key: "fleet", Hosts: []string{"github.com"}, User: "git", Duration: "1h0m0s", Created: now}
	denied := pending
	denied.Status = "denied"
	b.mu.Lock()
	b.answers["POST /v1/requests"] = pending
	b.answers["GET /v1/requests/0123456789ab"] = pending
	b.mu.Unlock()
	from := []proc{{pid: os.Getpid(), uid: uint32(os.Getuid()), start: 7, name: "ssh", path: "/usr/bin/ssh"}}
	m := a.c.LocalKeys()[0]

	// Two git commands at once, while the request waits: one request.
	errs := make(chan error, 2)
	var wg sync.WaitGroup
	for range 2 {
		wg.Add(1)
		go func() { defer wg.Done(); errs <- a.askOnUse(m, from) }()
	}
	b.waitFor(t, "POST /v1/requests")
	time.Sleep(200 * time.Millisecond)
	b.mu.Lock()
	b.answers["GET /v1/requests/0123456789ab"] = denied
	b.mu.Unlock()
	wg.Wait()
	close(errs)
	for err := range errs {
		if err == nil || !strings.Contains(err.Error(), "stays locked") {
			t.Errorf("a denied request: %v", err)
		}
	}
	if n := b.count("POST /v1/requests"); n != 1 {
		t.Fatalf("%d requests were made for two uses at once", n)
	}

	// Soon after the denial: no request, and the person is told how to ask now.
	err := a.askOnUse(m, from)
	if err == nil || !strings.Contains(err.Error(), "refused a short while ago") || !strings.Contains(err.Error(), "secondkey unlock fleet") {
		t.Errorf("right after a denial: %v", err)
	}
	if n := b.count("POST /v1/requests"); n != 1 {
		t.Errorf("asked again right after a denial (%d requests)", n)
	}

	// Once the quiet time is over, it asks again.
	a.mu.Lock()
	for _, ask := range a.asks {
		ask.quiet = contNow() - time.Second
	}
	a.mu.Unlock()
	b.mu.Lock()
	b.answers["POST /v1/requests"] = denied
	b.mu.Unlock()
	if err := a.askOnUse(m, from); err == nil {
		t.Error("a denied request unlocked the key")
	}
	if n := b.count("POST /v1/requests"); n != 2 {
		t.Errorf("did not ask again after the quiet time (%d requests)", n)
	}
}

func (b *fakeBroker) count(call string) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	n := 0
	for _, c := range b.calls {
		if c == call {
			n++
		}
	}
	return n
}
