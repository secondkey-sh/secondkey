package client

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/secondkey-sh/secondkey/internal/wire"
)

// ---- the decision, by itself ----

func hostKey(t *testing.T) string {
	t.Helper()
	pub, _ := newPublicKey(t)
	return string(pub.Marshal())
}

func TestTheFirstHostKeysSeenForAServerAreWrittenDown(t *testing.T) {
	a, b := hostKey(t), hostKey(t)
	next, news, _ := pinRound(pinSet{}, map[string][]string{"web": {a, b, a}})
	if len(next["web"]) != 2 || !slices.Contains(next["web"], a) || !slices.Contains(next["web"], b) || len(news) != 2 {
		t.Fatalf("the pins are %d keys, with %d lines of news", len(next["web"]), len(news))
	}
	if next.owners()[a] != "web" {
		t.Fatal("a pinned key does not name its server")
	}
}

func TestAHostKeyPinnedToOneServerNeverCountsForAnother(t *testing.T) {
	prod, second := hostKey(t), hostKey(t)
	pins := pinSet{"prod": {prod}}
	// The broker gives staging the address of prod. Prod itself may be listed or left out, and
	// prod may show a key type the agent has not seen before.
	for what, seen := range map[string]map[string][]string{
		"prod left out":                     {"staging": {prod}},
		"prod left out, with a new key":     {"staging": {prod, second}},
		"prod listed too":                   {"staging": {prod}, "prod": {prod}},
		"prod listed too, with a new key":   {"staging": {prod, second}, "prod": {prod, second}},
		"prod listed, new key only at prod": {"staging": {prod}, "prod": {prod, second}},
	} {
		next, _, notes := pinRound(pins, seen)
		if len(next["staging"]) != 0 {
			t.Errorf("%s: staging got a host key", what)
		}
		owners := next.owners()
		if owners[prod] != "prod" {
			t.Errorf("%s: prod's key now names %q", what, owners[prod])
		}
		if owners[second] == "staging" {
			t.Errorf("%s: a key of prod's that was not seen before now names staging", what)
		}
		if len(notes) == 0 || !strings.Contains(strings.Join(notes, "\n"), "prod") {
			t.Errorf("%s: nothing was said about it: %q", what, notes)
		}
	}
}

func TestAServerWithPinnedKeysAcceptsOnlyThoseUntilThePinIsForgotten(t *testing.T) {
	old, changed := hostKey(t), hostKey(t)
	pins := pinSet{"web": {old}}
	next, news, notes := pinRound(pins, map[string][]string{"web": {changed}})
	if len(news) != 0 || !slices.Equal(next["web"], []string{old}) {
		t.Fatal("a changed host key was written down")
	}
	if _, ok := next.owners()[changed]; ok {
		t.Fatal("a changed host key names the server")
	}
	if len(notes) != 1 || !strings.Contains(notes[0], "sudo secondkey trust host web") {
		t.Fatalf("the log does not say what to do: %q", notes)
	}
	// Forgotten: the server is seen for the first time again.
	delete(next, "web")
	next, _, _ = pinRound(next, map[string][]string{"web": {changed}})
	if next.owners()[changed] != "web" {
		t.Fatal("after the pin was forgotten the new key was not taken")
	}
}

func TestAKeySeenBesideAPinnedOneIsAdded(t *testing.T) {
	first, second := hostKey(t), hostKey(t)
	next, news, _ := pinRound(pinSet{"web": {first}}, map[string][]string{"web": {second, first}})
	if len(next["web"]) != 2 || next.owners()[second] != "web" || len(news) != 1 {
		t.Fatal("a second key type from the same server was not added")
	}
	// A look that changes nothing has no news, so nothing is written.
	if _, news, notes := pinRound(next, map[string][]string{"web": {second, first}}); len(news)+len(notes) != 0 {
		t.Fatalf("a look that found what is pinned said %q %q", news, notes)
	}
	// A server nobody could reach keeps its pins.
	if next, _, _ := pinRound(next, map[string][]string{"web": {}}); len(next["web"]) != 2 {
		t.Fatal("an unreachable server lost its pins")
	}
}

func TestTwoNewServersThatShowTheSameHostKeyNameNeither(t *testing.T) {
	shared, own := hostKey(t), hostKey(t)
	next, news, notes := pinRound(pinSet{}, map[string][]string{"a": {shared}, "b": {shared, own}})
	if len(next) != 0 || len(news) != 0 || len(notes) != 2 {
		t.Fatalf("pins %d, news %q, notes %q", len(next), news, notes)
	}
}

func TestAServerCannotMakeTheAgentWriteDownHostKeysWithoutEnd(t *testing.T) {
	first := hostKey(t)
	pins := pinSet{"web": {first}}
	for i := 0; i < 3*maxPinsPerServer; i++ {
		pins, _, _ = pinRound(pins, map[string][]string{"web": {first, hostKey(t)}})
	}
	if len(pins["web"]) != maxPinsPerServer {
		t.Fatalf("%d host keys are remembered for one server", len(pins["web"]))
	}
}

func TestAPinsFileThatCannotBeUnderstoodRecognisesNoServer(t *testing.T) {
	home := t.TempDir()
	c := &Client{Home: home}
	a := &KeyAgent{c: c, hostKeys: map[string]string{}}
	pub, line := newPublicKey(t)
	for _, content := range []string{"not json", `{"bad name": ["` + line + `"]}`, `{"web": ["not a key"]}`, `{"web": ["` + line + `\nssh-ed25519 AAAA"]}`} {
		os.WriteFile(filepath.Join(home, hostPinsFile), []byte(content), 0o600)
		if _, err := HostPins(home); err == nil {
			t.Errorf("%q was read as pins", content)
		}
		a.pins = nil
		a.mu.Lock()
		a.pinRoundLocked(map[string][]string{"web": {string(pub.Marshal())}})
		a.mu.Unlock()
		if len(a.hostKeys) != 0 {
			t.Errorf("with %q in the file a server was recognised", content)
		}
		if b, _ := os.ReadFile(filepath.Join(home, hostPinsFile)); string(b) != content {
			t.Errorf("a file that could not be understood was written over")
		}
	}
}

// ---- the agent, against servers that speak SSH ----

// sshHost is a server that presents the host keys it is given, on a port of this machine.
type sshHost struct {
	ln   net.Listener
	mu   sync.Mutex
	keys []ssh.Signer
}

func startHost(t *testing.T, keys ...ssh.Signer) *sshHost {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	h := &sshHost{ln: ln, keys: keys}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				cfg := &ssh.ServerConfig{NoClientAuth: true}
				h.mu.Lock()
				for _, k := range h.keys {
					cfg.AddHostKey(k)
				}
				h.mu.Unlock()
				if sc, _, _, err := ssh.NewServerConn(conn, cfg); err == nil {
					sc.Close()
				}
			}()
		}
	}()
	return h
}

func (h *sshHost) setKeys(keys ...ssh.Signer) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.keys = keys
}

func (h *sshHost) addr(name string) wire.HostAddr {
	return wire.HostAddr{Name: name, Address: "127.0.0.1", Port: h.ln.Addr().(*net.TCPAddr).Port}
}

func ed25519HostKey(t *testing.T) ssh.Signer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func ecdsaHostKey(t *testing.T) ssh.Signer {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// testAgent is a local agent with one key, as far as naming servers goes. servers is what the
// broker last said the key is for; a test changes it as a broker's reply would.
func pinAgent(t *testing.T, home string, servers ...wire.HostAddr) *KeyAgent {
	t.Helper()
	c := &Client{Home: home}
	if _, err := os.Stat(c.keyPath("laptop", "blob")); err != nil {
		holdKey(t, c, "laptop")
	}
	a := &KeyAgent{c: c, hostKeys: map[string]string{}}
	brokerSays(t, a, servers...)
	return a
}

func brokerSays(t *testing.T, a *KeyAgent, servers ...wire.HostAddr) {
	t.Helper()
	b, _ := json.Marshal(KeyMeta{Name: "laptop", Hosts: servers, Users: []string{"root"}})
	if err := os.WriteFile(a.c.keyPath("laptop", "json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	// As if the last look was long ago: the next host key the agent does not know sends it to
	// look at the servers again.
	a.mu.Lock()
	a.scanned = 0
	a.mu.Unlock()
}

func name(a *KeyAgent, k ssh.Signer) string { return a.hostFor(k.PublicKey().Marshal()) }

func TestAReplyThatGivesOneServerAnothersAddressDoesNotMoveItsName(t *testing.T) {
	prodKey, prodSecond, stagingKey := ed25519HostKey(t), ecdsaHostKey(t), ed25519HostKey(t)
	prod, staging := startHost(t, prodKey), startHost(t, stagingKey)
	home := t.TempDir()

	// Staging is known, and the broker then says it lives where prod does.
	a := pinAgent(t, home, prod.addr("prod"), staging.addr("staging"))
	if name(a, prodKey) != "prod" || name(a, stagingKey) != "staging" {
		t.Fatal("the servers were not recognised at first sight")
	}
	brokerSays(t, a, prod.addr("prod"), prod.addr("staging"))
	if got := name(a, prodSecond); got != "" { // a key the agent does not know: it looks again
		t.Fatalf("an unknown key was named %q", got)
	}
	if got := name(a, prodKey); got != "prod" {
		t.Fatalf("prod's host key now names %q", got)
	}
	if got := name(a, stagingKey); got != "staging" {
		t.Fatalf("staging's own host key now names %q", got)
	}

	// Staging was never seen, and the broker says it lives where prod does: with prod left out
	// of the reply, and with a key type of prod's the agent has not seen before.
	home = t.TempDir()
	a = pinAgent(t, home, prod.addr("prod"))
	if name(a, prodKey) != "prod" {
		t.Fatal("prod was not recognised at first sight")
	}
	prod.setKeys(prodKey, prodSecond)
	brokerSays(t, a, prod.addr("staging"))
	for _, k := range []ssh.Signer{prodSecond, prodKey} {
		if got := name(a, k); got == "staging" {
			t.Fatalf("a host key of prod's names staging")
		}
	}
	pins, err := HostPins(home)
	if err != nil || len(pins) != 1 || pins[0].Server != "prod" || len(pins[0].Keys) != 1 {
		t.Fatalf("the pins are %+v (%v); only prod's first key should be there", pins, err)
	}
}

func TestAChangedHostKeyIsNotAcceptedUntilThePinIsForgotten(t *testing.T) {
	first, rebuilt := ed25519HostKey(t), ed25519HostKey(t)
	web := startHost(t, first)
	home := t.TempDir()
	a := pinAgent(t, home, web.addr("web"))
	if name(a, first) != "web" {
		t.Fatal("the server was not recognised at first sight")
	}
	web.setKeys(rebuilt)
	for i := 0; i < 2; i++ {
		brokerSays(t, a, web.addr("web"))
		if got := name(a, rebuilt); got != "" {
			t.Fatalf("a changed host key was accepted as %q", got)
		}
	}
	if err := ForgetHostPin(home, "nothing"); err == nil || !strings.Contains(err.Error(), "web") {
		t.Fatalf("forgetting a server that has no pin: %v", err)
	}
	if err := ForgetHostPin(home, "../web"); err == nil {
		t.Fatal("a name that is not a server name was taken")
	}
	if err := ForgetHostPin(home, "web"); err != nil {
		t.Fatal(err)
	}
	// The running agent notices the file changed, with no restart, and without waiting out the
	// minute between looks.
	if got := name(a, rebuilt); got != "web" {
		t.Fatalf("after the pin was forgotten the server is named %q", got)
	}
	if got := name(a, first); got != "" {
		t.Fatalf("the forgotten host key still names %q", got)
	}
	if err := ForgetHostPin(home, "web"); err != nil {
		t.Fatal(err)
	}
	if err := ForgetHostPin(home, "web"); err == nil {
		t.Fatal("forgetting twice did not say there was nothing to forget")
	}
}

func TestASecondKeyTypeFromTheSameServerIsAdded(t *testing.T) {
	first, second := ed25519HostKey(t), ecdsaHostKey(t)
	web := startHost(t, first)
	home := t.TempDir()
	a := pinAgent(t, home, web.addr("web"))
	if name(a, first) != "web" {
		t.Fatal("the server was not recognised at first sight")
	}
	web.setKeys(first, second)
	brokerSays(t, a, web.addr("web"))
	if got := name(a, second); got != "web" {
		t.Fatalf("the server's second key type is named %q", got)
	}
	pins, _ := HostPins(home)
	if len(pins) != 1 || len(pins[0].Keys) != 2 || len(pins[0].Fingerprints) != 2 {
		t.Fatalf("the pins are %+v", pins)
	}
	if !slices.Contains(pins[0].Fingerprints, ssh.FingerprintSHA256(second.PublicKey())) {
		t.Fatal("the second key is not among the pins")
	}
}

func TestThePinsSurviveARestart(t *testing.T) {
	key, other := ed25519HostKey(t), ed25519HostKey(t)
	web := startHost(t, key)
	home := t.TempDir()
	a := pinAgent(t, home, web.addr("web"))
	if name(a, key) != "web" {
		t.Fatal("the server was not recognised at first sight")
	}
	info, err := os.Stat(filepath.Join(home, hostPinsFile))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("the pins file: %v %v", info, err)
	}
	// A new agent, and the server now shows another key: only the file can say who it was.
	web.setKeys(other)
	a = pinAgent(t, home, web.addr("web"))
	if got := name(a, key); got != "web" {
		t.Fatalf("after a restart the pinned host key is named %q", got)
	}
	if got := name(a, other); got != "" {
		t.Fatalf("after a restart a changed host key is named %q", got)
	}
}
