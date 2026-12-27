package client

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh/agent"

	"github.com/secondkey-sh/secondkey/internal/passkey/softkey"
	"github.com/secondkey-sh/secondkey/internal/sealbox"
	"github.com/secondkey-sh/secondkey/internal/wire"
)

// The person's account and the agent's own: neither is root, and they differ, as for an agent
// that runs as a service.
const personUID = 4242

func asService(a *KeyAgent) {
	a.allowed = map[uint32]bool{uint32(os.Getuid()): true, personUID: true}
}

// callAs sends one control request as a process of uid, over a real connection: only the id the
// kernel would give is made up.
func callAs(t *testing.T, a *KeyAgent, uid uint32, in *AgentRequest) *AgentReply {
	t.Helper()
	side := a.connFor(uid, os.Getpid(), peerToken{})
	if side == nil {
		return nil
	}
	here, there := net.Pipe()
	defer here.Close()
	go func() { defer there.Close(); _ = agent.ServeAgent(side, there) }()
	body, _ := json.Marshal(in)
	raw, err := agent.NewClient(here).Extension(controlExt, body)
	if err != nil {
		t.Fatal(err)
	}
	var out AgentReply
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return &out
}

func brokerCalls(b *fakeBroker, status string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.keys = wire.KeyList{Keys: []wire.KeyView{{Name: "fleet", Agent: "mac", Status: status, Users: []string{"root"},
		Hosts: []wire.HostAddr{{Name: "web1", Address: "203.0.113.10", Port: 22}}}}}
}

func hasKey(a *KeyAgent) bool {
	_, err := os.Stat(a.c.keyPath("fleet", "blob"))
	return err == nil
}

func TestAConfirmedKeyIsDeletedOrReplacedOnlyForAnAdministrator(t *testing.T) {
	a, b, _ := testAgent(t)
	asService(a)
	brokerCalls(b, "ready")
	for _, op := range []string{"key.delete", "key.rotate"} {
		rep := callAs(t, a, personUID, &AgentRequest{Op: op, Key: "fleet"})
		if !rep.NeedsAdmin || !strings.Contains(rep.Error, "administrator") || !strings.Contains(rep.Error, "A person runs this in Terminal") {
			t.Errorf("%s by a program of the person: %+v", op, rep)
		}
	}
	if !hasKey(a) || b.asked("DELETE /v1/keys/fleet") || b.asked("POST /v1/keys") {
		t.Fatal("a refused operation did something")
	}
	if st := callAs(t, a, personUID, &AgentRequest{Op: "status"}); len(st.Keys) != 1 || !st.Keys[0].NeedsAdmin {
		t.Errorf("the status does not say that it takes an administrator: %+v", st.Keys)
	}
	if rep := callAs(t, a, 0, &AgentRequest{Op: "key.delete", Key: "fleet"}); rep.Status != "deleted" || hasKey(a) {
		t.Errorf("an administrator could not delete it: %+v", rep)
	}
}

func TestABrokerThatTakesAConfirmationBackDoesNotLetAProgramDeleteTheKey(t *testing.T) {
	a, b, _ := testAgent(t)
	asService(a)
	a.c.markKeyNew("fleet")
	brokerCalls(b, "ready")
	if _, err := a.c.BrokerKeys(); err != nil {
		t.Fatal(err)
	}
	brokerCalls(b, "unconfirmed")
	if rep := callAs(t, a, personUID, &AgentRequest{Op: "key.delete", Key: "fleet"}); !rep.NeedsAdmin || !hasKey(a) {
		t.Errorf("seen confirmed once, then deleted on the broker's word: %+v", rep)
	}
}

func TestAKeyFromBeforeTheMarkCountsAsConfirmedWhateverTheBrokerSays(t *testing.T) {
	a, b, _ := testAgent(t)
	asService(a)
	brokerCalls(b, "unconfirmed")
	if rep := callAs(t, a, personUID, &AgentRequest{Op: "key.delete", Key: "fleet"}); !rep.NeedsAdmin || !hasKey(a) {
		t.Errorf("%+v", rep)
	}
}

func TestAKeyThatWaitsToBeConfirmedIsDeletedWithoutAnAdministrator(t *testing.T) {
	a, b, _ := testAgent(t)
	asService(a)
	a.c.markKeyNew("fleet")
	brokerCalls(b, "unconfirmed")
	if st := callAs(t, a, personUID, &AgentRequest{Op: "status"}); len(st.Keys) != 1 || st.Keys[0].NeedsAdmin {
		t.Errorf("the status asks for an administrator: %+v", st.Keys)
	}
	if rep := callAs(t, a, personUID, &AgentRequest{Op: "key.delete", Key: "fleet"}); rep.Status != "deleted" || hasKey(a) || a.c.keyIsNew("fleet") {
		t.Errorf("a cancelled add could not be cleaned up: %+v", rep)
	}
}

func TestANewKeyConfirmedAMomentAgoIsNoLongerNew(t *testing.T) {
	a, b, _ := testAgent(t)
	asService(a)
	a.c.markKeyNew("fleet")
	brokerCalls(b, "ready")
	if rep := callAs(t, a, personUID, &AgentRequest{Op: "key.rotate", Key: "fleet"}); !rep.NeedsAdmin {
		t.Errorf("%+v", rep)
	}
}

func TestANewKeyStaysWhenTheBrokerCannotSayWhetherItIsConfirmed(t *testing.T) {
	a, _, _ := testAgent(t)
	asService(a)
	a.c.markKeyNew("fleet")
	a.c.Cfg.Broker = "http://127.0.0.1:1"
	rep := callAs(t, a, personUID, &AgentRequest{Op: "key.delete", Key: "fleet"})
	if !strings.Contains(rep.Error, "stays as it is") || !hasKey(a) {
		t.Errorf("%+v", rep)
	}
}

func TestAnAgentRunFromHomeAsksNoAdministrator(t *testing.T) {
	a, b, _ := testAgent(t)
	a.allowed = map[uint32]bool{uint32(os.Getuid()): true}
	brokerCalls(b, "ready")
	if a.connFor(0, os.Getpid(), peerToken{}) != nil {
		t.Error("root got in, though nothing here is left to it")
	}
	if rep := callAs(t, a, uint32(os.Getuid()), &AgentRequest{Op: "key.delete", Key: "fleet"}); rep.Status != "deleted" {
		t.Errorf("%+v", rep)
	}
}

func TestRootGetsNothingFromTheAgentButTheseThreeOperations(t *testing.T) {
	a, b, _ := testAgent(t)
	asService(a)
	brokerCalls(b, "ready")
	for _, op := range []string{"unlock", "wait", "status", "info", "watch", "lock", "lock.all", "key.create", "cloud.add", "cloud.who", "cloud.creds",
		"name.set", "touchid.offer", "touchid.remove", "touchid.prompt", "touchid.approve", "touchid.test", "presence", "notify.status", "notify.test"} {
		rep := callAs(t, a, 0, &AgentRequest{Op: op, Key: "fleet"})
		if !strings.Contains(rep.Error, "without sudo") || rep.Keys != nil || rep.Status != "" {
			t.Errorf("%s for root: %+v", op, rep)
		}
	}
	side := a.connFor(0, os.Getpid(), peerToken{})
	if keys, err := side.List(); err == nil || keys != nil {
		t.Error("root is shown the keys")
	}
	own, _, _, err := a.c.ownKey("fleet")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := side.SignWithFlags(own, []byte("x"), 0); err != errAdminConn {
		t.Errorf("root asked for a signature: %v", err)
	}
	if a.connFor(personUID+1, os.Getpid(), peerToken{}) != nil {
		t.Error("another account got in")
	}
}

func TestAStoredAccessKeyIsForgottenOrReplacedOnlyForAnAdministrator(t *testing.T) {
	a, _, sts := cloudAgent(t)
	asService(a)
	a.c.markKeyNew("fleet")
	addAccessKey(t, a, sts, "")
	before, err := os.ReadFile(a.c.keyPath("fleet", "sealed"))
	if err != nil {
		t.Fatal(err)
	}
	if rep := callAs(t, a, personUID, &AgentRequest{Op: "cloud.remove", Key: "fleet"}); !rep.NeedsAdmin {
		t.Errorf("cloud.remove: %+v", rep)
	}
	// A key that keeps something is not new, confirmed or not.
	if rep := callAs(t, a, personUID, &AgentRequest{Op: "key.delete", Key: "fleet"}); !rep.NeedsAdmin {
		t.Errorf("key.delete: %+v", rep)
	}
	sts.mu.Lock()
	old := sts.key
	sts.key = awsKey{ID: "AKIAEXAMPLEEXAMPLE11", Secret: "another"}
	sts.mu.Unlock()
	other := &AgentRequest{Op: "cloud.add", Key: "fleet", AccessKey: "AKIAEXAMPLEEXAMPLE11", Secret: []byte("another"), Region: "eu-central-1"}
	if rep := callAs(t, a, personUID, other); !rep.NeedsAdmin {
		t.Errorf("another access key over it: %+v", rep)
	}
	if after, _ := os.ReadFile(a.c.keyPath("fleet", "sealed")); string(after) != string(before) {
		t.Fatal("what was kept has changed")
	}
	// The same access key again, with a role, loses nothing.
	sts.mu.Lock()
	sts.key = old
	sts.mu.Unlock()
	addAccessKey(t, a, sts, "arn:aws:iam::"+testAccount+":role/admin")

	if rep := callAs(t, a, 0, &AgentRequest{Op: "cloud.remove", Key: "fleet"}); rep.Status != "removed" {
		t.Errorf("an administrator could not have it forgotten: %+v", rep)
	}
	sts.mu.Lock()
	sts.key = awsKey{ID: "AKIAEXAMPLEEXAMPLE11", Secret: "another"}
	sts.mu.Unlock()
	if rep := callAs(t, a, personUID, other); rep.Status != "stored" {
		t.Errorf("another access key after that: %+v", rep)
	}
}

// With SK_SOFT_CHIP set, this test binary stands in for the chip's helper: keys that are only
// numbers, under a password as the chip has them.
func init() {
	if os.Getenv("SK_SOFT_CHIP") == "" {
		return
	}
	var in struct {
		Op       string `json:"op"`
		Password []byte `json:"password"`
		Blob     []byte `json:"blob"`
		Data     []byte `json:"data"`
	}
	_ = json.NewDecoder(os.Stdin).Decode(&in)
	out := map[string]any{"ok": true}
	switch in.Op {
	case "create", "create-box":
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		d, _ := k.Bytes()
		pub, _ := k.PublicKey.Bytes()
		out["blob"], out["public"] = append(d, in.Password...), pub
	case "sign":
		k, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), in.Blob[:32])
		if err != nil || !bytes.Equal(in.Blob[32:], in.Password) {
			out = map[string]any{"error": "wrong unlock secret"}
			break
		}
		sum := sha256.Sum256(in.Data)
		r, s, _ := ecdsa.Sign(rand.Reader, k, sum[:])
		sig := make([]byte, 64)
		r.FillBytes(sig[:32])
		s.FillBytes(sig[32:])
		out["signature"] = sig
	}
	_ = json.NewEncoder(os.Stdout).Encode(out)
	os.Exit(0)
}

func TestAReplacedKeyIsNewUntilItIsUnlockedWhateverTheBrokerSays(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	a, b, _ := testAgent(t)
	asService(a)
	t.Setenv("SECONDKEY_ENCLAVE_HELPER", self)
	t.Setenv("SK_SOFT_CHIP", "1")
	signerBox, _ := sealbox.NewKey()
	says := func(status string) {
		brokerCalls(b, status)
		b.mu.Lock()
		b.keys.Box = base64.StdEncoding.EncodeToString(signerBox.PublicKey().Bytes())
		b.mu.Unlock()
	}
	says("unconfirmed")
	rep := callAs(t, a, 0, &AgentRequest{Op: "key.rotate", Key: "fleet"})
	if rep.Error != "" || rep.Fingerprint == "" {
		t.Fatalf("an administrator could not replace it: %+v", rep)
	}
	if !a.c.keyIsNew("fleet") {
		t.Fatal("the new key counts as confirmed")
	}

	// It is unlocked on an approval of a passkey on this Mac's list.
	var made wire.KeyCreate
	_ = json.Unmarshal(b.waitFor(t, "POST /v1/keys"), &made)
	sealed, _ := base64.StdEncoding.DecodeString(made.Sealed)
	half, err := sealbox.Open(signerBox, wire.EnrolInfo("mac", "fleet"), sealed)
	if err != nil {
		t.Fatal(err)
	}
	phone := softkey.New(testRP)
	if err := SaveTrust(a.c.Home, trustFor(phone)); err != nil {
		t.Fatal(err)
	}
	priv, _ := sealbox.NewKey()
	p := &pendingUnlock{id: "0123456789ab", key: "fleet", priv: priv, done: make(chan struct{}), asked: Asked{
		Agent: "mac", Key: "fleet", Recipient: priv.PublicKey().Bytes(), Request: "0123456789ab",
		Servers: []string{"web1"}, User: "root", Granted: time.Hour, Created: time.Now(),
	}}
	facts := &wire.RequestFacts{
		ID: p.id, Agent: "mac", Hosts: []string{"web1"}, User: "root", Mode: "key", Duration: time.Hour,
		Created: p.asked.Created, Key: "fleet", Fingerprint: rep.Fingerprint, Recipient: p.asked.Recipient,
	}
	box, err := sealbox.Seal(priv.PublicKey().Bytes(), wire.UnlockInfo(p.asked.Recipient, "fleet"), half)
	if err != nil {
		t.Fatal(err)
	}
	blob, _ := os.ReadFile(a.c.keyPath("fleet", "blob"))
	if err := a.accept(&wire.RequestView{ID: p.id, Status: "approved", Grant: &wire.GrantView{
		ID: p.id, Key: "fleet", Left: 3600, Approver: "ivan", Sealed: base64.StdEncoding.EncodeToString(box),
		Proof: signed(phone, wire.ApproveIntent("approve", p.id, wire.RequestHash(facts), time.Hour, nil)),
	}}, p, blob); err != nil {
		t.Fatal(err)
	}
	if rep := callAs(t, a, personUID, &AgentRequest{Op: "key.delete", Key: "fleet"}); !rep.NeedsAdmin || !hasKey(a) {
		t.Errorf("a key that was unlocked was deleted because the broker calls it unconfirmed: %+v", rep)
	}
}
