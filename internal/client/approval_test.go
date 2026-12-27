package client

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/secondkey-sh/secondkey/internal/passkey"
	"github.com/secondkey-sh/secondkey/internal/passkey/softkey"
	"github.com/secondkey-sh/secondkey/internal/sealbox"
	"github.com/secondkey-sh/secondkey/internal/wire"
)

var testRP = passkey.RP{ID: "approve.example.com", Origin: "https://approve.example.com"}

func trustFor(keys ...*softkey.Key) *wire.TrustList {
	list := &wire.TrustList{RPID: testRP.ID, Origin: testRP.Origin}
	for _, k := range keys {
		der, _ := x509.MarshalPKIXPublicKey(&k.Priv.PublicKey)
		list.Passkeys = append(list.Passkeys, wire.TrustedPasskey{Approver: "ivan", Credential: k.ID, PublicKey: der, Code: k.Code()})
	}
	return list
}

// signed is a proof as the signer hands it over: the passkey signs the hash of a fresh nonce
// and the intent.
func signed(k *softkey.Key, intent string) *wire.Proof {
	nonce := randomBytes(32)
	return &wire.Proof{Intent: intent, Nonce: nonce, Assertion: *k.Assert(wire.Challenge(nonce, intent))}
}

// unlock is one unlock as both ends see it: the phone's passkey, the Mac's list, and what the
// agent asked for and was told when it made its request.
type unlock struct {
	phone *softkey.Key
	list  *wire.TrustList
	asked Asked
	now   time.Time
}

func newUnlock() *unlock {
	phone := softkey.New(testRP)
	now := time.Unix(1790000000, 0)
	return &unlock{phone: phone, list: trustFor(phone), now: now, asked: Asked{
		Agent: "mac", Key: "fleet", Fingerprint: "SHA256:" + base64.RawStdEncoding.EncodeToString(randomBytes(32)),
		Recipient: randomBytes(32),
		Request:   "0123456789ab", Reason: "restart nginx", Duration: 30 * time.Minute,
		Servers: []string{"web1", "web2"}, User: "deploy,root", Granted: 30 * time.Minute,
		Created: now.Add(-time.Minute + 5),
	}}
}

// facts is the request as the signer recorded it, which is what the approver's page showed.
func (u *unlock) facts() *wire.RequestFacts {
	return &wire.RequestFacts{
		ID: u.asked.Request, Agent: u.asked.Agent, Hosts: u.asked.Servers, User: u.asked.User, Mode: "key",
		Duration: u.asked.Granted, Reason: u.asked.Reason, Created: u.asked.Created,
		Key: u.asked.Key, Fingerprint: u.asked.Fingerprint, Recipient: u.asked.Recipient,
	}
}

func (u *unlock) approval(f *wire.RequestFacts, dur time.Duration, only ...string) *wire.Proof {
	return signed(u.phone, wire.ApproveIntent("approve", f.ID, wire.RequestHash(f), dur, only))
}

// opened is an unlock the approver starts from the phone, as the signer writes it.
func (u *unlock) opened() *wire.OpenKey {
	return &wire.OpenKey{
		Agent: u.asked.Agent, Key: u.asked.Key, Fingerprint: u.asked.Fingerprint, User: "deploy,root",
		Hosts: []string{"web1", "web2"}, Duration: time.Hour, Issued: u.now.Add(-10 * time.Minute), All: true, Note: "evening work",
	}
}

func (u *unlock) check(proof *wire.Proof) (*Approved, error) {
	return CheckApproval(u.list, proof, u.now, &u.asked)
}

func wantRefused(t *testing.T, what string, err error, code string) {
	t.Helper()
	var r *Refusal
	switch {
	case err == nil:
		t.Errorf("%s: unlocked", what)
	case !errors.As(err, &r):
		t.Errorf("%s: refused with no reason for the broker: %v", what, err)
	case r.Code != code:
		t.Errorf("%s: refused as %q (%s), want %q", what, r.Code, r.Why, code)
	}
}

func TestARealApprovalUnlocks(t *testing.T) {
	u := newUnlock()
	ok, err := u.check(u.approval(u.facts(), 10*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if ok.Approver != "ivan" || ok.Code != u.phone.Code() || ok.Opened {
		t.Errorf("approved by %s with %s, opened %v", ok.Approver, ok.Code, ok.Opened)
	}
	if ok.Users.String() != "deploy,root" {
		t.Errorf("users %v", ok.Users)
	}
	if ok.For != 10*time.Minute {
		t.Errorf("for %s: the time is the one the approver signed, which may be shorter than asked", ok.For)
	}
	if ok.Only != nil {
		t.Errorf("only %v: nobody narrowed this unlock", ok.Only)
	}
}

func TestWithNoListOfPasskeysNothingUnlocks(t *testing.T) {
	u := newUnlock()
	proof := u.approval(u.facts(), 10*time.Minute)
	for what, list := range map[string]*wire.TrustList{
		"no file":       nil,
		"an empty list": {RPID: testRP.ID, Origin: testRP.Origin},
		"no site":       {Passkeys: u.list.Passkeys},
	} {
		_, err := CheckApproval(list, proof, u.now, &u.asked)
		wantRefused(t, what, err, wire.RefusedNoList)
	}
}

func TestAnApprovalWithoutASignatureIsRefused(t *testing.T) {
	u := newUnlock()
	_, err := u.check(nil)
	wantRefused(t, "no proof", err, wire.RefusedNoProof)
	proof := u.approval(u.facts(), 10*time.Minute)
	proof.Assertion.Signature = nil
	_, err = u.check(proof)
	wantRefused(t, "a proof with no signature", err, wire.RefusedNoProof)
}

func TestAPasskeyThatIsNotOnTheMacsListIsRefused(t *testing.T) {
	u := newUnlock()
	// The signer accepts this passkey: it is the signer's word against the Mac's list.
	stranger := softkey.New(testRP)
	f := u.facts()
	_, err := u.check(signed(stranger, wire.ApproveIntent("approve", f.ID, wire.RequestHash(f), 10*time.Minute, nil)))
	wantRefused(t, "another passkey", err, wire.RefusedUnknown)
}

func TestASignatureForOtherTextIsRefused(t *testing.T) {
	u := newUnlock()
	f := u.facts()

	// A real signature, moved under a text that asks for more.
	proof := u.approval(f, 10*time.Minute)
	proof.Intent = wire.ApproveIntent("approve", f.ID, wire.RequestHash(f), 30*time.Minute, nil)
	_, err := u.check(proof)
	wantRefused(t, "the text changed after signing", err, wire.RefusedSignature)

	proof = u.approval(f, 10*time.Minute)
	proof.Nonce = randomBytes(32)
	_, err = u.check(proof)
	wantRefused(t, "another nonce", err, wire.RefusedSignature)

	// The same passkey, used on another site.
	elsewhere := *u.phone
	elsewhere.RP = passkey.RP{ID: testRP.ID, Origin: "https://evil.example.com"}
	_, err = u.check(signed(&elsewhere, proof.Intent))
	wantRefused(t, "signed on another page", err, wire.RefusedSignature)

	// A passkey on the list, with a signature made by another key.
	forger := softkey.New(testRP)
	forger.ID = u.phone.ID
	_, err = u.check(signed(forger, proof.Intent))
	wantRefused(t, "a made-up signature", err, wire.RefusedSignature)

	// A signature without the user being verified.
	lazy := *u.phone
	lazy.SkipUserVerification = true
	_, err = u.check(signed(&lazy, proof.Intent))
	wantRefused(t, "no fingerprint or PIN", err, wire.RefusedSignature)

	// Text that is not an unlock at all.
	_, err = u.check(signed(u.phone, "secondkey-intent-v1\nrevoke\n0123456789ab"))
	wantRefused(t, "a revocation", err, wire.RefusedOther)
}

func TestAnApprovalOfAnotherRequestIsRefused(t *testing.T) {
	for what, change := range map[string]func(*wire.RequestFacts){
		"another request's one-time key": func(f *wire.RequestFacts) { f.Recipient = randomBytes(32) },
		"a different reason":             func(f *wire.RequestFacts) { f.Reason = "drop the database" },
		"another request":                func(f *wire.RequestFacts) { f.ID = "ba9876543210" },
		"another agent":                  func(f *wire.RequestFacts) { f.Agent = "other-mac" },
		"another key":                    func(f *wire.RequestFacts) { f.Key = "other" },
		"another key under this name":    func(f *wire.RequestFacts) { f.Fingerprint = "SHA256:abc" },
		"other users":                    func(f *wire.RequestFacts) { f.User = "root" },
		"other servers":                  func(f *wire.RequestFacts) { f.Hosts = []string{"web1", "web2", "db1"} },
		"another moment":                 func(f *wire.RequestFacts) { f.Created = f.Created.Add(time.Nanosecond) },
		"a certificate request":          func(f *wire.RequestFacts) { f.Mode = "session" },
	} {
		u := newUnlock()
		f := u.facts()
		change(f)
		_, err := u.check(u.approval(f, 10*time.Minute))
		wantRefused(t, what, err, wire.RefusedOther)
	}
}

func TestAnApprovalForLongerThanAskedIsRefused(t *testing.T) {
	u := newUnlock()
	_, err := u.check(u.approval(u.facts(), 31*time.Minute))
	wantRefused(t, "longer than the request", err, wire.RefusedMore)

	// The agent asked for ten minutes; the broker recorded thirty and had that approved.
	u = newUnlock()
	u.asked.Duration = 10 * time.Minute
	_, err = u.check(u.approval(u.facts(), 30*time.Minute))
	wantRefused(t, "longer than the agent asked", err, wire.RefusedMore)

	// The agent left the time to the broker: the request's own time is the limit.
	u = newUnlock()
	u.asked.Duration = 0
	if ok, err := u.check(u.approval(u.facts(), 30*time.Minute)); err != nil || ok.For != 30*time.Minute {
		t.Errorf("the request's own time: %v", err)
	}
}

func TestAnApprovalForAServerThatWasNotAskedForIsRefused(t *testing.T) {
	u := newUnlock()
	_, err := u.check(u.approval(u.facts(), 10*time.Minute, "web1", "db1"))
	wantRefused(t, "only a server outside the request", err, wire.RefusedMore)

	// The agent named one server; the broker recorded two and had them approved.
	u = newUnlock()
	u.asked.Hosts = []string{"web1"}
	_, err = u.check(u.approval(u.facts(), 10*time.Minute))
	wantRefused(t, "more servers than the agent named", err, wire.RefusedMore)

	u = newUnlock()
	u.asked.Hosts = []string{"web1", "db1"}
	_, err = u.check(u.approval(u.facts(), 10*time.Minute))
	wantRefused(t, "other servers than the agent named", err, wire.RefusedMore)
}

func TestADenialUnlocksNothing(t *testing.T) {
	u := newUnlock()
	f := u.facts()
	_, err := u.check(signed(u.phone, wire.ApproveIntent("deny", f.ID, wire.RequestHash(f), 30*time.Minute, nil)))
	wantRefused(t, "a denial", err, wire.RefusedOther)
}

func TestOnlyTheseServersComesFromTheSignedText(t *testing.T) {
	// The approver allowed one of the two.
	u := newUnlock()
	ok, err := u.check(u.approval(u.facts(), 10*time.Minute, "web2"))
	if err != nil || !reflect.DeepEqual(ok.Only, []string{"web2"}) {
		t.Errorf("narrowed by the approver: only %v, %v", ok, err)
	}

	// The agent named some of the key's servers, the names in any order, and got them.
	u = newUnlock()
	u.asked.Hosts = []string{"web2,web1"}
	ok, err = u.check(u.approval(u.facts(), 10*time.Minute))
	if err != nil || !reflect.DeepEqual(ok.Only, []string{"web1", "web2"}) {
		t.Errorf("named by the agent: only %v, %v", ok, err)
	}

	// The agent named them by a label. Only the broker knows what a label stands for, so the
	// unlock is for the servers the approver saw and signed.
	u = newUnlock()
	u.asked.Hosts = []string{"label:web"}
	ok, err = u.check(u.approval(u.facts(), 10*time.Minute))
	if err != nil || !reflect.DeepEqual(ok.Only, []string{"web1", "web2"}) {
		t.Errorf("named by a label: only %v, %v", ok, err)
	}
	u.asked.Hosts = []string{"label:web", "db1"}
	_, err = u.check(u.approval(u.facts(), 10*time.Minute))
	wantRefused(t, "a named server missing beside a label", err, wire.RefusedMore)

	// Nobody narrowed it: every server of the key.
	u = newUnlock()
	if ok, err = u.check(u.approval(u.facts(), 10*time.Minute)); err != nil || ok.Only != nil {
		t.Errorf("not narrowed: only %v, %v", ok, err)
	}
}

func TestAnUnlockStartedFromThePhoneUnlocks(t *testing.T) {
	u := newUnlock()
	u.asked.Request = "" // the agent looks at it before asking for anything
	u.asked.Duration, u.asked.Hosts = 0, nil
	ok, err := u.check(signed(u.phone, wire.OpenKeyIntent(u.opened())))
	if err != nil {
		t.Fatal(err)
	}
	if !ok.Opened || ok.Only != nil || ok.Users.String() != "deploy,root" {
		t.Errorf("opened %v, only %v, users %v", ok.Opened, ok.Only, ok.Users)
	}
	if ok.For != 50*time.Minute {
		t.Errorf("for %s: an hour signed ten minutes ago leaves fifty minutes", ok.For)
	}

	// For some of the key's servers: the signed text says which.
	o := u.opened()
	o.All, o.Hosts = false, []string{"web2"}
	if ok, err = u.check(signed(u.phone, wire.OpenKeyIntent(o))); err != nil || !reflect.DeepEqual(ok.Only, []string{"web2"}) {
		t.Errorf("opened for one server: only %v, %v", ok, err)
	}
}

func TestAnOpenedUnlockIsRefusedAtAnotherTimeThanItsOwn(t *testing.T) {
	u := newUnlock()
	u.asked.Request, u.asked.Duration = "", 0
	o := u.opened()
	o.Issued = u.now.Add(-time.Hour)
	_, err := u.check(signed(u.phone, wire.OpenKeyIntent(o)))
	wantRefused(t, "an hour's unlock, an hour old", err, wire.RefusedStale)

	o.Issued = u.now.Add(-24 * time.Hour)
	_, err = u.check(signed(u.phone, wire.OpenKeyIntent(o)))
	wantRefused(t, "yesterday's unlock", err, wire.RefusedStale)

	o.Issued = u.now.Add(3 * time.Minute)
	_, err = u.check(signed(u.phone, wire.OpenKeyIntent(o)))
	wantRefused(t, "an unlock from the future", err, wire.RefusedStale)

	// The signer's clock a minute ahead of the Mac's is no reason to refuse, and gives no
	// more time than was signed.
	o.Issued = u.now.Add(time.Minute)
	if ok, err := u.check(signed(u.phone, wire.OpenKeyIntent(o))); err != nil || ok.For != time.Hour {
		t.Errorf("a signer one minute ahead: %v, %v", ok, err)
	}
}

func TestAnOpenedUnlockForAnotherAgentKeyOrFingerprintIsRefused(t *testing.T) {
	for what, change := range map[string]func(*wire.OpenKey){
		"another agent":               func(o *wire.OpenKey) { o.Agent = "other-mac" },
		"another key":                 func(o *wire.OpenKey) { o.Key = "other" },
		"another key under this name": func(o *wire.OpenKey) { o.Fingerprint = "SHA256:abc" },
	} {
		u := newUnlock()
		o := u.opened()
		change(o)
		_, err := u.check(signed(u.phone, wire.OpenKeyIntent(o)))
		wantRefused(t, what, err, wire.RefusedOther)
	}
}

func TestAPasswordLockedInTheBrowserForAnotherRecipientIsRefused(t *testing.T) {
	b64 := base64.StdEncoding.EncodeToString
	u := newUnlock()
	mine := &wire.UIUnlock{Key: u.asked.Key, Recipient: b64(u.asked.Recipient)}
	theirs := &wire.UIUnlock{Key: u.asked.Key, Recipient: b64(randomBytes(32))}
	otherKey := &wire.UIUnlock{Key: "other", Recipient: b64(u.asked.Recipient)}

	if _, err := u.check(signed(u.phone, wire.OpenKeyIntent(u.opened())+wire.UnlockSuffix(mine))); err != nil {
		t.Errorf("locked to this agent's one-time key: %v", err)
	}
	_, err := u.check(signed(u.phone, wire.OpenKeyIntent(u.opened())+wire.UnlockSuffix(theirs)))
	wantRefused(t, "an opened unlock locked to another one-time key", err, wire.RefusedRecipient)
	_, err = u.check(signed(u.phone, wire.OpenKeyIntent(u.opened())+wire.UnlockSuffix(otherKey)))
	wantRefused(t, "an opened unlock locked for another key", err, wire.RefusedRecipient)

	f := u.facts()
	approve := wire.ApproveIntent("approve", f.ID, wire.RequestHash(f), 10*time.Minute, nil)
	if _, err := u.check(signed(u.phone, approve+wire.UnlockSuffix(mine))); err != nil {
		t.Errorf("an approval locked to this agent's one-time key: %v", err)
	}
	_, err = u.check(signed(u.phone, approve+wire.UnlockSuffix(theirs)))
	wantRefused(t, "an approval locked to another one-time key", err, wire.RefusedRecipient)
}

func TestARequestUnderAnOpenedUnlockKeepsToWhatTheAgentAsked(t *testing.T) {
	// The agent asked for one server, for five minutes, and was answered at once under an
	// unlock the approver had started for all of the key's servers, for an hour.
	u := newUnlock()
	u.asked.Hosts, u.asked.Servers, u.asked.Duration = []string{"web1"}, []string{"web1"}, 5*time.Minute
	ok, err := u.check(signed(u.phone, wire.OpenKeyIntent(u.opened())))
	if err != nil || !reflect.DeepEqual(ok.Only, []string{"web1"}) || ok.For != 5*time.Minute {
		t.Errorf("under an unlock for all servers: %+v, %v", ok, err)
	}

	// The approver started it for web2 only: it does not cover web1.
	o := u.opened()
	o.All, o.Hosts = false, []string{"web2"}
	_, err = u.check(signed(u.phone, wire.OpenKeyIntent(o)))
	wantRefused(t, "a server the approver did not open", err, wire.RefusedMore)

	// The agent named no server: it gets the ones the approver opened.
	u.asked.Hosts, u.asked.Servers = nil, []string{"web2"}
	if ok, err = u.check(signed(u.phone, wire.OpenKeyIntent(o))); err != nil || !reflect.DeepEqual(ok.Only, []string{"web2"}) {
		t.Errorf("no server named: %+v, %v", ok, err)
	}
}

// login is the text ssh asks an agent to sign for a public-key login.
func login(user string) []byte {
	return ssh.Marshal(struct {
		Session []byte
		Type    byte
		User    string
		Service string
		Method  string
		HasSig  bool
		Algo    string
		Key     []byte
	}{randomBytes(32), 50, user, "ssh-connection", "publickey", true, "ecdsa-sha2-nistp256", randomBytes(64)})
}

func TestALoginAsAUserTheApprovalDidNotNameIsRefused(t *testing.T) {
	users := &wire.KeyUsers{All: []string{"deploy"}}
	if user, err := loginFor(users, "", login("deploy")); err != nil || user != "deploy" {
		t.Errorf("a login as a named user was refused: %v", err)
	}
	if _, err := loginFor(users, "", login("root")); err == nil {
		t.Error("signed a login as root under an approval for deploy")
	}
	if _, err := loginFor(users, "", login("")); err == nil {
		t.Error("signed a login with no user")
	}
	// The key signs logins and nothing else: not a file, not a git commit, not a certificate.
	for what, data := range map[string][]byte{
		"plain text":  []byte("pay the bearer"),
		"nothing":     nil,
		"an ssh sig":  append([]byte("SSHSIG"), ssh.Marshal(struct{ Namespace, Reserved, Hash string }{"file", "", "sha512"})...),
		"other bytes": ssh.Marshal(struct{ A, B, C string }{"deploy", "deploy", "deploy"}),
	} {
		if _, err := loginFor(users, "", data); err == nil {
			t.Errorf("signed %s", what)
		}
	}
	// An unlock that names no user signs for nobody.
	if _, err := loginFor(nil, "", login("deploy")); err == nil {
		t.Error("signed a login under an unlock that names no user")
	}
}

func TestAFailedMemoryLockRefusesTheUnlock(t *testing.T) {
	old := lockMemory
	defer func() { lockMemory = old }()

	secret := randomBytes(32)
	if err := pinSecret(secret); err != nil {
		t.Fatalf("this machine cannot lock memory: %v", err)
	}
	if allZero(secret) {
		t.Fatal("a kept password was wiped")
	}
	lockMemory = func([]byte) error { return errors.New("cannot allocate memory") }
	if err := pinSecret(secret); err == nil {
		t.Fatal("held a password that may be written to the swap file")
	}
	if !allZero(secret) {
		t.Error("the password was left in memory after the unlock was refused")
	}
}

func allZero(b []byte) bool {
	for _, x := range b {
		if x != 0 {
			return false
		}
	}
	return true
}

func TestTheListOfPasskeysIsReadBackAsItWasWritten(t *testing.T) {
	home := t.TempDir()
	if list, err := LoadTrust(home); list != nil || err != nil {
		t.Fatalf("no file is no list, not an error: %v %v", list, err)
	}
	phone, laptop := softkey.New(testRP), softkey.New(testRP)
	want := trustFor(phone, laptop)
	if err := SaveTrust(home, want); err != nil {
		t.Fatal(err)
	}
	got, err := LoadTrust(home)
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("read back %+v, %v", got, err)
	}
	if st, err := os.Stat(TrustPath(home)); err != nil || st.Mode().Perm() != 0o600 {
		t.Errorf("the list is readable by others: %v", st.Mode())
	}

	// The code shown is always the code of the key in the file.
	want.Passkeys[0].Code = laptop.Code()
	if err := SaveTrust(home, want); err != nil {
		t.Fatal(err)
	}
	if got, _ = LoadTrust(home); got.Passkeys[0].Code != phone.Code() {
		t.Error("the file showed one passkey's code beside another passkey's key")
	}

	if err := os.WriteFile(TrustPath(home), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if list, err := LoadTrust(home); list != nil || err == nil {
		t.Error("a broken file read as a list")
	}
}

// ---- the agent against a broker that lies ----

// fakeBroker answers the local agent's calls and remembers what it was asked.
type fakeBroker struct {
	mu     sync.Mutex
	calls  []string
	bodies map[string][]byte
	grants wire.GrantList
	keys   wire.KeyList
	seen   chan string
	// answers: what to send for other calls, by "METHOD /path"; {} where none is set.
	answers map[string]any
}

func (b *fakeBroker) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	call := r.Method + " " + r.URL.Path
	b.mu.Lock()
	b.calls = append(b.calls, call)
	b.bodies[call] = body
	grants, keys := b.grants, b.keys
	answer, answered := b.answers[call]
	b.mu.Unlock()
	defer func() {
		select {
		case b.seen <- call:
		default:
		}
	}()
	switch {
	case answered:
		if no, ok := answer.(*APIError); ok { // a refusal
			w.WriteHeader(no.Status)
			_ = json.NewEncoder(w).Encode(wire.ErrorBody{Error: no.Msg})
			return
		}
		_ = json.NewEncoder(w).Encode(answer)
		return
	}
	switch call {
	case "GET /v1/grants":
		_ = json.NewEncoder(w).Encode(grants)
	case "GET /v1/keys":
		_ = json.NewEncoder(w).Encode(keys)
	case "POST /v1/requests":
		w.WriteHeader(403)
		_ = json.NewEncoder(w).Encode(wire.ErrorBody{Error: "the test broker grants nothing"})
	default:
		_, _ = w.Write([]byte("{}"))
	}
}

func (b *fakeBroker) asked(call string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, c := range b.calls {
		if c == call {
			return true
		}
	}
	return false
}

// waitFor waits for the agent to make a call, which it may do in the background.
func (b *fakeBroker) waitFor(t *testing.T, call string) []byte {
	t.Helper()
	deadline := time.After(5 * time.Second)
	for !b.asked(call) {
		select {
		case <-b.seen:
		case <-deadline:
			t.Fatalf("the agent never made the call %s", call)
		}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.bodies[call]
}

// testAgent is a local agent with one key, "fleet", whose wrapped key is not a real one: these
// tests stop before the chip is asked.
func testAgent(t *testing.T) (*KeyAgent, *fakeBroker, string) {
	t.Helper()
	b := &fakeBroker{bodies: map[string][]byte{}, seen: make(chan string, 64), answers: map[string]any{}}
	srv := httptest.NewServer(b)
	t.Cleanup(srv.Close)
	home := t.TempDir()
	_, enrol, _ := ed25519.GenerateKey(rand.Reader)
	signer, err := ssh.NewSignerFromKey(enrol)
	if err != nil {
		t.Fatal(err)
	}
	chip, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	pub, err := ssh.NewPublicKey(&chip.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(home, "keys"), 0o700); err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string][]byte{"fleet.blob": []byte("wrapped"), "fleet.pub": ssh.MarshalAuthorizedKey(pub)} {
		if err := os.WriteFile(filepath.Join(home, "keys", name), content, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	next, _ := sealbox.NewKey()
	a := &KeyAgent{
		c:    &Client{Home: home, Cfg: Config{Broker: srv.URL, Agent: "mac"}, signer: signer, http: srv.Client()},
		held: map[string]*heldKey{}, pend: map[string]*pendingUnlock{}, declined: map[string]bool{},
		hostKeys: map[string]string{}, standing: map[string]*ecdh.PrivateKey{"fleet": next}, lastOK: contNow(),
	}
	return a, b, ssh.FingerprintSHA256(pub)
}

func TestTheAgentRefusesBeforeItOpensAnythingAndTellsTheBrokerWhy(t *testing.T) {
	a, b, fp := testAgent(t)
	phone := softkey.New(testRP)
	priv, _ := sealbox.NewKey()
	p := &pendingUnlock{id: "0123456789ab", key: "fleet", priv: priv, done: make(chan struct{}), asked: Asked{
		Agent: "mac", Key: "fleet", Recipient: priv.PublicKey().Bytes(), Request: "0123456789ab",
		Servers: []string{"web1"}, User: "root", Granted: time.Hour, Created: time.Now(),
	}}
	f := &wire.RequestFacts{
		ID: p.id, Agent: "mac", Hosts: []string{"web1"}, User: "root", Mode: "key", Duration: time.Hour,
		Created: p.asked.Created, Key: "fleet", Fingerprint: fp, Recipient: p.asked.Recipient,
	}
	proof := signed(phone, wire.ApproveIntent("approve", f.ID, wire.RequestHash(f), time.Hour, nil))
	// A box that would not open: if the agent got as far as opening it, the error would say so.
	view := &wire.RequestView{ID: p.id, Status: "approved", Grant: &wire.GrantView{
		ID: p.id, Key: "fleet", Left: 3600, Approver: "ivan", Sealed: base64.StdEncoding.EncodeToString(randomBytes(80)), Proof: proof,
	}}

	// The broker says "approved by ivan". The Mac has no list yet.
	err := a.accept(view, p, []byte("wrapped"))
	if err == nil || !strings.Contains(err.Error(), "secondkey trust add") {
		t.Fatalf("with no list the person is not told what to run: %v", err)
	}
	var told wire.KeyRefused
	_ = json.Unmarshal(b.waitFor(t, "POST /v1/keys/fleet/refused"), &told)
	if told.Grant != p.id || told.Reason != wire.RefusedNoList {
		t.Errorf("told the broker %+v", told)
	}

	// The Mac accepts another passkey, not the one that signed.
	if err := SaveTrust(a.c.Home, trustFor(softkey.New(testRP))); err != nil {
		t.Fatal(err)
	}
	err = a.accept(view, p, []byte("wrapped"))
	if err == nil || !strings.Contains(err.Error(), "does not accept") || !strings.Contains(err.Error(), "secondkey trust add") {
		t.Fatalf("an unknown passkey: %v", err)
	}

	// The Mac accepts the passkey. Now, and only now, the box is opened.
	if err := SaveTrust(a.c.Home, trustFor(phone)); err != nil {
		t.Fatal(err)
	}
	err = a.accept(view, p, []byte("wrapped"))
	if err == nil || !strings.Contains(err.Error(), "was not made for this request") {
		t.Fatalf("after a good approval the box should have been tried: %v", err)
	}
	if len(a.held) != 0 {
		t.Error("a key is held")
	}
}

// openedGrant is an unlock the approver started, as GET /v1/grants lists it.
func openedGrant(id string, proof *wire.Proof) wire.GrantList {
	return wire.GrantList{Grants: []wire.GrantView{{ID: id, Agent: "mac", Mode: "key", Key: "fleet", Open: true, Approver: "ivan", Left: 3600, Proof: proof}}}
}

func openIntent(fp string, issued time.Time) string {
	return wire.OpenKeyIntent(&wire.OpenKey{
		Agent: "mac", Key: "fleet", Fingerprint: fp, User: "root", Hosts: []string{"web1"},
		Duration: time.Hour, Issued: issued, All: true,
	})
}

func TestNoPasswordIsAskedForUnderAnOpenedUnlockTheMacDoesNotAccept(t *testing.T) {
	a, b, fp := testAgent(t)
	phone, stranger := softkey.New(testRP), softkey.New(testRP)
	if err := SaveTrust(a.c.Home, trustFor(phone)); err != nil {
		t.Fatal(err)
	}

	// A real one first: the agent asks for the key under it.
	b.grants = openedGrant("aaaaaaaaaaaa", signed(phone, openIntent(fp, time.Now())))
	a.sync()
	if !b.asked("POST /v1/requests") {
		t.Fatal("a real opened unlock was not picked up, so this test would prove nothing")
	}

	for what, forge := range map[string]func(fp string) *wire.Proof{
		"signed by a passkey the Mac does not accept": func(fp string) *wire.Proof { return signed(stranger, openIntent(fp, time.Now())) },
		"with no signature":                           func(string) *wire.Proof { return nil },
		"for another key under this name":             func(string) *wire.Proof { return signed(phone, openIntent("SHA256:abc", time.Now())) },
		"from last week": func(fp string) *wire.Proof {
			return signed(phone, openIntent(fp, time.Now().Add(-7*24*time.Hour)))
		},
	} {
		a, b, fp := testAgent(t)
		if err := SaveTrust(a.c.Home, trustFor(phone)); err != nil {
			t.Fatal(err)
		}
		b.grants = openedGrant("bbbbbbbbbbbb", forge(fp))
		a.sync()
		b.waitFor(t, "POST /v1/keys/fleet/refused")
		// Seen again, it is neither asked for nor reported again.
		a.sync()
		a.sync()
		if b.asked("POST /v1/requests") {
			t.Errorf("an opened unlock %s: the agent asked for the key's password", what)
		}
		b.mu.Lock()
		n := 0
		for _, c := range b.calls {
			if c == "POST /v1/keys/fleet/refused" {
				n++
			}
		}
		b.mu.Unlock()
		if n != 1 {
			t.Errorf("an opened unlock %s: reported %d times, want once", what, n)
		}
	}
}

func TestAnUnlockLockedByHandIsNotPickedUpAgainUnderANewId(t *testing.T) {
	a, b, fp := testAgent(t)
	phone := softkey.New(testRP)
	if err := SaveTrust(a.c.Home, trustFor(phone)); err != nil {
		t.Fatal(err)
	}
	proof := signed(phone, openIntent(fp, time.Now()))
	// The person ran `secondkey lock` on a key held under this approval.
	ok, err := CheckApproval(trustFor(phone), proof, time.Now(), &Asked{Agent: "mac", Key: "fleet", Fingerprint: fp})
	if err != nil {
		t.Fatal(err)
	}
	a.declined[ok.Mark] = true

	// The broker lists the same approval as a new grant, and with the signature written
	// another way: for a signature (r, s) of this kind, (r, n-s) checks as well.
	again := *proof
	var sig struct{ R, S *big.Int }
	if _, err := asn1.Unmarshal(proof.Assertion.Signature, &sig); err != nil {
		t.Fatal(err)
	}
	sig.S.Sub(elliptic.P256().Params().N, sig.S)
	again.Assertion.Signature, _ = asn1.Marshal(sig)
	if _, err := CheckApproval(trustFor(phone), &again, time.Now(), &Asked{Agent: "mac", Key: "fleet", Fingerprint: fp}); err != nil {
		t.Fatalf("the rewritten signature does not check, so this test would prove nothing: %v", err)
	}
	b.grants = openedGrant("cccccccccccc", &again)
	a.sync()
	a.sync()
	if b.asked("POST /v1/requests") {
		t.Error("the agent picked the unlock up again")
	}
	if b.asked("POST /v1/keys/fleet/refused") {
		t.Error("locking by hand is not a refusal: the approval was good")
	}
}

// An agent that starts again holds no key, whatever the broker still counts as unlocked: the
// password went with the process before it. Left alone, the pages would show the key unlocked
// until the grant ran out, and each new unlock would be listed beside the dead ones.
func TestAGrantTheAgentDoesNotHoldIsGivenBackAtTheSecondSyncThatFindsItSo(t *testing.T) {
	a, b, _ := testAgent(t)
	grant := func(id string, open bool) wire.GrantView {
		return wire.GrantView{ID: id, Agent: "mac", Mode: "key", Key: "fleet", Open: open, Approver: "ivan", Left: 3600}
	}
	// One left over from before the agent started, one it holds, one it still waits for, one it
	// is opening right now, and one the approver started, which it picks up by itself.
	a.held["bbbbbbbbbbbb"] = &heldKey{name: "fleet", grant: "bbbbbbbbbbbb", secret: []byte("secret"), until: contNow() + time.Hour, who: &anchor{}}
	a.pend["cccccccccccc"] = &pendingUnlock{id: "cccccccccccc", key: "fleet", done: make(chan struct{})}
	a.opening = map[string]bool{"dddddddddddd": true}
	b.mu.Lock()
	b.grants = wire.GrantList{Grants: []wire.GrantView{
		grant("aaaaaaaaaaaa", false), grant("bbbbbbbbbbbb", false), grant("cccccccccccc", false), grant("dddddddddddd", false), grant("eeeeeeeeeeee", true),
	}}
	b.mu.Unlock()
	a.sync()
	time.Sleep(50 * time.Millisecond)
	if b.asked("DELETE /v1/requests/aaaaaaaaaaaa") {
		t.Fatal("given back at first sight: an approval that arrived a moment ago would be lost the same way")
	}
	a.sync()
	b.waitFor(t, "DELETE /v1/requests/aaaaaaaaaaaa")
	time.Sleep(50 * time.Millisecond)
	for _, id := range []string{"bbbbbbbbbbbb", "cccccccccccc", "dddddddddddd", "eeeeeeeeeeee"} {
		if b.asked("DELETE /v1/requests/" + id) {
			t.Errorf("grant %s was given back: it is held, waited for, being opened, or the approver's own", id)
		}
	}
	a.mu.Lock()
	held := len(a.held)
	a.mu.Unlock()
	if held != 1 {
		t.Errorf("%d keys held after the syncs, want the one that was", held)
	}
}

func TestAnAgentThatStopsGivesItsGrantsBack(t *testing.T) {
	a, b, _ := testAgent(t)
	a.held["aaaaaaaaaaaa"] = &heldKey{name: "fleet", grant: "aaaaaaaaaaaa", secret: []byte("secret"), until: contNow() + time.Hour}
	a.stop()
	if !b.asked("DELETE /v1/requests/aaaaaaaaaaaa") {
		t.Error("the broker was not told, so the pages would show the key unlocked while nothing holds it")
	}
	a.mu.Lock()
	held := len(a.held)
	a.mu.Unlock()
	if held != 0 {
		t.Errorf("%d keys still held after the agent stopped", held)
	}
}

func TestAWithdrawnRequestIsMarkedUnderTheLockSoNoLaterApprovalUnlocksIt(t *testing.T) {
	a, b, _ := testAgent(t)
	p := &pendingUnlock{id: "0123456789ab", key: "fleet", done: make(chan struct{})}
	a.pend[p.id] = p
	rep := a.control(&AgentRequest{Op: "lock", Key: "fleet"}, &agentConn{a: a})
	if rep.Status != "locked" || rep.Error != "" {
		t.Fatalf("lock said %+v", rep)
	}
	a.mu.Lock()
	withdrawn := p.withdrawn
	a.mu.Unlock()
	if !withdrawn {
		t.Fatal("the request is not marked withdrawn, so an approval arriving now would still unlock the key")
	}
	b.waitFor(t, "DELETE /v1/requests/0123456789ab")
}

func TestLockAllForgetsEveryKeyAndWithdrawsEveryRequestInOneStep(t *testing.T) {
	a, b, _ := testAgent(t)
	a.held["aaaaaaaaaaaa"] = &heldKey{name: "fleet", grant: "aaaaaaaaaaaa", secret: []byte("secret"), until: contNow() + time.Hour}
	a.held["bbbbbbbbbbbb"] = &heldKey{name: "db", grant: "bbbbbbbbbbbb", secret: []byte("secret"), until: contNow() + time.Hour}
	p := &pendingUnlock{id: "cccccccccccc", key: "web", done: make(chan struct{})}
	a.pend[p.id] = p
	rep := a.control(&AgentRequest{Op: "lock.all"}, &agentConn{a: a})
	if rep.Status != "locked" || len(rep.Keys) != 3 {
		t.Fatalf("lock all said %+v", rep)
	}
	a.mu.Lock()
	held, withdrawn := len(a.held), p.withdrawn
	a.mu.Unlock()
	if held != 0 || !withdrawn {
		t.Fatalf("after lock all: %d keys held, request withdrawn %v", held, withdrawn)
	}
	for _, id := range []string{"aaaaaaaaaaaa", "bbbbbbbbbbbb", "cccccccccccc"} {
		b.waitFor(t, "DELETE /v1/requests/"+id)
	}
	if rep := a.control(&AgentRequest{Op: "lock.all"}, &agentConn{a: a}); rep.Error != "" || len(rep.Keys) != 0 {
		t.Errorf("lock all with nothing to lock said %+v", rep)
	}
}

func TestTheStatusSaysWhereAKeysTwoHalvesAre(t *testing.T) {
	a, b, fp := testAgent(t)
	line, _ := os.ReadFile(a.c.keyPath("fleet", "pub"))
	view := wire.KeyView{
		Name: "fleet", Agent: "mac", Status: "ready", PublicKey: strings.TrimSpace(string(line)), Fingerprint: fp,
		Hosts: []wire.HostAddr{{Name: "web1", Address: "10.0.0.5", Port: 22}}, Users: []string{"root"}, MaxTTL: "1h0m0s",
	}
	status := func(kept string, split bool) AgentKey {
		t.Helper()
		view.Kept, view.Split = kept, split
		b.mu.Lock()
		b.keys = wire.KeyList{Keys: []wire.KeyView{view}}
		b.mu.Unlock()
		st := a.control(&AgentRequest{Op: "status"}, &agentConn{a: a})
		if len(st.Keys) != 1 {
			t.Fatalf("status: %+v", st)
		}
		return st.Keys[0]
	}
	// The Mac sees for itself whether it has its half.
	if k := status("signer", true); k.Half || k.Kept != "signer" || !k.Split {
		t.Fatalf("with no half on the Mac: %+v", k)
	}
	if err := os.WriteFile(a.c.keyPath("fleet", "half"), randomBytes(32), 0o600); err != nil {
		t.Fatal(err)
	}
	if k := status("passkeys", true); !k.Half || k.Kept != "passkeys" || !k.Split {
		t.Fatalf("a key kept only with passkeys: %+v", k)
	}
	if k := status("passkeys", false); k.Split {
		t.Fatalf("a key from before the split: %+v", k)
	}
	// Words of the broker's own do not reach the Mac's displays.
	if k := status("on the moon", true); k.Kept != "" || k.Split {
		t.Fatalf("an unknown keeper was passed on: %+v", k)
	}
	// Another key under this name at the broker: what it keeps is not for this Mac's key.
	_, other := newPublicKey(t)
	view.PublicKey = other
	if k := status("signer", true); k.Status != "mismatch" || k.Kept != "" || k.Split || !k.Half {
		t.Fatalf("a mismatched key: %+v", k)
	}
}

func TestAKeyWithUsersByServerSignsALoginOnlyAsTheUserOfThatServer(t *testing.T) {
	// Who may log in where is read from what the passkey signed.
	u := newUnlock()
	u.asked.Servers, u.asked.User = []string{"proxy", "web1"}, "ubuntu@proxy,root@web1"
	proof := u.approval(u.facts(), 10*time.Minute)
	ok, err := u.check(proof)
	if err != nil {
		t.Fatal(err)
	}
	if !ok.Users.PerServer() || ok.Users.String() != u.asked.User {
		t.Fatalf("the approval is for %q", ok.Users.String())
	}
	// A broker that tells the Mac both users are for both servers: not what was signed.
	u.asked.User = "root,ubuntu"
	_, err = u.check(proof)
	wantRefused(t, "the broker names wider users than were signed", err, wire.RefusedOther)

	h := &heldKey{name: "fleet", users: ok.Users}
	on := func(host, user string) string {
		data := login(user)
		ac := &agentConn{host: host, session: loginSession(data)}
		return ac.refusal(h, data)
	}
	for _, c := range []struct{ host, user, why string }{
		{"web1", "root", ""},
		{"proxy", "ubuntu", ""},
		{"proxy", "root", "not for logging in to proxy as root"},
		{"web1", "ubuntu", "not for logging in to web1 as ubuntu"},
		{"other", "root", "not for logging in to other as root"},
		{"", "root", "not one of this key's servers"},
	} {
		got := on(c.host, c.user)
		if (c.why == "") != (got == "") || !strings.Contains(got, c.why) {
			t.Errorf("a login to %q as %s: %q, want %q", c.host, c.user, got, c.why)
		}
	}
	// ssh must have said which server the login is for, and the login must be for that very
	// session: else a login to one server could pass for a login to another.
	if got := (&agentConn{}).refusal(h, login("root")); !strings.Contains(got, "did not say which server") {
		t.Errorf("a login ssh named no server for: %q", got)
	}
	if got := (&agentConn{host: "web1", session: randomBytes(32)}).refusal(h, login("root")); !strings.Contains(got, "not for the session") {
		t.Errorf("a login for another session than the one ssh named: %q", got)
	}
	if got := (&agentConn{host: "web1", session: randomBytes(32)}).refusal(h, []byte("pay the bearer")); !strings.Contains(got, "not an SSH login") {
		t.Errorf("something that is no login: %q", got)
	}
	// An unlock for one of the servers keeps to that server as well.
	h.only = map[string]bool{"proxy": true}
	if got := on("web1", "root"); !strings.Contains(got, "not one of the servers this unlock is for") {
		t.Errorf("a login to a server outside the unlock: %q", got)
	}
	if got := on("proxy", "ubuntu"); got != "" {
		t.Errorf("a login to the server the unlock is for: %q", got)
	}
	// A key with the same users everywhere needs no server named, as before.
	same := &heldKey{name: "fleet", users: &wire.KeyUsers{All: []string{"root"}}}
	if got := (&agentConn{}).refusal(same, login("root")); got != "" {
		t.Errorf("a key with one set of users: %q", got)
	}
	if got := (&agentConn{}).refusal(same, login("ubuntu")); !strings.Contains(got, "not for logging in as ubuntu") {
		t.Errorf("a key with one set of users, as someone else: %q", got)
	}
}

func TestAnApprovalWhoseUsersAreWrittenOddlyUnlocksNothing(t *testing.T) {
	for _, who := range []string{"", "root,deploy", "root,ubuntu@proxy", "root@web1,root@web2", "root@web 1,ubuntu@proxy"} {
		u := newUnlock()
		u.asked.User = who
		_, err := u.check(u.approval(u.facts(), 10*time.Minute))
		wantRefused(t, "users written as \""+who+"\"", err, wire.RefusedOther)
	}
}

func TestAStatusAnswersWithWhatThisMacKnowsWhenTheBrokerIsSlow(t *testing.T) {
	a, _, _ := testAgent(t)
	// A broker that takes the call and does not answer, as one that is stuck does.
	stuck := make(chan struct{})
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-stuck:
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(func() { close(stuck); slow.Close() })
	a.c.Cfg.Broker, a.c.http = slow.URL, slow.Client()
	was := statusBrokerWait
	statusBrokerWait = 200 * time.Millisecond
	t.Cleanup(func() { statusBrokerWait = was })

	start := time.Now()
	rep := a.control(&AgentRequest{Op: "status"}, fromThisProcess(t, a))
	if took := time.Since(start); took > 5*time.Second {
		t.Errorf("the status took %s: the app gives up after 30 seconds", took)
	}
	if rep.Error != "" || len(rep.Keys) != 1 || rep.Keys[0].Name != "fleet" || rep.Keys[0].Status != "" {
		t.Errorf("the status with a slow broker: %+v", rep)
	}
}
