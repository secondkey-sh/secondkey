package frontend

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/secondkey-sh/secondkey/internal/wire"
)

// fakeRelay keeps every call made to it, whole, and answers gone for an address that starts
// with "dead".
type fakeRelay struct {
	mu    sync.Mutex
	calls []string
}

func (f *fakeRelay) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	f.calls = append(f.calls, r.Method+" "+r.URL.Path+" "+string(body))
	f.mu.Unlock()
	if strings.Contains(string(body), `"address":"dead`) {
		w.WriteHeader(http.StatusGone)
		return
	}
	_, _ = w.Write([]byte(`{"sent":true}`))
}

func (f *fakeRelay) seen() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string{}, f.calls...)
}

func (f *fakeRelay) wait(t *testing.T, n int) []string {
	t.Helper()
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if got := f.seen(); len(got) >= n {
			return got
		}
	}
	t.Fatalf("the relay was called %d times, want %d: %v", len(f.seen()), n, f.seen())
	return nil
}

func wakeSetup(t *testing.T, phones ...wire.PhoneWake) (*settings, *fakeRelay) {
	t.Helper()
	relay := &fakeRelay{}
	srv := httptest.NewServer(relay)
	t.Cleanup(srv.Close)
	cfg := &settings{fetched: time.Now(), cfg: wire.FrontendConfig{PublicURL: "https://mac.example:9443", Relay: srv.URL, Wake: phones}}
	return cfg, relay
}

var anIPhone = wire.PhoneWake{Name: "ivans-iphone", Address: strings.Repeat("ab", 32), Env: wire.PushProduction}

func TestTheIPhoneAppIsWokenForAnUnlockWithNothingOfTheRequest(t *testing.T) {
	cfg, relay := wakeSetup(t, anIPhone)
	now := stands(t)
	raw, _ := json.Marshal(wire.RequestView{
		ID: "0123456789ab", Status: "pending", Agent: "macbook", Mode: "key", Key: "fleet", Hosts: []string{"web1"},
		User: "deploy", Reason: "restart the payments service", Command: "systemctl restart payments",
	})
	go announce(cfg, raw)
	calls := relay.wait(t, 1)
	now.Store(wire.RequestOutcome{Status: "denied", By: "page"})

	var got map[string]string
	method, rest, _ := strings.Cut(calls[0], " ")
	path, body, _ := strings.Cut(rest, " ")
	if method != "POST" || path != "/v1/wake" || json.Unmarshal([]byte(body), &got) != nil {
		t.Fatalf("the relay was asked %q", calls[0])
	}
	want := map[string]string{"address": anIPhone.Address, "env": "production", "kind": "request"}
	if len(got) != len(want) {
		t.Fatalf("the relay was sent %v, want only %v", got, want)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s is %q, want %q", k, got[k], v)
		}
	}
	// Rule 9, and more: not the reason or the command, and not the names either.
	for _, secret := range []string{"restart", "payments", "macbook", "fleet", "web1", "deploy", "0123456789ab", "ivans-iphone", "mac.example"} {
		if strings.Contains(calls[0], secret) {
			t.Errorf("the relay was told %q: %s", secret, calls[0])
		}
	}
}

func TestTheIPhoneAppIsNotWokenForWhatItCannotAnswer(t *testing.T) {
	cfg, relay := wakeSetup(t, anIPhone)
	stands(t)
	// A certificate request: only a passkey approves it.
	raw, _ := json.Marshal(wire.RequestView{ID: "0123456789ab", Status: "pending", Agent: "mac", Mode: "session", User: "root", Hosts: []string{"web1"}})
	announce(cfg, raw)
	// One that is no longer waiting, and one the agent asked again.
	raw, _ = json.Marshal(wire.RequestView{ID: "0123456789ab", Status: "approved", Agent: "mac", Mode: "key", Key: "fleet"})
	announce(cfg, raw)
	raw, _ = json.Marshal(wire.RequestView{ID: "0123456789ab", Status: "pending", Agent: "mac", Mode: "key", Key: "fleet", Repeated: true})
	announce(cfg, raw)
	time.Sleep(150 * time.Millisecond)
	if got := relay.seen(); len(got) != 0 {
		t.Fatalf("the relay was called: %v", got)
	}
}

func TestAtTheMacTheIPhoneAppIsWokenOnlyIfTouchIDDidNotAnswerInTime(t *testing.T) {
	cfg, relay := wakeSetup(t, anIPhone)
	now := stands(t)
	done := make(chan struct{})
	go func() { announce(cfg, keyRequest(30)); close(done) }()
	time.Sleep(100 * time.Millisecond)
	now.Store(wire.RequestOutcome{Status: "approved", By: "touch_id"})
	<-done
	time.Sleep(50 * time.Millisecond)
	if got := relay.seen(); len(got) != 0 {
		t.Fatalf("the phone was woken for a request approved on the Mac in time: %v", got)
	}
}

func TestAnIPhoneAppleNoLongerKnowsIsReportedToTheSignerAndTheOthersAreStillWoken(t *testing.T) {
	dead := wire.PhoneWake{Name: "old-iphone", Address: "dead" + strings.Repeat("ab", 30), Env: wire.PushProduction}
	cfg, relay := wakeSetup(t, dead, anIPhone)
	var mu sync.Mutex
	var told []string
	old := tellSigner
	tellSigner = func(_ *settings, op string, args map[string]string) {
		mu.Lock()
		told = append(told, op+" "+args["name"]+" "+args["address"])
		mu.Unlock()
	}
	t.Cleanup(func() { tellSigner = old })

	sent := wakeApps(cfg, cfg.cfg, wire.WakeTest, "a test")
	if len(relay.seen()) != 2 || !strings.Contains(relay.seen()[1], `"kind":"test"`) {
		t.Fatalf("the relay was called %v", relay.seen())
	}
	if len(sent) != 2 || sent[0].Channel != "app" || sent[0].ID != "old-iphone" || sent[0].Accepted || !sent[0].Gone || sent[0].Error == "" {
		t.Errorf("the phone Apple no longer knows is reported as %+v", sent)
	}
	if len(sent) != 2 || sent[1].ID != "ivans-iphone" || !sent[1].Accepted || sent[1].Shown {
		t.Errorf("the other phone is reported as %+v: Apple took it, and nobody says it was shown", sent)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(told) != 1 || told[0] != "phone.push.gone old-iphone "+dead.Address {
		t.Errorf("the signer was told %v", told)
	}
}

func TestATestToThePhonesGoesToTheIPhoneAppToo(t *testing.T) {
	cfg, relay := wakeSetup(t, anIPhone)
	res := runTest(cfg, wire.NotifyTest{Channel: "phone"})
	if len(res.Sent) != 1 || res.Sent[0].Channel != "app" || !res.Sent[0].Accepted {
		t.Fatalf("the test went out as %+v", res.Sent)
	}
	if got := relay.seen(); len(got) != 1 || !strings.Contains(got[0], `"kind":"test"`) {
		t.Fatalf("the relay was called %v", got)
	}
	// A test of one web device, or of the backup, is not for the app.
	runTest(cfg, wire.NotifyTest{Channel: "phone", Phone: "d1"})
	runTest(cfg, wire.NotifyTest{Channel: "backup"})
	if got := relay.seen(); len(got) != 1 {
		t.Fatalf("the relay was called for a test that is not the app's: %v", got)
	}
}
