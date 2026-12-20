package frontend

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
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
	waits(t, nil)
	return cfg, relay
}

// waits stands in for the signer's word on how many of each sort wait. With nil, the signer
// does not answer, so nothing is ever taken back.
func waits(t *testing.T, n *wire.Waiting) *atomic.Pointer[wire.Waiting] {
	t.Helper()
	var now atomic.Pointer[wire.Waiting]
	now.Store(n)
	old, oldEvery := waitingNow, watchEvery
	waitingNow = func(*settings) (wire.Waiting, bool) {
		if w := now.Load(); w != nil {
			return *w, true
		}
		return wire.Waiting{}, false
	}
	watchEvery = 20 * time.Millisecond
	t.Cleanup(func() {
		waitingNow, watchEvery = old, oldEvery
		// A watch still running ends: nothing waits, and its relay is gone.
		now.Store(&wire.Waiting{})
	})
	return &now
}

// kinds is the kind of each call to the relay, in order.
func kinds(calls []string) []string {
	var out []string
	for _, c := range calls {
		var got map[string]string
		_, rest, _ := strings.Cut(c, " ")
		_, body, _ := strings.Cut(rest, " ")
		_ = json.Unmarshal([]byte(body), &got)
		out = append(out, got["kind"])
	}
	return out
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

func TestACertificateRequestWakesTheIPhoneAppForTheSiteWithNothingOfTheRequest(t *testing.T) {
	cfg, relay := wakeSetup(t, anIPhone)
	stands(t)
	// Only a passkey approves one: the app is told that the site has something to answer.
	raw, _ := json.Marshal(wire.RequestView{
		ID: "0123456789ab", Status: "pending", Agent: "macbook", Mode: "command", User: "root", Hosts: []string{"web1"},
		Reason: "restart the payments service", Command: "systemctl restart payments",
	})
	announce(cfg, raw)
	calls := relay.wait(t, 1)
	var got map[string]string
	_, rest, _ := strings.Cut(calls[0], " ")
	path, body, _ := strings.Cut(rest, " ")
	if path != "/v1/wake" || json.Unmarshal([]byte(body), &got) != nil || got["kind"] != "site" || len(got) != 3 {
		t.Fatalf("the relay was asked %q", calls[0])
	}
	for _, secret := range []string{"restart", "payments", "macbook", "web1", "root", "0123456789ab", "ivans-iphone", "mac.example"} {
		if strings.Contains(calls[0], secret) {
			t.Errorf("the relay was told %q: %s", secret, calls[0])
		}
	}
}

func TestTheIPhoneAppIsNotWokenForARequestThatNoLongerWaitsOrIsAskedAgain(t *testing.T) {
	cfg, relay := wakeSetup(t, anIPhone)
	stands(t)
	raw, _ := json.Marshal(wire.RequestView{ID: "0123456789ab", Status: "approved", Agent: "mac", Mode: "key", Key: "fleet"})
	announce(cfg, raw)
	raw, _ = json.Marshal(wire.RequestView{ID: "0123456789ab", Status: "pending", Agent: "mac", Mode: "key", Key: "fleet", Repeated: true})
	announce(cfg, raw)
	raw, _ = json.Marshal(wire.RequestView{ID: "0123456789ab", Status: "pending", Agent: "mac", Mode: "session", User: "root", Repeated: true})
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

func TestANewKeyThatWaitsWakesTheIPhoneAppWithNothingOfTheKey(t *testing.T) {
	cfg, relay := wakeSetup(t, anIPhone)
	raw, _ := json.Marshal(wire.KeyView{Name: "fleet", Agent: "macbook", Status: "unconfirmed", Fingerprint: "SHA256:abcdef"})
	announceKey(cfg, raw)
	calls := relay.wait(t, 1)
	var got map[string]string
	_, rest, _ := strings.Cut(calls[0], " ")
	path, body, _ := strings.Cut(rest, " ")
	if path != "/v1/wake" || json.Unmarshal([]byte(body), &got) != nil || got["kind"] != "key" || len(got) != 3 {
		t.Fatalf("the relay was asked %q", calls[0])
	}
	for _, word := range []string{"fleet", "macbook", "abcdef", "mac.example"} {
		if strings.Contains(calls[0], word) {
			t.Errorf("the relay was told %q: %s", word, calls[0])
		}
	}
}

func TestKeysMadeInARowAreAnnouncedOnceAndAKeyThatDoesNotWaitNotAtAll(t *testing.T) {
	cfg, relay := wakeSetup(t, anIPhone)
	// A key that replaced one and is ready at once has nothing to confirm.
	raw, _ := json.Marshal(wire.KeyView{Name: "fleet", Agent: "macbook", Status: "ready"})
	announceKey(cfg, raw)
	time.Sleep(100 * time.Millisecond)
	if got := relay.seen(); len(got) != 0 {
		t.Fatalf("a key that does not wait was announced: %v", got)
	}
	// An import makes its keys one after another.
	for _, name := range []string{"a", "b", "c"} {
		raw, _ = json.Marshal(wire.KeyView{Name: name, Agent: "macbook", Status: "unconfirmed"})
		announceKey(cfg, raw)
	}
	relay.wait(t, 1)
	time.Sleep(150 * time.Millisecond)
	if got := relay.seen(); len(got) != 1 {
		t.Fatalf("three keys in a row were announced %d times", len(got))
	}
}

func TestTheAppsNotificationIsTakenBackOnlyOnceTheLastOfItsSortIsGone(t *testing.T) {
	cfg, relay := wakeSetup(t, anIPhone)
	now := waits(t, &wire.Waiting{Unlocks: 2})
	done := make(chan struct{})
	go func() { wakeWaiting(cfg, wire.WakeRequest, "request a"); close(done) }()
	relay.wait(t, 1)
	// A second unlock while the first is watched: told again, and watched by the same watch.
	wakeWaiting(cfg, wire.WakeRequest, "request b")
	relay.wait(t, 2)
	// One of the two ends, and one of another sort waits: nothing is taken back.
	now.Store(&wire.Waiting{Unlocks: 1, KeysWaiting: 1, SiteRequests: 1})
	time.Sleep(150 * time.Millisecond)
	if got := kinds(relay.seen()); len(got) != 2 {
		t.Fatalf("with one unlock still waiting the relay was asked %v", got)
	}
	// The last ends, however it ended.
	now.Store(&wire.Waiting{KeysWaiting: 1, SiteRequests: 1})
	<-done
	got := kinds(relay.seen())
	if len(got) != 3 || got[0] != "request" || got[1] != "request" || got[2] != "request_over" {
		t.Fatalf("the relay was asked %v", got)
	}
	// Taken back once; the watch is over, and a new unlock starts another.
	time.Sleep(100 * time.Millisecond)
	if got := kinds(relay.seen()); len(got) != 3 {
		t.Fatalf("taken back more than once: %v", got)
	}
}

func TestEachSortIsTakenBackOnItsOwn(t *testing.T) {
	cfg, relay := wakeSetup(t, anIPhone)
	now := waits(t, &wire.Waiting{KeysWaiting: 1, SiteRequests: 1})
	go wakeWaiting(cfg, wire.WakeKey, "a new key")
	go wakeWaiting(cfg, wire.WakeSite, "request c")
	relay.wait(t, 2)
	now.Store(&wire.Waiting{SiteRequests: 1}) // the key was confirmed
	relay.wait(t, 3)
	time.Sleep(100 * time.Millisecond)
	if got := kinds(relay.seen()); len(got) != 3 || got[2] != "key_over" {
		t.Fatalf("the relay was asked %v", got)
	}
	now.Store(&wire.Waiting{}) // the certificate request was denied on the site
	relay.wait(t, 4)
	if got := kinds(relay.seen()); got[3] != "site_over" {
		t.Fatalf("the relay was asked %v", got)
	}
}

func TestAWatchStopsAfterItsTimeAndLeavesTheNotification(t *testing.T) {
	cfg, relay := wakeSetup(t, anIPhone)
	now := waits(t, &wire.Waiting{KeysWaiting: 1})
	old := watchFor
	watchFor = 100 * time.Millisecond
	t.Cleanup(func() { watchFor = old })
	wakeWaiting(cfg, wire.WakeKey, "a new key") // returns once the watch is over
	now.Store(&wire.Waiting{})
	time.Sleep(100 * time.Millisecond)
	if got := kinds(relay.seen()); len(got) != 1 || got[0] != "key" {
		t.Fatalf("the relay was asked %v", got)
	}
}

func TestALoginWithoutAnUnlockWakesTheIPhoneAppOnceWithNothingOfIt(t *testing.T) {
	cfg, relay := wakeSetup(t, anIPhone)
	old := alertsNow
	t.Cleanup(func() { alertsNow = old })
	alertsNow = func(context.Context, *settings) ([]wire.Finding, bool) {
		return []wire.Finding{
			{ID: "f1", Kind: "outside", Key: "fleet", Agent: "macbook", Host: "web1", User: "root", From: "10.0.5.6"},
			{ID: "f2", Kind: "uncovered", Key: "fleet", Agent: "macbook", Host: "web2", User: "root"},
		}, true
	}
	tellAlerts(context.Background(), cfg)
	calls := relay.wait(t, 1)
	time.Sleep(100 * time.Millisecond)
	if got := kinds(relay.seen()); len(got) != 1 || got[0] != "finding" {
		t.Fatalf("the relay was asked %v", got)
	}
	for _, secret := range []string{"fleet", "macbook", "web1", "web2", "root", "10.0.5.6", "f1", "outside"} {
		if strings.Contains(calls[0], secret) {
			t.Errorf("the relay was told %q: %s", secret, calls[0])
		}
	}
	// Nothing new: nobody is told.
	alertsNow = func(context.Context, *settings) ([]wire.Finding, bool) { return []wire.Finding{}, true }
	tellAlerts(context.Background(), cfg)
	time.Sleep(100 * time.Millisecond)
	if got := relay.seen(); len(got) != 1 {
		t.Fatalf("the relay was asked %v", got)
	}
}

func TestARelayThatDoesNotKnowAKindIsLoggedAndThePhoneIsNotForgotten(t *testing.T) {
	old := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"kind is request or test"}`))
	}))
	t.Cleanup(old.Close)
	cfg := &settings{fetched: time.Now(), cfg: wire.FrontendConfig{Relay: old.URL, Wake: []wire.PhoneWake{anIPhone}}}
	var told atomic.Int32
	oldTell := tellSigner
	tellSigner = func(*settings, string, map[string]string) { told.Add(1) }
	t.Cleanup(func() { tellSigner = oldTell })
	sent := wakeApps(cfg, cfg.cfg, wire.WakeSite, "request c")
	if len(sent) != 1 || sent[0].Accepted || sent[0].Gone || !strings.Contains(sent[0].Error, "deployed again") {
		t.Fatalf("the wake is reported as %+v", sent)
	}
	if told.Load() != 0 {
		t.Fatal("the signer was told the phone is gone")
	}
}
