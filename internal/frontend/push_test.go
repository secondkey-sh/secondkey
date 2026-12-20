package frontend

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/secondkey-sh/secondkey/internal/notify"
	"github.com/secondkey-sh/secondkey/internal/webpush"
	"github.com/secondkey-sh/secondkey/internal/wire"
)

// phone is a stand-in push service with one phone behind it: it reads the message as the phone
// would and, when it answers, sends the code back to the approval site as the service worker does.
type phone struct {
	key    *ecdh.PrivateKey
	auth   []byte
	status int
	answer bool
	site   http.Handler
	got    atomic.Int32
	last   atomic.Value // the last message, as the service worker reads it
}

func (p *phone) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	p.got.Add(1)
	w.WriteHeader(p.status)
	if p.status >= 300 || !p.answer {
		return
	}
	mac := func(key []byte, parts ...[]byte) []byte {
		h := hmac.New(sha256.New, key)
		for _, x := range parts {
			h.Write(x)
		}
		return h.Sum(nil)
	}
	salt, n := body[:16], int(body[20])
	as, _ := ecdh.P256().NewPublicKey(body[21 : 21+n])
	secret, _ := p.key.ECDH(as)
	prk := mac(salt, mac(mac(p.auth, secret), []byte("WebPush: info\x00"), p.key.PublicKey().Bytes(), body[21:21+n], []byte{1}))
	block, _ := aes.NewCipher(mac(prk, []byte("Content-Encoding: aes128gcm\x00\x01"))[:16])
	gcm, _ := cipher.NewGCM(block)
	plain, err := gcm.Open(nil, mac(prk, []byte("Content-Encoding: nonce\x00\x01"))[:12], body[21+n:], nil)
	if err != nil {
		return
	}
	var m map[string]any
	_ = json.Unmarshal(plain[:len(plain)-1], &m)
	p.last.Store(m)
	code, _ := m["ack"].(string)
	if code == "" {
		return
	}
	ack, _ := json.Marshal(map[string]string{"ack": code})
	go p.site.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("POST", "/ui/push/ack", strings.NewReader(string(ack))))
}

func pushSetup(t *testing.T, status int, answer bool) (*settings, *phone, *atomic.Int32) {
	t.Helper()
	webpush.AllowHost("127.0.0.1")
	key, _ := ecdh.P256().GenerateKey(rand.Reader)
	p := &phone{key: key, auth: []byte("0123456789abcdef"), status: status, answer: answer}
	srv := httptest.NewTLSServer(p)
	t.Cleanup(srv.Close)
	old := notify.PushClient
	notify.PushClient = srv.Client()
	t.Cleanup(func() { notify.PushClient = old })
	var ntfy atomic.Int32
	nt := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { ntfy.Add(1) }))
	t.Cleanup(nt.Close)
	cfg := &settings{fetched: time.Now(), cfg: wire.FrontendConfig{PublicURL: "https://mac.example:9443", NtfyURL: nt.URL, Push: []wire.PushTarget{{
		ID: "d1", Endpoint: srv.URL + "/push/abc", Authorization: "vapid t=x, k=y",
		P256dh: base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes()), Auth: base64.RawURLEncoding.EncodeToString(p.auth),
	}}}}
	mux := http.NewServeMux()
	newUI("", cfg).routes(mux)
	p.site = mux
	old2 := ackWait.get()
	ackWait.set(300 * time.Millisecond)
	t.Cleanup(func() { ackWait.set(old2) })
	return cfg, p, &ntfy
}

func sendAndWait(t *testing.T, cfg *settings) {
	t.Helper()
	done := make(chan struct{})
	send(cfg, notify.Message{Title: "Approval needed", Link: "https://mac.example:9443/?r=0123456789ab"}, "request x", done)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the notification never finished going out")
	}
}

func TestNtfyIsLeftOutWhenThePhoneShowedTheNotification(t *testing.T) {
	cfg, p, ntfy := pushSetup(t, http.StatusCreated, true)
	sendAndWait(t, cfg)
	if p.got.Load() != 1 || ntfy.Load() != 0 {
		t.Fatalf("push %d, ntfy %d: want the push only", p.got.Load(), ntfy.Load())
	}
}

func TestNtfyIsSentWhenNoPhoneSaysItShowedTheNotification(t *testing.T) {
	cfg, p, ntfy := pushSetup(t, http.StatusCreated, false)
	start := time.Now()
	sendAndWait(t, cfg)
	if p.got.Load() != 1 || ntfy.Load() != 1 {
		t.Fatalf("push %d, ntfy %d: want both", p.got.Load(), ntfy.Load())
	}
	if time.Since(start) < ackWait.get() {
		t.Error("ntfy went out before the phone had its time to answer")
	}
}

func TestNtfyIsSentAtOnceWhenThePushServiceRefuses(t *testing.T) {
	cfg, _, ntfy := pushSetup(t, http.StatusBadRequest, false)
	start := time.Now()
	sendAndWait(t, cfg)
	if ntfy.Load() != 1 || time.Since(start) >= ackWait.get() {
		t.Fatalf("ntfy %d after %s: want it at once", ntfy.Load(), time.Since(start))
	}
}

func TestACodeThatWasNotSentIsRefusedAndACodeWorksOnce(t *testing.T) {
	cfg, _, _ := pushSetup(t, http.StatusCreated, false)
	mux := http.NewServeMux()
	newUI("", cfg).routes(mux)
	post := func(code string) int {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest("POST", "/ui/push/ack", strings.NewReader(`{"ack":"`+code+`"}`)))
		return rec.Code
	}
	if post("made-up") != http.StatusNotFound {
		t.Fatal("a code nobody sent was taken")
	}
	code := cfg.expectAck()
	if post(code) != http.StatusNoContent {
		t.Fatal("the phone's code was refused")
	}
	if !cfg.awaitAck(code, time.Second) {
		t.Fatal("the code did not count")
	}
	if post(code) != http.StatusNotFound {
		t.Fatal("a code worked twice")
	}
}

// stands plays the signer's word on how request r1 stands, from what the test sets.
func stands(t *testing.T) *atomic.Value {
	var now atomic.Value
	now.Store(wire.RequestOutcome{Status: "pending"})
	old := outcomeHook.Load()
	var hook outcomeFunc = func(_ *settings, id string) (wire.RequestOutcome, bool) {
		return now.Load().(wire.RequestOutcome), id == "0123456789ab"
	}
	outcomeHook.Store(&hook)
	t.Cleanup(func() { outcomeHook.Store(old) })
	oldEvery, oldHold := tidyEvery.get(), holdMax.get()
	tidyEvery.set(20 * time.Millisecond)
	holdMax.set(300 * time.Millisecond)
	t.Cleanup(func() { tidyEvery.set(oldEvery); holdMax.set(oldHold) })
	return &now
}

func keyRequest(notifyAfter int) []byte {
	raw, _ := json.Marshal(wire.RequestView{ID: "0123456789ab", Status: "pending", Agent: "mac", Mode: "key", Key: "fleet", Hosts: []string{"web1"}, NotifyAfter: notifyAfter})
	return raw
}

func TestAtTheMacThePhoneIsToldOnlyIfTouchIDDidNotAnswerInTime(t *testing.T) {
	cfg, p, _ := pushSetup(t, http.StatusCreated, true)
	now := stands(t)

	// Approved with Touch ID during the wait: the phone never hears of it.
	done := make(chan struct{})
	go func() { announce(cfg, keyRequest(30)); close(done) }()
	time.Sleep(100 * time.Millisecond)
	now.Store(wire.RequestOutcome{Status: "approved", By: "touch_id"})
	<-done
	if p.got.Load() != 0 {
		t.Fatalf("the phone was told of a request approved on the Mac in time: %d", p.got.Load())
	}

	// Still waiting after the hold: the phone is told.
	now.Store(wire.RequestOutcome{Status: "pending"})
	start := time.Now()
	go announce(cfg, keyRequest(30))
	for p.got.Load() == 0 && time.Since(start) < 3*time.Second {
		time.Sleep(10 * time.Millisecond)
	}
	if p.got.Load() != 1 || time.Since(start) < holdMax.get() {
		t.Fatalf("pushes %d after %s: want one, after the hold", p.got.Load(), time.Since(start))
	}
	now.Store(wire.RequestOutcome{Status: "denied", By: "page"})
}

func TestANotificationIsReplacedWhenItsRequestEndsOnTheMac(t *testing.T) {
	cfg, p, _ := pushSetup(t, http.StatusCreated, true)
	var cleared atomic.Value
	nt := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "PUT" {
			cleared.Store(r.URL.Path)
		}
	}))
	t.Cleanup(nt.Close)
	cfg.cfg.NtfyURL = nt.URL + "/topic"
	now := stands(t)

	done := make(chan struct{})
	go func() { announce(cfg, keyRequest(0)); close(done) }()
	for p.got.Load() == 0 {
		time.Sleep(10 * time.Millisecond)
	}
	now.Store(wire.RequestOutcome{Status: "approved", By: "touch_id"})
	<-done
	m, _ := p.last.Load().(map[string]any)
	if p.got.Load() != 2 || m["replace"] != true || m["body"] != "Approved with Touch ID on the Mac." || m["url"] != "https://mac.example:9443/?r=0123456789ab" {
		t.Fatalf("pushes %d, last %v: want the notification replaced in place", p.got.Load(), m)
	}
	if got, _ := cleared.Load().(string); got != "/topic/secondkey-0123456789ab/clear" {
		t.Errorf("ntfy cleared %q", got)
	}

	// Decided on the pages: the phone answered it; nothing more is sent.
	now.Store(wire.RequestOutcome{Status: "pending"})
	done = make(chan struct{})
	go func() { announce(cfg, keyRequest(0)); close(done) }()
	for p.got.Load() == 2 {
		time.Sleep(10 * time.Millisecond)
	}
	now.Store(wire.RequestOutcome{Status: "approved", By: "page"})
	<-done
	if p.got.Load() != 3 {
		t.Fatalf("pushes %d: a request decided on the phone got its notification replaced", p.got.Load())
	}
}

func TestATestSaysForEachPhoneWhetherItShowedItAndTheSignerIsTold(t *testing.T) {
	cfg, p, ntfy := pushSetup(t, http.StatusCreated, true)
	// A second phone, whose push service takes the message and which never shows it.
	key, _ := ecdh.P256().GenerateKey(rand.Reader)
	quiet := &phone{key: key, auth: []byte("fedcba9876543210"), status: http.StatusCreated}
	srv := httptest.NewTLSServer(quiet)
	t.Cleanup(srv.Close)
	// Both stand-ins must be reachable with the one client: trust both certificates.
	pool := notify.PushClient.Transport.(*http.Transport).TLSClientConfig.RootCAs
	pool.AddCert(srv.Certificate())
	cfg.cfg.Push = append(cfg.cfg.Push, wire.PushTarget{
		ID: "d2", Endpoint: srv.URL + "/push/def", Authorization: "vapid t=x, k=y",
		P256dh: base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes()), Auth: base64.RawURLEncoding.EncodeToString(quiet.auth),
	})
	var mu sync.Mutex
	told := map[string]string{}
	old := tellSigner
	tellSigner = func(_ *settings, op string, args map[string]string) {
		mu.Lock()
		defer mu.Unlock()
		told[op+" "+args["id"]] = args["shown"]
	}
	t.Cleanup(func() { tellSigner = old })
	// runTest asks the signer for fresh settings; with none to ask, the ones here stay.
	res := runTest(cfg, wire.NotifyTest{})
	got := map[string]wire.NotifySent{}
	for _, s := range res.Sent {
		got[s.Channel+s.ID] = s
	}
	if s := got["phoned1"]; !s.Accepted || !s.Shown || s.AfterMS <= 0 {
		t.Errorf("the phone that shows: %+v", s)
	}
	if s := got["phoned2"]; !s.Accepted || s.Shown {
		t.Errorf("the phone that does not: %+v", s)
	}
	if s := got["ntfy"]; !s.Accepted || ntfy.Load() != 1 {
		t.Errorf("the backup: %+v, ntfy got %d", s, ntfy.Load())
	}
	mu.Lock()
	if told["push.result d1"] != "true" || told["push.result d2"] != "false" {
		t.Errorf("the signer was told %v", told)
	}
	mu.Unlock()
	if m, _ := p.last.Load().(map[string]any); m["title"] != "SecondKey test" {
		t.Errorf("the test's text is not the fixed one: %v", m)
	}

	// To one phone only, and to the backup only.
	p.got.Store(0)
	if res := runTest(cfg, wire.NotifyTest{Channel: "phone", Phone: "d1"}); len(res.Sent) != 1 || res.Sent[0].ID != "d1" || ntfy.Load() != 1 {
		t.Errorf("one phone: %+v, ntfy %d", res.Sent, ntfy.Load())
	}
	if res := runTest(cfg, wire.NotifyTest{Channel: "backup"}); len(res.Sent) != 1 || res.Sent[0].Channel != "ntfy" || p.got.Load() != 1 {
		t.Errorf("the backup only: %+v, pushes %d", res.Sent, p.got.Load())
	}
}

func TestAPhoneThatShowsANotificationLateIsStillCountedAsShowingIt(t *testing.T) {
	cfg, _, _ := pushSetup(t, http.StatusCreated, false)
	var mu sync.Mutex
	var told []string
	old := tellSigner
	tellSigner = func(_ *settings, op string, args map[string]string) {
		mu.Lock()
		defer mu.Unlock()
		told = append(told, op+" "+args["id"]+" "+args["shown"])
	}
	t.Cleanup(func() { tellSigner = old })
	mux := http.NewServeMux()
	newUI("", cfg).routes(mux)
	post := func(code string) int {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest("POST", "/ui/push/ack", strings.NewReader(`{"ack":"`+code+`"}`)))
		return rec.Code
	}
	// The phone was off: its wait ran out, and the notification comes up when it is on again.
	res := pushAll(cfg, cfg.cfg, notify.Message{Title: "Approval needed"}, "request x", "")
	if len(res) != 1 || res[0].Shown {
		t.Fatalf("the phone that was off: %+v", res)
	}
	cfg.mu.Lock()
	var code string
	for c := range cfg.late {
		code = c
	}
	cfg.mu.Unlock()
	if code == "" {
		t.Fatal("the code was forgotten when the wait ran out")
	}
	if post(code) != http.StatusNoContent {
		t.Fatal("the late code was refused")
	}
	if post(code) != http.StatusNotFound {
		t.Error("the late code worked twice")
	}
	mu.Lock()
	defer mu.Unlock()
	if len(told) != 2 || told[0] != "push.result d1 false" || told[1] != "push.result d1 true" {
		t.Errorf("the signer was told %v", told)
	}
}
