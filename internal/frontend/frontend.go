// Package frontend is the network-facing process. It holds no key and decides nothing: it turns
// an HTTP request into an envelope, hands it to the signer over the local socket, and relays the
// answer. Anything it could forge, the signer checks for itself.
package frontend

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/secondkey-sh/secondkey/internal/notify"

	"github.com/secondkey-sh/secondkey/internal/signerd"
	"github.com/secondkey-sh/secondkey/internal/wire"
)

const maxBody = 64 * 1024

// Options configure the front end. With TLSCert and TLSKey it serves HTTPS, which passkeys need
// everywhere except on localhost.
type Options struct {
	Listen  string
	Socket  string
	TLSCert string
	TLSKey  string
}

// Serve runs the agent API and the web pages until ctx is cancelled.
func Serve(ctx context.Context, o Options) error {
	listen, socket := o.Listen, o.Socket
	useTLS := o.TLSCert != "" && o.TLSKey != ""
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok\n") })
	cfg := &settings{socket: socket}
	mux.HandleFunc("/v1/", func(w http.ResponseWriter, r *http.Request) { relay(w, r, socket, cfg) })
	phones := &phoneLimit{}
	mux.HandleFunc("POST /v1/phone", phoneRoute(socket, phones))
	newUI(socket, cfg).routes(mux)
	go watchAlerts(ctx, cfg)
	go listenAtRelay(ctx, socket, phones)
	srv := &http.Server{
		Addr:              listen,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       20 * time.Second,
		MaxHeaderBytes:    16 * 1024,
	}
	go func() {
		<-ctx.Done()
		shut, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(shut)
	}()
	var err error
	if useTLS {
		err = srv.ListenAndServeTLS(o.TLSCert, o.TLSKey)
	} else {
		err = srv.ListenAndServe()
	}
	if err != http.ErrServerClosed {
		return err
	}
	return nil
}

// settings caches what the signer says about the policy, for at most 30 seconds, so a policy
// reload reaches the front end without a restart.
type settings struct {
	socket  string
	mu      sync.Mutex
	cfg     wire.FrontendConfig
	fetched time.Time
	// acks: the one-time codes of push notifications sent, until a phone sends one back or
	// the wait is over.
	acks map[string]chan struct{}
	// late: the codes whose wait is over, with the device each went to, for as long as the
	// push service keeps the notification. A phone that was off shows it later; then it has
	// not stopped showing notifications, and the signer is told so.
	late map[string]lateAck
}

type lateAck struct {
	device string
	until  time.Time
}

// keepLate remembers a code nobody sent back in time.
func (s *settings) keepLate(code, device string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	for c, l := range s.late {
		if now.After(l.until) {
			delete(s.late, c)
		}
	}
	if s.late == nil {
		s.late = map[string]lateAck{}
	}
	s.late[code] = lateAck{device: device, until: now.Add(pushTTL)}
}

// expectAck makes a one-time code for a phone to send back, and starts waiting for it.
func (s *settings) expectAck() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	code := base64.RawURLEncoding.EncodeToString(b)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.acks == nil {
		s.acks = map[string]chan struct{}{}
	}
	s.acks[code] = make(chan struct{})
	return code
}

// awaitAck says whether a phone sent the code back within wait. The code works once.
func (s *settings) awaitAck(code string, wait time.Duration) bool {
	s.mu.Lock()
	ch := s.acks[code]
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.acks, code)
		s.mu.Unlock()
	}()
	if ch == nil {
		return false
	}
	select {
	case <-ch:
		return true
	case <-time.After(wait):
		return false
	}
}

// dropAck forgets a code that was never sent.
func (s *settings) dropAck(code string) {
	s.mu.Lock()
	delete(s.acks, code)
	s.mu.Unlock()
}

// ack takes a code a phone sent back. It says whether the code was one being waited for.
func (s *settings) ack(code string) bool {
	s.mu.Lock()
	ch := s.acks[code]
	l, late := s.late[code]
	delete(s.late, code)
	s.mu.Unlock()
	if ch == nil {
		if late && time.Now().Before(l.until) {
			tellSigner(s, "push.result", map[string]string{"id": l.device, "shown": "true"})
			return true
		}
		return false
	}
	select {
	case <-ch:
	default:
		close(ch)
	}
	return true
}

// forget makes the next get ask the signer again.
func (s *settings) forget() {
	s.mu.Lock()
	s.fetched = time.Time{}
	s.mu.Unlock()
}

func (s *settings) get(ctx context.Context) wire.FrontendConfig {
	s.mu.Lock()
	defer s.mu.Unlock()
	if time.Since(s.fetched) < 30*time.Second {
		return s.cfg
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	resp, err := signerd.Call(ctx, s.socket, &wire.RPCRequest{Op: "config"})
	if err != nil || resp.Status != 200 {
		return s.cfg
	}
	var cfg wire.FrontendConfig
	if json.Unmarshal(resp.Body, &cfg) == nil {
		s.cfg, s.fetched = cfg, time.Now()
	}
	return s.cfg
}

// announce tells the approver that a request is waiting. It runs after the agent has its
// answer, and a failure is only logged: the Inbox shows the request either way.
//
// When the signer says the person is at the Mac and Touch ID there can approve the request, the
// phone is told only if it still waits after NotifyAfter. Once told, a request that then ends on
// the Mac or by itself gets its notification replaced, so the phone does not keep asking.
func announce(cfg *settings, raw []byte) {
	var v wire.RequestView
	if json.Unmarshal(raw, &v) != nil || v.Status != "pending" || v.Repeated {
		return
	}
	if v.NotifyAfter > 0 {
		time.Sleep(min(time.Duration(v.NotifyAfter)*time.Second, holdMax))
		if o, ok := outcome(cfg, v.ID); ok && o.Status != "pending" {
			return // answered at the Mac in time: the phone need not hear of it
		}
	}
	m := notify.For(&v, cfg.get(context.Background()).PublicURL)
	m.Seq = notify.Seq(v.ID)
	send(cfg, m, "request "+v.ID)
	if v.Mode == "key" {
		// Only an unlock is something the iPhone app can answer. The signer is asked anew which
		// phones to tell: one may have said where it is reached a moment ago, in a sealed call
		// this front end carried and could not read.
		cfg.forget()
		go wakeApps(cfg, cfg.get(context.Background()), wire.WakeRequest, "request "+v.ID)
		tidy(cfg, v.ID, m.Link)
	}
}

// wakeApps asks the relay to tell each iPhone whose SecondKey app asked for it. The relay is
// given a phone's push address and the kind, never the request: it writes the words. Apple
// taking a notification does not say the phone showed it, so this stands beside the other ways
// of telling and replaces none.
func wakeApps(cfg *settings, c wire.FrontendConfig, kind, what string) []wire.NotifySent {
	out := []wire.NotifySent{}
	for _, w := range c.Wake {
		r := wire.NotifySent{Channel: "app", ID: w.Name, Accepted: true}
		err := notify.Wake(context.Background(), c.Relay, w, kind)
		switch {
		case errors.Is(err, notify.ErrGone):
			log.Printf("Apple no longer delivers to the SecondKey app on %s; forgetting its address", w.Name)
			tellSigner(cfg, "phone.push.gone", map[string]string{"name": w.Name, "address": w.Address})
			cfg.forget()
			r.Accepted, r.Gone = false, true
			r.Error = "The SecondKey app on " + w.Name + " no longer takes notifications: open it on the iPhone and turn them on again."
		case err != nil:
			log.Printf("telling the SecondKey app on %s of %s failed: %v", w.Name, what, err)
			r.Accepted, r.Error = false, err.Error()
		}
		out = append(out, r)
	}
	return out
}

// holdMax caps how long a notification waits for Touch ID, whatever the signer says. A variable
// so that a test need not wait so long; tidyEvery likewise.
var (
	holdMax   = time.Minute
	tidyEvery = 3 * time.Second
)

// outcome asks the signer how a request stands. A test swaps it.
var outcome = signerOutcome

func signerOutcome(cfg *settings, id string) (wire.RequestOutcome, bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var o wire.RequestOutcome
	resp, err := signerd.Call(ctx, cfg.socket, &wire.RPCRequest{Op: "request.outcome", Args: map[string]string{"id": id}})
	if err != nil || resp.Status != 200 || json.Unmarshal(resp.Body, &o) != nil {
		return o, false
	}
	return o, true
}

// tidy waits, as long as a notification lasts, for the request to end. If it ended on the Mac
// or by itself, the phone's notification is replaced with how it ended, and ntfy's cleared. One
// decided on the pages was answered on the phone already.
func tidy(cfg *settings, id, link string) {
	deadline := time.Now().Add(pushTTL)
	for time.Now().Before(deadline) {
		time.Sleep(tidyEvery)
		o, ok := outcome(cfg, id)
		if !ok || o.Status == "pending" {
			continue
		}
		if o.By == "page" {
			return
		}
		c := cfg.get(context.Background())
		m := notify.Outcome(&o, link)
		for _, t := range c.Push {
			if err := notify.WebPush(context.Background(), t, m, pushTTL); err != nil {
				log.Printf("tidying the notification of request %s on device %s failed: %v", id, t.ID, err)
			}
		}
		if c.NtfyURL != "" {
			if err := notify.NtfyClear(context.Background(), c.NtfyURL, c.NtfyToken, notify.Seq(id)); err != nil {
				log.Printf("clearing the ntfy notification of request %s failed: %v", id, err)
			}
		}
		return
	}
}

// pushTTL is how long a push service keeps a notification for a phone that is off: about as
// long as a request waits.
const pushTTL = 10 * time.Minute

// ackWait is how long a phone has to say it showed a push notification before ntfy or
// Telegram is sent instead. A variable so that a test need not wait so long.
var ackWait = 15 * time.Second

// send delivers one message. Phones with the approval site on their Home Screen come first; a
// phone says when it has shown the notification. Only when none does within ackWait, or there
// is none, does the message go to ntfy and Telegram. It returns at once: the wait runs apart,
// and done, when given, is closed once the message has gone out every way it will.
func send(cfg *settings, m notify.Message, what string, done ...chan struct{}) {
	c := cfg.get(context.Background())
	go func() {
		defer func() {
			for _, d := range done {
				close(d)
			}
		}()
		accepted := 0
		for _, r := range pushAll(cfg, c, m, what, "") {
			if r.Shown {
				return
			}
			if r.Accepted {
				accepted++
			}
		}
		others := c.NtfyURL != "" || c.TelegramToken != ""
		switch {
		case accepted > 0 && others:
			log.Printf("no phone showed the notification for %s within %s; sending it by ntfy or Telegram", what, ackWait)
		case accepted > 0:
			log.Printf("no phone showed the approval site's notification for %s within %s, and neither ntfy nor Telegram is set up", what, ackWait)
		case !others:
			log.Printf("%s was not announced by the approval site, ntfy or Telegram: no phone takes the site's notifications, and neither of the others is set up", what)
		}
		sendOthers(c, m, what)
	}()
}

// pushAll sends a message to the phones (to the one called only, if given), each with a code
// of its own to send back, and waits up to ackWait for them to say they showed it. It tells
// the signer how each one went, so that a phone that stops showing notifications is noticed.
func pushAll(cfg *settings, c wire.FrontendConfig, m notify.Message, what, only string) []wire.NotifySent {
	type sent struct {
		res  wire.NotifySent
		code string
	}
	var all []*sent
	start := time.Now()
	for _, t := range c.Push {
		if only != "" && t.ID != only {
			continue
		}
		one := &sent{res: wire.NotifySent{Channel: "phone", ID: t.ID}}
		all = append(all, one)
		mm := m
		mm.Ack = cfg.expectAck()
		err := notify.WebPush(context.Background(), t, mm, pushTTL)
		switch {
		case errors.Is(err, notify.ErrGone):
			log.Printf("device %s no longer takes notifications; forgetting it", t.ID)
			tellSigner(cfg, "push.gone", map[string]string{"id": t.ID})
			cfg.forget()
			one.res.Gone = true
			one.res.Error = "The phone no longer takes notifications from SecondKey: turn them on again on its Passkeys page."
		case err != nil:
			log.Printf("push notification for %s to device %s failed: %v", what, t.ID, err)
			one.res.Error = err.Error()
		default:
			one.res.Accepted = true
			one.code = mm.Ack
			continue
		}
		cfg.dropAck(mm.Ack)
	}
	var wg sync.WaitGroup
	for _, one := range all {
		if !one.res.Accepted {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			one.res.Shown = cfg.awaitAck(one.code, ackWait)
			if one.res.Shown {
				one.res.AfterMS = max(time.Since(start).Milliseconds(), 1)
			} else {
				cfg.keepLate(one.code, one.res.ID)
			}
			tellSigner(cfg, "push.result", map[string]string{"id": one.res.ID, "shown": strconv.FormatBool(one.res.Shown)})
		}()
	}
	wg.Wait()
	out := make([]wire.NotifySent, 0, len(all))
	for _, one := range all {
		out = append(out, one.res)
	}
	return out
}

// tellSigner tells the signer something that needs no answer. A test swaps it.
var tellSigner = signerCall

func signerCall(cfg *settings, op string, args map[string]string) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, _ = signerd.Call(ctx, cfg.socket, &wire.RPCRequest{Op: op, Args: args})
}

// sendOthers sends a message to ntfy and Telegram, where configured, and says how each went.
func sendOthers(c wire.FrontendConfig, m notify.Message, what string) []wire.NotifySent {
	m.Ack = ""
	out := []wire.NotifySent{}
	if c.NtfyURL != "" {
		r := wire.NotifySent{Channel: "ntfy", Accepted: true}
		if err := notify.Ntfy(context.Background(), c.NtfyURL, c.NtfyToken, m); err != nil {
			log.Printf("ntfy notification for %s failed: %v", what, err)
			r.Accepted, r.Error = false, err.Error()
		}
		out = append(out, r)
	}
	if c.TelegramToken != "" {
		r := wire.NotifySent{Channel: "telegram", Accepted: true}
		if err := notify.Telegram(context.Background(), c.TelegramAPI, c.TelegramToken, c.TelegramChat, m); err != nil {
			log.Printf("telegram notification for %s failed: %v", what, err)
			r.Accepted, r.Error = false, err.Error()
		}
		out = append(out, r)
	}
	return out
}

// runTest sends the test the signer allowed and says how each channel went. The text is the
// fixed test text; nothing of the caller's is in it.
func runTest(cfg *settings, t wire.NotifyTest) wire.NotifyResult {
	cfg.forget()
	c := cfg.get(context.Background())
	m := notify.Test(c.PublicURL)
	res := wire.NotifyResult{Sent: []wire.NotifySent{}}
	if t.Channel == "" || t.Channel == "phone" {
		res.Sent = append(res.Sent, pushAll(cfg, c, m, "a test", t.Phone)...)
		if t.Phone == "" {
			res.Sent = append(res.Sent, wakeApps(cfg, c, wire.WakeTest, "a test")...)
		}
	}
	if t.Channel == "" || t.Channel == "backup" {
		res.Sent = append(res.Sent, sendOthers(c, m, "a test")...)
	}
	return res
}

// watchAlerts asks the signer now and then whether it found a login that no unlock accounts
// for, and tells the approver. The signer hands each finding out once.
func watchAlerts(ctx context.Context, cfg *settings) {
	t := time.NewTicker(15 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		resp, err := signerd.Call(cctx, cfg.socket, &wire.RPCRequest{Op: "alerts"})
		cancel()
		if err != nil || resp.Status != 200 {
			continue
		}
		var found []wire.Finding
		if json.Unmarshal(resp.Body, &found) != nil {
			continue
		}
		for i := range found {
			send(cfg, notify.Alert(&found[i], cfg.get(ctx).PublicURL), "finding "+found[i].ID)
		}
	}
}

func relay(w http.ResponseWriter, r *http.Request, socket string, cfg *settings) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
	if err != nil {
		writeJSON(w, 413, wire.ErrorBody{Error: "request body too large"})
		return
	}
	ts, _ := strconv.ParseInt(r.Header.Get(wire.HeaderTimestamp), 10, 64)
	sig, _ := base64.StdEncoding.DecodeString(r.Header.Get(wire.HeaderSignature))
	env := &wire.Envelope{
		Agent:     r.Header.Get(wire.HeaderAgent),
		Method:    r.Method,
		Path:      r.URL.RequestURI(),
		Body:      body,
		Timestamp: ts,
		Nonce:     r.Header.Get(wire.HeaderNonce),
		Signature: sig,
	}
	if env.Agent == "" || len(sig) == 0 || strings.ContainsAny(env.Path, "\r\n") {
		writeJSON(w, 401, wire.ErrorBody{Error: "unsigned request"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 75*time.Second)
	defer cancel()
	resp, err := signerd.Call(ctx, socket, &wire.RPCRequest{Op: "api", Envelope: env})
	if err != nil {
		writeJSON(w, 503, wire.ErrorBody{Error: "the signer is not reachable"})
		return
	}
	if r.Method == http.MethodPost && r.URL.Path == "/v1/notify/test" && resp.Status == http.StatusOK {
		// The signer allowed a test: send it, and answer with how it went.
		var t wire.NotifyTest
		if json.Unmarshal(resp.Body, &t) != nil {
			writeJSON(w, 502, wire.ErrorBody{Error: "the signer's answer could not be read"})
			return
		}
		writeJSON(w, 200, runTest(cfg, t))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(resp.Status)
	_, _ = w.Write(resp.Body)
	if r.Method == http.MethodPost && r.URL.Path == "/v1/requests" && resp.Status == http.StatusAccepted {
		go announce(cfg, resp.Body)
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
