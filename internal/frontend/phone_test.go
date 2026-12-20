package frontend

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func postFrame(h http.Handler, contentType string) int {
	r := httptest.NewRequest("POST", "/v1/phone", strings.NewReader("frame"))
	if contentType != "" {
		r.Header.Set("Content-Type", contentType)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w.Code
}

func TestAWebPageCannotSpendWhatThePhoneMayCall(t *testing.T) {
	limits := &phoneLimits{}
	h := phoneRoute("/nonexistent/signer.sock", limits)
	// What a page can post with no check beforehand: plain text, a form, or no type at all.
	for _, ct := range []string{"", "text/plain", "text/plain;charset=UTF-8", "application/x-www-form-urlencoded", "multipart/form-data; boundary=x", "application/json"} {
		for i := 0; i < 100; i++ {
			if got := postFrame(h, ct); got != http.StatusUnsupportedMediaType {
				t.Fatalf("type %q: status %d", ct, got)
			}
		}
	}
	// Nothing was spent: the phone's frame still gets through to the signer (here: not found).
	if got := postFrame(h, "application/octet-stream"); got != http.StatusBadGateway {
		t.Fatalf("a frame in the app's type: %d", got)
	}
	if !limits.direct.allow() {
		t.Fatal("the foreign posts used up the phone's calls")
	}
}

func TestStrangersOnOneWayCannotUseUpTheOtherWayOrTheCallsOfAKnownPhone(t *testing.T) {
	limits := &phoneLimits{}
	for limits.direct.allow() {
	}
	h := phoneRoute("/nonexistent/signer.sock", limits)
	if got := postFrame(h, "application/octet-stream"); got != http.StatusTooManyRequests {
		t.Fatalf("direct, spent: %d", got)
	}
	if !limits.relay.allow() {
		t.Fatal("the relay's calls were spent by posts to the front end")
	}
	// A frame the signer accepted goes back into the bucket it came from, and is counted in
	// the bucket of known phones.
	limits = &phoneLimits{}
	for i := 0; i < phoneBurst; i++ {
		limits.relay.allow()
	}
	limits.accepted(&limits.relay)
	if !limits.relay.allow() {
		t.Fatal("an accepted frame kept its token")
	}
	for i := 0; i < phoneBurst*3; i++ {
		limits.accepted(&limits.direct)
	}
	if limits.known.allow() {
		t.Fatal("the bucket of known phones has no end")
	}
}

func TestOnlyThisSitesNamesAreServedPages(t *testing.T) {
	site := "https://mac.tail1234.ts.net:8443"
	for host, want := range map[string]bool{
		"mac.tail1234.ts.net:8443": true, "MAC.tail1234.ts.net": true, "mac.tail1234.ts.net.": true,
		"localhost:8443": true, "127.0.0.1:8446": true, "[::1]:8443": true, "10.78.0.10:8443": true, "app.localhost": true,
		"":             true,
		"evil.example": false, "evil.example:8443": false, "mac.tail1234.ts.net.evil.example": false, "mac": false,
	} {
		if got := hostAllowed(host, site); got != want {
			t.Errorf("host %q: %v", host, got)
		}
	}
	// With no public address nothing is known, and nothing is refused.
	if !hostAllowed("evil.example", "") {
		t.Error("a site with no public_url refused a host")
	}
}

func TestAPageUnderAnotherNameIsRefusedButTheAgentAPIAndHealthAreNot(t *testing.T) {
	cfg := &settings{}
	cfg.cfg.PublicURL = "https://mac.example:8443"
	cfg.fetched = time.Now()
	h := hostGuard(cfg, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }))
	get := func(host, path string) int {
		r := httptest.NewRequest("GET", path, nil)
		r.Host = host
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	if got := get("evil.example:8443", "/ui/state"); got != http.StatusMisdirectedRequest {
		t.Errorf("a rebound page: %d", got)
	}
	if got := get("evil.example", "/"); got != http.StatusMisdirectedRequest {
		t.Errorf("the home page under another name: %d", got)
	}
	for _, path := range []string{"/healthz", "/v1/phone", "/v1/requests"} {
		if got := get("broker.internal:8443", path); got != http.StatusOK {
			t.Errorf("%s under the broker's own name: %d", path, got)
		}
	}
	if got := get("mac.example:8443", "/ui/state"); got != http.StatusOK {
		t.Errorf("the site's own name: %d", got)
	}
}
