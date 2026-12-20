package notify

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/secondkey-sh/secondkey/internal/wire"
)

// startRelay runs the relay itself (relay/src/relay.js) on this machine in Node, with a stand-in
// for Apple that writes what it was sent to a file. So the front end is held against the code
// that runs at Cloudflare, not against a copy of what it is thought to do.
func startRelay(t *testing.T) (base, sent string) {
	t.Helper()
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed; the relay is not checked")
	}
	sent = filepath.Join(t.TempDir(), "sent.jsonl")
	cmd := exec.Command(node, "../../relay/test/serve.mjs", "0", sent)
	cmd.Stderr = os.Stderr
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	line, err := bufio.NewReader(out).ReadString('\n')
	if err != nil || !strings.HasPrefix(line, "ready ") {
		t.Fatalf("the relay did not start: %q %v", line, err)
	}
	return "http://127.0.0.1:" + strings.TrimSpace(strings.TrimPrefix(line, "ready ")), sent
}

func TestTheRelaysOwnTestsPass(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed; the relay is not checked")
	}
	if out, err := exec.Command(node, "--test", "../../relay/test/").CombinedOutput(); err != nil {
		t.Fatalf("node --test relay/test/: %v\n%s", err, out)
	}
}

func TestAWakeReachesThePhoneAsTheRelaysFixedWordsAndNothingOfTheRequest(t *testing.T) {
	relay, sent := startRelay(t)
	phone := wire.PhoneWake{Name: "iphone", Address: strings.Repeat("ab", 32), Env: wire.PushSandbox}
	if err := Wake(context.Background(), relay, phone, wire.WakeRequest); err != nil {
		t.Fatalf("wake: %v", err)
	}
	if err := Wake(context.Background(), relay, phone, wire.WakeTest); err != nil {
		t.Fatalf("test: %v", err)
	}
	raw, err := os.ReadFile(sent)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 2 {
		t.Fatalf("Apple was sent %d notifications, want 2:\n%s", len(lines), raw)
	}
	var got struct{ Apple, Address, Topic, Title, Body string }
	if err := json.Unmarshal([]byte(lines[0]), &got); err != nil {
		t.Fatal(err)
	}
	if got.Apple != "api.sandbox.push.apple.com" || got.Address != phone.Address || got.Topic != "ai.secondstack.secondkey" {
		t.Errorf("the notification went to %+v", got)
	}
	if got.Title != "SecondKey" || got.Body != "A request is waiting for your approval." {
		t.Errorf("the phone is shown %q / %q", got.Title, got.Body)
	}
	// The phone's name is the broker's and stays there.
	if strings.Contains(string(raw), "iphone") {
		t.Error("the relay was told the phone's name")
	}
}

func TestAnAddressAppleNoLongerKnowsIsReportedAsGone(t *testing.T) {
	relay, _ := startRelay(t)
	gone := wire.PhoneWake{Name: "iphone", Address: "dead" + strings.Repeat("ab", 30), Env: wire.PushProduction}
	if err := Wake(context.Background(), relay, gone, wire.WakeRequest); !errors.Is(err, ErrGone) {
		t.Fatalf("got %v, want ErrGone", err)
	}
	// What the relay itself refuses is an error, and not a reason to forget the phone.
	bad := wire.PhoneWake{Name: "iphone", Address: "abcd", Env: wire.PushProduction}
	if err := Wake(context.Background(), relay, bad, wire.WakeRequest); err == nil || errors.Is(err, ErrGone) {
		t.Fatalf("got %v, want a refusal that is not ErrGone", err)
	}
	if err := Wake(context.Background(), relay, wire.PhoneWake{Address: strings.Repeat("ab", 32), Env: wire.PushProduction}, "alert"); err == nil {
		t.Fatal("the relay took a kind it has no words for")
	}
}

func TestTheRelayIsAskedWhereThePolicySaysAndNowhereItSendsOn(t *testing.T) {
	asked := 0
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { asked++ }))
	defer other.Close()
	relay := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/v1/wake", http.StatusTemporaryRedirect)
	}))
	defer relay.Close()
	phone := wire.PhoneWake{Name: "iphone", Address: strings.Repeat("ab", 32), Env: wire.PushProduction}
	if err := Wake(context.Background(), relay.URL, phone, wire.WakeRequest); err == nil {
		t.Error("a redirect counted as the phone being told")
	}
	if asked != 0 {
		t.Error("the phone's address was sent on to where the relay pointed")
	}
}

func TestEveryKindTheFrontEndAsksForIsOneTheRelayHasWordsFor(t *testing.T) {
	relay, sent := startRelay(t)
	phone := wire.PhoneWake{Name: "iphone", Address: strings.Repeat("ab", 32), Env: wire.PushProduction}
	kinds := []string{wire.WakeRequest, wire.WakeTest, wire.WakeKey, wire.WakeSite, wire.WakeFinding,
		wire.WakeOver(wire.WakeRequest), wire.WakeOver(wire.WakeKey), wire.WakeOver(wire.WakeSite)}
	for _, kind := range kinds {
		if err := Wake(context.Background(), relay, phone, kind); err != nil {
			t.Errorf("%s: %v", kind, err)
		}
	}
	raw, _ := os.ReadFile(sent)
	if n := strings.Count(string(raw), "\n"); n != len(kinds) {
		t.Fatalf("Apple was sent %d notifications, want %d:\n%s", n, len(kinds), raw)
	}
}

func TestARelayThatDoesNotKnowAKindYetIsAFailureAndNotAPhoneGone(t *testing.T) {
	// What a relay deployed before the kind was added answers.
	old := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"kind is request or test"}`))
	}))
	defer old.Close()
	phone := wire.PhoneWake{Name: "iphone", Address: strings.Repeat("ab", 32), Env: wire.PushProduction}
	err := Wake(context.Background(), old.URL, phone, wire.WakeSite)
	if err == nil || errors.Is(err, ErrGone) || !strings.Contains(err.Error(), "deployed again") {
		t.Fatalf("got %v, want a failure that says the relay is to be deployed again", err)
	}
}

func TestAPlainHttpRelayAwayFromThisMacIsNotAsked(t *testing.T) {
	err := Wake(context.Background(), "http://relay.example.com", wire.PhoneWake{Address: strings.Repeat("ab", 32), Env: "production"}, wire.WakeRequest)
	if err == nil || !strings.Contains(err.Error(), "https") {
		t.Fatalf("a call went out over plain http: %v", err)
	}
}
