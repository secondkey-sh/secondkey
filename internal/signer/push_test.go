package signer

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/secondkey-sh/secondkey/internal/wire"
)

func subscription(t *testing.T, endpoint string) string {
	t.Helper()
	ua, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	auth := make([]byte, 16)
	rand.Read(auth)
	b, _ := json.Marshal(map[string]any{"endpoint": endpoint, "expirationTime": nil, "keys": map[string]string{
		"p256dh": base64.RawURLEncoding.EncodeToString(ua.PublicKey().Bytes()),
		"auth":   base64.RawURLEncoding.EncodeToString(auth),
	}})
	return string(b)
}

func (f *fixture) passkeysView() wire.UIPasskeys {
	f.t.Helper()
	var v wire.UIPasskeys
	if status := f.ui("passkeys", wire.UIRequest{Token: f.token}, &v); status != 200 {
		f.t.Fatalf("passkeys: %d", status)
	}
	return v
}

func TestADeviceGetsNotificationsOnlyAfterAPasskeySignatureForIt(t *testing.T) {
	f := setup(t)
	v := f.passkeysView()
	if v.PushKey == "" || len(v.Pushes) != 0 {
		t.Fatalf("before: key %q, devices %v", v.PushKey, v.Pushes)
	}
	if got := f.core.FrontendConfig().Push; len(got) != 0 {
		t.Fatalf("the front end is told of devices before any: %v", got)
	}
	// The challenge names the device; a signature over it adds that device and no other.
	in := wire.UIRequest{Token: f.token, Action: "add_push", Text: subscription(t, "https://web.push.apple.com/QAbcdef")}
	var ch wire.UIChallenge
	if status := f.ui("act.begin", in, &ch); status != 200 {
		t.Fatalf("begin: %d", status)
	}
	if !strings.HasPrefix(ch.Intent, "secondkey-intent-v1\nadd-push\n") || len(ch.Intent) != len("secondkey-intent-v1\nadd-push\n")+64 {
		t.Fatalf("intent %q", ch.Intent)
	}
	if status := f.ui("act.finish", wire.UIRequest{Token: f.token, ChallengeID: ch.ChallengeID}, nil); status == 200 {
		t.Fatal("added with no signature")
	}
	if f.act(wire.UIRequest{Action: "add_push", Text: in.Text}) != 200 {
		t.Fatal("add failed")
	}
	v = f.passkeysView()
	if len(v.Pushes) != 1 || v.Pushes[0].Service != "Apple" || v.Pushes[0].By == "" {
		t.Fatalf("after: %+v", v.Pushes)
	}
	targets := f.core.FrontendConfig().Push
	if len(targets) != 1 || targets[0].Endpoint != "https://web.push.apple.com/QAbcdef" || !strings.HasPrefix(targets[0].Authorization, "vapid t=") {
		t.Fatalf("the front end's targets: %+v", targets)
	}
	if !strings.HasSuffix(targets[0].Authorization, ", k="+v.PushKey) {
		t.Error("the token is not for the key the page subscribes with")
	}
	// The key behind the tokens never goes to the front end.
	cfg, _ := json.Marshal(f.core.FrontendConfig())
	if raw := base64.StdEncoding.EncodeToString(f.core.st.Push.Key); strings.Contains(string(cfg), raw) || strings.Contains(string(cfg), `"key"`) {
		t.Fatal("the push key is in the front end's settings")
	}
	if !f.logged("push_added") {
		t.Error("no audit entry for the new device")
	}
	if f.act(wire.UIRequest{Action: "add_push", Text: in.Text}) == 200 {
		t.Error("the same device was added twice")
	}
	// Removing takes a signature too.
	if f.act(wire.UIRequest{Action: "remove_push", ID: v.Pushes[0].ID}) != 200 {
		t.Fatal("remove failed")
	}
	if len(f.passkeysView().Pushes) != 0 || len(f.core.FrontendConfig().Push) != 0 {
		t.Fatal("the device is still there")
	}
}

func TestOnlyAPushServiceOfAKnownBrowserMayBeSubscribed(t *testing.T) {
	f := setup(t)
	for _, e := range []string{"https://10.0.0.5/push", "http://web.push.apple.com/x", "https://evil.example/x", "https://localhost:8443/x"} {
		if f.act(wire.UIRequest{Action: "add_push", Text: subscription(t, e)}) == 200 {
			t.Errorf("%s was accepted", e)
		}
	}
	if f.act(wire.UIRequest{Action: "add_push", Text: `{"endpoint":"https://web.push.apple.com/x","keys":{"p256dh":"BAAA","auth":"x"}}`}) == 200 {
		t.Error("a subscription with bad keys was accepted")
	}
	for i := range maxPushes {
		if f.act(wire.UIRequest{Action: "add_push", Text: subscription(t, fmt.Sprintf("https://web.push.apple.com/d%d", i))}) != 200 {
			t.Fatalf("device %d refused", i)
		}
	}
	if f.act(wire.UIRequest{Action: "add_push", Text: subscription(t, "https://web.push.apple.com/one-more")}) == 200 {
		t.Error("more devices than the limit")
	}
}

func TestADeviceThePushServiceNoLongerKnowsIsForgotten(t *testing.T) {
	f := setup(t)
	if f.act(wire.UIRequest{Action: "add_push", Text: subscription(t, "https://web.push.apple.com/gone")}) != 200 {
		t.Fatal("add failed")
	}
	id := f.passkeysView().Pushes[0].ID
	if err := f.core.PushGone(id); err != nil {
		t.Fatal(err)
	}
	if len(f.core.FrontendConfig().Push) != 0 || !f.logged("push_gone") {
		t.Fatal("the device was not forgotten, or not logged")
	}
}

func (f *fixture) logged(event string) bool {
	for _, r := range f.events() {
		if r.Event == event {
			return true
		}
	}
	return false
}

func TestAPhoneThatStopsSayingItShowedNotificationsIsCounted(t *testing.T) {
	f := setup(t)
	if f.act(wire.UIRequest{Action: "add_push", Text: subscription(t, "https://web.push.apple.com/quiet")}) != 200 {
		t.Fatal("add failed")
	}
	id := f.passkeysView().Pushes[0].ID
	status := func() wire.NotifyPhone {
		var st wire.NotifyStatus
		if code := f.call("GET", "/v1/notify", nil, &st); code != 200 || len(st.Phones) != 1 {
			t.Fatalf("status %d, phones %v", code, st.Phones)
		}
		return st.Phones[0]
	}
	if p := status(); p.Service != "Apple" || p.Missed != 0 || p.Shown != 0 || p.Tried != 0 {
		t.Fatalf("a new phone: %+v", p)
	}
	for range 2 {
		if err := f.core.PushResult(id, false); err != nil {
			t.Fatal(err)
		}
	}
	if p := status(); p.Missed != 2 || p.Shown != 0 || p.Tried == 0 {
		t.Fatalf("after two it did not show: %+v", p)
	}
	if v := f.passkeysView().Pushes[0]; v.Missed != 2 {
		t.Errorf("the Passkeys page is not told: %+v", v)
	}
	if err := f.core.PushResult(id, true); err != nil {
		t.Fatal(err)
	}
	if p := status(); p.Missed != 0 || p.Shown != f.clock.Unix() {
		t.Fatalf("after one it showed: %+v", p)
	}
	if err := f.core.PushResult("nosuchdevice", false); err != nil {
		t.Errorf("a device that is gone: %v", err)
	}
}

func TestATestNotificationIsAllowedOnceInHalfAMinuteForEachWayAndIsLogged(t *testing.T) {
	f := setup(t)
	var got wire.NotifyTest
	if code := f.call("POST", "/v1/notify/test", wire.NotifyTest{Channel: "phone"}, &got); code != 200 || got.Channel != "phone" {
		t.Fatalf("a test to the phones: %d %+v", code, got)
	}
	if !f.logged("notify_test") {
		t.Error("the test is not in the audit log")
	}
	if code := f.call("POST", "/v1/notify/test", wire.NotifyTest{Channel: "phone"}, nil); code != 429 {
		t.Errorf("a second test at once: %d", code)
	}
	if code := f.call("POST", "/v1/notify/test", wire.NotifyTest{}, nil); code != 429 {
		t.Errorf("a test of every way, while the phones had theirs: %d", code)
	}
	if code := f.call("POST", "/v1/notify/test", wire.NotifyTest{Channel: "backup"}, nil); code != 200 {
		t.Errorf("the backup has its own turn: %d", code)
	}
	if code := f.call("POST", "/v1/notify/test", wire.NotifyTest{Channel: "everyone"}, nil); code != 400 {
		t.Errorf("an unknown way: %d", code)
	}
	f.clock = f.clock.Add(testEvery + time.Second)
	if code := f.call("POST", "/v1/notify/test", wire.NotifyTest{}, nil); code != 200 {
		t.Errorf("after the wait: %d", code)
	}
}

func TestThePasskeysPageMayTestOnlyTheSignedInPersonsOwnDevice(t *testing.T) {
	f := setup(t)
	if f.act(wire.UIRequest{Action: "add_push", Text: subscription(t, "https://web.push.apple.com/mine")}) != 200 {
		t.Fatal("add failed")
	}
	id := f.passkeysView().Pushes[0].ID
	if status := f.ui("push.test", wire.UIRequest{Token: "not-a-session", ID: id}, nil); status == 200 {
		t.Fatal("a test without a sign-in")
	}
	if status := f.ui("push.test", wire.UIRequest{Token: f.token, ID: "someoneelses"}, nil); status != 409 {
		t.Errorf("a device that is not theirs: %d", status)
	}
	var got wire.NotifyTest
	if status := f.ui("push.test", wire.UIRequest{Token: f.token, ID: id}, &got); status != 200 || got.Phone != id || got.Channel != "phone" {
		t.Fatalf("their own device: %d %+v", status, got)
	}
	if status := f.ui("push.test", wire.UIRequest{Token: f.token, ID: id}, nil); status != 429 {
		t.Errorf("again at once: %d", status)
	}
}
