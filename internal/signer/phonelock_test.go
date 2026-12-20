package signer

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/secondkey-sh/secondkey/internal/audit"
	"github.com/secondkey-sh/secondkey/internal/channel"
	"github.com/secondkey-sh/secondkey/internal/wire"
)

// unlocked is a key unlocked with ivan's passkey, as the local agent asked for it.
func (f *fixture) unlocked(key string) string {
	f.t.Helper()
	_, v, _ := f.unlock(key)
	if status := f.approve(v.ID, ""); status != 200 {
		f.t.Fatalf("approve %s: %d", key, status)
	}
	return v.ID
}

// lockEntries is the phone_lock entries of the audit log.
func (f *fixture) lockEntries() []audit.Record {
	var out []audit.Record
	for _, e := range f.events() {
		if e.Event == "phone_lock" {
			out = append(out, e)
		}
	}
	return out
}

func TestAPhoneLocksAKeyWithATapAndEveryUnlockOfThatKeyEndsAndNoOther(t *testing.T) {
	f := setup(t)
	f.readyKey("fleet")
	f.readyKey("crown")
	p := f.pairPhone("iphone")
	f.allowPhone(p)

	first := f.unlocked("fleet")
	second := f.unlocked("fleet")
	other := f.unlocked("crown")
	// A request that waits is not the lock's business: Face ID denies those.
	_, waits, _ := f.unlock("fleet")
	// And one started on the approval site that the Mac has not taken up yet.
	if status := f.act(wire.UIRequest{Action: "open", Key: "fleet", Duration: "1h"}); status != 200 {
		t.Fatalf("open: %d", status)
	}
	var opened string
	for id, g := range f.core.st.Grants {
		if g.Open && g.Key == "fleet" {
			opened = id
		}
	}

	live := f.liveIDs()
	if !live[first] || !live[second] || !live[other] || !live[opened] {
		t.Fatalf("live before the lock: %v", live)
	}
	n, err := p.Lock("ops-agent", "fleet")
	if err != nil || n != 3 {
		t.Fatalf("the phone locked fleet: %d unlocks ended, %v; want 3", n, err)
	}
	live = f.liveIDs()
	if live[first] || live[second] || live[opened] {
		t.Fatalf("an unlock of fleet is still listed to the Mac after the lock: %v", live)
	}
	if !live[other] {
		t.Fatal("locking fleet ended an unlock of crown")
	}
	if f.core.st.Requests[waits.ID].Status != StatusPending {
		t.Errorf("the lock decided a request that waits: %s", f.core.st.Requests[waits.ID].Status)
	}
	keys, _ := p.Keys("", 0)
	if k := keyOf(t, keys, "fleet"); k.Unlocked || k.Opened {
		t.Errorf("after the lock the phone is told fleet is %+v", k)
	}
	if k := keyOf(t, keys, "crown"); !k.Unlocked {
		t.Errorf("after locking fleet the phone is told crown is %+v", k)
	}
	// The Activity says who ended them, with no Face ID and no passkey.
	st := f.stories()
	for _, id := range []string{first, second, opened} {
		if s := st[id]; s.Status != "revoked" || s.EndedBy != "a tap on iphone" {
			t.Errorf("the Activity tells %s as %s by %q", id, s.Status, s.EndedBy)
		}
	}

	// Again: nothing is left to end, and that is no error.
	if n, err := p.Lock("ops-agent", "fleet"); err != nil || n != 0 {
		t.Errorf("a second lock ended %d (%v)", n, err)
	}
	// Names are checked for shape, and a key of another Mac, or none, is not found.
	if err := p.Call("lock", wire.PhoneLock{Agent: "ops-agent", Key: "../fleet"}, nil); err == nil {
		t.Error("a lock of a key that is not a name was taken")
	} else {
		wantStatus(t, "a key that is not a name", err, 400)
	}
	_, err = p.Lock("other", "crown")
	wantStatus(t, "crown on a Mac that does not have it", err, 404)
	_, err = p.Lock("ops-agent", "nothing")
	wantStatus(t, "a key that does not exist", err, 404)
	if !f.liveIDs()[other] {
		t.Error("a refused lock ended crown")
	}
}

func TestAPhoneNoPasskeyAllowedCannotLockAKey(t *testing.T) {
	f := setup(t)
	f.readyKey("fleet")
	p := f.pairPhone("iphone")
	id := f.unlocked("fleet")
	logged := len(f.events())

	_, err := p.Lock("ops-agent", "fleet")
	wantStatus(t, "a lock from a phone no passkey allowed", err, 403)
	if !f.liveIDs()[id] || len(f.events()) != logged {
		t.Fatal("a phone no passkey allowed ended an unlock, or wrote to the audit log")
	}

	// Allowed, and then removed on the Passkeys page: refused again.
	f.allowPhone(p)
	if status := f.act(wire.UIRequest{Action: "remove_phone", ID: "iphone", Code: p.Code()}); status != 200 {
		t.Fatalf("remove: %d", status)
	}
	_, err = p.Lock("ops-agent", "fleet")
	wantStatus(t, "a lock from a phone that was removed", err, 401)
	if !f.liveIDs()[id] {
		t.Fatal("a removed phone ended an unlock")
	}
}

func TestALockFromAPhoneIsInTheAuditLogNamingThePhoneAndNoFaceID(t *testing.T) {
	f := setup(t)
	f.readyKey("fleet")
	p := f.pairPhone("iphone")
	f.allowPhone(p)
	id := f.unlocked("fleet")

	frame, open, err := p.Frame("lock", wire.PhoneLock{Agent: "ops-agent", Key: "fleet"})
	if err != nil {
		t.Fatal(err)
	}
	answer, err := f.carry(frame)
	if err != nil {
		t.Fatal(err)
	}
	if reply, err := open(answer); err != nil || reply.Status != 200 {
		t.Fatalf("lock: %+v %v", reply, err)
	}

	entries := f.lockEntries()
	if len(entries) != 1 {
		t.Fatalf("%d phone_lock entries, want 1", len(entries))
	}
	e := entries[0].Data
	if e["phone"] != "iphone" || e["code"] != p.Code() || e["agent"] != "ops-agent" || e["key"] != "fleet" || e["face_id"] != false ||
		strings.Join(toStrings(e["grants"]), ",") != id {
		t.Fatalf("the audit log has the lock as %v", e)
	}
	if _, ok := e["passkey"]; ok {
		t.Error("a lock from a phone is logged as if a passkey signed it")
	}
	// The device key's signature over the call, with what it covers: anyone can check it.
	dev, _ := e["device"].(map[string]any)
	b64 := func(k string) []byte { b, _ := base64.StdEncoding.DecodeString(dev[k].(string)); return b }
	ts, _ := dev["ts"].(float64)
	req := &channel.Request{Phone: "iphone", Op: dev["op"].(string), Body: []byte(dev["body"].(string)), Time: int64(ts), Nonce: dev["nonce"].(string), Reply: b64("reply"), Signature: b64("signature")}
	if req.Op != "lock" || channel.Verify(b64("device_key"), req) != nil || channel.Verify(p.DeviceKey(), req) != nil {
		t.Fatalf("the device key's signature in the audit log does not check: %v", dev)
	}
	var body wire.PhoneLock
	if json.Unmarshal(req.Body, &body) != nil || body.Key != "fleet" || body.Agent != "ops-agent" {
		t.Fatalf("the signed body in the audit log is %q", req.Body)
	}

	// Each unlock ended names a tap on the phone: not Face ID, not a passkey, not the console.
	var released bool
	for _, r := range f.events() {
		if r.Event != "released" || r.Data["grant"] != id {
			continue
		}
		released = true
		if r.Data["by"] != wire.PhoneLocker("iphone") || r.Data["phone"] != "iphone" || r.Data["by"] == wire.PhoneApprover("iphone") {
			t.Errorf("the unlock's end is logged as %v", r.Data)
		}
		if _, ok := r.Data["passkey"]; ok {
			t.Errorf("the unlock's end carries a passkey's evidence: %v", r.Data)
		}
	}
	if !released {
		t.Fatal("the audit log does not say the unlock ended")
	}
	// The lock's entry comes before the unlock's end.
	var order []string
	for _, r := range f.events() {
		if r.Event == "phone_lock" || (r.Event == "released" && r.Data["grant"] == id) {
			order = append(order, r.Event)
		}
	}
	if !slices.Equal(order, []string{"phone_lock", "released"}) {
		t.Errorf("the audit log has %v", order)
	}
}

func toStrings(v any) []string {
	var out []string
	list, _ := v.([]any)
	for _, x := range list {
		s, _ := x.(string)
		out = append(out, s)
	}
	return out
}

func TestALockFromAPhoneUnlocksNothingAndAllowsNothing(t *testing.T) {
	f := setup(t)
	f.readyKey("fleet")
	p := f.pairPhone("iphone")
	f.allowPhone(p)
	_, waits, _ := f.unlock("fleet")
	grants := len(f.core.st.Grants)

	if n, err := p.Lock("ops-agent", "fleet"); err != nil || n != 0 {
		t.Fatalf("lock of a locked key: %d %v", n, err)
	}
	if len(f.core.st.Grants) != grants || f.core.st.Requests[waits.ID].Status != StatusPending {
		t.Fatal("a lock made a grant or decided a request")
	}
	for _, e := range f.events() {
		switch e.Event {
		case "approved", "denied", "grant_opened", "half_released":
			t.Errorf("a lock wrote %s: %v", e.Event, e.Data)
		}
	}
	// Nothing of the lock reads as an approval: the call it signed is no intent, and Face ID's
	// key signed nothing.
	b, _ := json.Marshal(f.lockEntries())
	if strings.Contains(string(b), "secondkey-intent") {
		t.Errorf("a lock's entry holds an intent: %s", b)
	}
	// A body with more in it is refused, so a lock cannot be made to carry an approval.
	for _, extra := range []map[string]any{
		{"agent": "ops-agent", "key": "fleet", "id": waits.ID},
		{"agent": "ops-agent", "key": "fleet", "seconds": 60},
		{"agent": "ops-agent", "key": "fleet", "proof": map[string]any{"intent": "x"}},
	} {
		err := p.Call("lock", extra, nil)
		wantStatus(t, "a lock with more in it", err, 400)
	}
	if f.core.st.Requests[waits.ID].Status != StatusPending {
		t.Fatal("a lock decided a request")
	}
	// Face ID's challenge, approval or denial is not answered by a lock's call either: the phone
	// still approves the waiting request with Face ID, as before.
	w := waiting(t, p)
	if err := p.Approve(&w.Request, 0); err != nil {
		t.Fatalf("approve after a lock: %v", err)
	}
	if g := f.core.st.Grants[waits.ID]; g == nil || g.Approver != wire.PhoneApprover("iphone") {
		t.Fatal("the approval after a lock is not Face ID's")
	}
}

func TestAReplayedOrStaleLockFromAPhoneIsRefused(t *testing.T) {
	f := setup(t)
	f.readyKey("fleet")
	p := f.pairPhone("iphone")
	f.allowPhone(p)
	f.unlocked("fleet")

	frame, open, err := p.Frame("lock", wire.PhoneLock{Agent: "ops-agent", Key: "fleet"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.carry(frame); err != nil {
		t.Fatal(err)
	}
	// The same frame again, after the key was unlocked again: refused, and the new unlock stays.
	id := f.unlocked("fleet")
	again, err := f.carry(frame)
	if err != nil {
		t.Fatal(err)
	}
	if reply, err := open(again); err != nil || reply.Status != 401 || !strings.Contains(string(reply.Body), "replayed") {
		t.Fatalf("the replayed lock was answered %+v (%v)", reply, err)
	}
	if !f.liveIDs()[id] {
		t.Fatal("a replayed lock ended a later unlock")
	}
	if n := len(f.lockEntries()); n != 1 {
		t.Fatalf("%d phone_lock entries after a replay, want 1", n)
	}

	// A call made more than a minute from the signer's clock is refused.
	p.Now = func() time.Time { return f.clock.Add(-61 * time.Second) }
	_, err = p.Lock("ops-agent", "fleet")
	wantStatus(t, "a lock made more than a minute ago", err, 401)
	p.Now = func() time.Time { return f.clock.Add(61 * time.Second) }
	_, err = p.Lock("ops-agent", "fleet")
	wantStatus(t, "a lock dated more than a minute ahead", err, 401)
	if !f.liveIDs()[id] {
		t.Fatal("a stale lock ended an unlock")
	}

	// A call with its body changed after the device key signed it is refused.
	p.Now = func() time.Time { return f.clock }
	req := &channel.Request{Phone: "iphone", Op: "lock", Body: []byte(`{"agent":"ops-agent","key":"crown"}`), Time: f.clock.Unix(), Nonce: "00112233445566778899aabbccddeeff", Reply: make([]byte, 32)}
	digest := sha256.Sum256(req.SigningBytes())
	req.Signature = digest[:] // not the device key's
	status, _ := f.core.phoneCall(t.Context(), req)
	if status != 401 || !f.liveIDs()[id] {
		t.Fatalf("a lock the device key did not sign: %d", status)
	}
}

// One long wait serves both lists: the list names the keys as they are, so an app that waits on
// the list hears that a key was unlocked or locked, and then reads the keys with no wait.
func TestAPhoneWaitingOnItsListHearsThatTheKeysChanged(t *testing.T) {
	f := setup(t)
	f.readyKey("fleet")
	p := f.pairPhone("iphone")
	if list, _ := p.List("", 0); list.KeysHave != "" {
		t.Fatalf("a phone no passkey allowed is told the keys' name %q", list.KeysHave)
	}
	f.allowPhone(p)
	list, err := p.List("", 0)
	keys, _ := p.Keys("", 0)
	if err != nil || list.KeysHave == "" || list.KeysHave != keys.Have {
		t.Fatalf("the list names the keys %q, the keys are %q (%v)", list.KeysHave, keys.Have, err)
	}
	id := f.unlocked("fleet")
	done := make(chan wire.PhoneList)
	go func() {
		out, err := p.List(func() string { l, _ := p.List("", 0); return l.Have }(), 20)
		if err != nil {
			t.Error(err)
		}
		done <- out
	}()
	time.Sleep(100 * time.Millisecond)
	if status := f.act(wire.UIRequest{Action: "revoke", ID: id}); status != 200 {
		t.Fatalf("lock: %d", status)
	}
	select {
	case out := <-done:
		after, _ := p.Keys("", 0)
		if len(out.Requests) != 0 || out.KeysHave != after.Have || out.KeysHave == keys.Have {
			t.Fatalf("after the lock the list is %+v, the keys %q", out, after.Have)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("a phone that waits on its list is not told that a key was locked")
	}
}
