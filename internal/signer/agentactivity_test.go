package signer

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/secondkey-sh/secondkey/internal/wire"
)

// activityOf is what the Mac called agent is told of its history, of one key when key is set.
func (f *fixture) activityOf(agent, key string) (int, wire.AgentActivity) {
	f.t.Helper()
	path := "/v1/activity"
	if key != "" {
		path += "?key=" + key
	}
	var out wire.AgentActivity
	signer := f.agent
	if agent == "other" {
		signer = f.other
	}
	return f.callAs(agent, signer, "GET", path, nil, &out), out
}

func TestAMacIsToldItsOwnRequestsAndNeverAnotherMacs(t *testing.T) {
	f := setup(t)
	f.readyKey("fleet")
	_, v, _ := f.unlock("fleet")
	if status := f.approve(v.ID, "10m"); status != 200 {
		t.Fatalf("approve: %d", status)
	}
	_, pub := newKey(t)
	// The other Mac asks for something the policy gives it no rule for: a story of its own.
	if status := f.asOther("POST", "/v1/requests", wire.RequestCreate{Hosts: []string{"vm1"}, User: "root", Mode: "session", PublicKey: pub}, nil); status != 403 {
		t.Fatalf("the other Mac's request: %d, want 403", status)
	}

	status, mine := f.activityOf("ops-agent", "")
	if status != 200 || len(mine.Stories) == 0 {
		t.Fatalf("the Mac's Activity: %d, %+v", status, mine)
	}
	for _, st := range mine.Stories {
		if st.Agent != "ops-agent" {
			t.Errorf("ops-agent is told of a request of %q: %+v", st.Agent, st)
		}
	}
	first := mine.Stories[0]
	if first.ID != v.ID || first.Key != "fleet" || first.Status != "live" || first.Approver != "ivan" || !first.Passkey || first.Granted != 600 {
		t.Errorf("the unlock is told as %+v", first)
	}
	if !slices.Equal(mine.Keys, []string{"fleet"}) {
		t.Errorf("the Mac may filter by %v, want its one key", mine.Keys)
	}

	status, theirs := f.activityOf("other", "")
	if status != 200 || len(theirs.Stories) != 1 || theirs.Stories[0].Agent != "other" || theirs.Stories[0].Status != "refused" || len(theirs.Keys) != 0 {
		t.Fatalf("the other Mac's Activity: %d, %+v", status, theirs)
	}
	b, _ := json.Marshal(theirs)
	for _, no := range []string{v.ID, "fleet", "ops-agent", "ivan"} {
		if strings.Contains(string(b), no) {
			t.Errorf("the other Mac is told %q of a request that is not its own:\n%s", no, b)
		}
	}
	// No fingerprint and no serial, as for a phone.
	b, _ = json.Marshal(mine)
	for _, no := range []string{"SHA256:", "fingerprint", "serial"} {
		if strings.Contains(string(b), no) {
			t.Errorf("a Mac's Activity has %q in it:\n%s", no, b)
		}
	}
}

func TestAMacsActivityOfOneKeyHoldsOnlyThatKeysStories(t *testing.T) {
	f := setup(t)
	f.readyKey("fleet")
	f.readyKey("crown")
	f.unlock("fleet")
	_, crown, _ := f.unlock("crown")

	status, of := f.activityOf("ops-agent", "crown")
	if status != 200 || len(of.Stories) == 0 {
		t.Fatalf("the Activity of crown: %d, %+v", status, of)
	}
	for _, st := range of.Stories {
		if st.Key != "crown" {
			t.Errorf("asked for crown, told of %+v", st)
		}
	}
	if of.Stories[0].ID != crown.ID {
		t.Errorf("the newest story of crown is %s, want %s", of.Stories[0].ID, crown.ID)
	}
	// The filter still offers every key of the Mac's history.
	if !slices.Equal(of.Keys, []string{"crown", "fleet"}) {
		t.Errorf("the keys to filter by are %v", of.Keys)
	}
	if status, _ := f.activityOf("ops-agent", "..%2Fcrown"); status != 400 {
		t.Errorf("a key that is no name: %d, want 400", status)
	}
}

func TestAMacsActivityIsRefusedWithoutItsSignatureAndOnlyReads(t *testing.T) {
	f := setup(t)
	f.readyKey("fleet")
	_, v, _ := f.unlock("fleet")

	stranger, _ := newKey(t)
	if status, _ := f.core.HandleAPI(context.Background(), f.envelope("ops-agent", stranger, "GET", "/v1/activity", nil)); status != 401 {
		t.Errorf("another key's signature: got %d, want 401", status)
	}
	// One Mac's key does not read as another Mac.
	if status, _ := f.core.HandleAPI(context.Background(), f.envelope("ops-agent", f.other, "GET", "/v1/activity", nil)); status != 401 {
		t.Errorf("the other Mac signing as ops-agent: got %d, want 401", status)
	}
	// Only a read: nothing else answers at that path, the log gains no entry, and the request
	// that waits still waits.
	for _, method := range []string{"POST", "PUT", "DELETE"} {
		if status := f.call(method, "/v1/activity", map[string]string{"request": v.ID}, nil); status != 404 {
			t.Errorf("%s /v1/activity: got %d, want 404", method, status)
		}
	}
	before := len(f.events())
	status, act := f.activityOf("ops-agent", "")
	if status != 200 || len(act.Stories) == 0 || act.Stories[0].ID != v.ID || act.Stories[0].Status != "pending" {
		t.Fatalf("the Activity: %d, %+v", status, act)
	}
	if after := len(f.events()); after != before {
		t.Errorf("reading wrote %d entries to the audit log", after-before)
	}
}

func TestAMacsActivityStaysWithinItsLimitHoweverLongTheLog(t *testing.T) {
	f := setup(t)
	long := strings.Repeat("a reason as long as the agent may give <&> ", 12)[:500]
	f.core.mu.Lock()
	for i := range 1200 {
		agent := "ops-agent"
		if i%3 == 2 {
			agent = "other"
		}
		f.core.log.Append("request_created", map[string]any{
			"request": fmt.Sprintf("%012x", i), "agent": agent, "user": "root", "mode": "key", "hosts": []string{"vm1", "vm2"},
			"reason": long, "duration": "1h0m0s", "key": "fleet",
		})
	}
	for range 40 {
		f.core.log.Append("key_signature", map[string]any{"grant": fmt.Sprintf("%012x", 1198), "host": "vm1", "user": "root"})
	}
	f.core.mu.Unlock()

	status, act := f.activityOf("ops-agent", "")
	b, _ := json.Marshal(act)
	if status != 200 || len(b) > wire.MaxAgentActivity || !act.More || len(act.Stories) < 100 || len(act.Stories) > maxStories {
		t.Fatalf("the Mac is sent %d stories in %d bytes, more: %t (%d)", len(act.Stories), len(b), act.More, status)
	}
	// Newest first, each whole, none of the other Mac's among them.
	if act.Stories[0].ID != fmt.Sprintf("%012x", 1198) {
		t.Errorf("the stories start with %s", act.Stories[0].ID)
	}
	for i, st := range act.Stories {
		if st.Agent != "ops-agent" || st.Reason != long || len(st.Hosts) != 2 {
			t.Fatalf("story %d: %+v", i, st)
		}
	}
	if got := act.Stories[0]; got.Signatures != 40 || len(got.Logins) != wire.MaxPhoneLogins {
		t.Errorf("a busy story is told with %d logins of %d", len(got.Logins), got.Signatures)
	}
}
