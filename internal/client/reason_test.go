package client

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/secondkey-sh/secondkey/internal/wire"
)

func TestAReasonIsSentAndCheckedWithNothingHiddenInIt(t *testing.T) {
	a, b, fp := testAgent(t)
	created := time.Now().UTC().Truncate(time.Second)
	b.mu.Lock()
	b.answers["POST /v1/requests"] = &wire.RequestView{ID: "0123456789ab", Status: "pending", Hosts: []string{"web1"}, User: "root", Duration: "1h0m0s", Created: created}
	b.mu.Unlock()
	// A family emoji, which holds joiners, and a character that turns the text after it around.
	id, _, err := a.begin("fleet", "1h", "deploy \U0001F468\u200d\U0001F469 to web1\u202e", []string{"web1"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	var sent wire.RequestCreate
	if err := json.Unmarshal(b.waitFor(t, "POST /v1/requests"), &sent); err != nil {
		t.Fatal(err)
	}
	if _, hidden := wire.FindHidden(sent.Reason); hidden || !strings.HasPrefix(sent.Reason, "deploy \U0001F468\U0001F469 to web1") {
		t.Errorf("sent the reason %q", sent.Reason)
	}
	// What the Mac holds the approval against is what it sent, so the hash still agrees.
	a.mu.Lock()
	p := a.pend[id]
	a.mu.Unlock()
	if p == nil || p.asked.Reason != sent.Reason {
		t.Errorf("remembered %+v, sent %q (key %s)", p, sent.Reason, fp)
	}
}

func TestAnUnlockThatEndedBeforeTheMacFetchedItSaysSo(t *testing.T) {
	a, b, _ := testAgent(t)
	view := &wire.RequestView{ID: "0123456789ab", Status: "approved", Grant: &wire.GrantView{ID: "0123456789ab", Key: "fleet", Approver: "ivan"}}
	err := a.accept(view, &pendingUnlock{id: "0123456789ab", key: "fleet"}, []byte("wrapped"))
	if !errors.Is(err, ErrDenied) || !strings.Contains(err.Error(), "ended before this Mac fetched it") {
		t.Errorf("the person is told: %v", err)
	}
	// The broker did nothing wrong, so the Mac does not report a bad approval.
	if b.asked("POST /v1/keys/fleet/refused") {
		t.Error("the Mac told the broker that it refused the approval")
	}
}
