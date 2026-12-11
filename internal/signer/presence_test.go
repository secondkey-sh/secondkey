package signer

import (
	"testing"
	"time"

	"github.com/secondkey-sh/secondkey/internal/wire"
)

func TestThePhoneWaitsForTouchIDOnlyWhileThePersonIsAtTheMacAndTouchIDCanApprove(t *testing.T) {
	f := setup(t)
	f.readyKey("fleet")
	here := func(on bool) {
		if status := f.call("POST", "/v1/presence", wire.Presence{Here: on}, nil); status != 200 {
			t.Fatalf("presence: %d", status)
		}
	}
	holds := func() int {
		_, v, _ := f.unlock("fleet")
		f.call("DELETE", "/v1/requests/"+v.ID, nil, nil)
		return v.NotifyAfter
	}

	here(true)
	if n := holds(); n != 0 {
		t.Errorf("held %ds with no Touch ID allowed", n)
	}
	f.allowTouchID(newTouchIDKey(t))
	if n := holds(); n != int(notifyHold/time.Second) {
		t.Errorf("held %ds at the Mac with Touch ID allowed, want %s", n, notifyHold)
	}
	here(false)
	if n := holds(); n != 0 {
		t.Errorf("held %ds with the person away", n)
	}
	// The app stops saying so (it quit, the Mac slept): away, after a while.
	here(true)
	f.clock = f.clock.Add(presenceFor + time.Second)
	if n := holds(); n != 0 {
		t.Errorf("held %ds after the Mac stopped saying the person is there", n)
	}
	// Nor for a key Touch ID cannot approve yet.
	here(true)
	f.core.st.Keys["fleet"].Secret = nil
	if n := holds(); n != 0 {
		t.Errorf("held %ds for a key with no Touch ID copy", n)
	}
}

func TestThePhoneAlsoWaitsWhileThePersonIsAtAnotherMacWhoseTouchIDCanApproveTheRequest(t *testing.T) {
	f := setup(t)
	f.readyKey("fleet")
	// The Mac that asks says nothing: the person is at the Mac "other".
	here := func(on bool) {
		if status := f.asOther("POST", "/v1/presence", wire.Presence{Here: on}, nil); status != 200 {
			t.Fatalf("presence: %d", status)
		}
	}
	holds := func() int {
		_, v, _ := f.unlock("fleet")
		f.call("DELETE", "/v1/requests/"+v.ID, nil, nil)
		return v.NotifyAfter
	}

	here(true)
	if n := holds(); n != 0 {
		t.Errorf("held %ds for a Mac whose Touch ID no passkey allowed", n)
	}
	f.allowMac(newTouchIDKey(t))
	if n := holds(); n != int(notifyHold/time.Second) {
		t.Errorf("held %ds with the person at a Mac that can approve, want %s", n, notifyHold)
	}
	here(false)
	if n := holds(); n != 0 {
		t.Errorf("held %ds with the person away from it", n)
	}
	here(true)
	f.clock = f.clock.Add(presenceFor + time.Second)
	if n := holds(); n != 0 {
		t.Errorf("held %ds after that Mac stopped saying the person is there", n)
	}
	// A key kept only with passkeys, of which that Mac has no copy: its touch would be
	// refused, so the phone does not wait for it.
	here(true)
	f.core.st.Keys["fleet"].Secret = nil
	if n := holds(); n != 0 {
		t.Errorf("held %ds for a key that Mac cannot approve", n)
	}
}

func TestTheFrontEndLearnsHowARequestEndedOnlyAsFarAsToTidyItsNotification(t *testing.T) {
	f := setup(t)
	f.readyKey("fleet")
	k := newTouchIDKey(t)
	f.allowTouchID(k)
	out := func(id string) wire.RequestOutcome {
		status, v := f.core.RequestOutcome(id)
		if status != 200 {
			t.Fatalf("outcome %s: %d", id, status)
		}
		return v.(wire.RequestOutcome)
	}

	_, v, _ := f.unlock("fleet")
	if o := out(v.ID); o.Status != StatusPending || o.By != "" {
		t.Errorf("waiting: %+v", o)
	}
	_, ch := f.touchIDChallenge(v.ID)
	f.call("POST", "/v1/requests/"+v.ID+"/touchid", k.sign(t, ch), nil)
	if o := out(v.ID); o.Status != StatusApproved || o.By != "touch_id" {
		t.Errorf("approved with Touch ID: %+v", o)
	}

	_, v, _ = f.unlock("fleet")
	f.call("DELETE", "/v1/requests/"+v.ID, nil, nil)
	if o := out(v.ID); o.Status != StatusCancelled || o.By != "mac" {
		t.Errorf("withdrawn on the Mac: %+v", o)
	}

	_, v, _ = f.unlock("fleet")
	f.approve(v.ID, "")
	if o := out(v.ID); o.Status != StatusApproved || o.By != "page" {
		t.Errorf("approved on the page: %+v", o)
	}
	if status, _ := f.core.RequestOutcome("nope"); status != 404 {
		t.Errorf("an unknown request: %d", status)
	}
}
