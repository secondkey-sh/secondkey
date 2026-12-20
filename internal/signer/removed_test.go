package signer

import (
	"slices"
	"strings"
	"testing"

	"github.com/secondkey-sh/secondkey/internal/wire"
)

// What a passkey allowed ends with the passkey: whoever lost it must not go on approving with
// the phone or the Mac it allowed.

func TestAPhoneStopsApprovingWhenTheApproverWhoAllowedItIsRemoved(t *testing.T) {
	f := setup(t)
	f.readyKey("fleet")
	maria := f.enrol("maria", true)
	p := f.pairPhone("maria-phone")
	if st, _ := f.pageAct(maria, f.signin(maria), wire.UIRequest{Action: "allow_phone", ID: "maria-phone", Code: p.Code()}); st != 200 {
		t.Fatalf("allowing the phone: %d", st)
	}
	_, v, _ := f.unlock("fleet")
	w := waiting(t, p)
	ch, err := p.Challenge(&w.Request, w.Request.Seconds, false)
	if err != nil {
		t.Fatal(err)
	}
	decision, err := p.Decision(&w.Request, ch)
	if err != nil {
		t.Fatal(err)
	}

	gone, err := f.core.ApproverRemove("maria")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(gone.Phones, []string{"maria-phone"}) || len(gone.Macs) != 0 {
		t.Errorf("the console hears %+v; want the one phone maria's passkey allowed", gone)
	}
	if st, err := p.Status(); err != nil || st.Allowed {
		t.Errorf("the phone is still allowed: %+v %v", st, err)
	}
	if ks, err := p.Keys("", 0); err != nil || len(ks.Keys) != 0 {
		t.Errorf("the phone still reads %d keys: %v", len(ks.Keys), err)
	}
	// Not even with a face shown before the removal.
	if err := p.Call("approve", decision, nil); err == nil || f.core.st.Grants[v.ID] != nil {
		t.Errorf("an approval signed before the removal still unlocked the key: %v", err)
	}
	list, err := f.core.ApproverExport("")
	if err != nil {
		t.Fatal(err)
	}
	if len(list.Phones) != 0 {
		t.Error("the phone is still offered to the Macs' own lists")
	}

	// Another passkey can allow it again, with its own signature.
	f.allowPhone(p)
	if st, err := p.Status(); err != nil || !st.Allowed {
		t.Errorf("another passkey could not allow the phone again: %+v %v", st, err)
	}
}

func TestAMacAndAPhoneStopApprovingWhenThePasskeyThatAllowedThemIsRemovedOnThePages(t *testing.T) {
	f := setup(t)
	f.readyKey("fleet")
	old := f.key
	air := newTouchIDKey(t)
	f.allowMac(air)
	p := f.pairPhone("iphone")
	f.allowPhone(p)
	second := f.enrol("ivan", true)
	f.key, f.token = second, f.signin(second)
	for _, k := range f.passkeysView().Passkeys {
		if got := strings.Join(append(k.Phones, k.Macs...), " "); (got != "") != (k.Code == old.Code()) {
			t.Errorf("the page says passkey %s allowed %q", k.Code, got)
		}
	}
	if st := f.act(wire.UIRequest{Action: "remove_passkey", ID: old.Code()}); st != 200 {
		t.Fatalf("removing the first passkey: %d", st)
	}
	_, v, _ := f.unlock("fleet")
	if st, _ := f.macChallenge(v.ID); st == 200 {
		t.Error("Touch ID on the other Mac is still asked to approve")
	}
	if st, err := p.Status(); err != nil || st.Allowed {
		t.Errorf("the phone is still allowed: %+v %v", st, err)
	}
	if list, _ := f.core.ApproverExport(""); len(list.Macs) != 0 || len(list.Phones) != 0 {
		t.Errorf("the Macs' own lists are still offered %d Macs and %d phones", len(list.Macs), len(list.Phones))
	}
}

func TestAPhoneAllowedByAnApproverNoLongerInThePolicyApprovesNothing(t *testing.T) {
	f := setup(t)
	f.readyKey("fleet")
	maria := f.enrol("maria", true)
	p := f.pairPhone("maria-phone")
	if st, _ := f.pageAct(maria, f.signin(maria), wire.UIRequest{Action: "allow_phone", ID: "maria-phone", Code: p.Code()}); st != 200 {
		t.Fatalf("allowing the phone: %d", st)
	}
	f.core.mu.Lock()
	pol := *f.core.pol
	pol.Approvers = slices.Clone(pol.Approvers)
	for i := range pol.Approvers {
		if pol.Approvers[i].Name == "maria" {
			pol.Approvers = slices.Delete(pol.Approvers, i, i+1)
			break
		}
	}
	f.core.pol = &pol
	f.core.mu.Unlock()
	if st, err := p.Status(); err != nil || st.Allowed {
		t.Errorf("the phone is still allowed: %+v %v", st, err)
	}
}

func TestAnEnrolmentLinkEndsWithTheApproverItWasMadeFor(t *testing.T) {
	f := setup(t)
	if _, err := f.core.ApproverAdd("ivan"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.core.ApproverRemove("ivan"); err != nil {
		t.Fatal(err)
	}
	if f.core.enrols["ivan"] != nil {
		t.Error("a link made before the removal could still enrol a passkey")
	}
}
