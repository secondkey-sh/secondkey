package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"sync"
	"time"

	"github.com/secondkey-sh/secondkey/internal/sealbox"
	"github.com/secondkey-sh/secondkey/internal/wire"
)

// A key for an Azure tenant on the agent machine: signing in, keeping the sign-in under the
// key, and handing out tokens while the key is unlocked (see azure.go for the calls, cloud.go
// for what is shared with AWS).
//
// Signing in takes three steps, because the key the sign-in is kept under often does not exist
// yet when the person signs in: which tenant the sign-in is in is what the key is declared for.
//
//	azure.signin  the agent makes the link, with its own secret in it, and remembers it
//	azure.code    the browser came back with a code; the agent trades it for the sign-in, keeps
//	              that in memory, and says whose it is and in which tenant
//	cloud.add     the sign-in is encrypted to the key's box key and written down
//
// The sign-in never leaves this process in the clear. One that is not stored within half an
// hour is forgotten.

type azurePendingSignIn struct {
	tenant, redirect, verifier string
	made                       time.Time
	got                        *azureTokens
}

const (
	azurePendingFor  = 30 * time.Minute
	azurePendingMost = 16
	// azureTokenSpare: a token with less than this to go is not handed out again.
	azureTokenSpare = 5 * time.Minute
	// azureTokensMost: the resources one unlock keeps tokens for.
	azureTokensMost = 32
)

var (
	azurePending   = map[string]*azurePendingSignIn{}
	azurePendingMu sync.Mutex
	azureStateRE   = regexp.MustCompile(`^[A-Za-z0-9_-]{20,64}$`)
)

// azurePendingGet finds a sign-in that was started and is not too old; it drops the old ones.
func azurePendingGet(state string) *azurePendingSignIn {
	for k, p := range azurePending {
		if time.Since(p.made) > azurePendingFor {
			delete(azurePending, k)
		}
	}
	return azurePending[state]
}

// azureSignInStart makes the link a person opens to sign in to Microsoft.
func (a *KeyAgent) azureSignInStart(in *AgentRequest) AgentReply {
	tenant, err := azureTenantHint(in.Tenant)
	if err != nil {
		return AgentReply{Error: err.Error()}
	}
	redirect, err := azureRedirect(in.Port)
	if err != nil {
		return AgentReply{Error: err.Error()}
	}
	state, verifier := randomURLText(24), randomURLText(48)
	link, err := azureAuthorizeURL(tenant, redirect, state, verifier)
	if err != nil {
		return AgentReply{Error: err.Error()}
	}
	azurePendingMu.Lock()
	defer azurePendingMu.Unlock()
	azurePendingGet("")
	if len(azurePending) >= azurePendingMost {
		return AgentReply{Error: "too many sign-ins to Microsoft were started and not finished. Wait half an hour, or restart the local agent"}
	}
	azurePending[state] = &azurePendingSignIn{tenant: tenant, redirect: redirect, verifier: verifier, made: time.Now()}
	return AgentReply{URL: link, State: state}
}

// azureSignInCode trades the code a browser came back with for the sign-in, keeps it in memory
// for cloud.add, and says whose it is.
func (a *KeyAgent) azureSignInCode(in *AgentRequest) AgentReply {
	if !azureStateRE.MatchString(in.State) {
		return AgentReply{Error: "that is not a sign-in this Mac started"}
	}
	azurePendingMu.Lock()
	p := azurePendingGet(in.State)
	azurePendingMu.Unlock()
	if p == nil {
		return AgentReply{Error: "that sign-in was not started here, or it is more than half an hour old. Start again: secondkey azure add"}
	}
	if p.got == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		got, err := azureRedeem(ctx, p.tenant, in.Code, p.redirect, p.verifier)
		if err != nil {
			// A code works once. Whatever went wrong, this sign-in is over.
			azurePendingMu.Lock()
			delete(azurePending, in.State)
			azurePendingMu.Unlock()
			return AgentReply{Error: err.Error()}
		}
		azurePendingMu.Lock()
		p.got = got
		azurePendingMu.Unlock()
	}
	who := p.got.Who
	return AgentReply{State: in.State, Cloud: &AgentCloud{Cloud: wire.CloudAzure, Account: who.Tenant, Identity: who.Name, Subject: who.Subject}}
}

// azureSeal encrypts a sign-in to a key's box key.
func azureSeal(boxPub []byte, key string, si *azureSignIn) ([]byte, error) {
	plain, err := json.Marshal(si)
	if err != nil {
		return nil, err
	}
	defer clear(plain)
	return sealbox.SealP256(boxPub, wire.CloudSecretInfo(key), plain)
}

// azureAdd keeps a sign-in under a key: the one the person finished a moment ago (in.State).
// It refuses one in another tenant than the key is declared for.
func (a *KeyAgent) azureAdd(in *AgentRequest, m *KeyMeta, tenant string, boxPub []byte) AgentReply {
	fail := func(format string, args ...any) AgentReply { return AgentReply{Error: fmt.Sprintf(format, args...)} }
	if !azureStateRE.MatchString(in.State) {
		return fail("key %s is for an Azure tenant and keeps a sign-in to Microsoft. Sign in: secondkey azure signin %s", in.Key, in.Key)
	}
	azurePendingMu.Lock()
	p := azurePendingGet(in.State)
	azurePendingMu.Unlock()
	if p == nil || p.got == nil {
		return fail("that sign-in was not finished here, or it is more than half an hour old. Sign in again: secondkey azure signin %s", in.Key)
	}
	who := p.got.Who
	if who.Tenant != tenant {
		return fail("this sign-in is in Azure tenant %s, and key %s is declared for tenant %s. Nothing was stored", who.Tenant, in.Key, tenant)
	}
	// Another person's sign-in over the one kept here changes whose tokens an approval of this
	// key gives. The same person signing in again changes nothing.
	if old := a.c.cloudMeta(in.Key); old != nil && old.Subject != who.Subject && a.isService() {
		return AgentReply{NeedsAdmin: true, Error: fmt.Sprintf("key %s already keeps the sign-in of %s. Another person's takes its place only once an administrator of this Mac has that one forgotten: secondkey azure remove %s", in.Key, old.Identity, in.Key)}
	}
	box, err := azureSeal(boxPub, in.Key, &azureSignIn{Refresh: p.got.Refresh, Subject: who.Subject})
	if err != nil {
		return fail("%v", err)
	}
	meta := &CloudMeta{Cloud: wire.CloudAzure, Account: tenant, Identity: who.Name, Subject: who.Subject, Added: time.Now().UTC().Truncate(time.Second)}
	b, _ := json.MarshalIndent(meta, "", " ")
	// Not while a newer sign-in from Microsoft is being written over the old one (cloudToken).
	minting.Lock()
	err = errors.Join(writeAtomic(a.c.keyPath(in.Key, "sealed"), box), writeAtomic(a.c.keyPath(in.Key, "cloud"), b))
	minting.Unlock()
	if err != nil {
		return fail("%v", err)
	}
	azurePendingMu.Lock()
	p.got.Refresh, p.got.Access = "", ""
	delete(azurePending, in.State)
	azurePendingMu.Unlock()
	// Tokens made from the sign-in that was here before are not handed out again.
	a.forgetHandedOut(in.Key)
	a.logf("key %s now keeps the sign-in of %s (Azure tenant %s)", in.Key, who.Name, tenant)
	return AgentReply{Status: "stored", Cloud: a.c.agentCloud(m)}
}

// cloudToken gives the program that asks a token for one resource, from an unlocked key for an
// Azure tenant: the one made for this unlock already, or a new one from Microsoft.
func (a *KeyAgent) cloudToken(key, resource string, ac *agentConn, mayAsk bool) AgentReply {
	fail := func(format string, args ...any) AgentReply { return AgentReply{Error: fmt.Sprintf(format, args...)} }
	if !wire.ValidName(key) {
		return fail("%v", badKeyName(key))
	}
	if resource == "" {
		resource = AzureDefaultResource
	}
	if !ValidAzureResource(resource) {
		return fail("%q is not something Microsoft gives a token for", resource)
	}
	cm := a.c.cloudMeta(key)
	if cm == nil || cm.Cloud != wire.CloudAzure {
		return fail("key %s keeps no sign-in to Microsoft on this Mac. Sign in: secondkey azure signin %s", key, key)
	}
	minting.Lock()
	defer minting.Unlock()
	h, no := a.cloudUnlock(key, cm, ac.chain(), mayAsk)
	if no != nil {
		return *no
	}
	// A token made for this unlock before, if it still has a while to go.
	if t := h.tokens[resource]; t != nil && time.Now().Add(azureTokenSpare).Unix() < t.ExpiresOn {
		out, grant := *t, h.grant
		a.mu.Unlock()
		a.toldCloud(key, grant, cm.Cloud, cm.Account)
		return AgentReply{Token: &out}
	}
	box, err := os.ReadFile(a.c.keyPath(key, "sealed"))
	boxBlob, err2 := os.ReadFile(a.c.keyPath(key, "box"))
	boxPub, err3 := os.ReadFile(a.c.keyPath(key, "boxpub"))
	if err = errors.Join(err, err2, err3); err != nil {
		a.mu.Unlock()
		return fail("key %s: what it keeps cannot be read: %v", key, err)
	}
	// Open under the lock, as a login is signed under it: the password must not be forgotten
	// halfway, and must not be used after.
	plain, err := openSealed(boxBlob, h.secret, boxPub, wire.CloudSecretInfo(key), box)
	grant := h.grant
	a.mu.Unlock()
	if err != nil {
		return fail("key %s: the sign-in kept under it does not open: %v", key, err)
	}
	defer clear(plain)
	var si azureSignIn
	if err := json.Unmarshal(plain, &si); err != nil || si.Refresh == "" || si.Subject != cm.Subject {
		return fail("key %s: what is kept under it is not the sign-in this Mac wrote down", key)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	got, err := azureRefresh(ctx, cm.Account, key, si.Refresh, resource)
	if err != nil {
		si.Refresh = ""
		a.logf("key %s: no token from Microsoft: %v", key, err)
		return fail("%v", err)
	}
	if got.Who.Tenant != cm.Account || got.Who.Subject != cm.Subject {
		a.logf("key %s: Microsoft answered for %s in tenant %s, which is not who this Mac wrote down. Nothing was handed out", key, got.Who.Subject, got.Who.Tenant)
		return fail("key %s: Microsoft answered for another person or tenant than the sign-in was stored for. Nothing was handed out", key)
	}
	// Microsoft gives a newer sign-in with each token. Keeping it is what lets the sign-in last
	// while it is used; the old one goes on working for its own time, so a failure here costs
	// nothing today.
	if got.Refresh != "" && got.Refresh != si.Refresh {
		if nb, err := azureSeal(boxPub, key, &azureSignIn{Refresh: got.Refresh, Subject: cm.Subject}); err != nil {
			a.logf("key %s: the newer sign-in was not kept: %v", key, err)
		} else if err := writeAtomic(a.c.keyPath(key, "sealed"), nb); err != nil {
			a.logf("key %s: the newer sign-in was not kept: %v", key, err)
		}
	}
	si.Refresh, got.Refresh = "", ""
	tok := &wire.CloudToken{AccessToken: got.Access, ExpiresOn: got.Ends.Unix(), Resource: resource}
	a.mu.Lock()
	if a.held[grant] != h || contNow() >= h.until {
		a.mu.Unlock()
		return fail("key %s was locked while Microsoft was asked. Nothing was handed out", key)
	}
	if h.tokens == nil || len(h.tokens) >= azureTokensMost {
		h.tokens = map[string]*wire.CloudToken{}
	}
	h.tokens[resource] = tok
	a.mu.Unlock()
	a.logf("made an Azure token from key %s (grant %s) for tenant %s and %s, ending %s", key, grant, cm.Account, resource, got.Ends.UTC().Format(time.RFC3339))
	a.toldCloud(key, grant, cm.Cloud, cm.Account)
	out := *tok
	return AgentReply{Token: &out}
}
