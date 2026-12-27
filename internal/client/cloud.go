package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/secondkey-sh/secondkey/internal/enclave"
	"github.com/secondkey-sh/secondkey/internal/sealbox"
	"github.com/secondkey-sh/secondkey/internal/wire"
)

// Cloud keys on the agent machine (see wire/cloud.go for what marks one).
//
// keys/<name>.box is a second key in the chip, made with the key and under the same password,
// which only ever agrees on a shared secret; keys/<name>.boxpub is its public half.
// keys/<name>.sealed is the access key, encrypted to that public half: it opens only on this
// Mac, and only while the key is unlocked, when the agent holds the password. keys/<name>.cloud
// is what this Mac wrote down about the access key when it was added: the account and the user
// as AWS itself named them, the region to ask in, and a role if there is one.
//
// The broker holds half of the password and nothing else of this. It never sees the access key,
// encrypted or not.
//
// Unlocked, the agent opens the access key, asks AWS for credentials that end by themselves, and
// forgets the access key again. Only those credentials reach a program. They are made to end
// with the unlock, and AWS makes none for less than fifteen minutes.
//
// Which account the credentials are for is decided here, never by the broker: the approval's
// signed text must name the account that AWS said the access key belongs to.
//
// A key for an Azure tenant keeps a person's sign-in to Microsoft the same way (azure.go), and
// the approval must name the tenant Microsoft said the sign-in belongs to. What a program gets
// is a token for one resource, which Microsoft ends after about an hour.

// CloudMeta is this Mac's own record of what it keeps under a cloud key.
type CloudMeta struct {
	Cloud   string `json:"cloud"`
	Account string `json:"account"`
	// Identity: who the access key is, as AWS said when it was added (an ARN). For Azure, what
	// the person signs in as, and Subject their id in the tenant, both as Microsoft said.
	Identity string    `json:"identity"`
	KeyID    string    `json:"key_id,omitempty"`
	Subject  string    `json:"subject,omitempty"`
	Region   string    `json:"region,omitempty"`
	Role     string    `json:"role,omitempty"`
	Added    time.Time `json:"added"`
}

// AgentCloud is a cloud key for the commands and the app.
type AgentCloud struct {
	Cloud string `json:"cloud"`
	// Account: the account the key is declared for, from its server's name.
	Account string `json:"account"`
	// Stored: this Mac keeps an access key under the key. The rest is its record of it.
	Stored   bool   `json:"stored"`
	Identity string `json:"identity,omitempty"`
	KeyID    string `json:"key_id,omitempty"`
	Subject  string `json:"subject,omitempty"`
	Region   string `json:"region,omitempty"`
	Role     string `json:"role,omitempty"`
}

// cloudKept is what a key for a cloud keeps, in a person's words.
func cloudKept(cloud string) string {
	switch cloud {
	case wire.CloudAzure:
		return "sign-in"
	case wire.CloudDigitalOcean:
		return "API token"
	}
	return "access key"
}

// cloudCommand is the command that keeps it there.
func cloudCommand(cloud string) string {
	switch cloud {
	case wire.CloudAzure:
		return "azure"
	case wire.CloudDigitalOcean:
		return "digitalocean"
	}
	return "aws"
}

// cloudAccount is the one account a cloud key is declared for. A key for several is not
// handled yet: one access key is one account's.
func cloudAccount(m *KeyMeta) (string, error) {
	cloud := m.Cloud()
	if cloud == "" {
		return "", fmt.Errorf("key %s is not declared for an AWS account, an Azure tenant or a DigitalOcean team. As root: secondkey admin key add %s --aws ACCOUNT-NUMBER, --azure TENANT-ID or --digitalocean TEAM-ID", m.Name, m.Name)
	}
	if len(m.Hosts) != 1 {
		return "", fmt.Errorf("key %s is declared for %d accounts; a key keeps the %s of one", m.Name, len(m.Hosts), cloudKept(cloud))
	}
	return wire.CloudAccount(m.Hosts[0].Name), nil
}

// cloudMeta reads this Mac's record of a cloud key; nil if it keeps nothing under the key, or
// if the record is not one this program wrote.
func (c *Client) cloudMeta(name string) *CloudMeta {
	b, err := os.ReadFile(c.keyPath(name, "cloud"))
	if err != nil {
		return nil
	}
	var m CloudMeta
	if json.Unmarshal(b, &m) != nil || !plainText(m.Identity, 200) {
		return nil
	}
	switch m.Cloud {
	case wire.CloudAWS:
		if !wire.ValidAWSAccount(m.Account) || !awsRegionRE.MatchString(m.Region) || !awsKeyIDRE.MatchString(m.KeyID) ||
			(m.Role != "" && !awsRoleRE.MatchString(m.Role)) {
			return nil
		}
	case wire.CloudAzure:
		if !wire.ValidAzureTenant(m.Account) || !wire.ValidAzureTenant(m.Subject) {
			return nil
		}
	case wire.CloudDigitalOcean:
		if !wire.ValidDigitalOceanTeam(m.Account) || !doTokenIDR.MatchString(m.KeyID) {
			return nil
		}
	default:
		return nil
	}
	if _, err := os.Stat(c.keyPath(name, "sealed")); err != nil {
		return nil
	}
	return &m
}

// agentCloud describes a cloud key for the commands and the app; nil for any other key.
func (c *Client) agentCloud(m *KeyMeta) *AgentCloud {
	if m.Cloud() == "" {
		return nil
	}
	out := &AgentCloud{Cloud: m.Cloud()}
	if len(m.Hosts) == 1 {
		out.Account = wire.CloudAccount(m.Hosts[0].Name)
	}
	if cm := c.cloudMeta(m.Name); cm != nil && cm.Cloud == out.Cloud && cm.Account == out.Account {
		out.Stored, out.Identity, out.KeyID, out.Subject, out.Region, out.Role = true, cm.Identity, cm.KeyID, cm.Subject, cm.Region, cm.Role
	}
	return out
}

func (a *KeyAgent) localKey(name string) *KeyMeta {
	for _, m := range a.c.LocalKeys() {
		if m.Name == name {
			return m
		}
	}
	return nil
}

// cloudAdd keeps an access key under a key: it asks AWS whose it is, refuses one for another
// account than the key is declared for, and writes it down encrypted to the key's box key.
func (a *KeyAgent) cloudAdd(in *AgentRequest) AgentReply {
	fail := func(format string, args ...any) AgentReply { return AgentReply{Error: fmt.Sprintf(format, args...)} }
	defer clear(in.Secret)
	if !wire.ValidName(in.Key) {
		return fail("%v", badKeyName(in.Key))
	}
	_, _ = a.c.BrokerKeys() // the key may have been declared a moment ago
	m := a.localKey(in.Key)
	if m == nil {
		return fail("there is no key %s on this Mac yet. Make it first: secondkey key create %s", in.Key, in.Key)
	}
	account, err := cloudAccount(m)
	if err != nil {
		return fail("%v", err)
	}
	boxPub, err := os.ReadFile(a.c.keyPath(in.Key, "boxpub"))
	if err != nil || len(boxPub) != sealbox.P256KeySize {
		return fail("key %s was made by an older SecondKey and can keep nothing under it. Make it again: secondkey key rotate %s", in.Key, in.Key)
	}
	switch m.Cloud() {
	case wire.CloudAzure:
		return a.azureAdd(in, m, account, boxPub)
	case wire.CloudDigitalOcean:
		return a.doAdd(in, m, account, boxPub)
	}
	key, region, err := awsKeyOf(in)
	if err != nil {
		return fail("%v", err)
	}
	if in.Role != "" {
		rm := awsRoleRE.FindStringSubmatch(in.Role)
		if rm == nil {
			return fail("%q is not a role's ARN; it looks like arn:aws:iam::%s:role/NAME", in.Role, account)
		}
		if rm[1] != account {
			// The approval names one account. Credentials for another would not be what was approved.
			return fail("the role is in account %s, and key %s is declared for account %s", rm[1], in.Key, account)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	who, err := awsWhoIs(ctx, key, region)
	if err != nil {
		return fail("%v", err)
	}
	if who.Account != account {
		return fail("this access key is for AWS account %s, and key %s is declared for account %s. Nothing was stored", who.Account, in.Key, account)
	}
	// Another access key over the one kept here would lose that one, which AWS shows only once.
	// The same one again, with another role or region, loses nothing.
	// Said only now, when AWS has taken the new one: whoever goes on forgets the old one first.
	if old := a.c.cloudMeta(in.Key); old != nil && old.KeyID != key.ID && a.isService() {
		return AgentReply{NeedsAdmin: true, Error: fmt.Sprintf("key %s already keeps the access key %s. Another takes its place only once an administrator of this Mac has that one forgotten: secondkey aws remove %s", in.Key, old.KeyID, in.Key)}
	}
	plain, err := json.Marshal(key)
	if err != nil {
		return fail("%v", err)
	}
	defer clear(plain)
	box, err := sealbox.SealP256(boxPub, wire.CloudSecretInfo(in.Key), plain)
	if err != nil {
		return fail("%v", err)
	}
	meta := &CloudMeta{Cloud: wire.CloudAWS, Account: account, Identity: who.Arn, KeyID: key.ID, Region: region, Role: in.Role, Added: time.Now().UTC().Truncate(time.Second)}
	b, _ := json.MarshalIndent(meta, "", " ")
	if err := writeAtomic(a.c.keyPath(in.Key, "sealed"), box); err != nil {
		return fail("%v", err)
	}
	if err := writeAtomic(a.c.keyPath(in.Key, "cloud"), b); err != nil {
		return fail("%v", err)
	}
	// Credentials made from the access key that was here before are not handed out again.
	a.forgetHandedOut(in.Key)
	a.logf("key %s now keeps the access key %s of %s (AWS account %s)", in.Key, key.ID, who.Arn, account)
	return AgentReply{Status: "stored", Cloud: a.c.agentCloud(m)}
}

// forgetHandedOut drops what a cloud gave for the unlocks of a key, so that none of it is
// handed out again once what the key keeps has changed.
func (a *KeyAgent) forgetHandedOut(key string) {
	a.mu.Lock()
	for _, h := range a.held {
		if h.name == key {
			h.session, h.tokens = nil, nil
			clear(h.apiToken)
			h.apiToken = nil
		}
	}
	a.mu.Unlock()
}

// awsKeyOf is the access key and the region of a request, each checked for its shape before
// anything is done with it.
func awsKeyOf(in *AgentRequest) (*awsKey, string, error) {
	key := &awsKey{ID: strings.TrimSpace(in.AccessKey), Secret: strings.TrimSpace(string(in.Secret))}
	if !awsKeyIDRE.MatchString(key.ID) {
		return nil, "", errors.New("that is not an access key id. It is 20 capital letters and digits, and begins with AKIA")
	}
	if strings.HasPrefix(key.ID, "ASIA") {
		return nil, "", errors.New("that access key (ASIA...) is a temporary one, which ends by itself. Give the lasting access key of an IAM user (AKIA...)")
	}
	if !plainText(key.Secret, 256) || strings.Contains(key.Secret, " ") {
		return nil, "", errors.New("that is not a secret access key: it is one line with no spaces")
	}
	region := in.Region
	if region == "" {
		region = AWSDefaultRegion
	}
	if !awsRegionRE.MatchString(region) {
		return nil, "", fmt.Errorf("%q is not an AWS region; write it like eu-central-1", region)
	}
	return key, region, nil
}

// cloudWho asks AWS which account and user an access key is, and stores nothing: what the app
// needs to know before there is a key to keep it under, as `secondkey aws add` asks for itself.
func (a *KeyAgent) cloudWho(in *AgentRequest) AgentReply {
	defer clear(in.Secret)
	key, region, err := awsKeyOf(in)
	if err != nil {
		return AgentReply{Error: err.Error()}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	who, err := awsWhoIs(ctx, key, region)
	key.Secret = ""
	if err != nil {
		return AgentReply{Error: err.Error()}
	}
	return AgentReply{Cloud: &AgentCloud{Cloud: wire.CloudAWS, Account: who.Account, Identity: who.Arn, KeyID: key.ID, Region: region}}
}

// cloudRemove forgets what is kept under a key. The key itself stays.
func (a *KeyAgent) cloudRemove(key string) AgentReply {
	if !wire.ValidName(key) {
		return AgentReply{Error: badKeyName(key).Error()}
	}
	cm := a.c.cloudMeta(key)
	if cm == nil {
		kept := "access key"
		if m := a.localKey(key); m != nil {
			kept = cloudKept(m.Cloud())
		}
		return AgentReply{Error: fmt.Sprintf("key %s keeps no %s on this Mac", key, kept)}
	}
	a.forgetHandedOut(key)
	// Not while a newer sign-in from Microsoft is being written over this one (cloudToken).
	minting.Lock()
	defer minting.Unlock()
	for _, ext := range []string{"sealed", "cloud"} {
		if err := os.Remove(a.c.keyPath(key, ext)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return AgentReply{Error: err.Error()}
		}
	}
	a.logf("key %s keeps no %s any more", key, cloudKept(cm.Cloud))
	return AgentReply{Status: "removed"}
}

// cloudAllows says why an unlock does not allow credentials for account, or "". It goes by the
// approval's signed text alone: its users must be a cloud key's, and it must name this account.
func cloudAllows(h *heldKey, cloud, account string) string {
	server := wire.CloudServer(cloud, account)
	switch {
	case h.cloud != cloud:
		if cloud == wire.CloudDigitalOcean {
			return "the approval is not for a " + wire.CloudWord(cloud)
		}
		return "the approval is not for an " + wire.CloudWord(cloud)
	case !slices.Contains(h.servers, server), h.only != nil && !h.only[server]:
		return "the approval does not name " + wire.CloudWord(cloud) + " " + account
	}
	return ""
}

// minting lets one program at a time ask a cloud for credentials, so that two that ask at once
// are answered from one call.
var minting sync.Mutex

// openSealed opens what is kept under an unlocked key. It is a variable for the tests, which
// have no chip.
var openSealed = func(boxBlob, secret, boxPub []byte, info string, box []byte) ([]byte, error) {
	eph, err := sealbox.P256Ephemeral(box)
	if err != nil {
		return nil, err
	}
	shared, err := enclave.Agree(boxBlob, secret, eph)
	if err != nil {
		return nil, err
	}
	defer clear(shared)
	return sealbox.OpenP256Shared(shared, boxPub, info, box)
}

// cloudUnlock finds, of the unlocks the program that asks may use, the one that allows the
// account a key keeps something for and lasts longest. mayAsk: a locked key is asked for first,
// as a key for git hosts is (askonuse.go). The caller holds minting. When it answers an unlock,
// a.mu is held; otherwise the reply says why there is none.
func (a *KeyAgent) cloudUnlock(key string, cm *CloudMeta, from []proc, mayAsk bool) (*heldKey, *AgentReply) {
	fail := func(format string, args ...any) (*heldKey, *AgentReply) {
		return nil, &AgentReply{Error: fmt.Sprintf(format, args...)}
	}
	pick := func() (h *heldKey, live int, why string) {
		for _, k := range a.held {
			if k.name != key || contNow() >= k.until {
				continue
			}
			live++
			if !k.who.covers(from) {
				continue
			}
			if w := cloudAllows(k, cm.Cloud, cm.Account); w != "" {
				why = w
				continue
			}
			if h == nil || k.until > h.until {
				h = k
			}
		}
		return h, live, why
	}
	a.mu.Lock()
	h, live, why := pick()
	if h != nil {
		return h, nil
	}
	a.mu.Unlock()
	switch {
	case why != "":
		a.logf("refused credentials from key %s: %s", key, why)
		return fail("key %s is unlocked, but %s", key, why)
	case live > 0:
		a.logf("refused credentials from key %s: the program that asks is outside the ones it is unlocked for", key)
		return fail("key %s is unlocked only for another program. For this one: secondkey unlock %s", key, key)
	case !mayAsk:
		return fail("key %s is locked. Unlock it first: secondkey unlock %s", key, key)
	}
	m := a.localKey(key)
	if m == nil {
		return fail("there is no key %s on this Mac", key)
	}
	// Locked for this program: ask, and wait for the approval, as git does.
	minting.Unlock()
	err := a.askOnUse(m, from)
	minting.Lock()
	if err != nil {
		return fail("%s", strings.TrimPrefix(err.Error(), "secondkey: "))
	}
	a.mu.Lock()
	if h, _, _ = pick(); h == nil {
		a.mu.Unlock()
		return fail("key %s is locked. Unlock it first: secondkey unlock %s", key, key)
	}
	return h, nil
}

// cloudCreds gives the program that asks credentials for an unlocked cloud key: the ones made
// for this unlock already, or new ones from AWS.
func (a *KeyAgent) cloudCreds(key string, ac *agentConn, mayAsk bool) AgentReply {
	fail := func(format string, args ...any) AgentReply { return AgentReply{Error: fmt.Sprintf(format, args...)} }
	if !wire.ValidName(key) {
		return fail("%v", badKeyName(key))
	}
	cm := a.c.cloudMeta(key)
	if cm == nil || cm.Cloud != wire.CloudAWS {
		return fail("key %s keeps no access key on this Mac. Add one: secondkey aws add %s", key, key)
	}
	minting.Lock()
	defer minting.Unlock()
	h, no := a.cloudUnlock(key, cm, ac.chain(), mayAsk)
	if no != nil {
		return *no
	}
	// Credentials made for this unlock before, if they still have a while to go.
	if h.session != nil && contNow()+time.Minute < h.sessionEnds {
		out, grant := *h.session, h.grant
		a.mu.Unlock()
		a.toldCloud(key, grant, cm.Cloud, cm.Account)
		return AgentReply{Credentials: &out}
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
	grant, left := h.grant, h.until-contNow()
	a.mu.Unlock()
	if err != nil {
		return fail("key %s: the access key kept under it does not open: %v", key, err)
	}
	defer clear(plain)
	var ak awsKey
	if err := json.Unmarshal(plain, &ak); err != nil || ak.ID != cm.KeyID {
		return fail("key %s: what is kept under it is not the access key this Mac wrote down", key)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	creds, err := awsSession(ctx, &ak, cm.Region, cm.Role, awsSessionName(key), awsSessionFor(left, cm.Role != ""))
	ak.Secret = ""
	if err != nil {
		a.logf("key %s: no credentials from AWS: %v", key, err)
		return fail("%v", err)
	}
	ends, _ := time.Parse(time.RFC3339, creds.Expiration)
	a.mu.Lock()
	if a.held[grant] != h || contNow() >= h.until {
		a.mu.Unlock()
		return fail("key %s was locked while AWS was asked. Nothing was handed out", key)
	}
	h.session, h.sessionEnds = creds, contNow()+time.Until(ends)
	a.mu.Unlock()
	a.logf("made AWS credentials from key %s (grant %s) for account %s, ending %s", key, grant, cm.Account, creds.Expiration)
	a.toldCloud(key, grant, cm.Cloud, cm.Account)
	out := *creds
	return AgentReply{Credentials: &out}
}

// toldCloud tells the broker that a program was handed credentials, for its audit log, as it is
// told of each login: every time, also when they are the ones made earlier in the unlock, since
// each program that gets them can copy them.
func (a *KeyAgent) toldCloud(key, grant, cloud, account string) {
	go func() {
		_, _ = a.c.call("POST", "/v1/keys/"+key+"/signed", wire.KeySigned{Grant: grant, Host: wire.CloudServer(cloud, account), User: wire.CloudUser(cloud)}, nil)
	}()
}
