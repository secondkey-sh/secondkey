package signer

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/secondkey-sh/secondkey/internal/webpush"
	"github.com/secondkey-sh/secondkey/internal/wire"
)

// Notifications to the approval site installed on a phone's home screen (Web Push).
//
// The signer keeps the key that identifies this site to the browsers' push services and never
// hands it out: the front end gets, with its settings, a token for each subscription that the
// push service accepts for an hour. A subscription is added or removed only with a passkey
// signature, like every other change on the pages. What a notification says is the same fixed
// text and link as on ntfy.

// pushState is the site's push key and the devices that asked for notifications.
type pushState struct {
	Key  []byte     `json:"key"` // PKCS #8, P-256
	Subs []*PushSub `json:"subs,omitempty"`
}

type PushSub struct {
	ID       string    `json:"id"`
	Approver string    `json:"approver"`
	By       string    `json:"by"` // the code of the passkey that signed for it
	Added    time.Time `json:"added"`
	// Tried: when a notification was last sent to it. Shown: when it last said it showed one.
	// Missed: how many in a row it has not said so for. The front end's word; see PushResult.
	Tried  time.Time `json:"tried,omitzero"`
	Shown  time.Time `json:"shown,omitzero"`
	Missed int       `json:"missed,omitempty"`
	webpush.Subscription
}

// maxPushes is how many devices one approver may have notified.
const maxPushes = 8

// pushKeyLocked returns the site's push key, made the first time it is needed.
func (c *Core) pushKeyLocked() ([]byte, error) {
	if c.st.Push == nil {
		c.st.Push = &pushState{}
	}
	if len(c.st.Push.Key) == 0 {
		k, err := webpush.NewKey()
		if err != nil {
			return nil, err
		}
		c.st.Push.Key = k
		if err := c.saveLocked(); err != nil {
			return nil, err
		}
	}
	return c.st.Push.Key, nil
}

// pushSubject is how a push service may reach whoever runs the site. It is sent to the push
// service with each token, so it says only the site's address.
func (c *Core) pushSubject() string {
	if u, err := url.Parse(c.pol.Broker.PublicURL); err == nil && u.Scheme == "https" {
		return "https://" + u.Host
	}
	return "mailto:secondkey@localhost"
}

// pushTargetsLocked is every subscription with a token for its push service.
func (c *Core) pushTargetsLocked() []wire.PushTarget {
	if c.st.Push == nil || len(c.st.Push.Subs) == 0 {
		return nil
	}
	out := []wire.PushTarget{}
	for _, s := range c.st.Push.Subs {
		auth, err := webpush.Authorization(c.st.Push.Key, s.Endpoint, c.pushSubject(), c.now().Add(time.Hour))
		if err != nil {
			continue
		}
		out = append(out, wire.PushTarget{ID: s.ID, Endpoint: s.Endpoint, P256dh: s.P256dh, Auth: s.Auth, Authorization: auth})
	}
	return out
}

// PushTargets is what `secondkey admin notify-test` sends a test to.
func (c *Core) PushTargets() []wire.PushTarget {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.pushTargetsLocked()
}

// pushViewLocked fills in what the Notifications page shows, which is read with the passkeys.
func (c *Core) pushViewLocked(s *session, out *wire.UIPasskeys) {
	key, err := c.pushKeyLocked()
	if err != nil {
		return
	}
	out.PushKey, _ = webpush.PublicKey(key)
	out.Pushes = []wire.UIPush{}
	for _, p := range c.st.Push.Subs {
		if p.Approver != s.Approver {
			continue
		}
		u, _ := url.Parse(p.Endpoint)
		name := ""
		if k := c.passkeyByCodeLocked(s.Approver, p.By); k != nil {
			name = k.Name
		}
		out.Pushes = append(out.Pushes, wire.UIPush{ID: p.ID, Added: p.Added, Service: pushService(u.Hostname()), By: p.By, ByName: name, Shown: p.Shown, Missed: p.Missed})
	}
}

// pushService names a push service for the page.
func pushService(host string) string {
	switch {
	case strings.HasSuffix(host, "push.apple.com"):
		return "Apple"
	case host == "fcm.googleapis.com":
		return "Google"
	case strings.HasSuffix(host, "mozilla.com"):
		return "Mozilla"
	case strings.HasSuffix(host, "windows.com"):
		return "Microsoft"
	}
	return host
}

func endpointHash(endpoint string) string {
	sum := sha256.Sum256([]byte(endpoint))
	return hex.EncodeToString(sum[:])
}

// pushBeginLocked checks an add or a remove and writes its intent. The intent names the
// device by the hash of its push address, so the signature is for that device only.
func (c *Core) pushBeginLocked(s *session, in *wire.UIRequest, ch *challenge) (int, any) {
	switch in.Action {
	case "add_push":
		var raw struct {
			Endpoint string `json:"endpoint"`
			Keys     struct {
				P256dh string `json:"p256dh"`
				Auth   string `json:"auth"`
			} `json:"keys"`
		}
		if len(in.Text) > 4096 || json.Unmarshal([]byte(in.Text), &raw) != nil {
			return 400, errBody("the browser's subscription cannot be read")
		}
		sub := &webpush.Subscription{Endpoint: raw.Endpoint, P256dh: raw.Keys.P256dh, Auth: raw.Keys.Auth}
		if err := sub.Check(); err != nil {
			return 400, errBody("%v", err)
		}
		n := 0
		for _, p := range c.pushSubsLocked() {
			if p.Endpoint == sub.Endpoint {
				return 409, errBody("this device gets notifications already")
			}
			if p.Approver == s.Approver {
				n++
			}
		}
		if n >= maxPushes {
			return 409, errBody("you have %d devices with notifications; remove one first", n)
		}
		ch.push = sub
		ch.intent = "secondkey-intent-v1\nadd-push\n" + endpointHash(sub.Endpoint)
	case "remove_push":
		if c.pushSubLocked(s.Approver, in.ID) == nil {
			return 409, errBody("no such device")
		}
		ch.intent = "secondkey-intent-v1\nremove-push\n" + in.ID
	}
	return 0, nil
}

func (c *Core) pushSubsLocked() []*PushSub {
	if c.st.Push == nil {
		return nil
	}
	return c.st.Push.Subs
}

func (c *Core) pushSubLocked(approver, id string) *PushSub {
	for _, p := range c.pushSubsLocked() {
		if p.ID == id && p.Approver == approver {
			return p
		}
	}
	return nil
}

func (c *Core) pushFinishLocked(s *session, ch *challenge, who string, evidence map[string]any) (int, any) {
	switch ch.action {
	case "add_push":
		if ch.push == nil {
			return 400, errBody("no subscription")
		}
		if _, err := c.pushKeyLocked(); err != nil {
			return 500, errBody("%v", err)
		}
		for _, p := range c.st.Push.Subs {
			if p.Endpoint == ch.push.Endpoint {
				return 409, errBody("this device gets notifications already")
			}
		}
		u, _ := url.Parse(ch.push.Endpoint)
		p := &PushSub{ID: newID(), Approver: who, By: s.Passkey, Added: c.now(), Subscription: *ch.push}
		if err := c.log.Append("push_added", map[string]any{"approver": who, "id": p.ID, "service": u.Hostname(), "passkey": evidence}); err != nil {
			return 500, errBody("%v", err)
		}
		c.st.Push.Subs = append(c.st.Push.Subs, p)
	case "remove_push":
		if c.pushSubLocked(who, ch.id) == nil {
			return 409, errBody("no such device")
		}
		if err := c.log.Append("push_removed", map[string]any{"approver": who, "id": ch.id, "passkey": evidence}); err != nil {
			return 500, errBody("%v", err)
		}
		c.st.Push.Subs = slices.DeleteFunc(c.st.Push.Subs, func(p *PushSub) bool { return p.ID == ch.id })
	default:
		return 400, errBody("unknown action")
	}
	c.broadcastLocked()
	if err := c.saveLocked(); err != nil {
		return 500, errBody("%v", err)
	}
	return 200, struct{}{}
}

// PushGone forgets a subscription its push service says no longer exists: the browser dropped
// it, or the app was taken off the home screen. The front end reports this and could lie; at
// worst a device stops getting notifications, which the front end can cause anyway.
func (c *Core) PushGone(id string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.st.Push == nil {
		return nil
	}
	i := slices.IndexFunc(c.st.Push.Subs, func(p *PushSub) bool { return p.ID == id })
	if i < 0 {
		return nil
	}
	if err := c.log.Append("push_gone", map[string]any{"approver": c.st.Push.Subs[i].Approver, "id": id}); err != nil {
		return err
	}
	c.st.Push.Subs = slices.Delete(c.st.Push.Subs, i, i+1)
	return c.saveLocked()
}

// isPushAction says whether an action belongs to this file.
func isPushAction(a string) bool { return a == "add_push" || a == "remove_push" }
