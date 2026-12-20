package signer

import (
	"net/url"
	"slices"
	"time"

	"github.com/secondkey-sh/secondkey/internal/wire"
)

// What the agent machine's app shows about notifications, and the tests it may ask for.
//
// Nothing is sent from here: the signer has no network code. It says which channels the policy
// turns on, remembers what the front end reports about each phone, and allows a test. The front
// end then sends it, with the fixed test text. A test approves nothing and unlocks nothing; the
// one harm is a notification nobody asked for, so tests are limited to one per channel in
// testEvery, and each is in the audit log with who asked.

// testEvery is how often a test notification may go to one channel.
const testEvery = 30 * time.Second

func (c *Core) notifyStatus() (int, any) {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := wire.NotifyStatus{Phones: []wire.NotifyPhone{}}
	if n := c.pol.Notify.Ntfy; n != nil && n.URL != "" {
		out.Ntfy = slices.Contains(c.pol.Broker.Notify, "ntfy")
		out.NtfyKept = !out.Ntfy
	}
	out.Telegram = c.pol.Notify.Telegram != nil && slices.Contains(c.pol.Broker.Notify, "telegram")
	for _, p := range c.pushSubsLocked() {
		u, _ := url.Parse(p.Endpoint)
		ph := wire.NotifyPhone{ID: p.ID, Service: pushService(u.Hostname()), Added: p.Added.Unix(), Missed: p.Missed}
		if !p.Tried.IsZero() {
			ph.Tried = p.Tried.Unix()
		}
		if !p.Shown.IsZero() {
			ph.Shown = p.Shown.Unix()
		}
		out.Phones = append(out.Phones, ph)
	}
	for _, w := range c.wakeLocked() {
		out.Apps = append(out.Apps, w.Name)
	}
	out.Reach = c.reachLocked()
	return 200, out
}

// testAllowedLocked takes a test's turn on each channel it uses, or says how long to wait.
func (c *Core) testAllowedLocked(channels ...string) (int, any) {
	now := c.now()
	for _, ch := range channels {
		if left := testEvery - now.Sub(c.notifyTested[ch]); left > 0 {
			return 429, errBody("a test was sent a moment ago; try again in %d seconds", int(left/time.Second)+1)
		}
	}
	if c.notifyTested == nil {
		c.notifyTested = map[string]time.Time{}
	}
	for _, ch := range channels {
		c.notifyTested[ch] = now
	}
	return 0, nil
}

// notifyTest allows a test an agent machine asked for, and answers with what to send. The
// front end sends it only on this answer.
func (c *Core) notifyTest(agent string, body []byte) (int, any) {
	var in wire.NotifyTest
	if len(body) > 0 {
		if err := decodeStrict(body, &in); err != nil {
			return 400, errBody("bad request body: %v", err)
		}
	}
	var channels []string
	switch in.Channel {
	case "":
		channels = []string{"phone", "backup"}
	case "phone", "backup":
		channels = []string{in.Channel}
	default:
		return 400, errBody("a test goes to phone, to backup, or to both")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if status, e := c.testAllowedLocked(channels...); status != 0 {
		return status, e
	}
	if err := c.log.Append("notify_test", map[string]any{"agent": agent, "channels": channels}); err != nil {
		return 500, errBody("audit log: %v", err)
	}
	return 200, wire.NotifyTest{Channel: in.Channel}
}

// pushTestLocked allows a test to one of the signed-in approver's own devices.
func (c *Core) pushTestLocked(s *session, id string) (int, any) {
	if c.pushSubLocked(s.Approver, id) == nil {
		return 409, errBody("no such device")
	}
	if status, e := c.testAllowedLocked("phone"); status != 0 {
		return status, e
	}
	if err := c.log.Append("notify_test", map[string]any{"approver": s.Approver, "channels": []string{"phone"}, "id": id}); err != nil {
		return 500, errBody("audit log: %v", err)
	}
	return 200, wire.NotifyTest{Channel: "phone", Phone: id}
}

// PushResult records whether a device said it showed a notification sent to it. The front end
// reports this and could lie; the record only feeds a warning that a phone seems not to show
// notifications, so a lie makes that warning wrong and nothing else.
func (c *Core) PushResult(id string, shown bool) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	i := slices.IndexFunc(c.pushSubsLocked(), func(p *PushSub) bool { return p.ID == id })
	if i < 0 {
		return nil
	}
	p := c.st.Push.Subs[i]
	p.Tried = c.now()
	if shown {
		p.Shown, p.Missed = p.Tried, 0
	} else if p.Missed < 1000 {
		p.Missed++
	}
	c.broadcastLocked()
	return c.saveLocked()
}
