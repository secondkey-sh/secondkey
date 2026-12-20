package signer

import (
	"time"

	"github.com/secondkey-sh/secondkey/internal/mailbox"
	"github.com/secondkey-sh/secondkey/internal/wire"
)

// The iPhone app's second way to this signer: through the relay, for a phone that cannot reach
// the Mac's own address (no Tailscale on it, or Tailscale off).
//
// Nothing is sent from here: the signer has no network code. The front end keeps a connection
// open to this Mac's mailbox at the relay and hands over the frames that arrive there, as it
// does those posted to it. They are the same frames, sealed to the same key and checked the
// same way, so the relay is one more thing that carries them and can read none.
//
// The signer's part is the mailbox's key. The mailbox is named after it, and the front end
// listens with a pass signed here, good for a few minutes: nobody else can listen on this
// Mac's mailbox and swallow the phone's calls. The key approves nothing. The front end never
// has it: a front end that was taken over can listen for as long as its last pass lets it
// connect, and no longer than the signer goes on giving it passes.

// mailboxSeenFor is how long the front end's word that it is connected counts.
const mailboxSeenFor = 2 * time.Minute

// mailboxWantedLocked says whether the front end is to listen at the relay: the policy allows
// it, and there is a phone to listen for, or a pairing code out that one may scan.
func (c *Core) mailboxWantedLocked() bool {
	if c.pol.Broker.Relay == "" || c.pol.Broker.Mailbox == "off" {
		return false
	}
	if len(c.st.Phones) > 0 {
		return true
	}
	for _, p := range c.pairings {
		if !c.now().After(p.expires) {
			return true
		}
	}
	return false
}

// mailboxLocked is this Mac's mailbox at the relay, or "" when it is not to be used. The key
// is made the first time it is needed.
func (c *Core) mailboxLocked() string {
	if !c.mailboxWantedLocked() {
		return ""
	}
	if len(c.st.Mailbox) == 0 {
		k, err := mailbox.NewKey()
		if err != nil {
			return ""
		}
		c.st.Mailbox = k
		if err := c.saveLocked(); err != nil {
			c.st.Mailbox = nil
			return ""
		}
	}
	name, err := mailbox.Name(c.st.Mailbox)
	if err != nil {
		return ""
	}
	return name
}

// MailboxPass is what the front end listens at the relay with, or Off.
func (c *Core) MailboxPass() wire.MailboxPass {
	c.mu.Lock()
	defer c.mu.Unlock()
	name := c.mailboxLocked()
	if name == "" {
		c.mailboxSeen = time.Time{}
		return wire.MailboxPass{Off: true}
	}
	pass, err := mailbox.Pass(c.st.Mailbox, c.now().Add(mailbox.PassFor))
	if err != nil {
		return wire.MailboxPass{Off: true}
	}
	return wire.MailboxPass{Relay: c.pol.Broker.Relay, Mailbox: name, Pass: pass}
}

// MailboxSeen records the front end's word on its connection to the relay. It is not trusted
// and need not be: it shows a line in the app, and nothing rests on it.
func (c *Core) MailboxSeen(up bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	was := c.reachLocked()
	if up {
		c.mailboxSeen = c.now()
	} else {
		c.mailboxSeen = time.Time{}
	}
	if c.reachLocked() != was {
		c.broadcastLocked()
	}
}

// Reach is NotifyStatus.Reach, for the console.
func (c *Core) Reach() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.reachLocked()
}

// reachLocked is NotifyStatus.Reach.
func (c *Core) reachLocked() string {
	if len(c.st.Phones) == 0 {
		return ""
	}
	if !c.mailboxWantedLocked() {
		return wire.ReachOff
	}
	if !c.mailboxSeen.IsZero() && c.now().Sub(c.mailboxSeen) < mailboxSeenFor {
		return wire.ReachUp
	}
	return wire.ReachDown
}
