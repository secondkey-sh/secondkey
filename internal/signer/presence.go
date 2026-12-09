package signer

import (
	"time"

	"github.com/secondkey-sh/secondkey/internal/policy"
	"github.com/secondkey-sh/secondkey/internal/wire"
)

// Where the person is, for where to ask first. The menu bar app on an agent's Mac says, through
// the local agent, whether the person is at that Mac: the screen unlocked and in use, or set so
// by hand. While they are, a new request that Touch ID there can approve opens its window on the
// Mac, and the phone is notified only if it still waits after notifyHold. Away, the phone is
// notified at once.
//
// None of this approves or refuses anything. A wrong word only delays a notification by
// notifyHold, or sends one that was not needed; a broker taken over could hold notifications
// back anyway. So the agent's word is taken as it is, and kept only in memory.

// notifyHold is how long a phone notification waits for Touch ID on the Mac.
const notifyHold = 30 * time.Second

// presenceFor is how long the Mac's word lasts. The app repeats it every half minute; when it
// stops (the app quit, the Mac slept), the person counts as away.
const presenceFor = 2 * time.Minute

func (c *Core) presenceSet(agent string, body []byte) (int, any) {
	var in wire.Presence
	if err := decodeStrict(body, &in); err != nil {
		return 400, errBody("bad request body: %v", err)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if in.Here {
		c.presence[agent] = c.now().Add(presenceFor)
	} else {
		delete(c.presence, agent)
	}
	return 200, struct{}{}
}

// holdNotifyLocked says whether the phone's notification of a new request waits for Touch ID:
// the person is at the Mac, and Touch ID there can approve this key now.
func (c *Core) holdNotifyLocked(r *Req) bool {
	if r.Mode != policy.ModeKey || r.Status != StatusPending || !c.now().Before(c.presence[r.Agent]) {
		return false
	}
	ek := c.st.Keys[r.Key]
	if ek == nil || !ek.Confirmed || c.allowedTouchIDLocked(r.Agent) == nil {
		return false
	}
	_, ok := c.touchIDCopyLocked(ek)
	return ok
}

// RequestOutcome is how a request stands, for the front end to tidy a notification it sent:
// a request that ended on the Mac, or by itself, leaves the phone's notification stale. It
// says no more than the front end saw relayed already.
func (c *Core) RequestOutcome(id string) (int, any) {
	c.mu.Lock()
	defer c.mu.Unlock()
	r := c.st.Requests[id]
	if r == nil {
		return 404, errBody("no such request")
	}
	out := wire.RequestOutcome{Status: r.Status}
	switch r.Status {
	case StatusApproved:
		out.By = "page"
		if g := c.st.Grants[r.ID]; g != nil && byTouchID(g.Approver) {
			out.By = "touch_id"
		}
	case StatusDenied:
		out.By = "page"
	case StatusCancelled:
		out.By = "mac"
	}
	return 200, out
}
