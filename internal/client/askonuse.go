package client

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/secondkey-sh/secondkey/internal/wire"
)

// Asking when a locked key is used, as 1Password's agent does.
//
// When ssh asks for a signature with a key for git hosts that is locked for the program asking,
// the local agent does not refuse at once. It asks for an unlock itself, for the app the program
// runs in, and holds the signature while the request waits: the Touch ID window opens at the
// Mac, or the phone hears of it, and git goes on once it is approved. The unlock still needs an
// approval like any other (rule 6); only who starts the request changes.
//
// Only for git keys, and only for a login as git: a server key keeps asking the explicit way,
// with a reason the agent writes. The same goes for a key that signs files as git, when git has
// a commit or a tag signed with it (`secondkey -Y sign`, which git runs as its ssh-keygen): no
// other namespace is asked for this way. Its limits, so that a git command run every minute in the
// background does not fill the phone with requests:
//
//   - one request at a time for each key and app; a second signature waits on the first;
//   - after a denial, nothing is asked for that key and app for askQuiet;
//   - a signature waits at most askWait; the request goes on waiting, so an approval that comes
//     later unlocks the key for the next try.

const (
	askWait  = 2 * time.Minute
	askQuiet = 10 * time.Minute
	// askReason is the request's reason. It is the Mac's own words, fixed: no agent wrote it.
	askReason = "git needed this key while it was locked. This Mac asked by itself, not an agent, so there is no reason from one."
	// askReasonSign is the same for a key that signs as git, which git has a commit or tag signed with.
	askReasonSign = "git needed this key to sign a commit or a tag while it was locked. This Mac asked by itself, not an agent, so there is no reason from one."
	// askReasonCloud is the same for a cloud key, which a command line tool asks credentials of.
	askReasonCloud = "A program asked for AWS credentials while this key was locked. This Mac asked by itself, not an agent, so there is no reason from one."
)

// useAsk is one request the agent made because a locked key was used.
type useAsk struct {
	id    string        // the request, once made
	done  chan struct{} // closed when it is answered, withdrawn or given up
	err   error         // how it ended; nil: unlocked
	quiet time.Duration // after a denial: ask nothing for this key and app until then
}

func (u *useAsk) running() bool {
	select {
	case <-u.done:
		return false
	default:
		return true
	}
}

// askable is the key a signature is asked of, if it is one to ask about when locked: a
// key for git hosts, for a login as git, or a key that signs files as git, for a file signed
// as git. What is asked is read from the bytes to sign, never from what the program says.
func (a *KeyAgent) askable(key ssh.PublicKey, data []byte) *KeyMeta {
	ns, file := wire.FileSignature(data)
	switch {
	case file && ns != wire.GitNamespace:
		return nil
	case !file && loginUser(data) != wire.GitUser:
		return nil
	}
	want := string(key.Marshal())
	for _, m := range a.c.LocalKeys() {
		pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(m.PublicKey))
		if err != nil || string(pub.Marshal()) != want {
			continue
		}
		if file || m.Signs() != nil {
			// A file for a key that signs as git, and nothing else: a login is not asked of a
			// key that signs files, nor a file of a key that logs in.
			if file && slices.Contains(m.Signs(), wire.GitNamespace) {
				return m
			}
			return nil
		}
		if !wire.GitUsers(m.Users) {
			return nil
		}
		for _, h := range m.Hosts {
			if len(h.Users) > 0 && !wire.GitUsers(h.Users) {
				return nil
			}
		}
		return m
	}
	return nil
}

// askAnchor is who an unlock asked for on use is for: the app the program runs in, as 1Password
// allows an app; a program in no app (a script started by launchd, tmux) gets one for itself.
func askAnchor(from []proc) (*anchor, error) {
	if who, err := findAnchor(from, ScopeApp); err == nil {
		return who, nil
	}
	return findAnchor(from, ScopeSession)
}

// askOnUse asks for an unlock of a locked git key for the app of the program that used it, and
// waits for the answer. nil: the key is unlocked for that program now.
func (a *KeyAgent) askOnUse(m *KeyMeta, from []proc) error {
	who, err := askAnchor(from)
	if err != nil {
		return fmt.Errorf("secondkey: key %s is locked: %v", m.Name, err)
	}
	slot := fmt.Sprintf("%s\x00%d\x00%d", m.Name, who.pid, who.start)
	a.mu.Lock()
	if a.asks == nil {
		a.asks = map[string]*useAsk{}
	}
	ask := a.asks[slot]
	switch {
	case ask != nil && ask.running():
		// A request for this key and app waits already: wait on it too.
	case ask != nil && ask.quiet > contNow():
		left := (ask.quiet - contNow()).Round(time.Minute)
		a.mu.Unlock()
		a.logf("key %s was used by %s, which was refused an unlock a short while ago: not asked again; secondkey unlock %s asks now", m.Name, who.label, m.Name)
		return fmt.Errorf("secondkey: key %s is locked, and unlocking it for %s was refused a short while ago. "+
			"It is asked for again in about %s, or now with: secondkey unlock %s", m.Name, who.label, max(left, time.Minute), m.Name)
	default:
		ask = &useAsk{done: make(chan struct{})}
		a.asks[slot] = ask
		go a.runAsk(ask, m, who, from)
	}
	a.mu.Unlock()
	select {
	case <-ask.done:
	case <-time.After(askWait):
		return fmt.Errorf("secondkey: key %s is locked; the request to unlock it for %s still waits for you. Approve it on your phone or with Touch ID, then try again", m.Name, who.label)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return ask.err
}

// runAsk makes the request and waits for its answer. The unlock is for the key's usual time,
// or with none for as long as the key may be unlocked: it ends sooner when the app quits, and
// the approver can choose less.
func (a *KeyAgent) runAsk(ask *useAsk, m *KeyMeta, who *anchor, from []proc) {
	dur := ""
	if list, err := a.c.BrokerKeys(); err == nil {
		for _, k := range list.Keys {
			if k.Name != m.Name {
				continue
			}
			if d, err := time.ParseDuration(k.MaxTTL); err == nil && d > 0 {
				dur = d.String()
			}
			if d, err := time.ParseDuration(k.DefaultTTL); err == nil && d > 0 {
				dur = d.String()
			}
		}
	}
	a.logf("key %s is locked and was used by %s: asking for an unlock for it", m.Name, who.label)
	reason := askReason
	var only []string
	switch signs := m.Signs(); {
	case m.Cloud() != "":
		reason = askReasonCloud
	case signs != nil:
		reason = askReasonSign
		if len(signs) > 1 {
			// git asked, so the unlock is for git: not for whatever else the key signs as.
			only = []string{wire.SignServer(wire.GitNamespace)}
		}
	}
	id, unlocked, err := a.begin(m.Name, dur, reason, only, who, from)
	if err == nil && !unlocked {
		a.mu.Lock()
		ask.id = id
		p := a.pend[id]
		a.mu.Unlock()
		if p != nil {
			<-p.done
			a.mu.Lock()
			delete(a.pend, id)
			a.pendChangedLocked()
			a.mu.Unlock()
			err = p.err
		}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if err != nil {
		msg := strings.TrimPrefix(err.Error(), "secondkey: ")
		ask.err = fmt.Errorf("secondkey: key %s stays locked: %s", m.Name, msg)
		if errors.Is(err, ErrDenied) {
			ask.quiet = contNow() + askQuiet
		}
		a.logf("the unlock of key %s asked for %s on use: %v", m.Name, who.label, err)
	}
	close(ask.done)
}
