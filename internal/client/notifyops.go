package client

import (
	"bytes"
	"crypto/rand"
	"time"

	"github.com/secondkey-sh/secondkey/internal/wire"
)

// How the person hears of a request, for the app's settings and `secondkey notify`: which ways
// are set up, whether the phone has been showing its notifications, and a test of each way.
// The broker decides whether a test goes out and sends it; this agent only asks, as itself.

// notifyStatus asks the broker how notifications are set up.
func (a *KeyAgent) notifyStatus() AgentReply {
	var st wire.NotifyStatus
	if _, err := a.c.call("GET", "/v1/notify", nil, &st); err != nil {
		return AgentReply{Error: err.Error()}
	}
	return AgentReply{Status: "ok", Notify: &st}
}

// notifyTest asks the broker to send its test notification to the phones, the backup, or
// both, and waits for how it went: a phone has a quarter of a minute to say it showed it.
func (a *KeyAgent) notifyTest(channel string) AgentReply {
	var res wire.NotifyResult
	if _, err := a.c.call("POST", "/v1/notify/test", wire.NotifyTest{Channel: channel}, &res); err != nil {
		return AgentReply{Error: err.Error()}
	}
	a.logf("a test notification was asked for (%s)", map[string]string{"": "every way", "phone": "the phones", "backup": "ntfy and Telegram"}[channel])
	if res.Sent == nil {
		res.Sent = []wire.NotifySent{}
	}
	return AgentReply{Status: "ok", Sent: res.Sent}
}

// touchTest is the one Touch ID test that waits for its signature.
type touchTest struct {
	nonce []byte
	until time.Time
}

// touchIDTest checks that Touch ID on this Mac can sign and that this agent accepts the
// signature, without a request: first it hands the app a text to sign, then it checks the
// signature. The text starts as no approval does (wire.TouchIDTestIntent), is this agent's own
// and goes to no broker, so the signature unlocks nothing anywhere.
func (a *KeyAgent) touchIDTest(nonce, sig []byte) AgentReply {
	list := a.trusted()
	if list == nil || list.Local == nil {
		return AgentReply{Error: "Touch ID is not allowed on this Mac yet: turn it on in the app's settings and allow it on the Passkeys page"}
	}
	st, err := loadTouchID(a.c.Home)
	if err != nil || st == nil || !bytes.Equal(st.PublicKey, list.Local.PublicKey) {
		return AgentReply{Error: "the Touch ID key changed; turn Touch ID off and on again in the app's settings"}
	}
	intent := wire.TouchIDTestIntent(a.c.Cfg.Agent)
	if len(sig) == 0 {
		n := make([]byte, 32)
		if _, err := rand.Read(n); err != nil {
			return AgentReply{Error: err.Error()}
		}
		a.mu.Lock()
		a.touchTest = &touchTest{nonce: n, until: time.Now().Add(2 * time.Minute)}
		a.mu.Unlock()
		return AgentReply{Status: "prompt", Prompt: &TouchIDPrompt{Intent: intent, Nonce: n, Blob: st.Blob, Servers: []string{}}}
	}
	a.mu.Lock()
	t := a.touchTest
	a.touchTest = nil
	a.mu.Unlock()
	if t == nil || time.Now().After(t.until) || !bytes.Equal(t.nonce, nonce) {
		return AgentReply{Error: "that test has ended; start it again"}
	}
	if err := wire.VerifyTouchID(list.Local.PublicKey, nonce, intent, sig); err != nil {
		return AgentReply{Error: "Touch ID signed, but the signature does not check against the key this Mac allows: " + err.Error()}
	}
	return AgentReply{Status: "ok"}
}
