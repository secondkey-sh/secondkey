package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/secondkey-sh/secondkey/internal/wire"
)

// wakeClient does not follow a redirect: the relay is asked where the policy says, and nowhere
// a relay sends it on to.
var wakeClient = &http.Client{
	Timeout:       10 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

// Wake asks the relay to tell the iPhone app on one phone that something waits, that it waits no
// more, that a key was used without an unlock, or that a test was asked for (the wire.Wake*
// kinds). The relay is given the phone's push address and the kind, and nothing of the
// request: it writes the words itself (relay/src/relay.js), so nothing a broker could be made
// to say reaches a phone this way. ErrGone: Apple no longer knows the address.
func Wake(ctx context.Context, relay string, w wire.PhoneWake, kind string) error {
	if u, err := url.Parse(relay); err != nil || u.Host == "" || (u.Scheme != "https" && !(u.Scheme == "http" && wire.LoopbackHost(u.Hostname()))) {
		return fmt.Errorf("the relay must be an https address (plain http is used only on this Mac)")
	}
	body, err := json.Marshal(map[string]string{"address": w.Address, "env": w.Env, "kind": kind})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(relay, "/")+"/v1/wake", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := wakeClient.Do(req)
	if err != nil {
		return fmt.Errorf("the relay could not be reached: %w", err)
	}
	defer res.Body.Close()
	var said struct {
		Error  string `json:"error"`
		Reason string `json:"reason"`
	}
	raw, _ := io.ReadAll(io.LimitReader(res.Body, 2048))
	_ = json.Unmarshal(raw, &said)
	switch {
	case res.StatusCode == http.StatusOK:
		return nil
	case res.StatusCode == http.StatusGone:
		return ErrGone
	case res.StatusCode == http.StatusBadRequest && strings.HasPrefix(said.Error, "kind is"):
		// A relay deployed before this kind was added. The phone is not gone, and the other
		// ways of telling go on; only its owner can bring the relay up to date.
		return fmt.Errorf("the relay does not know the notification %q yet: it is older than this SecondKey, and is to be deployed again", kind)
	case said.Error == "":
		return fmt.Errorf("the relay answered %s", res.Status)
	case said.Reason != "":
		return fmt.Errorf("the relay: %s (%s)", plainName(said.Error), plainName(said.Reason))
	}
	return fmt.Errorf("the relay: %s", plainName(said.Error))
}
