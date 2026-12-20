package frontend

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"math/rand/v2"
	"net/http"
	"strings"
	"time"

	"github.com/secondkey-sh/secondkey/internal/mailbox"
	"github.com/secondkey-sh/secondkey/internal/signerd"
	"github.com/secondkey-sh/secondkey/internal/wire"
	"github.com/secondkey-sh/secondkey/internal/wsock"
)

// The iPhone app's second way in, for a phone that cannot reach this front end's address: the
// front end keeps a connection open to this Mac's mailbox at the relay, and the app posts its
// sealed frames there (relay/src/mailbox.js). A frame that arrives that way is handed to the
// signer exactly as one posted to /v1/phone, and the sealed answer goes back down the same
// connection. The front end can read neither, and the relay can read neither.
//
// The connection goes out from here, so nothing new listens on this Mac. The signer says
// whether to listen at all, and signs the pass that opens the connection; the key behind the
// pass is the signer's.

// A knob each, so that a test need not wait so long.
var (
	// mailboxAsk is how often the signer is asked whether to listen: a pairing code may be out
	// any moment, and the phone that scans it may have no other way; and a way that was turned
	// off at the Mac is to be gone at once.
	mailboxAsk = newKnob(5 * time.Second)
	// mailboxPing is how often the connection is checked. One that brought nothing for two and
	// a half of these is taken for dead.
	mailboxPing = newKnob(30 * time.Second)
	// mailboxRetry is the longest wait before another try at a relay that cannot be reached.
	mailboxRetry = time.Minute
)

// relayedCalls is how many calls that came through the relay are with the signer at once. The
// app asks in short calls there; anybody who learnt the mailbox's name can post to it, and
// must not be able to hold more of the front end than this.
const relayedCalls = 16

func askSigner(ctx context.Context, socket, op string, args map[string]string, out any) bool {
	cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	resp, err := signerd.Call(cctx, socket, &wire.RPCRequest{Op: op, Args: args})
	if err != nil || resp.Status != http.StatusOK {
		return false
	}
	return out == nil || json.Unmarshal(resp.Body, out) == nil
}

func mailboxPass(ctx context.Context, socket string) (wire.MailboxPass, bool) {
	var p wire.MailboxPass
	if !askSigner(ctx, socket, "mailbox.pass", nil, &p) {
		return p, false
	}
	if !p.Off && (!mailbox.ValidName(p.Mailbox) || p.Relay == "" || p.Pass == "") {
		return p, false
	}
	return p, true
}

func sleep(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// listenAtRelay keeps the connection to the relay open for as long as the signer says to, and
// opens it again when it breaks.
func listenAtRelay(ctx context.Context, socket string, limit *phoneLimits) {
	wait, retry, said := time.Duration(0), time.Second, ""
	for sleep(ctx, wait) {
		pass, ok := mailboxPass(ctx, socket)
		if !ok || pass.Off {
			wait, retry = mailboxAsk.get(), time.Second
			continue
		}
		began := time.Now()
		err := listenOnce(ctx, socket, limit, pass, func() {
			log.Printf("listening at %s for the iPhone app", pass.Relay)
			said = ""
		})
		if ctx.Err() != nil {
			return
		}
		askSigner(ctx, socket, "mailbox.seen", map[string]string{"up": "false"}, nil)
		if time.Since(began) > 2*mailboxPing.get() {
			retry = time.Second
		}
		if errors.Is(err, errStopListening) {
			log.Printf("no longer listening at %s for the iPhone app: the signer says to stop", pass.Relay)
			wait, retry, said = 0, time.Second, ""
			continue
		}
		// The same failure is written once, not at every try.
		if err != nil && err.Error() != said {
			said = err.Error()
			log.Printf("the connection to the relay at %s ended: %v; trying again", pass.Relay, err)
		}
		wait = retry + time.Duration(rand.Int64N(int64(retry)/2+1))
		retry = min(2*retry, mailboxRetry)
	}
}

var errStopListening = errors.New("the signer says to stop listening")

// listenOnce opens one connection and serves it until it breaks, or the signer says to stop or
// to listen somewhere else.
func listenOnce(ctx context.Context, socket string, limit *phoneLimits, pass wire.MailboxPass, connected func()) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	header := http.Header{"Authorization": {"Bearer " + pass.Pass}, "User-Agent": {"secondkey"}}
	conn, err := wsock.Dial(ctx, strings.TrimRight(pass.Relay, "/")+"/v1/mailbox/"+pass.Mailbox+"/listen", header)
	if err != nil {
		return err
	}
	defer conn.Close()
	connected()
	askSigner(ctx, socket, "mailbox.seen", map[string]string{"up": "true"}, nil)

	stop := make(chan error, 1)
	go func() {
		t := time.NewTicker(mailboxAsk.get())
		defer t.Stop()
		pinged := time.Now()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
			// Turned off at the Mac, the connection is gone within seconds.
			now, ok := mailboxPass(ctx, socket)
			if ok && (now.Off || now.Mailbox != pass.Mailbox || now.Relay != pass.Relay) {
				stop <- errStopListening
				conn.Close()
				return
			}
			if time.Since(pinged) < mailboxPing.get() {
				continue
			}
			pinged = time.Now()
			if conn.Ping() != nil {
				conn.Close()
				return
			}
			askSigner(ctx, socket, "mailbox.seen", map[string]string{"up": "true"}, nil)
		}
	}()
	go func() {
		<-ctx.Done()
		conn.Close()
	}()

	alive := func() { _ = conn.SetReadDeadline(time.Now().Add(mailboxPing.get()*5/2 + 5*time.Second)) }
	alive()
	busy := make(chan struct{}, relayedCalls)
	for {
		call, err := conn.Read(alive)
		if err != nil {
			select {
			case why := <-stop:
				return why
			default:
				return err
			}
		}
		// A call is eight bytes that name it, and the frame.
		if len(call) <= 8 {
			continue
		}
		name, frame := call[:8], call[8:]
		answer := func(status int, body []byte) {
			out := make([]byte, 0, 10+len(body))
			out = append(out, name...)
			out = append(out, byte(status>>8), byte(status))
			_ = conn.Write(append(out, body...))
		}
		refuse := func(status int, text string) {
			body, _ := json.Marshal(wire.ErrorBody{Error: text})
			answer(status, body)
		}
		if len(frame) > maxPhoneFrame {
			refuse(http.StatusRequestEntityTooLarge, "the frame is too long")
			continue
		}
		if !limit.relay.allow() {
			refuse(http.StatusTooManyRequests, "too many calls; try again in a moment")
			continue
		}
		select {
		case busy <- struct{}{}:
		default:
			refuse(http.StatusTooManyRequests, "too many calls at once; try again in a moment")
			continue
		}
		go func() {
			defer func() { <-busy }()
			// The relay waits fifteen seconds for an answer; a call held longer is lost anyway.
			cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
			defer cancel()
			status, body, sealed := carryPhone(cctx, socket, frame)
			if sealed {
				limit.accepted(&limit.relay)
			}
			answer(status, body)
		}()
	}
}
