package frontend

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/secondkey-sh/secondkey/internal/signerd"
	"github.com/secondkey-sh/secondkey/internal/wire"
)

// The iPhone app's one route. A phone posts a sealed frame and gets a sealed frame back. The
// front end can read neither and decides nothing: it hands the bytes to the signer, which
// checks whose they are. This route may be the only one of the front end that is reachable
// from the internet (through a tunnel), so it takes little, slowly, from anybody.

// maxPhoneFrame is the longest frame carried. The signer has the same limit.
const maxPhoneFrame = 64 * 1024

// phoneLimit lets through a burst of calls and then a steady few a second, for all phones
// together and both ways they come, posted here or through the relay: a paired phone makes one
// call every half minute while it waits, or one every few seconds through the relay.
type phoneLimit struct {
	mu     sync.Mutex
	tokens float64
	at     time.Time
}

const (
	phoneBurst = 40
	phoneRate  = 10 // a second
)

func (l *phoneLimit) allow() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	if l.at.IsZero() {
		l.tokens = phoneBurst
	} else {
		l.tokens = min(phoneBurst, l.tokens+now.Sub(l.at).Seconds()*phoneRate)
	}
	l.at = now
	if l.tokens < 1 {
		return false
	}
	l.tokens--
	return true
}

// carryPhone hands one sealed frame to the signer and returns what to answer: the sealed
// answer and true, or a status and the signer's plain refusal.
func carryPhone(ctx context.Context, socket string, frame []byte) (status int, body []byte, sealed bool) {
	payload, _ := json.Marshal(wire.PhoneFrame{Frame: frame})
	resp, err := signerd.Call(ctx, socket, &wire.RPCRequest{Op: "phone", Payload: payload})
	if err != nil {
		body, _ = json.Marshal(wire.ErrorBody{Error: "the signer does not answer"})
		return http.StatusBadGateway, body, false
	}
	var out wire.PhoneFrame
	if resp.Status != http.StatusOK || json.Unmarshal(resp.Body, &out) != nil || len(out.Frame) == 0 {
		return resp.Status, resp.Body, false
	}
	return http.StatusOK, out.Frame, true
}

func phoneRoute(socket string, limit *phoneLimit) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !limit.allow() {
			w.Header().Set("Retry-After", "2")
			writeJSON(w, http.StatusTooManyRequests, wire.ErrorBody{Error: "too many calls; try again in a moment"})
			return
		}
		frame, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxPhoneFrame))
		if err != nil || len(frame) == 0 {
			writeJSON(w, http.StatusBadRequest, wire.ErrorBody{Error: "the frame is missing or too long"})
			return
		}
		// The signer holds a waiting list open for up to 50 seconds.
		ctx, cancel := context.WithTimeout(r.Context(), 80*time.Second)
		defer cancel()
		status, body, sealed := carryPhone(ctx, socket, frame)
		if !sealed {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			_, _ = w.Write(body)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(body)
	}
}
