package signerd

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/secondkey-sh/secondkey/internal/wire"
)

func TestAnAnswerTooLongForTheSocketIsSaidToBeSoAndNotCutOff(t *testing.T) {
	// Socket paths are short on macOS.
	dir, err := os.MkdirTemp("", "sk")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	ctx, cancel := context.WithCancel(context.Background())
	path := filepath.Join(dir, "s")
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cancel(); l.Close() })
	go accept(ctx, l, func(_ context.Context, req *wire.RPCRequest) (int, any) {
		if req.Op == "long" {
			return 200, strings.Repeat("x", maxLine)
		}
		return 200, "short"
	})
	resp, err := Call(ctx, path, &wire.RPCRequest{Op: "long"})
	if err != nil {
		t.Fatalf("the caller learns only that it broke off: %v", err)
	}
	if resp.Status != 500 || !strings.Contains(string(resp.Body), "too long to send") {
		t.Errorf("a long answer: %d, %.80s", resp.Status, resp.Body)
	}
	if resp, err := Call(ctx, path, &wire.RPCRequest{Op: "other"}); err != nil || resp.Status != 200 {
		t.Errorf("the next call: %+v, %v", resp, err)
	}
}
