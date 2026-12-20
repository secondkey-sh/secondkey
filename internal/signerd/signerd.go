// Package signerd puts the signer behind two local sockets.
//
// signer.sock is for the front end and accepts only relayed agent API calls and web page calls. admin.sock is for
// the console and is readable by the signer's own user (and root) only. Which socket a caller
// can open decides what it may ask, so the front end cannot reach an admin operation.
package signerd

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"time"

	"github.com/secondkey-sh/secondkey/internal/signer"
	"github.com/secondkey-sh/secondkey/internal/wire"
)

const (
	FrontSocket = "signer.sock"
	AdminSocket = "admin.sock"
	maxLine     = 1 << 20
)

// Serve listens until ctx is cancelled.
func Serve(ctx context.Context, core *signer.Core, runDir, frontendGroup string) error {
	if err := os.MkdirAll(runDir, 0o750); err != nil {
		return err
	}
	front, err := listen(filepath.Join(runDir, FrontSocket), 0o660, frontendGroup)
	if err != nil {
		return err
	}
	admin, err := listen(filepath.Join(runDir, AdminSocket), 0o600, "")
	if err != nil {
		return err
	}
	go func() {
		<-ctx.Done()
		front.Close()
		admin.Close()
	}()
	go func() {
		t := time.NewTicker(time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				core.Tick()
			}
		}
	}()
	go accept(ctx, admin, func(ctx context.Context, req *wire.RPCRequest) (int, any) { return adminOp(core, req) })
	accept(ctx, front, func(ctx context.Context, req *wire.RPCRequest) (int, any) {
		switch req.Op {
		case "api":
			return core.HandleAPI(ctx, req.Envelope)
		case "ui":
			return core.HandleUI(req.Args["op"], req.Payload)
		case "phone":
			// A sealed frame of a paired phone. The front end cannot read it or its answer.
			var in wire.PhoneFrame
			if err := json.Unmarshal(req.Payload, &in); err != nil {
				return 400, wire.ErrorBody{Error: "bad message"}
			}
			return core.HandlePhone(ctx, in.Frame)
		case "config":
			return 200, core.FrontendConfig()
		case "alerts":
			// Findings to send a notification about. Each is handed out once.
			return 200, core.Alerts()
		case "waiting":
			// How many of each sort wait, as numbers, to take a phone's notification back once
			// the last of a sort is gone. A lie at worst leaves a notification up or takes one
			// back early, which the front end can do anyway.
			return 200, core.Waiting()
		case "request.outcome":
			// How a request the front end notified about ended, to tidy the notification.
			return core.RequestOutcome(req.Args["id"])
		case "push.gone":
			// A push service said a device no longer exists. At worst a lie stops notifications
			// to a device, which the front end can do anyway by not sending them.
			if err := core.PushGone(req.Args["id"]); err != nil {
				return 500, wire.ErrorBody{Error: err.Error()}
			}
			return 200, struct{}{}
		case "phone.push.gone":
			// The relay said Apple no longer knows a phone's address. Not trusted, as above.
			if err := core.PhonePushGone(req.Args["name"], req.Args["address"]); err != nil {
				return 500, wire.ErrorBody{Error: err.Error()}
			}
			return 200, struct{}{}
		case "mailbox.pass":
			// What the front end listens at the relay with, for the iPhone app's calls, or
			// that it is not to. The pass opens a connection for a few minutes; the key behind
			// it stays with the signer.
			return 200, core.MailboxPass()
		case "mailbox.seen":
			// Whether the front end's connection to the relay is up. Its word, for a line in
			// the app.
			core.MailboxSeen(req.Args["up"] == "true")
			return 200, struct{}{}
		case "push.result":
			// Whether a device said it showed a notification. The front end's word: at worst a
			// lie shows a wrong warning about a phone.
			if err := core.PushResult(req.Args["id"], req.Args["shown"] == "true"); err != nil {
				return 500, wire.ErrorBody{Error: err.Error()}
			}
			return 200, struct{}{}
		}
		return 403, wire.ErrorBody{Error: "this socket only relays agent API calls and web page calls"}
	})
	return nil
}

func listen(path string, mode os.FileMode, group string) (net.Listener, error) {
	_ = os.Remove(path)
	l, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if group != "" {
		g, err := user.LookupGroup(group)
		if err != nil {
			return nil, err
		}
		gid, _ := strconv.Atoi(g.Gid)
		if err := os.Chown(path, -1, gid); err != nil {
			return nil, fmt.Errorf("give %s to group %s: %w", path, group, err)
		}
	}
	if err := os.Chmod(path, mode); err != nil {
		return nil, err
	}
	return l, nil
}

type handler func(ctx context.Context, req *wire.RPCRequest) (int, any)

func accept(ctx context.Context, l net.Listener, h handler) {
	for {
		conn, err := l.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			time.Sleep(50 * time.Millisecond)
			continue
		}
		go func() {
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(90 * time.Second))
			sc := bufio.NewScanner(conn)
			sc.Buffer(make([]byte, 0, 64*1024), maxLine)
			if !sc.Scan() {
				return
			}
			var req wire.RPCRequest
			status, body := 400, any(wire.ErrorBody{Error: "bad message"})
			if err := json.Unmarshal(sc.Bytes(), &req); err == nil {
				status, body = h(ctx, &req)
			}
			raw, _ := json.Marshal(body)
			out, _ := json.Marshal(wire.RPCResponse{Status: status, Body: raw})
			if len(out) >= maxLine-1 {
				// The reader takes no longer line, and would report only that it broke off.
				raw, _ = json.Marshal(wire.ErrorBody{Error: "the signer's answer is too long to send"})
				out, _ = json.Marshal(wire.RPCResponse{Status: 500, Body: raw})
			}
			_, _ = conn.Write(append(out, '\n'))
		}()
	}
}

func adminOp(core *signer.Core, req *wire.RPCRequest) (int, any) {
	fail := func(err error) (int, any) { return 400, wire.ErrorBody{Error: err.Error()} }
	a := req.Args
	switch req.Op {
	case "pending":
		return 200, core.Pending()
	case "grants":
		return 200, core.LiveGrants()
	case "deny":
		v, err := core.Deny(a["id"], a["by"])
		if err != nil {
			return fail(err)
		}
		return 200, v
	case "revoke":
		if err := core.Revoke(a["id"], a["by"]); err != nil {
			return fail(err)
		}
		return 200, struct{}{}
	case "approver.add":
		link, err := core.ApproverAdd(a["name"])
		if err != nil {
			return fail(err)
		}
		return 200, map[string]string{"link": link}
	case "approver.code":
		code, err := core.ApproverCode(a["name"])
		if err != nil {
			return fail(err)
		}
		return 200, map[string]string{"code": code}
	case "approver.pending":
		fp, err := core.ApproverPending(a["name"])
		if err != nil {
			return fail(err)
		}
		return 200, map[string]string{"fingerprint": fp}
	case "approver.confirm":
		if err := core.ApproverConfirm(a["name"], a["fingerprint"]); err != nil {
			return fail(err)
		}
		return 200, struct{}{}
	case "reload":
		warn, err := core.Reload()
		if err != nil {
			return fail(err)
		}
		return 200, map[string][]string{"warnings": warn}
	case "keys":
		return 200, core.Keys()
	case "box":
		return 200, map[string]string{"box": core.BoxPublic()}
	case "key.authorized":
		line, err := core.KeyAuthorized(a["name"])
		if err != nil {
			return fail(err)
		}
		return 200, map[string]string{"line": line}
	case "approver.list":
		return 200, core.ApproverList()
	case "push.targets":
		// The devices `secondkey admin notify-test` sends a test to.
		return 200, core.PushTargets()
	case "approver.export":
		// The passkeys a Mac is to accept approvals from. Reading only: the console still
		// approves nothing.
		list, err := core.ApproverExport(a["name"])
		if err != nil {
			return fail(err)
		}
		return 200, list
	case "phone.pair":
		// A pairing code for a new phone. It approves nothing: the phone that scans it counts
		// only after a passkey allowed its keys, and a Mac puts it on its own list itself.
		p, err := core.PhonePair(a["name"], a["url"])
		if err != nil {
			return fail(err)
		}
		return 200, p
	case "phone.list":
		return 200, core.Phones()
	case "phone.reach":
		// Whether phones reach this Mac through the relay too. No secret.
		return 200, map[string]string{"reach": core.Reach()}
	case "phone.remove":
		if err := core.PhoneRemove(a["name"]); err != nil {
			return fail(err)
		}
		return 200, struct{}{}
	case "approver.remove":
		gone, err := core.ApproverRemove(a["name"])
		if err != nil {
			return fail(err)
		}
		return 200, gone
	}
	return 400, wire.ErrorBody{Error: "unknown admin operation"}
}

// Call sends one request to a signer socket and returns the reply.
func Call(ctx context.Context, socket string, req *wire.RPCRequest) (*wire.RPCResponse, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", socket)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	b, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	if _, err := conn.Write(append(b, '\n')); err != nil {
		return nil, err
	}
	sc := bufio.NewScanner(conn)
	sc.Buffer(make([]byte, 0, 64*1024), maxLine)
	if !sc.Scan() {
		if err := sc.Err(); err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("the signer closed the connection")
	}
	var resp wire.RPCResponse
	if err := json.Unmarshal(sc.Bytes(), &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}
