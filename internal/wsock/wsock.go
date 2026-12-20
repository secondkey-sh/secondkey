// Package wsock is the client's half of a WebSocket, as much of it as the front end needs to
// keep a connection open to the relay: binary messages both ways, pings, and a close. Written
// here so that the front end takes no dependency for it.
package wsock

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/secondkey-sh/secondkey/internal/wire"
)

// MaxMessage is the longest message read. The relay's frames are at most 64 KiB and a few
// bytes; a longer one ends the connection.
const MaxMessage = 128 * 1024

const guid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

// Refused is the server's answer when it is not a WebSocket: its status and what it said.
type Refused struct {
	Status int
	Body   string
}

// Error says what the server said, with every control character taken out: what a server sends
// is not trusted, and this goes into a log, where a newline would make a line of its own.
func (r *Refused) Error() string {
	clean := strings.Map(func(c rune) rune {
		if unicode.IsControl(c) {
			return ' '
		}
		return c
	}, strings.TrimSpace(r.Body))
	return fmt.Sprintf("the server answered %d: %s", r.Status, clean)
}

// MaxHandshake is the most of a server's answer to the upgrade that is read: a server that
// never ends its headers must not fill the memory.
const MaxHandshake = 16 * 1024

// Conn is one open connection. One goroutine reads; any may write.
type Conn struct {
	c  net.Conn
	r  *bufio.Reader
	mu sync.Mutex // one frame is written at a time
}

// Dial opens a WebSocket at an http or https address, with the headers given. A redirect is
// not followed: the connection goes where it was told and nowhere a server sends it on to.
func Dial(ctx context.Context, address string, header http.Header) (*Conn, error) {
	u, err := url.Parse(address)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return nil, fmt.Errorf("%q is not an address to connect to", address)
	}
	if u.Scheme == "http" && !wire.LoopbackHost(u.Hostname()) {
		return nil, fmt.Errorf("%q is not https: a plain http address is used only on this Mac", address)
	}
	host := u.Host
	if u.Port() == "" {
		host = net.JoinHostPort(u.Hostname(), map[string]string{"https": "443", "http": "80"}[u.Scheme])
	}
	d := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
	var c net.Conn
	if u.Scheme == "https" {
		// HTTP/1.1 only: a WebSocket is opened by upgrading such a connection.
		c, err = (&tls.Dialer{NetDialer: d, Config: &tls.Config{ServerName: u.Hostname(), NextProtos: []string{"http/1.1"}, MinVersion: tls.VersionTLS12}}).DialContext(ctx, "tcp", host)
	} else {
		c, err = d.DialContext(ctx, "tcp", host)
	}
	if err != nil {
		return nil, err
	}
	// The handshake has until ctx ends, and twenty seconds at most.
	deadline := time.Now().Add(20 * time.Second)
	if t, ok := ctx.Deadline(); ok && t.Before(deadline) {
		deadline = t
	}
	_ = c.SetDeadline(deadline)
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		c.Close()
		return nil, err
	}
	key := base64.StdEncoding.EncodeToString(nonce)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		c.Close()
		return nil, err
	}
	for k, v := range header {
		req.Header[k] = v
	}
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Sec-WebSocket-Version", "13")
	req.Header.Set("Sec-WebSocket-Key", key)
	if err := req.Write(c); err != nil {
		c.Close()
		return nil, err
	}
	// The answer is read through a limit, so a server that never stops sending headers fills no
	// memory. The limit is lifted once the handshake is over: frames have their own.
	limit := &io.LimitedReader{R: c, N: MaxHandshake}
	r := bufio.NewReaderSize(limit, 4096)
	res, err := http.ReadResponse(r, req)
	if err != nil {
		c.Close()
		return nil, err
	}
	if res.StatusCode != http.StatusSwitchingProtocols {
		body, _ := io.ReadAll(io.LimitReader(res.Body, 1024))
		res.Body.Close()
		c.Close()
		return nil, &Refused{Status: res.StatusCode, Body: string(body)}
	}
	sum := sha1.Sum([]byte(key + guid))
	if !strings.EqualFold(res.Header.Get("Upgrade"), "websocket") || res.Header.Get("Sec-WebSocket-Accept") != base64.StdEncoding.EncodeToString(sum[:]) {
		c.Close()
		return nil, errors.New("the server did not open a WebSocket")
	}
	_ = c.SetDeadline(time.Time{})
	limit.N = math.MaxInt64
	return &Conn{c: c, r: r}, nil
}

const (
	opContinue = 0
	opBinary   = 2
	opClose    = 8
	opPing     = 9
	opPong     = 10
)

// write sends one frame, masked as a client's must be.
func (c *Conn) write(op byte, payload []byte) error {
	head := make([]byte, 0, 14)
	head = append(head, 0x80|op)
	switch n := len(payload); {
	case n < 126:
		head = append(head, 0x80|byte(n))
	case n < 1<<16:
		head = append(head, 0x80|126, byte(n>>8), byte(n))
	default:
		head = append(head, 0x80|127)
		head = binary.BigEndian.AppendUint64(head, uint64(n))
	}
	var mask [4]byte
	if _, err := rand.Read(mask[:]); err != nil {
		return err
	}
	out := make([]byte, len(head)+4+len(payload))
	copy(out, head)
	copy(out[len(head):], mask[:])
	for i, b := range payload {
		out[len(head)+4+i] = b ^ mask[i&3]
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	_ = c.c.SetWriteDeadline(time.Now().Add(20 * time.Second))
	_, err := c.c.Write(out)
	return err
}

// Write sends one binary message.
func (c *Conn) Write(message []byte) error { return c.write(opBinary, message) }

// Ping asks the server to answer. Read sees the answer and says nothing of it: a caller that
// sets a deadline before each Read learns of a dead connection by the deadline passing.
func (c *Conn) Ping() error { return c.write(opPing, nil) }

// SetReadDeadline sets when a Read that has got nothing gives up.
func (c *Conn) SetReadDeadline(t time.Time) error { return c.c.SetReadDeadline(t) }

// Read returns the next binary message. It answers pings itself. alive, if not nil, is called
// for anything the server sends, a pong too. io.EOF: the server closed the connection.
func (c *Conn) Read(alive func()) ([]byte, error) {
	var message []byte
	started := false
	for {
		var head [2]byte
		if _, err := io.ReadFull(c.r, head[:]); err != nil {
			return nil, err
		}
		if alive != nil {
			alive()
		}
		fin, op := head[0]&0x80 != 0, head[0]&0x0f
		if head[0]&0x70 != 0 || head[1]&0x80 != 0 {
			return nil, errors.New("the server sent a frame a server does not send")
		}
		n := uint64(head[1] & 0x7f)
		switch n {
		case 126:
			var b [2]byte
			if _, err := io.ReadFull(c.r, b[:]); err != nil {
				return nil, err
			}
			n = uint64(binary.BigEndian.Uint16(b[:]))
		case 127:
			var b [8]byte
			if _, err := io.ReadFull(c.r, b[:]); err != nil {
				return nil, err
			}
			n = binary.BigEndian.Uint64(b[:])
		}
		if n > MaxMessage || uint64(len(message))+n > MaxMessage || (op >= 8 && (n > 125 || !fin)) {
			return nil, errors.New("the server sent a frame that is too long")
		}
		payload := make([]byte, n)
		if _, err := io.ReadFull(c.r, payload); err != nil {
			return nil, err
		}
		switch op {
		case opPing:
			if err := c.write(opPong, payload); err != nil {
				return nil, err
			}
		case opPong:
		case opClose:
			_ = c.write(opClose, payload)
			return nil, io.EOF
		case opBinary, opContinue:
			if (op == opContinue) != started {
				return nil, errors.New("the server sent the parts of a message out of order")
			}
			started = true
			message = append(message, payload...)
			if fin {
				return message, nil
			}
		default:
			return nil, errors.New("the server sent something that is not bytes")
		}
	}
}

// Close says goodbye and closes the connection.
func (c *Conn) Close() error {
	_ = c.write(opClose, []byte{0x03, 0xe8})
	return c.c.Close()
}
