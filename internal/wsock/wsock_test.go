package wsock

import (
	"bufio"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/secondkey-sh/secondkey/internal/wire"
)

// serve answers one WebSocket handshake and hands the raw connection to then.
func serve(t *testing.T, then func(c net.Conn, r *bufio.Reader)) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer pass" {
			http.Error(w, `{"error":"listening takes a pass"}`, http.StatusForbidden)
			return
		}
		if r.URL.Path == "/elsewhere" {
			http.Redirect(w, r, "/", http.StatusFound)
			return
		}
		c, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer c.Close()
		sum := sha1.Sum([]byte(r.Header.Get("Sec-WebSocket-Key") + guid))
		_, _ = c.Write([]byte("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + base64.StdEncoding.EncodeToString(sum[:]) + "\r\n\r\n"))
		then(c, rw.Reader)
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

// frame is a server's frame: not masked.
func frame(first byte, payload []byte) []byte {
	out := []byte{first}
	switch n := len(payload); {
	case n < 126:
		out = append(out, byte(n))
	case n < 1<<16:
		out = append(out, 126, byte(n>>8), byte(n))
	default:
		out = append(out, 127, 0, 0, 0, 0, byte(n>>24), byte(n>>16), byte(n>>8), byte(n))
	}
	return append(out, payload...)
}

// readFrame reads one frame a client sent and takes the mask off.
func readFrame(r *bufio.Reader) (op byte, payload []byte, err error) {
	var head [2]byte
	if _, err = io.ReadFull(r, head[:]); err != nil {
		return
	}
	if head[1]&0x80 == 0 {
		return 0, nil, errors.New("a client's frame was not masked")
	}
	n := int(head[1] & 0x7f)
	if n == 126 {
		var b [2]byte
		if _, err = io.ReadFull(r, b[:]); err != nil {
			return
		}
		n = int(b[0])<<8 | int(b[1])
	}
	var mask [4]byte
	if _, err = io.ReadFull(r, mask[:]); err != nil {
		return
	}
	payload = make([]byte, n)
	if _, err = io.ReadFull(r, payload); err != nil {
		return
	}
	for i := range payload {
		payload[i] ^= mask[i&3]
	}
	return head[0] & 0x0f, payload, nil
}

var pass = http.Header{"Authorization": {"Bearer pass"}}

func TestMessagesGoBothWaysWholeAndAPingIsAnswered(t *testing.T) {
	long := []byte(strings.Repeat("abcdefgh", 9000)) // 72 KiB: the longest form of a length
	got := make(chan string, 8)
	url := serve(t, func(c net.Conn, r *bufio.Reader) {
		_, _ = c.Write(frame(0x80|opPing, []byte("hi")))
		_, _ = c.Write(frame(opBinary, []byte("in ")))          // a message in three parts,
		_, _ = c.Write(frame(0x80|opPing, nil))                 // with a ping between them
		_, _ = c.Write(frame(opContinue, []byte("three ")))     //
		_, _ = c.Write(frame(0x80|opContinue, []byte("parts"))) //
		_, _ = c.Write(frame(0x80|opBinary, long))
		for {
			op, payload, err := readFrame(r)
			if err != nil {
				return
			}
			switch op {
			case opPong:
				got <- "pong " + string(payload)
			case opBinary:
				got <- "message " + string(payload)
			case opPing:
				_, _ = c.Write(frame(0x80|opPong, payload))
				got <- "ping"
			case opClose:
				got <- "close"
				return
			}
		}
	})
	conn, err := Dial(context.Background(), url+"/v1/x", pass)
	if err != nil {
		t.Fatal(err)
	}
	seen := 0
	m, err := conn.Read(func() { seen++ })
	if err != nil || string(m) != "in three parts" {
		t.Fatalf("read %q, %v", m, err)
	}
	if m, err = conn.Read(nil); err != nil || string(m) != string(long) {
		t.Fatalf("the long message came as %d bytes, %v", len(m), err)
	}
	if seen != 5 {
		t.Errorf("the connection was seen alive %d times, want 5", seen)
	}
	if err := conn.Write([]byte(strings.Repeat("x", 300))); err != nil {
		t.Fatal(err)
	}
	if err := conn.Ping(); err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	want := []string{"pong hi", "pong ", "message " + strings.Repeat("x", 300), "ping", "close"}
	for _, w := range want {
		select {
		case g := <-got:
			if g != w {
				t.Errorf("the server got %.40q, want %.40q", g, w)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("the server never got %.40q", w)
		}
	}
}

func TestARefusalARedirectAndASilentServerAreErrorsNotConnections(t *testing.T) {
	url := serve(t, func(c net.Conn, r *bufio.Reader) { time.Sleep(time.Second) })
	var refused *Refused
	if _, err := Dial(context.Background(), url, nil); !errors.As(err, &refused) || refused.Status != 403 || !strings.Contains(refused.Body, "pass") {
		t.Errorf("without the pass: %v", err)
	}
	// Told to go elsewhere, it does not go.
	if _, err := Dial(context.Background(), url+"/elsewhere", pass); !errors.As(err, &refused) || refused.Status != 302 {
		t.Errorf("a redirect: %v", err)
	}
	if _, err := Dial(context.Background(), "ftp://example.com", nil); err == nil {
		t.Error("an address that is none was dialled")
	}
	conn, err := Dial(context.Background(), url, pass)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	if _, err := conn.Read(nil); err == nil {
		t.Error("a read from a server that says nothing returned")
	}
}

func TestWhatAServerMustNotSendEndsTheConnection(t *testing.T) {
	for what, bytes := range map[string][]byte{
		"a masked frame":            {0x80 | opBinary, 0x80 | 1, 1, 2, 3, 4, 5},
		"a message too long":        {0x80 | opBinary, 127, 0, 0, 0, 0, 1, 0, 0, 0},
		"text":                      frame(0x80|1, []byte("hello")),
		"a part of no message":      frame(0x80|opContinue, []byte("x")),
		"a message inside another":  append(frame(opBinary, []byte("a")), frame(0x80|opBinary, []byte("b"))...),
		"a ping in parts":           frame(opPing, nil),
		"a frame with unknown bits": frame(0xc0|opBinary, []byte("x")),
	} {
		url := serve(t, func(c net.Conn, r *bufio.Reader) {
			_, _ = c.Write(bytes)
			time.Sleep(200 * time.Millisecond)
		})
		conn, err := Dial(context.Background(), url, pass)
		if err != nil {
			t.Fatal(err)
		}
		_ = conn.SetReadDeadline(time.Now().Add(time.Second))
		if m, err := conn.Read(nil); err == nil {
			t.Errorf("%s was read as %q", what, m)
		}
		conn.Close()
	}
	// A close is the end, said plainly.
	url := serve(t, func(c net.Conn, r *bufio.Reader) { _, _ = c.Write(frame(0x80|opClose, []byte{0x0f, 0xa0})) })
	conn, err := Dial(context.Background(), url, pass)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Read(nil); err != io.EOF {
		t.Errorf("after a close: %v", err)
	}
}

func TestAServerThatNeverEndsItsHeadersIsStoppedAtTheLimit(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	sent := make(chan int, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = c.Write([]byte("HTTP/1.1 101 Switching Protocols\r\n"))
		total := 0
		line := []byte("X-Filler: " + strings.Repeat("a", 1000) + "\r\n")
		for total < 4<<20 {
			n, err := c.Write(line)
			total += n
			if err != nil {
				break
			}
		}
		sent <- total
	}()
	_, err = Dial(context.Background(), "http://"+ln.Addr().String()+"/", nil)
	if err == nil {
		t.Fatal("a handshake that never ends was accepted")
	}
	if n := <-sent; n >= 4<<20 {
		t.Fatalf("the client kept reading: the server got all %d bytes out", n)
	}
}

func TestARefusalTextShowsNoControlCharacters(t *testing.T) {
	r := &Refused{Status: 403, Body: "no\nINFO fake line\r\x1b[31m"}
	if got := r.Error(); strings.ContainsAny(got, "\n\r\x1b") {
		t.Fatalf("control characters in %q", got)
	}
}

func TestPlainHTTPIsDialledOnlyOnThisMac(t *testing.T) {
	_, err := Dial(context.Background(), "http://relay.example.com/v1/mailbox/x/listen", http.Header{"Authorization": {"Bearer pass"}})
	if err == nil || !strings.Contains(err.Error(), "not https") {
		t.Fatalf("a plain http relay elsewhere was dialled: %v", err)
	}
}

func TestOnlyThisMacCountsAsLoopback(t *testing.T) {
	for _, h := range []string{"localhost", "127.0.0.1", "::1"} {
		if !wire.LoopbackHost(h) {
			t.Errorf("%s is this Mac", h)
		}
	}
	for _, h := range []string{"relay.example.com", "10.0.0.1", "127.0.0.1.evil.com", ""} {
		if wire.LoopbackHost(h) {
			t.Errorf("%s is not this Mac", h)
		}
	}
}
