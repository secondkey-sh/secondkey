package client

import (
	"errors"
	"io"
	"net"
	"os"
	"strconv"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/secondkey-sh/secondkey/internal/wire"
)

// Checking whether a host has a key installed, without unlocking the key.
//
// SSH lets a client ask "would you accept this public key for this user?" before it signs
// anything. The local agent asks exactly that and stops: the chip is never asked to sign, so no
// password is needed. To the host it looks like one login that was started and abandoned, which
// is why this runs when the approver asks for it and not on a timer.

// askOnly offers a public key and refuses to sign. Being asked to sign means the host said yes.
type askOnly struct {
	pub      ssh.PublicKey
	accepted *bool
}

func (s askOnly) PublicKey() ssh.PublicKey { return s.pub }
func (s askOnly) Sign(io.Reader, []byte) (*ssh.Signature, error) {
	*s.accepted = true
	return nil, errors.New("asked only")
}

// HostAccepts reports installed, refused or unreachable for one host, user and public key,
// without the key being unlocked.
func HostAccepts(h wire.HostAddr, user string, pub ssh.PublicKey) string {
	return hostAccepts(h, user, pub)
}

// hostAccepts reports installed, refused or unreachable for one host, user and key.
func hostAccepts(h wire.HostAddr, user string, pub ssh.PublicKey) string {
	addr := net.JoinHostPort(h.Address, strconv.Itoa(h.Port))
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		return "unreachable"
	}
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	accepted := false
	cfg := &ssh.ClientConfig{
		User: user,
		Auth: []ssh.AuthMethod{ssh.PublicKeys(askOnly{pub, &accepted})},
		// Nothing secret is sent and nothing is trusted from the answer beyond yes or no.
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         5 * time.Second,
	}
	c, _, _, err := ssh.NewClientConn(conn, addr, cfg)
	if c != nil {
		c.Close()
	}
	conn.Close()
	switch {
	case accepted:
		return "installed"
	case err != nil && isHandshakeFailure(err):
		return "unreachable"
	}
	return "refused"
}

// isHandshakeFailure tells "could not talk SSH to it" from "it said no to the key".
func isHandshakeFailure(err error) bool {
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return true
	}
	msg := err.Error()
	for _, s := range []string{"unable to authenticate", "no supported methods remain"} {
		if len(msg) >= len(s) && containsFold(msg, s) {
			return false
		}
	}
	return true
}

func containsFold(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

// checkHosts asks every host of every key held here, for every user, and tells the broker.
func (a *KeyAgent) checkHosts(at int64) {
	_, _ = a.c.BrokerKeys() // hosts added on the pages since the last look
	sem := make(chan struct{}, 8)
	for _, m := range a.c.LocalKeys() {
		if m.NoServers() {
			continue // an account at a cloud, or a namespace, is not asked the way a server is
		}
		pubLine, err := os.ReadFile(a.c.keyPath(m.Name, "pub"))
		if err != nil {
			continue
		}
		pub, _, _, _, err := ssh.ParseAuthorizedKey(pubLine)
		if err != nil {
			continue
		}
		var mu sync.Mutex
		var wg sync.WaitGroup
		out := wire.HostChecks{At: at}
		for _, h := range m.Hosts {
			for _, u := range m.UsersOn(h) {
				wg.Add(1)
				go func(h wire.HostAddr, u string) {
					defer wg.Done()
					sem <- struct{}{}
					state := hostAccepts(h, u, pub)
					<-sem
					mu.Lock()
					out.Checks = append(out.Checks, wire.HostCheck{Host: h.Name, User: u, State: state})
					mu.Unlock()
				}(h, u)
			}
		}
		wg.Wait()
		if _, err := a.c.call("POST", "/v1/keys/"+m.Name+"/hosts", out, nil); err != nil {
			a.logf("could not report the host check for key %s: %v", m.Name, err)
			continue
		}
		a.logf("checked %d host and user pairs for key %s", len(out.Checks), m.Name)
	}
}
