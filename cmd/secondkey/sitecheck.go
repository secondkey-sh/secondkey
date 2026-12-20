package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

// What the tailnet address of the approval site leads to, looked at whenever this Mac is about to
// take a new passkey.
//
// Comparing the passkey's code shows that the page and this Mac speak of the same passkey. It
// does not show that the passkey is the phone's: whoever serves the page decides what it says.
// tailscale serve is run as the person, so a program of theirs could have put a page of its own
// on the address. That much this Mac can see for itself, and then it takes no passkey. It does
// not see a front end that was taken over, nor a change made and undone between two looks; the
// docs say so (docs/enclave-keys.md, "What it protects against").

// Variables for the tests.
var (
	webService    = "/Library/LaunchDaemons/dev.secondkey.web.plist"
	tailscaleSock = "/var/run/tailscaled.socket"
	servedConfig  = readServed
)

var errNotServed = errors.New("the approval site's address does not lead to SecondKey on this Mac")

// serveConfig is the part of Tailscale's serve settings that says where an address leads.
// Foreground holds those of a `tailscale serve` that runs in a terminal, which go first.
type serveConfig struct {
	TCP map[string]struct {
		HTTPS      bool
		TCPForward string
	}
	Web map[string]struct {
		Handlers map[string]struct{ Proxy string }
	}
	Foreground map[string]*serveConfig
}

var listenRE = regexp.MustCompile(`<string>--listen</string>\s*<string>127\.0\.0\.1:([0-9]{1,5})</string>`)

// siteCheck says no (errNotServed) when the approval site at origin is a tailnet address that
// leads somewhere else than to the front end installed on this Mac. Where there is nothing to
// look at (no front end here, or an address that is not Tailscale's) it says nothing; where it
// could not look it returns a note for the person.
func siteCheck(origin string) (note string, err error) {
	plist, err := os.ReadFile(webService)
	if err != nil {
		return "", nil
	}
	m := listenRE.FindSubmatch(plist)
	u, uerr := url.Parse(origin)
	if m == nil || uerr != nil || u.Scheme != "https" || !strings.HasSuffix(strings.ToLower(u.Hostname()), ".ts.net") {
		return "", nil
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	c, err := servedConfig()
	if err != nil {
		return fmt.Sprintf("Could not see where %s leads (%v). If Tailscale is on, check it yourself before you go on: tailscale serve status", showName(u.Host), err), nil
	}
	if why := c.leadsElsewhere(strings.ToLower(u.Hostname())+":"+port, port, string(m[1])); why != "" {
		return "", fmt.Errorf("%w: %s. No passkey is taken from a page like that. If you did not change it yourself, find out which program did. To put it right, as yourself:\n\n  tailscale serve --bg --https=%s http://127.0.0.1:%s\n\nand run this again. If you serve it another way on purpose, add --unchecked-site",
			errNotServed, why, port, m[1])
	}
	return "", nil
}

// leadsElsewhere is what is wrong with an address, or "" when all of it leads to the front end.
func (c *serveConfig) leadsElsewhere(address, port, local string) string {
	for _, f := range c.Foreground {
		if f == nil {
			continue
		}
		_, web := f.Web[address]
		if _, tcp := f.TCP[port]; web || tcp {
			return "a tailscale serve or funnel that is running now has taken " + showName(address)
		}
	}
	if t := c.TCP[port]; t.TCPForward != "" {
		return fmt.Sprintf("%s is passed on to %s", showName(address), showName(t.TCPForward))
	}
	site, ok := c.Web[address]
	if !ok || len(site.Handlers) == 0 {
		return "Tailscale serves nothing at " + showName(address)
	}
	for path, h := range site.Handlers {
		to := strings.TrimSuffix(strings.TrimPrefix(h.Proxy, "http://"), "/")
		if path != "/" || to != "127.0.0.1:"+local && to != "localhost:"+local {
			if to == "" {
				to = "a file or a text"
			}
			return fmt.Sprintf("%s%s leads to %s", showName(address), showName(path), showName(to))
		}
	}
	return ""
}

// readServed asks Tailscale for its serve settings: the daemon itself where it has a socket,
// which belongs to root, and otherwise the tailscale program, run as the person and never as
// root, since it may lie in a folder of theirs.
func readServed() (*serveConfig, error) {
	var b []byte
	var err error
	if b, err = servedFromDaemon(); err != nil {
		if b, err = servedFromProgram(); err != nil {
			return nil, err
		}
	}
	var c serveConfig
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, errors.New("Tailscale's answer cannot be read")
	}
	return &c, nil
}

func servedFromDaemon() ([]byte, error) {
	hc := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", tailscaleSock)
		},
	}}
	resp, err := hc.Get("http://local-tailscaled.sock/localapi/v0/serve-config")
	if err != nil {
		return nil, errors.New("Tailscale does not answer")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("Tailscale answered %s", resp.Status)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 1<<20))
}

func servedFromProgram() ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	for _, p := range []string{"/Applications/Tailscale.app/Contents/MacOS/Tailscale", "/opt/homebrew/bin/tailscale", "/usr/local/bin/tailscale"} {
		if _, err := os.Stat(p); err != nil {
			continue
		}
		cmd := exec.CommandContext(ctx, p, "serve", "status", "--json")
		if os.Geteuid() == 0 {
			who := os.Getenv("SUDO_USER")
			if who == "" || who == "root" || !userRE.MatchString(who) {
				return nil, errors.New("it is not known whose Tailscale to ask")
			}
			cmd = exec.CommandContext(ctx, "/usr/bin/sudo", "-n", "-H", "-u", who, p, "serve", "status", "--json")
		}
		out, err := cmd.Output()
		if err != nil {
			return nil, errors.New("tailscale serve status failed")
		}
		return out, nil
	}
	return nil, errors.New("Tailscale was not found")
}

var userRE = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]*$`)

// lookAtSite is siteCheck for a command: it prints the note. unchecked skips it.
func lookAtSite(origin string, unchecked bool) error {
	if unchecked {
		return nil
	}
	note, err := siteCheck(origin)
	if note != "" {
		fmt.Fprintln(os.Stderr, note)
	}
	return err
}

// siteChanged is the look taken every second while a page is open to make a passkey. Only the
// daemon is asked: starting a program each time would be too much, and the look before and the
// one after are taken either way.
func siteChanged(origin string, unchecked bool) error {
	if _, err := os.Stat(tailscaleSock); err != nil || unchecked {
		return nil
	}
	_, err := siteCheck(origin)
	return err
}
