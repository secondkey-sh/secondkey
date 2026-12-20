package main

import (
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const testSite = "https://mini.tail0.ts.net:8443"

// withSite pretends a front end is installed here on 127.0.0.1:8443, and that Tailscale serves what
// the JSON says.
func withSite(t *testing.T, serve string) {
	t.Helper()
	svc, sock, cfg := webService, tailscaleSock, servedConfig
	t.Cleanup(func() { webService, tailscaleSock, servedConfig = svc, sock, cfg })
	webService = filepath.Join(t.TempDir(), "web.plist")
	plist := "<array>\n    <string>secondkey</string>\n    <string>serve</string>\n    <string>--listen</string>\n    <string>127.0.0.1:8443</string>\n</array>"
	if err := os.WriteFile(webService, []byte(plist), 0o600); err != nil {
		t.Fatal(err)
	}
	servedConfig = func() (*serveConfig, error) {
		if serve == "" {
			return nil, errors.New("Tailscale does not answer")
		}
		var c serveConfig
		if err := json.Unmarshal([]byte(serve), &c); err != nil {
			t.Fatal(err)
		}
		return &c, nil
	}
}

func servedAt(proxy string) string {
	return `{"TCP":{"8443":{"HTTPS":true}},"Web":{"mini.tail0.ts.net:8443":{"Handlers":{"/":{"Proxy":"` + proxy + `"}}}}}`
}

func TestNoPasskeyIsTakenWhileTheSitesAddressLeadsElsewhere(t *testing.T) {
	ours := servedAt("http://127.0.0.1:8443")
	for name, serve := range map[string]string{
		"another port":            servedAt("http://127.0.0.1:9999"),
		"another machine":         servedAt("https://evil.example"),
		"a folder":                `{"Web":{"mini.tail0.ts.net:8443":{"Handlers":{"/":{"Path":"/tmp/page"}}}}}`,
		"one path of it":          `{"Web":{"mini.tail0.ts.net:8443":{"Handlers":{"/":{"Proxy":"http://127.0.0.1:8443"},"/enrol":{"Proxy":"http://127.0.0.1:9999"}}}}}`,
		"the bare connection":     `{"TCP":{"8443":{"TCPForward":"127.0.0.1:9999"}}}`,
		"a serve in a terminal":   strings.TrimSuffix(ours, "}") + `,"Foreground":{"x":` + servedAt("http://127.0.0.1:9999") + `}}`,
		"a forward in one":        strings.TrimSuffix(ours, "}") + `,"Foreground":{"x":{"TCP":{"8443":{"TCPForward":"127.0.0.1:9999"}}}}}`,
		"nothing at that address": `{}`,
	} {
		withSite(t, serve)
		if _, err := siteCheck(testSite); !errors.Is(err, errNotServed) {
			t.Errorf("%s: %v", name, err)
		}
		// The whole command stops before it asks the signer for a link or a code, or confirms one.
		for _, args := range [][]string{{"add", "ivan"}, {"code", "ivan"}, {"confirm", "ivan", "1a2b-3c4d-5e6f-7a8b-9c0d"}} {
			rpc := func(op string, _ map[string]string, out any) error {
				if op != "approver.export" {
					t.Errorf("%s: %s asked the signer for %s", name, args[0], op)
					return errors.New("stop")
				}
				return json.Unmarshal([]byte(`{"origin":"`+testSite+`"}`), out)
			}
			if err := adminApprover(args, rpc, true, false, false); !errors.Is(err, errNotServed) {
				t.Errorf("%s: approver %s: %v", name, args[0], err)
			}
		}
	}
}

func TestTheSiteCheckDoesNotStandInTheWayOfAnHonestSetUp(t *testing.T) {
	for _, proxy := range []string{"http://127.0.0.1:8443", "http://localhost:8443", "http://127.0.0.1:8443/"} {
		withSite(t, servedAt(proxy))
		if note, err := siteCheck(testSite); note != "" || err != nil {
			t.Errorf("%s: %q, %v", proxy, note, err)
		}
	}
	// Addresses Tailscale does not serve: this Mac alone, or a proxy of the person's own.
	withSite(t, `{}`)
	for _, origin := range []string{"http://localhost:8443", "https://keys.example.com", ""} {
		if note, err := siteCheck(origin); note != "" || err != nil {
			t.Errorf("%s: %q, %v", origin, note, err)
		}
	}
	// Tailscale cannot be asked: the person is told, and goes on.
	withSite(t, "")
	if note, err := siteCheck(testSite); err != nil || !strings.Contains(note, "tailscale serve status") {
		t.Errorf("%q, %v", note, err)
	}
	// The broker is on another machine: there is no front end here to lead to.
	withSite(t, `{}`)
	webService += ".none"
	if note, err := siteCheck(testSite); note != "" || err != nil {
		t.Errorf("%q, %v", note, err)
	}
}

func TestTheSiteCheckAsksTailscalesOwnDaemon(t *testing.T) {
	withSite(t, "")
	servedConfig = readServed
	dir, err := os.MkdirTemp("/tmp", "sk")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	tailscaleSock = filepath.Join(dir, "s")
	l, err := net.Listen("unix", tailscaleSock)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	body := servedAt("http://127.0.0.1:9999")
	go http.Serve(l, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/localapi/v0/serve-config" || r.Method != "GET" {
			t.Errorf("asked %s %s", r.Method, r.URL.Path)
		}
		w.Write([]byte(body))
	}))
	if err := siteChanged(testSite, false); !errors.Is(err, errNotServed) {
		t.Fatalf("a change while waiting: %v", err)
	}
	if err := siteChanged(testSite, true); err != nil {
		t.Fatalf("with --unchecked-site: %v", err)
	}
	body = servedAt("http://127.0.0.1:8443")
	if err := siteChanged(testSite, false); err != nil {
		t.Fatal(err)
	}
}
