package main

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"os/exec"
	"strings"
	"testing"
)

// The unlock is for the app or session the command runs in. The secret of a run is in the
// command's environment, which a person's other programs can read; so it is the kernel's word
// on who holds the connection that lets a call through.
func TestTheAddressAnswersOnlyAProgramTheCommandStarted(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	srv := serveOwn(ln, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "let through") }))
	defer srv.Close()
	url := fmt.Sprintf("http://127.0.0.1:%d/", ln.Addr().(*net.TCPAddr).Port)

	// A child, and a child of a child.
	for _, command := range [][]string{
		{"/usr/bin/curl", "-s", url},
		{"/bin/sh", "-c", "/bin/sh -c '/usr/bin/curl -s " + url + "'; true"},
	} {
		out, err := exec.Command(command[0], command[1:]...).Output()
		if err != nil || string(out) != "let through" {
			t.Errorf("%s, started here, got %q, %v", command[0], out, err)
		}
	}
	// A program that was not started here but knows the address: this test itself, which is
	// the command and no child of it. Whatever read the secret is no more.
	resp, err := (&http.Client{Transport: &http.Transport{}}).Get(url)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(body), "SecondKey: this address is only for the command SecondKey runs") {
		t.Errorf("a program not started here got %d %s", resp.StatusCode, body)
	}
}
