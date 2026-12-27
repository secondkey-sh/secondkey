package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/secondkey-sh/secondkey/internal/client"
	"github.com/secondkey-sh/secondkey/internal/wire"
)

// What `secondkey az`, `secondkey doctl` and their run forms share: a command is run with an
// address on this Mac to ask in place of the cloud's own, and a secret of that run.
//
// The secret alone would not do. It is in the command's environment, and on a Mac a person's
// other programs can read the environment of most of their programs. So the address answers
// only a connection that a program this command started holds: the unlock is for the app or
// session this command runs in, and a program outside it must not get in by way of the address.

// cloudNames is what a cloud is called to a person, and in a command.
func cloudNames(cloud string) (said, command, env string) {
	if cloud == wire.CloudDigitalOcean {
		return "DigitalOcean", "digitalocean", "SECONDKEY_DIGITALOCEAN_KEY"
	}
	return "Azure", "azure", "SECONDKEY_AZURE_KEY"
}

// cloudKeyOf picks the key a command works with: the one named, the one in the cloud's
// environment variable, or the only key for that cloud on this Mac.
func cloudKeyOf(f *client.Front, cloud, name string) (string, error) {
	said, command, env := cloudNames(cloud)
	if name == "" {
		name = os.Getenv(env)
	}
	if name != "" && !wire.ValidName(name) {
		return "", fmt.Errorf("%q is not a key name", name)
	}
	rep, err := f.Call(&client.AgentRequest{Op: "status"}, true)
	if err := agentErr(rep, err); err != nil {
		return "", err
	}
	var all []string
	for _, k := range rep.Keys {
		if k.Cloud != nil && k.Cloud.Cloud == cloud {
			if k.Name == name {
				return name, nil
			}
			all = append(all, k.Name)
		}
	}
	switch {
	case name != "":
		return "", fmt.Errorf("there is no key %s for %s on this Mac. To make one: secondkey %s add %s", name, said, command, name)
	case len(all) == 0:
		return "", fmt.Errorf("there is no key for %s on this Mac. To make one: secondkey %s add", said, command)
	case len(all) > 1:
		return "", fmt.Errorf("this Mac has several keys for %s (%s). Name one: secondkey %s run NAME -- ..., or set %s", said, strings.Join(all, ", "), command, env)
	}
	return all[0], nil
}

// runSecret is the secret of one run: 32 random bytes, written as a DigitalOcean token is so
// that a tool which looks at its shape takes it.
func runSecret() string {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		panic(err)
	}
	return "dop_v1_" + hex.EncodeToString(raw)
}

// ownCaller is where a connection's verdict is kept: nil in it for a program started here.
type ownCaller struct{ refused error }

// serveOwn serves h on ln to the programs this command started, and to no other.
func serveOwn(ln net.Listener, h http.Handler) *http.Server {
	port := ln.Addr().(*net.TCPAddr).Port
	srv := &http.Server{
		ReadHeaderTimeout: 10 * time.Second,
		// Asked once for a connection, while the program that made it waits for its answer.
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			return context.WithValue(ctx, ownCaller{}, ownCaller{startedHere(c.RemoteAddr(), port)})
		},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if v, ok := r.Context().Value(ownCaller{}).(ownCaller); !ok || v.refused != nil {
				err := errNotStartedHere
				if ok {
					err = v.refused
				}
				// In the two shapes the tools read a refusal in: az's and doctl's.
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusForbidden)
				_ = json.NewEncoder(w).Encode(map[string]any{"id": "secondkey", "statusCode": http.StatusForbidden,
					"message": fmt.Sprintf("SecondKey: %v", err)})
				return
			}
			h.ServeHTTP(w, r)
		}),
	}
	go func() { _ = srv.Serve(ln) }()
	return srv
}

// errNotStartedHere is the answer to a program this command did not start.
var errNotStartedHere = errors.New("this address is only for the command SecondKey runs and the programs it starts. A program that was left running by the one that started it is not one of them")

// startedHere says, with nil, that the connection from addr to our port is held by a program
// this command started: a child, or a child of one. Asked of the kernel, not of the caller.
func startedHere(addr net.Addr, port int) error {
	tcp, ok := addr.(*net.TCPAddr)
	if !ok || !tcp.IP.IsLoopback() {
		return errNotStartedHere
	}
	parent, err := children()
	if err != nil {
		return errNoProcesses
	}
	me := os.Getpid()
	for pid := range parent {
		// Up from each process to this one, in no more steps than there are processes.
		for p, steps := parent[pid], 0; p > 1 && steps < len(parent); p, steps = parent[p], steps+1 {
			if p == me {
				if holdsTCP(pid, tcp.Port, port) {
					return nil
				}
				break
			}
		}
	}
	return errNotStartedHere
}

// cloudEnv is this command's environment without the variables in drop, with add, and with
// this Mac asked directly: with a proxy set, a tool would send its request, and the secret of
// the run with it, to the proxy.
func cloudEnv(drop []string, add ...string) []string {
	env := make([]string, 0, len(os.Environ())+len(add)+2)
	direct := "127.0.0.1,localhost"
next:
	for _, e := range os.Environ() {
		n, v, _ := strings.Cut(e, "=")
		if n == "NO_PROXY" || n == "no_proxy" {
			if v != "" {
				direct = v + ",127.0.0.1,localhost"
			}
			continue
		}
		for _, d := range drop {
			if n == d {
				continue next
			}
		}
		env = append(env, e)
	}
	return append(append(env, "NO_PROXY="+direct, "no_proxy="+direct), add...)
}

// catchInterrupt keeps the person's ^C for the command that is run: this one waits for it to
// end. Caught and dropped, not ignored: what is ignored here would be ignored by the command too.
func catchInterrupt() chan os.Signal {
	dropped := make(chan os.Signal, 1)
	signal.Notify(dropped, syscall.SIGINT, syscall.SIGQUIT)
	return dropped
}

// cloudExit is a variable for the tests.
var cloudExit = os.Exit

// cloudExec runs the command and ends as it ended. before runs first when it failed, since
// nothing deferred runs once this program exits with the command's own code.
func cloudExec(prog string, args, env []string, before func()) error {
	cmd := exec.Command(prog, args...)
	cmd.Env, cmd.Stdin, cmd.Stdout, cmd.Stderr = env, os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Start(); err != nil {
		return err
	}
	// Told to end, as when its terminal closes, this passes it on: the command would else go
	// on alone, with an address nobody answers at.
	ending := make(chan os.Signal, 1)
	signal.Notify(ending, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(ending)
	go func() {
		for sig := range ending {
			_ = cmd.Process.Signal(sig)
		}
	}()
	err := cmd.Wait()
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		before()
		cloudExit(exit.ExitCode())
		return nil
	}
	return err
}
