package main

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/secondkey-sh/secondkey/internal/client"
	"github.com/secondkey-sh/secondkey/internal/wire"
)

// Azure: a key that opens no server, but an Azure tenant (see internal/wire/cloud.go). A
// person's sign-in to Microsoft is kept under it, encrypted to the chip, and the az command
// gets tokens that end by themselves, only while the key is unlocked.
//
// az has no setting that names a program to ask for credentials, as aws has. It does ask an
// address on its own machine when it runs where Azure gives a program an identity, and that is
// what `secondkey az` and `secondkey azure run` stand in for: they listen on this Mac for as
// long as the command runs, and each token az asks for comes from the local agent.

const azureUsage = `usage: secondkey azure add [NAME] [--tenant TENANT]
       secondkey azure signin NAME
       secondkey azure run [NAME] -- COMMAND...
       secondkey az ARGUMENTS...
       secondkey azure remove NAME

add keeps your sign-in to Microsoft under a key in this Mac's chip (NAME, or azure). It opens
Microsoft's sign-in page in your browser, and Microsoft says which tenant the sign-in is in.
Then the usual steps: the policy (with sudo, once), the key (confirmed with your passkey), and the
sign-in is stored. --tenant names a tenant you are a guest in, by its id or a domain.

az runs the az command with what it asks for coming from SecondKey: secondkey az group list.
run does the same for any command that uses az or Azure's libraries: secondkey azure run --
terraform plan. Tokens come only while the key is unlocked for the program that asks; each ends
by itself about an hour after it was made. With several keys for Azure, name one: secondkey
azure run NAME -- az ..., or set SECONDKEY_AZURE_KEY.

signin signs in again, when Microsoft no longer takes the sign-in that is kept. remove forgets
the sign-in and leaves the key; it takes an administrator (sudo) where the local agent runs as
a service.`

// Variables for the tests, which have no browser and no az.
var (
	azureOpen    = func(link string) error { return exec.Command("open", link).Run() }
	azureProgram = "az"
	azureWait    = 5 * time.Minute
)

func cmdAzure(args []string) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "-help" || args[0] == "help" {
		if len(args) == 0 {
			return errors.New(azureUsage)
		}
		fmt.Println(azureUsage)
		return nil
	}
	f := client.NewFront(client.Home())
	if args[0] == "run" {
		name, rest := "", args[1:]
		if len(rest) > 0 && rest[0] != "--" {
			name, rest = rest[0], rest[1:]
		}
		if len(rest) < 2 || rest[0] != "--" {
			return errors.New(azureUsage)
		}
		return azureRun(f, name, rest[1:])
	}
	name, tenant, asJSON := "", "", false
	for i := 1; i < len(args); i++ {
		switch a := args[i]; {
		case (a == "--tenant" || a == "-tenant") && i+1 < len(args):
			tenant = args[i+1]
			i++
		case strings.HasPrefix(a, "--tenant="):
			tenant = strings.TrimPrefix(a, "--tenant=")
		case a == "--json":
			asJSON = true
		case name == "" && !strings.HasPrefix(a, "-"):
			name = a
		default:
			return errors.New(azureUsage)
		}
	}
	if name != "" && !wire.ValidName(name) {
		return fmt.Errorf("%q is not a key name: use letters, digits, dot, dash and underscore", name)
	}
	switch args[0] {
	case "add":
		if asJSON {
			return errors.New(azureUsage)
		}
		if name == "" {
			name = "azure"
		}
		return azureAdd(f, name, tenant)
	case "signin":
		if asJSON && name == "" {
			// For the app: sign in, say whose it is, and store nothing. The app goes on with
			// the name of the sign-in, which is of use only on the local agent's socket.
			state, who, err := azureSignIn(f, tenant, os.Stderr)
			if err != nil {
				return err
			}
			return json.NewEncoder(os.Stdout).Encode(map[string]string{"state": state, "tenant": who.Account, "identity": who.Identity, "subject": who.Subject})
		}
		if name == "" || asJSON {
			return errors.New(azureUsage)
		}
		return azureSignInAgain(f, name, tenant)
	case "remove":
		if name == "" || tenant != "" || asJSON {
			return errors.New(azureUsage)
		}
		if _, err := lastStep(f, "forget-access-key", name); err != nil {
			return err
		}
		_, _ = f.Sync()
		fmt.Printf("Key %s keeps no sign-in any more. The key itself is still there; to remove it too: secondkey key delete %s\n", name, name)
		fmt.Println("Microsoft still takes the sign-in until it ends by itself. To end it now, sign out everywhere: on https://mysignins.microsoft.com, or ask the tenant's administrator.")
		return nil
	}
	return errors.New(azureUsage)
}

// cmdAz is `secondkey az ...`: the az command, with its tokens from SecondKey.
func cmdAz(args []string) error {
	return azureRun(client.NewFront(client.Home()), "", append([]string{azureProgram}, args...))
}

// azureDone is the page the browser shows when it comes back from Microsoft. It says nothing
// that came from the request.
const azureDone = `<!doctype html><meta charset="utf-8"><title>SecondKey</title>
<body style="font:16px -apple-system,sans-serif;margin:15vh auto;max-width:28em;text-align:center">
<h1 style="font-size:20px">%s</h1><p>%s</p></body>`

// azureSignIn has the person sign in to Microsoft in their browser, and the local agent trade
// what comes back for the sign-in, which it keeps in memory. It answers the name of that
// sign-in for the steps that follow, and whose it is.
func azureSignIn(f *client.Front, tenant string, say *os.File) (string, *client.AgentCloud, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", nil, fmt.Errorf("no port on this Mac for the browser to come back to: %w", err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port
	started, err := f.Call(&client.AgentRequest{Op: "azure.signin", Port: port, Tenant: tenant}, false)
	if err := agentErr(started, err); err != nil {
		if err.Error() == "unknown operation" {
			return "", nil, errors.New("the local agent is older than this command and keeps no sign-ins; upgrade SecondKey")
		}
		return "", nil, err
	}
	if started.URL == "" || started.State == "" {
		return "", nil, errors.New("the local agent did not give a link to sign in with")
	}
	type back struct {
		code string
		err  error
	}
	came := make(chan back, 1)
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		if r.Method != "GET" || r.URL.Path != "/" || subtle.ConstantTimeCompare([]byte(q.Get("state")), []byte(started.State)) != 1 {
			w.WriteHeader(http.StatusBadRequest)
			fmt.Fprintf(w, azureDone, "Not a sign-in SecondKey started", "Close this page.")
			return
		}
		b := back{code: q.Get("code")}
		if b.code == "" {
			why := q.Get("error")
			if !wire.ValidName(why) {
				why = "no code"
			}
			b.err = fmt.Errorf("Microsoft did not sign you in (%s)", why)
			fmt.Fprintf(w, azureDone, "Not signed in", "Go back to SecondKey, which says more.")
		} else {
			fmt.Fprintf(w, azureDone, "Signed in", "Go back to SecondKey to finish. This page can be closed.")
		}
		select {
		case came <- b:
		default:
		}
	})
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	// A browser may take localhost for the other loopback address.
	if ln6, err := net.Listen("tcp", "[::1]:"+strconv.Itoa(port)); err == nil {
		defer ln6.Close()
		go func() { _ = srv.Serve(ln6) }()
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}()
	fmt.Fprintln(say, "Opening Microsoft's sign-in page in your browser. If it does not open, open this link on this Mac:")
	fmt.Fprintln(say, "\n  "+started.URL+"\n")
	// Started by the app there is no terminal, and nobody reads the link: say so now, not after
	// the wait.
	if err := azureOpen(started.URL); err != nil && !isTerminal(say) {
		return "", nil, fmt.Errorf("the browser could not be opened (%v). Sign in from a terminal, which shows the link: secondkey azure signin", err)
	}
	var b back
	select {
	case b = <-came:
	case <-time.After(azureWait):
		return "", nil, errors.New("nobody signed in in time. Nothing was stored")
	}
	if b.err != nil {
		return "", nil, b.err
	}
	done, err := f.Call(&client.AgentRequest{Op: "azure.code", State: started.State, Code: b.code}, false)
	if err := agentErr(done, err); err != nil {
		return "", nil, err
	}
	if done.Cloud == nil || !wire.ValidAzureTenant(done.Cloud.Account) {
		return "", nil, errors.New("the local agent did not say which Azure tenant the sign-in is in")
	}
	return started.State, done.Cloud, nil
}

// azureStore has the local agent keep a finished sign-in under a key.
func azureStore(f *client.Front, name, state string) error {
	store := func() (*client.AgentReply, error) {
		return f.Call(&client.AgentRequest{Op: "cloud.add", Key: name, State: state}, false)
	}
	rep, err := store()
	if err == nil && rep.NeedsAdmin {
		// It keeps another person's sign-in, which goes only for an administrator.
		fmt.Printf("Key %s keeps another person's sign-in, which this one replaces.\n", name)
		if _, err := lastStep(f, "forget-access-key", name); err != nil {
			return fmt.Errorf("the new sign-in was not stored, and the old one is still there: %w", err)
		}
		rep, err = store()
	}
	return agentErr(rep, err)
}

func azureAdd(f *client.Front, name, tenantHint string) error {
	state, who, err := azureSignIn(f, tenantHint, os.Stdout)
	if err != nil {
		return err
	}
	tenant := who.Account
	fmt.Printf("Signed in as %s, in Azure tenant %s.\n", who.Identity, tenant)
	server := wire.AzureServer(tenant)
	keys, err := f.Sync()
	if err != nil {
		return err
	}
	exists := false
	for _, k := range keys {
		if k.Name != name {
			continue
		}
		exists = true
		if k.Cloud == nil || k.Cloud.Cloud != wire.CloudAzure || k.Cloud.Account != tenant {
			return fmt.Errorf("there is a key called %s already, and it is not for Azure tenant %s; give this one another name: secondkey azure add NAME", name, tenant)
		}
	}
	plan := &wire.ImportPlan{Keys: []wire.ImportKey{{Name: name, Users: []string{wire.AzureUser}, MaxTTL: "1h",
		Servers: []wire.ImportServer{{Name: server, Address: wire.AzureAddress, Port: wire.AzurePort}}}}}
	if err := plan.Check(); err != nil {
		return err
	}
	if !exists {
		for _, k := range keys {
			for _, h := range k.Hosts {
				if h.Name == server {
					return fmt.Errorf("key %s is for Azure tenant %s already. To give it this sign-in instead: secondkey azure signin %s", k.Name, tenant, k.Name)
				}
			}
		}
		path := filepath.Join(f.Home, "azure-plan.json")
		sum, err := savePlan(path, plan)
		if err != nil {
			return err
		}
		fmt.Printf("Key %s, for Azure tenant %s, unlocked for at most 1 hour at a time.\n\n", name, tenant)
		if err := importPolicy(f, path, sum); err != nil {
			return err
		}
	}
	if err := importKeys(f, plan); err != nil {
		return err
	}
	if err := waitConfirmed(f, plan, "secondkey azure signin "+name); err != nil {
		return err
	}
	if err := azureStore(f, name, state); err != nil {
		return err
	}
	fmt.Printf("\nStored. Your sign-in is now encrypted to this Mac's chip, under key %s, and opens only while that key is unlocked.\n", name)
	fmt.Printf("\nTo use it: secondkey az ... in place of az, for example: secondkey az account list\n"+
		"For other tools: secondkey azure run -- terraform plan\n"+
		"Unlock first with secondkey unlock %s (or an agent asks with request_access). Without an unlock, the command\n"+
		"asks you to approve one and waits up to two minutes.\n\n", name)
	fmt.Println("What to do now, yourself:")
	fmt.Println("  - Sign az itself out: az logout. While az keeps its own sign-in, any program can use Azure without SecondKey.")
	fmt.Println("What this does not do: a token az gets can be copied by the program that gets it, and a copy works for about\n" +
		"an hour after it was made, even after the unlock ends or you lock the key. One unlock covers everything you may\n" +
		"do in that tenant with az. And Microsoft can stop taking the sign-in at any time; then: secondkey azure signin " + name)
	return nil
}

// azureSignInAgain signs in again for a key that is there already, in the tenant it is for.
func azureSignInAgain(f *client.Front, name, tenantHint string) error {
	keys, err := f.Sync()
	if err != nil {
		return err
	}
	tenant := ""
	for _, k := range keys {
		if k.Name == name && k.Cloud != nil && k.Cloud.Cloud == wire.CloudAzure {
			tenant = k.Cloud.Account
		}
	}
	if tenant == "" {
		return fmt.Errorf("there is no key %s for Azure on this Mac. To make one: secondkey azure add %s", name, name)
	}
	if tenantHint == "" {
		tenantHint = tenant
	}
	state, who, err := azureSignIn(f, tenantHint, os.Stdout)
	if err != nil {
		return err
	}
	if err := azureStore(f, name, state); err != nil {
		return err
	}
	fmt.Printf("Stored. Key %s now keeps the sign-in of %s, in Azure tenant %s.\n", name, who.Identity, who.Account)
	return nil
}

// azureEndpoint answers az's requests for a token, as Azure's own identity service does for a
// program it runs: one GET with the secret of this run in a header, which only the command
// and what it starts are given.
func azureEndpoint(f *client.Front, key, secret string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		refuse := func(status int, why string) {
			w.WriteHeader(status)
			_ = json.NewEncoder(w).Encode(map[string]any{"statusCode": status, "message": why})
		}
		if r.Method != "GET" || r.URL.Path != "/token" ||
			subtle.ConstantTimeCompare([]byte(r.Header.Get("X-IDENTITY-HEADER")), []byte(secret)) != 1 {
			refuse(http.StatusForbidden, "not a request from the command SecondKey runs")
			return
		}
		rep, err := f.Call(&client.AgentRequest{Op: "cloud.token", Key: key, Resource: r.URL.Query().Get("resource")}, false)
		if err := agentErr(rep, err); err != nil {
			why := err.Error()
			if why == "unknown operation" {
				why = "the local agent is older than this command and gives no Azure tokens; upgrade SecondKey"
			}
			refuse(http.StatusBadRequest, "SecondKey: "+why)
			return
		}
		if rep.Token == nil {
			refuse(http.StatusBadRequest, "SecondKey: the local agent answered without a token")
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{
			"access_token": rep.Token.AccessToken, "expires_on": strconv.FormatInt(rep.Token.ExpiresOn, 10),
			"resource": rep.Token.Resource, "token_type": "Bearer",
		})
	})
}

// azureSignedIn says whether az has an account in its folder for this key.
func azureSignedIn(dir string) bool {
	b, err := os.ReadFile(filepath.Join(dir, "azureProfile.json"))
	if err != nil {
		return false
	}
	var p struct {
		Subscriptions []json.RawMessage `json:"subscriptions"`
	}
	// az writes the file with a mark at its start that says how it is encoded.
	return json.Unmarshal([]byte(strings.TrimPrefix(string(b), "\ufeff")), &p) == nil && len(p.Subscriptions) > 0
}

// azureRun runs a command with az's tokens coming from the local agent. az keeps a folder of
// its own for the key, apart from ~/.azure, so the sign-in az may still have there is not used
// and not touched.
func azureRun(f *client.Front, name string, command []string) error {
	key, err := cloudKeyOf(f, wire.CloudAzure, name)
	if err != nil {
		return err
	}
	prog, err := exec.LookPath(command[0])
	if err != nil {
		if command[0] == azureProgram {
			return errors.New("the az command is not installed on this Mac. Install the Azure CLI first: brew install azure-cli")
		}
		return fmt.Errorf("%s: no such command", command[0])
	}
	dir := filepath.Join(f.Home, "azure", key)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return fmt.Errorf("no port on this Mac for az to ask at: %w", err)
	}
	defer ln.Close()
	secret := runSecret()
	srv := serveOwn(ln, azureEndpoint(f, key, secret))
	defer srv.Close()
	env := cloudEnv([]string{"AZURE_CONFIG_DIR", "IDENTITY_ENDPOINT", "IDENTITY_HEADER", "IDENTITY_SERVER_THUMBPRINT", "MSI_ENDPOINT", "MSI_SECRET", "IMDS_ENDPOINT"},
		"AZURE_CONFIG_DIR="+dir,
		"IDENTITY_ENDPOINT=http://127.0.0.1:"+strconv.Itoa(ln.Addr().(*net.TCPAddr).Port)+"/token",
		"IDENTITY_HEADER="+secret)
	dropped := catchInterrupt()
	defer signal.Stop(dropped)

	// az wants an account before anything else. It gets the one it would have where Azure
	// gives a program an identity: it asks for a token, and lists the subscriptions.
	azLogin := filepath.Base(command[0]) == azureProgram && len(command) > 1 && (command[1] == "login" || command[1] == "logout")
	if !azureSignedIn(dir) && !azLogin {
		az, err := exec.LookPath(azureProgram)
		if err != nil {
			return errors.New("the az command is not installed on this Mac. Install the Azure CLI first: brew install azure-cli")
		}
		first := exec.Command(az, "login", "--identity", "--allow-no-subscriptions", "--output", "none")
		first.Env, first.Stdin, first.Stdout, first.Stderr = env, nil, os.Stderr, os.Stderr
		if err := first.Run(); err != nil {
			return fmt.Errorf("az could not be set up for key %s (%w). What it said is above", key, err)
		}
	}
	return cloudExec(prog, command[1:], env, func() { _ = srv.Close() })
}
