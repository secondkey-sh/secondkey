// Package mcpserver exposes the agent-side client as MCP tools, so an AI agent can ask for
// access and use it without a human typing commands.
//
// It runs on the agent machine with exactly the client's powers: it can ask, and it can use
// what was granted. Approval still happens on the broker, with a passkey, out of its reach.
package mcpserver

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/secondkey-sh/secondkey/internal/client"
	"github.com/secondkey-sh/secondkey/internal/wire"
)

const instructions = `SecondKey gives you SSH access to this fleet without standing credentials. You hold no key until you ask.

How to work:
1. Call scopes to see which hosts, users and modes you may ask for.
2. Reading (logs, configs, status) usually needs no approval: call ssh_run and read access is fetched automatically where the policy allows it.
3. To change something, call request_access. A human approves it themselves, with a passkey, Touch ID or Face ID; you cannot approve it yourself and should not ask the user to work around it.
4. Ask for the narrowest thing that does the job. Prefer mode "command" with the exact command: the human sees precisely what will run, and it runs at most once on each host. Use mode "session" only for multi-step work that cannot be one command (for example Ansible or an interactive investigation as root).
5. Give an honest, specific reason. It is shown to the human as your claim.
6. When work under an approved grant (session or command) is finished, call give_back_access so the access does not linger. Automatic read access needs no such step: it expires by itself within minutes.

Enclave keys: some hosts are reached with a key that lives in this machine's chip and is locked until a human unlocks it. scopes lists such keys. To use one, call request_access with key set to its name, and with hosts if you need only some of its hosts (ask for only those). When it is unlocked, ssh_run works on its hosts; so does plain ssh with the ssh_config path you are given. Call give_back_access with the id when you are done, which locks the key again. An unlock is for this session only: you and the commands you run can use the key, other programs on the machine cannot, and it locks when the session ends. A key that stays unlocked until it is locked (scopes says so) is the exception: ask for it with no duration, and it is for every session of the app you run in, for as long as the approver allows; leave it unlocked when you are done, since the person locks it. You cannot unlock a key yourself, and you cannot delete or replace one or forget an AWS access key, an Azure sign-in or a DigitalOcean API token (secondkey key delete, key rotate, aws remove, azure remove, digitalocean remove): those take an administrator's password, so give the human the command to run.

Git hosts: a key whose user is git (scopes shows it) is for GitHub, GitLab or another git host. Unlock it with request_access before git push, pull, fetch or clone over ssh, then use git as usual; ssh_run is not for git hosts. If you run git without that, git itself asks the human and waits up to two minutes, with no reason of yours shown. It covers every repository the account can reach, so say in the reason which repository and what you will push.

AWS: a key whose user is aws (scopes shows it) is for an AWS account, not for servers. Unlock it with request_access, then run the aws command with --profile set to the key's name; ssh_run is not for it. The credentials aws gets end with the unlock. If you run aws without unlocking first, it asks the human by itself and waits up to two minutes, with no reason of yours shown. It covers everything the access key may do in that account, so say in the reason what you will do there.

Azure: a key whose user is azure (scopes shows it, with a host named azure-TENANT-ID) is for an Azure tenant, not for servers. It keeps a person's sign-in to Microsoft. Unlock it with request_access, then run az through SecondKey: secondkey az ARGUMENTS... in place of az ARGUMENTS..., or secondkey azure run -- COMMAND... for another tool that uses az or Azure's libraries (terraform, for one). Plain az does not use the key; ssh_run is not for it. With several keys for Azure, name one: secondkey azure run KEY -- az ARGUMENTS... If you run secondkey az without unlocking first, it asks the human by itself and waits up to two minutes, with no reason of yours shown. Each token ends by itself about an hour after it was made. An unlock covers everything that person may do in the tenant with az, in every subscription, so say in the reason what you will do there, and do not sign in again or sign out (secondkey azure signin, az login, az logout): that is the person's.

DigitalOcean: a key whose user is digitalocean (scopes shows it, with a host named digitalocean-TEAM-ID) is for a DigitalOcean team, not for servers. It keeps an API token, which no program is given. Unlock it with request_access, then run doctl through SecondKey: secondkey doctl ARGUMENTS... in place of doctl ARGUMENTS..., or secondkey digitalocean run -- COMMAND... for another tool that calls DigitalOcean's API (terraform, for one). Plain doctl does not use the key; ssh_run is not for it. With several keys for DigitalOcean, name one: secondkey digitalocean run KEY -- doctl ARGUMENTS... If you run secondkey doctl without unlocking first, it asks the human by itself and waits up to two minutes, with no reason of yours shown. The local agent makes each call and a lock ends that at once, but what DigitalOcean answered is yours to keep safe: a kubeconfig, a registry login or a database password you fetched works after the lock, so fetch such a thing only when the task needs it and write it nowhere it stays. An unlock covers everything the token may do in the team, so say in the reason what you will do there.

Signing files: a key whose user is sign (scopes shows it, with hosts named sign-NAMESPACE) logs in nowhere: it signs files, as ssh-keygen -Y sign does. Unlock it with request_access, then run: secondkey sign file KEY FILE... which writes FILE.sig beside each file; ssh_run is not for it. While it is unlocked you could sign any file as that namespace, and a signature cannot be taken back: sign only the files you named in the reason, and call give_back_access as soon as they are signed.

A denied request is an answer, not an error to retry: tell the user and stop.`

// server has two ways to the broker. c is this account's own enrolment, used for certificates;
// it is nil when the account has none. f is the local agent, which holds the enclave keys and
// may run as a service under another account.
type server struct {
	c *client.Client
	f *client.Front
}

// Run serves MCP on standard input and output until the client disconnects.
func Run(ctx context.Context, c *client.Client, f *client.Front, version string) error {
	s := &server{c: c, f: f}
	srv := mcp.NewServer(&mcp.Implementation{Name: "secondkey", Version: version}, &mcp.ServerOptions{Instructions: instructions})

	mcp.AddTool(srv, &mcp.Tool{
		Name:        "scopes",
		Description: "List what this agent may ask for: which hosts, as which user, in which modes (auto = read access without approval, session = any command for a time window, command = one exact command), and for how long at most; and the enclave keys on this machine, which hosts each reaches, and whether each is locked. Call this first.",
	}, s.scopes)

	mcp.AddTool(srv, &mcp.Tool{
		Name:        "status",
		Description: "Show the access this agent has right now: live grants and when they end, grants the approver opened in advance (a session request that fits one is granted at once), and requests still waiting for approval.",
	}, s.status)

	mcp.AddTool(srv, &mcp.Tool{
		Name: "request_access",
		Description: "Ask for SSH access to one or more hosts, or, with key, for an enclave key to be unlocked (give hosts as well to ask for only some of the key's hosts). Read access (mode auto) is granted at once. Anything else waits for a human to approve it with a passkey on another device; this call waits up to wait_seconds and, if the request is still pending, returns its id so you can call wait_for_request. " +
			"Prefer mode \"command\" with the exact command to run: it is the narrowest grant, the human sees exactly what will run, and each host runs it at most once. Use mode \"session\" only when the work cannot be expressed as one command. " +
			"If it is still waiting, call wait_for_request with its id; sending the same request again only returns the one already waiting. Do not repeat a request that was denied.",
	}, s.request)

	mcp.AddTool(srv, &mcp.Tool{
		Name:        "wait_for_request",
		Description: "Keep waiting for a pending request to be approved or denied. Use the id returned by request_access.",
	}, s.wait)

	mcp.AddTool(srv, &mcp.Tool{
		Name: "ssh_run",
		Description: "Run a command on a host over SSH using access this agent holds, and return its exit code and output. If no grant is held and the policy allows automatic read access to the host, that is fetched first. " +
			"With no grant id it uses a session grant if one is held, otherwise read access. To run the command of a command-mode grant, pass that grant's id and leave command empty: the host runs the approved command whatever is passed here. " +
			"For file transfer or tools like rsync and Ansible, use plain ssh with the ssh_config path that request_access returns.",
	}, s.run)

	mcp.AddTool(srv, &mcp.Tool{
		Name: "give_back_access",
		Description: "Hand back access this agent holds before it expires, or withdraw a request that is still pending. It only reduces this agent's own access: nothing is approved, extended or hidden, and the broker records the hand-back in its audit log. " +
			"Use it when work under a session or command grant is finished. It is not needed for automatic read access, which expires by itself within minutes.",
	}, s.release)

	return srv.Run(ctx, &mcp.StdioTransport{})
}

func text(format string, a ...any) (*mcp.CallToolResult, any, error) {
	return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: fmt.Sprintf(format, a...)}}}, nil, nil
}

func fail(format string, a ...any) (*mcp.CallToolResult, any, error) {
	return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: fmt.Sprintf(format, a...)}}}, nil, nil
}

type none struct{}

// keys asks the local agent which enclave keys there are. No agent means no keys.
func (s *server) keys() []client.AgentKey {
	keys, err := s.f.Sync()
	if err != nil {
		return nil
	}
	return keys
}

func keyState(k client.AgentKey) string {
	switch {
	case k.Status == "missing":
		return "not created yet; a person has to run `secondkey key create " + k.Name + "`"
	case k.Status == "mismatch":
		return "this Mac's key is not the one the broker has; a person has to run `secondkey key rotate " + k.Name + "`"
	case k.Status == "unconfirmed":
		return "waiting for the approver to confirm it; it cannot be unlocked yet"
	case k.Unlocked && len(k.Only) > 0:
		return fmt.Sprintf("UNLOCKED for another %s, only for %s (grant %s)", time.Duration(k.Left)*time.Second, strings.Join(k.Only, ", "), k.Grant)
	case k.Unlocked && stays(k, k.Left):
		return fmt.Sprintf("UNLOCKED until the person locks it, at most another %s (grant %s)", time.Duration(k.Left)*time.Second, k.Grant)
	case k.Unlocked:
		return fmt.Sprintf("UNLOCKED for another %s (grant %s)", time.Duration(k.Left)*time.Second, k.Grant)
	case k.Pending != "":
		return "locked; request " + k.Pending + " is waiting for approval"
	}
	return "locked"
}

func (s *server) scopes(ctx context.Context, _ *mcp.CallToolRequest, _ none) (*mcp.CallToolResult, any, error) {
	var b strings.Builder
	if s.c != nil {
		scopes, err := s.c.Scopes()
		if err != nil {
			return fail("%v", err)
		}
		for _, sc := range scopes {
			fmt.Fprintf(&b, "- %s as %s, for up to %s, on: %s\n", strings.Join(sc.Modes, " or "), sc.User, sc.MaxTTL, strings.Join(sc.Hosts, ", "))
		}
		if len(scopes) > 0 {
			b.WriteString("auto needs no approval. session and command need a human to approve each request.\n")
		}
	}
	for _, k := range s.keys() {
		ttl := ""
		if k.MaxTTL != "" {
			ttl = ", for up to " + k.MaxTTL
		}
		if k.UntilLocked {
			ttl = ", stays unlocked until the person locks it (ask with no duration, and do not give it back)"
		}
		fmt.Fprintf(&b, "- enclave key %q: opens %s%s. Now: %s. Ask with request_access and key=%q.\n",
			k.Name, wire.OpensText(k.Hosts, k.Users), ttl, keyState(k), k.Name)
	}
	if b.Len() == 0 {
		return text("The policy allows this agent nothing.")
	}
	return text("%s", b.String())
}

func hostNames(hosts []wire.HostAddr) string {
	names := make([]string, len(hosts))
	for i, h := range hosts {
		names[i] = h.Name
	}
	return strings.Join(names, ", ")
}

func (s *server) status(ctx context.Context, _ *mcp.CallToolRequest, _ none) (*mcp.CallToolResult, any, error) {
	var b strings.Builder
	for _, k := range s.keys() {
		fmt.Fprintf(&b, "- enclave key %q (%s): %s\n", k.Name, hostNames(k.Hosts), keyState(k))
	}
	st := &wire.GrantList{}
	if s.c != nil {
		var err error
		if st, err = s.c.Status(); err != nil {
			return fail("%v", err)
		}
	}
	if len(st.Grants) == 0 && len(st.Pending) == 0 && b.Len() == 0 {
		return text("No live grants and no pending requests.")
	}
	for _, g := range st.Grants {
		left := time.Until(g.Ends).Round(time.Second)
		switch {
		case g.Mode == "key":
			// Shown above, from the local agent, which is the one that holds the key.
		case g.Open:
			fmt.Fprintf(&b, "- opened in advance by %s: session as %s on %s, ends in %s. A session request for these hosts is granted at once.\n", g.Approver, g.User, hostNames(g.Hosts), left)
		default:
			fmt.Fprintf(&b, "- grant %s: %s as %s on %s, ends in %s", g.ID, g.Mode, g.User, hostNames(g.Hosts), left)
			if g.Command != "" {
				fmt.Fprintf(&b, ", command: %q", g.Command)
			}
			b.WriteString("\n")
		}
	}
	for _, r := range st.Pending {
		if r.Mode != "key" {
			fmt.Fprintf(&b, "- request %s is waiting for approval: %s as %s on %s\n", r.ID, r.Mode, r.User, strings.Join(r.Hosts, ", "))
		}
	}
	return text("%s", b.String())
}

type requestIn struct {
	Key         string   `json:"key,omitempty" jsonschema:"to unlock an enclave key: its name, as listed by scopes. Then user, mode and command are not used, and hosts is optional"`
	Hosts       []string `json:"hosts,omitempty" jsonschema:"host names, or label:NAME for every host with that label. With key: only these of the key's hosts; leave empty for all of them"`
	User        string   `json:"user,omitempty" jsonschema:"the user to log in as, for example root. Not used with key"`
	Mode        string   `json:"mode,omitempty" jsonschema:"auto, session or command. Defaults to command when a command is given, otherwise session"`
	Command     string   `json:"command,omitempty" jsonschema:"command mode: the exact shell command the hosts will run. It is shown in full to the approver"`
	Repeat      bool     `json:"repeat,omitempty" jsonschema:"command mode: allow the command to run more than once on each host. Leave false unless repeating is really needed"`
	Duration    string   `json:"duration,omitempty" jsonschema:"how long the access should last, for example 10m or 1h. Ask for no longer than the work needs"`
	Reason      string   `json:"reason" jsonschema:"why the access is needed, in a sentence. Shown to the approver as your claim"`
	WaitSeconds int      `json:"wait_seconds,omitempty" jsonschema:"how long to wait for approval before returning, default 45, at most 600"`
}

func waitFor(secs int) time.Duration {
	if secs <= 0 {
		secs = 45
	}
	return time.Duration(min(secs, 600)) * time.Second
}

// unlock asks the local agent to have a key unlocked, and waits for the approver.
//
// A key that stays unlocked until it is locked is asked for the person's way, not the agent's:
// for as long as the key allows, and for the app this runs in, so that every session of that
// app can use it until the person locks it, as git's own ask does (client/askonuse.go). The
// approver sees both and may allow less. Outside an app it is for this session.
func (s *server) unlock(in requestIn) (*mcp.CallToolResult, any, error) {
	req := client.AgentRequest{Op: "unlock", Key: in.Key, Duration: in.Duration, Reason: in.Reason, Hosts: in.Hosts}
	if k := s.key(in.Key); k != nil && k.UntilLocked {
		req.Duration, req.Scope = "", "app"
	}
	rep, err := s.f.Call(&req, true)
	if err == nil && req.Scope == "app" && rep.Status == "" && strings.Contains(rep.Error, "inside an app") {
		req.Scope = ""
		rep, err = s.f.Call(&req, true)
	}
	if err != nil {
		return fail("%v", err)
	}
	return s.unlocked(in.Key, rep, waitFor(in.WaitSeconds))
}

// key is the enclave key called name, if there is one.
func (s *server) key(name string) *client.AgentKey {
	for _, k := range s.keys() {
		if k.Name == name {
			return &k
		}
	}
	return nil
}

// stays says whether an unlock is one the person locks, not the agent: of a key that stays
// unlocked until it is locked, and longer than a day, which no unlock that ends by its time is.
func stays(k client.AgentKey, left int64) bool {
	return k.UntilLocked && time.Duration(left)*time.Second > wire.AnyProgramLongest
}

// giveBack is what to do with an unlock when the work is done.
func giveBack(k client.AgentKey, id string, left int64) string {
	if stays(k, left) {
		return fmt.Sprintf("This key stays unlocked until the person locks it: do not call give_back_access for %q.", id)
	}
	return fmt.Sprintf("Call give_back_access with id %q when the work is finished; that locks the key again.", id)
}

// unlocked waits on a key request and reports how it stands.
func (s *server) unlocked(key string, rep *client.AgentReply, wait time.Duration) (*mcp.CallToolResult, any, error) {
	deadline := time.Now().Add(wait)
	for rep.Status == "pending" && time.Now().Before(deadline) {
		var err error
		secs := int(min(time.Until(deadline), 30*time.Second)/time.Second) + 1
		if rep, err = s.f.Call(&client.AgentRequest{Op: "wait", ID: rep.ID, Wait: secs}, false); err != nil {
			return fail("%v", err)
		}
	}
	switch {
	case rep.Status == "pending":
		return text("Request %s is waiting for a human to approve it. Call wait_for_request with this id to keep waiting. Do not send the request again.", rep.ID)
	case rep.Status == "denied":
		return fail("Request %s was not granted (%s). This is the approver's decision: do not send it again. Tell the user what you asked for and that it was not approved.", rep.ID, rep.Error)
	case rep.Error != "":
		return fail("The key was not unlocked: %s. Call scopes to see what may be asked for.", rep.Error)
	}
	_, _ = s.f.Sync()
	only, hosts, git, back := "", "", false, giveBack(client.AgentKey{}, rep.ID, rep.Left)
	for _, k := range s.keys() {
		if k.Grant == rep.ID {
			back = giveBack(k, rep.ID, rep.Left)
			key, hosts, git = k.Name, hostNames(k.Hosts), wire.GitUsers(k.Users) && !slices.ContainsFunc(k.Hosts, func(h wire.HostAddr) bool { return len(h.Users) > 0 })
			if len(k.Only) > 0 {
				only, hosts = " This unlock is only for some of its hosts; logins to the others are refused.", strings.Join(k.Only, ", ")
			}
		}
	}
	for _, k := range s.keys() {
		if k.Grant == rep.ID && k.Cloud != nil && k.Cloud.Cloud == wire.CloudAzure {
			return text("Granted (%s): key %q is unlocked for the next %s, for Azure tenant %s.\nRun az through SecondKey: secondkey azure run %s -- az ARGUMENTS... (or secondkey az ARGUMENTS... when this is the only key for Azure), and secondkey azure run %s -- COMMAND... for another tool. Plain az does not use this key. Each token ends by itself about an hour after it was made. If SecondKey says Microsoft no longer takes the sign-in, tell the user to run: secondkey azure signin %s\n%s",
				rep.ID, k.Name, time.Duration(rep.Left)*time.Second, k.Cloud.Account, k.Name, k.Name, k.Name, back)
		}
		if k.Grant == rep.ID && k.Cloud != nil && k.Cloud.Cloud == wire.CloudDigitalOcean {
			return text("Granted (%s): key %q is unlocked for the next %s, for DigitalOcean team %s.\nRun doctl through SecondKey: secondkey digitalocean run %s -- doctl ARGUMENTS... (or secondkey doctl ARGUMENTS... when this is the only key for DigitalOcean), and secondkey digitalocean run %s -- COMMAND... for another tool. Plain doctl does not use this key. The command gets no token: each call is made for it, and that ends with this unlock. What an answer holds (a kubeconfig, a registry login, a database password) works after it. If SecondKey says DigitalOcean no longer knows the token, tell the user to run: secondkey digitalocean add %s\n%s",
				rep.ID, k.Name, time.Duration(rep.Left)*time.Second, k.Cloud.Account, k.Name, k.Name, k.Name, back)
		}
		if k.Grant == rep.ID && k.Cloud != nil {
			return text("Granted (%s): key %q is unlocked for the next %s, for AWS account %s.\nUse the aws command with --profile %s (or AWS_PROFILE=%s for other tools); it gets credentials from SecondKey that end with this unlock. If that profile is missing from ~/.aws/config, tell the user to run: secondkey aws profile %s\n%s",
				rep.ID, k.Name, time.Duration(rep.Left)*time.Second, k.Cloud.Account, k.Name, k.Name, k.Name, back)
		}
	}
	for _, k := range s.keys() {
		if ns := k.Signs(); k.Grant == rep.ID && ns != nil {
			if len(k.Only) > 0 {
				ns = wire.SignNamespaces(k.Only)
			}
			return text("Granted (%s): key %q is unlocked for the next %s, to sign files as %s.\nSign with: secondkey sign file %s FILE... It writes FILE.sig beside each file, in ssh-keygen's format. Sign only what you said you would.\nCall give_back_access with id %q as soon as the files are signed; that locks the key again.",
				rep.ID, k.Name, time.Duration(rep.Left)*time.Second, strings.Join(ns, ", "), k.Name, rep.ID)
		}
	}
	if git {
		return text("Granted (%s): key %q is unlocked for the next %s, for git on: %s.%s\nUse git as usual (git push, git pull, git fetch) with ssh remotes such as git@%s:OWNER/REPO.git. If git does not use the key, run it with GIT_SSH_COMMAND='ssh -F %s'.\n%s",
			rep.ID, key, time.Duration(rep.Left)*time.Second, hosts, only, strings.SplitN(hosts, ", ", 2)[0], filepath.Join(s.f.Home, "ssh_config"), back)
	}
	return text("Granted (%s): key %q is unlocked for the next %s, on: %s.%s\nUse ssh_run, or plain ssh, scp, rsync or Ansible with: ssh -F %s <host>\n%s",
		rep.ID, key, time.Duration(rep.Left)*time.Second, hosts, only, filepath.Join(s.f.Home, "ssh_config"), back)
}

func (s *server) request(ctx context.Context, _ *mcp.CallToolRequest, in requestIn) (*mcp.CallToolResult, any, error) {
	if in.Key != "" {
		return s.unlock(in)
	}
	if s.c == nil {
		return fail("This machine has only enclave keys: give key, the name of the key to unlock. Call scopes to see them.")
	}
	mode := in.Mode
	if mode == "" {
		mode = "session"
		if in.Command != "" {
			mode = "command"
		}
	}
	id, l, err := s.c.Begin(wire.RequestCreate{
		Hosts: in.Hosts, User: in.User, Mode: mode, Command: in.Command, Repeat: in.Repeat,
		Duration: in.Duration, Reason: in.Reason,
	})
	if err != nil {
		return s.refused(id, err)
	}
	if l == nil {
		if l, err = s.c.Await(id, waitFor(in.WaitSeconds)); err != nil {
			return s.refused(id, err)
		}
	}
	return s.granted(id, l)
}

type waitIn struct {
	ID          string `json:"id" jsonschema:"the request id returned by request_access"`
	WaitSeconds int    `json:"wait_seconds,omitempty" jsonschema:"how long to wait before returning, default 45, at most 600"`
}

func (s *server) wait(ctx context.Context, _ *mcp.CallToolRequest, in waitIn) (*mcp.CallToolResult, any, error) {
	// A key request waits in the local agent; ask there first.
	for _, k := range s.keys() {
		if k.Pending == in.ID || k.Grant == in.ID {
			status := "pending"
			if k.Grant == in.ID {
				status = "unlocked"
			}
			return s.unlocked(k.Name, &client.AgentReply{ID: in.ID, Status: status, Left: k.Left}, waitFor(in.WaitSeconds))
		}
	}
	if s.c == nil {
		return fail("No request %s is waiting. If it was for a key, it has been answered or has run out: call status.", in.ID)
	}
	l, err := s.c.Await(in.ID, waitFor(in.WaitSeconds))
	if err != nil {
		return s.refused(in.ID, err)
	}
	return s.granted(in.ID, l)
}

func (s *server) refused(id string, err error) (*mcp.CallToolResult, any, error) {
	var api *client.APIError
	switch {
	case errors.Is(err, client.ErrDenied):
		return fail("Request %s was not granted (%v). This is the approver's decision: do not send it again. Tell the user what you asked for and that it was not approved.", id, err)
	case errors.As(err, &api):
		return fail("The broker refused the request: %s. Call scopes to see what may be asked for.", api.Msg)
	}
	return fail("%v", err)
}

func (s *server) granted(id string, l *client.Local) (*mcp.CallToolResult, any, error) {
	if l == nil {
		return text("Request %s is waiting for a human to approve it. Call wait_for_request with this id to keep waiting. Do not send the request again.", id)
	}
	if err := s.c.StartDaemon(); err != nil {
		return fail("granted, but the certificate renewal loop could not start: %v", err)
	}
	names := hostNames(l.Hosts)
	left := time.Until(l.Ends).Round(time.Second)
	switch l.Mode {
	case "command":
		times := "at most once on each host"
		if l.Repeat {
			times = "as often as needed until the grant ends"
		}
		return text("Granted (%s): the command %q may run as %s on %s, %s, for the next %s.\nRun it with ssh_run, giving the host and grant %q and no command. The hosts will run exactly the approved command, whatever else is passed.", l.ID, l.Command, l.User, names, times, left, l.ID)
	case "auto":
		return text("Granted (%s): read access as %s on %s for %s. Use ssh_run.", l.ID, l.User, names, left)
	}
	return text("Granted (%s): any command as %s on %s for %s.\nUse ssh_run, or plain ssh, scp, rsync or Ansible with: ssh -F %s %s@<host>\nCall give_back_access when the work is finished.", l.ID, l.User, names, left, s.c.SSHConfigPath(), l.User)
}

type runIn struct {
	Host           string `json:"host" jsonschema:"the host name, as listed by scopes"`
	Command        string `json:"command,omitempty" jsonschema:"the shell command to run. Leave empty with a command-mode grant"`
	User           string `json:"user,omitempty" jsonschema:"which user's access to use. Only needed when grants for more than one user are held on this host"`
	Grant          string `json:"grant,omitempty" jsonschema:"the id of the grant to use. Give it to run a command-mode grant's command, or when several grants cover this host"`
	TimeoutSeconds int    `json:"timeout_seconds,omitempty" jsonschema:"stop the command after this long, default 120, at most 1800"`
}

const maxOutput = 60 * 1024

// capped keeps the first maxOutput bytes of a stream and counts the rest.
type capped struct {
	buf     bytes.Buffer
	dropped int
}

func (w *capped) Write(p []byte) (int, error) {
	room := maxOutput - w.buf.Len()
	if room >= len(p) {
		w.buf.Write(p)
	} else {
		if room > 0 {
			w.buf.Write(p[:room])
		}
		w.dropped += len(p) - max(room, 0)
	}
	return len(p), nil
}

func (w *capped) String() string {
	if w.dropped > 0 {
		return fmt.Sprintf("%s\n[%d more bytes not shown]", w.buf.String(), w.dropped)
	}
	return w.buf.String()
}

// keyFor finds the enclave key that reaches a host, preferring one that is unlocked.
func (s *server) keyFor(host, grant string) *client.AgentKey {
	var found *client.AgentKey
	for _, k := range s.keys() {
		for _, h := range k.Hosts {
			if h.Name == host && (grant == "" || k.Grant == grant) && (found == nil || k.Unlocked) {
				found = &k
			}
		}
	}
	return found
}

// keyRun is what ssh is given to reach a host with an enclave key: plain ssh through the local
// agent. A refusal is the answer for the caller, and then ssh must not run.
//
// The user is checked here so that the caller gets a plain answer. It is not what stops a login
// as someone else: the local agent decides that for itself.
func keyRun(k *client.AgentKey, in runIn, sshConfig string) (args []string, l *client.Local, refusal string) {
	if k.Cloud != nil && k.Cloud.Cloud == wire.CloudAzure {
		return nil, nil, fmt.Sprintf("%s is an Azure tenant, not a server: nothing runs there over ssh. Unlock key %q with request_access and run: secondkey azure run %s -- az ARGUMENTS...", in.Host, k.Name, k.Name)
	}
	if k.Cloud != nil && k.Cloud.Cloud == wire.CloudDigitalOcean {
		return nil, nil, fmt.Sprintf("%s is a DigitalOcean team, not a server: nothing runs there over ssh. Unlock key %q with request_access and run: secondkey digitalocean run %s -- doctl ARGUMENTS...", in.Host, k.Name, k.Name)
	}
	if k.Cloud != nil {
		return nil, nil, fmt.Sprintf("%s is an AWS account, not a server: nothing runs there over ssh. Unlock key %q with request_access and use the aws command with --profile %s.", in.Host, k.Name, k.Name)
	}
	if k.Signs() != nil {
		return nil, nil, fmt.Sprintf("%s is what key %q signs files as, not a server: nothing runs there over ssh. Unlock the key with request_access and run: secondkey sign file %s FILE", in.Host, k.Name, k.Name)
	}
	if !k.Unlocked {
		return nil, nil, fmt.Sprintf("Key %q, which reaches %s, is locked. Call request_access with key=%q first.", k.Name, in.Host, k.Name)
	}
	if in.Command == "" {
		return nil, nil, "Give the command to run."
	}
	// Who the key logs in as on this very server: another of its servers may have other users.
	users := k.UsersOnName(in.Host)
	if in.User != "" && !slices.Contains(users, in.User) {
		return nil, nil, fmt.Sprintf("Key %q is not for user %q on %s. There it is for: %s. Give one of those as user, or leave user out.", k.Name, in.User, in.Host, strings.Join(users, ", "))
	}
	if held := client.Held(filepath.Dir(sshConfig), in.Host); held != nil {
		return nil, nil, held.Text() + ". Only the user can decide that: tell them, and do not run it yourself."
	}
	args = []string{"-F", sshConfig}
	l = &client.Local{ID: k.Grant, Mode: "key", User: strings.Join(users, ",")}
	if in.User != "" {
		args = append(args, "-l", in.User)
		l.User = in.User
	}
	return append(args, in.Host), l, ""
}

func (s *server) run(ctx context.Context, _ *mcp.CallToolRequest, in runIn) (*mcp.CallToolResult, any, error) {
	var l *client.Local
	var args []string
	if k := s.keyFor(in.Host, in.Grant); k != nil && (k.Unlocked || s.c == nil) {
		var refusal string
		if args, l, refusal = keyRun(k, in, filepath.Join(s.f.Home, "ssh_config")); refusal != "" {
			return fail("%s", refusal)
		}
	} else if s.c == nil {
		return fail("No enclave key reaches %s. Call scopes to see the hosts.", in.Host)
	} else {
		var err error
		if l, err = s.c.Ensure(in.Host, in.User, in.Grant, in.Command != ""); err != nil {
			var api *client.APIError
			if errors.As(err, &api) {
				return fail("The broker refused: %s", api.Msg)
			}
			return fail("%v Call request_access first.", err)
		}
		if args, err = s.c.SSHArgs(l, in.Host); err != nil {
			return fail("%v", err)
		}
	}
	args = append([]string{"-o", "BatchMode=yes", "-o", "ConnectTimeout=15"}, args...)
	if in.Command != "" {
		args = append(args, "--", in.Command)
	}
	secs := in.TimeoutSeconds
	if secs <= 0 {
		secs = 120
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(min(secs, 1800))*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "ssh", args...)
	var stdout, stderr capped
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	runErr := cmd.Run()

	var b strings.Builder
	exit := 0
	var exitErr *exec.ExitError
	switch {
	case ctx.Err() == context.DeadlineExceeded:
		fmt.Fprintf(&b, "Stopped after %d seconds without finishing.\n", min(secs, 1800))
		exit = -1
	case errors.As(runErr, &exitErr):
		exit = exitErr.ExitCode()
	case runErr != nil:
		return fail("could not run ssh: %v", runErr)
	}
	fmt.Fprintf(&b, "host: %s, user: %s, grant: %s (%s), exit code: %d\n", in.Host, l.User, l.ID, l.Mode, exit)
	if l.Mode == "command" {
		fmt.Fprintf(&b, "The host ran the approved command: %q\n", l.Command)
	}
	if out := stdout.String(); out != "" {
		fmt.Fprintf(&b, "\n--- stdout ---\n%s", out)
	}
	if out := stderr.String(); out != "" {
		fmt.Fprintf(&b, "\n--- stderr ---\n%s", out)
	}
	if exit == 255 {
		b.WriteString("\n\nExit code 255 means ssh itself failed. If the grant has ended or was revoked, call status and request access again.")
	}
	res, _, _ := text("%s", b.String())
	res.IsError = exit != 0
	return res, nil, nil
}

type releaseIn struct {
	ID string `json:"id" jsonschema:"the id of this agent's own grant or pending request"`
}

func (s *server) release(ctx context.Context, _ *mcp.CallToolRequest, in releaseIn) (*mcp.CallToolResult, any, error) {
	// An unlock the person keeps until they lock it is theirs to end, not an agent's.
	for _, k := range s.keys() {
		for _, u := range k.Unlocks {
			if u.Grant == in.ID && stays(k, u.Left) {
				return text("Kept %s: key %s stays unlocked until the person locks it, as they chose. Nothing to give back.", in.ID, k.Name)
			}
		}
	}
	// A key grant is given back by the local agent, which forgets the password as it does.
	rep, aerr := s.f.Call(&client.AgentRequest{Op: "lock", ID: in.ID}, false)
	locked := aerr == nil && rep.Error == ""
	if s.c != nil {
		if err := s.c.Release(in.ID); err != nil && !locked {
			return fail("%v", err)
		}
	} else if !locked {
		if aerr != nil {
			return fail("%v", aerr)
		}
		return fail("%s", rep.Error)
	}
	if locked {
		return text("Handed back %s. The key is locked again.", in.ID)
	}
	return text("Handed back %s. This agent no longer has that access.", in.ID)
}
