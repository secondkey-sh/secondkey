package signer

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/secondkey-sh/secondkey/internal/policy"
	"github.com/secondkey-sh/secondkey/internal/sealbox"
	"github.com/secondkey-sh/secondkey/internal/wire"
)

var userRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

func errBody(format string, a ...any) wire.ErrorBody {
	return wire.ErrorBody{Error: fmt.Sprintf(format, a...)}
}

// HandleAPI answers one agent API call. The envelope arrives through the front end, which is
// not trusted: the agent's signature, its freshness and the policy are all checked here.
func (c *Core) HandleAPI(ctx context.Context, env *wire.Envelope) (int, any) {
	agent, err := c.authenticate(env)
	if err != nil {
		return 401, errBody("%v", err)
	}
	u, err := url.Parse(env.Path)
	if err != nil {
		return 400, errBody("bad path")
	}
	p := strings.Split(strings.Trim(u.Path, "/"), "/")
	if len(p) < 2 || p[0] != "v1" {
		return 404, errBody("not found")
	}
	switch {
	case env.Method == "POST" && len(p) == 2 && p[1] == "requests":
		return c.createRequest(agent, env.Body)
	case env.Method == "GET" && len(p) == 3 && p[1] == "requests":
		wait, _ := strconv.Atoi(u.Query().Get("wait"))
		return c.getRequest(ctx, agent, p[2], time.Duration(min(max(wait, 0), 60))*time.Second)
	case env.Method == "POST" && len(p) == 5 && p[1] == "requests" && p[3] == "touchid" && p[4] == "challenge":
		return c.touchIDChallenge(agent, p[2], env.Body)
	case env.Method == "POST" && len(p) == 4 && p[1] == "requests" && p[3] == "touchid":
		return c.touchIDApprove(agent, p[2], env.Body)
	case env.Method == "POST" && len(p) == 2 && p[1] == "touchid":
		return c.touchIDOffered(agent, env.Body)
	case env.Method == "PUT" && len(p) == 2 && p[1] == "name":
		return c.setName(agent, env.Body)
	case env.Method == "GET" && len(p) == 2 && p[1] == "touchid":
		return c.touchIDGet(agent)
	case env.Method == "DELETE" && len(p) == 2 && p[1] == "touchid":
		return c.touchIDWithdrawn(agent)
	case env.Method == "GET" && len(p) == 2 && p[1] == "approvals":
		wait, _ := strconv.Atoi(u.Query().Get("wait"))
		return c.approvals(ctx, agent, u.Query().Get("have"), time.Duration(min(max(wait, 0), 60))*time.Second)
	case env.Method == "POST" && len(p) == 5 && p[1] == "approvals" && p[3] == "touchid" && p[4] == "challenge":
		return c.macChallenge(agent, p[2], env.Body)
	case env.Method == "POST" && len(p) == 4 && p[1] == "approvals" && p[3] == "touchid":
		return c.macApprove(agent, p[2], env.Body)
	case env.Method == "POST" && len(p) == 2 && p[1] == "presence":
		return c.presenceSet(agent, env.Body)
	case env.Method == "GET" && len(p) == 2 && p[1] == "notify":
		return c.notifyStatus()
	case env.Method == "POST" && len(p) == 3 && p[1] == "notify" && p[2] == "test":
		return c.notifyTest(agent, env.Body)
	case env.Method == "DELETE" && len(p) == 3 && p[1] == "requests":
		return c.release(agent, p[2])
	case env.Method == "POST" && len(p) == 4 && p[1] == "grants" && p[3] == "renew":
		return c.renew(agent, p[2])
	case env.Method == "GET" && len(p) == 2 && p[1] == "grants":
		return c.listGrants(agent)
	case env.Method == "GET" && len(p) == 2 && p[1] == "scopes":
		return c.scopes(agent)
	case env.Method == "GET" && len(p) == 2 && p[1] == "activity":
		return c.agentActivity(agent, u.Query().Get("key"))
	case env.Method == "GET" && len(p) == 2 && p[1] == "keys":
		return c.listKeys(agent)
	case env.Method == "POST" && len(p) == 2 && p[1] == "keys":
		return c.createKey(agent, env.Body)
	case env.Method == "DELETE" && len(p) == 3 && p[1] == "keys":
		return c.deleteKey(agent, p[2])
	case env.Method == "POST" && len(p) == 4 && p[1] == "keys" && p[3] == "signed":
		return c.keySigned(agent, p[2], env.Body)
	case env.Method == "POST" && len(p) == 4 && p[1] == "keys" && p[3] == "hosts":
		return c.hostChecks(agent, p[2], env.Body)
	case env.Method == "POST" && len(p) == 4 && p[1] == "keys" && p[3] == "logins":
		return c.hostLogins(agent, p[2], env.Body)
	case env.Method == "POST" && len(p) == 4 && p[1] == "keys" && p[3] == "recipient":
		return c.keyRecipient(agent, p[2], env.Body)
	case env.Method == "POST" && len(p) == 4 && p[1] == "keys" && p[3] == "halves":
		return c.keyHalves(agent, p[2], env.Body)
	case env.Method == "POST" && len(p) == 4 && p[1] == "keys" && p[3] == "refused":
		return c.keyRefused(agent, p[2], env.Body)
	case env.Method == "POST" && len(p) == 2 && p[1] == "trust":
		return c.trustReported(agent, env.Body)
	}
	return 404, errBody("not found")
}

func (c *Core) authenticate(env *wire.Envelope) (string, error) {
	if env == nil {
		return "", errors.New("missing envelope")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	ag := c.pol.Agent(env.Agent)
	if ag == nil {
		return "", errors.New("unknown agent")
	}
	now := c.now().Unix()
	if d := now - env.Timestamp; d > 60 || d < -60 {
		return "", errors.New("timestamp is more than 60s from the broker's clock")
	}
	if len(env.Nonce) < 16 || len(env.Nonce) > 64 {
		return "", errors.New("bad nonce")
	}
	sig := new(ssh.Signature)
	if err := ssh.Unmarshal(env.Signature, sig); err != nil {
		return "", errors.New("bad signature encoding")
	}
	if err := ag.Key.Verify(env.SigningBytes(), sig); err != nil {
		return "", errors.New("signature does not match the agent's enrolment key")
	}
	key := env.Agent + "/" + env.Nonce
	if _, seen := c.nonces[key]; seen {
		return "", errors.New("replayed request")
	}
	c.nonces[key] = env.Timestamp
	c.seen[ag.Name] = c.now()
	return ag.Name, nil
}

func (c *Core) createRequest(agent string, body []byte) (int, any) {
	var in wire.RequestCreate
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		return 400, errBody("bad request body: %v", err)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	ag := c.pol.Agent(agent)
	if ag == nil {
		return 401, errBody("unknown agent") // taken out of the policy a moment ago
	}
	now := c.now()

	refuse := func(status int, format string, a ...any) (int, any) {
		msg := cut(fmt.Sprintf(format, a...), 2*maxRefusedWhy)
		c.logRefusedLocked(agent, &in, msg)
		return status, wire.ErrorBody{Error: msg}
	}

	var (
		hosts     []string
		limit     time.Duration
		usual     time.Duration // the key's usual unlock, when the request names no time
		recipient []byte
		fp        string
		openOnly  bool
		// namedHosts: a key request that asked for some of the key's hosts, not all of them.
		namedHosts bool
		// anyLimit: for a key request any program may use, the longest it may be, when that is
		// shorter than limit.
		anyLimit time.Duration
		err      error
	)
	switch in.Mode {
	case policy.ModeKey:
		// The request names the key, and may name some of the key's hosts to ask for fewer than
		// all. Which hosts and users the key has is the policy's to say.
		if in.User != "" || in.PublicKey != "" {
			return refuse(403, "a key request names the key and, to ask for less, some of its hosts; its users come from the policy")
		}
		pk, ek, err := c.readyKeyLocked(in.Key, agent)
		if err != nil {
			return refuse(403, "%v", err)
		}
		if recipient, err = base64.StdEncoding.DecodeString(in.Recipient); err != nil || len(recipient) != sealbox.PublicKeySize {
			return refuse(403, "recipient must be a one-time X25519 public key")
		}
		if err := wire.ValidScope(in.Scope, in.Program); err != nil {
			return refuse(403, "%v", err)
		}
		hosts, limit, fp, openOnly = pk.HostNames, pk.Longest(), fingerprint(ek.PublicKey), pk.OpenOnly
		usual = pk.Usual()
		if in.Scope == "" || in.Scope == "any" {
			// Any program on the Mac may use it: at most a day, whatever the key allows one
			// program, unless the key stays unlocked until it is locked. Asked for no time, it
			// gets a day at most for every key; asked for longer than it may, it is told why.
			anyLimit = pk.OpenLongest()
		}
		if len(in.Hosts) > 0 {
			if hosts, err = c.pol.Resolve(in.Hosts); err != nil {
				return refuse(403, "%v", err)
			}
			if !subset(hosts, pk.HostNames) {
				return refuse(403, "key %q is not installed on all of those hosts", in.Key)
			}
			namedHosts = true
		}
		in.User = keyUser(pk)
	case policy.ModeAuto, policy.ModeSession, policy.ModeCommand:
		if in.Key != "" || in.Recipient != "" || in.Scope != "" || in.Program != "" {
			return refuse(403, "key, recipient and scope only apply to mode key")
		}
		if !userRE.MatchString(in.User) {
			return refuse(403, "bad user name")
		}
		if hosts, err = c.pol.Resolve(in.Hosts); err != nil {
			return refuse(403, "%v", err)
		}
		if len(hosts) > policy.MaxPrincipals {
			return refuse(403, "a grant may cover at most %d hosts in this version", policy.MaxPrincipals)
		}
		if limit, err = c.pol.Cover(agent, in.User, in.Mode, hosts); err != nil {
			return refuse(403, "%v", err)
		}
	default:
		return refuse(403, "unknown mode %q", in.Mode)
	}
	dur := min(policy.DefaultTTL(in.Mode), limit)
	if usual > 0 {
		dur = min(usual, limit)
	}
	if anyLimit > 0 {
		dur = min(dur, anyLimit, wire.AnyProgramLongest)
	}
	if in.Duration != "" {
		if dur, err = time.ParseDuration(in.Duration); err != nil || dur < time.Second {
			return refuse(403, "bad duration %q", in.Duration)
		}
		if dur > limit {
			return refuse(403, "the policy allows at most %s here", limit)
		}
		if anyLimit > 0 && dur > anyLimit {
			return refuse(403, "an unlock that any program may use lasts at most %s for this key; ask for it for one app or terminal session (scope app or session) to have it longer", anyLimit)
		}
	}
	// The reason is shown to the approver and signed, so nothing hidden may stay in it. The
	// agent takes the same characters out before it asks (wire.PlainText). A local agent from
	// before that would not know the request again by a cleaned reason, and would refuse the
	// unlock after it was approved: better told so now.
	if plain := wire.PlainText(in.Reason); plain != in.Reason {
		if in.Mode == policy.ModeKey {
			return refuse(403, "the reason holds characters that cannot be seen on the approval page; ask again without them, or update SecondKey on this Mac")
		}
		in.Reason = plain
	}
	if len(in.Reason) > 500 {
		return refuse(403, "the reason may be at most 500 characters")
	}
	switch {
	case in.Mode == policy.ModeCommand && strings.TrimSpace(in.Command) == "":
		return refuse(403, "command mode needs a command")
	case in.Mode != policy.ModeCommand && in.Command != "":
		return refuse(403, "a command is only allowed in command mode")
	case in.Mode != policy.ModeCommand && in.Repeat:
		return refuse(403, "repeat only applies to command mode")
	case len(in.Command) > c.pol.Broker.MaxCommandBytes:
		return refuse(403, "the command is longer than max_command_bytes (%d)", c.pol.Broker.MaxCommandBytes)
	case strings.ContainsRune(in.Command, 0):
		return refuse(403, "the command contains a NUL byte")
	}
	// A character that is not seen, or that turns the order of the others around, would make the
	// approval page show another command than the one that runs.
	if r, hidden := wire.FindHidden(in.Command); hidden {
		return refuse(403, "the command contains a character that cannot be seen or changes how the rest is shown (%U); write it without", r)
	}
	if in.Mode != policy.ModeKey {
		pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(in.PublicKey))
		if err != nil || pub.Type() != ssh.KeyAlgoED25519 {
			return refuse(403, "public_key must be a plain ssh-ed25519 key")
		}
	}

	// A grant the approver opened in advance answers a matching session or key request at once.
	var open *Grant
	if in.Mode == policy.ModeSession || in.Mode == policy.ModeKey {
		for _, g := range c.st.Grants {
			// A key request that names no hosts takes whatever the approver opened.
			fits := subset(hosts, g.Hosts) || (in.Mode == policy.ModeKey && !namedHosts)
			// An unlock whose password the approver's browser already locked is for the one
			// recipient it was locked to.
			fits = fits && (len(g.Sealed) == 0 || bytes.Equal(g.Recipient, recipient))
			if g.Open && g.Agent == agent && g.Mode == in.Mode && g.Key == in.Key && g.User == in.User && c.liveLocked(g) && fits {
				if open == nil || g.End.After(open.End) {
					open = g
				}
			}
		}
	}

	if open != nil && in.Mode == policy.ModeKey && !namedHosts {
		hosts = open.Hosts
	}
	if openOnly && open == nil {
		return refuse(403, "key %q is only unlocked under a grant the approver opens", in.Key)
	}

	if in.Mode != policy.ModeAuto && open == nil {
		// The same request while one is still waiting is a retry, not new work: answer with the
		// waiting request, so the approver is asked once. The agent keeps the key it made first.
		for _, r := range c.st.Requests {
			// Another program's request for the same key is not a retry: each gets its own unlock.
			if r.Agent == agent && r.Status == StatusPending && r.User == in.User && r.Mode == in.Mode && r.Key == in.Key &&
				r.Command == in.Command && r.Repeat == in.Repeat && slices.Equal(r.Hosts, hosts) &&
				r.Scope == in.Scope && r.Program == in.Program {
				if in.Mode == policy.ModeKey {
					// A key request carries a one-time recipient that lives in the local agent's
					// memory. A new one means the old recipient is gone: replace the request.
					r.Status, r.Decided = StatusCancelled, now
					_ = c.log.Append("cancelled", map[string]any{"request": r.ID, "by": "agent, by asking again"})
					continue
				}
				v := c.viewLocked(r, false)
				v.Repeated = true
				return 202, v
			}
		}
		pending, lastHour := 0, 0
		for _, r := range c.st.Requests {
			if r.Agent != agent || r.Mode == policy.ModeAuto {
				continue
			}
			if r.Status == StatusPending {
				pending++
			}
			if now.Sub(r.Created) < time.Hour {
				lastHour++
			}
			// For a key, per program: denying an agent's request must not stop you connecting.
			if r.Status == StatusDenied && now.Sub(r.Decided) < time.Hour && r.User == in.User && r.Key == in.Key &&
				r.Mode == in.Mode && r.Command == in.Command && r.Repeat == in.Repeat && slices.Equal(r.Hosts, hosts) &&
				r.Scope == in.Scope && r.Program == in.Program {
				return refuse(403, "an identical request was denied in the last hour")
			}
		}
		if pending >= ag.MaxPending {
			return refuse(429, "too many pending requests (max_pending = %d)", ag.MaxPending)
		}
		if lastHour >= ag.MaxPerHour {
			return refuse(429, "too many requests this hour (max_per_hour = %d)", ag.MaxPerHour)
		}
	}

	// No person is asked about these, so there can be many more of them, and still not any number:
	// each is a record that is kept for a while and entries in the log.
	if most := quickTimes * ag.MaxPerHour; in.Mode == policy.ModeAuto || open != nil {
		if c.countLocked(c.quick, agent) > most {
			return refuse(429, "too many requests answered without asking this hour (at most %d: %d times max_per_hour)", most, quickTimes)
		}
	}

	r := &Req{
		ID: newID(), Agent: agent, Hosts: hosts, User: in.User, Mode: in.Mode, Command: in.Command,
		Repeat: in.Repeat, Duration: dur, Reason: in.Reason, PublicKey: strings.TrimSpace(in.PublicKey),
		Created: now, Status: StatusPending, Key: in.Key, Fingerprint: fp, Recipient: recipient,
		Scope: in.Scope, Program: in.Program,
	}
	created := map[string]any{
		"request": r.ID, "agent": agent, "hosts": hosts, "user": r.User, "mode": r.Mode,
		"command": r.Command, "repeat": r.Repeat, "duration": dur.String(), "reason": r.Reason,
	}
	if r.Key != "" {
		created["key"], created["fingerprint"], created["recipient"] = r.Key, r.Fingerprint, r.Recipient
		if r.Scope != "" {
			created["scope"], created["program"] = r.Scope, r.Program
		}
	}
	if err := c.log.Append("request_created", created); err != nil {
		return 500, errBody("audit log: %v", err)
	}
	c.st.Requests[r.ID] = r
	if r.Mode == policy.ModeAuto {
		if _, err := c.grantLocked(r, "auto", dur, "", nil, nil); err != nil {
			return 500, errBody("%v", err)
		}
		return 200, c.viewLocked(r, true)
	}
	if open != nil {
		// No proof of its own: the approver signed for the opened grant, and the view shows that.
		if _, err := c.grantLocked(r, open.Approver, min(dur, open.End.Sub(now)), open.ID, nil, nil); err != nil {
			return 500, errBody("%v", err)
		}
		return 200, c.viewLocked(r, true)
	}
	if err := c.saveLocked(); err != nil {
		return 500, errBody("%v", err)
	}
	c.broadcastLocked()
	v := c.viewLocked(r, true)
	if c.holdNotifyLocked(r) {
		v.NotifyAfter = int(notifyHold / time.Second)
	}
	return 202, v
}

// grantLocked turns a pending request into a grant and issues its first certificate. parent is
// the opened grant it falls under, if any; evidence is the passkey assertion behind an approval,
// for the audit log, and proof is the same signature for the local agent to check.
func (c *Core) grantLocked(r *Req, approver string, dur time.Duration, parent string, evidence map[string]any, proof *wire.Proof) (*Grant, error) {
	now := c.now()
	// What came with this approval goes with it, also when it fails: the request then waits as
	// it was, with all its servers, and the next approval brings its own.
	hosts := r.Hosts
	if len(r.only) > 0 {
		hosts = r.only
	}
	defer func() { r.sealed, r.answerKey, r.answer, r.only = nil, nil, nil, nil }()
	g := &Grant{
		ID: r.ID, Agent: r.Agent, Hosts: hosts, User: r.User, Mode: r.Mode, Command: r.Command,
		Repeat: r.Repeat, PublicKey: r.PublicKey, Start: now, End: now.Add(dur), Approver: approver, Parent: parent,
		Key: r.Key, Fingerprint: r.Fingerprint, Recipient: r.Recipient, Sealed: r.sealed, AnswerKey: r.answerKey, Answer: r.answer,
	}
	if g.Mode == policy.ModeKey {
		g.Proof = proof
	}
	data := map[string]any{
		"request": r.ID, "agent": r.Agent, "approver": approver, "duration": dur.String(), "ends": g.End.UTC(),
	}
	if g.Mode == policy.ModeKey {
		data["hosts"] = g.Hosts // what was granted, which may be fewer than was asked
	}
	if parent != "" {
		data["under"] = parent
	}
	if evidence != nil {
		data["passkey"] = evidence
	}
	if err := c.log.Append("approved", data); err != nil {
		return nil, err
	}
	c.st.Grants[g.ID] = g
	r.Status, r.Decided, r.Hosts = StatusApproved, now, hosts
	var err error
	if g.Mode == policy.ModeKey {
		err = c.sealLocked(g)
	} else {
		_, err = c.issueLocked(g)
	}
	if err != nil {
		// Approved, and nothing may come of it: a half or a certificate that could not be written
		// to the log is not given (rule 4), now or when the agent asks again.
		g.Released, g.Closed, g.Ended = true, true, now
		g.Sealed, g.AnswerKey, g.Answer, g.LastCert, g.Proof = nil, nil, nil, "", nil
		_ = c.log.Append("released", map[string]any{"grant": g.ID, "by": failedBy})
		c.broadcastLocked()
		_ = c.saveLocked()
		return nil, err
	}
	c.broadcastLocked()
	return g, nil
}

// failedBy is who ended a grant whose half or certificate could not be given, as the log says it.
const failedBy = "the broker, which could not write the release to its log"

func (c *Core) getRequest(ctx context.Context, agent, id string, wait time.Duration) (int, any) {
	deadline := time.NewTimer(wait)
	defer deadline.Stop()
	for {
		c.mu.Lock()
		r := c.st.Requests[id]
		if r == nil || r.Agent != agent {
			c.mu.Unlock()
			return 404, errBody("no such request")
		}
		if r.Status != StatusPending || wait == 0 {
			v := c.viewLocked(r, true)
			c.mu.Unlock()
			return 200, v
		}
		ch := c.changed
		c.mu.Unlock()
		select {
		case <-ch:
		case <-deadline.C:
			wait = 0
		case <-ctx.Done():
			wait = 0
		}
	}
}

func (c *Core) renew(agent, id string) (int, any) {
	c.mu.Lock()
	defer c.mu.Unlock()
	g := c.st.Grants[id]
	if g == nil || g.Agent != agent {
		return 404, errBody("no such grant")
	}
	if g.Mode == policy.ModeKey {
		return 400, errBody("a key grant has no certificate to renew")
	}
	if _, err := c.issueLocked(g); err != nil {
		if errors.Is(err, errGrantEnded) {
			return 410, errBody("%v", err)
		}
		return 403, errBody("%v", err)
	}
	return 200, c.grantViewLocked(g, true)
}

func (c *Core) release(agent, id string) (int, any) {
	c.mu.Lock()
	defer c.mu.Unlock()
	r := c.st.Requests[id]
	if r == nil || r.Agent != agent {
		return 404, errBody("no such request")
	}
	if err := c.endLocked(id, "agent", nil); err != nil {
		return 500, errBody("%v", err)
	}
	return 200, c.viewLocked(r, false)
}

// endLocked cancels a pending request, or ends a live grant and everything issued under it.
func (c *Core) endLocked(id, by string, evidence map[string]any) error {
	var extra map[string]any
	if evidence != nil {
		extra = map[string]any{"passkey": evidence}
	}
	return c.endWithLocked(id, by, extra)
}

// endWithLocked is endLocked with what else the log is to say of each grant it ends.
func (c *Core) endWithLocked(id, by string, extra map[string]any) error {
	now := c.now()
	if r := c.st.Requests[id]; r != nil && r.Status == StatusPending {
		r.Status, r.Decided = StatusCancelled, now
		if err := c.log.Append("cancelled", map[string]any{"request": r.ID, "by": by}); err != nil {
			return err
		}
	}
	for _, g := range c.st.Grants {
		if (g.ID == id || g.Parent == id) && g.live(now) {
			g.Released, g.Closed, g.Ended = true, true, now
			if g.Mode == policy.ModeKey && !g.Open {
				c.closeWindowLocked(g)
			}
			data := map[string]any{"grant": g.ID, "by": by}
			for k, v := range extra {
				data[k] = v
			}
			if err := c.log.Append("released", data); err != nil {
				return err
			}
		}
	}
	c.broadcastLocked()
	return c.saveLocked()
}

func subset(a, b []string) bool {
	for _, x := range a {
		if !slices.Contains(b, x) {
			return false
		}
	}
	return true
}

// requestHash covers everything an approval is for: all that the approval page shows of a
// request, the reason included. The passkey signs it. The local agent works the same hash out
// from what it asked for, so the fields and their order live in wire, in one copy.
func requestHash(r *Req) []byte { return wire.RequestHash(requestFacts(r)) }

// requestFacts is what the hash covers of a request.
func requestFacts(r *Req) *wire.RequestFacts {
	return &wire.RequestFacts{
		ID: r.ID, Agent: r.Agent, Hosts: r.Hosts, User: r.User, Mode: r.Mode, Command: r.Command,
		Repeat: r.Repeat, Duration: r.Duration, Reason: r.Reason, Created: r.Created,
		Key: r.Key, Fingerprint: r.Fingerprint, Recipient: r.Recipient,
		Scope: r.Scope, Program: r.Program,
	}
}

func (c *Core) listGrants(agent string) (int, any) {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := wire.GrantList{Grants: []wire.GrantView{}, Pending: []wire.RequestView{}}
	for _, g := range c.st.Grants {
		if g.Agent == agent && c.liveLocked(g) {
			out.Grants = append(out.Grants, c.grantViewLocked(g, false))
		}
	}
	for _, r := range c.st.Requests {
		if r.Agent == agent && r.Status == StatusPending {
			out.Pending = append(out.Pending, c.viewLocked(r, false))
		}
	}
	slices.SortFunc(out.Grants, func(a, b wire.GrantView) int { return a.Ends.Compare(b.Ends) })
	slices.SortFunc(out.Pending, func(a, b wire.RequestView) int { return a.Created.Compare(b.Created) })
	out.CheckHosts = c.checkWanted
	return 200, out
}

func (c *Core) scopes(agent string) (int, any) {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := []wire.Scope{}
	for _, r := range c.pol.Rules {
		if r.Agent == agent {
			out = append(out, wire.Scope{Hosts: r.HostNames, User: r.User, Modes: r.Modes, MaxTTL: r.MaxTTL.String()})
		}
	}
	return 200, out
}

func (c *Core) viewLocked(r *Req, withCert bool) wire.RequestView {
	v := wire.RequestView{
		ID: r.ID, Status: r.Status, Agent: r.Agent, Hosts: r.Hosts, User: r.User, Mode: r.Mode,
		Command: r.Command, Repeat: r.Repeat, Duration: r.Duration.String(), Reason: r.Reason, Created: r.Created,
		Key: r.Key, Fingerprint: r.Fingerprint, Scope: r.Scope, Program: r.Program,
	}
	if g := c.st.Grants[r.ID]; g != nil && r.Status == StatusApproved {
		gv := c.grantViewLocked(g, withCert)
		v.Grant = &gv
	}
	if r.Status == StatusPending {
		v.Hash = hex.EncodeToString(requestHash(r))
	}
	return v
}

// grantViewLocked is a grant as the agent, the pages and the console are told of it. What gives
// access (the half, what opens it, the certificate) and the signature behind it are in it only
// while the grant is live: an agent that was away when it ended gets nothing to use.
func (c *Core) grantViewLocked(g *Grant, withCert bool) wire.GrantView {
	live := c.liveLocked(g)
	withCert = withCert && live
	v := wire.GrantView{
		ID: g.ID, Agent: g.Agent, User: g.User, Mode: g.Mode, Command: g.Command, Repeat: g.Repeat,
		Start: g.Start, Ends: g.End, Approver: g.Approver, Open: g.Open, Parent: g.Parent, Note: g.Note,
		Key: g.Key, Fingerprint: g.Fingerprint,
	}
	if pk := c.pol.Key(g.Key); g.Mode == policy.ModeKey && pk != nil {
		v.Narrow = len(g.Hosts) < len(pk.HostNames)
	}
	if g.Mode == policy.ModeKey && live {
		v.Left = max(int64(g.End.Sub(c.now())/time.Second), 0)
		// The signature the unlock rests on. It is not a secret: it is in the audit log too.
		v.Proof = g.Proof
		if p := c.st.Grants[g.Parent]; g.Parent != "" && p != nil {
			v.Proof = p.Proof
		}
		if withCert && len(g.Sealed) > 0 {
			v.Sealed = base64.StdEncoding.EncodeToString(g.Sealed)
			if len(g.AnswerKey) > 0 {
				v.AnswerKey = base64.StdEncoding.EncodeToString(g.AnswerKey)
			}
			if len(g.Answer) > 0 {
				v.Answer = base64.StdEncoding.EncodeToString(g.Answer)
			}
		}
	}
	for _, name := range g.Hosts {
		ha := wire.HostAddr{Name: name}
		if h := c.pol.Host(name); h != nil {
			ha.Address, ha.Port = h.Address, h.Port
		}
		v.Hosts = append(v.Hosts, ha)
	}
	if withCert {
		v.Certificate = g.LastCert
	}
	return v
}
