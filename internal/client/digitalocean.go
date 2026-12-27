package client

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/secondkey-sh/secondkey/internal/sealbox"
	"github.com/secondkey-sh/secondkey/internal/wire"
)

// DigitalOcean, as the local agent talks to it. A DigitalOcean API token does not end by itself
// and cannot be traded for one that does, so nothing is handed to a program at all: the agent
// keeps the token under a key, and while the key is unlocked it makes each call to
// DigitalOcean's API itself, for the program that asks, and hands back the answer.
//
// So a lock ends the use at once, and there is no token for a program to copy. What a program
// does get is the API's answers, and some of those hold secrets of their own (a cluster's
// kubeconfig, a registry's login, a database's password): those are the program's from then on.
//
// The address is built here. A program names only the path under /v2/, and a redirect is not
// followed.

var (
	// doTokenRE is an API token as DigitalOcean makes them: dop_v1_ and 64 hex digits today, 64
	// hex digits before.
	doTokenRE = regexp.MustCompile(`^[A-Za-z0-9_]{32,200}$`)
	// doPathRE is the path and query of a call: under /v2/, in the characters a URL is written in.
	doPathRE   = regexp.MustCompile(`^/v2(/[A-Za-z0-9._~!$&'()*+,;=:@%/?\[\]-]*)?$`)
	doTokenIDR = regexp.MustCompile(`^[0-9a-f]{12}$`)
)

const (
	doCallMost   = 4 << 20 // what a program may send in one call
	doAnswerMost = 8 << 20 // what DigitalOcean may answer; the agent's socket carries no more
	// doToldEvery: the broker is told that a key is in use at its first call under an unlock,
	// and then no more often than this.
	doToldEvery = time.Minute
)

// doTestEnv names an address to ask instead of DigitalOcean, for the tests. Only an address on
// this machine is taken.
const doTestEnv = "SECONDKEY_TEST_DIGITALOCEAN_API"

func doAPI() (string, error) {
	if t := os.Getenv(doTestEnv); t != "" {
		u, err := url.Parse(t)
		if err != nil || u.Scheme != "http" || (u.Hostname() != "127.0.0.1" && u.Hostname() != "localhost") {
			return "", fmt.Errorf("%s is set to %q, which is not an address on this machine", doTestEnv, t)
		}
		return strings.TrimRight(t, "/"), nil
	}
	return "https://" + wire.DigitalOceanAddress, nil
}

// doHTTP never follows a redirect: a call with the token goes to the address it was made for.
var doHTTP = &http.Client{
	Timeout:       90 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

// doTokenID tells one token from another without holding either: the start of its hash.
func doTokenID(token string) string {
	sum := sha256.Sum256([]byte("secondkey digitalocean token\n" + token))
	return hex.EncodeToString(sum[:6])
}

// doTokenOf is the token of a request, checked for its shape before anything is done with it.
func doTokenOf(in *AgentRequest) (string, error) {
	token := strings.TrimSpace(string(in.Secret))
	if !doTokenRE.MatchString(token) {
		return "", errors.New("that is not a DigitalOcean API token. It is one line of letters and digits, and a new one begins with dop_v1_")
	}
	return token, nil
}

// doPathStays says whether a path is still under /v2/ as DigitalOcean will read it, with what
// was written as %2e turned back into a dot. ".." is looked for in the path only: after the "?"
// it is a value, and goes nowhere.
func doPathStays(path string) bool {
	u, err := url.ParseRequestURI(path)
	if err != nil || u.Host != "" || u.Scheme != "" {
		return false
	}
	return !strings.Contains(u.Path, "..") && (u.Path == "/v2" || strings.HasPrefix(u.Path, "/v2/"))
}

// validDOCall checks a call a program asks for, before the token goes anywhere with it.
func validDOCall(c *wire.CloudCall) error {
	switch {
	case c == nil:
		return errors.New("no call was named")
	case c.Method != "GET" && c.Method != "POST" && c.Method != "PUT" && c.Method != "PATCH" && c.Method != "DELETE" && c.Method != "HEAD":
		return fmt.Errorf("%q is not something DigitalOcean's API is asked", c.Method)
	case len(c.Path) > 4096 || !doPathRE.MatchString(c.Path) || !doPathStays(c.Path):
		return errors.New("that is not a path of DigitalOcean's API, which all begin with /v2/")
	case len(c.Body) > doCallMost:
		return fmt.Errorf("the call sends more than %d MB, which is more than this carries", doCallMost>>20)
	case c.ContentType != "" && !plainText(c.ContentType, 200):
		return errors.New("the call names a content type that is not one line")
	}
	return nil
}

// doCall makes one call to DigitalOcean's API with token, and answers what came back, whatever
// its status: a refusal from DigitalOcean is an answer for the program too.
func doCall(ctx context.Context, token string, c *wire.CloudCall) (*wire.CloudAnswer, error) {
	if err := validDOCall(c); err != nil {
		return nil, err
	}
	base, err := doAPI()
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, c.Method, base+c.Path, bytes.NewReader(c.Body))
	if err != nil {
		return nil, errors.New("that is not a path of DigitalOcean's API")
	}
	if want, _ := url.Parse(base); req.URL.Host != want.Host || req.URL.User != nil {
		return nil, errors.New("that is not a path of DigitalOcean's API")
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "secondkey")
	if c.ContentType != "" {
		req.Header.Set("Content-Type", c.ContentType)
	}
	resp, err := doHTTP.Do(req)
	if err != nil {
		var uerr *url.Error
		if errors.As(err, &uerr) {
			err = uerr.Err // without the address, which says nothing a person needs
		}
		return nil, fmt.Errorf("DigitalOcean (%s) could not be reached: %v", wire.DigitalOceanAddress, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, doAnswerMost+1))
	if err != nil {
		return nil, fmt.Errorf("DigitalOcean did not finish its answer: %v", err)
	}
	if len(raw) > doAnswerMost {
		return nil, fmt.Errorf("DigitalOcean answered with more than %d MB, which is more than this carries. Ask for fewer at a time", doAnswerMost>>20)
	}
	out := &wire.CloudAnswer{Status: resp.StatusCode, Body: raw, Headers: map[string]string{}}
	if ct := resp.Header.Get("Content-Type"); plainText(ct, 200) {
		out.ContentType = ct
	}
	for _, name := range []string{"Ratelimit-Limit", "Ratelimit-Remaining", "Ratelimit-Reset", "Retry-After"} {
		if v := resp.Header.Get(name); plainText(v, 100) {
			out.Headers[name] = v
		}
	}
	return out, nil
}

// doIdentity is whose a token is, as DigitalOcean said.
type doIdentity struct {
	Team string // the team's id
	Name string // for people: the email, and the team's name
}

// doWhoIs asks DigitalOcean which team and person a token is.
func doWhoIs(ctx context.Context, token string) (*doIdentity, error) {
	ans, err := doCall(ctx, token, &wire.CloudCall{Method: "GET", Path: "/v2/account"})
	if err != nil {
		return nil, err
	}
	switch {
	case ans.Status == 401:
		return nil, errors.New("DigitalOcean does not know this API token. It may have been deleted, or have ended")
	case ans.Status == 403:
		return nil, errors.New("DigitalOcean does not let this API token read whose it is. Give it the scope account:read, which SecondKey needs to say which team an approval is for")
	case ans.Status != 200:
		return nil, fmt.Errorf("DigitalOcean answered %d when asked whose the API token is", ans.Status)
	}
	var out struct {
		Account struct {
			Email string `json:"email"`
			UUID  string `json:"uuid"`
			Team  struct {
				UUID string `json:"uuid"`
				Name string `json:"name"`
			} `json:"team"`
		} `json:"account"`
	}
	if err := json.Unmarshal(ans.Body, &out); err != nil {
		return nil, errors.New("DigitalOcean did not say whose the API token is")
	}
	who := &doIdentity{Team: out.Account.Team.UUID, Name: out.Account.Email}
	if who.Team == "" {
		who.Team = out.Account.UUID // an account from before teams
	}
	if !wire.ValidDigitalOceanTeam(who.Team) {
		return nil, errors.New("DigitalOcean did not say which team the API token is for")
	}
	if !plainText(who.Name, 150) {
		who.Name = "team " + who.Team
	} else if plainText(out.Account.Team.Name, 40) {
		who.Name += ", team " + out.Account.Team.Name
	}
	return who, nil
}

// doWho is cloud.who for a DigitalOcean API token: whose it is, and nothing stored.
func (a *KeyAgent) doWho(in *AgentRequest) AgentReply {
	defer clear(in.Secret)
	token, err := doTokenOf(in)
	if err != nil {
		return AgentReply{Error: err.Error()}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	who, err := doWhoIs(ctx, token)
	if err != nil {
		return AgentReply{Error: err.Error()}
	}
	return AgentReply{Cloud: &AgentCloud{Cloud: wire.CloudDigitalOcean, Account: who.Team, Identity: who.Name, KeyID: doTokenID(token)}}
}

// doAdd keeps an API token under a key: it asks DigitalOcean whose it is, refuses one for
// another team than the key is declared for, and writes it down encrypted to the key's box key.
func (a *KeyAgent) doAdd(in *AgentRequest, m *KeyMeta, team string, boxPub []byte) AgentReply {
	fail := func(format string, args ...any) AgentReply { return AgentReply{Error: fmt.Sprintf(format, args...)} }
	token, err := doTokenOf(in)
	if err != nil {
		return fail("%v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	who, err := doWhoIs(ctx, token)
	if err != nil {
		return fail("%v", err)
	}
	if who.Team != team {
		return fail("this API token is for DigitalOcean team %s, and key %s is declared for team %s. Nothing was stored", who.Team, in.Key, team)
	}
	id := doTokenID(token)
	// Another token over the one kept here would lose that one, which DigitalOcean shows only once.
	if old := a.c.cloudMeta(in.Key); old != nil && old.KeyID != id && a.isService() {
		return AgentReply{NeedsAdmin: true, Error: fmt.Sprintf("key %s already keeps an API token. Another takes its place only once an administrator of this Mac has that one forgotten: secondkey digitalocean remove %s", in.Key, in.Key)}
	}
	box, err := sealbox.SealP256(boxPub, wire.CloudSecretInfo(in.Key), []byte(token))
	if err != nil {
		return fail("%v", err)
	}
	meta := &CloudMeta{Cloud: wire.CloudDigitalOcean, Account: team, Identity: who.Name, KeyID: id, Added: time.Now().UTC().Truncate(time.Second)}
	b, _ := json.MarshalIndent(meta, "", " ")
	if err := errors.Join(writeAtomic(a.c.keyPath(in.Key, "sealed"), box), writeAtomic(a.c.keyPath(in.Key, "cloud"), b)); err != nil {
		return fail("%v", err)
	}
	// The token that was here before is not used again.
	a.forgetHandedOut(in.Key)
	a.logf("key %s now keeps an API token of %s (DigitalOcean team %s)", in.Key, who.Name, team)
	return AgentReply{Status: "stored", Cloud: a.c.agentCloud(m)}
}

// cloudCall makes one call to DigitalOcean's API for the program that asks, with the token an
// unlocked key keeps. The token stays here: the program gets the answer and nothing else.
func (a *KeyAgent) cloudCall(key string, call *wire.CloudCall, ac *agentConn, mayAsk bool) AgentReply {
	fail := func(format string, args ...any) AgentReply { return AgentReply{Error: fmt.Sprintf(format, args...)} }
	if !wire.ValidName(key) {
		return fail("%v", badKeyName(key))
	}
	if err := validDOCall(call); err != nil {
		return fail("%v", err)
	}
	cm := a.c.cloudMeta(key)
	if cm == nil || cm.Cloud != wire.CloudDigitalOcean {
		return fail("key %s keeps no DigitalOcean API token on this Mac. Add one: secondkey digitalocean add %s", key, key)
	}
	minting.Lock()
	h, no := a.cloudUnlock(key, cm, ac.chain(), mayAsk)
	if no != nil {
		minting.Unlock()
		return *no
	}
	// The token is opened once for an unlock and kept beside the password that opens it, which
	// the agent holds for as long anyway. It is forgotten with the unlock.
	if h.apiToken == nil {
		box, err := os.ReadFile(a.c.keyPath(key, "sealed"))
		boxBlob, err2 := os.ReadFile(a.c.keyPath(key, "box"))
		boxPub, err3 := os.ReadFile(a.c.keyPath(key, "boxpub"))
		if err = errors.Join(err, err2, err3); err != nil {
			a.mu.Unlock()
			minting.Unlock()
			return fail("key %s: what it keeps cannot be read: %v", key, err)
		}
		plain, err := openSealed(boxBlob, h.secret, boxPub, wire.CloudSecretInfo(key), box)
		if err != nil || doTokenID(string(plain)) != cm.KeyID {
			clear(plain)
			a.mu.Unlock()
			minting.Unlock()
			if err != nil {
				return fail("key %s: the API token kept under it does not open: %v", key, err)
			}
			return fail("key %s: what is kept under it is not the API token this Mac wrote down", key)
		}
		h.apiToken = plain
	}
	token, grant := string(h.apiToken), h.grant
	tell := h.toldAt == 0 || contNow()-h.toldAt >= doToldEvery
	if tell {
		h.toldAt = contNow()
	}
	if h.calls == nil {
		h.calls, h.endCalls = context.WithCancel(context.Background())
	}
	unlocked := h.calls
	a.mu.Unlock()
	minting.Unlock()
	ctx, cancel := context.WithTimeout(unlocked, 100*time.Second)
	defer cancel()
	ans, err := doCall(ctx, token, call)
	// A lock ends the use at once: a call on its way is cut off, and an answer that came in
	// the same moment is not handed out. What DigitalOcean did with the call by then is done.
	if unlocked.Err() != nil {
		a.logf("key %s was locked during a call to DigitalOcean; nothing was handed out", key)
		return fail("key %s was locked while DigitalOcean was being called. Nothing is handed out. DigitalOcean may have done what the call asked: look there before asking again", key)
	}
	if err != nil {
		a.logf("key %s: a call to DigitalOcean was not made: %v", key, err)
		return fail("%v", err)
	}
	if tell {
		a.logf("key %s (grant %s) is in use for DigitalOcean team %s", key, grant, cm.Account)
		a.toldCloud(key, grant, cm.Cloud, cm.Account)
	}
	return AgentReply{Answer: ans}
}
