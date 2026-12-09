package client

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/secondkey-sh/secondkey/internal/sealbox"
	"github.com/secondkey-sh/secondkey/internal/wire"
)

// AWS publishes requests with their right signatures (the Signature Version 4 test suite).
// These are two of them.
func TestARequestIsSignedTheWayAWSDocumentsIt(t *testing.T) {
	key := &awsKey{ID: "AKIDEXAMPLE", Secret: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"}
	at := time.Date(2015, 8, 30, 12, 36, 0, 0, time.UTC)

	get, _ := http.NewRequest("GET", "https://example.amazonaws.com/", nil)
	awsSign(get, nil, key, "us-east-1", "service", at)
	want := "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, SignedHeaders=host;x-amz-date, Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"
	if got := get.Header.Get("Authorization"); got != want {
		t.Errorf("get-vanilla:\n got %s\nwant %s", got, want)
	}

	body := []byte("Param1=value1")
	post, _ := http.NewRequest("POST", "https://example.amazonaws.com/", bytes.NewReader(body))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	awsSign(post, body, key, "us-east-1", "service", at)
	want = "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, SignedHeaders=content-type;host;x-amz-date, Signature=ff11897932ad3f4e8b18135d722051e5ac45fc38421b1da7b9d196a0fe09473a"
	if got := post.Header.Get("Authorization"); got != want {
		t.Errorf("post-x-www-form-urlencoded:\n got %s\nwant %s", got, want)
	}
}

func TestCredentialsAreAskedForToTheUnlocksEndAndNeverForLessThanAWSMakes(t *testing.T) {
	for _, c := range []struct {
		left time.Duration
		role bool
		want time.Duration
	}{
		{40 * time.Minute, false, 40 * time.Minute},
		{3 * time.Minute, false, 15 * time.Minute},
		{48 * time.Hour, false, 36 * time.Hour},
		{2 * time.Hour, true, time.Hour},
		{20*time.Minute + 700*time.Millisecond, true, 20 * time.Minute},
	} {
		if got := awsSessionFor(c.left, c.role); got != c.want {
			t.Errorf("with %s left (role %v): asked for %s, want %s", c.left, c.role, got, c.want)
		}
	}
}

func TestOnlyAnAddressOnThisMachineStandsInForAWS(t *testing.T) {
	t.Setenv(stsTestEnv, "https://sts.example.com/")
	if _, _, err := stsEndpoint("eu-central-1"); err == nil {
		t.Error("a signed request would have gone to another machine")
	}
	t.Setenv(stsTestEnv, "")
	address, host, err := stsEndpoint("eu-central-1")
	if err != nil || address != "https://sts.eu-central-1.amazonaws.com/" || host != "sts.eu-central-1.amazonaws.com" {
		t.Errorf("%q %q %v", address, host, err)
	}
	for _, region := range []string{"", "eu-central-1.evil.example", "eu-central-1/x", "EU-CENTRAL-1", "cn-north-1.amazonaws.com.cn"} {
		if _, _, err := stsEndpoint(region); err == nil {
			t.Errorf("region %q was taken", region)
		}
	}
}

// fakeSTS answers as AWS's Security Token Service does, for one access key in one account. It
// checks each request's signature the way AWS would.
type fakeSTS struct {
	mu      sync.Mutex
	key     awsKey
	account string
	calls   []url.Values
	refuse  string // an error code to answer with
}

func (s *fakeSTS) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	form, _ := url.ParseQuery(string(body))
	s.mu.Lock()
	s.calls = append(s.calls, form)
	refuse := s.refuse
	s.mu.Unlock()
	fail := func(code, msg string) {
		w.WriteHeader(403)
		fmt.Fprintf(w, "<ErrorResponse><Error><Type>Sender</Type><Code>%s</Code><Message>%s</Message></Error></ErrorResponse>", code, msg)
	}
	if refuse != "" {
		fail(refuse, "no")
		return
	}
	// Sign the same request again with the key AWS has on file, and compare.
	region := strings.Split(r.Host, ".")[1]
	again, _ := http.NewRequest(r.Method, "https://"+r.Host+"/", nil)
	again.Header.Set("Content-Type", r.Header.Get("Content-Type"))
	at, err := time.Parse("20060102T150405Z", r.Header.Get("X-Amz-Date"))
	if err != nil {
		fail("IncompleteSignature", "no date")
		return
	}
	awsSign(again, body, &s.key, region, "sts", at)
	if again.Header.Get("Authorization") != r.Header.Get("Authorization") {
		fail("SignatureDoesNotMatch", "the signature does not match")
		return
	}
	creds := func(secs string) string {
		n := 3600
		fmt.Sscan(secs, &n)
		return "<Credentials><AccessKeyId>ASIAEXAMPLESESSION00</AccessKeyId><SecretAccessKey>session-secret</SecretAccessKey>" +
			"<SessionToken>session-token</SessionToken><Expiration>" + time.Now().Add(time.Duration(n)*time.Second).UTC().Format(time.RFC3339) + "</Expiration></Credentials>"
	}
	switch form.Get("Action") {
	case "GetCallerIdentity":
		fmt.Fprintf(w, "<GetCallerIdentityResponse><GetCallerIdentityResult><Arn>arn:aws:iam::%s:user/ivan</Arn><UserId>AIDAEXAMPLE</UserId><Account>%s</Account></GetCallerIdentityResult></GetCallerIdentityResponse>", s.account, s.account)
	case "GetSessionToken":
		fmt.Fprintf(w, "<GetSessionTokenResponse><GetSessionTokenResult>%s</GetSessionTokenResult></GetSessionTokenResponse>", creds(form.Get("DurationSeconds")))
	case "AssumeRole":
		fmt.Fprintf(w, "<AssumeRoleResponse><AssumeRoleResult>%s</AssumeRoleResult></AssumeRoleResponse>", creds(form.Get("DurationSeconds")))
	default:
		fail("InvalidAction", "what")
	}
}

func (s *fakeSTS) asked(action string) []url.Values {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []url.Values
	for _, c := range s.calls {
		if c.Get("Action") == action {
			out = append(out, c)
		}
	}
	return out
}

const testAccount = "111122223333"

// cloudAgent is testAgent with its key declared for an AWS account, a box key that is not in a
// chip, and a stand-in for AWS.
func cloudAgent(t *testing.T) (*KeyAgent, *fakeBroker, *fakeSTS) {
	t.Helper()
	a, b, _ := testAgent(t)
	sts := &fakeSTS{key: awsKey{ID: "AKIAEXAMPLEEXAMPLE00", Secret: "the/secret+access/key"}, account: testAccount}
	srv := httptest.NewServer(sts)
	t.Cleanup(srv.Close)
	t.Setenv(stsTestEnv, srv.URL)
	b.mu.Lock()
	b.keys = wire.KeyList{Keys: []wire.KeyView{{Name: "fleet", Agent: "mac", Users: []string{wire.AWSUser},
		Hosts: []wire.HostAddr{{Name: wire.AWSServer(testAccount), Address: wire.AWSAddress, Port: wire.AWSPort}}}}}
	b.mu.Unlock()
	box, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(a.c.keyPath("fleet", "boxpub"), box.PublicKey().Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(a.c.keyPath("fleet", "box"), []byte("wrapped box"), 0o600); err != nil {
		t.Fatal(err)
	}
	old := openSealed
	t.Cleanup(func() { openSealed = old })
	// What the chip does with the password: agree, and nothing else.
	openSealed = func(_, secret, boxPub []byte, info string, sealed []byte) ([]byte, error) {
		if string(secret) != "password" {
			return nil, fmt.Errorf("wrong unlock secret")
		}
		eph, err := sealbox.P256Ephemeral(sealed)
		if err != nil {
			return nil, err
		}
		peer, _ := ecdh.P256().NewPublicKey(eph)
		shared, err := box.ECDH(peer)
		if err != nil {
			return nil, err
		}
		return sealbox.OpenP256Shared(shared, boxPub, info, sealed)
	}
	return a, b, sts
}

func addAccessKey(t *testing.T, a *KeyAgent, sts *fakeSTS, role string) {
	t.Helper()
	rep := a.cloudAdd(&AgentRequest{Key: "fleet", AccessKey: sts.key.ID, Secret: []byte(sts.key.Secret), Region: "eu-central-1", Role: role})
	if rep.Error != "" {
		t.Fatal(rep.Error)
	}
}

// awsUnlock is an unlock as accept makes it from an approval for the AWS account.
func awsUnlock(grant string, d time.Duration) *heldKey {
	return &heldKey{name: "fleet", grant: grant, secret: []byte("password"), until: contNow() + d,
		users: &wire.KeyUsers{All: []string{wire.AWSUser}}, servers: []string{wire.AWSServer(testAccount)}, cloud: wire.CloudAWS}
}

func TestAnAccessKeyIsStoredEncryptedAndOnlyForTheAccountItsKeyIsDeclaredFor(t *testing.T) {
	a, _, sts := cloudAgent(t)
	sts.account = "999900001111"
	rep := a.cloudAdd(&AgentRequest{Key: "fleet", AccessKey: sts.key.ID, Secret: []byte(sts.key.Secret), Region: "eu-central-1"})
	if !strings.Contains(rep.Error, "999900001111") || !strings.Contains(rep.Error, testAccount) {
		t.Fatalf("an access key for another account: %q", rep.Error)
	}
	if _, err := os.Stat(a.c.keyPath("fleet", "sealed")); err == nil {
		t.Fatal("it was stored all the same")
	}
	sts.account = testAccount
	rep = a.cloudAdd(&AgentRequest{Key: "fleet", AccessKey: sts.key.ID, Secret: []byte("not-the-secret"), Region: "eu-central-1"})
	if !strings.Contains(rep.Error, "secret does not belong") {
		t.Fatalf("a wrong secret: %q", rep.Error)
	}
	rep = a.cloudAdd(&AgentRequest{Key: "fleet", AccessKey: sts.key.ID, Secret: []byte(sts.key.Secret), Region: "eu-central-1", Role: "arn:aws:iam::999900001111:role/admin"})
	if !strings.Contains(rep.Error, "the role is in account 999900001111") {
		t.Fatalf("a role in another account: %q", rep.Error)
	}
	addAccessKey(t, a, sts, "")
	files, _ := filepath.Glob(filepath.Join(a.c.Home, "keys", "*"))
	for _, f := range files {
		if b, _ := os.ReadFile(f); bytes.Contains(b, []byte(sts.key.Secret)) {
			t.Errorf("%s holds the secret in the clear", filepath.Base(f))
		}
	}
	cm := a.c.cloudMeta("fleet")
	if cm == nil || cm.Account != testAccount || cm.Identity != "arn:aws:iam::"+testAccount+":user/ivan" || cm.KeyID != sts.key.ID || cm.Region != "eu-central-1" {
		t.Fatalf("this Mac's record: %+v", cm)
	}
	// A key for servers keeps nothing.
	if err := os.WriteFile(a.c.keyPath("fleet", "json"), []byte(`{"name":"fleet","users":["root"],"hosts":[{"name":"web1","address":"10.0.0.1","port":22}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	a.c.http = &http.Client{Transport: failing{}} // the broker cannot be asked, so the file stands
	rep = a.cloudAdd(&AgentRequest{Key: "fleet", AccessKey: sts.key.ID, Secret: []byte(sts.key.Secret), Region: "eu-central-1"})
	if !strings.Contains(rep.Error, "not declared for an AWS account") {
		t.Fatalf("a key for servers: %q", rep.Error)
	}
}

type failing struct{}

func (failing) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, fmt.Errorf("no broker in this test")
}

// The app asks before there is a key: which account the plan for the policy must name.
func TestAskedWhoAnAccessKeyIsTheAgentSaysWhatAWSSaysAndStoresNothing(t *testing.T) {
	a, _, sts := cloudAgent(t)
	rep := a.cloudWho(&AgentRequest{AccessKey: sts.key.ID, Secret: []byte(sts.key.Secret), Region: "eu-central-1"})
	if rep.Error != "" || rep.Cloud == nil || rep.Cloud.Account != testAccount || rep.Cloud.Identity == "" || rep.Cloud.Stored {
		t.Fatalf("who: %+v", rep)
	}
	if b, _ := json.Marshal(rep); strings.Contains(string(b), sts.key.Secret) {
		t.Error("the answer carries the secret")
	}
	if files, _ := filepath.Glob(filepath.Join(a.c.Home, "keys", "*.sealed")); len(files) != 0 {
		t.Errorf("something was stored: %v", files)
	}
	rep = a.cloudWho(&AgentRequest{AccessKey: sts.key.ID, Secret: []byte("not-the-secret"), Region: "eu-central-1"})
	if !strings.Contains(rep.Error, "secret does not belong") {
		t.Errorf("a wrong secret: %q", rep.Error)
	}
	rep = a.cloudWho(&AgentRequest{AccessKey: "ASIAEXAMPLEEXAMPLE00", Secret: []byte(sts.key.Secret)})
	if !strings.Contains(rep.Error, "temporary") {
		t.Errorf("a temporary access key: %q", rep.Error)
	}
	rep = a.cloudWho(&AgentRequest{AccessKey: sts.key.ID, Secret: []byte(sts.key.Secret), Region: "evil.example/"})
	if !strings.Contains(rep.Error, "not an AWS region") {
		t.Errorf("a region that is not one: %q", rep.Error)
	}
}

func TestCredentialsComeOnlyFromAWSAndEndWithTheUnlock(t *testing.T) {
	a, b, sts := cloudAgent(t)
	addAccessKey(t, a, sts, "")
	ac := &agentConn{a: a}
	if rep := a.cloudCreds("fleet", ac, false); !strings.Contains(rep.Error, "is locked") {
		t.Fatalf("a locked key: %+v", rep)
	}
	a.held["aaaaaaaaaaaa"] = awsUnlock("aaaaaaaaaaaa", 40*time.Minute)
	rep := a.cloudCreds("fleet", ac, false)
	if rep.Error != "" {
		t.Fatal(rep.Error)
	}
	c := rep.Credentials
	if c == nil || c.AccessKeyID != "ASIAEXAMPLESESSION00" || c.SecretAccessKey != "session-secret" || c.SessionToken != "session-token" {
		t.Fatalf("handed out: %+v", c)
	}
	if strings.Contains(fmt.Sprint(rep), sts.key.Secret) {
		t.Fatal("the lasting access key was handed out")
	}
	asked := sts.asked("GetSessionToken")
	if len(asked) != 1 {
		t.Fatalf("AWS was asked %d times", len(asked))
	}
	var secs int
	fmt.Sscan(asked[0].Get("DurationSeconds"), &secs)
	if secs < 39*60 || secs > 40*60 {
		t.Errorf("asked for %d seconds for an unlock with 40 minutes left", secs)
	}
	var told wire.KeySigned
	if err := json.Unmarshal(b.waitFor(t, "POST /v1/keys/fleet/signed"), &told); err != nil || told.Grant != "aaaaaaaaaaaa" || told.Host != wire.AWSServer(testAccount) || told.User != wire.AWSUser {
		t.Errorf("the broker was told %+v %v", told, err)
	}
	// The same program asks again: the same credentials, and AWS is not asked.
	if again := a.cloudCreds("fleet", ac, false); again.Credentials == nil || *again.Credentials != *c {
		t.Errorf("asked again: %+v", again)
	}
	if n := len(sts.asked("GetSessionToken")); n != 1 {
		t.Errorf("AWS was asked %d times for one unlock", n)
	}
	// Locked: what was made for the unlock is forgotten with it.
	a.mu.Lock()
	h := a.held["aaaaaaaaaaaa"]
	a.forgetLocked(h, "the test locks it")
	a.mu.Unlock()
	if h.session != nil {
		t.Error("the credentials outlived the unlock in the agent")
	}
	if rep := a.cloudCreds("fleet", ac, false); rep.Credentials != nil || !strings.Contains(rep.Error, "is locked") {
		t.Fatalf("after the lock: %+v", rep)
	}
}

func TestARoleIsAssumedWhenTheKeyWasAddedWithOne(t *testing.T) {
	a, _, sts := cloudAgent(t)
	role := "arn:aws:iam::" + testAccount + ":role/deploy"
	addAccessKey(t, a, sts, role)
	a.held["aaaaaaaaaaaa"] = awsUnlock("aaaaaaaaaaaa", 3*time.Hour)
	if rep := a.cloudCreds("fleet", &agentConn{a: a}, false); rep.Error != "" || rep.Credentials == nil {
		t.Fatalf("%+v", rep)
	}
	asked := sts.asked("AssumeRole")
	if len(asked) != 1 || asked[0].Get("RoleArn") != role || asked[0].Get("RoleSessionName") != "secondkey-fleet" || asked[0].Get("DurationSeconds") != "3600" {
		t.Fatalf("AWS was asked %v", asked)
	}
}

// The approval's signed text decides: what the approver was shown as servers to log in to
// gives no AWS credentials, and what was shown as an AWS account signs no login.
func TestCredentialsNeedAnApprovalThatNamesTheAccount(t *testing.T) {
	a, _, sts := cloudAgent(t)
	addAccessKey(t, a, sts, "")
	ac := &agentConn{a: a}
	for what, h := range map[string]*heldKey{
		"an approval for logging in to servers": {users: &wire.KeyUsers{All: []string{"root"}}, servers: []string{"web1"}},
		"an approval for another account":       {users: &wire.KeyUsers{All: []string{wire.AWSUser}}, servers: []string{"aws-999900001111"}, cloud: wire.CloudAWS},
		"an approval narrowed to another account": {users: &wire.KeyUsers{All: []string{wire.AWSUser}},
			servers: []string{wire.AWSServer(testAccount), "aws-999900001111"}, only: map[string]bool{"aws-999900001111": true}, cloud: wire.CloudAWS},
	} {
		h.name, h.grant, h.secret, h.until = "fleet", "aaaaaaaaaaaa", []byte("password"), contNow()+time.Hour
		a.held = map[string]*heldKey{h.grant: h}
		if rep := a.cloudCreds("fleet", ac, false); rep.Credentials != nil || !strings.Contains(rep.Error, "is unlocked, but") {
			t.Errorf("%s: %+v", what, rep)
		}
	}
	if n := len(sts.asked("GetSessionToken")); n != 0 {
		t.Errorf("AWS was asked %d times", n)
	}
	if why := ac.refusal(awsUnlock("aaaaaaaaaaaa", time.Hour), login("aws")); !strings.Contains(why, "signs no login") {
		t.Errorf("an unlock shown as an AWS account would sign a login: %q", why)
	}
}

func TestAProgramOutsideTheUnlocksProgramGetsNoCredentials(t *testing.T) {
	fakeProcs(t, append(t3, proc{pid: 990, ppid: 800, uid: me, start: 99}, proc{pid: 995, ppid: 1, uid: me, start: 98})...)
	a, _, sts := cloudAgent(t)
	addAccessKey(t, a, sts, "")
	h := awsUnlock("aaaaaaaaaaaa", time.Hour)
	h.who = &anchor{pid: 700, start: 7, scope: ScopeSession, label: "claude (process 700)"}
	a.held[h.grant] = h
	if rep := a.cloudCreds("fleet", &agentConn{a: a, peer: 995, peerStart: 98}, false); rep.Credentials != nil || !strings.Contains(rep.Error, "only for another program") {
		t.Fatalf("a program outside the session: %+v", rep)
	}
	if rep := a.cloudCreds("fleet", &agentConn{a: a, peer: 990, peerStart: 99}, false); rep.Error != "" || rep.Credentials == nil {
		t.Fatalf("a program inside the session: %+v", rep)
	}
}

func TestAnAnswerFromAWSWithoutUsableCredentialsIsRefused(t *testing.T) {
	a, _, sts := cloudAgent(t)
	addAccessKey(t, a, sts, "")
	a.held["aaaaaaaaaaaa"] = awsUnlock("aaaaaaaaaaaa", time.Hour)
	sts.mu.Lock()
	sts.refuse = "InvalidClientTokenId"
	sts.mu.Unlock()
	rep := a.cloudCreds("fleet", &agentConn{a: a}, false)
	if rep.Credentials != nil || !strings.Contains(rep.Error, "AWS does not know this access key") {
		t.Fatalf("%+v", rep)
	}
}

func TestWhatMarksAKeyForAWS(t *testing.T) {
	for _, c := range []struct {
		users, servers []string
		want           string
	}{
		{[]string{"aws"}, []string{"aws-111122223333"}, wire.CloudAWS},
		{[]string{"aws"}, []string{"aws-111122223333", "aws-999900001111"}, wire.CloudAWS},
		{[]string{"aws"}, []string{"web1"}, ""}, // a server with a user called aws
		{[]string{"aws"}, []string{"aws-111122223333", "web1"}, ""},
		{[]string{"aws", "root"}, []string{"aws-111122223333"}, ""},
		{[]string{"root"}, []string{"aws-111122223333"}, ""},
		{[]string{"aws"}, []string{"aws-1234"}, ""},
		{[]string{"aws"}, nil, ""},
	} {
		if got := wire.CloudOf(c.users, c.servers); got != c.want {
			t.Errorf("users %v, servers %v: %q, want %q", c.users, c.servers, got, c.want)
		}
	}
}
