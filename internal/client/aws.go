package client

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/secondkey-sh/secondkey/internal/wire"
)

// AWS, as the local agent talks to it: three calls to its Security Token Service, signed with an
// access key, in plain HTTPS with no SDK.
//
//   - GetCallerIdentity says which account and user an access key is, when it is added.
//   - GetSessionToken trades the access key for credentials that end by themselves.
//   - AssumeRole does the same for a role, when the key was added with one.
//
// The address is built here, from the region in this Mac's own record of the key. The broker
// has no say in it: a signed request sent to another address could be passed on to AWS by
// whoever received it, within a few minutes, and answered with credentials.

var (
	// awsRegionRE is a region of the ordinary AWS partition. China and GovCloud have other
	// addresses and are not handled.
	awsRegionRE = regexp.MustCompile(`^[a-z]{2}-[a-z]+-[0-9]$`)
	awsKeyIDRE  = regexp.MustCompile(`^[A-Z0-9]{16,128}$`)
	awsRoleRE   = regexp.MustCompile(`^arn:aws:iam::([0-9]{12}):role/[A-Za-z0-9+=,.@_/-]{1,512}$`)
)

// AWSDefaultRegion is where the agent asks when a key was added with no region.
const AWSDefaultRegion = "us-east-1"

// The shortest and longest AWS makes credentials for.
const (
	awsMinSession  = 15 * time.Minute
	awsMaxSession  = 36 * time.Hour // GetSessionToken, for a user's access key
	awsRoleSession = time.Hour      // AssumeRole: every role allows an hour
)

// awsKey is an access key in the clear: in this process only between the chip opening it and
// the call to AWS that uses it.
type awsKey struct {
	ID     string `json:"id"`
	Secret string `json:"secret"`
}

// awsIdentity is who an access key is.
type awsIdentity struct {
	Account string
	Arn     string
}

// stsTestEnv names an address to ask instead of AWS, for the tests. Only an address on this
// machine is taken, so a signed request can go nowhere else by it.
const stsTestEnv = "SECONDKEY_TEST_AWS_STS"

// stsEndpoint is where the Security Token Service of a region is asked, and the host name the
// request is signed for.
func stsEndpoint(region string) (address, host string, err error) {
	if !awsRegionRE.MatchString(region) {
		return "", "", fmt.Errorf("%q is not an AWS region; write it like eu-central-1", region)
	}
	host = "sts." + region + ".amazonaws.com"
	if t := os.Getenv(stsTestEnv); t != "" {
		u, err := url.Parse(t)
		if err != nil || u.Scheme != "http" || (u.Hostname() != "127.0.0.1" && u.Hostname() != "localhost") {
			return "", "", fmt.Errorf("%s is set to %q, which is not an address on this machine", stsTestEnv, t)
		}
		return t, host, nil
	}
	return "https://" + host + "/", host, nil
}

func hmacSHA256(key []byte, data string) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(data))
	return h.Sum(nil)
}

func hexSHA256(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// awsSign signs req with AWS's Signature Version 4, over the headers it has now, the host and
// the body. The path must be plain and the query empty, which is all the agent sends.
func awsSign(req *http.Request, body []byte, key *awsKey, region, service string, now time.Time) {
	stamp := now.UTC().Format("20060102T150405Z")
	day := stamp[:8]
	req.Header.Set("X-Amz-Date", stamp)
	headers := map[string]string{"host": req.Host}
	names := []string{"host"}
	for name, values := range req.Header {
		n := strings.ToLower(name)
		headers[n] = strings.Join(values, ",")
		names = append(names, n)
	}
	sort.Strings(names)
	var canon strings.Builder
	for _, n := range names {
		canon.WriteString(n + ":" + strings.Join(strings.Fields(headers[n]), " ") + "\n")
	}
	signed := strings.Join(names, ";")
	path := req.URL.EscapedPath()
	if path == "" {
		path = "/"
	}
	request := strings.Join([]string{req.Method, path, req.URL.RawQuery, canon.String(), signed, hexSHA256(body)}, "\n")
	scope := day + "/" + region + "/" + service + "/aws4_request"
	toSign := "AWS4-HMAC-SHA256\n" + stamp + "\n" + scope + "\n" + hexSHA256([]byte(request))
	k := hmacSHA256([]byte("AWS4"+key.Secret), day)
	k = hmacSHA256(k, region)
	k = hmacSHA256(k, service)
	k = hmacSHA256(k, "aws4_request")
	req.Header.Set("Authorization", fmt.Sprintf("AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		key.ID, scope, signed, hex.EncodeToString(hmacSHA256(k, toSign))))
}

// stsReply is what the three calls answer, and an error's answer.
type stsReply struct {
	Session  *stsCredentials `xml:"GetSessionTokenResult>Credentials"`
	Role     *stsCredentials `xml:"AssumeRoleResult>Credentials"`
	Identity *struct {
		Arn     string `xml:"Arn"`
		Account string `xml:"Account"`
	} `xml:"GetCallerIdentityResult"`
	Error *struct {
		Code    string `xml:"Code"`
		Message string `xml:"Message"`
	} `xml:"Error"`
}

type stsCredentials struct {
	AccessKeyID     string `xml:"AccessKeyId"`
	SecretAccessKey string `xml:"SecretAccessKey"`
	SessionToken    string `xml:"SessionToken"`
	Expiration      string `xml:"Expiration"`
}

// plainText says whether s can be shown or handed on as it is: printable, on one line.
func plainText(s string, max int) bool {
	return s != "" && len(s) <= max && utf8.ValidString(s) &&
		!strings.ContainsFunc(s, func(r rune) bool { return unicode.IsControl(r) || unicode.IsSpace(r) && r != ' ' })
}

// awsWhy puts AWS's refusal in the person's words, with AWS's own after it.
func awsWhy(code, message string) error {
	said := ""
	if plainText(message, 300) {
		said = " AWS says: " + message
	}
	switch code {
	case "InvalidClientTokenId":
		return errors.New("AWS does not know this access key. It may have been deleted or made inactive." + said)
	case "SignatureDoesNotMatch":
		return errors.New("AWS says the secret does not belong to this access key." + said)
	case "ExpiredToken", "RequestExpired":
		return errors.New("AWS refused the request as too old. Is this Mac's clock right?" + said)
	case "AccessDenied":
		return errors.New("AWS does not allow this access key to do that." + said)
	}
	if !plainText(code, 100) {
		code = "an error"
	}
	return fmt.Errorf("AWS refused the request (%s).%s", code, said)
}

// stsClient never follows a redirect: a signed request goes to the address it was made for.
var stsClient = &http.Client{
	Timeout:       20 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

// stsCall makes one call to the Security Token Service of region, signed with key.
func stsCall(ctx context.Context, key *awsKey, region string, form url.Values) (*stsReply, error) {
	address, host, err := stsEndpoint(region)
	if err != nil {
		return nil, err
	}
	form.Set("Version", "2011-06-15")
	body := []byte(form.Encode())
	req, err := http.NewRequestWithContext(ctx, "POST", address, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Host = host
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
	awsSign(req, body, key, region, "sts", time.Now())
	resp, err := stsClient.Do(req)
	if err != nil {
		var uerr *url.Error
		if errors.As(err, &uerr) {
			err = uerr.Err // without the address, which says nothing a person needs
		}
		return nil, fmt.Errorf("AWS (%s) could not be reached: %v", host, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	if err != nil {
		return nil, fmt.Errorf("AWS (%s) did not finish its answer: %v", host, err)
	}
	var out stsReply
	if err := xml.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("AWS (%s) answered %d with something that is not its usual answer", host, resp.StatusCode)
	}
	if out.Error != nil {
		return nil, awsWhy(out.Error.Code, out.Error.Message)
	}
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("AWS (%s) answered %d", host, resp.StatusCode)
	}
	return &out, nil
}

// awsWhoIs asks AWS which account and user an access key is.
func awsWhoIs(ctx context.Context, key *awsKey, region string) (*awsIdentity, error) {
	out, err := stsCall(ctx, key, region, url.Values{"Action": {"GetCallerIdentity"}})
	if err != nil {
		return nil, err
	}
	if out.Identity == nil || !wire.ValidAWSAccount(out.Identity.Account) || !plainText(out.Identity.Arn, 200) {
		return nil, errors.New("AWS did not say which account the access key is for")
	}
	return &awsIdentity{Account: out.Identity.Account, Arn: out.Identity.Arn}, nil
}

// awsSessionFor is how long to ask AWS for, for an unlock with left to run: to its end, and
// never less than AWS's shortest. So credentials for an unlock with under fifteen minutes left
// outlast it.
func awsSessionFor(left time.Duration, role bool) time.Duration {
	longest := awsMaxSession
	if role {
		longest = awsRoleSession
	}
	return max(awsMinSession, min(left.Truncate(time.Second), longest))
}

// awsSession trades an access key for credentials that end by themselves after about d: the
// user's own, or a role's when role is set. name goes into AWS's own log beside what a role's
// credentials did.
func awsSession(ctx context.Context, key *awsKey, region, role, name string, d time.Duration) (*wire.CloudCredentials, error) {
	form := url.Values{"Action": {"GetSessionToken"}, "DurationSeconds": {strconv.Itoa(int(d / time.Second))}}
	if role != "" {
		if !awsRoleRE.MatchString(role) {
			return nil, fmt.Errorf("%q is not a role's ARN", role)
		}
		form.Set("Action", "AssumeRole")
		form.Set("RoleArn", role)
		form.Set("RoleSessionName", name)
	}
	out, err := stsCall(ctx, key, region, form)
	if err != nil {
		return nil, err
	}
	c := out.Session
	if role != "" {
		c = out.Role
	}
	if c == nil || !awsKeyIDRE.MatchString(c.AccessKeyID) || !plainText(c.SecretAccessKey, 256) || !plainText(c.SessionToken, 8192) {
		return nil, errors.New("AWS answered without credentials")
	}
	ends, err := time.Parse(time.RFC3339, c.Expiration)
	if err != nil || time.Until(ends) <= 0 || time.Until(ends) > awsMaxSession+time.Hour {
		return nil, errors.New("AWS did not say when the credentials end")
	}
	return &wire.CloudCredentials{
		AccessKeyID: c.AccessKeyID, SecretAccessKey: c.SecretAccessKey, SessionToken: c.SessionToken,
		Expiration: ends.UTC().Format(time.RFC3339),
	}, nil
}

// awsSessionName is the name a role's credentials carry in AWS's log: which key they came from.
func awsSessionName(key string) string {
	name := "secondkey-" + key
	if len(name) > 64 {
		name = name[:64]
	}
	return name
}
