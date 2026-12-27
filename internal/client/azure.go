package client

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/secondkey-sh/secondkey/internal/wire"
)

// Azure, as the local agent talks to it: a person's sign-in to Microsoft, kept under a key, and
// traded for tokens that end by themselves. Plain HTTPS with no SDK.
//
//   - The sign-in happens in the person's browser, at Microsoft. The agent makes the link, with
//     a secret of its own in it (PKCE), and the command or the app only carries the code that
//     comes back: the code is worth nothing without the agent's secret.
//   - The agent trades the code for the sign-in itself (a refresh token), and Microsoft says
//     whose it is and in which tenant.
//   - Unlocked, the agent trades the sign-in for a token for one resource (Azure's management
//     API, Microsoft Graph, a key vault), which ends by itself after about an hour.
//
// The sign-in is as the Azure CLI, the app every tenant already knows: nothing is registered in
// the tenant, and the person may do through it what they may do with az.
//
// The address is built here. The broker has no say in it, and a redirect is not followed.

// azureClient is the Azure CLI's own id at Microsoft, a public client with no secret.
const azureClient = "04b07795-8ddb-461a-bbee-02f9e1bf7b46"

// AzureDefaultResource is Azure's management API as az names it.
const AzureDefaultResource = "https://management.core.windows.net/"

// azureAnyTenant is where a person signs in when no tenant is named: any work or school account.
const azureAnyTenant = "organizations"

var (
	azureTenantHintRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$`)
	// azureResourceRE is what a token may be asked for: a service's address, an app's id, or an
	// app's own name for itself. It goes into a request to Microsoft, so nothing else passes.
	azureResourceRE = regexp.MustCompile(`^(https://[A-Za-z0-9][A-Za-z0-9.-]{0,252}(:[0-9]{1,5})?(/[A-Za-z0-9._~/-]{0,200})?|api://[A-Za-z0-9._/-]{1,200}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$`)
	azureCodeRE     = regexp.MustCompile(`^[A-Za-z0-9._~!*$-]+$`)
)

// ValidAzureResource says whether s can be asked a token for.
func ValidAzureResource(s string) bool { return len(s) <= 300 && azureResourceRE.MatchString(s) }

// azureSignIn is a sign-in in the clear: in this process between Microsoft giving it and its
// storing, and between the chip opening it and Microsoft answering.
type azureSignIn struct {
	Refresh string `json:"refresh"`
	Subject string `json:"subject"`
}

// azureWho is whose a sign-in is, as Microsoft said.
type azureWho struct {
	Tenant  string
	Subject string // the person's id in the tenant
	Name    string // what they sign in as, for people
}

// azureTokens is Microsoft's answer to a code or a sign-in.
type azureTokens struct {
	Access  string
	Ends    time.Time
	Refresh string
	Who     azureWho
}

// azureTestEnv names an address to ask instead of Microsoft, for the tests. Only an address on
// this machine is taken.
const azureTestEnv = "SECONDKEY_TEST_AZURE_LOGIN"

func azureLogin() (string, error) {
	if t := os.Getenv(azureTestEnv); t != "" {
		u, err := url.Parse(t)
		if err != nil || u.Scheme != "http" || (u.Hostname() != "127.0.0.1" && u.Hostname() != "localhost") {
			return "", fmt.Errorf("%s is set to %q, which is not an address on this machine", azureTestEnv, t)
		}
		return strings.TrimRight(t, "/"), nil
	}
	return "https://" + wire.AzureAddress, nil
}

// azureTenantHint is the tenant a sign-in is asked in: its id, one of its domains, or any.
func azureTenantHint(s string) (string, error) {
	if s == "" {
		return azureAnyTenant, nil
	}
	s = strings.ToLower(s)
	if !azureTenantHintRE.MatchString(s) {
		return "", fmt.Errorf("%q is not a tenant: give its id or one of its domains, like contoso.onmicrosoft.com", s)
	}
	return s, nil
}

// azureScope is what Microsoft is asked for, for a resource: everything the person may do
// there through the Azure CLI, and that the sign-in may be used again.
func azureScope(resource string) string {
	return resource + "/.default offline_access openid profile"
}

// azureRedirect is where Microsoft sends the browser back: the command or the app, listening
// on this Mac.
func azureRedirect(port int) (string, error) {
	if port < 1024 || port > 65535 {
		return "", fmt.Errorf("%d is not a port a program of yours can listen on", port)
	}
	return "http://localhost:" + strconv.Itoa(port), nil
}

func randomURLText(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// azureAuthorizeURL is the link a person opens to sign in. verifier stays in the agent; only
// its hash is in the link.
func azureAuthorizeURL(tenant, redirect, state, verifier string) (string, error) {
	base, err := azureLogin()
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(verifier))
	q := url.Values{
		"client_id":             {azureClient},
		"response_type":         {"code"},
		"response_mode":         {"query"},
		"redirect_uri":          {redirect},
		"scope":                 {azureScope(AzureDefaultResource)},
		"state":                 {state},
		"code_challenge":        {base64.RawURLEncoding.EncodeToString(sum[:])},
		"code_challenge_method": {"S256"},
		"prompt":                {"select_account"},
	}
	return base + "/" + tenant + "/oauth2/v2.0/authorize?" + q.Encode(), nil
}

// azureWhy puts Microsoft's refusal in the person's words, with Microsoft's own after it.
func azureWhy(code, description, key string) error {
	said := ""
	if line, _, _ := strings.Cut(description, "\n"); plainText(strings.TrimSpace(line), 400) {
		said = " Microsoft says: " + strings.TrimSpace(line)
	}
	again := "Sign in again: secondkey azure signin"
	if key != "" {
		again += " " + key
	}
	switch code {
	case "invalid_grant", "interaction_required", "login_required", "consent_required":
		return errors.New("Microsoft no longer takes this sign-in. It may have ended, been taken back, or the tenant's rules ask for a new one. " + again + "." + said)
	case "invalid_client", "unauthorized_client":
		return errors.New("the tenant does not let the Azure CLI sign in this way." + said)
	}
	if !plainText(code, 100) {
		code = "an error"
	}
	return fmt.Errorf("Microsoft refused the request (%s).%s", code, said)
}

// azureHTTP never follows a redirect: a sign-in goes to the address it was made for.
var azureHTTP = &http.Client{
	Timeout:       20 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

// azureClaims reads who a sign-in is from the id token in Microsoft's answer. Its signature is
// not checked: it came from Microsoft itself, on the connection the agent made.
func azureClaims(idToken string) (azureWho, error) {
	var none azureWho
	parts := strings.Split(idToken, ".")
	if len(parts) != 3 {
		return none, errors.New("Microsoft did not say whose the sign-in is")
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
	if err != nil {
		return none, errors.New("Microsoft did not say whose the sign-in is")
	}
	var c struct {
		Tenant   string `json:"tid"`
		Subject  string `json:"oid"`
		Username string `json:"preferred_username"`
		Name     string `json:"name"`
	}
	if json.Unmarshal(raw, &c) != nil || !wire.ValidAzureTenant(c.Tenant) || !wire.ValidAzureTenant(c.Subject) {
		return none, errors.New("Microsoft did not say whose the sign-in is, or in which tenant")
	}
	who := azureWho{Tenant: c.Tenant, Subject: c.Subject, Name: c.Username}
	if !plainText(who.Name, 200) {
		who.Name = c.Name
	}
	if !plainText(who.Name, 200) {
		who.Name = c.Subject
	}
	return who, nil
}

// azureToken makes one call to Microsoft's token address in tenant. key is named in what a
// refusal tells the person to do.
func azureToken(ctx context.Context, tenant, key string, form url.Values) (*azureTokens, error) {
	base, err := azureLogin()
	if err != nil {
		return nil, err
	}
	form.Set("client_id", azureClient)
	req, err := http.NewRequestWithContext(ctx, "POST", base+"/"+tenant+"/oauth2/v2.0/token", strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := azureHTTP.Do(req)
	if err != nil {
		var uerr *url.Error
		if errors.As(err, &uerr) {
			err = uerr.Err // without the address, which says nothing a person needs
		}
		return nil, fmt.Errorf("Microsoft (%s) could not be reached: %v", wire.AzureAddress, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<18))
	if err != nil {
		return nil, fmt.Errorf("Microsoft did not finish its answer: %v", err)
	}
	var out struct {
		Access      string `json:"access_token"`
		Refresh     string `json:"refresh_token"`
		ID          string `json:"id_token"`
		ExpiresIn   int64  `json:"expires_in"`
		Error       string `json:"error"`
		Description string `json:"error_description"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("Microsoft answered %d with something that is not its usual answer", resp.StatusCode)
	}
	if out.Error != "" {
		return nil, azureWhy(out.Error, out.Description, key)
	}
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("Microsoft answered %d", resp.StatusCode)
	}
	if !plainText(out.Access, 1<<15) || strings.Contains(out.Access, " ") || out.ExpiresIn <= 0 || out.ExpiresIn > 48*3600 {
		return nil, errors.New("Microsoft answered without a token")
	}
	if out.Refresh != "" && (!plainText(out.Refresh, 1<<15) || strings.Contains(out.Refresh, " ")) {
		return nil, errors.New("Microsoft answered with a sign-in that is not one line")
	}
	who, err := azureClaims(out.ID)
	if err != nil {
		return nil, err
	}
	return &azureTokens{Access: out.Access, Ends: time.Now().Add(time.Duration(out.ExpiresIn) * time.Second), Refresh: out.Refresh, Who: who}, nil
}

// azureRedeem trades the code a browser came back with for the sign-in. tenant is where the
// person was sent to sign in; Microsoft says which tenant it is.
func azureRedeem(ctx context.Context, tenant, code, redirect, verifier string) (*azureTokens, error) {
	if len(code) < 16 || len(code) > 8192 || !azureCodeRE.MatchString(code) {
		return nil, errors.New("that is not a code from Microsoft's sign-in page")
	}
	out, err := azureToken(ctx, tenant, "", url.Values{
		"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {redirect},
		"code_verifier": {verifier}, "scope": {azureScope(AzureDefaultResource)},
	})
	if err != nil {
		return nil, err
	}
	if out.Refresh == "" {
		return nil, errors.New("Microsoft signed in, but gave nothing to sign in with again. The tenant may not allow it")
	}
	return out, nil
}

// azureRefresh trades a sign-in for a token for resource. Microsoft gives a newer sign-in with
// it, which takes the old one's place.
func azureRefresh(ctx context.Context, tenant, key, refresh, resource string) (*azureTokens, error) {
	if !wire.ValidAzureTenant(tenant) {
		return nil, fmt.Errorf("%q is not a tenant's id", tenant)
	}
	if !ValidAzureResource(resource) {
		return nil, fmt.Errorf("%q is not something Microsoft gives a token for", resource)
	}
	return azureToken(ctx, tenant, key, url.Values{
		"grant_type": {"refresh_token"}, "refresh_token": {refresh}, "scope": {azureScope(resource)},
	})
}
