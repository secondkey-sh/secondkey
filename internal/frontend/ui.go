package frontend

import (
	"cmp"
	"context"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"rsc.io/qr"

	"github.com/secondkey-sh/secondkey/internal/signerd"
	"github.com/secondkey-sh/secondkey/internal/wire"
)

// The web pages. This process renders them and carries messages; it decides nothing. Reading
// needs a session the signer issued after verifying a passkey, and every change needs a passkey
// signature that the signer verifies. The cookie below is that session token and nothing more.

//go:embed templates/*.html assets/*
var files embed.FS

const cookieName = "sk_session"

type ui struct {
	socket string
	cfg    *settings
	pages  map[string]*template.Template
}

func newUI(socket string, cfg *settings) *ui {
	u := &ui{socket: socket, cfg: cfg, pages: map[string]*template.Template{}}
	funcs := template.FuncMap{
		"join":       strings.Join,
		"plural":     plural,
		"shorter":    shorter,
		"upto":       upto,
		"openUsual":  openUsual,
		"longUnlock": longUnlock,
		"human":      humanText,
		"code":       wire.KeyCode,
		"rfc":        func(t time.Time) string { return t.UTC().Format(time.RFC3339) },
		"utc":        func(t time.Time) string { return t.UTC().Format("2006-01-02 15:04 UTC") },
		"lines":      func(s string) int { return strings.Count(s, "\n") + 1 },
		"statusOf":   statusLabel,
		"refusedWhy": refusedWhy,
		// Who a key logs in as, where that differs by server. The pages show what the passkey
		// signs: these only read the signed text, they add nothing to it.
		"perServer":  func(user string) bool { u, err := wire.ParseKeyUsers(user); return err == nil && u.PerServer() },
		"usersOn":    usersOn,
		"usersWords": usersWords,
		"opens":      opens,
		"mixed":      mixed,
		// A key for git hosts, from its users: git and nobody else. gitText reads an
		// approval's signed users, gitKey a key's.
		// A key for a cloud account, from its users and the names of its servers (wire/cloud.go):
		// cloudText reads an approval's signed text, cloudKey a key's, cloudRow a row of Servers.
		"cloudText": wire.CloudOfText,
		"cloudKey":  wire.CloudOfKey,
		"cloudRow":  cloudRow,
		"cloudWord": wire.CloudWord,
		// A key that signs files, from its user and the names of its servers (wire/signing.go):
		// signText reads an approval's signed text, signKey a key's, signRow a row of Servers.
		"signText":       wire.SignOfText,
		"signKey":        wire.SignOfKey,
		"signRow":        signRow,
		"namespaces":     namespaces,
		"hostNamespaces": func(hosts []wire.HostAddr) string { return namespaces(strings.Split(hostNames(hosts), ", ")) },
		"accounts":       accounts,
		"list":           func(s ...string) []string { return s },
		"hostAccounts":   func(hosts []wire.HostAddr) string { return accounts(strings.Split(hostNames(hosts), ", ")) },
		"gitText":        wire.GitKeyUsers,
		"gitKey":         func(users []string) bool { return wire.GitUsers(users) },
		"hostNames":      hostNames,
		"gitRow": func(as []wire.UIHostAs) bool {
			return len(as) > 0 && !slices.ContainsFunc(as, func(a wire.UIHostAs) bool { return a.User != wire.GitUser })
		},
		// The keys in one state, and the rest: a key waiting to be confirmed is shown with the
		// requests, at the top.
		"keysWith":   func(status string, keys []wire.UIKey) []wire.UIKey { return keysBy(keys, status, true) },
		"keysNot":    func(status string, keys []wire.UIKey) []wire.UIKey { return keysBy(keys, status, false) },
		"inUseFirst": inUseFirst,
		"agentsOf":   agentsOf,
		"cards":      cards,
		"checkOf":    checkOf,
		"storyBrief": storyBrief,
		"onlyFor":    onlyFor,
		// A new build gets new asset addresses, so a phone never runs an older page script
		// against newer pages.
		"asset": func(name string) string { return "/assets/" + name + "?v=" + assetVersion },
	}
	for _, name := range []string{"signin", "enrol", "home", "hosts", "passkeys", "notifications", "passkey_add", "activity"} {
		u.pages[name] = template.Must(template.New("layout.html").Funcs(funcs).
			ParseFS(files, "templates/layout.html", "templates/"+name+".html"))
	}
	return u
}

// usersOn is the users a key logs in as on one server, for a key whose users differ by server;
// empty for any other.
func usersOn(user, host string) string {
	u, err := wire.ParseKeyUsers(user)
	if err != nil || !u.PerServer() {
		return ""
	}
	return strings.Join(u.For(host), ", ")
}

// usersWords is a key's users for a person: "root" or "root on web1; ubuntu on proxy".
func usersWords(user string) string {
	u, err := wire.ParseKeyUsers(user)
	if err != nil {
		return user
	}
	return u.Words()
}

// opens says what a key opens: "3 servers as root", or each server with its users where they
// differ.
func opens(hosts []wire.HostAddr, users []string) string {
	if cloud := wire.CloudOfKey(users, hosts); cloud != "" {
		return wire.CloudWord(cloud) + " " + accounts(strings.Split(hostNames(hosts), ", "))
	}
	if wire.SignOfKey(users, hosts) {
		return "signing files as " + namespaces(strings.Split(hostNames(hosts), ", "))
	}
	if wire.GitUsers(users) && !mixed(hosts) {
		return hostNames(hosts) + ", for git"
	}
	if mixed(hosts) {
		return wire.OpensText(hosts, users)
	}
	return plural(len(hosts), "server") + " as " + strings.Join(users, ", ")
}

// inUseFirst puts the keys in the order a person looks for them: unlocked now, then being
// unlocked, then the ones unlocked most recently, then the rest by name, and last the keys
// that were never made.
func inUseFirst(keys []wire.UIKey) []wire.UIKey {
	rank := func(k *wire.UIKey) int {
		switch {
		case k.Unlocked:
			return 0
		case k.Waiting:
			return 1
		case k.Status == "missing":
			return 3
		}
		return 2
	}
	out := slices.Clone(keys)
	slices.SortStableFunc(out, func(a, b wire.UIKey) int {
		if ra, rb := rank(&a), rank(&b); ra != rb {
			return ra - rb
		}
		if !a.LastUnlocked.Equal(b.LastUnlocked) {
			return b.LastUnlocked.Compare(a.LastUnlocked)
		}
		return strings.Compare(a.Name, b.Name)
	})
	return out
}

// storyBrief is what a line of Activity says without being opened: who it was for, which
// servers, how long, and who decided.
func storyBrief(s wire.Story) string {
	who := s.Agent
	if s.Key != "" && !s.Opened {
		switch {
		case s.Scope == "any":
			who = "any program on " + s.Agent
		case s.Program != "":
			who = s.Program + " on " + s.Agent
		}
	}
	parts := []string{who}
	switch n := len(s.Hosts); {
	case n == 0:
	case len(s.Limited) > 0:
		names, noun := strings.Join(s.Limited, ", "), "server"
		switch {
		case wire.SignOfText(s.User, s.Hosts):
			names, noun = namespaces(s.Limited), "name"
		case wire.CloudOfText(s.User, s.Hosts) != "":
			names, noun = accounts(s.Limited), "account"
			switch wire.CloudOfText(s.User, s.Hosts) {
			case wire.CloudAzure:
				noun = "tenant"
			case wire.CloudDigitalOcean:
				noun = "team"
			}
		}
		if len(s.Limited) > 3 {
			names = strconv.Itoa(len(s.Limited))
		}
		parts = append(parts, names+" of "+plural(n, noun))
	case n <= 3:
		parts = append(parts, strings.Join(s.Hosts, ", "))
	default:
		parts = append(parts, plural(n, "server"))
	}
	if d := cmp.Or(s.Granted, s.Requested); d != "" {
		parts = append(parts, humanText(d))
	}
	switch {
	case s.Approver == "" || s.Opened:
	case s.Status == "denied":
		parts = append(parts, "denied by "+s.Approver)
	default:
		parts = append(parts, "approved by "+s.Approver)
	}
	return strings.Join(parts, " · ")
}

// onlyFor says what an unlock was approved for when the approver chose fewer servers than
// were asked: "Approved for web1 only, of 2 servers asked". Empty when it was for all of them.
func onlyFor(s wire.Story) string {
	if len(s.Limited) == 0 {
		return ""
	}
	switch {
	case wire.SignOfText(s.User, s.Hosts):
		return fmt.Sprintf("Approved to sign as %s only, of %s asked", namespaces(s.Limited), plural(len(s.Hosts), "name"))
	case wire.CloudOfText(s.User, s.Hosts) == wire.CloudDigitalOcean:
		return fmt.Sprintf("Approved for DigitalOcean team %s only, of %s asked", accounts(s.Limited), plural(len(s.Hosts), "team"))
	case wire.CloudOfText(s.User, s.Hosts) == wire.CloudAzure:
		return fmt.Sprintf("Approved for Azure tenant %s only, of %s asked", accounts(s.Limited), plural(len(s.Hosts), "tenant"))
	case wire.CloudOfText(s.User, s.Hosts) != "":
		return fmt.Sprintf("Approved for AWS account %s only, of %s asked", accounts(s.Limited), plural(len(s.Hosts), "account"))
	}
	return fmt.Sprintf("Approved for %s only, of %s asked", strings.Join(s.Limited, ", "), plural(len(s.Hosts), "server"))
}

// agentState is one agent machine and whether it answers, said once at the top of the page.
type agentState struct {
	Agent  string
	Online bool
	Seen   time.Time
}

// agentsOf is the agent machines the keys are on, by name.
func agentsOf(keys []wire.UIKey) []agentState {
	var out []agentState
	for _, k := range keys {
		i := slices.IndexFunc(out, func(a agentState) bool { return a.Agent == k.Agent })
		if i < 0 {
			out = append(out, agentState{Agent: k.Agent, Online: k.Online, Seen: k.Seen})
			continue
		}
		// The signer says the same of every key of an agent; if it ever did not, the newest word counts.
		if k.Seen.After(out[i].Seen) {
			out[i].Online, out[i].Seen = k.Online, k.Seen
		}
	}
	slices.SortFunc(out, func(a, b agentState) int { return strings.Compare(a.Agent, b.Agent) })
	return out
}

// keyCard is a key as its card shows it. Many: the keys are on more than one agent machine,
// so each card says which.
type keyCard struct {
	wire.UIKey
	Many bool
}

func cards(all, show []wire.UIKey) []keyCard {
	many := len(agentsOf(all)) > 1
	out := make([]keyCard, len(show))
	for i, k := range show {
		out[i] = keyCard{UIKey: k, Many: many}
	}
	return out
}

// checkOf is what the last check said about a key and a user on a server: installed, refused,
// unreachable, or "" when it was not checked.
func checkOf(checks []wire.UIHostCheck, key, user string) string {
	for _, c := range checks {
		if c.Key == key && c.User == user {
			return c.State
		}
	}
	return ""
}

func keysBy(keys []wire.UIKey, status string, with bool) []wire.UIKey {
	var out []wire.UIKey
	for _, k := range keys {
		if (k.Status == status) == with {
			out = append(out, k)
		}
	}
	return out
}

// mixed says whether a key's users differ by server.
// hostNames is the servers' names, for a sentence.
func hostNames(hosts []wire.HostAddr) string {
	names := make([]string, len(hosts))
	for i, h := range hosts {
		names[i] = h.Name
	}
	return strings.Join(names, ", ")
}

// accounts is the account numbers, or the tenants' ids, of a cloud key's servers, for a person.
func accounts(servers []string) string {
	out := make([]string, 0, len(servers))
	for _, s := range servers {
		if a := wire.CloudAccount(s); a != "" {
			out = append(out, a)
		}
	}
	return strings.Join(out, ", ")
}

// cloudRow says which cloud a row of the Servers page is an account at, or "": its name is an
// account's, and every key that opens it does so as that cloud's user.
func cloudRow(name string, as []wire.UIHostAs) string {
	cloud := wire.CloudAWS
	switch {
	case wire.AzureTenant(name) != "":
		cloud = wire.CloudAzure
	case wire.DigitalOceanTeam(name) != "":
		cloud = wire.CloudDigitalOcean
	case wire.AWSAccount(name) == "":
		return ""
	}
	if len(as) == 0 || slices.ContainsFunc(as, func(a wire.UIHostAs) bool { return a.User != wire.CloudUser(cloud) }) {
		return ""
	}
	return cloud
}

// namespaces is what a signing key's servers stand for, for a person.
func namespaces(servers []string) string {
	return strings.Join(wire.SignNamespaces(servers), ", ")
}

// signRow says whether a row of the Servers page is what a key signs files as: its name is
// one, and every key that has it does so as the user that signs.
func signRow(name string, as []wire.UIHostAs) bool {
	return wire.SignNamespace(name) != "" && len(as) > 0 &&
		!slices.ContainsFunc(as, func(a wire.UIHostAs) bool { return a.User != wire.SignUser })
}

func mixed(hosts []wire.HostAddr) bool {
	return slices.ContainsFunc(hosts, func(h wire.HostAddr) bool { return len(h.Users) > 0 })
}

// refusedWhy turns the local agent's reason for not unlocking into a sentence. The agent sends
// one of a few fixed codes, so no text from the agent machine reaches the page here.
func refusedWhy(code string) string {
	switch code {
	case wire.RefusedNoList:
		return "The Mac has no list of passkeys it accepts yet. At the Mac, run: sudo secondkey trust add"
	case wire.RefusedNoProof:
		return "The Mac was sent no passkey signature to check."
	case wire.RefusedUnknown:
		return "The approval was signed by a passkey the Mac does not accept. If it is yours, run at the Mac: sudo secondkey trust add. If not, somebody else approved this."
	case wire.RefusedSignature:
		return "The passkey signature the Mac was sent did not check. Unless the approval site moved to a new address, treat this as a sign that the approval service was tampered with."
	case wire.RefusedOther:
		return "The signature was for a different request, key or machine than the one the Mac asked about. Treat this as a sign that the approval service was tampered with."
	case wire.RefusedMore:
		return "The approval was for longer, or for more servers, than the Mac asked for."
	case wire.RefusedStale:
		return "The unlock was started from the phone too long ago, or the Mac's clock is wrong."
	case wire.RefusedRecipient:
		return "The password was locked to a one-time key that is not the Mac's current one. Unlock again."
	case wire.RefusedMemory:
		return "The Mac could not keep the password out of its swap file."
	case wire.RefusedPassword:
		return "The two halves did not make the key's password."
	}
	return "The Mac gave a reason this version does not know."
}

// assetVersion changes whenever the script or the stylesheet does.
var assetVersion = func() string {
	h := sha256.New()
	for _, name := range []string{"assets/app.js", "assets/box.js", "assets/style.css", "assets/sw.js"} {
		b, _ := files.ReadFile(name)
		h.Write(b)
	}
	return hex.EncodeToString(h.Sum(nil))[:12]
}()

func plural(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	return fmt.Sprintf("%d %ss", n, word)
}

// The durations offered as buttons. A phone shows about four in a row.
var steps = []time.Duration{15 * time.Minute, 30 * time.Minute, time.Hour, 2 * time.Hour, 4 * time.Hour, 8 * time.Hour}

type option struct {
	Value    string
	Label    string
	Selected bool
}

// short writes a duration the way a button can hold it: "15 min", "2 h", "1 h 30 min", and
// whole days from two on: "7 days".
func short(d time.Duration) string {
	d = d.Round(time.Second)
	if day := 24 * time.Hour; d >= 2*day && d%day == 0 {
		return fmt.Sprintf("%d days", d/day)
	}
	h, m, s := int(d/time.Hour), int(d%time.Hour/time.Minute), int(d%time.Minute/time.Second)
	switch {
	case s != 0:
		return d.String()
	case h > 0 && m > 0:
		return fmt.Sprintf("%d h %d min", h, m)
	case h > 0:
		return fmt.Sprintf("%d h", h)
	}
	return fmt.Sprintf("%d min", m)
}

func humanText(s string) string {
	d, err := time.ParseDuration(s)
	if err != nil {
		return s
	}
	return short(d)
}

// shorter lists the durations an approver may grant for a request: what was asked, or less.
func shorter(requested string) []option {
	max, err := time.ParseDuration(requested)
	if err != nil {
		return nil
	}
	// The same times Touch ID on a Mac offers (wire.ShorterTimes).
	var out []option
	for i, d := range wire.ShorterTimes(max) {
		out = append(out, option{Value: d.String(), Label: short(d), Selected: i == 0})
	}
	return out
}

// upto lists the durations an approver may open access for under a limit: four at most, the
// limit and the key's usual time among them. The usual time is picked first; with none, an hour
// when the limit allows it.
// openUsual is the time the pages' own unlock starts at: the key's usual time, or for a key
// that stays unlocked until it is locked, a day. Such an unlock is for any program, so the
// longest time is there to pick and never picked already.
func openUsual(untilLocked bool, usualTTL string) string {
	if untilLocked {
		return wire.AnyProgramLongest.String()
	}
	return usualTTL
}

// longUnlock says whether an unlock is one that stays until it is locked: longer than any
// unlock that ends by its time. One of the same key asked or picked shorter does not read so.
func longUnlock(since, ends time.Time) bool {
	return ends.Sub(since) > wire.AnyProgramLongest
}

func upto(maxTTL string, usualTTL ...string) []option {
	max, err := time.ParseDuration(maxTTL)
	if err != nil {
		return nil
	}
	var usual time.Duration
	if len(usualTTL) > 0 && usualTTL[0] != "" {
		if usual, err = time.ParseDuration(usualTTL[0]); err != nil || usual <= 0 || usual > max {
			usual = 0
		}
	}
	keep := []time.Duration{max}
	if usual > 0 && usual != max {
		keep = append(keep, usual)
	}
	for i := len(steps) - 1; i >= 0 && len(keep) < 4; i-- {
		if steps[i] < max && steps[i] != usual {
			keep = append(keep, steps[i])
		}
	}
	slices.Sort(keep)
	want := usual
	if want == 0 {
		want = time.Hour
	}
	out := make([]option, len(keep))
	pick := len(out) - 1
	for i, d := range keep {
		out[i] = option{Value: d.String(), Label: short(d)}
		if d == want {
			pick = i
		}
	}
	out[pick].Selected = true
	return out
}

func statusLabel(s string) string {
	switch s {
	case "pending":
		return "Waiting for approval"
	case "live":
		return "Live"
	case "ended":
		return "Ended on time"
	case "released":
		return "Given back by the agent"
	case "revoked":
		return "Revoked"
	case "denied":
		return "Denied"
	case "expired":
		return "Not answered"
	case "cancelled":
		return "Cancelled"
	case "refused":
		return "Refused by policy"
	}
	return s
}

func (u *ui) routes(mux *http.ServeMux) {
	assets, _ := fs.Sub(files, "assets")
	serveAssets := http.StripPrefix("/assets/", http.FileServerFS(assets))
	mux.HandleFunc("GET /assets/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("ETag", `"`+assetVersion+`"`)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		serveAssets.ServeHTTP(w, r)
	})
	mux.HandleFunc("GET /manifest.webmanifest", func(w http.ResponseWriter, r *http.Request) {
		b, _ := files.ReadFile("assets/manifest.webmanifest")
		w.Header().Set("Content-Type", "application/manifest+json")
		w.Header().Set("Cache-Control", "no-cache")
		_, _ = w.Write(b)
	})
	// The service worker must be served from the top of the site to show notifications for
	// all of it. It is a fixed file of this build.
	mux.HandleFunc("GET /sw.js", func(w http.ResponseWriter, r *http.Request) {
		b, _ := files.ReadFile("assets/sw.js")
		w.Header().Set("Content-Type", "text/javascript")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; connect-src 'self'; img-src 'self'")
		_, _ = w.Write(b)
	})
	mux.HandleFunc("GET /signin", func(w http.ResponseWriter, r *http.Request) {
		u.render(w, "signin", map[string]any{"Title": "Sign in", "Next": safeNext(r.URL.Query().Get("next"))})
	})
	mux.HandleFunc("GET /enrol/{token}", func(w http.ResponseWriter, r *http.Request) {
		u.render(w, "enrol", map[string]any{"Title": "Register a passkey", "Token": r.PathValue("token")})
	})
	mux.HandleFunc("GET /{$}", u.page("home", "Home"))
	mux.HandleFunc("GET /hosts", u.page("hosts", "Servers"))
	mux.HandleFunc("GET /passkeys", u.page("passkeys", "Passkeys"))
	mux.HandleFunc("GET /notifications", u.page("notifications", "Notifications"))
	mux.HandleFunc("GET /passkeys/add/{token}", u.passkeyAdd)
	mux.HandleFunc("GET /activity", u.page("activity", "Activity"))
	// The first page replaced these two; links in old notifications still land.
	for _, old := range []string{"/inbox", "/grants"} {
		mux.HandleFunc("GET "+old, func(w http.ResponseWriter, r *http.Request) {
			to := "/"
			if r.URL.RawQuery != "" {
				to += "?" + r.URL.RawQuery
			}
			http.Redirect(w, r, to, http.StatusSeeOther)
		})
	}
	mux.HandleFunc("GET /ui/state", u.state)

	mux.HandleFunc("POST /ui/signin/begin", u.relay("signin.begin", false))
	mux.HandleFunc("POST /ui/signin/finish", u.signinFinish)
	mux.HandleFunc("POST /ui/signout", u.signout)
	mux.HandleFunc("POST /ui/act/begin", u.relay("act.begin", true))
	mux.HandleFunc("POST /ui/act/finish", u.relay("act.finish", true))
	mux.HandleFunc("POST /ui/hosts/check", u.relay("hosts.check", true))
	mux.HandleFunc("POST /ui/enrol/begin", u.relay("enrol.begin", false))
	mux.HandleFunc("POST /ui/enrol/finish", u.relay("enrol.finish", false))
	// A test notification to one of the signed-in person's own devices. The signer checks the
	// session and the device and allows it; then it is sent, and the answer says how it went.
	mux.HandleFunc("POST /ui/push/test", func(w http.ResponseWriter, r *http.Request) {
		in, ok := body(w, r)
		if !ok {
			return
		}
		in.Token = token(r)
		var t wire.NotifyTest
		status, msg := u.call(r.Context(), "push.test", in, &t)
		if status >= 400 {
			writeJSON(w, status, wire.ErrorBody{Error: msg})
			return
		}
		writeJSON(w, 200, runTest(u.cfg, t))
	})
	// A phone says it showed a push notification. The code it sends was readable only by the
	// phone; it proves nothing else and changes nothing but whether ntfy is sent as well.
	mux.HandleFunc("POST /ui/push/ack", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Ack string `json:"ack"`
		}
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 256)).Decode(&in) != nil || len(in.Ack) > 64 || !u.cfg.ack(in.Ack) {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
}

// safeNext keeps a post-sign-in redirect on this site.
// A tab or a newline is dropped by a browser when it reads an address, so "/\t/evil.example" is
// "//evil.example" to it: nothing below a space is let through, nor a backslash, which a browser
// reads as a slash.
func safeNext(next string) string {
	if !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") {
		return "/"
	}
	for _, c := range next {
		if c < 0x20 || c == 0x7f || c == '\\' {
			return "/"
		}
	}
	return next
}

func headers(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; manifest-src 'self'; worker-src 'self'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cache-Control", "no-store")
}

func (u *ui) render(w http.ResponseWriter, page string, data map[string]any) {
	headers(w)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	data["Page"] = page
	if err := u.pages[page].Execute(w, data); err != nil {
		fmt.Fprintf(w, "\n<!-- template error -->")
	}
}

// call asks the signer for something on behalf of the browser.
func (u *ui) call(ctx context.Context, op string, in *wire.UIRequest, out any) (int, string) {
	payload, _ := json.Marshal(in)
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	resp, err := signerd.Call(ctx, u.socket, &wire.RPCRequest{Op: "ui", Args: map[string]string{"op": op}, Payload: payload})
	if err != nil {
		return 503, "The approval service is not responding. Try again in a moment."
	}
	if resp.Status >= 400 {
		var eb wire.ErrorBody
		_ = json.Unmarshal(resp.Body, &eb)
		return resp.Status, eb.Error
	}
	if out != nil {
		if err := json.Unmarshal(resp.Body, out); err != nil {
			return 502, "The approval service gave an answer that could not be read."
		}
	}
	return resp.Status, ""
}

func token(r *http.Request) string {
	if c, err := r.Cookie(cookieName); err == nil {
		return c.Value
	}
	return ""
}

// page renders one of the signed-in pages from what the signer returns for it.
func (u *ui) page(name, title string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		in := &wire.UIRequest{Token: token(r)}
		data := map[string]any{"Title": title, "SignedIn": true}
		var status int
		var msg string
		switch name {
		case "home":
			var v wire.UIHome
			status, msg = u.call(r.Context(), "home", in, &v)
			data["V"], data["Approver"], data["Pending"], data["State"] = v, v.Approver, len(v.Pending), v.State
			data["Focus"] = r.URL.Query().Get("r")
		case "hosts":
			var v wire.UIHosts
			status, msg = u.call(r.Context(), "hosts", in, &v)
			data["V"], data["Approver"], data["Pending"], data["State"] = v, v.Approver, v.Pending, v.State
			data["Summary"] = hostSummary(v.Hosts)
		case "passkeys", "notifications":
			// Notifications is a page of its own, drawn from what the signer says of the passkeys.
			var v wire.UIPasskeys
			status, msg = u.call(r.Context(), "passkeys", in, &v)
			data["V"], data["Approver"], data["Pending"] = v, v.Approver, v.Pending
		case "activity":
			q := r.URL.Query()
			in.Agent, in.Host, in.Status, in.Key = q.Get("agent"), q.Get("host"), q.Get("status"), q.Get("key")
			var v wire.UIActivity
			status, msg = u.call(r.Context(), "activity", in, &v)
			data["V"], data["Approver"], data["Pending"] = v, v.Approver, v.Pending
			data["Filter"] = map[string]string{"Agent": in.Agent, "Host": in.Host, "Status": in.Status, "Key": in.Key}
			data["Statuses"] = []string{"pending", "live", "ended", "released", "revoked", "denied", "expired", "cancelled", "refused"}
		}
		switch {
		case status == 401:
			http.Redirect(w, r, "/signin?next="+url.QueryEscape(r.URL.RequestURI()), http.StatusSeeOther)
		case status >= 400:
			headers(w)
			http.Error(w, msg, status)
		default:
			u.render(w, name, data)
		}
	}
}

// hostSummary counts the servers by what the last check found.
func hostSummary(hosts []wire.UIHost) map[string]int {
	out := map[string]int{"total": len(hosts), "installed": 0, "refused": 0, "unreachable": 0, "unchecked": 0}
	for _, h := range hosts {
		if cloudRow(h.Name, h.As) != "" || signRow(h.Name, h.As) {
			out["total"]-- // an account at a cloud, or what a key signs as, is not a server, and is never checked
			continue
		}
		state := "unchecked"
		for _, c := range h.Checks {
			switch {
			case c.State != "installed":
				state = c.State
			case state == "unchecked":
				state = "installed"
			}
		}
		out[state]++
	}
	return out
}

// passkeyAdd shows the one-time link for a new passkey, as a button for this device and as a
// QR code for another. The link was made by the signer after a passkey signature.
func (u *ui) passkeyAdd(w http.ResponseWriter, r *http.Request) {
	var s wire.UISession
	if status, _ := u.call(r.Context(), "session", &wire.UIRequest{Token: token(r)}, &s); status >= 400 {
		http.Redirect(w, r, "/signin?next=/passkeys", http.StatusSeeOther)
		return
	}
	path := "/enrol/" + url.PathEscape(r.PathValue("token"))
	link := strings.TrimRight(u.cfg.get(r.Context()).PublicURL, "/") + path
	u.render(w, "passkey_add", map[string]any{
		"Title": "Add a passkey", "SignedIn": true, "Approver": s.Approver,
		"Link": link, "Path": path, "QR": qrSVG(link),
	})
}

// qrSVG draws a QR code as an inline SVG, dark on white whatever the page's colours.
func qrSVG(text string) template.HTML {
	code, err := qr.Encode(text, qr.M)
	if err != nil {
		return ""
	}
	const quiet = 3
	n := code.Size + 2*quiet
	var b strings.Builder
	fmt.Fprintf(&b, `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" shape-rendering="crispEdges" role="img" aria-label="QR code for the link"><rect width="%d" height="%d" fill="#fff"/><path fill="#000" d="`, n, n, n, n)
	for y := 0; y < code.Size; y++ {
		for x := 0; x < code.Size; x++ {
			if code.Black(x, y) {
				fmt.Fprintf(&b, "M%d %dh1v1h-1z", x+quiet, y+quiet)
			}
		}
	}
	b.WriteString(`"/></svg>`)
	return template.HTML(b.String())
}

func (u *ui) state(w http.ResponseWriter, r *http.Request) {
	var v map[string]string
	status, msg := u.call(r.Context(), "state", &wire.UIRequest{Token: token(r), Page: r.URL.Query().Get("page")}, &v)
	headers(w)
	if status >= 400 {
		writeJSON(w, status, wire.ErrorBody{Error: msg})
		return
	}
	writeJSON(w, 200, v)
}

// body reads a JSON request body. Requiring the JSON content type keeps plain cross-site forms
// out; the session cookie is SameSite=Strict as well.
func body(w http.ResponseWriter, r *http.Request) (*wire.UIRequest, bool) {
	headers(w)
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		writeJSON(w, 415, wire.ErrorBody{Error: "send JSON"})
		return nil, false
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
	if err != nil {
		writeJSON(w, 413, wire.ErrorBody{Error: "request body too large"})
		return nil, false
	}
	var in wire.UIRequest
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &in); err != nil {
			writeJSON(w, 400, wire.ErrorBody{Error: "bad JSON"})
			return nil, false
		}
	}
	return &in, true
}

// relay passes one browser call to the signer and returns its answer unchanged.
func (u *ui) relay(op string, withSession bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		in, ok := body(w, r)
		if !ok {
			return
		}
		in.Token = ""
		if withSession {
			in.Token = token(r)
		}
		var out json.RawMessage
		status, msg := u.call(r.Context(), op, in, &out)
		if status >= 400 {
			writeJSON(w, status, wire.ErrorBody{Error: msg})
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write(out)
	}
}

// secure says whether the session cookie must only travel over HTTPS. The page may be served
// over plain HTTP behind a proxy that terminates TLS (tailscale serve, for example), so the
// public URL decides, not this connection.
func (u *ui) secure(r *http.Request) bool {
	return r.TLS != nil || strings.HasPrefix(u.cfg.get(r.Context()).PublicURL, "https://")
}

func (u *ui) signinFinish(w http.ResponseWriter, r *http.Request) {
	in, ok := body(w, r)
	if !ok {
		return
	}
	in.Token = ""
	var s wire.UISession
	status, msg := u.call(r.Context(), "signin.finish", in, &s)
	if status >= 400 {
		writeJSON(w, status, wire.ErrorBody{Error: msg})
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name: cookieName, Value: s.Token, Path: "/", HttpOnly: true, Secure: u.secure(r),
		SameSite: http.SameSiteStrictMode, Expires: s.Expires,
	})
	writeJSON(w, 200, map[string]string{"approver": s.Approver})
}

func (u *ui) signout(w http.ResponseWriter, r *http.Request) {
	headers(w)
	u.call(r.Context(), "signout", &wire.UIRequest{Token: token(r)}, nil)
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: "", Path: "/", HttpOnly: true, Secure: u.secure(r), SameSite: http.SameSiteStrictMode, MaxAge: -1})
	writeJSON(w, 200, struct{}{})
}
