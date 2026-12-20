package client

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"github.com/secondkey-sh/secondkey/internal/wire"
)

// Which programs may use an unlocked key. Every program of an allowed account can reach the
// agent's socket, so without this one approval lets them all sign until the unlock ends. With
// it, the agent remembers one process, the anchor, when the unlock is asked for, and signs only
// for a caller that runs under it (the anchor itself, its children, and theirs). When the
// anchor quits, the key locks.
//
// A process is known by its id and its start time together, so an id the system hands out
// again later does not count. Processes cannot pick their parent, and one whose parent quits is
// taken over by launchd, never by another program; so being under the anchor cannot be faked by
// a program that started elsewhere. Names are another matter: any program can call itself
// "claude". The names go to the approver only to say which program it is.
const (
	// ScopeSession: the program that asked and everything it starts. In a terminal that is the
	// tab's shell; in an app such as T3 Code or Claude, the agent the app started.
	ScopeSession = "session"
	// ScopeProcess: the one process that asked and what it starts, however it was started.
	// `secondkey ssh` from the app's Connect asks for it, and then becomes ssh, so the unlock is
	// for that one connection and ends with it. To the broker and the approver it is a session.
	ScopeProcess = "process"
	// ScopeApp: everything the app that asked has started, until it quits.
	ScopeApp = "app"
	// ScopeAny: every program of an allowed account, as before scopes existed.
	ScopeAny = "any"
)

// proc is one process as the kernel describes it.
type proc struct {
	pid, ppid int
	uid       uint32
	start     int64 // when it started, in the system's own units; with pid, names the process
	name      string
	path      string // its program file; may be empty
}

// readProc reads one process. Tests replace it.
var readProc = osReadProc

// anchor is the process an unlock is for, and what the approver is told about it.
type anchor struct {
	pid   int
	start int64
	scope string
	// label is what the approver was shown, and signed: the program as it was when it asked.
	label string
	// tail: for a session, what follows the program's name and id in the label (" in Terminal").
	// With it the Mac's own displays name the program as it is now: a `secondkey ssh` that has
	// become ssh reads as ssh.
	tail string
	live bool
}

// ancestry is the process and its parents, up to but not including launchd.
func ancestry(pid int) []proc {
	var out []proc
	for len(out) < 64 && pid > 1 {
		p, err := readProc(pid)
		if err != nil {
			break
		}
		out = append(out, p)
		pid = p.ppid
	}
	return out
}

// appOf names the app a program file belongs to: the outermost .app folder around it, when the
// program is an app's own (in Contents/MacOS, also of a helper app inside it). An app's other
// files, such as a command-line tool it ships in Contents/Resources, are not the app.
func appOf(path string) string {
	if !strings.Contains(path, ".app/Contents/MacOS/") {
		return ""
	}
	i := strings.Index(path, ".app/")
	return path[:i+len(".app")]
}

// appAt names the app chain[k] is part of, or "" if it is not part of one. A program file in an
// app is not enough: Homebrew's python3 runs from inside a Python.app, started by a shell like
// any tool. An app is one the system started: the outermost of its processes in the chain is a
// child of launchd, which the chain ends just below.
func appAt(chain []proc, k int) string {
	app := appOf(chain[k].path)
	if app == "" {
		return ""
	}
	j := k
	for j+1 < len(chain) && appOf(chain[j+1].path) == app {
		j++
	}
	if j != len(chain)-1 || chain[j].ppid != 1 {
		return ""
	}
	return app
}

func appName(bundle string) string {
	return strings.TrimSuffix(filepath.Base(bundle), ".app")
}

// progName names a program by its file. A file named after its version says nothing (Claude
// Code runs from .../claude/versions/2.1.330), so such a program is named by the nearest folder
// above it that is neither a version nor called "versions": claude.
func progName(p proc) string {
	if p.path == "" {
		return p.name
	}
	name := filepath.Base(p.path)
	for dir := filepath.Dir(p.path); versionLike(name) || name == "versions"; dir = filepath.Dir(dir) {
		if dir == "/" || dir == "." {
			return filepath.Base(p.path)
		}
		name = filepath.Base(dir)
	}
	return name
}

// versionLike: digits and dots, starting with a digit, such as 2.1.330.
func versionLike(s string) bool {
	if s == "" || s[0] < '0' || s[0] > '9' {
		return false
	}
	for _, r := range s {
		if (r < '0' || r > '9') && r != '.' {
			return false
		}
	}
	return true
}

// findAnchor picks the process an unlock is for, from the asker's ancestry (chain[0] is the
// asker).
//
// For a session it walks up from the asker while the parent runs as the same account and is
// not an app (see appAt). It stops below an app (Terminal, T3 Code, an editor), below another
// account (the root-owned login of a Terminal tab) and below launchd. So in a Terminal tab the anchor is
// the tab's shell, with everything typed there, Claude Code included; in T3 Code it is the
// agent the app started for one thread, with the shells it runs.
//
// For an app it finds the first app above the asker and takes the outermost process of it, so
// that helpers of the same app count as the app.
func findAnchor(chain []proc, scope string) (*anchor, error) {
	if len(chain) == 0 {
		return nil, errors.New("could not tell which program asked for the unlock")
	}
	switch scope {
	case ScopeAny:
		return nil, nil
	case "", ScopeSession, ScopeProcess:
		i := 0
		for scope != ScopeProcess && i+1 < len(chain) && chain[i+1].uid == chain[0].uid && appAt(chain, i+1) == "" {
			i++
		}
		a := chain[i]
		tail := ""
		for k := i + 1; k < len(chain); k++ {
			if app := appAt(chain, k); app != "" {
				tail = " in " + plainName(appName(app))
				break
			}
		}
		return &anchor{pid: a.pid, start: a.start, scope: ScopeSession, label: progLabel(a, tail), tail: tail, live: true}, nil
	case ScopeApp:
		for k := range chain {
			app := appAt(chain, k)
			if app == "" {
				continue
			}
			for k+1 < len(chain) && appOf(chain[k+1].path) == app {
				k++
			}
			return &anchor{pid: chain[k].pid, start: chain[k].start, scope: ScopeApp, label: plainName(appName(app))}, nil
		}
		return nil, errors.New("the unlock was not asked for from inside an app (Terminal, an editor, T3 Code, ...). Ask for --scope session or --scope any")
	}
	return nil, fmt.Errorf("%q is not a scope; use session, process, app or any", scope)
}

// covers says whether a caller, given by its ancestry, may use a key unlocked for a. A nil
// anchor is any program.
func (a *anchor) covers(chain []proc) bool {
	if a == nil {
		return true
	}
	for _, p := range chain {
		if p.pid == a.pid && p.start == a.start {
			return true
		}
	}
	return false
}

// serves says whether an unlock that is held answers a new request: one for the anchor who (nil:
// any program), asked by the program whose ancestry is from, for hosts (none: all the key's). It
// does when every program the request would cover may use it already, for those servers.
func (h *heldKey) serves(who *anchor, from []proc, hosts []string) bool {
	if h.only != nil {
		named := 0
		for _, raw := range hosts {
			for _, s := range strings.Split(raw, ",") {
				s = strings.TrimSpace(s)
				switch {
				case s == "":
				case strings.HasPrefix(s, "label:") || !h.only[s]:
					return false
				default:
					named++
				}
			}
		}
		if named == 0 {
			return false
		}
	}
	switch {
	case h.who == nil:
		return true
	case who == nil:
		return false
	}
	for i, p := range from {
		if p.pid == who.pid && p.start == who.start {
			return h.who.covers(from[i:])
		}
	}
	return false
}

// alive says whether the anchor still runs.
func (a *anchor) alive() bool {
	if a == nil {
		return true
	}
	p, err := readProc(a.pid)
	return err == nil && p.start == a.start
}

// same says whether two anchors are the same process for the same scope.
func (a *anchor) same(b *anchor) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.pid == b.pid && a.start == b.start && a.scope == b.scope
}

// describe is the anchor in words for the person at the keyboard.
func (a *anchor) describe() string {
	switch {
	case a == nil:
		return "any program"
	case a.scope == ScopeApp:
		return "the app " + a.label
	case a.live:
		// The same process may run another program by now.
		if p, err := readProc(a.pid); err == nil && p.start == a.start {
			return progLabel(p, a.tail)
		}
	}
	return a.label
}

// maxName is the longest a program's or an app's name may be in a label, in bytes. Two of them,
// the process id and the words between stay under the 200 bytes a label may have (wire.ValidScope).
const maxName = 80

// progLabel names a program in the signed text, as the approver reads it: its own name, then
// what the agent knows of it. Only the name is ever shortened: it is whatever the program's file
// is called, and a long one must not push the process id and the app off the end.
func progLabel(p proc, tail string) string {
	return fmt.Sprintf("%s (process %d)%s", plainName(progName(p)), p.pid, tail)
}

// plainName makes the name of a program or an app fit for a label. A file can be called
// anything, so what cannot be seen is taken out (the signer refuses a label with it), any run of
// spaces becomes one, and the rest is cut to maxName.
func plainName(s string) string {
	s = strings.Join(strings.Fields(strings.ToValidUTF8(s, "?")), " ")
	s = strings.Map(func(r rune) rune {
		if wire.Hidden(r) {
			return -1
		}
		return r
	}, s)
	if s == "" {
		return "a program with no name"
	}
	if len(s) <= maxName {
		return s
	}
	const more = "…"
	for len(s) > maxName-len(more) {
		_, n := utf8.DecodeLastRuneInString(s)
		s = s[:len(s)-n]
	}
	return s + more
}
