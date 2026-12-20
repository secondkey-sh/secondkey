package signer

import (
	"bytes"
	"encoding/json"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

const module = "github.com/secondkey-sh/secondkey/"

// What the signer is built from, as a closed list. The signer is to be read alone and has no
// network code (rule 1): whatever is added here makes it larger, so it is added on purpose.
var (
	// Our own packages. None of them dials, listens, writes HTML or starts a program.
	signerParts = []string{
		"internal/signer", "internal/audit", "internal/channel", "internal/mailbox", "internal/ownfile",
		"internal/passkey", "internal/policy", "internal/sealbox", "internal/webpush", "internal/wire",
	}
	// Other people's code, and what it is for.
	signerModules = map[string]string{
		"golang.org/x/crypto":          "reads ssh keys and signs certificates",
		"github.com/BurntSushi/toml":   "reads the policy file",
		"github.com/fxamacker/cbor/v2": "reads a passkey's public key",
		"github.com/x448/float16":      "cbor needs it",
	}
	// What our own packages may import from the standard library.
	signerStd = strings.Fields(`bufio bytes context errors fmt io maps math/big os path/filepath regexp
		slices sort strconv strings sync time unicode unicode/utf8
		crypto/aes crypto/cipher crypto/ecdh crypto/ecdsa crypto/ed25519 crypto/elliptic crypto/hkdf
		crypto/hmac crypto/rand crypto/sha256 crypto/subtle crypto/x509
		encoding/base64 encoding/binary encoding/hex encoding/json encoding/pem
		net/netip net/url`)
	// A package that could do more than it is there for, and the only names used from it.
	signerOnly = map[string]map[string][]string{
		// Reads an address. The package could dial.
		"net": {"internal/wire": {"ParseIP"}},
		// Opens a file without following a link, and reads who owns it. The package could do anything.
		"syscall": {"internal/ownfile": {"O_NOFOLLOW", "O_NONBLOCK", "Stat_t"}},
	}
	// Never, in our packages or in what they use. The package net itself is not here: x/crypto/ssh
	// names its types, so it is in the program, and only the rules above keep it unused.
	signerNever = []string{
		"net/http", "net/rpc", "net/smtp", "net/textproto", "net/mail", "crypto/tls", "log/syslog",
		"html", "text/template", "os/exec", "plugin", "C", "runtime/cgo",
	}
	// These open a connection or start a program, from packages that are allowed.
	signerNeverCalls = map[string][]string{
		"os":                      {"StartProcess"},
		"golang.org/x/crypto/ssh": {"Dial", "NewClientConn", "NewClient", "NewServerConn"},
	}
)

type listed struct {
	ImportPath, Dir                           string
	Standard                                  bool
	GoFiles, CgoFiles, IgnoredGoFiles, SFiles []string
	Imports                                   []string
	Module                                    *struct{ Path string }
}

// listDeps is the signer and everything it is built from on that system.
func listDeps(t *testing.T, goos string) []listed {
	t.Helper()
	cmd := exec.Command("go", "list", "-deps", "-json=ImportPath,Dir,Standard,GoFiles,CgoFiles,IgnoredGoFiles,SFiles,Imports,Module", ".")
	cmd.Env = append(os.Environ(), "GOOS="+goos, "CGO_ENABLED=0", "GOFLAGS=")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		// Not skipped: a check that did not run must not read as one that passed.
		t.Fatalf("go list for %s, which this check needs: %v\n%s", goos, err, stderr.String())
	}
	var all []listed
	for dec := json.NewDecoder(bytes.NewReader(out)); ; {
		var p listed
		if err := dec.Decode(&p); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			t.Fatal(err)
		}
		all = append(all, p)
	}
	if len(all) < 50 {
		t.Fatalf("go list for %s named only %d packages", goos, len(all))
	}
	return all
}

func never(path string) bool {
	return slices.ContainsFunc(signerNever, func(n string) bool { return path == n || strings.HasPrefix(path, n+"/") })
}

func TestTheSignerIsBuiltOnlyFromWhatIsOnItsListAndNothingInItOpensAConnection(t *testing.T) {
	built := map[string]bool{} // our files that are part of the signer on some system
	dirs := map[string]string{}
	for _, goos := range []string{"darwin", "linux"} {
		for _, p := range listDeps(t, goos) {
			if never(p.ImportPath) {
				t.Errorf("on %s the signer is built with %s", goos, p.ImportPath)
			}
			if p.Standard {
				continue
			}
			part, ours := strings.CutPrefix(p.ImportPath, module)
			if !ours {
				if p.Module == nil || signerModules[p.Module.Path] == "" {
					t.Errorf("on %s the signer is built with %s, which is not on the list", goos, p.ImportPath)
				}
				continue
			}
			if !slices.Contains(signerParts, part) {
				t.Errorf("on %s the signer is built with our %s, which is not on the list", goos, part)
				continue
			}
			if len(p.CgoFiles)+len(p.SFiles) > 0 {
				t.Errorf("%s has C or assembly files: %v %v", part, p.CgoFiles, p.SFiles)
			}
			dirs[part] = p.Dir
			for _, name := range p.GoFiles {
				built[filepath.Join(p.Dir, name)] = true
			}
		}
	}
	for _, part := range signerParts {
		dir, ok := dirs[part]
		if !ok {
			t.Errorf("%s is on the list and the signer does not use it: take it off", part)
			continue
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			name := e.Name()
			if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
				continue
			}
			path := filepath.Join(dir, name)
			if !built[path] {
				t.Errorf("%s/%s is built neither for a Mac nor for Linux, so no check reads it", part, name)
			}
			src, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			for _, complaint := range readSource(t, part, name, src) {
				t.Error(complaint)
			}
		}
	}
}

// readSource is what in one of our files is not on the signer's list.
func readSource(t *testing.T, part, name string, src []byte) (complaints []string) {
	t.Helper()
	say := func(what string) { complaints = append(complaints, part+"/"+name+" "+what) }
	file, err := parser.ParseFile(token.NewFileSet(), name, src, parser.ParseComments)
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range file.Comments {
		for _, c := range g.List {
			if strings.HasPrefix(c.Text, "//go:linkname") {
				say("reaches into another package with go:linkname")
			}
		}
	}
	names := map[string]string{} // a name in this file -> the package it stands for
	for _, imp := range file.Imports {
		path, _ := strconv.Unquote(imp.Path.Value)
		local := path[strings.LastIndex(path, "/")+1:]
		if imp.Name != nil {
			local = imp.Name.Name
		}
		if local == "." {
			say("imports " + path + " without its name, so what it uses cannot be checked")
		}
		names[local] = path
		ours, isOurs := strings.CutPrefix(path, module)
		_, limited := signerOnly[path][part]
		switch {
		case isOurs && slices.Contains(signerParts, ours), slices.Contains(signerStd, path), limited:
		case !isOurs && strings.Contains(path, "."):
			// Other people's code: go list named its module, which was checked above.
		default:
			say("imports " + path + ", which is not on the list")
		}
	}
	ast.Inspect(file, func(n ast.Node) bool {
		sel, ok := n.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		id, ok := sel.X.(*ast.Ident)
		if !ok {
			return true
		}
		path := names[id.Name]
		if only, limited := signerOnly[path][part]; limited && !slices.Contains(only, sel.Sel.Name) {
			say("uses " + path + "." + sel.Sel.Name + ", which is not on the list")
		}
		if slices.Contains(signerNeverCalls[path], sel.Sel.Name) {
			say("uses " + path + "." + sel.Sel.Name + ", which opens a connection or starts a program")
		}
		return true
	})
	return complaints
}

// The check above is worth something only if it sees what it is for.
func TestTheCheckOfTheSignersSourceSeesWhatItIsFor(t *testing.T) {
	for name, c := range map[string]struct{ part, src string }{
		"dials":                       {"internal/signer", "import \"net\"\nvar _ = net.Dial"},
		"dials where net is allowed":  {"internal/wire", "import \"net\"\nvar _ = net.Dial"},
		"dials under another name":    {"internal/wire", "import n \"net\"\nvar _ = n.Dialer{}"},
		"names nothing":               {"internal/wire", "import . \"net\"\nvar _ = Dial"},
		"listens":                     {"internal/wire", "import \"net\"\nvar _ = net.Listen"},
		"dials over ssh":              {"internal/signer", "import \"golang.org/x/crypto/ssh\"\nvar _ = ssh.Dial"},
		"speaks TLS":                  {"internal/signer", "import \"crypto/tls\"\nvar _ tls.Conn"},
		"writes HTML":                 {"internal/signer", "import \"html/template\"\nvar _ template.HTML"},
		"starts a program":            {"internal/signer", "import \"os/exec\"\nvar _ = exec.Command"},
		"starts a program through os": {"internal/signer", "import \"os\"\nvar _ = os.StartProcess"},
		"opens a socket":              {"internal/ownfile", "import \"syscall\"\nvar _ = syscall.Socket"},
		"is C":                        {"internal/signer", "import \"C\""},
		"uses the front end":          {"internal/signer", "import \"" + module + "internal/frontend\"\nvar _ = frontend.New"},
		"links by name":               {"internal/signer", "import _ \"unsafe\"\n//go:linkname dial net.Dial\nfunc dial()"},
	} {
		if got := readSource(t, c.part, "x.go", []byte("package x\n"+c.src+"\n")); len(got) == 0 {
			t.Errorf("a file that %s passes", name)
		}
	}
	for _, path := range []string{"net/http", "net/http/internal", "html", "html/template", "crypto/tls", "os/exec"} {
		if !never(path) {
			t.Errorf("%s may be in the signer", path)
		}
	}
	for _, path := range []string{"net", "net/url", "net/netip", "crypto/x509"} {
		if never(path) {
			t.Errorf("%s may not be in the signer, and it is there for x/crypto/ssh and for reading addresses", path)
		}
	}
}
