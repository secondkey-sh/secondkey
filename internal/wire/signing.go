package wire

import (
	"bytes"
	"encoding/binary"
	"regexp"
	"slices"
)

// Signing keys: a key that logs in nowhere, and signs files.
//
// A key whose one user is sign, and whose servers are all named sign-<namespace>, signs files
// the way `ssh-keygen -Y sign -n <namespace>` does, and nothing else. Nothing else marks it, as
// nothing else marks a key for git hosts (githost.go) or for an AWS account (cloud.go): the
// users and the servers are part of what a passkey signs for an unlock, so the pages say "sign
// files as secondkey-release" from the signed text alone, and the local agent signs a file only
// under an approval that names the namespace the file is signed for.
//
// The namespace is OpenSSH's: it is inside what the chip signs, so a signature made for one
// namespace does not check for another, and none of them checks as an SSH login.
//
// What this cannot do: say which file. While such a key is unlocked, the program it is
// unlocked for can sign any file in the namespace, and a signature, once made, is good for as
// long as its key is trusted; locking the key takes none back.

// SignUser is the one user of a key that signs files.
const SignUser = "sign"

// GitNamespace is the namespace git has a commit or a tag signed in (gpg.format = ssh). A key
// that signs in it is the one kind of signing key the local agent asks about by itself when
// it is used locked, as it does for a key for git hosts.
const GitNamespace = "git"

// SignAddress is what a namespace has for an address in the policy file, which wants one for
// every server. Nothing connects to it.
const (
	SignAddress = "ssh-keygen"
	SignPort    = 22
)

var (
	signServerRE    = regexp.MustCompile(`^sign-([A-Za-z0-9][A-Za-z0-9._-]{0,58})$`)
	signNamespaceRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,58}$`)
)

// ValidSignNamespace says whether s is a namespace a key can be for: a name, short enough to
// be a server's name with sign- before it.
func ValidSignNamespace(s string) bool { return signNamespaceRE.MatchString(s) }

// SignServer is the name a namespace has among a key's servers.
func SignServer(namespace string) string { return "sign-" + namespace }

// SignNamespace is the namespace a server name stands for; "" for any other server.
func SignNamespace(server string) string {
	if m := signServerRE.FindStringSubmatch(server); m != nil {
		return m[1]
	}
	return ""
}

// SignOf says whether a key signs files, from its users and the names of its servers. A key
// with a user named sign on an ordinary server stays an ordinary key.
func SignOf(users, servers []string) bool {
	if len(users) != 1 || users[0] != SignUser || len(servers) == 0 {
		return false
	}
	return !slices.ContainsFunc(servers, func(s string) bool { return SignNamespace(s) == "" })
}

// SignOfKey is SignOf for a key as the broker describes it. A server that names users of its
// own is a server to log in to.
func SignOfKey(users []string, hosts []HostAddr) bool {
	names := make([]string, 0, len(hosts))
	for _, h := range hosts {
		if len(h.Users) > 0 {
			return false
		}
		names = append(names, h.Name)
	}
	return SignOf(users, names)
}

// SignOfText is SignOf for an approval: its signed users, and the servers it names.
func SignOfText(users string, servers []string) bool {
	return SignOf([]string{users}, servers)
}

// SignNamespaces is the namespaces behind server names, in their order; those of no namespace
// are left out.
func SignNamespaces(servers []string) []string {
	var out []string
	for _, s := range servers {
		if ns := SignNamespace(s); ns != "" {
			out = append(out, ns)
		}
	}
	return out
}

// sigMagic starts what OpenSSH has a key sign for a file (PROTOCOL.sshsig). It is there so
// that such a signature can never be taken for one over an SSH login, or the other way round.
var sigMagic = []byte("SSHSIG")

// FileSignature reads what a key is asked to sign as OpenSSH's signature over a file: the
// magic, the namespace, an empty reserved field, the name of a hash and the file's hash of
// that length, and nothing after. It gives the namespace; ok is false for anything else.
func FileSignature(data []byte) (namespace string, ok bool) {
	rest, found := bytes.CutPrefix(data, sigMagic)
	if !found {
		return "", false
	}
	var ns, reserved, alg, sum []byte
	for _, f := range []*[]byte{&ns, &reserved, &alg, &sum} {
		if len(rest) < 4 {
			return "", false
		}
		n := binary.BigEndian.Uint32(rest)
		if uint64(n) > uint64(len(rest)-4) {
			return "", false
		}
		*f, rest = rest[4:4+n], rest[4+n:]
	}
	want := map[string]int{"sha256": 32, "sha512": 64}[string(alg)]
	if len(rest) != 0 || len(reserved) != 0 || want == 0 || len(sum) != want || !ValidSignNamespace(string(ns)) {
		return "", false
	}
	return string(ns), true
}
