// Package hostsetup prints the script that makes one host trust the CA.
package hostsetup

import (
	"fmt"
	"slices"
	"strings"

	"github.com/secondkey-sh/secondkey/internal/policy"
	"github.com/secondkey-sh/secondkey/internal/wire"
)

// Script returns a POSIX sh script to run as root on the host. Nothing stays running there.
func Script(pol *policy.Policy, caPub, host string) (string, error) {
	if pol.Host(host) == nil {
		return "", fmt.Errorf("unknown host %q", host)
	}
	users := pol.UsersOn(host)
	if len(users) == 0 {
		return "", fmt.Errorf("no rule covers host %q", host)
	}
	var b strings.Builder
	w := func(format string, a ...any) { fmt.Fprintf(&b, format+"\n", a...) }
	w("#!/bin/sh")
	w("# SecondKey host setup for %s. Run as root. Safe to run again.", host)
	w("set -eu")
	w("")
	w("cat > /etc/ssh/secondkey_ca.pub <<'SECONDKEY_EOF'")
	w("%s", strings.TrimSpace(caPub))
	w("SECONDKEY_EOF")
	w("chmod 644 /etc/ssh/secondkey_ca.pub")
	w("")
	w("install -d -m 755 /etc/ssh/secondkey_principals")
	for _, u := range users {
		if slices.Contains(pol.Broker.ReadUsers, u) {
			w("# %s is a read account: no password, no sudo rule, no privileged groups.", u)
			w("id %s >/dev/null 2>&1 || useradd --create-home --shell /bin/sh %s", u, u)
			w("usermod -p '*' %s", u)
		}
		w("printf '%%s\\n' '%s:%s' > /etc/ssh/secondkey_principals/%s", host, u, u)
		w("chmod 644 /etc/ssh/secondkey_principals/%s", u)
	}
	if once := pol.CommandUsersOn(host); len(once) > 0 {
		w("")
		w("# Where this host records that a grant has run its command, so it runs at most once.")
		w("install -d -m 755 %s", policy.OnceDir)
		for _, u := range once {
			w("install -d -o %s -m 700 %s/%s", u, policy.OnceDir, u)
		}
	}
	w("")
	w("install -d -m 755 /etc/ssh/sshd_config.d")
	w("cat > /etc/ssh/sshd_config.d/secondkey.conf <<'SECONDKEY_EOF'")
	w("TrustedUserCAKeys /etc/ssh/secondkey_ca.pub")
	w("AuthorizedPrincipalsFile /etc/ssh/secondkey_principals/%%u")
	w("SECONDKEY_EOF")
	w("grep -Eqi '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config.d/' /etc/ssh/sshd_config || \\")
	w("  echo 'WARNING: /etc/ssh/sshd_config does not include sshd_config.d; add the two lines by hand' >&2")
	w("")
	w("sshd -t")
	w("systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || \\")
	w("  echo 'sshd configuration is valid; reload sshd to apply it' >&2")
	return b.String(), nil
}

// KeyScript returns a POSIX sh script that installs an enclave key's public key on a host: one
// line in authorized_keys for each user the policy names for that host. Nothing in sshd's configuration
// changes, so it also suits hosts that cannot use certificates. comment marks the line, so that
// running the script again after a rotation replaces it.
func KeyScript(pol *policy.Policy, key, line, comment, host string) (string, error) {
	pk := pol.Key(key)
	if pk == nil {
		return "", fmt.Errorf("no key %q in the policy file", key)
	}
	if !slices.Contains(pk.HostNames, host) {
		return "", fmt.Errorf("key %q is not declared for host %q", key, host)
	}
	return UsersKeyScript(pk.UsersOn(host), key, line, comment, host)
}

// plainName reports whether s is a name as the policy file allows them: letters, digits, dot,
// dash and underscore, not starting with a dot or a dash. Anything else has no place in a script.
func plainName(s string) bool {
	if s == "" || s[0] == '.' || s[0] == '-' {
		return false
	}
	return !strings.ContainsFunc(s, func(r rune) bool {
		return !(r == '_' || r == '-' || r == '.' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9')
	})
}

// UsersKeyScript is KeyScript for a key whose users are already known, as on the agent machine.
// There the names come from the broker, so every one is checked here before it goes into a
// script that root will run.
func UsersKeyScript(users []string, key, line, comment, host string) (string, error) {
	if !plainName(key) {
		return "", fmt.Errorf("unexpected key name %q", key)
	}
	if !plainName(host) {
		return "", fmt.Errorf("unexpected host name %q", host)
	}
	for _, u := range users {
		if !plainName(u) {
			return "", fmt.Errorf("unexpected user name %q", u)
		}
	}
	unprintable := func(r rune) bool { return r < ' ' || r == 0x7f }
	if comment == "" || strings.ContainsAny(comment, " '") || strings.ContainsFunc(comment, unprintable) ||
		strings.Contains(line, "'") || strings.ContainsFunc(line, unprintable) {
		return "", fmt.Errorf("unexpected character in the key line")
	}
	// The comment is how the next run finds this line. A line that does not end with it would
	// be added again each time.
	f := strings.Fields(line)
	if len(f) < 3 || f[len(f)-1] != comment {
		return "", fmt.Errorf("the key line does not end with its mark %q", comment)
	}
	blob := f[len(f)-2]
	if strings.ContainsFunc(blob, func(r rune) bool {
		return !(r == '+' || r == '/' || r == '=' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9')
	}) {
		return "", fmt.Errorf("unexpected character in the key")
	}
	var b strings.Builder
	w := func(format string, a ...any) { fmt.Fprintf(&b, format+"\n", a...) }
	w("#!/bin/sh")
	w("# SecondKey enclave key %q for %s. Run as root, or as the one user. Safe to run again.", key, host)
	w("# One line in authorized_keys per user; sshd's configuration is not touched.")
	w("set -eu")
	w("for u in %s; do", strings.Join(users, " "))
	w("  home=$(eval echo \"~$u\")")
	w("  install -d -m 700 -o \"$u\" \"$home/.ssh\"")
	w("  f=\"$home/.ssh/authorized_keys\"")
	w("  touch \"$f\"")
	dropLines(w, comment, key, blob)
	w("  printf '%%s\\n' '%s' >> \"$f.new\"", line)
	w("  chown \"$u\" \"$f.new\"")
	w("  chmod 600 \"$f.new\"")
	w("  mv \"$f.new\" \"$f\"")
	w("done")
	return b.String(), nil
}

// dropLines writes the awk that copies $f to $f.new without this Mac's line for the key: the one
// whose last word is exactly the mark. Not a pattern, since a dot in a key's name would match
// any character and take another key's line with it. A line from before the mark named the
// machine ends with the key's name alone, which another person's key may share; it goes only
// if it holds this same public key. The values go in the environment because awk -v would read
// backslashes in them; joining "" to the field makes awk compare text, not numbers. No
// "|| true": if awk fails the script stops here, before the file is replaced.
func dropLines(w func(string, ...any), mark, key, blob string) {
	w("  SECONDKEY_MARK='%s' SECONDKEY_OLD='%s' SECONDKEY_BLOB='%s' awk '"+
		"{ m = ($NF \"\") } "+
		"m == ENVIRON[\"SECONDKEY_MARK\"] { next } "+
		"m == ENVIRON[\"SECONDKEY_OLD\"] && index(\" \" $0 \" \", \" \" ENVIRON[\"SECONDKEY_BLOB\"] \" \") { next } "+
		"{ print }' \"$f\" > \"$f.new\"", mark, wire.LegacyKeyMark(key), blob)
}

// checkScriptValues refuses anything that is not a plain name, mark or base64 key before it
// goes into a script that root will run on a server.
func checkScriptValues(users []string, key, mark, blob, host string) error {
	if !plainName(key) {
		return fmt.Errorf("unexpected key name %q", key)
	}
	if !plainName(host) {
		return fmt.Errorf("unexpected host name %q", host)
	}
	for _, u := range users {
		if !plainName(u) {
			return fmt.Errorf("unexpected user name %q", u)
		}
	}
	if !strings.HasPrefix(mark, wire.LegacyKeyMark(key)+"@") || !plainName(strings.Replace(mark, "@", ".", 1)) {
		return fmt.Errorf("unexpected mark %q", mark)
	}
	if blob == "" || strings.ContainsFunc(blob, func(r rune) bool {
		return !(r == '+' || r == '/' || r == '=' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9')
	}) {
		return fmt.Errorf("unexpected character in the key")
	}
	return nil
}

// UsersKeyRemoveScript takes this Mac's line for a key out of each user's authorized_keys, and
// nothing else: other keys, and other people's keys of the same name, stay. blob is the key's
// public key in base64, as it stands in the line.
func UsersKeyRemoveScript(users []string, key, mark, blob, host string) (string, error) {
	if err := checkScriptValues(users, key, mark, blob, host); err != nil {
		return "", err
	}
	var b strings.Builder
	w := func(format string, a ...any) { fmt.Fprintf(&b, format+"\n", a...) }
	w("#!/bin/sh")
	w("# SecondKey: take this Mac's line for key %q off %s. Run as root, or as the one user.", key, host)
	w("set -eu")
	w("for u in %s; do", strings.Join(users, " "))
	w("  home=$(eval echo \"~$u\")")
	w("  f=\"$home/.ssh/authorized_keys\"")
	w("  [ -f \"$f\" ] || continue")
	dropLines(w, mark, key, blob)
	w("  if cmp -s \"$f\" \"$f.new\"; then rm -f \"$f.new\"; echo \"$u: no line of this key\"; continue; fi")
	w("  chown \"$u\" \"$f.new\"")
	w("  chmod 600 \"$f.new\"")
	w("  mv \"$f.new\" \"$f\"")
	w("  echo \"$u: line removed\"")
	w("done")
	return b.String(), nil
}
