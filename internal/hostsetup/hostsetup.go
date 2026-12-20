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
	asEachUser(w, users, func() {
		w("[ -d \"$home\" ] || { echo \"$u: there is no home folder $home. Make it, then run this again\" >&2; exit 1; }")
		w("[ -d \"$home/.ssh\" ] || mkdir \"$home/.ssh\"")
		w("chmod 700 \"$home/.ssh\"")
		w("f=\"$home/.ssh/authorized_keys\"")
		w("touch \"$f\"")
		dropLines(w, comment, key, blob)
		w("printf '%%s\\n' '%s' >> \"$f.new\"", line)
		w("chmod 600 \"$f.new\"")
		w("mv -f \"$f.new\" \"$f\"")
	})
	return b.String(), nil
}

// asEachUser writes the part of a script that does the same work for each user, as that user.
//
// The work is in the user's own home, where the user can put a link to any file of root's at any
// moment, so root must do none of it: no look at the folder beforehand holds until the write.
// Root only starts a shell as the user, with the first of the tools there is, and the rights of
// the user are all that shell has. The account may have no login shell (nologin), so the shell
// is always /bin/sh. With no such tool, or an account that cannot be reached, nothing is done
// for that user and the script fails; root never does it instead.
//
// The work goes to that shell on its standard input, from a quoted here-document, so it is read
// by one shell only and nothing in it needs quoting twice. Only the user's name, which is a plain
// one, and the account's number are put in a command.
func asEachUser(w func(string, ...any), users []string, work func()) {
	w("set -eu")
	w("cd /")
	w("PATH=$PATH:/usr/sbin:/sbin")
	w("as_user() { # USER: runs what is on standard input as USER")
	w("  uid=$(id -u \"$1\") || return 1")
	w("  do=\"exec /bin/sh -s -- $1 $uid\"")
	w("  if [ \"$(id -u)\" = \"$uid\" ]; then /bin/sh -c \"$do\"")
	w("  elif [ \"$(id -u)\" != 0 ]; then echo \"run this as root, or as $1\" >&2; return 1")
	w("  elif command -v runuser >/dev/null 2>&1; then runuser -s /bin/sh -c \"$do\" \"$1\"")
	w("  elif [ \"$(uname -s)\" = Linux ] && command -v su >/dev/null 2>&1; then su -s /bin/sh -c \"$do\" \"$1\"")
	w("  elif command -v sudo >/dev/null 2>&1; then sudo -n -u \"$1\" -- /bin/sh -c \"$do\"")
	w("  # A BSD's su has no option for the shell; with -m it starts the one in SHELL.")
	w("  elif [ \"$(uname -s)\" != Linux ] && command -v su >/dev/null 2>&1; then SHELL=/bin/sh su -m \"$1\" -c \"$do\"")
	w("  else echo \"there is no runuser, su or sudo here to become $1 with. Log in as $1 and run this there\" >&2; return 1")
	w("  fi")
	w("}")
	w("left=")
	w("for u in %s; do", strings.Join(users, " "))
	w("as_user \"$u\" <<'SECONDKEY_EOF' || left=\"$left $u\"")
	w("set -eu")
	w("umask 077")
	w("u=$1")
	w("[ \"$(id -u)\" = \"$2\" ] || { echo \"could not become $u\" >&2; exit 1; }")
	w("home=$(eval echo \"~$u\")")
	work()
	w("SECONDKEY_EOF")
	w("done")
	w("[ -z \"$left\" ] || { echo \"SecondKey: not done for$left\" >&2; exit 1; }")
}

// dropLines writes the awk that copies $f to $f.new without this Mac's line for the key: the one
// whose last word is exactly the mark. Not a pattern, since a dot in a key's name would match
// any character and take another key's line with it. A line from before the mark named the
// machine ends with the key's name alone, which another person's key may share; it goes only
// if it holds this same public key. The values go in the environment because awk -v would read
// backslashes in them; joining "" to the field makes awk compare text, not numbers. No
// "|| true": if awk fails the script stops here, before the file is replaced.
func dropLines(w func(string, ...any), mark, key, blob string) {
	// Left by a run that was cut short, perhaps as another account.
	w("rm -f \"$f.new\"")
	w("SECONDKEY_MARK='%s' SECONDKEY_OLD='%s' SECONDKEY_BLOB='%s' awk '"+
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
	asEachUser(w, users, func() {
		w("f=\"$home/.ssh/authorized_keys\"")
		w("[ ! -d \"$home/.ssh\" ] || [ -x \"$home/.ssh\" ] || { echo \"$u: $u may not look in $home/.ssh\" >&2; exit 1; }")
		w("[ -f \"$f\" ] || exit 0")
		dropLines(w, mark, key, blob)
		w("if cmp -s \"$f\" \"$f.new\"; then rm -f \"$f.new\"; echo \"$u: no line of this key\"; exit 0; fi")
		w("chmod 600 \"$f.new\"")
		w("mv -f \"$f.new\" \"$f\"")
		w("echo \"$u: line removed\"")
	})
	return b.String(), nil
}
