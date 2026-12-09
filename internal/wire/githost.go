package wire

import (
	"regexp"
	"strconv"
	"strings"

	"golang.org/x/crypto/ssh"
)

// Git hosts: GitHub, GitLab and the like, where ssh is for git and every login is as git.
//
// A key whose one user is git is a key for git hosts. Nothing else marks it: the users are part
// of what a passkey signs for an unlock, so the pages can say "push and pull" instead of "log
// in" from the signed text alone, with no new field the agent would also have to check.
//
// What such a key cannot be narrowed to: which repository, and push or pull. Both travel after
// the login, encrypted between ssh and the git host. The local agent signs only the login.

// GitUser is the one user of a git host.
const GitUser = "git"

// GitUsers says whether users are a git host's: git and nobody else.
func GitUsers(users []string) bool { return len(users) == 1 && users[0] == GitUser }

// GitKeyUsers says the same of a key's users as an approval writes them.
func GitKeyUsers(text string) bool { return text == GitUser }

// GitSite is a git host whose host keys are published, so the local agent need not trust the
// first connection for them.
type GitSite struct {
	Name string // as a person calls it: GitHub
	// Where the person adds an SSH key to their account.
	AddKeyURL string
	// The addresses, as host:port, that show these host keys.
	Addresses []string
	// HostKeys, as "type base64". From the site's own documentation; checked against the keys
	// the servers showed on 2026-11-26.
	HostKeys []string
}

var gitSites = []GitSite{
	{
		Name:      "GitHub",
		AddKeyURL: "https://github.com/settings/ssh/new",
		// https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/githubs-ssh-key-fingerprints
		// and https://api.github.com/meta, "ssh_keys".
		Addresses: []string{"github.com:22", "ssh.github.com:443"},
		HostKeys: []string{
			"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl",
			"ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBEmKSENjQEezOmxkZMy7opKgwFB9nkt5YRrYMjNuG5N87uRgg6CLrbo5wAdT/y6v0mKV0U2w0WZ2YB/++Tpockg=",
			"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQCj7ndNxQowgcQnjshcLrqPEiiphnt+VTTvDP6mHBL9j1aNUkY4Ue1gvwnGLVlOhGeYrnZaMgRK6+PKCUXaDbC7qtbW8gIkhL7aGCsOr/C56SJMy/BCZfxd1nWzAOxSDPgVsmerOBYfNqltV9/hWCqBywINIR+5dIg6JTJ72pcEpEjcYgXkE2YEFXV1JHnsKgbLWNlhScqb2UmyRkQyytRLtL+38TGxkxCflmO+5Z8CSSNY7GidjMIZ7Q4zMjA2n1nGrlTDkzwDCsw+wqFPGQA179cnfGWOWRVruj16z6XyvxvjJwbz0wQZ75XK5tKSb7FNyeIEs4TT4jk+S4dhPeAUC5y+bDYirYgM4GC7uEnztnZyaVWQ7B381AK4Qdrwt51ZqExKbQpTUNn+EjqoTwvqNj4kqx5QUCI0ThS/YkOxJCXmPUWZbhjpCg56i+2aB6CmK2JGhn57K5mj0MNdBXA4/WnwH6XoPWJzK5Nyu2zB3nAZp+S5hpQs+p1vN1/wsjk=",
		},
	},
	{
		Name:      "GitLab",
		AddKeyURL: "https://gitlab.com/-/user_settings/ssh_keys",
		// https://docs.gitlab.com/user/gitlab_com/#ssh-host-keys-fingerprints
		Addresses: []string{"gitlab.com:22", "altssh.gitlab.com:443"},
		HostKeys: []string{
			"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAfuCHKVTjquxvt6CM6tdG4SLp1Btn/nOeHHE5UOzRdf",
			"ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBFSMqzJeV9rUzU4kWitGjeR4PWSa29SPqJ1fVkhtj3Hw9xjLVXVYrU9QlYWrOLXBpQ6KWjbjTDTdDkoohFzgbEY=",
			"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQCsj2bNKTBSpIYDEGk9KxsGh3mySTRgMtXL583qmBpzeQ+jqCMRgBqB98u3z++J1sKlXHWfM9dyhSevkMwSbhoR8XIq/U0tCNyokEi/ueaBMCvbcTHhO7FcwzY92WK4Yt0aGROY5qX2UKSeOvuP4D6TPqKF1onrSzH9bx9XUf2lEdWT/ia1NEKjunUqu1xOB/StKDHMoX4/OKyIzuS0q/T1zOATthvasJFoPrAjkohTyaDUz2LN5JoH839hViyEG82yB+MjcFV5MU3N1l1QL3cVUCh93xSaua1N85qivl+siMkPGbO5xR/En4iEY6K2XPASUEMaieWVNTRCtJ4S8H+9",
		},
	},
}

// GitSiteAt is the known git host at an address and port, or nil.
func GitSiteAt(address string, port int) *GitSite {
	at := strings.ToLower(strings.TrimSuffix(address, ".")) + ":" + strconv.Itoa(port)
	for i := range gitSites {
		for _, a := range gitSites[i].Addresses {
			if a == at {
				return &gitSites[i]
			}
		}
	}
	return nil
}

// Publishes says whether hostKey (ssh wire form) is one of the site's published host keys.
func (s *GitSite) Publishes(hostKey []byte) bool {
	for _, line := range s.HostKeys {
		pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
		if err == nil && string(pub.Marshal()) == string(hostKey) {
			return true
		}
	}
	return false
}

// GitSiteName is what a person calls the git host at an address: GitHub, or the address.
func GitSiteName(address string, port int) string {
	if s := GitSiteAt(address, port); s != nil {
		return s.Name
	}
	return address
}

// The account a git host greets a login as. GitHub: "Hi NAME! You've successfully
// authenticated" ("Hi OWNER/REPO!" for a deploy key); GitLab and Gitea-like hosts: "Welcome to GitLab, @NAME!".
var (
	gitGreetings = []*regexp.Regexp{
		regexp.MustCompile(`(?m)^Hi ([A-Za-z0-9][A-Za-z0-9-]{0,38}(?:/[A-Za-z0-9._-]{1,100})?)! You've successfully authenticated`),
		regexp.MustCompile(`(?m)^Welcome to GitLab, @([A-Za-z0-9_][A-Za-z0-9._-]{0,254})!`),
		regexp.MustCompile(`(?m)^Hi there, ([A-Za-z0-9_][A-Za-z0-9._-]{0,63})! You've successfully authenticated`),
	}
)

// GitAccount reads the account name out of what a git host prints to a login with no command.
// "" when it names none in a way known here. It is the host's word, shown and not relied on.
func GitAccount(greeting string) string {
	for _, re := range gitGreetings {
		if m := re.FindStringSubmatch(greeting); m != nil {
			return m[1]
		}
	}
	return ""
}
