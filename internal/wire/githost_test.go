package wire

import (
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestOnlyAKeyWhoseOneUserIsGitIsForGitHosts(t *testing.T) {
	for _, c := range []struct {
		users []string
		want  bool
	}{
		{[]string{"git"}, true},
		{[]string{"git", "root"}, false},
		{[]string{"root"}, false},
		{nil, false},
	} {
		if got := GitUsers(c.users); got != c.want {
			t.Errorf("GitUsers(%v) = %v", c.users, got)
		}
	}
	if !GitKeyUsers("git") || GitKeyUsers("git@github.com,root@web1") || GitKeyUsers("root") {
		t.Fatal("GitKeyUsers reads the signed text wrongly")
	}
}

func TestEveryPublishedHostKeyParsesAndCountsOnlyForItsOwnSite(t *testing.T) {
	gh, gl := GitSiteAt("GitHub.com.", 22), GitSiteAt("altssh.gitlab.com", 443)
	if gh == nil || gh.Name != "GitHub" || gl == nil || gl.Name != "GitLab" {
		t.Fatalf("sites not found: %v %v", gh, gl)
	}
	if GitSiteAt("github.com", 2222) != nil || GitSiteAt("example.com", 22) != nil {
		t.Fatal("a site is found where it is not")
	}
	for _, s := range gitSites {
		if len(s.HostKeys) != 3 {
			t.Errorf("%s: %d host keys", s.Name, len(s.HostKeys))
		}
		for _, line := range s.HostKeys {
			pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
			if err != nil {
				t.Fatalf("%s: %v", s.Name, err)
			}
			if !s.Publishes(pub.Marshal()) {
				t.Errorf("%s does not publish its own key", s.Name)
			}
			other := gh
			if s.Name == "GitHub" {
				other = gl
			}
			if other.Publishes(pub.Marshal()) {
				t.Errorf("%s's key counts for %s", s.Name, other.Name)
			}
		}
	}
}

func TestTheAccountIsReadFromTheGitHostsGreeting(t *testing.T) {
	for in, want := range map[string]string{
		"Hi octo-cat! You've successfully authenticated, but GitHub does not provide shell access.\n": "octo-cat",
		"Hi octo/repo! You've successfully authenticated, but GitHub does not provide shell access.":  "octo/repo",
		"Welcome to GitLab, @jane.doe!\n":                                              "jane.doe",
		"Hi there, gitea_user! You've successfully authenticated with the key named x": "gitea_user",
		"Hi <script>! You've successfully authenticated":                               "",
		"PTY allocation request failed":                                                "",
	} {
		if got := GitAccount(in); got != want {
			t.Errorf("GitAccount(%q) = %q, want %q", in, got, want)
		}
	}
}
