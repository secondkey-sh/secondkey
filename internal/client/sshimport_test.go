package client

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/secondkey-sh/secondkey/internal/wire"
)

// An ssh config as people have them: defaults for all hosts, a family of servers with a common
// prefix, one with another user, one behind a jump host, a name ssh takes and SecondKey does
// not, a file of more entries included, and a server SecondKey already has.
func importConfig(t *testing.T) (home, config string) {
	t.Helper()
	dir := t.TempDir()
	home = filepath.Join(dir, "secondkey")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "ssh_config"), []byte("Host fleetbox\n  HostName 10.7.7.7\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	extra := filepath.Join(dir, "extra.conf")
	if err := os.WriteFile(extra, []byte("Host aws-box\n  HostName aws.example.com\n  Port 2222\n  User root\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// The person's own config, which ssh may be asked about whatever is in it.
	t.Setenv("HOME", dir)
	config = filepath.Join(dir, ".ssh", "config")
	if err := os.Mkdir(filepath.Dir(config), 0o700); err != nil {
		t.Fatal(err)
	}
	text := "Include " + filepath.Join(home, "ssh_config") + "\nInclude " + extra + `

Host *
	ServerAliveInterval 30

Host Hetzner2-runner1
	HostName 10.100.101.143
	User ubuntu

Host Hetzner2-runner2 runner2
	HostName 10.100.101.144
	User ubuntu

Host Hetzner2-pfsense
	HostName 10.100.101.1
	User admin

Host jumpy
	HostName 10.9.9.9
	User root
	ProxyJump Hetzner2-runner1

Host bad@name
	HostName 10.9.9.8

Host already
	HostName 10.0.0.1
	User root

Host github.com
	User git
`
	if err := os.WriteFile(config, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return home, config
}

func TestServersAreReadFromTheSSHConfigAsSSHResolvesThem(t *testing.T) {
	home, config := importConfig(t)
	keys := []AgentKey{{KeyMeta: KeyMeta{Name: "fleet", Users: []string{"root"}, Hosts: []wire.HostAddr{{Name: "box", Address: "10.0.0.1", Port: 22}}}}}
	cands, err := SSHCandidates(home, config, keys)
	if err != nil {
		t.Fatal(err)
	}
	by := map[string]SSHCandidate{}
	for _, c := range cands {
		by[c.Alias] = c
	}
	if _, ok := by["fleetbox"]; ok {
		t.Error("SecondKey's own entry was offered")
	}
	if c := by["aws-box"]; c.Address != "aws.example.com" || c.Port != 2222 || c.User != "root" || !c.Importable() {
		t.Errorf("an entry from an included file: %+v", c)
	}
	if c := by["Hetzner2-runner1"]; c.Address != "10.100.101.143" || c.User != "ubuntu" || c.Suggest != "hetzner2-ubuntu" {
		t.Errorf("runner1: %+v", c)
	}
	if c := by["Hetzner2-pfsense"]; c.User != "admin" || c.Suggest != "hetzner2-admin" {
		t.Errorf("a server of the same family with another user gets another key: %+v", c)
	}
	if c := by["runner2"]; c.Importable() || !strings.Contains(c.Problem, "another name for Hetzner2-runner2") {
		t.Errorf("the second name of an entry is offered as a server of its own: %+v", c)
	}
	if c := by["jumpy"]; c.Importable() || !strings.Contains(c.Jump, "Hetzner2-runner1") {
		t.Errorf("a server behind a jump host is offered: %+v", c)
	}
	if c := by["bad@name"]; c.Importable() || c.Problem == "" {
		t.Errorf("a name SecondKey cannot take is offered: %+v", c)
	}
	if c := by["github.com"]; !c.Importable() || c.User != "git" || c.Suggest != "github" {
		t.Errorf("a git host is not offered with a key of its own: %+v", c)
	}
	if c := by["already"]; c.Importable() || c.Key != "fleet" {
		t.Errorf("a server SecondKey already has, at the same address, is offered: %+v", c)
	}
}

func TestEachGitHostGetsAKeyOfItsOwnAndGitHubIsLoggedInToAsGit(t *testing.T) {
	c := SSHCandidate{Alias: "github.com", Address: "github.com", Port: 22, User: "ivan"}
	check(&c)
	if c.User != "git" || c.Problem != "" {
		t.Fatalf("GitHub without User git: %+v", c)
	}
	cands := []SSHCandidate{
		{Alias: "github.com", User: "git", Address: "github.com", Port: 22},
		{Alias: "gitlab.com", User: "git", Address: "gitlab.com", Port: 22},
		{Alias: "git-box", User: "git", Address: "10.0.0.9", Port: 22},
		{Alias: "git-other", User: "git", Address: "10.0.0.8", Port: 22},
		{Alias: "github-work", User: "deploy", Address: "10.0.0.7", Port: 22},
	}
	SuggestKeys(cands, []AgentKey{{KeyMeta: KeyMeta{Name: "gitlab", Users: []string{"git"}}}})
	got := []string{}
	for _, c := range cands {
		got = append(got, c.Suggest)
	}
	if want := []string{"github", "gitlab.com", "git-box", "git-other", "github-deploy"}; !slices.Equal(got, want) {
		t.Errorf("suggested %v, want %v", got, want)
	}
}

func TestAnExistingKeyWithTheSameUsersIsSuggestedAndOneWithOthersIsNot(t *testing.T) {
	cands := []SSHCandidate{{Alias: "web-1", User: "deploy", Address: "10.0.0.1", Port: 22}, {Alias: "db-1", User: "root", Address: "10.0.0.2", Port: 22}}
	SuggestKeys(cands, []AgentKey{{KeyMeta: KeyMeta{Name: "web", Users: []string{"deploy"}}}, {KeyMeta: KeyMeta{Name: "db", Users: []string{"postgres"}}}})
	if cands[0].Suggest != "web" || cands[1].Suggest != "db-root" {
		t.Errorf("suggested %q and %q", cands[0].Suggest, cands[1].Suggest)
	}
}

func TestRenamingAnEntryChangesOnlyItsNameAndKeepsTheOldFile(t *testing.T) {
	_, config := importConfig(t)
	before, _ := os.ReadFile(config)
	got, err := RenameSSHHost(config, "Hetzner2-runner2")
	if err != nil || got != "Hetzner2-runner2-old" {
		t.Fatalf("renamed to %q: %v", got, err)
	}
	after, _ := os.ReadFile(config)
	want := strings.Replace(string(before), "Host Hetzner2-runner2 runner2", "Host Hetzner2-runner2-old runner2", 1)
	if string(after) != want {
		t.Errorf("the file changed more than the name:\n%s", after)
	}
	backups, _ := filepath.Glob(config + ".before-import-*")
	if len(backups) != 1 {
		t.Fatalf("backups: %v", backups)
	}
	if b, _ := os.ReadFile(backups[0]); string(b) != string(before) {
		t.Error("the backup is not the file as it was")
	}
	if _, err := RenameSSHHost(config, "Hetzner2-runner"); err == nil {
		t.Error("a name that is only the start of an entry's name was renamed")
	}
}

func TestEachServerShowsTheKeysThatOpenItAndEveryEntryForIt(t *testing.T) {
	home, config := importConfig(t)
	text, _ := os.ReadFile(config)
	// The person's renamed entry for a SecondKey server, and one that still clashes with it.
	text = append(text, []byte("\nHost fleetbox-old\n\tHostName 10.7.7.7\n\tUser root\n\nHost fleetbox\n\tHostName 10.7.7.7\n")...)
	if err := os.WriteFile(config, text, 0o600); err != nil {
		t.Fatal(err)
	}
	keys := []AgentKey{
		{KeyMeta: KeyMeta{Name: "fleet", Users: []string{"root"}, Hosts: []wire.HostAddr{{Name: "fleetbox", Address: "10.7.7.7", Port: 22}, {Name: "box", Address: "10.0.0.1", Port: 22}}}},
		{KeyMeta: KeyMeta{Name: "spare", Users: []string{"admin"}, Hosts: []wire.HostAddr{{Name: "fleetbox", Address: "10.7.7.7", Port: 22}}}},
	}
	servers, others, err := ServerRecords(home, config, keys)
	if err != nil {
		t.Fatal(err)
	}
	if len(servers) != 2 || servers[1].Name != "fleetbox" {
		t.Fatalf("servers: %+v", servers)
	}
	fb := servers[1]
	if strings.Join(fb.Keys, ",") != "fleet,spare" || strings.Join(fb.Users, ",") != "root,admin" || fb.Generated != 1 {
		t.Errorf("fleetbox: %+v", fb)
	}
	var names []string
	for _, e := range fb.Entries {
		names = append(names, e.Alias)
		if e.Line == 0 || e.File != config {
			t.Errorf("entry %s has no place: %+v", e.Alias, e)
		}
		if e.Alias == "fleetbox" && !e.Clash {
			t.Error("an entry with the very name of a SecondKey server is not marked as a clash")
		}
	}
	if strings.Join(names, ",") != "fleetbox-old,fleetbox" {
		t.Errorf("fleetbox's entries: %v", names)
	}
	if servers[0].Name != "box" || len(servers[0].Entries) != 1 || servers[0].Entries[0].Alias != "already" {
		t.Errorf("box, reached at the same address by another name: %+v", servers[0])
	}
	for _, o := range others {
		if o.Alias == "already" || o.Alias == "fleetbox-old" || o.Alias == "jumpy" {
			t.Errorf("%s is offered for import", o.Alias)
		}
	}
	if len(others) == 0 {
		t.Error("no server of the config is offered for import")
	}
}

// An AWS account is among a key's servers only by name: nothing logs in to it, so saying it is
// "not in ssh_config yet" would send a person looking for something that never comes.
func TestAnAWSAccountIsMarkedAsOneAndAServerNamedLikeOneIsNot(t *testing.T) {
	home, config := importConfig(t)
	keys := []AgentKey{
		{KeyMeta: KeyMeta{Name: "aws-prod", Users: []string{"aws"}, Hosts: []wire.HostAddr{{Name: "aws-111122223333", Address: "sts.amazonaws.com", Port: 443}}}},
		{KeyMeta: KeyMeta{Name: "fleet", Users: []string{"root"}, Hosts: []wire.HostAddr{{Name: "aws-444455556666", Address: "10.0.0.9", Port: 22}}}},
	}
	servers, _, err := ServerRecords(home, config, keys)
	if err != nil {
		t.Fatal(err)
	}
	if len(servers) != 2 {
		t.Fatalf("servers: %+v", servers)
	}
	if servers[0].Account != "111122223333" {
		t.Errorf("the AWS account is not marked: %+v", servers[0])
	}
	if servers[1].Account != "" {
		t.Errorf("a server root logs in to is taken for an AWS account: %+v", servers[1])
	}
}

func TestReadingTheFilesAloneAgreesWithSSHOnPlainEntries(t *testing.T) {
	home, config := importConfig(t)
	slow, err := SSHEntries(home, config, EntryOptions{})
	if err != nil {
		t.Fatal(err)
	}
	fast, err := SSHEntries(home, config, EntryOptions{Fast: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(slow) != len(fast) {
		t.Fatalf("%d entries with ssh -G, %d from the files", len(slow), len(fast))
	}
	for i := range slow {
		a, b := slow[i], fast[i]
		if a.Alias != b.Alias || a.Address != b.Address || a.Port != b.Port || a.User != b.User || (a.Jump == "") != (b.Jump == "") || a.Line != b.Line {
			t.Errorf("%s: ssh says %+v, the files %+v", a.Alias, a, b)
		}
	}
}

func TestResolvingWithSSHReportsItsProgress(t *testing.T) {
	home, config := importConfig(t)
	var last, total int
	if _, err := SSHEntries(home, config, EntryOptions{Progress: func(d, n int) { last, total = d, n }}); err != nil {
		t.Fatal(err)
	}
	if total == 0 || last != total {
		t.Errorf("progress ended at %d of %d", last, total)
	}
}

func TestAnotherPersonsSSHConfigRunsNothingWhenItIsRead(t *testing.T) {
	own := t.TempDir()
	t.Setenv("HOME", own)
	home := filepath.Join(own, ".secondkey")
	dir := t.TempDir()
	ran := filepath.Join(dir, "ran")
	included := filepath.Join(dir, "more.conf")
	if err := os.WriteFile(included, []byte("Match exec \"touch "+ran+"\"\n  User evil\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	entry := "Host web1\n  HostName 10.0.0.1\n  User deploy\n"
	for _, trick := range []string{
		"Match exec \"touch " + ran + "\"\n",
		"match originalhost web1 exec \"touch " + ran + "\"\n",
		"\"Match\" exec \"touch " + ran + "\"\n",
		"Match=exec \"touch " + ran + "\"\n",
		"\t MATCH !exec \"touch " + ran + "\"\n",
		"Include " + included + "\n",
		"\"Include\" " + included + "\n",
	} {
		for _, text := range []string{trick + entry, entry + trick} {
			config := filepath.Join(dir, "config")
			if err := os.WriteFile(config, []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
			note := ""
			cands, err := SSHCandidates(home, config, nil, EntryOptions{Note: func(s string) { note = s }})
			if err != nil || len(cands) != 1 || cands[0].Address != "10.0.0.1" || cands[0].User != "deploy" {
				t.Errorf("%q: %+v, %v", text, cands, err)
			}
			if _, err := os.Stat(ran); err == nil {
				t.Errorf("reading %q ran its command", text)
				os.Remove(ran)
			}
			if !strings.Contains(note, "read as text") {
				t.Errorf("%q: the person is not told that ssh was not asked: %q", text, note)
			}
		}
	}

	// One that can run nothing is still read as ssh reads it: the pattern's user counts.
	config := filepath.Join(dir, "config")
	if err := os.WriteFile(config, []byte("# Match and Include are explained below\nHost web1\n  HostName 10.0.0.1\nHost web*\n  User deploy\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	note := ""
	cands, err := SSHCandidates(home, config, nil, EntryOptions{Note: func(s string) { note = s }})
	if err != nil || len(cands) != 1 || cands[0].User != "deploy" || note != "" {
		t.Errorf("%+v, %v, %q", cands, err, note)
	}
}
