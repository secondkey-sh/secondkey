package client

import (
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"
)

func TestHostLogLinesAreRead(t *testing.T) {
	out := `2026-11-19T12:52:23+0000 keya sshd[123]: Accepted publickey for root from 10.77.0.1 port 5512 ssh2: ECDSA SHA256:TQ8JJ+9c9TXyhFNTWJlwXWJ8hVLRY+SUO9SmGncbIcA
2026-11-19T12:52:23+0000 keya sshd[123]: Accepted publickey for root from 10.77.0.1 port 5512 ssh2: ECDSA SHA256:TQ8JJ+9c9TXyhFNTWJlwXWJ8hVLRY+SUO9SmGncbIcA
2026-11-19T13:00:01.123456+01:00 ibvm sshd[9]: Accepted publickey for ubuntu from 2a01:4f8::1 port 40022 ssh2: ED25519 SHA256:abcDEF123+/x
Nov 19 12:52:23 old sshd[1]: Accepted publickey for root from 10.0.0.1 port 1 ssh2: RSA SHA256:zzz
2026-11-19T12:52:23+0000 keya sshd[123]: Failed password for root from 10.77.0.1 port 5512 ssh2
garbage`
	got := parseLogins(out)
	if len(got) != 2 {
		t.Fatalf("want 2 logins (one repeated line, one without a date, one failure, one junk), got %d: %+v", len(got), got)
	}
	if got[0].User != "root" || got[0].From != "10.77.0.1" || got[0].Fingerprint != "SHA256:TQ8JJ+9c9TXyhFNTWJlwXWJ8hVLRY+SUO9SmGncbIcA" || got[0].Time.UTC().Format("15:04:05") != "12:52:23" {
		t.Errorf("first: %+v", got[0])
	}
	if got[1].User != "ubuntu" || got[1].From != "2a01:4f8::1" || got[1].Time.UTC().Format("15:04:05") != "12:00:01" {
		t.Errorf("second: %+v", got[1])
	}
}

// logWith is a host's log that shows one login by user at the given time.
func logWith(user string, at time.Time) string {
	return fmt.Sprintf("%s box sshd[1]: Accepted publickey for %s from 10.0.0.9 port 1 ssh2: ECDSA SHA256:abc\n", at.UTC().Format("2006-01-02T15:04:05-0700"), user)
}

// tries plays a host: each user's answer, and the order they were asked in.
type tries struct {
	answers map[string]func() (string, error)
	asked   []string
}

func (t *tries) read(user string) (string, error) {
	t.asked = append(t.asked, user)
	return t.answers[user]()
}

func always() bool { return true }

func TestTheLogIsReadAsTheSecondUserWhenTheFirstIsDenied(t *testing.T) {
	now := time.Now()
	host := &tries{answers: map[string]func() (string, error){
		"deploy": func() (string, error) { return "", errors.New("ssh: unable to authenticate") },
		"ops":    func() (string, error) { return logWith("deploy", now) + logWith("ops", now), nil },
		"root":   func() (string, error) { return logWith("root", now), nil },
	}}
	user, entries := readLogAs([]string{"deploy", "ops", "root"}, now.Add(-2*time.Minute), host.read, always)
	if user != "ops" || len(entries) != 2 {
		t.Errorf("want the log as ops with two logins, got %q and %+v", user, entries)
	}
	if !slices.Equal(host.asked, []string{"deploy", "ops"}) {
		t.Errorf("it should stop at the first user that works; tried %v", host.asked)
	}
}

func TestAUserWhoseLogDoesNotShowTheLoginThatReadItDoesNotCount(t *testing.T) {
	now := time.Now()
	old := logWith("root", now.Add(-time.Hour))
	host := &tries{answers: map[string]func() (string, error){
		// Logs in, and may read only an old file, or nothing.
		"deploy": func() (string, error) { return old, nil },
		"www":    func() (string, error) { return "", nil },
		// Reads the log, and then the command fails.
		"batch": func() (string, error) { return logWith("batch", now), errors.New("exit status 1") },
		"ops":   func() (string, error) { return old + logWith("ops", now), nil },
	}}
	user, entries := readLogAs([]string{"deploy", "www", "batch", "ops"}, now.Add(-2*time.Minute), host.read, always)
	if user != "ops" || len(entries) != 2 {
		t.Errorf("want the log as ops with two logins, got %q and %+v", user, entries)
	}
}

func TestTheLogIsUnreadableOnlyWhenNoUserCanReadIt(t *testing.T) {
	now := time.Now()
	denied := func() (string, error) { return "", errors.New("ssh: unable to authenticate") }
	host := &tries{answers: map[string]func() (string, error){
		"deploy": denied,
		"ops":    func() (string, error) { return logWith("root", now.Add(-time.Hour)), nil },
		"root":   denied,
	}}
	user, entries := readLogAs([]string{"deploy", "ops", "root"}, now.Add(-2*time.Minute), host.read, always)
	if user != "" {
		t.Errorf("no user read a log that shows its own login, yet %q counted", user)
	}
	// What was read goes to the broker all the same.
	if len(entries) != 1 || entries[0].User != "root" {
		t.Errorf("want the one old login that was read, got %+v", entries)
	}
	if !slices.Equal(host.asked, []string{"deploy", "ops", "root"}) {
		t.Errorf("each user should be tried once, in the key's order; tried %v", host.asked)
	}
}

func TestNoOtherUserIsTriedWhenTheHostIsNotThereOrTheKeyIsLocked(t *testing.T) {
	now := time.Now()
	works := func() (string, error) { return logWith("ops", now), nil }
	gone := &tries{answers: map[string]func() (string, error){
		"deploy": func() (string, error) { return "", fmt.Errorf("%w: connection refused", errNoHost) },
		"ops":    works,
	}}
	if user, _ := readLogAs([]string{"deploy", "ops"}, now.Add(-2*time.Minute), gone.read, always); user != "" || len(gone.asked) != 1 {
		t.Errorf("a host that is not there was tried again: %q, %v", user, gone.asked)
	}
	// The key is locked after the first try: a second would only be a refused login.
	locked := &tries{answers: map[string]func() (string, error){
		"deploy": func() (string, error) { return "", errors.New("ssh: unable to authenticate") },
		"ops":    works,
	}}
	held := func() bool { return len(locked.asked) == 0 }
	if user, _ := readLogAs([]string{"deploy", "ops"}, now.Add(-2*time.Minute), locked.read, held); user != "" || len(locked.asked) != 1 {
		t.Errorf("a locked key was tried again: %q, %v", user, locked.asked)
	}
}

func TestTheUserThatReadTheLogLastTimeIsTriedFirst(t *testing.T) {
	for _, c := range []struct {
		users []string
		last  string
		want  []string
	}{
		{[]string{"deploy", "ops", "root"}, "", []string{"deploy", "ops", "root"}},
		{[]string{"deploy", "ops", "root"}, "ops", []string{"ops", "deploy", "root"}},
		{[]string{"deploy", "ops", "root"}, "root", []string{"root", "deploy", "ops"}},
		// A user that worked before and is no longer the key's is not tried.
		{[]string{"deploy", "ops"}, "root", []string{"deploy", "ops"}},
		// No user twice in one round, whatever the list says.
		{[]string{"deploy", "ops", "deploy", ""}, "ops", []string{"ops", "deploy"}},
		{nil, "ops", nil},
	} {
		if got := readerOrder(c.users, c.last); !slices.Equal(got, c.want) {
			t.Errorf("users %v, last %q: want %v, got %v", c.users, c.last, c.want, got)
		}
	}
}
