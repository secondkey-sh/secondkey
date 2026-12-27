package main

import (
	"strings"
	"testing"
	"time"

	"github.com/secondkey-sh/secondkey/internal/wire"
)

func TestAStoryIsToldInTwoPlainLinesThatNeverNameTheBroker(t *testing.T) {
	now := time.Unix(1700000100, 0)
	for name, c := range map[string]struct {
		st        wire.PhoneStory
		what, how string
	}{
		"an unlock a passkey approved, still live": {
			wire.PhoneStory{Key: "fleet", User: "root", Mode: "key", Hosts: []string{"web", "db"}, Program: "claude", Scope: "session",
				Status: "live", Approver: "ivan", Passkey: true, Granted: 600, Ends: 1700000630, Signatures: 2, Reason: "restart nginx"},
			"fleet · web, db as root · claude",
			"Approved by ivan with a passkey for 10m, until " + time.Unix(1700000630, 0).Format("15:04") + " · 2 logins · reason given: restart nginx",
		},
		"Touch ID, for fewer servers, locked at the Mac": {
			wire.PhoneStory{Key: "fleet", User: "root", Mode: "key", Hosts: []string{"a", "b", "c", "d"}, Limited: []string{"a"}, Scope: "any",
				Status: "released", Approver: "Touch ID", Passkey: true, Granted: 3600},
			"fleet · a of 4 servers as root · for any program",
			"Approved by Touch ID on this Mac for 1h · locked at this Mac",
		},
		"Face ID, locked early on the site": {
			wire.PhoneStory{Key: "github", User: "git", Mode: "key", Hosts: []string{"github.com"}, Program: "git", Status: "revoked",
				Approver: "Face ID on iphone", Passkey: true, Granted: 1800, EndedBy: "ivan"},
			"github · github.com as git · git",
			"Approved by Face ID on iphone for 30m · locked early by ivan",
		},
		"an AWS account, denied": {
			wire.PhoneStory{Key: "aws-prod", User: "aws", Mode: "key", Hosts: []string{"aws-123456789012"}, Program: "aws", Status: "denied", Approver: "ivan", Passkey: true},
			"aws-prod · AWS account 123456789012 · aws",
			"Denied by ivan with a passkey",
		},
		"a signing key, files signed": {
			wire.PhoneStory{Key: "release", User: "sign", Mode: "key", Hosts: []string{"sign-secondkey-release"}, Program: "secondkey", Status: "ended",
				Approver: "ivan", Passkey: true, Granted: 300, Signatures: 1},
			"release · signing files as secondkey-release · secondkey",
			"Approved by ivan with a passkey for 5m · ended on time · 1 file signed",
		},
		"not answered": {
			wire.PhoneStory{Key: "fleet", User: "root", Mode: "key", Hosts: []string{"web"}, Status: "expired"},
			"fleet · web as root", "Not answered in time",
		},
		"refused by the settings": {
			wire.PhoneStory{Key: "fleet", Mode: "key", Hosts: []string{}, Status: "refused", Why: "key fleet is not confirmed"},
			"fleet", "Refused: key fleet is not confirmed",
		},
		"approved, and the Mac did not unlock": {
			wire.PhoneStory{Key: "fleet", User: "root", Mode: "key", Hosts: []string{"web"}, Status: "revoked", Approver: "mallory", Passkey: true,
				Granted: 600, EndedBy: "agent", Refused: wire.RefusedUnknown},
			"fleet · web as root",
			"Approved by mallory with a passkey for 10m · locked early · not unlocked: the approval was signed by a passkey this Mac does not accept",
		},
		"ended by the signer, in its own words": {
			wire.PhoneStory{Key: "fleet", User: "root", Mode: "key", Hosts: []string{"web"}, Status: "revoked", Approver: "ivan", Passkey: true,
				Granted: 600, EndedBy: "the broker, which could not write the release to its log"},
			"fleet · web as root",
			"Approved by ivan with a passkey for 10m · locked early: the approval service, which could not write the release to its log",
		},
		"started on the approval site": {
			wire.PhoneStory{Key: "fleet", User: "root", Mode: "key", Hosts: []string{"web"}, Status: "ended", Opened: true, Approver: "ivan", Passkey: true, Granted: 600},
			"fleet · web as root · started on the approval site",
			"Approved by ivan with a passkey for 10m · ended on time",
		},
		"a certificate for one command": {
			wire.PhoneStory{User: "root", Mode: "command", Hosts: []string{"vm1"}, Command: "systemctl restart\n nginx", Status: "ended", Approver: "ivan", Passkey: true, Granted: 300, Certificates: 1},
			"command as root on vm1 · runs: systemctl restart nginx",
			"Approved by ivan with a passkey for 5m · ended on time · 1 certificate",
		},
	} {
		if got := storyWhat(&c.st); got != c.what {
			t.Errorf("%s: the first line is\n  %q, want\n  %q", name, got, c.what)
		}
		if got := storyOutcome(&c.st, now); got != c.how {
			t.Errorf("%s: the second line is\n  %q, want\n  %q", name, got, c.how)
		}
	}
	// Every reason this Mac may give for not unlocking has words, and none of them names the
	// broker; nor does the help.
	for _, code := range append(wire.RefusedReasons, "something-new") {
		if w := refusedWords(code); w == "" || strings.Contains(strings.ToLower(w), "broker") {
			t.Errorf("%s is told as %q", code, w)
		}
	}
	if strings.Contains(strings.ToLower(activityUsage), "broker") {
		t.Error("the help names the broker")
	}
	if err := cmdActivity([]string{"--key", "../x"}); err == nil || !strings.Contains(err.Error(), "not a key name") {
		t.Errorf("a key that is no name: %v", err)
	}
}
