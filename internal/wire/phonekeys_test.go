package wire

import (
	"reflect"
	"strings"
	"testing"
)

// fieldsOf writes a type's fields as "Name type", for a test to hold them: a field added to what
// a phone is told must be added here too, on purpose.
func fieldsOf(v any) string {
	t := reflect.TypeOf(v)
	var out []string
	for i := range t.NumField() {
		out = append(out, t.Field(i).Name+" "+t.Field(i).Type.String())
	}
	return strings.Join(out, ", ")
}

// What a phone may not be told of a key: where its servers are, how they are known, the line
// that goes on them, the code a person compares to confirm it, and anything of its password.
var notForAPhone = []string{"Address", "Port", "HostKey", "Authorized", "PublicKey", "Fingerprint", "Code", "Holders", "Secret", "Sealed", "Wrapped", "Copies", "Box", "Answer", "Recipient", "Grant"}

func TestOfAKeyAPhoneIsToldOnlyTheseFieldsAndNoAddressHostKeyOrLine(t *testing.T) {
	want := "Agent string, Name string, Hosts []string, Users []string, Status string, Kept string, CanApprove bool, Online bool, " +
		"Unlocked bool, Ends int64, By string, Limited []string, Programs []string, Opened bool, LastUnlocked int64"
	if got := fieldsOf(PhoneKey{}); got != want {
		t.Fatalf("a phone is told of a key\n  %s\nwant\n  %s\nA new field is told to the closed app: give it a name, never an address, a host key, a line or a fingerprint, and change this test on purpose", got, want)
	}
	if got := fieldsOf(PhoneKeys{}); got != "Keys []wire.PhoneKey, Names map[string]string, Have string" {
		t.Fatalf("a phone's keys are %q", got)
	}
	if got := fieldsOf(PhoneKeysAsk{}); got != "Have string, Wait int" {
		t.Fatalf("a phone asks for keys with %q", got)
	}
	for _, typ := range []any{PhoneKey{}, PhoneKeys{}} {
		for _, f := range strings.Split(fieldsOf(typ), ", ") {
			for _, no := range notForAPhone {
				if strings.Contains(f, no) {
					t.Errorf("a phone is told %q of a key", f)
				}
			}
		}
	}
}

func TestOfActivityAPhoneIsToldOnlyTheseFields(t *testing.T) {
	want := "ID string, Time int64, Agent string, User string, Mode string, Hosts []string, Limited []string, Command string, Repeat bool, Reason string, " +
		"Requested int64, Scope string, Program string, Status string, Approver string, Passkey bool, Decided int64, Granted int64, " +
		"Ends int64, Certificates int, Ended int64, EndedBy string, Why string, Opened bool, Parent string, Note string, Key string, " +
		"Released bool, Signatures int, SignedHosts []string, Logins []wire.PhoneLogin, Refused string"
	if got := fieldsOf(PhoneStory{}); got != want {
		t.Fatalf("a phone is told of a story\n  %s\nwant\n  %s\nNo serial, no fingerprint: change this test on purpose", got, want)
	}
	if got := fieldsOf(PhoneLogin{}); got != "Time int64, Host string, User string" {
		t.Fatalf("a phone is told of a login %q", got)
	}
	if got := fieldsOf(PhoneActivity{}); got != "Stories []wire.PhoneStory, More bool, Keys []string, Agents []string" {
		t.Fatalf("a phone's Activity is %q", got)
	}
	if got := fieldsOf(PhoneActivityAsk{}); got != "Key string, Agent string" {
		t.Fatalf("a phone asks for Activity with %q", got)
	}
	// Every story the page tells has the same facts, less these.
	page := reflect.TypeOf(Story{})
	phone := reflect.TypeOf(PhoneStory{})
	for i := range page.NumField() {
		name := page.Field(i).Name
		if _, ok := phone.FieldByName(name); !ok && name != "FirstSerial" && name != "LastSerial" && name != "Fingerprint" {
			t.Errorf("the Activity page tells of a story's %s, and the phone is not told it", name)
		}
	}
	for _, f := range strings.Split(fieldsOf(PhoneStory{}), ", ") {
		for _, no := range append(notForAPhone, "Serial") {
			if strings.HasPrefix(f, no+" ") || strings.Contains(f, "Serial") {
				t.Errorf("a phone is told %q of a story", f)
			}
		}
	}
}

func TestTheAppShowsOnlyAKeyWithNamesOfTheRightShape(t *testing.T) {
	good := PhoneKey{Agent: "mac", Name: "fleet", Hosts: []string{"web1"}, Users: []string{"root"}, Status: KeyReady, Kept: "signer", Limited: []string{"web1"}}
	if !ValidPhoneKey(&good) {
		t.Fatal("a well-formed key is refused")
	}
	for what, change := range map[string]func(*PhoneKey){
		"an agent with a slash":  func(k *PhoneKey) { k.Agent = "../mac" },
		"no name":                func(k *PhoneKey) { k.Name = "" },
		"a server with a space":  func(k *PhoneKey) { k.Hosts = []string{"web 1"} },
		"a limit that is a path": func(k *PhoneKey) { k.Limited = []string{"/etc"} },
		"a user with a newline":  func(k *PhoneKey) { k.Users = []string{"root\nx"} },
		"another state":          func(k *PhoneKey) { k.Status = "unlocked" },
		"another keeper":         func(k *PhoneKey) { k.Kept = "phone" },
		"a time before 1970":     func(k *PhoneKey) { k.Ends = -1 },
	} {
		k := good
		change(&k)
		if ValidPhoneKey(&k) {
			t.Errorf("a key with %s is shown", what)
		}
	}
}
