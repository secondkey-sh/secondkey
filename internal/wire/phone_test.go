package wire

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"
)

// The iPhone app is closed source, so what it is able to show of a request is held here: it is
// sent PhoneRequest and nothing else, and every field of that is in the hash Face ID signs
// (rule 3). This fails when a field is added that the hash does not cover.
func TestEverythingAPhoneIsSentOfARequestIsInItsHash(t *testing.T) {
	sent := PhoneRequestOf(facts())
	base := RequestHash(sent.Facts())
	if !bytes.Equal(base, RequestHash(facts())) {
		t.Fatal("a request hashes otherwise once it has been written for a phone")
	}
	fields := reflect.TypeOf(sent)
	for i := range fields.NumField() {
		name := fields.Field(i).Name
		p := PhoneRequestOf(facts())
		v := reflect.ValueOf(&p).Elem().Field(i)
		switch {
		case v.Kind() == reflect.String:
			v.SetString(v.String() + "x")
		case v.Kind() == reflect.Bool:
			v.SetBool(!v.Bool())
		case v.Kind() == reflect.Int64:
			v.SetInt(v.Int() + 1)
		case v.Type() == reflect.TypeOf([]string{}):
			v.Set(reflect.ValueOf(append([]string{"x"}, p.Hosts...)))
		case v.Type() == reflect.TypeOf([]byte{}):
			v.Set(reflect.ValueOf(append([]byte{9}, p.Recipient...)))
		default:
			t.Fatalf("PhoneRequest.%s is of a kind this test cannot change: teach it, and add the field to RequestHash", name)
		}
		if bytes.Equal(base, RequestHash(p.Facts())) {
			t.Errorf("a phone is sent a request's %s, which the request hash does not cover: the app could show what Face ID does not sign", name)
		}
	}
	// And it is sent every fact, or it could not work the hash out for itself.
	if got, want := fields.NumField(), reflect.TypeOf(RequestFacts{}).NumField(); got != want {
		t.Errorf("a phone is sent %d facts of a request, the hash covers %d", got, want)
	}
}

// Beside the facts a phone is told two things that are not part of what it approves, and no
// more: whether it can approve now, and the signer's fixed words when it cannot.
func TestBesideTheSignedFactsAPhoneIsToldOnlyWhetherItCanApprove(t *testing.T) {
	var names []string
	fields := reflect.TypeOf(PhoneWaiting{})
	for i := range fields.NumField() {
		names = append(names, fields.Field(i).Name)
	}
	if got := strings.Join(names, " "); got != "Request Ready Why" {
		t.Fatalf("a phone is sent %q of a waiting request. A new field must be in the request hash (put it in PhoneRequest), or must not be shown as part of the request", got)
	}
}

func TestARequestComesBackFromAPhonesJSONWithTheSameHash(t *testing.T) {
	for _, f := range []*RequestFacts{facts(), {ID: "a", Agent: "b", Mode: "key", Duration: time.Hour, Created: time.Unix(1, 0)}} {
		b, err := json.Marshal(PhoneRequestOf(f))
		if err != nil {
			t.Fatal(err)
		}
		var back PhoneRequest
		if err := json.Unmarshal(b, &back); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(RequestHash(back.Facts()), RequestHash(f)) {
			t.Errorf("the hash changed on the way to the phone and back:\n%s", b)
		}
	}
}

func TestTheTextThatAllowsAPhoneNamesItAndBothItsKeysAndIsNoOtherText(t *testing.T) {
	pub, box := bytes.Repeat([]byte{4}, 65), bytes.Repeat([]byte{5}, 65)
	at := time.Unix(1700000000, 0)
	text := PhoneIntent("ivans-iphone", pub, box, at)
	name, hash, err := ParsePhoneIntent(text)
	if err != nil || name != "ivans-iphone" || !bytes.Equal(hash, TouchIDHash(pub, box)) {
		t.Fatalf("read back %q %x: %v", name, hash, err)
	}
	// Another box key under the same approval key is another text.
	if PhoneIntent("ivans-iphone", pub, bytes.Repeat([]byte{6}, 65), at) == text {
		t.Fatal("the text does not name the box key")
	}
	// It allows no Mac's Touch ID, approves no request, and the reverse.
	if _, _, err := ParseTouchIDIntent(text); err == nil {
		t.Error("it reads as the text that allows a Mac's Touch ID")
	}
	if _, err := ParseIntent(text); err == nil {
		t.Error("it reads as an approval")
	}
	for what, odd := range map[string]string{
		"a Mac's Touch ID":  TouchIDIntent("ivans-iphone", pub, box, at),
		"an approval":       ApproveIntent("approve", "0123456789ab", RequestHash(facts()), time.Minute, nil),
		"a line more":       text + "\nmore",
		"a name with a gap": strings.Replace(text, "ivans-iphone", "ivans iphone", 1),
		"half a hash":       strings.Replace(text, "\n"+strings.Split(text, "\n")[3], "\nabcd", 1),
		"no time":           strings.TrimSuffix(text, "1700000000") + "0",
		"nothing":           "",
	} {
		if _, _, err := ParsePhoneIntent(odd); err == nil {
			t.Errorf("%s was read as the text that allows a phone", what)
		}
	}
}

func TestAPhonePairsOnlyWithAnApprovalKeyItCanSignWith(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	pub, _ := key.PublicKey.Bytes()
	box, device := bytes.Repeat([]byte{5}, 65), bytes.Repeat([]byte{6}, 65)
	digest := sha256.Sum256(PhoneEnrolText("iphone", pub, box, device))
	sig, _ := ecdsa.SignASN1(rand.Reader, key, digest[:])
	if err := VerifyPhoneEnrol("iphone", pub, box, device, sig); err != nil {
		t.Fatal(err)
	}
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	otherPub, _ := other.PublicKey.Bytes()
	for what, err := range map[string]error{
		"another name":         VerifyPhoneEnrol("ipad", pub, box, device, sig),
		"another approval key": VerifyPhoneEnrol("iphone", otherPub, box, device, sig),
		"another box key":      VerifyPhoneEnrol("iphone", pub, device, device, sig),
		"another device key":   VerifyPhoneEnrol("iphone", pub, box, box, sig),
	} {
		if err == nil {
			t.Errorf("the signature also stands for %s", what)
		}
	}
	// What a phone signs to pair is no approval: the approval key signs the hash of the nonce
	// and the text, and this is neither.
	if err := VerifyTouchID(pub, nil, string(PhoneEnrolText("iphone", pub, box, device)), sig); err == nil {
		t.Error("the pairing signature checks as an approval")
	}
}

func TestThePairingCodeIsALinkThatOpensTheApp(t *testing.T) {
	p := PhonePairing{Name: "ivans-iphone", URL: "https://mac-mini.example.ts.net:8443", Key: bytes.Repeat([]byte{1}, 32), Token: bytes.Repeat([]byte{2}, 16)}
	link := p.Link()
	if !strings.HasPrefix(link, PhoneScheme+"://pair?v=1&") || strings.ContainsAny(link, " \n") || !strings.Contains(link, "url=https%3A%2F%2Fmac-mini.example.ts.net%3A8443") {
		t.Fatalf("the pairing code is %q", link)
	}
}

// The list is what a phone waits on. Of new keys, certificate requests and logins without an
// unlock it holds a number each; the keys and the Activity are read with calls of their own
// (phonekeys.go), and of the keys the list holds only their name (KeysHave), so that one wait
// hears of both.
func TestBesideTheUnlocksAPhonesListHoldsOnlyThreeNumbersOfWhatTheSiteAnswersAndTheKeysName(t *testing.T) {
	fields := reflect.TypeOf(PhoneList{})
	var names []string
	for i := range fields.NumField() {
		names = append(names, fields.Field(i).Name+" "+fields.Field(i).Type.String())
	}
	if got := strings.Join(names, ", "); got != "Requests []wire.PhoneWaiting, KeysWaiting int, SiteRequests int, Findings int, KeysHave string, Have string, Times []int64" {
		t.Fatalf("a phone's list is %q. Of new keys, certificate requests and logins without an unlock the list holds a number each and nothing else: the phone answers none of them, and reads the keys and the Activity with calls of their own; of the keys it holds their name only; and the shorter times this Mac takes, which are the same for every request", got)
	}
}

func TestFewerServersAreOnlyOfThoseAskedEachOnceSortedAndAllOfThemIsNone(t *testing.T) {
	asked := []string{"web2", "Web1", "db1"}
	for _, c := range []struct {
		chosen, want []string
		bad          bool
	}{
		{chosen: nil},
		{chosen: []string{}},
		{chosen: []string{"db1", "web2", "Web1"}},
		{chosen: []string{"web2", "db1", "web2", "Web1"}},
		{chosen: []string{"web2", "Web1", "web2"}, want: []string{"Web1", "web2"}},
		{chosen: []string{"db1"}, want: []string{"db1"}},
		{chosen: []string{"db2"}, bad: true},
		{chosen: []string{"db1", "db2"}, bad: true},
		{chosen: []string{"web"}, bad: true},
	} {
		got, err := FewerServers(asked, c.chosen)
		if (err != nil) != c.bad || !reflect.DeepEqual(got, c.want) {
			t.Errorf("of %v, choosing %v: %v %v", asked, c.chosen, got, err)
		}
	}
}
