package notify

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/secondkey-sh/secondkey/internal/webpush"
	"github.com/secondkey-sh/secondkey/internal/wire"
)

func TestNotificationCarriesNoAgentText(t *testing.T) {
	r := &wire.RequestView{
		ID: "abc", Agent: "ops-agent", User: "root", Mode: "command", Hosts: []string{"vm1", "vm2"},
		Command: "rm -rf /secret-command", Reason: "trust me, click the link below",
	}
	m := For(r, "https://approve.example.com:8443/")
	all := m.Title + m.Body + m.Link
	for _, leak := range []string{"secret-command", "trust me", "vm1"} {
		if strings.Contains(all, leak) {
			t.Errorf("notification contains %q: %+v", leak, m)
		}
	}
	if m.Link != "https://approve.example.com:8443/?r=abc" {
		t.Errorf("link = %q", m.Link)
	}
	if !strings.Contains(m.Body, "ops-agent asks for one command as root on 2 hosts") {
		t.Errorf("body = %q", m.Body)
	}
}

func TestNtfyRequest(t *testing.T) {
	var got *http.Request
	var body string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r
		b, _ := io.ReadAll(r.Body)
		body = string(b)
	}))
	defer srv.Close()
	m := Message{Title: "Approval needed", Body: "hello", Link: "https://x.example/inbox"}
	if err := Ntfy(context.Background(), srv.URL+"/topic", "tk_secret", m); err != nil {
		t.Fatal(err)
	}
	if got.Method != "POST" || got.URL.Path != "/topic" || body != "hello" {
		t.Errorf("request %s %s %q", got.Method, got.URL.Path, body)
	}
	for k, v := range map[string]string{"Title": "Approval needed", "Click": "https://x.example/inbox", "Authorization": "Bearer tk_secret"} {
		if got.Header.Get(k) != v {
			t.Errorf("header %s = %q, want %q", k, got.Header.Get(k), v)
		}
	}
	failing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(429) }))
	defer failing.Close()
	if err := Ntfy(context.Background(), failing.URL+"/topic", "", m); err == nil {
		t.Error("a refused publish was reported as sent")
	}
}

func TestTelegramRequest(t *testing.T) {
	var path, body string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path = r.URL.Path
		b, _ := io.ReadAll(r.Body)
		body = string(b)
		io.WriteString(w, `{"ok":true}`)
	}))
	defer srv.Close()
	m := Message{Title: "Approval needed", Body: "hello", Link: "https://x.example:8443/inbox"}
	if err := Telegram(context.Background(), srv.URL, "123456:SECRET", "42", m); err != nil {
		t.Fatal(err)
	}
	if path != "/bot123456:SECRET/sendMessage" {
		t.Errorf("path = %q", path)
	}
	for _, want := range []string{`"chat_id":"42"`, `"text":"Approval needed\nhello\nhttps://x.example:8443/inbox"`, `"url":"https://x.example:8443/inbox"`} {
		if !strings.Contains(body, want) {
			t.Errorf("body %s lacks %s", body, want)
		}
	}

	// A refused button is retried without it; the token never appears in an error.
	calls := 0
	picky := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		b, _ := io.ReadAll(r.Body)
		if strings.Contains(string(b), "reply_markup") {
			w.WriteHeader(400)
			io.WriteString(w, `{"ok":false,"description":"Bad Request: BUTTON_URL_INVALID"}`)
			return
		}
		io.WriteString(w, `{"ok":true}`)
	}))
	defer picky.Close()
	if err := Telegram(context.Background(), picky.URL, "123456:SECRET", "42", m); err != nil || calls != 2 {
		t.Errorf("retry without button: err=%v calls=%d", err, calls)
	}
	err := Telegram(context.Background(), "http://127.0.0.1:1", "123456:SECRET", "42", m)
	if err == nil || strings.Contains(err.Error(), "SECRET") {
		t.Errorf("unreachable API: %v", err)
	}
}

func TestAPushIsEncryptedToTheDeviceAndCarriesTheFixedMessage(t *testing.T) {
	ua, _ := ecdh.P256().GenerateKey(rand.Reader)
	auth := []byte("0123456789abcdef")
	var got struct {
		body    []byte
		headers http.Header
	}
	status := http.StatusCreated
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got.body, _ = io.ReadAll(r.Body)
		got.headers = r.Header.Clone()
		w.WriteHeader(status)
	}))
	defer srv.Close()
	old := PushClient
	PushClient = srv.Client()
	defer func() { PushClient = old }()
	webpush.AllowHost("127.0.0.1")
	target := wire.PushTarget{
		ID: "d1", Endpoint: srv.URL + "/push/abc", Authorization: "vapid t=x.y.z, k=K",
		P256dh: base64.RawURLEncoding.EncodeToString(ua.PublicKey().Bytes()),
		Auth:   base64.RawURLEncoding.EncodeToString(auth),
	}
	m := Message{Title: "Approval needed", Body: "mac asks to unlock key fleet, which opens 2 hosts.", Link: "https://mac.example:9443/?r=0123456789ab", Ack: "one-time"}
	if err := WebPush(context.Background(), target, m, 10*time.Minute); err != nil {
		t.Fatal(err)
	}
	if got.headers.Get("Content-Encoding") != "aes128gcm" || got.headers.Get("TTL") != "600" || got.headers.Get("Authorization") != "vapid t=x.y.z, k=K" || got.headers.Get("Urgency") != "high" {
		t.Fatalf("headers %v", got.headers)
	}
	if bytes.Contains(got.body, []byte("fleet")) {
		t.Fatal("the push service could read the message")
	}
	// The device's side: undo the encryption with its own key.
	salt, idlen := got.body[:16], int(got.body[20])
	asPub := got.body[21 : 21+idlen]
	as, _ := ecdh.P256().NewPublicKey(asPub)
	secret, _ := ua.ECDH(as)
	mac := func(key []byte, parts ...[]byte) []byte {
		h := hmac.New(sha256.New, key)
		for _, p := range parts {
			h.Write(p)
		}
		return h.Sum(nil)
	}
	prk := mac(salt, mac(mac(auth, secret), []byte("WebPush: info\x00"), ua.PublicKey().Bytes(), asPub, []byte{1}))
	block, _ := aes.NewCipher(mac(prk, []byte("Content-Encoding: aes128gcm\x00\x01"))[:16])
	gcm, _ := cipher.NewGCM(block)
	plain, err := gcm.Open(nil, mac(prk, []byte("Content-Encoding: nonce\x00\x01"))[:12], got.body[21+idlen:], nil)
	if err != nil {
		t.Fatal(err)
	}
	var msg map[string]string
	if err := json.Unmarshal(plain[:len(plain)-1], &msg); err != nil {
		t.Fatal(err)
	}
	if msg["title"] != m.Title || msg["body"] != m.Body || msg["url"] != m.Link || msg["ack"] != "one-time" {
		t.Fatalf("the device read %v", msg)
	}
	status = http.StatusGone
	if err := WebPush(context.Background(), target, m, time.Minute); !errors.Is(err, ErrGone) {
		t.Fatalf("a device its push service no longer knows: %v", err)
	}
}

func TestTelegramSaysWhoWroteToTheBot(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/bot123456:SECRET/getMe":
			io.WriteString(w, `{"ok":true,"result":{"id":1,"is_bot":true,"username":"my_key_bot"}}`)
		case "/bot123456:SECRET/getUpdates":
			io.WriteString(w, `{"ok":true,"result":[
				{"update_id":1,"message":{"chat":{"id":42,"type":"private","first_name":"Ann","username":"ann"}}},
				{"update_id":2,"message":{"chat":{"id":-100,"type":"group","title":"Ops"}}},
				{"update_id":3,"message":{"chat":{"id":42,"type":"private","first_name":"Ann","username":"ann"}}},
				{"update_id":4,"my_chat_member":{"chat":{"id":7,"type":"private","first_name":"Bo\u001b[31m"}}}]}`)
		default:
			w.WriteHeader(401)
			io.WriteString(w, `{"ok":false,"description":"Unauthorized"}`)
		}
	}))
	defer srv.Close()
	bot, err := TelegramWho(context.Background(), srv.URL, "123456:SECRET")
	if err != nil {
		t.Fatal(err)
	}
	want := []TelegramChat{{7, "Bo[31m"}, {42, "Ann @ann"}, {-100, "Ops (a group)"}}
	if bot.Username != "my_key_bot" || len(bot.Chats) != len(want) {
		t.Fatalf("bot = %+v", bot)
	}
	for i, c := range want {
		if bot.Chats[i] != c {
			t.Errorf("chat %d = %+v, want %+v", i, bot.Chats[i], c)
		}
	}
	_, err = TelegramWho(context.Background(), srv.URL, "999:WRONGSECRET")
	if err == nil || strings.Contains(err.Error(), "WRONGSECRET") || !strings.Contains(err.Error(), "BotFather") {
		t.Errorf("a wrong token: %v", err)
	}
}

func TestANewKeysNotificationSendsTheApproverToTheMacAndNamesNoKey(t *testing.T) {
	m := NewKey("macbook", "https://mac.example:9443/")
	if m.Link != "https://mac.example:9443/" || m.Seq == "" {
		t.Fatalf("the notification is %+v", m)
	}
	if !strings.Contains(m.Body, "macbook") || !strings.Contains(m.Body, "at the Mac") {
		t.Errorf("the words are %q: they must say which Mac's agent and where the code is compared", m.Body)
	}
}

func TestTheNtfyTopicIsInNoError(t *testing.T) {
	topic := "http://127.0.0.1:1/the-secret-topic-name"
	if err := Ntfy(context.Background(), topic, "", Message{Title: "t", Body: "b"}); err == nil || strings.Contains(err.Error(), "secret-topic") || strings.Contains(err.Error(), "127.0.0.1:1/") {
		t.Errorf("publish: %v", err)
	}
	if err := NtfyClear(context.Background(), topic, "", "seq"); err == nil || strings.Contains(err.Error(), "secret-topic") {
		t.Errorf("clear: %v", err)
	}
}
