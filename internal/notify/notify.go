// Package notify announces a request that waits for approval.
//
// The channel is untrusted: a notification carries no authority, only fixed text and a link to
// the request. It never contains the agent's reason or command, so the channel cannot be used to
// mislead the approver, and losing or spoofing it grants nothing.
package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode"

	"github.com/secondkey-sh/secondkey/internal/webpush"
	"github.com/secondkey-sh/secondkey/internal/wire"
)

// Message is what a notification says about a pending request.
type Message struct {
	Title string
	Body  string
	Link  string
	// Ack: a one-time code a phone sends back when it has shown a push notification, so the
	// front end knows it arrived. Sent only inside the push message, encrypted to the phone.
	Ack string
	// Seq names a request's notification at ntfy, so that it can be cleared once the request
	// ended elsewhere (Seq). Replace: this tidies the notification the phone showed for the
	// same link; the phone shows it in its place, quietly.
	Seq     string
	Replace bool
}

// Seq is the name of a request's notification at ntfy.
func Seq(id string) string { return "secondkey-" + id }

// Outcome is what replaces the notification of a request that ended without the phone: on the
// Mac, or by itself. Fixed text, like every notification.
func Outcome(o *wire.RequestOutcome, link string) Message {
	body := "This request is no longer waiting."
	switch {
	case o.Status == "approved" && o.By == "touch_id":
		body = "Approved with Touch ID on the Mac."
	case o.Status == "cancelled":
		body = "Withdrawn on the Mac."
	case o.Status == "expired":
		body = "Nobody answered in time, so the request ended."
	case o.Status == "denied":
		body = "Denied."
	}
	return Message{Title: "SecondKey", Body: body, Link: link, Replace: true}
}

// For builds the notification for a pending request. Only fields the agent cannot write freely
// are used: the mode, the validated user name, the host count and the agent's name.
func For(r *wire.RequestView, publicURL string) Message {
	n := len(r.Hosts)
	hosts := fmt.Sprintf("%d hosts", n)
	if n == 1 {
		hosts = "1 host"
	}
	if r.Mode == "key" {
		// The key's name comes from the policy file, not from the agent.
		return Message{
			Title: "Approval needed",
			Body:  fmt.Sprintf("%s asks to unlock key %s, which opens %s. Open it to see the details.", r.Agent, r.Key, hosts),
			Link:  requestLink(publicURL, r.ID),
		}
	}
	what := map[string]string{
		"session": "a session",
		"command": "one command",
	}[r.Mode]
	if what == "" {
		what = "access"
	}
	return Message{
		Title: "Approval needed",
		Body:  fmt.Sprintf("%s asks for %s as %s on %s. Open it to see the details.", r.Agent, what, r.User, hosts),
		Link:  requestLink(publicURL, r.ID),
	}
}

// Alert builds the notification for a login that no unlock accounts for. The key and host names
// come from the policy file and the pages, never from the agent machine's free text.
func Alert(f *wire.Finding, publicURL string) Message {
	body := fmt.Sprintf("Key %s was used on %s when it was not unlocked. Open SecondKey to see the details.", f.Key, f.Host)
	if f.Kind == "uncovered" {
		body = fmt.Sprintf("Key %s was used on %s, which the unlock at that time did not cover. Open SecondKey to see the details.", f.Key, f.Host)
	}
	return Message{Title: "Login without an unlock", Body: body, Link: strings.TrimRight(publicURL, "/") + "/"}
}

// NewKey builds the notification for a key that waits to be confirmed. It names the Mac's
// agent, from the policy file, and no key: one notification stands for every key made in a
// row. The code to compare is at the Mac, which is where the words send the approver.
func NewKey(agent, publicURL string) Message {
	return Message{
		Title: "A new key waits",
		Body:  fmt.Sprintf("%s made a new key. Compare its code at the Mac, then confirm it.", agent),
		Link:  strings.TrimRight(publicURL, "/") + "/",
		Seq:   "secondkey-new-key",
	}
}

// requestLink opens the first page at one request. The id names the request and nothing more:
// the page shows it only after a passkey sign-in.
func requestLink(publicURL, id string) string {
	return strings.TrimRight(publicURL, "/") + "/?r=" + url.QueryEscape(id)
}

// Test is the message `secondkey admin notify-test` sends.
func Test(publicURL string) Message {
	return Message{
		Title: "SecondKey test",
		Body:  "Notifications reach this device. Tapping this opens SecondKey.",
		Link:  strings.TrimRight(publicURL, "/") + "/",
	}
}

// Ntfy publishes a message to an ntfy topic.
func Ntfy(ctx context.Context, topicURL, token string, m Message) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, topicURL, strings.NewReader(m.Body))
	if err != nil {
		return err
	}
	req.Header.Set("Title", m.Title)
	req.Header.Set("Tags", "key")
	req.Header.Set("Priority", "high")
	if m.Seq != "" {
		// Older servers ignore it; then the notification just is not cleared later.
		req.Header.Set("X-Sequence-ID", m.Seq)
	}
	if m.Link != "" {
		req.Header.Set("Click", m.Link)
		req.Header.Set("Actions", "view, Open, "+m.Link+", clear=true")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return ntfyError(err)
	}
	defer res.Body.Close()
	if res.StatusCode >= 300 {
		return fmt.Errorf("ntfy answered %s", res.Status)
	}
	return nil
}

// ntfyError leaves the topic's address out of an error: the topic is the only secret an ntfy
// server holds, and an error goes to the log and to whoever ran `secondkey notify test`.
func ntfyError(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err
	}
	return fmt.Errorf("ntfy: %v", err)
}

// NtfyClear dismisses a notification published with Seq, on every device subscribed.
func NtfyClear(ctx context.Context, topicURL, token, seq string) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, strings.TrimRight(topicURL, "/")+"/"+url.PathEscape(seq)+"/clear", nil)
	if err != nil {
		return err
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return ntfyError(err)
	}
	defer res.Body.Close()
	if res.StatusCode >= 300 {
		return fmt.Errorf("ntfy answered %s", res.Status)
	}
	return nil
}

// Telegram sends a message through a bot. The link goes in the text and on a button. Errors
// never include the request URL, because it contains the bot token.
func Telegram(ctx context.Context, apiURL, token, chatID string, m Message) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	text := m.Title + "\n" + m.Body
	if m.Link != "" {
		text += "\n" + m.Link
	}
	msg := map[string]any{"chat_id": chatID, "text": text, "link_preview_options": map[string]bool{"is_disabled": true}}
	if m.Link != "" {
		msg["reply_markup"] = map[string]any{"inline_keyboard": [][]map[string]string{{{"text": "Open", "url": m.Link}}}}
	}
	err := telegramSend(ctx, apiURL, token, msg)
	if err != nil && m.Link != "" && strings.Contains(strings.ToLower(err.Error()), "button") {
		// Telegram refuses some URLs on buttons; the link is in the text as well.
		delete(msg, "reply_markup")
		err = telegramSend(ctx, apiURL, token, msg)
	}
	return err
}

func telegramSend(ctx context.Context, apiURL, token string, msg map[string]any) error {
	return telegramCall(ctx, apiURL, token, "sendMessage", msg, nil)
}

// telegramCall calls one method of the bot API and reads its result into result.
func telegramCall(ctx context.Context, apiURL, token, method string, msg map[string]any, result any) error {
	if msg == nil {
		msg = map[string]any{}
	}
	body, _ := json.Marshal(msg)
	endpoint := strings.TrimRight(apiURL, "/") + "/bot" + token + "/" + method
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return errors.New("telegram: bad api_url")
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return fmt.Errorf("telegram: %v", err)
	}
	defer res.Body.Close()
	var out struct {
		OK          bool            `json:"ok"`
		Description string          `json:"description"`
		Result      json.RawMessage `json:"result"`
	}
	raw, _ := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	_ = json.Unmarshal(raw, &out)
	if res.StatusCode >= 300 || !out.OK {
		if out.Description == "" {
			out.Description = res.Status
		}
		return fmt.Errorf("telegram: %s", out.Description)
	}
	if result != nil {
		if err := json.Unmarshal(out.Result, result); err != nil {
			return errors.New("telegram: its answer could not be read")
		}
	}
	return nil
}

// TelegramChat is a chat a bot can write to: a person who pressed Start, or a group it is in.
type TelegramChat struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
}

// TelegramBot is a bot's name and the chats that wrote to it in the last day.
type TelegramBot struct {
	Username string         `json:"username"`
	Chats    []TelegramChat `json:"chats"`
}

// TelegramWho asks Telegram what the token's bot is called and who has written to it, so
// nobody has to look a chat id up by hand. Telegram keeps a bot's messages for a day, and
// reading them here takes none away. Anyone who knows a bot's name can write to it, so the
// names are for a person to choose from, not to trust.
func TelegramWho(ctx context.Context, apiURL, token string) (TelegramBot, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var bot TelegramBot
	var me struct {
		Username string `json:"username"`
	}
	if err := telegramCall(ctx, apiURL, token, "getMe", nil, &me); err != nil {
		if strings.Contains(err.Error(), "Unauthorized") || strings.Contains(err.Error(), "Not Found") {
			return bot, errors.New("Telegram does not know this token. Copy it again from @BotFather")
		}
		return bot, err
	}
	bot.Username = plainName(me.Username)
	type chat struct {
		ID        int64  `json:"id"`
		Type      string `json:"type"`
		Title     string `json:"title"`
		Username  string `json:"username"`
		FirstName string `json:"first_name"`
		LastName  string `json:"last_name"`
	}
	type holder struct {
		Chat *chat `json:"chat"`
	}
	var updates []struct {
		Message      *holder `json:"message"`
		Edited       *holder `json:"edited_message"`
		ChannelPost  *holder `json:"channel_post"`
		MyChatMember *holder `json:"my_chat_member"`
	}
	if err := telegramCall(ctx, apiURL, token, "getUpdates", map[string]any{"limit": 100}, &updates); err != nil {
		if strings.Contains(err.Error(), "webhook") || strings.Contains(err.Error(), "Conflict") {
			return bot, errors.New("another program is reading this bot's messages, so they cannot be read here. Make a bot only for SecondKey, or type the chat id")
		}
		return bot, err
	}
	seen := map[int64]bool{}
	for i := len(updates) - 1; i >= 0; i-- { // the newest first
		u := updates[i]
		for _, h := range []*holder{u.Message, u.Edited, u.ChannelPost, u.MyChatMember} {
			if h == nil || h.Chat == nil || h.Chat.ID == 0 || seen[h.Chat.ID] {
				continue
			}
			seen[h.Chat.ID] = true
			c := h.Chat
			name := plainName(strings.TrimSpace(c.FirstName + " " + c.LastName))
			if c.Type != "private" {
				name = plainName(c.Title) + " (a group)"
			}
			if u := plainName(c.Username); u != "" {
				name = strings.TrimSpace(name + " @" + u)
			}
			bot.Chats = append(bot.Chats, TelegramChat{ID: c.ID, Name: name})
		}
	}
	return bot, nil
}

// plainName makes a name from Telegram safe to print: anyone may have chosen it.
func plainName(s string) string {
	s = strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return -1
		}
		return r
	}, s)
	if r := []rune(s); len(r) > 60 {
		s = string(r[:60]) + "…"
	}
	return strings.TrimSpace(s)
}

// PushClient sends to push services; a test swaps it for one that trusts its own server.
var PushClient = http.DefaultClient

// ErrGone: the push service no longer knows the subscription, so it should be forgotten.
var ErrGone = errors.New("the device no longer takes notifications")

// WebPush sends a message to one device that installed the approval site on its home screen.
// The message is encrypted to the device: the push service carries it and cannot read it.
func WebPush(ctx context.Context, t wire.PushTarget, m Message, ttl time.Duration) error {
	sub := &webpush.Subscription{Endpoint: t.Endpoint, P256dh: t.P256dh, Auth: t.Auth}
	fields := map[string]any{"title": m.Title, "body": m.Body, "url": m.Link, "ack": m.Ack}
	if m.Replace {
		fields["replace"] = true
	}
	payload, _ := json.Marshal(fields)
	body, err := webpush.Encrypt(sub, payload)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, t.Endpoint, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("Content-Encoding", "aes128gcm")
	req.Header.Set("TTL", fmt.Sprint(int(ttl/time.Second)))
	req.Header.Set("Urgency", "high")
	req.Header.Set("Authorization", t.Authorization)
	res, err := PushClient.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err // the address names the device; keep it out of logs
		}
		return fmt.Errorf("push: %v", err)
	}
	defer res.Body.Close()
	switch {
	case res.StatusCode == http.StatusNotFound || res.StatusCode == http.StatusGone:
		return ErrGone
	case res.StatusCode >= 300:
		raw, _ := io.ReadAll(io.LimitReader(res.Body, 512))
		return fmt.Errorf("push service answered %s %s", res.Status, strings.TrimSpace(string(raw)))
	}
	return nil
}
