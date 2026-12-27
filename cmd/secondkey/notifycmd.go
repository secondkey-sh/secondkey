package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/secondkey-sh/secondkey/internal/client"
	"github.com/secondkey-sh/secondkey/internal/notify"
	"github.com/secondkey-sh/secondkey/internal/policy"
	"github.com/secondkey-sh/secondkey/internal/wire"
)

const notifyUsage = `usage: secondkey notify [test [phone|backup]]
       secondkey notify telegram-chat [--json] < token-file

Says how you are told that a request waits, and whether your phone has been showing its
notifications. test sends the fixed test notification, to the phones with SecondKey on their
Home Screen, to the backup (ntfy or Telegram), or to both, and says how each went. A phone has a
quarter of a minute to say it showed it; ntfy and Telegram cannot say.
To change the backup: sudo secondkey admin notify set ntfy | telegram --chat ID | none
telegram-chat finds the chat id that command needs: it reads a bot's token on standard input
and asks Telegram who has written to the bot in the last day. Press Start in a chat with the
bot first.`

func cmdNotify(args []string) error {
	f := client.NewFront(client.Home())
	switch {
	case len(args) == 0:
		rep, err := f.Call(&client.AgentRequest{Op: "notify.status"}, false)
		if err := agentErr(rep, err); err != nil {
			return err
		}
		if rep.Notify == nil {
			return errors.New("the local agent is older than this command; upgrade it")
		}
		printNotify(rep.Notify)
		return nil
	case args[0] == "test" && len(args) <= 2:
		channel := ""
		if len(args) == 2 {
			channel = args[1]
		}
		if channel != "" && channel != "phone" && channel != "backup" {
			return errors.New(notifyUsage)
		}
		fmt.Println("Sending the test; a phone has 15 seconds to say it showed it...")
		rep, err := f.Call(&client.AgentRequest{Op: "notify.test", Channel: channel}, false)
		if err := agentErr(rep, err); err != nil {
			return err
		}
		if len(rep.Sent) == 0 {
			return errors.New("nothing was sent: no phone takes notifications, and neither ntfy nor Telegram is set up")
		}
		bad := 0
		for _, s := range rep.Sent {
			line, ok := sentLine(s)
			say("%s\n", line)
			if !ok {
				bad++
			}
		}
		if bad > 0 {
			return fmt.Errorf("%d of %d did not go through", bad, len(rep.Sent))
		}
		return nil
	case args[0] == "telegram-chat" && (len(args) == 1 || len(args) == 2 && args[1] == "--json"):
		return telegramChat(len(args) == 2)
	case args[0] == "-h" || args[0] == "--help" || args[0] == "help":
		fmt.Println(notifyUsage)
		return nil
	}
	return errors.New(notifyUsage)
}

// telegramChat prints who wrote to the bot whose token is on standard input. The token is a
// secret, so it is never an argument, and it goes nowhere but to Telegram.
func telegramChat(asJSON bool) error {
	raw, err := io.ReadAll(io.LimitReader(os.Stdin, 4096))
	if err != nil {
		return fmt.Errorf("the bot token could not be read: %w", err)
	}
	token := strings.TrimSpace(string(raw))
	if !policy.TelegramToken(token) {
		return errors.New("that does not look like a bot token from @BotFather; give it on standard input")
	}
	bot, err := notify.TelegramWho(context.Background(), "https://api.telegram.org", token)
	if err != nil {
		return err
	}
	if asJSON {
		if bot.Chats == nil {
			bot.Chats = []notify.TelegramChat{}
		}
		return json.NewEncoder(os.Stdout).Encode(bot)
	}
	if len(bot.Chats) == 0 {
		return fmt.Errorf("nobody has written to @%s in the last day. In Telegram open https://t.me/%s, press Start, and run this again", bot.Username, bot.Username)
	}
	fmt.Printf("These wrote to @%s in the last day. Anyone who knows the bot's name can, so pick yours:\n", bot.Username)
	for _, c := range bot.Chats {
		say("  %d  %s\n", c.ID, c.Name)
	}
	return nil
}

// sentLine says how one test notification went, and whether that is good.
func sentLine(s wire.NotifySent) (string, bool) {
	switch s.Channel {
	case "phone":
		name := "the phone on " + s.Service + "'s push service"
		if s.Service == "" {
			name = "a phone"
		}
		switch {
		case s.Shown:
			return fmt.Sprintf("%s showed it after %.1f seconds", name, float64(s.AfterMS)/1000), true
		case s.Accepted:
			return name + ": the push service took it, but the phone did not say it showed it. If nothing appeared: on the approval site's Notifications page, tap Stop with Passkey, then turn notifications on again", false
		}
		return name + ": " + s.Error, false
	case "app":
		name := "the SecondKey app on " + showName(s.ID)
		if s.Accepted {
			return name + ": Apple took it. Apple cannot say whether the iPhone showed it: look", true
		}
		return name + ": " + s.Error, false
	case "ntfy", "telegram":
		name := map[string]string{"ntfy": "ntfy", "telegram": "Telegram"}[s.Channel]
		if s.Accepted {
			return name + " took it. It cannot say whether your phone showed it: look", true
		}
		return name + ": " + s.Error, false
	}
	return s.Channel + ": " + s.Error, s.Accepted
}

func printNotify(n *wire.NotifyStatus) {
	fmt.Println("A request that waits is announced like this:")
	for _, name := range n.Apps {
		fmt.Printf("  iPhone: the SecondKey app on %s, through Apple. Neither says whether the iPhone showed a notification\n", showName(name))
	}
	if len(n.Phones) == 0 && len(n.Apps) == 0 {
		fmt.Println("  phone:  none has SecondKey's notifications on. Turn them on in the SecondKey app on an iPhone, or from the Notifications page with SecondKey on the Home Screen")
	}
	for _, p := range n.Phones {
		line := "  phone:  on " + p.Service + "'s push service"
		switch {
		case p.Missed > 0 && p.Shown > 0:
			line += fmt.Sprintf("; it has NOT said it showed the last %d, the last one it showed was %s", p.Missed, ago(p.Shown))
		case p.Missed > 0:
			line += fmt.Sprintf("; it has NOT said it showed the last %d", p.Missed)
		case p.Shown > 0:
			line += "; it last showed one " + ago(p.Shown)
		default:
			line += "; nothing was sent to it yet"
		}
		fmt.Println(line)
	}
	// Apple says it took a notification for the app, never that the iPhone showed it.
	shows := "shows the notification, nobody is told"
	if len(n.Apps) > 0 {
		shows = "says it showed the notification, nobody else is told"
	}
	// Only a phone with the approval site says it showed a notification, so only that can
	// hold the backup back.
	when := "when no phone says it showed the approval site's notification"
	switch {
	case len(n.Phones) == 0 && len(n.Apps) > 0:
		when = "every time, with the app's notification: Apple does not say whether the iPhone showed that one"
	case len(n.Phones) == 0:
		when = "every time: no phone is told another way"
	}
	switch {
	case n.Ntfy && n.Telegram:
		fmt.Println("  backup: ntfy and Telegram, " + when)
	case n.Ntfy:
		fmt.Println("  backup: ntfy, " + when)
	case n.Telegram:
		fmt.Println("  backup: Telegram, " + when)
	case n.NtfyKept:
		fmt.Println("  backup: none. When no phone " + shows + ". An ntfy topic is kept: sudo secondkey admin notify set ntfy")
	default:
		fmt.Println("  backup: none. When no phone " + shows + ". sudo secondkey admin notify set ntfy")
	}
	fmt.Println("Test it: secondkey notify test")
}

// ago says how long ago a Unix time was, roughly.
func ago(unix int64) string {
	d := time.Since(time.Unix(unix, 0))
	switch {
	case d < time.Minute:
		return "just now"
	case d < time.Hour:
		return fmt.Sprintf("%d min ago", int(d/time.Minute))
	case d < 48*time.Hour:
		return fmt.Sprintf("%d h ago", int(d/time.Hour))
	}
	return fmt.Sprintf("%d days ago", int(d/(24*time.Hour)))
}
