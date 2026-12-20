package main

import (
	"fmt"

	"github.com/secondkey-sh/secondkey/internal/wire"
)

// What an agent, the broker or a file wrote is shown in a person's terminal, which obeys more than
// it shows: an escape code in a command or an error could clear a line, move the cursor or turn
// the order of the letters round, and the person would read something else than what is there.
// So text with words from outside goes through showText, by itself or with say. A name that
// should be one plain word goes through showName.

// showText is s with every control and direction character replaced by a mark, or taken out;
// line breaks and tabs stay.
func showText(s string) string { return wire.PlainText(s) }

// say prints text with words from outside in it.
func say(format string, a ...any) { fmt.Print(showText(fmt.Sprintf(format, a...))) }
