package client

import (
	"time"

	"golang.org/x/sys/unix"
)

// contNow reads a clock that keeps counting while the machine sleeps and does not move when the
// wall clock is set. On macOS that is CLOCK_MONOTONIC (Go's own monotonic clock stops in sleep).
func contNow() time.Duration {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		panic(err)
	}
	return time.Duration(ts.Nano())
}
