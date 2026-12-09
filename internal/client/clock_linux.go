package client

import (
	"time"

	"golang.org/x/sys/unix"
)

// contNow reads a clock that keeps counting while the machine sleeps and does not move when the
// wall clock is set. On Linux that is CLOCK_BOOTTIME.
func contNow() time.Duration {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts); err != nil {
		panic(err)
	}
	return time.Duration(ts.Nano())
}
