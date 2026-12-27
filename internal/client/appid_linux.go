package client

import "errors"

// osInstalledApp: there is no menu bar app, and no Touch ID, on Linux.
func osInstalledApp(pid int, _ peerToken) error {
	return errors.New("Touch ID approval is only for the SecondKey app on a Mac")
}
