package client

import (
	"bytes"
	"encoding/hex"
	"errors"
	"os"
	"strings"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Code-signing flags of a running process, from <kern/cs_blobs.h>.
const (
	csOpsStatus    = 0
	csOpsCDHash    = 5
	csValid        = 0x00000001
	csGetTaskAllow = 0x00000004
	csRuntime      = 0x00010000
	csDebugged     = 0x10000000
)

// osInstalledApp says whether pid runs the menu bar app exactly as the installer put it in
// /Applications. Its path proves nothing: an administrator's programs can write there. What
// counts is the kernel's word on the code: signed, with the hash the installer wrote down in
// /Library/SecondKey, which only root can change, and with the hardened runtime, so that no
// other code was loaded into it and nothing can attach to it.
func osInstalledApp(pid int) error {
	want, err := os.ReadFile(AppHashPath)
	if err != nil {
		return errors.New("SecondKey.app was not installed from the package, so the local agent cannot tell it from another program")
	}
	hash, err := hex.DecodeString(strings.TrimSpace(string(want)))
	if err != nil || len(hash) != 20 {
		return errors.New(AppHashPath + " does not hold an app's code hash")
	}
	var flags uint32
	if _, _, e := unix.Syscall6(unix.SYS_CSOPS, uintptr(pid), csOpsStatus, uintptr(unsafe.Pointer(&flags)), 4, 0, 0); e != 0 {
		return errors.New("the program that asked cannot be checked")
	}
	if flags&csValid == 0 || flags&csRuntime == 0 || flags&(csGetTaskAllow|csDebugged) != 0 {
		return errors.New("the program that asked is not the installed SecondKey app")
	}
	got := make([]byte, 20)
	if _, _, e := unix.Syscall6(unix.SYS_CSOPS, uintptr(pid), csOpsCDHash, uintptr(unsafe.Pointer(&got[0])), 20, 0, 0); e != 0 {
		return errors.New("the program that asked cannot be checked")
	}
	if !bytes.Equal(got, hash) {
		return errors.New("the program that asked is not the installed SecondKey app")
	}
	return nil
}
