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

// osInstalledApp says whether the process that connected, pid with the token the kernel gave
// for it then, runs the menu bar app exactly as the installer put it in /Applications. Its path
// proves nothing: an administrator's programs can write there. What counts is the kernel's word
// on the code: signed, with the hash the installer wrote down in /Library/SecondKey, which only
// root can change, and with the hardened runtime, so that no other code was loaded into it and
// nothing can attach to it.
//
// The kernel is asked about the token, not the process id. A program can connect, hand its end
// of the connection to another, and then become the app (exec): it keeps its process id and
// its start time, and under those it would pass for the app while the other program talks. The
// token counts each program a process has been, so the kernel refuses the old one.
func osInstalledApp(pid int, token peerToken) error {
	want, err := os.ReadFile(AppHashPath)
	if err != nil {
		return errors.New("SecondKey.app was not installed from the package, so the local agent cannot tell it from another program")
	}
	hash, err := hex.DecodeString(strings.TrimSpace(string(want)))
	if err != nil || len(hash) != 20 {
		return errors.New(AppHashPath + " does not hold an app's code hash")
	}
	flags, got, err := codeOf(pid, token)
	if err != nil {
		return err
	}
	if flags&csValid == 0 || flags&csRuntime == 0 || flags&(csGetTaskAllow|csDebugged) != 0 || !bytes.Equal(got, hash) {
		return errors.New("the program that asked is not the installed SecondKey app")
	}
	return nil
}

// codeOf is the kernel's word on the code a process runs: its signing flags and its code hash.
// It fails for a process that is no longer the program the token was given for.
func codeOf(pid int, token peerToken) (flags uint32, cdhash []byte, err error) {
	gone := errors.New("the program that asked cannot be checked: it is not the program that connected any more, or its connection could not be read")
	// The token's sixth number is the process id.
	if token == (peerToken{}) || pid <= 0 || token[5] != uint32(pid) {
		return 0, nil, gone
	}
	tok := uintptr(unsafe.Pointer(&token[0]))
	if _, _, e := unix.Syscall6(unix.SYS_CSOPS_AUDITTOKEN, uintptr(pid), csOpsStatus, uintptr(unsafe.Pointer(&flags)), 4, tok, 0); e != 0 {
		return 0, nil, gone
	}
	cdhash = make([]byte, 20)
	if _, _, e := unix.Syscall6(unix.SYS_CSOPS_AUDITTOKEN, uintptr(pid), csOpsCDHash, uintptr(unsafe.Pointer(&cdhash[0])), 20, tok, 0); e != 0 {
		return 0, nil, gone
	}
	return flags, cdhash, nil
}
