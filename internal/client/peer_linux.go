package client

import (
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// peerCred returns the user id and the process id of the process on the other end of a Unix
// socket, as the kernel recorded them when it connected.
func peerCred(c *net.UnixConn) (uid uint32, pid int, err error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return 0, 0, err
	}
	var cerr error
	if err := raw.Control(func(fd uintptr) {
		var cred *unix.Ucred
		if cred, cerr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED); cerr == nil {
			uid, pid = cred.Uid, int(cred.Pid)
		}
	}); err != nil {
		return 0, 0, err
	}
	return uid, pid, cerr
}

// peerTokenOf: Linux has no such name for a process. Nothing here asks for one: there is no
// menu bar app to tell from another program.
func peerTokenOf(*net.UnixConn) peerToken { return peerToken{} }

// osReadProc reads one process from /proc.
func osReadProc(pid int) (proc, error) {
	stat, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return proc{}, err
	}
	// The name is in brackets and may hold spaces and brackets of its own: the fields start
	// after the last closing one.
	open, end := strings.IndexByte(string(stat), '('), strings.LastIndexByte(string(stat), ')')
	if open < 0 || end < open {
		return proc{}, errors.New("odd /proc stat")
	}
	f := strings.Fields(string(stat[end+1:]))
	if len(f) < 20 {
		return proc{}, errors.New("odd /proc stat")
	}
	p := proc{pid: pid, name: string(stat[open+1 : end])}
	p.ppid, _ = strconv.Atoi(f[1])
	p.start, _ = strconv.ParseInt(f[19], 10, 64)
	status, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return proc{}, err
	}
	for _, l := range strings.Split(string(status), "\n") {
		if v, ok := strings.CutPrefix(l, "Uid:"); ok {
			if u := strings.Fields(v); len(u) > 1 {
				n, _ := strconv.ParseUint(u[1], 10, 32)
				p.uid = uint32(n)
			}
		}
	}
	p.path, _ = os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
	return p, nil
}
