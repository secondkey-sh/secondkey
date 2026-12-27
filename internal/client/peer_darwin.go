package client

import (
	"errors"
	"net"
	"unsafe"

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
		var cred *unix.Xucred
		if cred, cerr = unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED); cerr != nil {
			return
		}
		uid = cred.Uid
		pid, cerr = unix.GetsockoptInt(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERPID)
	}); err != nil {
		return 0, 0, err
	}
	return uid, pid, cerr
}

// peerTokenOf returns the audit token of the process on the other end of a Unix socket, as the
// kernel recorded it when it connected, or zeros if it cannot be read.
func peerTokenOf(c *net.UnixConn) (tok peerToken) {
	raw, err := c.SyscallConn()
	if err != nil {
		return peerToken{}
	}
	ok := false
	_ = raw.Control(func(fd uintptr) {
		size := uint32(unsafe.Sizeof(tok))
		_, _, e := unix.Syscall6(unix.SYS_GETSOCKOPT, fd, unix.SOL_LOCAL, unix.LOCAL_PEERTOKEN,
			uintptr(unsafe.Pointer(&tok[0])), uintptr(unsafe.Pointer(&size)), 0)
		ok = e == 0 && size == uint32(unsafe.Sizeof(tok))
	})
	if !ok {
		return peerToken{}
	}
	return tok
}

// osReadProc reads one process from the kernel. Both calls work for another account's
// processes, so the agent can read them from its own hidden account.
func osReadProc(pid int) (proc, error) {
	k, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if err != nil {
		return proc{}, err
	}
	if int(k.Proc.P_pid) != pid {
		return proc{}, errors.New("no such process")
	}
	p := proc{
		pid: pid, ppid: int(k.Eproc.Ppid), uid: k.Eproc.Ucred.Uid,
		start: k.Proc.P_starttime.Sec*1_000_000 + int64(k.Proc.P_starttime.Usec),
		name:  unix.ByteSliceToString(k.Proc.P_comm[:]),
	}
	// proc_pidpath, which is proc_info(PROC_INFO_CALL_PIDINFO, pid, PROC_PIDPATHINFO).
	buf := make([]byte, 4096)
	if _, _, e := unix.Syscall6(unix.SYS_PROC_INFO, 2, uintptr(pid), 11, 0, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf))); e == 0 {
		p.path = unix.ByteSliceToString(buf)
	}
	return p, nil
}
