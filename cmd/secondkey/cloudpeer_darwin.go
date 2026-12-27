package main

import (
	"encoding/binary"
	"errors"
	"unsafe"

	"golang.org/x/sys/unix"
)

// From <sys/proc_info.h>.
const (
	procInfoCallPIDInfo   = 2
	procInfoCallPIDFDInfo = 3
	procPIDListFDs        = 1
	procPIDFDSocketInfo   = 3
	procFDTypeSocket      = 2
	sockInfoTCP           = 2
	// Where struct socket_fdinfo has what kind of socket it is, and a TCP socket's two ports:
	// after proc_fileinfo (24 bytes) and, in socket_info, vinfo_stat (136) and 96 bytes more.
	offSockKind  = 256
	offSockFPort = 264
	offSockLPort = 268
)

// children is every process's parent, as the kernel has it now.
func children() (map[int]int, error) {
	all, err := unix.SysctlKinfoProcSlice("kern.proc.all")
	if err != nil {
		return nil, err
	}
	parent := make(map[int]int, len(all))
	for i := range all {
		parent[int(all[i].Proc.P_pid)] = int(all[i].Eproc.Ppid)
	}
	return parent, nil
}

// holdsTCP says whether pid holds a TCP socket from its port local to the port remote. A
// process whose files cannot be read, as another account's, holds none as far as this knows.
func holdsTCP(pid, local, remote int) bool {
	fds := make([]byte, 8*4096)
	n, _, e := unix.Syscall6(unix.SYS_PROC_INFO, procInfoCallPIDInfo, uintptr(pid), procPIDListFDs, 0, uintptr(unsafe.Pointer(&fds[0])), uintptr(len(fds)))
	if e != 0 {
		return false
	}
	info := make([]byte, 1024)
	for i := 0; i+8 <= int(n); i += 8 {
		if binary.LittleEndian.Uint32(fds[i+4:]) != procFDTypeSocket {
			continue
		}
		fd := binary.LittleEndian.Uint32(fds[i:])
		got, _, e := unix.Syscall6(unix.SYS_PROC_INFO, procInfoCallPIDFDInfo, uintptr(pid), procPIDFDSocketInfo, uintptr(fd), uintptr(unsafe.Pointer(&info[0])), uintptr(len(info)))
		if e != 0 || int(got) < offSockLPort+4 || binary.LittleEndian.Uint32(info[offSockKind:]) != sockInfoTCP {
			continue
		}
		// The kernel keeps a port as the network writes it, high byte first.
		if int(binary.BigEndian.Uint16(info[offSockLPort:])) == local && int(binary.BigEndian.Uint16(info[offSockFPort:])) == remote {
			return true
		}
	}
	return false
}

var errNoProcesses = errors.New("the programs running on this Mac could not be listed")
