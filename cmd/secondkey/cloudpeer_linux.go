package main

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
)

// children is every process's parent, as /proc has it now.
func children() (map[int]int, error) {
	dirs, err := os.ReadDir("/proc")
	if err != nil {
		return nil, err
	}
	parent := map[int]int{}
	for _, d := range dirs {
		pid, err := strconv.Atoi(d.Name())
		if err != nil {
			continue
		}
		stat, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
		if err != nil {
			continue
		}
		// The fields start after the name, which is in brackets and may hold brackets itself.
		end := strings.LastIndexByte(string(stat), ')')
		if f := strings.Fields(string(stat[end+1:])); end > 0 && len(f) > 1 {
			if ppid, err := strconv.Atoi(f[1]); err == nil {
				parent[pid] = ppid
			}
		}
	}
	return parent, nil
}

// holdsTCP says whether pid holds a TCP socket from its port local to the port remote: the
// kernel's table names the socket, and the process's files are looked through for it.
func holdsTCP(pid, local, remote int) bool {
	table, err := os.ReadFile("/proc/net/tcp")
	if err != nil {
		return false
	}
	inode := ""
	for _, l := range strings.Split(string(table), "\n")[1:] {
		f := strings.Fields(l)
		if len(f) < 10 {
			continue
		}
		_, lp, ok1 := strings.Cut(f[1], ":")
		_, rp, ok2 := strings.Cut(f[2], ":")
		lport, err1 := strconv.ParseInt(lp, 16, 32)
		rport, err2 := strconv.ParseInt(rp, 16, 32)
		if ok1 && ok2 && err1 == nil && err2 == nil && int(lport) == local && int(rport) == remote {
			inode = f[9]
			break
		}
	}
	if inode == "" || inode == "0" {
		return false
	}
	fds, err := os.ReadDir(fmt.Sprintf("/proc/%d/fd", pid))
	if err != nil {
		return false
	}
	for _, fd := range fds {
		if to, err := os.Readlink(fmt.Sprintf("/proc/%d/fd/%s", pid, fd.Name())); err == nil && to == "socket:["+inode+"]" {
			return true
		}
	}
	return false
}

var errNoProcesses = errors.New("the programs running on this machine could not be listed")
