package client

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// The helper of the test below: it connects, waits for a byte, and becomes /bin/sleep.
func TestMain(m *testing.M) {
	if sock := os.Getenv("SECONDKEY_TEST_BECOME_ANOTHER"); sock != "" {
		c, err := net.Dial("unix", sock)
		if err != nil {
			os.Exit(3)
		}
		_, _ = c.Read(make([]byte, 1))
		_ = syscall.Exec("/bin/sleep", []string{"sleep", "30"}, nil)
		os.Exit(4)
	}
	os.Exit(m.Run())
}

// What Touch ID rests on (rule 12): the local agent hands the Touch ID keys to the installed
// app only. A program that connects and then becomes the app keeps its process id and its start
// time, so those name the app; the token the kernel gave at the connection does not.
func TestAProgramThatBecameAnotherIsNotTheOneThatConnected(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "sk")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	sock := filepath.Join(dir, "s")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	cmd := exec.Command(os.Args[0])
	cmd.Env = append(os.Environ(), "SECONDKEY_TEST_BECOME_ANOTHER="+sock)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	conn, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	uc := conn.(*net.UnixConn)
	_, pid, err := peerCred(uc)
	if err != nil || pid != cmd.Process.Pid {
		t.Fatalf("the peer: %d, %v; started %d", pid, err, cmd.Process.Pid)
	}
	token := peerTokenOf(uc)
	if token == (peerToken{}) {
		t.Fatal("the kernel gave no token for the program that connected")
	}
	before, err := readProc(pid)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := codeOf(pid, token); err != nil {
		t.Fatalf("while it is still the program that connected, it is not known: %v", err)
	}
	if _, _, err := codeOf(pid, peerToken{}); err == nil {
		t.Error("a connection with no token passed")
	}
	if _, _, err := codeOf(os.Getpid(), token); err == nil {
		t.Error("the token passed for another process")
	}

	// It becomes another program.
	if _, err := conn.Write([]byte{1}); err != nil {
		t.Fatal(err)
	}
	var now proc
	for i := 0; i < 200; i++ {
		if now, err = readProc(pid); err == nil && strings.HasSuffix(now.path, "/sleep") {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !strings.HasSuffix(now.path, "/sleep") {
		t.Fatalf("the helper did not become sleep: %+v", now)
	}
	// Why the process id is not enough: it and the start time are the same, and the kernel
	// answers for the new program under them.
	if now.start != before.start {
		t.Fatalf("the start time changed, from %d to %d", before.start, now.start)
	}
	var flags uint32
	if _, _, e := unix.Syscall6(unix.SYS_CSOPS, uintptr(pid), csOpsStatus, uintptr(unsafe.Pointer(&flags)), 4, 0, 0); e != 0 {
		t.Fatalf("asked by process id, the kernel does not answer for the new program: %v", e)
	}
	// With the token of the connection it does not.
	if _, _, err := codeOf(pid, token); err == nil {
		t.Fatal("a program that became another still passes as the one that connected")
	}
}
