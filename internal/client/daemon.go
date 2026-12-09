package client

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// StartDaemon launches the renewal loop in the background unless one is already running.
func (c *Client) StartDaemon() error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	logf, err := os.OpenFile(filepath.Join(c.Home, "daemon.log"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer logf.Close()
	cmd := exec.Command(self, "daemon")
	cmd.Env = append(os.Environ(), "SECONDKEY_HOME="+c.Home)
	cmd.Stdout, cmd.Stderr = logf, logf
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return err
	}
	return cmd.Process.Release()
}

// RunDaemon renews certificates while grants are live and deletes keys when they end. It exits
// when no grant is left, or at once if another daemon holds the lock.
func (c *Client) RunDaemon() error {
	lock, err := os.OpenFile(filepath.Join(c.Home, "daemon.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return nil
	}
	logf := func(format string, a ...any) {
		fmt.Printf("%s "+format+"\n", append([]any{time.Now().Format(time.RFC3339)}, a...)...)
	}
	for {
		c.sweep()
		grants := c.Grants()
		if len(grants) == 0 {
			return nil
		}
		sleep := 15 * time.Second
		for _, l := range grants {
			issued, exp, err := c.certWindow(l.ID)
			life := exp.Sub(issued)
			if err != nil || time.Until(exp) < life/2 {
				if err := c.Renew(l.ID); err != nil {
					logf("renew %s: %v", l.ID, err)
				} else {
					logf("renewed %s", l.ID)
				}
				issued, exp, err = c.certWindow(l.ID)
				life = exp.Sub(issued)
			}
			if err == nil {
				sleep = min(sleep, max(life/4, 500*time.Millisecond))
			} else {
				sleep = time.Second
			}
		}
		time.Sleep(sleep)
	}
}

// sweep deletes the keys of grants whose end time has passed.
func (c *Client) sweep() {
	entries, _ := os.ReadDir(filepath.Join(c.Home, "grants"))
	live := map[string]bool{}
	for _, l := range c.Grants() {
		live[l.ID] = true
	}
	changed := false
	for _, e := range entries {
		if live[e.Name()] {
			continue
		}
		// Only folders named as grants are: anything else in there was not put there by this
		// program, and is left alone.
		if dir, err := c.grantDir(e.Name()); err == nil {
			_ = os.RemoveAll(dir)
			changed = true
		}
	}
	if changed {
		_ = c.WriteSSHConfig()
	}
	// Keys of requests that were never answered or never picked up.
	c.prune(filepath.Join(c.Home, "pending"), "", 24*time.Hour)
	c.prune(c.Home, "new-", time.Hour)
}

func (c *Client) prune(dir, prefix string, age time.Duration) {
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		info, err := e.Info()
		if err == nil && e.IsDir() && strings.HasPrefix(e.Name(), prefix) && (prefix != "" || dir != c.Home) && time.Since(info.ModTime()) > age {
			_ = os.RemoveAll(filepath.Join(dir, e.Name()))
		}
	}
}
