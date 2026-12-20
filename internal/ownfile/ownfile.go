// Package ownfile replaces files in folders that belong to another account.
//
// Root edits the settings of SecondKey's hidden accounts for them: the policy, the local agent's
// config.toml, its list of passkeys, the host keys it remembers. Those folders belong to the
// accounts, so a service that was taken over can put anything in them, a link to a file of
// root's included. Written or given away by its name, such a link would hand that file to the
// account. So the new text goes into a file made here under a name nobody can have put there
// first, its owner and mode are set on the open file and never by name, and a file that is a
// link is not read as if it were the account's own.
package ownfile

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

// Read reads a file that must be a plain one with one name: not a link of either kind.
func Read(path string) ([]byte, os.FileInfo, error) {
	// Nonblocking, so that a pipe put there does not hold root up.
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		if st, lerr := os.Lstat(path); lerr == nil && st.Mode()&os.ModeSymlink != 0 {
			return nil, nil, errLink(path)
		}
		return nil, nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, nil, err
	}
	if sys, ok := st.Sys().(*syscall.Stat_t); !st.Mode().IsRegular() || (ok && sys.Nlink != 1) {
		return nil, nil, errLink(path)
	}
	b, err := io.ReadAll(f)
	return b, st, err
}

func errLink(path string) error {
	return fmt.Errorf("%s is a link to another file, or not a file at all, so it was left alone. SecondKey does not make it so: find out who did, and put the file itself there", path)
}

// Replace puts b in place of path with this mode. owner is whose the new file is to be, as the
// old file or its folder says; nil leaves it with whoever runs this. check, if there is one,
// looks at the new file before it is given away and put in place; its error stops the change.
func Replace(path string, b []byte, mode os.FileMode, owner os.FileInfo, check func(tmp string) error) (err error) {
	// CreateTemp makes a file that was not there, under a random name, and follows no link.
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".new-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer func() {
		f.Close()
		if err != nil {
			os.Remove(tmp)
		}
	}()
	if _, err = f.Write(b); err != nil {
		return err
	}
	if check != nil {
		if err = check(tmp); err != nil {
			return err
		}
	}
	if err = f.Chmod(mode.Perm()); err != nil {
		return err
	}
	if owner != nil {
		var now os.FileInfo
		if now, err = f.Stat(); err != nil {
			return err
		}
		have, ok := now.Sys().(*syscall.Stat_t)
		want, ok2 := owner.Sys().(*syscall.Stat_t)
		if ok && ok2 && (have.Uid != want.Uid || have.Gid != want.Gid) {
			if err = f.Chown(int(want.Uid), int(want.Gid)); err != nil {
				return fmt.Errorf("could not give %s to the account it belongs to: %w", path, err)
			}
		}
	}
	err = os.Rename(tmp, path)
	return err
}
