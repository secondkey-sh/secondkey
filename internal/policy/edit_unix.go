//go:build unix

package policy

import (
	"os"
	"syscall"
)

// keepOwner gives the new file the old one's owner, which matters when root edits a file the
// signer's account owns.
func keepOwner(path string, old os.FileInfo) error {
	st, ok := old.Sys().(*syscall.Stat_t)
	if !ok || (int(st.Uid) == os.Geteuid() && int(st.Gid) == os.Getegid()) {
		return nil
	}
	return os.Chown(path, int(st.Uid), int(st.Gid))
}
