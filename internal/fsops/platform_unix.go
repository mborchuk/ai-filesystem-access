//go:build !windows

package fsops

import (
	"crypto/rand"
	"io/fs"
	"os"
	"syscall"
)

// openReadFlags adds O_NONBLOCK so that a FIFO swapped in after validation
// cannot block the server; regular files ignore the flag.
const openReadFlags = syscall.O_NONBLOCK

func linkCount(fi fs.FileInfo) uint64 {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return uint64(st.Nlink)
	}
	return 1
}

// errDirNotEmpty is the platform's "directory not empty" error.
var errDirNotEmpty error = syscall.ENOTEMPTY

// openLinkCount returns the number of hard links of an open file.
func openLinkCount(_ *os.File, fi fs.FileInfo) uint64 { return linkCount(fi) }

func randRead(b []byte) (int, error) { return rand.Read(b) }
