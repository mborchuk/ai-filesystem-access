//go:build !windows

package fsops

import (
	"crypto/rand"
	"io/fs"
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

func randRead(b []byte) (int, error) { return rand.Read(b) }
