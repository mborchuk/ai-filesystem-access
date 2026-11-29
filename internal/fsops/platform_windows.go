//go:build windows

package fsops

import (
	"crypto/rand"
	"io/fs"
	"os"
	"syscall"
)

const openReadFlags = 0

// errDirNotEmpty is ERROR_DIR_NOT_EMPTY, which Windows returns when removing a
// non-empty directory (syscall.ENOTEMPTY is a Unix value Go invents on Windows).
var errDirNotEmpty error = syscall.Errno(145)

// linkCount is not available from os.FileInfo on Windows; checks that need it
// use openLinkCount on an open handle instead.
func linkCount(fs.FileInfo) uint64 { return 1 }

// openLinkCount returns the number of hard links of an open file. On failure
// it returns a value above one so the hard-link policy fails closed.
func openLinkCount(f *os.File, _ fs.FileInfo) uint64 {
	var info syscall.ByHandleFileInformation
	if err := syscall.GetFileInformationByHandle(syscall.Handle(f.Fd()), &info); err != nil {
		return 2
	}
	return uint64(info.NumberOfLinks)
}

func randRead(b []byte) (int, error) { return rand.Read(b) }
