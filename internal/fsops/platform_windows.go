//go:build windows

package fsops

import (
	"crypto/rand"
	"io/fs"
)

const openReadFlags = 0

// linkCount is not available from os.FileInfo on Windows; hard-link
// detection is therefore not enforced there (documented in SECURITY.md).
func linkCount(fs.FileInfo) uint64 { return 1 }

func randRead(b []byte) (int, error) { return rand.Read(b) }
