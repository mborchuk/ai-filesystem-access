//go:build windows

package config

import "io/fs"

// On Windows, ownership/ACL verification is not implemented; see SECURITY.md.
func ownedByCurrentUser(fs.FileInfo) bool { return true }
