package config

import (
	"fmt"
	"runtime"
	"strings"
)

// FromFolders builds the policy for a client whose folders were chosen in an
// app's settings instead of a configuration file: read is read-only, write
// also allows creating and changing files but not deleting them. A folder in
// both lists is writable. Everything else keeps the secure defaults.
//
// Permission requests are off: approving one would save a configuration file,
// which would then replace the chosen folders.
func FromFolders(client string, read, write []string, knownOps []string) (*Config, error) {
	off := false
	cl := &Client{Enabled: true, Description: "Folders chosen in the app's settings", AllowPermissionRequests: &off, Directories: []DirRule{}}
	seen := map[string]bool{}
	add := func(paths []string, access Access) error {
		for _, p := range paths {
			dir, err := ExpandPath(p)
			if err != nil {
				return fmt.Errorf("folder %q: %w", p, err)
			}
			key := dir
			if runtime.GOOS == "darwin" || runtime.GOOS == "windows" {
				key = strings.ToLower(key)
			}
			if !seen[key] {
				seen[key] = true
				cl.Directories = append(cl.Directories, DirRule{Path: dir, Access: access})
			}
		}
		return nil
	}
	if err := add(write, AccessReadWriteNoDelete); err != nil {
		return nil, err
	}
	if err := add(read, AccessReadOnly); err != nil {
		return nil, err
	}
	c := Default()
	c.Clients[client] = cl
	return c, c.Validate(knownOps)
}
