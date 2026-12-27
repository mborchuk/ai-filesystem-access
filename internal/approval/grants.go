package approval

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/mborchuk/ai-filesystem-access/internal/config"
)

// Grant is temporary access that the user approved. It is not part of the
// configuration: it expires by itself and can be revoked at any time.
type Grant struct {
	ID      string `json:"id"`
	Request string `json:"request"`
	Client  string `json:"client"`
	// Path is the real path that was approved. The grant is ignored when the
	// path no longer resolves to itself (e.g. it was replaced by a symlink).
	Path string `json:"path"`
	// Exact limits the grant to Path itself, never anything below it.
	Exact bool `json:"exact"`
	// Access is the approved profile, for display and for timed grants.
	Access string `json:"access"`
	// Operations restricts a single-use grant to the approved operation.
	Operations []string `json:"operations,omitempty"`
	Once       bool     `json:"once,omitempty"`
	// MaxChanges, if set, is how many entries may be created, changed, moved
	// or deleted under the grant. Changed is how many have been counted.
	MaxChanges int `json:"max_changes,omitempty"`
	Changed    int `json:"-"`
	// LimitedAccess replaces Access on disk when MaxChanges is set. Releases
	// that do not know the limit see no access and ignore the grant.
	LimitedAccess string    `json:"limited_access,omitempty"`
	Created       time.Time `json:"created"`
	Expires       time.Time `json:"expires"`
}

// GrantStore persists temporary grants as one JSON file each, inside the
// state directory (a hard boundary that no MCP operation can reach). Only the
// CLI creates grants; the server reads them and consumes single-use ones.
type GrantStore struct {
	dir string
	now func() time.Time
}

// NewGrantStore creates a store rooted at dir.
func NewGrantStore(dir string) *GrantStore { return &GrantStore{dir: dir, now: time.Now} }

var grantIDPattern = regexp.MustCompile(`^grt_[0-9a-f]{24}$`)

// ErrGrantNotFound is returned for unknown, revoked or already used grants.
var ErrGrantNotFound = errors.New("grant not found (it may have expired, been used or been revoked)")

func (s *GrantStore) path(id string) string { return filepath.Join(s.dir, id+".json") }

func (s *GrantStore) marker(id string) string { return filepath.Join(s.dir, id+".used") }

// Create stores g, valid for ttl from now.
func (s *GrantStore) Create(g Grant, ttl time.Duration) (*Grant, error) {
	if ttl <= 0 {
		return nil, errors.New("grant duration must be positive")
	}
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return nil, err
	}
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return nil, err
	}
	g.ID = "grt_" + hex.EncodeToString(b[:])
	g.Created = s.now().UTC()
	g.Expires = g.Created.Add(ttl)
	stored := g
	if g.MaxChanges != 0 {
		if g.MaxChanges < 0 || g.MaxChanges > MaxChangesLimit {
			return nil, fmt.Errorf("the change limit must be between 1 and %d", MaxChangesLimit)
		}
		stored.Access, stored.LimitedAccess = "", g.Access
	}
	data, err := json.MarshalIndent(stored, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := config.WriteFileAtomic(s.path(g.ID), data, 0o600); err != nil {
		return nil, err
	}
	return &g, nil
}

// Active returns the unexpired grants of client ("" for every client),
// newest first. Unreadable, malformed or insecurely owned files are ignored,
// which can only reduce access.
func (s *GrantStore) Active(client string) []Grant {
	files, _ := filepath.Glob(filepath.Join(s.dir, "grt_*.json"))
	var out []Grant
	for _, f := range files {
		if config.CheckFilePermissions(f) != nil {
			continue
		}
		data, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		var g Grant
		if json.Unmarshal(data, &g) != nil || g.ID != strings.TrimSuffix(filepath.Base(f), ".json") || !grantIDPattern.MatchString(g.ID) {
			continue
		}
		if (g.MaxChanges != 0) != (g.LimitedAccess != "") || g.MaxChanges < 0 {
			continue
		}
		if g.MaxChanges > 0 {
			g.Access, g.LimitedAccess = g.LimitedAccess, ""
			g.Changed = s.changed(g.ID)
		}
		if g.Once && exists(s.marker(g.ID)) {
			continue
		}
		if !s.now().Before(g.Expires) || (client != "" && g.Client != client) {
			continue
		}
		out = append(out, g)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Created.After(out[j].Created) })
	return out
}

// Revoke deletes a grant.
func (s *GrantStore) Revoke(id string) error {
	if !grantIDPattern.MatchString(id) {
		return ErrGrantNotFound
	}
	// Delete the record even if the grant is claimed: Restore must not bring a
	// revoked grant back.
	used := exists(s.marker(id))
	err := os.Remove(s.path(id))
	if errors.Is(err, fs.ErrNotExist) || (err == nil && used) {
		return ErrGrantNotFound
	}
	return err
}

// Claim consumes a single-use grant. It succeeds for exactly one of several
// concurrent requests.
func (s *GrantStore) Claim(id string) error {
	if !grantIDPattern.MatchString(id) {
		return ErrGrantNotFound
	}
	if claimMarker(s.marker(id)) != nil {
		return ErrGrantNotFound
	}
	// The grant may have been revoked or purged since the caller read it.
	if _, err := os.Lstat(s.path(id)); err != nil {
		_ = os.Remove(s.marker(id))
		return ErrGrantNotFound
	}
	return nil
}

// Restore undoes Claim. It is used only when the request stopped to ask for a
// further approval, so nothing was read or changed under the grant.
func (s *GrantStore) Restore(id string) {
	if grantIDPattern.MatchString(id) {
		_ = os.Remove(s.marker(id))
	}
}

// Purge removes used and expired grants and returns how many were deleted.
func (s *GrantStore) Purge() int {
	keep := s.Active("")
	files, _ := filepath.Glob(filepath.Join(s.dir, "grt_*"))
	n := 0
	for _, f := range files {
		id, _, _ := strings.Cut(filepath.Base(f), ".")
		if slices.ContainsFunc(keep, func(g Grant) bool { return g.ID == id }) {
			continue
		}
		if strings.HasSuffix(f, ".json") {
			if removeRecord(f, s.marker(id)) == nil {
				_ = os.Remove(s.counter(id))
				n++
			}
		} else if !exists(s.path(id)) {
			_ = os.Remove(f)
		}
	}
	return n
}
