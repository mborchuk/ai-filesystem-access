package approval

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
)

// MaxChangesLimit bounds Grant.MaxChanges.
const MaxChangesLimit = 10000

// ErrChangeLimit is returned when a grant has too few changes left.
var ErrChangeLimit = errors.New("the change limit of this temporary access is reached")

// Left returns how many changes g still allows, and whether it has a limit.
func (g *Grant) Left() (n int, limited bool) {
	if g.MaxChanges == 0 {
		return 0, false
	}
	return max(0, g.MaxChanges-g.Changed), true
}

func (s *GrantStore) counter(id string) string { return filepath.Join(s.dir, id+".changes") }

// changed returns the number of changes counted for a grant. A counter that
// cannot be read counts as full, so it never allows a change.
func (s *GrantStore) changed(id string) int {
	fi, err := os.Lstat(s.counter(id))
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return 0
	case err != nil || !fi.Mode().IsRegular() || fi.Size() > MaxChangesLimit:
		return MaxChangesLimit
	}
	return int(fi.Size())
}

// Spend counts n changes against g before they are made. The counter is a file
// with one byte per change. Every caller appends first and then looks at the
// size, so concurrent servers can never allow more than the limit together.
// They can refuse a change that would just have fitted.
func (s *GrantStore) Spend(g *Grant, n int) error {
	if _, limited := g.Left(); !limited || n <= 0 {
		return nil
	}
	if !grantIDPattern.MatchString(g.ID) {
		return ErrGrantNotFound
	}
	if n > g.MaxChanges-s.changed(g.ID) { // do not use up what is left
		return ErrChangeLimit
	}
	f, err := os.OpenFile(s.counter(g.ID), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(bytes.Repeat([]byte{'.'}, n))
	fi, serr := f.Stat()
	if err = errors.Join(err, serr, f.Close()); err != nil {
		return err
	}
	if fi.Size() > int64(g.MaxChanges) {
		return ErrChangeLimit
	}
	// The grant may have been revoked or purged since the caller read it.
	if _, err := os.Lstat(s.path(g.ID)); err != nil {
		return ErrGrantNotFound
	}
	return nil
}
