package approval

import (
	"errors"
	"io/fs"
	"os"
)

// Single use is enforced by a marker file next to the record. Creating it with
// O_EXCL succeeds for exactly one caller on every platform. Renaming the record
// does not: on Windows two callers can both open it before either renames it,
// and a record that is moved back can be claimed again by a caller that read
// it earlier. The marker therefore stays until the record itself is deleted.

// claimMarker creates marker, and fails if it exists.
func claimMarker(marker string) error {
	f, err := os.OpenFile(marker, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	return f.Close()
}

// exists reports whether path exists. Any error other than "not found" counts
// as existing, so that a marker that cannot be checked never allows a use.
func exists(path string) bool {
	_, err := os.Lstat(path)
	return !errors.Is(err, fs.ErrNotExist)
}

// removeRecord deletes a record and then its marker. The marker stays when the
// record could not be deleted, which would otherwise become usable again.
func removeRecord(record, marker string) error {
	if err := os.Remove(record); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err := os.Remove(marker); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}
