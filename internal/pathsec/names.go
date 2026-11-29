package pathsec

import (
	"runtime"
	"strings"

	"golang.org/x/text/cases"
	"golang.org/x/text/unicode/norm"
)

var folder = cases.Fold()

// FoldName normalizes a file name for comparison: NFC normalization plus
// full Unicode case folding.
func FoldName(s string) string { return folder.String(norm.NFC.String(s)) }

// NormName normalizes a file name to NFC without case folding.
func NormName(s string) string { return norm.NFC.String(s) }

// NameEqual compares names, case-insensitively when fold is set.
func NameEqual(a, b string, fold bool) bool {
	if fold {
		return FoldName(a) == FoldName(b)
	}
	return NormName(a) == NormName(b)
}

// DefaultCaseInsensitive reports whether the platform's default filesystems
// are case-insensitive (APFS/HFS+ default, NTFS). It is used only for
// name-based matching of paths that do not exist yet; existing paths are
// always matched by file identity.
func DefaultCaseInsensitive() bool {
	return runtime.GOOS == "darwin" || runtime.GOOS == "windows"
}

// SplitClean splits a cleaned absolute path into names (without volume).
func SplitClean(p string) []string {
	var out []string
	for _, s := range splitPath(p) {
		if s != "" {
			out = append(out, s)
		}
	}
	if runtime.GOOS == "windows" && len(out) > 0 && strings.HasSuffix(out[0], ":") {
		out = out[1:]
	}
	return out
}
