// Package glob implements slash-separated glob matching with "**".
package glob

import (
	"path"
	"strings"
)

// Validate checks pattern syntax.
func Validate(pattern string) error {
	for _, seg := range strings.Split(pattern, "/") {
		if seg == "**" {
			continue
		}
		if _, err := path.Match(seg, ""); err != nil {
			return err
		}
	}
	return nil
}

// Match reports whether a slash-separated relative path matches pattern.
// A pattern without "/" matches the base name only. "**" matches zero or
// more path segments. When fold is set, matching is case-insensitive.
func Match(pattern, rel string, fold bool) bool {
	if fold {
		pattern, rel = strings.ToLower(pattern), strings.ToLower(rel)
	}
	if !strings.Contains(pattern, "/") {
		ok, _ := path.Match(pattern, path.Base(rel))
		return ok
	}
	return matchSegs(strings.Split(pattern, "/"), strings.Split(rel, "/"))
}

func matchSegs(p, s []string) bool {
	// ok[j] reports whether the pattern segments seen so far match s[:j]. One
	// pass per pattern segment keeps the cost at len(p)*len(s); trying every
	// split at each "**" would be exponential.
	ok := make([]bool, len(s)+1)
	ok[0] = true
	for _, seg := range p {
		if seg == "**" {
			for j := 1; j <= len(s); j++ {
				ok[j] = ok[j] || ok[j-1]
			}
			continue
		}
		for j := len(s); j > 0; j-- {
			ok[j] = ok[j-1]
			if ok[j] {
				ok[j], _ = path.Match(seg, s[j-1])
			}
		}
		ok[0] = false
	}
	return ok[len(s)]
}
