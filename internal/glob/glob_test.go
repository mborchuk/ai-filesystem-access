package glob

import (
	"strings"
	"testing"
	"time"
)

func TestMatch(t *testing.T) {
	cases := []struct {
		p, s string
		fold bool
		want bool
	}{
		{"*.go", "a/b/c.go", false, true},
		{"*.go", "a/b/c.txt", false, false},
		{"**/*.go", "c.go", false, true},
		{"**/*.go", "a/b/c.go", false, true},
		{"src/**/test_*.py", "src/a/b/test_x.py", false, true},
		{"src/**/test_*.py", "lib/a/test_x.py", false, false},
		{"src/*.go", "src/a/b.go", false, false},
		{"*.GO", "x.go", true, true},
		{"**", "anything/at/all", false, true},
		{"a/**", "a", false, true},
		{"a/**/b", "a/b", false, true},
		{"a/**/**/b", "a/x/y/b", false, true},
		{"a/**/b/**/c", "a/b/x/b/y/c", false, true},
		{"a/**/b/**/c", "a/x/c", false, false},
		{"**/a", "a/b", false, false},
	}
	for _, c := range cases {
		if got := Match(c.p, c.s, c.fold); got != c.want {
			t.Errorf("Match(%q,%q)=%v", c.p, c.s, got)
		}
	}
	if Validate("[") == nil {
		t.Error("bad pattern accepted")
	}
}

// A pattern with many "**" must not take exponential time.
func TestMatchIsNotExponential(t *testing.T) {
	start := time.Now()
	if Match(strings.Repeat("**/a/", 100)+"zz", strings.Repeat("a/", 200)+"b", false) {
		t.Error("unexpected match")
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("took %v", d)
	}
}
