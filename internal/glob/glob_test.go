package glob

import "testing"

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
