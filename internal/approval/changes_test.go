package approval

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestSpendNeverExceedsLimit(t *testing.T) {
	dir := t.TempDir()
	const limit = 25
	g, err := NewGrantStore(dir).Create(Grant{Client: "a", Path: "/x", Access: "read_write", MaxChanges: limit}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	var allowed atomic.Int64
	var wg sync.WaitGroup
	for i := range 40 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			st := NewGrantStore(dir) // like a separate server
			if n := 1 + i%3; st.Spend(g, n) == nil {
				allowed.Add(int64(n))
			}
		}()
	}
	wg.Wait()
	if n := allowed.Load(); n > limit || n == 0 {
		t.Fatalf("%d changes allowed, limit %d", n, limit)
	}
}

func TestSpendRefusalUsesNothing(t *testing.T) {
	st := NewGrantStore(t.TempDir())
	g, err := st.Create(Grant{Client: "a", Path: "/x", Access: "read_write", MaxChanges: 3}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if st.Spend(g, 4) != ErrChangeLimit || st.Spend(g, 3) != nil || st.Spend(g, 1) != ErrChangeLimit {
		t.Fatal("a refused request changed the count, or the limit was not applied")
	}
	if a := st.Active("a"); len(a) != 1 || a[0].Changed != 3 || a[0].Access != "read_write" {
		t.Fatalf("%+v", a)
	}
	if err := st.Revoke(g.ID); err != nil {
		t.Fatal(err)
	}
	st.Purge()
	if left, _ := filepath.Glob(filepath.Join(st.dir, "*")); len(left) != 0 {
		t.Fatalf("left behind: %v", left)
	}
}

func TestSpendFailsClosed(t *testing.T) {
	st := NewGrantStore(t.TempDir())
	g, err := st.Create(Grant{Client: "a", Path: "/x", Access: "read_write", MaxChanges: 3}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(st.counter(g.ID), 0o700); err != nil { // cannot be written
		t.Fatal(err)
	}
	if st.Spend(g, 1) == nil {
		t.Fatal("a change was allowed without being counted")
	}
	if left, _ := st.Active("a")[0].Left(); left != 0 {
		t.Fatalf("%d left with an unreadable count", left)
	}
}

// Releases without the limit read "access" and ignore the unknown keys. They
// must not find an access there.
func TestLimitedGrantIsNotReadableAsUnlimited(t *testing.T) {
	st := NewGrantStore(t.TempDir())
	g, err := st.Create(Grant{Client: "a", Path: "/x", Access: "read_write", MaxChanges: 3}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(st.path(g.ID))
	if !strings.Contains(string(b), `"access": ""`) {
		t.Fatalf("%s", b)
	}
	// A record whose limit was lost is ignored.
	b = []byte(strings.Replace(string(b), `"max_changes": 3`, `"max_changes": 0`, 1))
	if err := os.WriteFile(st.path(g.ID), b, 0o600); err != nil {
		t.Fatal(err)
	}
	if a := st.Active("a"); len(a) != 0 {
		t.Fatalf("%+v", a)
	}
	for _, n := range []int{-1, MaxChangesLimit + 1} {
		if _, err := st.Create(Grant{Client: "a", Path: "/x", Access: "read_write", MaxChanges: n}, time.Hour); err == nil {
			t.Fatalf("limit %d accepted", n)
		}
	}
}
