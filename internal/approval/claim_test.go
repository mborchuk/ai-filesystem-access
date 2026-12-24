package approval

import (
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// race runs f from several goroutines at once and returns how many succeeded.
func race(f func() error) int {
	var ok atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for range 16 {
		wg.Go(func() {
			<-start
			if f() == nil {
				ok.Add(1)
			}
		})
	}
	close(start)
	wg.Wait()
	return int(ok.Load())
}

func TestConsumeSucceedsOnce(t *testing.T) {
	s := NewStore(t.TempDir(), time.Hour)
	for i := range 150 {
		r, err := s.Create(Request{Kind: KindOperation, Client: "a", Binding: "b"}, 0)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.Decide(r.ID, true); err != nil {
			t.Fatal(err)
		}
		if n := race(func() error { return s.Consume(r.ID, "a", "b") }); n != 1 {
			t.Fatalf("round %d: one approval was consumed %d times", i, n)
		}
		if got, err := s.Get(r.ID); err != nil || got.Status != StatusUsed {
			t.Fatalf("round %d: after use: %+v, %v; want status used", i, got, err)
		}
	}
}

func TestClaimSucceedsOnce(t *testing.T) {
	s := NewGrantStore(t.TempDir())
	for i := range 150 {
		g, err := s.Create(Grant{Client: "a", Path: "/x", Once: true}, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		if n := race(func() error { return s.Claim(g.ID) }); n != 1 {
			t.Fatalf("round %d: one grant was claimed %d times", i, n)
		}
	}
}

func TestGrantLifecycle(t *testing.T) {
	s := NewGrantStore(t.TempDir())
	create := func() string {
		t.Helper()
		g, err := s.Create(Grant{Client: "a", Path: "/x", Once: true}, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		return g.ID
	}

	// A claimed grant is not active; restoring it makes it usable once more.
	id := create()
	if err := s.Claim(id); err != nil {
		t.Fatal(err)
	}
	if n := len(s.Active("a")); n != 0 {
		t.Fatalf("%d active grants after a claim, want 0", n)
	}
	s.Restore(id)
	if n := len(s.Active("a")); n != 1 {
		t.Fatalf("%d active grants after a restore, want 1", n)
	}
	if err := s.Claim(id); err != nil {
		t.Fatal(err)
	}
	if err := s.Revoke(id); err != ErrGrantNotFound {
		t.Fatalf("revoking a used grant: %v, want ErrGrantNotFound", err)
	}

	// Restoring does not bring back a grant revoked while it was claimed.
	s.Restore(id)
	if n := len(s.Active("a")); n != 0 {
		t.Fatalf("%d active grants after a revoke, want 0", n)
	}
	if err := s.Claim(id); err != ErrGrantNotFound {
		t.Fatalf("claiming a revoked grant: %v, want ErrGrantNotFound", err)
	}

	// Purge deletes used grants, keeps active ones and leaves no markers.
	used, active := create(), create()
	if err := s.Claim(used); err != nil {
		t.Fatal(err)
	}
	if n := s.Purge(); n != 1 {
		t.Fatalf("purged %d grants, want 1", n)
	}
	if err := s.Claim(used); err != ErrGrantNotFound {
		t.Fatalf("claiming a purged grant: %v, want ErrGrantNotFound", err)
	}
	left, _ := filepath.Glob(filepath.Join(s.dir, "*"))
	if len(left) != 1 || filepath.Base(left[0]) != active+".json" {
		t.Fatalf("files after purge: %v, want only %s.json", left, active)
	}
}

// The marker decides, even when "used" could not be written to the request.
func TestMarkerMakesRequestUsed(t *testing.T) {
	s := NewStore(t.TempDir(), time.Hour)
	r, err := s.Create(Request{Kind: KindOperation, Client: "a", Binding: "b"}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Decide(r.ID, true); err != nil {
		t.Fatal(err)
	}
	if err := claimMarker(s.marker(r.ID)); err != nil {
		t.Fatal(err)
	}
	if got, err := s.Get(r.ID); err != nil || got.Status != StatusUsed {
		t.Fatalf("got %+v, %v; want status used", got, err)
	}
	if err := s.Consume(r.ID, "a", "b"); err != ErrUsed {
		t.Fatalf("consume: %v, want ErrUsed", err)
	}
}
