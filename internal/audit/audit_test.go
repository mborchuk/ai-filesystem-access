package audit

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLogReportsWhenNothingIsKept(t *testing.T) {
	off, err := Open(Options{Disabled: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := off.Log(Event{}); !errors.Is(err, ErrNotRecording) {
		t.Fatalf("disabled: %v", err)
	}
	l, err := Open(Options{Dir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Log(Event{}); err != nil {
		t.Fatal(err)
	}
	l.Close()
	if err := l.Log(Event{}); !errors.Is(err, ErrNotRecording) {
		t.Fatalf("closed: %v", err)
	}
}

func TestLogRecoversAfterFailures(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "audit")
	l, err := Open(Options{Dir: dir})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	l.f.Close() // writes fail now
	if err := l.Log(Event{Client: "lost"}); err == nil {
		t.Fatal("a failed write was not reported")
	}
	// As after a rotation that could not open the new file.
	l.f = nil
	if err := os.Rename(dir, dir+"-away"); err != nil {
		t.Fatal(err)
	}
	if err := l.Log(Event{Client: "lost"}); err == nil {
		t.Fatal("a missing directory was not reported")
	}
	if err := os.Rename(dir+"-away", dir); err != nil {
		t.Fatal(err)
	}
	// An event after a partial line stays readable.
	if err := os.WriteFile(filepath.Join(dir, FileName), []byte(`{"client":"par`), 0o600); err != nil {
		t.Fatal(err)
	}
	l.torn = true
	if err := l.Log(Event{Client: "kept"}); err != nil {
		t.Fatal(err)
	}
	evs, err := Read(dir, Filter{})
	if err != nil || len(evs) != 1 || evs[0].Client != "kept" {
		b, _ := os.ReadFile(filepath.Join(dir, FileName))
		t.Fatalf("%v %+v\n%s", err, evs, strings.TrimSpace(string(b)))
	}
}
