//go:build !windows

package security

import (
	"syscall"
	"testing"
	"time"

	"github.com/mborchuk/ai-filesystem-access/internal/testenv"
)

func TestSpecialFiles(t *testing.T) {
	e := setup(t, "")
	fifo := e.P("work/pipe")
	if err := syscall.Mkfifo(fifo, 0o644); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := read(e, "a", fifo)
		done <- err
	}()
	select {
	case err := <-done:
		if testenv.Code(err) != "SPECIAL_FILE" {
			t.Fatalf("got %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("reading a FIFO blocked the server")
	}
	if _, err := read(e, "a", "/dev/zero"); err == nil {
		t.Fatal("read /dev/zero")
	}
}
