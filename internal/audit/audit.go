// Package audit writes structured, append-only JSON Lines audit events.
//
// Events never contain file contents, tokens or secret values: the Event
// type has no field that could carry them, and free-text fields are
// sanitized and truncated.
package audit

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"
)

// Event is one audit record.
type Event struct {
	Time          time.Time `json:"ts"`
	Client        string    `json:"client"`
	Session       string    `json:"session,omitempty"`
	Request       string    `json:"request"`
	Transport     string    `json:"transport,omitempty"`
	Tool          string    `json:"tool,omitempty"`
	Operation     string    `json:"operation"`
	RequestedPath string    `json:"requested_path,omitempty"`
	ResolvedPath  string    `json:"resolved_path,omitempty"`
	DestPath      string    `json:"destination_path,omitempty"`
	Decision      string    `json:"decision"` // allow | deny | error | approval_required | started; from the CLI: approved | denied | revoked
	Code          string    `json:"code,omitempty"`
	Reason        string    `json:"reason,omitempty"`
	Result        string    `json:"result,omitempty"` // ok | failed
	ErrorCategory string    `json:"error_category,omitempty"`
	DurationMS    int64     `json:"duration_ms"`
	Bytes         int64     `json:"bytes,omitempty"`
	Count         int       `json:"count,omitempty"`
	ApprovalID    string    `json:"approval_id,omitempty"`
	ClientInfo    string    `json:"client_info,omitempty"`
}

// Logger appends events to a rotating JSONL file.
type Logger struct {
	mu        sync.Mutex
	dir       string
	maxBytes  int64
	maxFiles  int
	retention time.Duration
	f         *os.File
	size      int64
	mirror    io.Writer
	disabled  bool
	closed    bool
	torn      bool // the last write stopped in the middle of a line
}

// DecisionStarted marks a record written before a request touches a file, when
// audit.required is set. The record with the result has the same request id.
const DecisionStarted = "started"

// ErrNotRecording is returned by Log when events are not kept.
var ErrNotRecording = errors.New("the audit log is turned off or closed")

// Options configure a Logger.
type Options struct {
	Dir           string
	MaxSizeMB     int
	MaxFiles      int
	RetentionDays int
	Mirror        io.Writer // optional (stderr)
	Disabled      bool
}

// FileName is the active audit file name.
const FileName = "audit.jsonl"

// Open creates or appends to the audit log in dir.
func Open(o Options) (*Logger, error) {
	l := &Logger{dir: o.Dir, maxBytes: int64(o.MaxSizeMB) << 20, maxFiles: o.MaxFiles,
		retention: time.Duration(o.RetentionDays) * 24 * time.Hour, mirror: o.Mirror, disabled: o.Disabled}
	if l.disabled {
		return l, nil
	}
	if err := os.MkdirAll(o.Dir, 0o700); err != nil {
		return nil, fmt.Errorf("audit: %w", err)
	}
	if err := l.openFile(); err != nil {
		return nil, err
	}
	l.prune()
	return l, nil
}

func (l *Logger) openFile() error {
	f, err := os.OpenFile(filepath.Join(l.dir, FileName), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("audit: %w", err)
	}
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return err
	}
	l.f, l.size = f, fi.Size()
	return nil
}

// Log writes an event. Failures are reported on stderr and returned; whether
// they stop the request is up to the caller (audit.required).
func (l *Logger) Log(e Event) error {
	if l == nil {
		return ErrNotRecording
	}
	if e.Time.IsZero() {
		e.Time = time.Now().UTC()
	}
	e.RequestedPath = Sanitize(e.RequestedPath, 1024)
	e.ResolvedPath = Sanitize(e.ResolvedPath, 1024)
	e.DestPath = Sanitize(e.DestPath, 1024)
	e.Reason = Sanitize(e.Reason, 512)
	e.ClientInfo = Sanitize(e.ClientInfo, 128)
	b, err := json.Marshal(e)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.mirror != nil {
		_, _ = l.mirror.Write(append([]byte("ai-filesystem-access audit: "), b...))
	}
	if l.disabled || l.closed {
		return ErrNotRecording
	}
	if l.f == nil { // an earlier rotation could not open the new file
		if err := l.openFile(); err != nil {
			fmt.Fprintf(os.Stderr, "ai-filesystem-access: audit write failed: %v\n", err)
			return err
		}
	}
	if l.maxBytes > 0 && l.size+int64(len(b)) > l.maxBytes {
		if err := l.rotate(); err != nil {
			return err
		}
	}
	if l.torn { // keep this event readable after a partial one
		b = append([]byte{'\n'}, b...)
	}
	n, err := l.f.Write(b)
	l.size += int64(n)
	if n > 0 {
		l.torn = n < len(b)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "ai-filesystem-access: audit write failed: %v\n", err)
	}
	return err
}

func (l *Logger) rotate() error {
	_ = l.f.Close()
	name := filepath.Join(l.dir, "audit-"+time.Now().UTC().Format("20060102T150405.000000000Z")+".jsonl")
	_ = os.Rename(filepath.Join(l.dir, FileName), name)
	if err := l.openFile(); err != nil {
		fmt.Fprintf(os.Stderr, "ai-filesystem-access: audit rotate failed: %v\n", err)
		l.f = nil
		return err
	}
	l.prune()
	return nil
}

// prune removes rotated files beyond maxFiles or older than retention.
func (l *Logger) prune() {
	files, _ := RotatedFiles(l.dir)
	cutoff := time.Now().Add(-l.retention)
	for i, f := range files { // newest first
		fi, err := os.Stat(f)
		if err != nil {
			continue
		}
		if (l.maxFiles > 0 && i >= l.maxFiles-1) || (l.retention > 0 && fi.ModTime().Before(cutoff)) {
			_ = os.Remove(f)
		}
	}
}

// Close flushes and closes the log.
func (l *Logger) Close() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.closed = true
	if l.f != nil {
		err := l.f.Close()
		l.f = nil
		return err
	}
	return nil
}

// RotatedFiles lists rotated audit files, newest first.
func RotatedFiles(dir string) ([]string, error) {
	m, err := filepath.Glob(filepath.Join(dir, "audit-*.jsonl"))
	if err != nil {
		return nil, err
	}
	sort.Sort(sort.Reverse(sort.StringSlice(m)))
	return m, nil
}

// Sanitize strips control characters and truncates s.
func Sanitize(s string, max int) string {
	if s == "" {
		return s
	}
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return '?'
		}
		return r
	}, s)
	if len(s) > max {
		s = s[:max] + "…"
	}
	return s
}

// Filter selects events when reading.
type Filter struct {
	Client string
	Since  time.Time
	Limit  int
}

// Read returns matching events, newest last, scanning the active and rotated files.
func Read(dir string, f Filter) ([]Event, error) {
	files, _ := RotatedFiles(dir)
	// oldest first
	sort.Strings(files)
	files = append(files, filepath.Join(dir, FileName))
	var out []Event
	for _, name := range files {
		fh, err := os.Open(name)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		sc := bufio.NewScanner(fh)
		sc.Buffer(make([]byte, 64<<10), 1<<20)
		for sc.Scan() {
			var e Event
			if json.Unmarshal(sc.Bytes(), &e) != nil {
				continue
			}
			if f.Client != "" && e.Client != f.Client {
				continue
			}
			if !f.Since.IsZero() && e.Time.Before(f.Since) {
				continue
			}
			out = append(out, e)
		}
		fh.Close()
	}
	if f.Limit > 0 && len(out) > f.Limit {
		out = out[len(out)-f.Limit:]
	}
	return out, nil
}
