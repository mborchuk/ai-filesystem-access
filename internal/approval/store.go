// Package approval implements the local, administrator-controlled approval
// workflow for destructive operations and permission requests.
//
// An AI client can only *create* pending requests. Approval happens out of
// band, by the human, through the ai-filesystem-access CLI on an interactive terminal.
// The approval store lives inside the ai-filesystem-access state directory, which is a
// hard boundary that no MCP operation can read or write. An approval is bound
// to the exact client, operation, resolved paths and parameters (a SHA-256
// binding) and can be consumed exactly once before it expires. No
// AI-generated confirmation string is ever accepted as approval.
package approval

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Kinds of requests.
const (
	KindOperation  = "operation"
	KindPermission = "permission"
	// KindAccess is created by the server when a client with ask_for_access
	// touches a path that no rule covers.
	KindAccess = "access"
)

// Statuses.
const (
	StatusPending  = "pending"
	StatusApproved = "approved"
	StatusDenied   = "denied"
	StatusUsed     = "used"
)

// Request is a pending or decided approval request.
type Request struct {
	ID              string            `json:"id"`
	Kind            string            `json:"kind"`
	Client          string            `json:"client"`
	Operation       string            `json:"operation,omitempty"`
	Paths           []string          `json:"paths"`
	Params          map[string]string `json:"params,omitempty"`
	Triggers        []string          `json:"triggers,omitempty"`
	Binding         string            `json:"binding,omitempty"`
	RequestedAccess string            `json:"requested_access,omitempty"`
	// Exact is true when the request covers only the path itself, not a tree.
	Exact   bool       `json:"exact,omitempty"`
	Reason  string     `json:"reason,omitempty"`
	Status  string     `json:"status"`
	Created time.Time  `json:"created"`
	Expires time.Time  `json:"expires"`
	Decided *time.Time `json:"decided,omitempty"`
}

// Store persists requests as one JSON file each.
type Store struct {
	dir string
	ttl time.Duration
	now func() time.Time
}

// NewStore creates a store rooted at dir.
func NewStore(dir string, ttl time.Duration) *Store {
	return &Store{dir: dir, ttl: ttl, now: time.Now}
}

var idPattern = regexp.MustCompile(`^apr_[0-9a-f]{24}$`)

// ValidID reports whether id has the expected shape (prevents path injection).
func ValidID(id string) bool { return idPattern.MatchString(id) }

// Errors.
var (
	ErrNotFound      = errors.New("approval request not found")
	ErrNotApproved   = errors.New("approval request has not been approved by the user")
	ErrDenied        = errors.New("approval request was denied by the user")
	ErrExpired       = errors.New("approval request has expired")
	ErrUsed          = errors.New("approval request has already been used")
	ErrMismatch      = errors.New("approval request does not match this operation (client, operation, paths or parameters differ)")
	ErrTooManyActive = errors.New("too many pending requests for this client")
)

// Binding computes the canonical binding hash of an operation.
func Binding(client, op string, paths []string, params map[string]string) string {
	h := sha256.New()
	w := func(s string) { fmt.Fprintf(h, "%d:%s|", len(s), s) }
	w(client)
	w(op)
	for _, p := range paths {
		w(p)
	}
	keys := make([]string, 0, len(params))
	for k := range params {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		w(k)
		w(params[k])
	}
	return hex.EncodeToString(h.Sum(nil))
}

func (s *Store) path(id string) string { return filepath.Join(s.dir, id+".json") }

func (s *Store) marker(id string) string { return filepath.Join(s.dir, id+".claim") }

// Create stores a new pending request and returns it.
func (s *Store) Create(r Request, maxPending int) (*Request, error) {
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return nil, err
	}
	if maxPending > 0 {
		list, _ := s.List()
		n := 0
		for _, x := range list {
			if x.Client == r.Client && x.Status == StatusPending && s.now().Before(x.Expires) {
				// Reuse an identical pending request instead of piling up duplicates.
				if x.Kind == r.Kind && x.Binding != "" && x.Binding == r.Binding {
					return x, nil
				}
				n++
			}
		}
		if n >= maxPending {
			return nil, ErrTooManyActive
		}
	}
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return nil, err
	}
	r.ID = "apr_" + hex.EncodeToString(b[:])
	r.Status = StatusPending
	r.Created = s.now().UTC()
	r.Expires = r.Created.Add(s.ttl)
	if err := s.write(&r); err != nil {
		return nil, err
	}
	return &r, nil
}

func (s *Store) write(r *Request) error {
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.path(r.ID) + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, s.path(r.ID)); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// Get loads a request.
func (s *Store) Get(id string) (*Request, error) {
	if !ValidID(id) {
		return nil, ErrNotFound
	}
	data, err := os.ReadFile(s.path(id))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	var r Request
	if err := json.Unmarshal(data, &r); err != nil {
		return nil, err
	}
	if r.ID != id {
		return nil, ErrNotFound
	}
	if r.Status == StatusApproved && exists(s.marker(id)) {
		r.Status = StatusUsed
	}
	return &r, nil
}

// List returns all requests, newest first.
func (s *Store) List() ([]*Request, error) {
	m, err := filepath.Glob(filepath.Join(s.dir, "apr_*.json"))
	if err != nil {
		return nil, err
	}
	var out []*Request
	for _, f := range m {
		id := strings.TrimSuffix(filepath.Base(f), ".json")
		if r, err := s.Get(id); err == nil {
			out = append(out, r)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Created.After(out[j].Created) })
	return out, nil
}

// Decide approves or denies a pending request (CLI only).
func (s *Store) Decide(id string, approve bool) (*Request, error) {
	r, err := s.Get(id)
	if err != nil {
		return nil, err
	}
	if r.Status != StatusPending {
		return nil, fmt.Errorf("request is %s, not pending", r.Status)
	}
	if !s.now().Before(r.Expires) {
		return nil, ErrExpired
	}
	now := s.now().UTC()
	r.Decided = &now
	if approve {
		r.Status = StatusApproved
		// An approval is usable for one TTL from the moment it is granted.
		r.Expires = now.Add(s.ttl)
	} else {
		r.Status = StatusDenied
	}
	return r, s.write(r)
}

// Consume atomically claims an approved operation request for one use.
func (s *Store) Consume(id, client, binding string) error {
	r, err := s.Get(id)
	if err != nil {
		return err
	}
	switch r.Status {
	case StatusPending:
		return ErrNotApproved
	case StatusDenied:
		return ErrDenied
	case StatusUsed:
		return ErrUsed
	}
	if r.Kind != KindOperation || r.Client != client || r.Binding != binding {
		return ErrMismatch
	}
	if !s.now().Before(r.Expires) {
		return ErrExpired
	}
	// The marker is never removed by use, so a caller that read the request
	// before another one consumed it cannot claim it again.
	if err := claimMarker(s.marker(id)); err != nil {
		return ErrUsed
	}
	r.Status = StatusUsed
	now := s.now().UTC()
	r.Decided = &now
	// The marker alone makes the request used (see Get). Recording it in the
	// file can fail on Windows while another process reads the file, and that
	// must not cost the user the approval.
	_ = s.write(r)
	return nil
}

// RecentlyDenied reports whether the user denied an identical request less
// than one TTL ago, so a client cannot keep asking the same question.
func (s *Store) RecentlyDenied(client, binding string) bool {
	list, _ := s.List()
	for _, r := range list {
		if r.Status == StatusDenied && r.Client == client && r.Binding == binding && r.Decided != nil && s.now().Before(r.Decided.Add(s.ttl)) {
			return true
		}
	}
	return false
}

// Purge deletes requests that expired more than 7 days ago.
func (s *Store) Purge() int {
	list, _ := s.List()
	n := 0
	for _, r := range list {
		if s.now().After(r.Expires.Add(7 * 24 * time.Hour)) {
			if removeRecord(s.path(r.ID), s.marker(r.ID)) == nil {
				n++
			}
		}
	}
	return n
}
