// Package config defines the ai-filesystem-access configuration schema, loading,
// validation and safe persistence.
//
// The configuration is the single source of truth for every authorization
// decision. It is owned by the local administrator (the OS user) and is never
// writable through the MCP tool surface.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

// CurrentVersion is the configuration schema version produced by this build.
const CurrentVersion = 1

// Access is a permission profile name.
type Access string

// Built-in permission profiles.
const (
	AccessDeny              Access = "deny"
	AccessReadOnly          Access = "read_only"
	AccessReadWriteNoDelete Access = "read_write_no_delete"
	AccessReadWrite         Access = "read_write"
	AccessCustom            Access = "custom"
	AccessFull              Access = "full_access"
)

// ValidAccess lists every accepted profile name.
var ValidAccess = []Access{AccessDeny, AccessReadOnly, AccessReadWriteNoDelete, AccessReadWrite, AccessCustom, AccessFull}

// Symlink policies.
const (
	SymlinksDeny   = "deny"
	SymlinksFollow = "follow_within_scope"
)

// Hard-link policies.
const (
	HardLinksDeny  = "deny"
	HardLinksAllow = "allow"
)

// Approval triggers.
const (
	ApproveDelete          = "delete"
	ApproveRecursiveDelete = "recursive_delete"
	ApproveOverwrite       = "overwrite"
	ApproveMove            = "move"
	ApproveBulk            = "bulk"
)

// ValidApprovalTriggers lists accepted approval trigger names.
var ValidApprovalTriggers = []string{ApproveDelete, ApproveRecursiveDelete, ApproveOverwrite, ApproveMove, ApproveBulk}

// Config is the root configuration document.
type Config struct {
	Version   int                `yaml:"version"`
	Defaults  Defaults           `yaml:"defaults"`
	Security  Security           `yaml:"security"`
	Limits    Limits             `yaml:"limits"`
	Approvals Approvals          `yaml:"approvals"`
	Audit     Audit              `yaml:"audit"`
	Sensitive Sensitive          `yaml:"sensitive"`
	Clients   map[string]*Client `yaml:"clients"`
}

// Defaults holds global defaults. Only "deny" is accepted for access: the
// service is default-deny by construction and the field exists to make that
// explicit in the file.
type Defaults struct {
	Access Access `yaml:"access"`
}

// Security holds global hard-security switches.
type Security struct {
	// Symlinks controls traversal of symbolic links located inside a client's
	// configured directories: "deny" (default) or "follow_within_scope".
	Symlinks string `yaml:"symlinks"`
	// HardLinks controls reading/editing regular files whose link count is
	// greater than one: "deny" (default) or "allow".
	HardLinks string `yaml:"hard_links"`
}

// Limits bound resource usage per request.
type Limits struct {
	MaxReadBytes       int64    `yaml:"max_read_bytes"`
	MaxWriteBytes      int64    `yaml:"max_write_bytes"`
	MaxHashBytes       int64    `yaml:"max_hash_bytes"`
	MaxMultiReadFiles  int      `yaml:"max_multi_read_files"`
	MaxSearchResults   int      `yaml:"max_search_results"`
	MaxSearchDepth     int      `yaml:"max_search_depth"`
	MaxSearchEntries   int      `yaml:"max_search_entries"`
	MaxSearchFileBytes int64    `yaml:"max_search_file_bytes"`
	MaxListEntries     int      `yaml:"max_list_entries"`
	MaxPathLength      int      `yaml:"max_path_length"`
	BulkThreshold      int      `yaml:"bulk_threshold"`
	MaxPendingRequests int      `yaml:"max_pending_requests"`
	OperationTimeout   Duration `yaml:"operation_timeout"`
}

// Approvals configures the human approval workflow.
type Approvals struct {
	// RequiredFor lists triggers that need a local human approval for every
	// client. Clients and directory rules may add (never remove) triggers.
	RequiredFor []string `yaml:"required_for"`
	// TTL is how long a pending or approved request remains usable.
	TTL Duration `yaml:"ttl"`
	// GrantTTL is how long temporary access lasts once the user approves it
	// (default 1h, at most MaxGrantTTL).
	// It is left out of the file while unset, so servers of an older release
	// that are still running keep accepting a configuration saved by this one.
	GrantTTL Duration `yaml:"grant_ttl,omitempty"`
}

// GrantDuration returns GrantTTL or its default.
func (a Approvals) GrantDuration() time.Duration {
	if a.GrantTTL.Duration == 0 {
		return time.Hour
	}
	return a.GrantTTL.Duration
}

// MaxGrantTTL bounds temporary grants; longer access belongs in a rule.
const MaxGrantTTL = 24 * time.Hour

// Audit configures the audit log.
type Audit struct {
	Enabled       *bool `yaml:"enabled"`
	MaxSizeMB     int   `yaml:"max_size_mb"`
	MaxFiles      int   `yaml:"max_files"`
	RetentionDays int   `yaml:"retention_days"`
	// Stderr additionally mirrors audit events to stderr (useful because MCP
	// hosts usually capture server stderr in their own logs).
	Stderr bool `yaml:"stderr"`
	// Required refuses requests that cannot be recorded (default false). It is
	// left out of the file while unset, like Approvals.GrantTTL.
	Required bool `yaml:"required,omitempty"`
}

// Sensitive configures sensitive-path protection.
type Sensitive struct {
	// UseDefaults includes the built-in pattern list (default true).
	UseDefaults *bool `yaml:"use_defaults"`
	// Patterns are additional sensitive patterns.
	Patterns []string `yaml:"patterns"`
	// Exceptions are leaf-name patterns that are never considered sensitive
	// on their own (e.g. ".env.example").
	Exceptions []string `yaml:"exceptions"`
}

// Client is the policy for a single AI client identity.
type Client struct {
	Enabled     bool   `yaml:"enabled"`
	Description string `yaml:"description,omitempty"`
	// BaseDirectory resolves relative paths. Defaults to the first allow rule.
	BaseDirectory string `yaml:"base_directory,omitempty"`
	// RequireApproval adds approval triggers for this client.
	RequireApproval []string `yaml:"require_approval,omitempty"`
	// AskForAccess turns "no rule covers this path" into a request for the
	// user's approval instead of a plain denial (default false).
	AskForAccess bool `yaml:"ask_for_access,omitempty"`
	// AllowPermissionRequests enables the request_permission tool (default true).
	AllowPermissionRequests *bool `yaml:"allow_permission_requests,omitempty"`
	// ExposeAuditSummary enables get_audit_summary for this client's own events (default true).
	ExposeAuditSummary *bool `yaml:"expose_audit_summary,omitempty"`
	// HTTPTokens are hashed bearer tokens for the loopback HTTP transport.
	HTTPTokens  []HTTPToken `yaml:"http_tokens,omitempty"`
	Directories []DirRule   `yaml:"directories"`
}

// HTTPToken stores only a SHA-256 hash of a bearer token.
type HTTPToken struct {
	ID      string    `yaml:"id"`
	SHA256  string    `yaml:"sha256"`
	Created time.Time `yaml:"created"`
}

// DirRule grants or denies access to a directory tree.
type DirRule struct {
	Path   string `yaml:"path"`
	Access Access `yaml:"access"`
	// Exact limits the rule to the path itself (typically a single file):
	// nothing below it is covered, even if it later becomes a directory.
	Exact bool `yaml:"exact,omitempty"`
	// Operations is required for (and only valid with) access: custom.
	Operations []string `yaml:"operations,omitempty"`
	// AllowSensitive names sensitive patterns explicitly granted under this rule.
	AllowSensitive []string `yaml:"allow_sensitive,omitempty"`
	// RequireApproval adds approval triggers for paths governed by this rule.
	RequireApproval []string `yaml:"require_approval,omitempty"`
	// ConfirmFullAccess must be true when access is full_access.
	ConfirmFullAccess bool `yaml:"confirm_full_access,omitempty"`
}

// Duration is a YAML-friendly time.Duration ("30s", "15m").
type Duration struct{ time.Duration }

// UnmarshalYAML parses a Go duration string.
func (d *Duration) UnmarshalYAML(n *yaml.Node) error {
	var s string
	if err := n.Decode(&s); err != nil {
		return err
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		return fmt.Errorf("invalid duration %q: %w", s, err)
	}
	d.Duration = v
	return nil
}

// MarshalYAML renders the duration as a string.
func (d Duration) MarshalYAML() (any, error) { return d.String(), nil }

// Default returns a configuration with secure defaults and no clients.
func Default() *Config {
	c := &Config{Version: CurrentVersion, Clients: map[string]*Client{}}
	c.ApplyDefaults()
	return c
}

// BoolOr returns *p or def when p is nil.
func BoolOr(p *bool, def bool) bool {
	if p == nil {
		return def
	}
	return *p
}

// ApplyDefaults fills unset fields with secure defaults.
func (c *Config) ApplyDefaults() {
	if c.Defaults.Access == "" {
		c.Defaults.Access = AccessDeny
	}
	if c.Security.Symlinks == "" {
		c.Security.Symlinks = SymlinksDeny
	}
	if c.Security.HardLinks == "" {
		c.Security.HardLinks = HardLinksDeny
	}
	l := &c.Limits
	setI64(&l.MaxReadBytes, 10<<20)
	setI64(&l.MaxWriteBytes, 10<<20)
	setI64(&l.MaxHashBytes, 1<<30)
	setInt(&l.MaxMultiReadFiles, 50)
	setInt(&l.MaxSearchResults, 500)
	setInt(&l.MaxSearchDepth, 32)
	setInt(&l.MaxSearchEntries, 100000)
	setI64(&l.MaxSearchFileBytes, 2<<20)
	setInt(&l.MaxListEntries, 5000)
	setInt(&l.MaxPathLength, 4096)
	setInt(&l.BulkThreshold, 100)
	setInt(&l.MaxPendingRequests, 20)
	if l.OperationTimeout.Duration == 0 {
		l.OperationTimeout.Duration = 30 * time.Second
	}
	if c.Approvals.RequiredFor == nil {
		c.Approvals.RequiredFor = []string{ApproveRecursiveDelete, ApproveBulk}
	}
	if c.Approvals.TTL.Duration == 0 {
		c.Approvals.TTL.Duration = 30 * time.Minute
	}
	if c.Audit.Enabled == nil {
		t := true
		c.Audit.Enabled = &t
	}
	setInt(&c.Audit.MaxSizeMB, 10)
	setInt(&c.Audit.MaxFiles, 10)
	setInt(&c.Audit.RetentionDays, 90)
	if c.Clients == nil {
		c.Clients = map[string]*Client{}
	}
}

func setInt(p *int, v int) {
	if *p == 0 {
		*p = v
	}
}

func setI64(p *int64, v int64) {
	if *p == 0 {
		*p = v
	}
}

// ClientIDPattern constrains client identifiers.
var ClientIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

// ValidationError aggregates every problem found in a configuration.
type ValidationError struct{ Problems []string }

func (e *ValidationError) Error() string {
	return "invalid configuration:\n  - " + strings.Join(e.Problems, "\n  - ")
}

// Validate checks the configuration for errors. It never mutates c.
// knownOps is the list of valid operation names (injected to avoid an
// import cycle with the policy package).
func (c *Config) Validate(knownOps []string) error {
	var p []string
	add := func(f string, a ...any) { p = append(p, fmt.Sprintf(f, a...)) }

	if c.Version != CurrentVersion {
		add("version: unsupported value %d (expected %d)", c.Version, CurrentVersion)
	}
	if c.Defaults.Access != AccessDeny {
		add("defaults.access: must be %q (the service is default-deny)", AccessDeny)
	}
	if c.Security.Symlinks != SymlinksDeny && c.Security.Symlinks != SymlinksFollow {
		add("security.symlinks: must be %q or %q", SymlinksDeny, SymlinksFollow)
	}
	if c.Security.HardLinks != HardLinksDeny && c.Security.HardLinks != HardLinksAllow {
		add("security.hard_links: must be %q or %q", HardLinksDeny, HardLinksAllow)
	}
	l := c.Limits
	if l.MaxReadBytes < 0 || l.MaxWriteBytes < 0 || l.MaxHashBytes < 0 || l.MaxSearchFileBytes < 0 ||
		l.MaxMultiReadFiles < 0 || l.MaxSearchResults < 0 || l.MaxSearchDepth < 0 || l.MaxSearchEntries < 0 ||
		l.MaxListEntries < 0 || l.MaxPathLength < 0 || l.BulkThreshold < 0 || l.MaxPendingRequests < 0 {
		add("limits: values must not be negative")
	}
	if l.MaxWriteBytes > 1<<30 || l.MaxReadBytes > 1<<30 {
		add("limits: max_read_bytes/max_write_bytes must not exceed 1 GiB")
	}
	for _, t := range c.Approvals.RequiredFor {
		if !slices.Contains(ValidApprovalTriggers, t) {
			add("approvals.required_for: unknown trigger %q", t)
		}
	}
	if g := c.Approvals.GrantTTL.Duration; g < 0 || g > MaxGrantTTL {
		add("approvals.grant_ttl: must be between 0 and %s", MaxGrantTTL)
	}
	if c.Audit.Required && !BoolOr(c.Audit.Enabled, true) {
		add("audit.required: needs audit.enabled: true")
	}
	for _, pat := range append(append([]string{}, c.Sensitive.Patterns...), c.Sensitive.Exceptions...) {
		if err := validatePattern(pat); err != nil {
			add("sensitive: pattern %q: %v", pat, err)
		}
	}

	for id, cl := range c.Clients {
		if !ClientIDPattern.MatchString(id) {
			add("clients.%s: invalid client id (allowed: lowercase letters, digits, '-', '_'; max 64)", id)
		}
		if cl == nil {
			add("clients.%s: empty client definition", id)
			continue
		}
		for _, t := range cl.RequireApproval {
			if !slices.Contains(ValidApprovalTriggers, t) {
				add("clients.%s.require_approval: unknown trigger %q", id, t)
			}
		}
		if cl.BaseDirectory != "" {
			if _, err := ExpandPath(cl.BaseDirectory); err != nil {
				add("clients.%s.base_directory: %v", id, err)
			}
		}
		seen := map[string]bool{}
		for i, r := range cl.Directories {
			where := fmt.Sprintf("clients.%s.directories[%d]", id, i)
			exp, err := ExpandPath(r.Path)
			if err != nil {
				add("%s.path: %v", where, err)
				continue
			}
			key := exp
			if runtime.GOOS == "darwin" || runtime.GOOS == "windows" {
				key = strings.ToLower(key)
			}
			if seen[key] {
				add("%s.path: duplicate rule for %q (rules for the same directory are ambiguous)", where, r.Path)
			}
			seen[key] = true
			if !slices.Contains(ValidAccess, r.Access) {
				add("%s.access: unknown profile %q", where, r.Access)
			}
			if r.Access == AccessCustom {
				if len(r.Operations) == 0 {
					add("%s.operations: required for access: custom", where)
				}
				for _, op := range r.Operations {
					if !slices.Contains(knownOps, op) {
						add("%s.operations: unknown operation %q", where, op)
					}
				}
			} else if len(r.Operations) > 0 {
				add("%s.operations: only valid with access: custom", where)
			}
			if r.Access == AccessFull && !r.ConfirmFullAccess {
				add("%s: access full_access requires confirm_full_access: true", where)
			}
			if r.Access != AccessFull && r.ConfirmFullAccess {
				add("%s.confirm_full_access: only valid with access: full_access", where)
			}
			if r.Access == AccessDeny && (len(r.AllowSensitive) > 0 || len(r.RequireApproval) > 0) {
				add("%s: allow_sensitive/require_approval are meaningless on a deny rule", where)
			}
			if r.Access == AccessDeny && r.Exact {
				add("%s.exact: a deny rule always covers everything below its path", where)
			}
			for _, s := range r.AllowSensitive {
				if err := validatePattern(s); err != nil {
					add("%s.allow_sensitive: %q: %v", where, s, err)
				}
			}
			for _, t := range r.RequireApproval {
				if !slices.Contains(ValidApprovalTriggers, t) {
					add("%s.require_approval: unknown trigger %q", where, t)
				}
			}
		}
		for i, tk := range cl.HTTPTokens {
			if len(tk.SHA256) != 64 || tk.ID == "" {
				add("clients.%s.http_tokens[%d]: malformed token entry", id, i)
			}
		}
	}
	if len(p) > 0 {
		slices.Sort(p)
		return &ValidationError{Problems: p}
	}
	return nil
}

func validatePattern(p string) error {
	if p == "" {
		return errors.New("empty pattern")
	}
	if strings.ContainsRune(p, 0) {
		return errors.New("contains NUL")
	}
	if strings.HasPrefix(p, "/") || strings.HasSuffix(p, "/") || strings.Contains(p, "//") {
		return errors.New("must be a relative name pattern such as '.env.*' or 'Library/Keychains'")
	}
	for _, seg := range strings.Split(p, "/") {
		if _, err := filepath.Match(seg, "x"); err != nil {
			return err
		}
	}
	return nil
}

// ExpandPath expands a leading "~" and requires the result to be absolute.
// No environment-variable expansion is performed.
func ExpandPath(p string) (string, error) {
	if p == "" {
		return "", errors.New("empty path")
	}
	if strings.ContainsRune(p, 0) {
		return "", errors.New("path contains NUL")
	}
	if p == "~" || strings.HasPrefix(p, "~/") || (runtime.GOOS == "windows" && strings.HasPrefix(p, `~\`)) {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("cannot determine home directory: %w", err)
		}
		p = filepath.Join(home, p[1:])
	}
	if !filepath.IsAbs(p) {
		return "", fmt.Errorf("path %q must be absolute or start with ~/", p)
	}
	return filepath.Clean(p), nil
}

// Parse decodes and validates a YAML configuration. Unknown keys are errors
// so that typos never silently weaken a policy.
func Parse(data []byte, knownOps []string) (*Config, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	var c Config
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("parse configuration: %w", err)
	}
	c.ApplyDefaults()
	if err := c.Validate(knownOps); err != nil {
		return nil, err
	}
	return &c, nil
}

// Marshal renders the configuration as YAML.
func (c *Config) Marshal() ([]byte, error) {
	var buf bytes.Buffer
	buf.WriteString("# ai-filesystem-access configuration. Managed by `ai-filesystem-access`; edits are validated on load.\n")
	buf.WriteString("# Reference: CONFIGURATION.md and PERMISSIONS.md\n")
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(c); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// Clone returns a deep copy (via YAML round trip).
func (c *Config) Clone() *Config {
	b, err := yaml.Marshal(c)
	if err != nil {
		panic(err)
	}
	var out Config
	if err := yaml.Unmarshal(b, &out); err != nil {
		panic(err)
	}
	out.ApplyDefaults()
	return &out
}

// EffectiveApprovalTriggers merges global, client and rule triggers.
func (c *Config) EffectiveApprovalTriggers(cl *Client, r *DirRule) []string {
	out := slices.Clone(c.Approvals.RequiredFor)
	if cl != nil {
		out = append(out, cl.RequireApproval...)
	}
	if r != nil {
		out = append(out, r.RequireApproval...)
	}
	slices.Sort(out)
	return slices.Compact(out)
}
