package config

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"sync"
	"time"
)

// Locations identifies the files owned by ai-filesystem-access. All of them are hard
// security boundaries: no MCP operation may read or modify them.
type Locations struct {
	ConfigFile string // config.yaml
	ConfigDir  string // directory containing config.yaml and backups/
	StateDir   string // audit/ and approvals/
	// Legacy is true when the configuration was found only in the pre-0.2
	// "files-mcp" location; `ai-filesystem-access config migrate` moves it.
	Legacy bool
}

// EnvConfig overrides the configuration file location.
const EnvConfig = "AI_FILESYSTEM_ACCESS_CONFIG"

// EnvState overrides the state directory location.
const EnvState = "AI_FILESYSTEM_ACCESS_STATE_DIR"

// Names used before the project was renamed (0.1.x). They are still read so
// that existing installations keep working until they are migrated.
const (
	LegacyEnvConfig = "FILES_MCP_CONFIG"
	LegacyEnvState  = "FILES_MCP_STATE_DIR"
	LegacyDirName   = "files-mcp"
	DirName         = "ai-filesystem-access"
)

func getenv(name, legacy string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return os.Getenv(legacy)
}

// DefaultConfigDir returns the OS default configuration directory.
func DefaultConfigDir() (current, legacy string, err error) {
	base, err := os.UserConfigDir()
	if err != nil {
		return "", "", fmt.Errorf("cannot determine user config dir: %w", err)
	}
	return filepath.Join(base, DirName), filepath.Join(base, LegacyDirName), nil
}

// DefaultLocations resolves configuration and state locations. An explicit
// config path (flag) wins over the environment, which wins over the OS default.
// When only the legacy default directory exists, it is used (Legacy=true).
func DefaultLocations(explicitConfig string) (Locations, error) {
	legacy := false
	cfg := explicitConfig
	if cfg == "" {
		cfg = getenv(EnvConfig, LegacyEnvConfig)
	}
	if cfg == "" {
		cur, old, err := DefaultConfigDir()
		if err != nil {
			return Locations{}, err
		}
		cfg = filepath.Join(cur, "config.yaml")
		if _, err := os.Stat(cur); errors.Is(err, fs.ErrNotExist) {
			if _, err := os.Stat(filepath.Join(old, "config.yaml")); err == nil {
				cfg, legacy = filepath.Join(old, "config.yaml"), true
			}
		}
	}
	cfg, err := filepath.Abs(cfg)
	if err != nil {
		return Locations{}, err
	}
	state := getenv(EnvState, LegacyEnvState)
	if state == "" {
		state = filepath.Join(filepath.Dir(cfg), "state")
	}
	state, err = filepath.Abs(state)
	if err != nil {
		return Locations{}, err
	}
	return Locations{ConfigFile: cfg, ConfigDir: filepath.Dir(cfg), StateDir: state, Legacy: legacy}, nil
}

// MigrateLegacyDir renames the legacy default configuration directory to the
// current one. It refuses when the current directory already exists, so it
// never merges or overwrites anything. Both live under the same parent, so
// the rename is atomic.
func MigrateLegacyDir() (from, to string, err error) {
	cur, old, err := DefaultConfigDir()
	if err != nil {
		return "", "", err
	}
	if _, err := os.Stat(cur); err == nil {
		return old, cur, fmt.Errorf("%s already exists; nothing was moved", cur)
	}
	if _, err := os.Stat(old); err != nil {
		return old, cur, fmt.Errorf("no legacy configuration at %s", old)
	}
	return old, cur, os.Rename(old, cur)
}

// ErrInsecurePermissions is returned when config files are writable by
// other users, which would let them escalate an AI client's privileges.
var ErrInsecurePermissions = errors.New("insecure permissions")

// CheckFilePermissions verifies that path is owned by the current user and
// not writable by group or others (Unix only; see SECURITY.md for Windows).
func CheckFilePermissions(path string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	fi, err := os.Stat(path)
	if err != nil {
		return err
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%w: %s is writable by group/others (mode %v); run: chmod go-w %q", ErrInsecurePermissions, path, fi.Mode().Perm(), path)
	}
	if !ownedByCurrentUser(fi) {
		return fmt.Errorf("%w: %s is not owned by the current user", ErrInsecurePermissions, path)
	}
	return nil
}

// Load reads, permission-checks and validates the configuration file.
func Load(path string, knownOps []string) (*Config, error) {
	if err := CheckFilePermissions(filepath.Dir(path)); err != nil {
		return nil, err
	}
	if err := CheckFilePermissions(path); err != nil {
		return nil, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(data, knownOps)
}

// Save atomically writes the configuration, first backing up any existing
// file into <configdir>/backups/. It returns the backup path ("" if none).
func Save(path string, c *Config, knownOps []string) (string, error) {
	if err := c.Validate(knownOps); err != nil {
		return "", err
	}
	data, err := c.Marshal()
	if err != nil {
		return "", err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	backup := ""
	if old, err := os.ReadFile(path); err == nil {
		bdir := filepath.Join(dir, "backups")
		if err := os.MkdirAll(bdir, 0o700); err != nil {
			return "", err
		}
		backup = filepath.Join(bdir, "config-"+time.Now().UTC().Format("20060102T150405.000000000Z")+".yaml")
		if err := os.WriteFile(backup, old, 0o600); err != nil {
			return "", fmt.Errorf("backup failed, configuration not modified: %w", err)
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return "", err
	}
	if err := WriteFileAtomic(path, data, 0o600); err != nil {
		return backup, err
	}
	return backup, nil
}

// ListBackups returns configuration backups, newest first.
func ListBackups(configFile string) ([]string, error) {
	m, err := filepath.Glob(filepath.Join(filepath.Dir(configFile), "backups", "config-*.yaml"))
	if err != nil {
		return nil, err
	}
	sort.Sort(sort.Reverse(sort.StringSlice(m)))
	return m, nil
}

// WriteFileAtomic writes data to a temp file in the same directory and
// renames it over path.
func WriteFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	var rb [8]byte
	_, _ = rand.Read(rb[:])
	tmp := filepath.Join(dir, "."+filepath.Base(path)+".tmp-"+hex.EncodeToString(rb[:]))
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, perm)
	if err != nil {
		return err
	}
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(tmp)
		}
	}()
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	ok = true
	return nil
}

// Loader caches a configuration and transparently reloads it when the file
// changes, so revocations take effect on the next request. If the file
// becomes invalid or insecure the loader fails closed (every request is
// denied) rather than keep serving a stale, possibly broader policy.
type Loader struct {
	path     string
	knownOps []string
	fallback *Config

	mu      sync.Mutex
	cfg     *Config
	err     error
	modTime time.Time
	size    int64
	seen    bool // the file existed at some point
	checked time.Time
}

// NewLoader creates a loader for path.
func NewLoader(path string, knownOps []string) *Loader {
	return &Loader{path: path, knownOps: knownOps}
}

// UseFallback makes cfg the policy for as long as no configuration file has
// existed since the loader was created. A file always wins, and one that
// disappears later still fails closed, so cfg can never replace a policy the
// user wrote. Call it before the first Get.
func (l *Loader) UseFallback(cfg *Config) { l.fallback = cfg }

// NewStaticLoader returns a loader that always yields cfg (tests, dry runs).
func NewStaticLoader(cfg *Config) *Loader {
	return &Loader{cfg: cfg, checked: time.Now().Add(100 * 365 * 24 * time.Hour)}
}

// Get returns the current configuration, reloading if the file changed.
func (l *Loader) Get() (*Config, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.path == "" {
		return l.cfg, l.err
	}
	if l.fallback != nil && !l.seen {
		// Lstat: a dangling link is a broken configuration, not a missing one.
		if _, err := os.Lstat(l.path); errors.Is(err, fs.ErrNotExist) {
			return l.fallback, nil
		}
	}
	l.seen = true
	fi, err := os.Stat(l.path)
	if err != nil {
		l.cfg, l.err = nil, fmt.Errorf("configuration unavailable: %w", err)
		return nil, l.err
	}
	if l.cfg != nil && l.err == nil && fi.ModTime().Equal(l.modTime) && fi.Size() == l.size {
		// Permissions can change without content changes; re-check cheaply.
		if err := CheckFilePermissions(l.path); err != nil {
			l.cfg, l.err = nil, err
			return nil, err
		}
		return l.cfg, nil
	}
	cfg, err := Load(l.path, l.knownOps)
	l.modTime, l.size = fi.ModTime(), fi.Size()
	if err != nil {
		l.cfg, l.err = nil, err
		return nil, err
	}
	l.cfg, l.err = cfg, nil
	return cfg, nil
}
