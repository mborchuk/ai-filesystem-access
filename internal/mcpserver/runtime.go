package mcpserver

import (
	"io"
	"os"
	"path/filepath"

	"github.com/mborchuk/ai-filesystem-access/internal/approval"
	"github.com/mborchuk/ai-filesystem-access/internal/audit"
	"github.com/mborchuk/ai-filesystem-access/internal/config"
	"github.com/mborchuk/ai-filesystem-access/internal/fsops"
	"github.com/mborchuk/ai-filesystem-access/internal/policy"
)

var errWriter io.Writer = os.Stderr

// Runtime bundles the components needed to serve requests.
type Runtime struct {
	Locations config.Locations
	Loader    *config.Loader
	Engine    *policy.Engine
	Audit     *audit.Logger
	Approvals *approval.Store
	Grants    *approval.GrantStore
	Service   *fsops.Service
}

// AuditDir returns the audit directory for locations.
func AuditDir(l config.Locations) string { return filepath.Join(l.StateDir, "audit") }

// ApprovalsDir returns the approvals directory for locations.
func ApprovalsDir(l config.Locations) string { return filepath.Join(l.StateDir, "approvals") }

// GrantsDir returns the temporary grants directory for locations.
func GrantsDir(l config.Locations) string { return filepath.Join(l.StateDir, "grants") }

// NewRuntime loads configuration and wires the engine. The configuration
// directory and state directory are registered as hard boundaries.
func NewRuntime(loc config.Locations) (*Runtime, error) {
	return NewRuntimeWithFallback(loc, nil)
}

// NewRuntimeWithFallback is NewRuntime with a policy to use while there is no
// configuration file (nil: a missing file is an error).
func NewRuntimeWithFallback(loc config.Locations, fallback *config.Config) (*Runtime, error) {
	loader := config.NewLoader(loc.ConfigFile, policy.OperationNames())
	loader.UseFallback(fallback)
	cfg, err := loader.Get()
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(loc.StateDir, 0o700); err != nil {
		return nil, err
	}
	var mirror io.Writer
	if cfg.Audit.Stderr {
		mirror = os.Stderr
	}
	lg, err := audit.Open(audit.Options{Dir: AuditDir(loc), MaxSizeMB: cfg.Audit.MaxSizeMB, MaxFiles: cfg.Audit.MaxFiles,
		RetentionDays: cfg.Audit.RetentionDays, Mirror: mirror, Disabled: !config.BoolOr(cfg.Audit.Enabled, true)})
	if err != nil {
		return nil, err
	}
	store := approval.NewStore(ApprovalsDir(loc), cfg.Approvals.TTL.Duration)
	eng := policy.NewEngine(loader, loc.ConfigDir, loc.StateDir)
	grants := approval.NewGrantStore(GrantsDir(loc))
	eng.UseGrants(grants)
	svc := fsops.New(eng, lg, store, AuditDir(loc))
	svc.UseGrants(grants)
	return &Runtime{Locations: loc, Loader: loader, Engine: eng, Audit: lg, Approvals: store, Grants: grants, Service: svc}, nil
}
