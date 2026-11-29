package policy

import (
	"fmt"
	"slices"

	"github.com/mborchuk/ai-filesystem-access/internal/config"
	"github.com/mborchuk/ai-filesystem-access/internal/pathsec"
)

// Decision codes.
const (
	CodeAllowed        = "ALLOWED"
	CodeConfigInvalid  = "CONFIG_INVALID"
	CodeClientUnknown  = "CLIENT_UNKNOWN"
	CodeClientDisabled = "CLIENT_DISABLED"
	CodeHardBoundary   = "HARD_BOUNDARY"
	CodeDenyRule       = "DENIED_BY_RULE"
	CodeNoRule         = "NO_MATCHING_RULE"
	CodeOpNotPermitted = "OPERATION_NOT_PERMITTED"
	CodeSymlinkDenied  = "SYMLINK_DENIED"
	CodeSensitive      = "SENSITIVE_PATH"
)

// Engine produces per-request policy snapshots.
type Engine struct {
	loader *config.Loader
	// protected are hard boundaries that no rule can grant (config, state).
	protected []string
}

// NewEngine creates an engine. protectedPaths are always denied.
func NewEngine(loader *config.Loader, protectedPaths ...string) *Engine {
	return &Engine{loader: loader, protected: protectedPaths}
}

// Rule is a configuration rule resolved against the live filesystem.
type Rule struct {
	Index     int // position in the client's directory list; -1 for hard boundaries
	Path      string
	Real      string
	Comps     []pathsec.Component
	Access    config.Access
	Ops       []Operation
	Config    *config.DirRule
	Protected bool
}

// Snapshot is an immutable view of the policy for one client and one request.
type Snapshot struct {
	Config    *config.Config
	ClientID  string
	Client    *config.Client
	Rules     []*Rule
	Protected []*Rule
	Sensitive *SensitiveMatcher
	Fold      bool
	// Err is set when the snapshot denies everything (bad config, unknown client).
	Err *Decision
}

// Decision is the result of an authorization check.
type Decision struct {
	Allowed bool   `json:"allowed"`
	Code    string `json:"code"`
	Reason  string `json:"reason"`
	Rule    *Rule  `json:"-"`
	// Depth is the index in the target's components of the governing rule directory.
	Depth            int         `json:"-"`
	Ops              []Operation `json:"-"`
	SensitiveHits    []string    `json:"sensitive_matches,omitempty"`
	ApprovalTriggers []string    `json:"-"`
}

// GoverningRule describes the rule for user-facing output.
func (d *Decision) GoverningRule() map[string]any {
	if d.Rule == nil {
		return nil
	}
	if d.Rule.Protected {
		return map[string]any{"path": "(ai-filesystem-access protected location)", "access": "deny"}
	}
	return map[string]any{"path": d.Rule.Path, "access": string(d.Rule.Access)}
}

func deny(code, f string, a ...any) Decision {
	return Decision{Code: code, Reason: fmt.Sprintf(f, a...)}
}

// Snapshot builds a policy snapshot for clientID.
func (e *Engine) Snapshot(clientID string) *Snapshot {
	cfg, err := e.loader.Get()
	s := &Snapshot{ClientID: clientID, Fold: pathsec.DefaultCaseInsensitive()}
	if err != nil {
		d := deny(CodeConfigInvalid, "configuration could not be loaded; all access is denied until it is fixed (run `ai-filesystem-access config validate`)")
		s.Err = &d
		return s
	}
	s.Config = cfg
	for _, p := range e.protected {
		if r, err := resolveRulePath(p); err == nil {
			r.Index, r.Protected, r.Access = -1, true, config.AccessDeny
			s.Protected = append(s.Protected, r)
		}
	}
	cl, ok := cfg.Clients[clientID]
	if !ok || cl == nil {
		d := deny(CodeClientUnknown, "client %q is not configured", clientID)
		s.Err = &d
		return s
	}
	s.Client = cl
	if !cl.Enabled {
		d := deny(CodeClientDisabled, "client %q is disabled", clientID)
		s.Err = &d
		return s
	}
	s.Sensitive = NewSensitiveMatcher(cfg.Sensitive)
	for i := range cl.Directories {
		dr := &cl.Directories[i]
		exp, err := config.ExpandPath(dr.Path)
		if err != nil {
			continue // validated at load; unreachable in practice
		}
		r, err := resolveRulePath(exp)
		if err != nil {
			if dr.Access == config.AccessDeny {
				// A deny rule that cannot be resolved must still deny by name.
				r = lexicalRule(exp)
			} else {
				continue
			}
		}
		r.Index, r.Path, r.Access, r.Config = i, dr.Path, dr.Access, dr
		r.Ops = ProfileOperations(dr.Access, dr.Operations)
		s.Rules = append(s.Rules, r)
	}
	return s
}

func resolveRulePath(p string) (*Rule, error) {
	res, err := pathsec.Resolve(p, pathsec.Options{})
	if err != nil {
		return nil, err
	}
	return &Rule{Path: p, Real: res.Path(), Comps: res.Comps}, nil
}

func lexicalRule(p string) *Rule {
	comps := []pathsec.Component{{Name: ""}}
	for _, n := range pathsec.SplitClean(p) {
		comps = append(comps, pathsec.Component{Name: n})
	}
	return &Rule{Path: p, Real: p, Comps: comps}
}

// BaseDirectory returns the directory used for relative paths.
func (s *Snapshot) BaseDirectory() string {
	if s.Client == nil {
		return ""
	}
	if s.Client.BaseDirectory != "" {
		if p, err := config.ExpandPath(s.Client.BaseDirectory); err == nil {
			return p
		}
	}
	for _, r := range s.Rules {
		if r.Access != config.AccessDeny {
			return r.Real
		}
	}
	return ""
}

// match returns the depth at which rule r contains comps.
func (s *Snapshot) match(r *Rule, comps []pathsec.Component) (int, bool) {
	// Deny-type rules fold case for not-yet-existing names (over-matching a
	// deny is safe); allow rules compare exactly. Existing components are
	// always compared by file identity.
	fold := s.Fold && (r.Access == config.AccessDeny || r.Protected)
	return pathsec.Contains(r.Comps, comps, fold)
}

// Decide authorizes op on the resolved target.
func (s *Snapshot) Decide(op Operation, res *pathsec.Resolved) Decision {
	if s.Err != nil {
		return *s.Err
	}
	comps := res.Comps
	for _, p := range s.Protected {
		if _, ok := s.match(p, comps); ok {
			return Decision{Code: CodeHardBoundary, Reason: "path is inside a ai-filesystem-access protected location (configuration, audit log or approvals) and can never be accessed through MCP", Rule: p}
		}
	}
	d := s.governing(comps)
	if !d.Allowed {
		return d
	}
	// Symlinks traversed during resolution.
	for _, h := range res.Hops {
		hc := append(append([]pathsec.Component(nil), h.Parent...), pathsec.Component{Name: lastName(h.Location)})
		for _, p := range s.Protected {
			if _, ok := s.match(p, hc); ok {
				return deny(CodeHardBoundary, "path traverses a symbolic link inside a protected location")
			}
		}
		inScope := false
		for _, r := range s.Rules {
			if _, ok := s.match(r, hc); ok {
				inScope = true
				if r.Access == config.AccessDeny {
					return Decision{Code: CodeDenyRule, Reason: fmt.Sprintf("path traverses a symbolic link inside denied directory %q", r.Path), Rule: r}
				}
			}
		}
		if inScope && s.Config.Security.Symlinks == config.SymlinksDeny {
			return deny(CodeSymlinkDenied, "path traverses symbolic link %q inside an authorized directory; symlinks are denied by policy (security.symlinks: deny)", h.Location)
		}
	}
	if !slices.Contains(d.Ops, op) {
		return Decision{Code: CodeOpNotPermitted, Reason: fmt.Sprintf("operation %q is not permitted by rule %q (access: %s)", op, d.Rule.Path, d.Rule.Access), Rule: d.Rule, Depth: d.Depth, Ops: d.Ops}
	}
	if hh := s.Sensitive.MatchHits(names(comps)); len(hh) > 0 {
		hits := make([]string, len(hh))
		for i, h := range hh {
			hits[i] = h.Pattern
		}
		if !Granted(hh, d.Rule.Config.AllowSensitive) {
			return Decision{Code: CodeSensitive, Reason: fmt.Sprintf("path matches sensitive pattern(s) %q; access requires an explicit allow_sensitive grant on the governing rule", hits), Rule: d.Rule, Depth: d.Depth, SensitiveHits: hits}
		}
		d.SensitiveHits = hits
	}
	d.Code, d.Reason = CodeAllowed, fmt.Sprintf("allowed by rule %q (access: %s)", d.Rule.Path, d.Rule.Access)
	d.ApprovalTriggers = s.Config.EffectiveApprovalTriggers(s.Client, d.Rule.Config)
	return d
}

// governing finds the rule that governs comps (deny rules always win).
func (s *Snapshot) governing(comps []pathsec.Component) Decision {
	var best *Rule
	bestDepth := -1
	var tied []*Rule
	for _, r := range s.Rules {
		depth, ok := s.match(r, comps)
		if !ok {
			continue
		}
		if r.Access == config.AccessDeny {
			return Decision{Code: CodeDenyRule, Reason: fmt.Sprintf("denied by rule %q", r.Path), Rule: r, Depth: depth}
		}
		switch {
		case depth > bestDepth:
			best, bestDepth, tied = r, depth, nil
		case depth == bestDepth:
			tied = append(tied, r)
		}
	}
	if best == nil {
		return deny(CodeNoRule, "no rule grants client %q access to this path (default: deny)", s.ClientID)
	}
	ops := slices.Clone(best.Ops)
	if len(tied) > 0 {
		// Two rules naming the same directory through different spellings:
		// grant only what both allow.
		merged := *best
		mergedCfg := *best.Config
		for _, t := range tied {
			ops = slices.DeleteFunc(ops, func(o Operation) bool { return !slices.Contains(t.Ops, o) })
			mergedCfg.AllowSensitive = slices.DeleteFunc(slices.Clone(mergedCfg.AllowSensitive), func(a string) bool { return !slices.Contains(t.Config.AllowSensitive, a) })
			mergedCfg.RequireApproval = append(slices.Clone(mergedCfg.RequireApproval), t.Config.RequireApproval...)
		}
		merged.Config = &mergedCfg
		merged.Ops = ops
		best = &merged
	}
	return Decision{Allowed: true, Rule: best, Depth: bestDepth, Ops: ops}
}

// EffectiveOps returns every operation allowed on res.
func (s *Snapshot) EffectiveOps(res *pathsec.Resolved) []Operation {
	var out []Operation
	for _, op := range AllOperations {
		if d := s.Decide(op, res); d.Allowed {
			out = append(out, op)
		}
	}
	return out
}

// RulesInside returns rules (including hard boundaries) located strictly
// below res. Moving or recursively deleting such a directory would carry
// differently-governed content across a policy boundary.
func (s *Snapshot) RulesInside(res *pathsec.Resolved) []*Rule {
	var out []*Rule
	all := append(append([]*Rule(nil), s.Protected...), s.Rules...)
	for _, r := range all {
		if len(r.Comps) <= len(res.Comps) {
			continue
		}
		if _, ok := pathsec.Contains(res.Comps, r.Comps, s.Fold); ok {
			out = append(out, r)
		}
	}
	return out
}

func names(comps []pathsec.Component) []string {
	out := make([]string, 0, len(comps))
	for _, c := range comps {
		if c.Name != "" {
			out = append(out, c.Name)
		}
	}
	return out
}

func lastName(p string) string {
	n := pathsec.SplitClean(p)
	if len(n) == 0 {
		return ""
	}
	return n[len(n)-1]
}
