package policy

import (
	"io/fs"
	"os"
	"slices"

	"github.com/mborchuk/ai-filesystem-access/internal/approval"
	"github.com/mborchuk/ai-filesystem-access/internal/config"
	"github.com/mborchuk/ai-filesystem-access/internal/pathsec"
)

// CodeTooBroad refuses requests for a volume root or a parent of the home directory.
const CodeTooBroad = "SCOPE_TOO_BROAD"

// Ask describes the access that the user could approve for a denied request.
type Ask struct {
	Access config.Access
	// Exact is false only for listing or searching a directory, which
	// necessarily concerns the whole tree.
	Exact bool
}

// AccessFor returns the narrowest built-in profile that includes op.
func AccessFor(op Operation) config.Access {
	for _, a := range []config.Access{config.AccessReadOnly, config.AccessReadWriteNoDelete, config.AccessReadWrite} {
		if slices.Contains(ProfileOperations(a, nil), op) {
			return a
		}
	}
	return ""
}

// OnceOperations returns what a single-use approval of op covers: op itself
// plus what the same tool call checks on the same path.
func OnceOperations(op Operation) []string {
	switch op {
	case OpList:
		return []string{string(OpList), string(OpMetadata)}
	case OpSearch:
		return []string{string(OpSearch), string(OpRead)}
	case OpMove: // moves never overwrite
		return []string{string(OpMove), string(OpCreateFile), string(OpCreateDirectory)}
	}
	return []string{string(op)}
}

// TooBroad reports whether a tree rooted at res is a volume root, the user's
// home directory or a parent of it.
func TooBroad(res *pathsec.Resolved) bool {
	if len(res.Comps) <= 1 {
		return true
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return true
	}
	h, err := pathsec.Resolve(home, pathsec.Options{})
	if err != nil {
		return true
	}
	_, ok := pathsec.Contains(res.Comps, h.Comps, true)
	return ok
}

// AskFor decides whether the user may be asked to allow op on res, given the
// denial d. It returns nil and the denial to report when asking is not
// possible: ask mode is off, a configured rule or protection decided, or the
// approval could not make the request succeed anyway.
func (s *Snapshot) AskFor(op Operation, res *pathsec.Resolved, d Decision) (*Ask, Decision) {
	if s.Err != nil || s.Client == nil || !s.Client.AskForAccess {
		return nil, d
	}
	if d.Code != CodeNoRule && d.Code != CodeChangeLimit && (d.Code != CodeOpNotPermitted || d.Rule == nil || d.Rule.Grant == nil) {
		return nil, d
	}
	ask := &Ask{Access: AccessFor(op), Exact: true}
	if ask.Access == "" {
		return nil, d
	}
	if info := res.Info(); info != nil {
		switch {
		case info.IsDir() && (op == OpList || op == OpSearch):
			ask.Exact = false
			if TooBroad(res) {
				return nil, deny(CodeTooBroad, "this directory is too broad to request (a volume root, the home directory or a parent of it); ask for a more specific directory")
			}
		case info.IsDir() && op != OpMetadata && op != OpCreateDirectory:
			d.Reason += "; whole directories are not requested automatically, use request_permission"
			return nil, d
		case !info.IsDir() && op == OpList:
			return nil, d
		case !info.IsDir() && !info.Mode().IsRegular() && info.Mode()&fs.ModeSymlink == 0:
			return nil, d // devices, sockets and pipes are never served
		}
	}
	// Try the approval on a copy of the policy: hard boundaries, deny rules,
	// symlink policy and sensitive patterns still decide.
	trial := *s
	g := approval.Grant{Path: res.Path(), Exact: ask.Exact, Access: string(ask.Access)}
	r := newGrantRule(g, &pathsec.Resolved{Volume: res.Volume, Comps: res.Comps})
	trial.Grants = append(slices.Clone(s.Grants), r)
	if td := trial.Decide(op, res); !td.Allowed {
		if td.Rule == r {
			td.Rule = nil // the trial grant does not exist; do not report it
		}
		return nil, td
	}
	return ask, d
}

// GovernedByConfig reports whether a configured rule covers res. Temporary
// grants have no effect there.
func (s *Snapshot) GovernedByConfig(res *pathsec.Resolved) bool {
	return slices.ContainsFunc(s.Rules, func(r *Rule) bool { _, ok := s.match(r, res.Comps); return ok })
}
