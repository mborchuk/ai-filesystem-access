package cli

import (
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"time"

	"github.com/mborchuk/ai-filesystem-access/internal/approval"
	"github.com/mborchuk/ai-filesystem-access/internal/audit"
	"github.com/mborchuk/ai-filesystem-access/internal/config"
	"github.com/mborchuk/ai-filesystem-access/internal/pathsec"
	"github.com/mborchuk/ai-filesystem-access/internal/policy"
)

// grantFor gives a client temporary access to an existing file or folder. It
// creates the same kind of grant as an approved request, so it ends by itself,
// adds nothing to the configuration and has no effect where a rule applies.
func (a *App) grantFor(ap *approvals, client, path string, access config.Access, ttl time.Duration, maxChanges int) error {
	if ttl <= 0 || ttl > config.MaxGrantTTL {
		return fmt.Errorf("--for must be positive and at most %s; leave it out for a permanent rule", config.MaxGrantTTL)
	}
	if !slices.Contains([]config.Access{config.AccessReadOnly, config.AccessReadWriteNoDelete, config.AccessReadWrite}, access) {
		return fmt.Errorf("--for works with --access %s, %s or %s", config.AccessReadOnly, config.AccessReadWriteNoDelete, config.AccessReadWrite)
	}
	if maxChanges < 0 || maxChanges > approval.MaxChangesLimit {
		return fmt.Errorf("--max-changes must be between 1 and %d", approval.MaxChangesLimit)
	}
	if maxChanges > 0 && access == config.AccessReadOnly {
		return fmt.Errorf("--max-changes needs an access that can change files: %s or %s", config.AccessReadWriteNoDelete, config.AccessReadWrite)
	}
	exp, err := config.ExpandPath(path)
	if err != nil {
		return err
	}
	res, err := pathsec.Resolve(exp, pathsec.Options{})
	if err != nil {
		return err
	}
	if !res.Exists() {
		return fmt.Errorf("%s does not exist; temporary access needs an existing file or folder", path)
	}
	real, isDir := res.Path(), res.Info().IsDir()

	// The checks of ask mode decide what may be offered: no sensitive or
	// protected location, nothing a rule covers, no volume root or home.
	trial := ap.cfg.Clone()
	trial.Clients[client].AskForAccess = true
	snap := policy.NewEngine(config.NewStaticLoader(trial), ap.loc.ConfigDir, ap.loc.StateDir).Snapshot(client)
	if snap.GovernedByConfig(res) {
		return errors.New("a configured rule already covers this path, and temporary access cannot override it; change the rule with permissions grant without --for")
	}
	op := policy.OpRead
	if isDir {
		op = policy.OpList
	}
	if ask, d := snap.AskFor(op, res, snap.Decide(op, res)); ask == nil {
		return fmt.Errorf("temporary access is not possible: %s (%s)", d.Reason, d.Code)
	}

	for _, g := range ap.grants.Active(client) {
		if maxChanges > 0 && g.MaxChanges == 0 && !g.Once && g.Access != string(config.AccessReadOnly) && overlap(g, real, isDir) {
			return fmt.Errorf("%s already has temporary %s to %s without a change limit, so a limit would have no effect there; end it first: ai-filesystem-access approvals revoke %s", client, g.Access, safeText(g.Path), g.ID)
		}
		if g.Path == real && !g.Once {
			fmt.Fprintf(a.Out, "note: %s already has temporary %s here until %s; that stays (end it with: ai-filesystem-access approvals revoke %s)\n",
				client, grantAccess(g), g.Expires.Local().Format("15:04:05"), g.ID)
		}
	}
	sc := scope{ttl: ttl}
	prompt := fmt.Sprintf("Grant client %q access %q %s to %s (%s)\n  operations: %v", client, access, sc, safeText(real), covers(!isDir), policy.ProfileOperations(access, nil))
	limit := ""
	if maxChanges > 0 {
		limit = fmt.Sprintf(", at most %d change(s)", maxChanges)
		prompt += fmt.Sprintf("\n  at most %d file(s) or folder(s) created, changed, moved or deleted; after that, only reading", maxChanges)
	}
	if err := a.confirm(prompt); err != nil {
		return err
	}
	g, err := ap.grants.Create(approval.Grant{Client: client, Path: real, Exact: !isDir, Access: string(access), MaxChanges: maxChanges}, ttl)
	if err != nil {
		return err
	}
	ap.log(audit.Event{Client: client, ResolvedPath: real, Decision: "approved", ApprovalID: g.ID,
		Reason: fmt.Sprintf("granted by the user: %s, %s, %s%s", access, covers(!isDir), sc, limit)})
	fmt.Fprintf(a.Out, "Access ends by itself at %s.\nTo end it sooner: ai-filesystem-access approvals revoke %s\n", g.Expires.Local().Format("2006-01-02 15:04:05"), g.ID)
	return nil
}

// overlap reports whether g covers real, or something inside it.
func overlap(g approval.Grant, real string, isDir bool) bool {
	return g.Path == real || (!g.Exact && inside(g.Path, real)) || (isDir && inside(real, g.Path))
}

func inside(dir, path string) bool {
	rel, err := filepath.Rel(dir, path)
	return err == nil && filepath.IsLocal(rel)
}

// grantAccess describes what g allows, for listings.
func grantAccess(g approval.Grant) string {
	if left, limited := g.Left(); limited {
		return fmt.Sprintf("%s, %d of %d changes left", g.Access, left, g.MaxChanges)
	}
	return g.Access
}
