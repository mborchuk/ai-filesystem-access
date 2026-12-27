package fsops

import (
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/mborchuk/ai-filesystem-access/internal/approval"
	"github.com/mborchuk/ai-filesystem-access/internal/pathsec"
	"github.com/mborchuk/ai-filesystem-access/internal/policy"
)

// CodeDeniedByUser is returned when the user recently denied the same request.
const CodeDeniedByUser = "DENIED_BY_USER"

// UseGrants lets the service consume single-use grants from st.
func (s *Service) UseGrants(st *approval.GrantStore) { s.grants = st }

// useGrant records which approval allowed the request and consumes it when it
// is single-use. The claim happens before anything is read or changed.
func (o *op) useGrant(d policy.Decision) error {
	if d.Rule == nil || d.Rule.Grant == nil {
		return nil
	}
	g := d.Rule.Grant
	if o.ev.ApprovalID == "" {
		o.ev.ApprovalID = g.Request
	}
	if !g.Once || slices.Contains(o.claimed, g.ID) {
		return nil
	}
	if o.s.grants == nil || o.s.grants.Claim(g.ID) != nil {
		return newErr(CodeApprovalInvalid, "the single-use approval for this path has already been used; repeat the call to ask again")
	}
	o.claimed = append(o.claimed, g.ID)
	return nil
}

// change is a number of entries that a decision lets the request change.
type change struct {
	d policy.Decision
	n int
}

// spend counts changes against the change limits of the temporary grants that
// allow them. It is called right before the first change, and refuses all of
// them if a limit is too low. With dryRun it only checks.
func (o *op) spend(dryRun bool, changes ...change) error {
	need := map[string]int{}
	grants := map[string]*approval.Grant{}
	for _, c := range changes {
		if c.d.Rule == nil || c.d.Rule.Grant == nil {
			continue
		}
		g := c.d.Rule.Grant
		if _, limited := g.Left(); limited {
			need[g.ID] += c.n
			grants[g.ID] = g
		}
	}
	for id, n := range need {
		if left, _ := grants[id].Left(); n > left {
			return o.overLimit(n, left)
		}
	}
	if dryRun {
		return nil
	}
	for id, n := range need {
		err := approval.ErrGrantNotFound
		if o.s.grants != nil {
			err = o.s.grants.Spend(grants[id], n)
		}
		switch {
		case errors.Is(err, approval.ErrChangeLimit):
			return o.overLimit(n, 0)
		case errors.Is(err, approval.ErrGrantNotFound):
			o.ev.Decision = "deny"
			return newErr(policy.CodeNoRule, "the temporary access ended while the request was processed; nothing was changed")
		case err != nil:
			o.ev.Decision = "deny"
			return newErr(policy.CodeChangeLimit, "the change could not be counted against the limit of this temporary access, so it was refused; nothing was changed")
		}
	}
	return nil
}

func (o *op) overLimit(n, left int) error {
	o.ev.Decision = "deny"
	return &Error{Code: policy.CodeChangeLimit,
		Message: fmt.Sprintf("this request changes %d entr(ies), more than the temporary access still allows; nothing was changed. Stop and tell the user what you changed and what is left to do; only the user can allow more, in a terminal", n),
		Details: map[string]any{"changes_needed": n, "changes_left": left}}
}

// releaseGrants gives single-use grants back when the request stopped only to
// ask for another approval; at that point nothing was read or changed.
func (o *op) releaseGrants() {
	for _, id := range o.claimed {
		o.s.grants.Restore(id)
	}
	o.claimed = nil
}

// ask turns a denial into a request for the user's approval when the client's
// policy allows asking. Otherwise it returns the denial.
func (o *op) ask(operation policy.Operation, res *pathsec.Resolved, d policy.Decision) error {
	a, d := o.snap.AskFor(operation, res, d)
	if a == nil || o.s.approvals == nil {
		return o.denied(d)
	}
	// Do not bother the user with requests that cannot succeed.
	switch operation {
	case policy.OpCreateFile, policy.OpCreateDirectory:
		if res.Exists() {
			return newErr(CodeAlreadyExists, "path already exists")
		}
	case policy.OpCopy, policy.OpMove, policy.OpRename: // may name a destination
	default:
		if !res.Exists() {
			return newErr(CodeNotFound, "path does not exist")
		}
	}
	paths := []string{res.Path()}
	binding := approval.Binding(o.c.ClientID, approval.KindAccess, paths,
		map[string]string{"operation": string(operation), "access": string(a.Access), "exact": fmt.Sprint(a.Exact)})
	if o.s.approvals.RecentlyDenied(o.c.ClientID, binding) {
		return o.denied(policy.Decision{Code: CodeDeniedByUser, Reason: "the user denied this request; do not ask again unless the user tells you to"})
	}
	r, err := o.s.approvals.Create(approval.Request{Kind: approval.KindAccess, Client: o.c.ClientID, Operation: string(operation),
		Paths: paths, RequestedAccess: string(a.Access), Exact: a.Exact, Binding: binding}, o.cfg.Limits.MaxPendingRequests)
	if err != nil {
		return newErr(CodeLimitExceeded, "could not ask the user for access: %v", err)
	}
	o.ev.ApprovalID = r.ID
	return &Error{Code: CodeApprovalRequired,
		Message: fmt.Sprintf("no rule covers this path, so the user has to approve access (%s). Tell the user which path you need and why, and ask them to run in a terminal: ai-filesystem-access approvals approve %s — then repeat the identical call (no approval_id is needed). Approval cannot be granted through MCP.", a.Access, r.ID),
		Details: map[string]any{"approval_id": r.ID, "path": res.Path(), "access": string(a.Access), "expires": r.Expires.Format(time.RFC3339), "command": "ai-filesystem-access approvals approve " + r.ID}}
}
