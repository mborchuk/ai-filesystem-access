package fsops

import (
	"context"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/mborchuk/ai-filesystem-access/internal/approval"
	"github.com/mborchuk/ai-filesystem-access/internal/audit"
	"github.com/mborchuk/ai-filesystem-access/internal/config"
	"github.com/mborchuk/ai-filesystem-access/internal/policy"
)

// RuleView is a client-visible description of one of its own rules.
type RuleView struct {
	Path               string   `json:"path"`
	ResolvedPath       string   `json:"resolved_path"`
	Exists             bool     `json:"exists"`
	Access             string   `json:"access"`
	Operations         []string `json:"operations"`
	AllowSensitive     []string `json:"allow_sensitive,omitempty"`
	RequireApprovalFor []string `json:"require_approval_for,omitempty"`
	Exact              bool     `json:"exact,omitempty" jsonschema:"the rule covers only this path, nothing below it"`
}

// GrantView is a client-visible description of temporary access.
type GrantView struct {
	Path       string   `json:"path"`
	Access     string   `json:"access"`
	Operations []string `json:"operations"`
	Exact      bool     `json:"exact" jsonschema:"covers only this path, nothing below it"`
	SingleUse  bool     `json:"single_use"`
	Expires    string   `json:"expires"`
	// MaxChanges and ChangesLeft are set together.
	MaxChanges  int  `json:"max_changes,omitempty" jsonschema:"how many entries may be created, changed, moved or deleted in total"`
	ChangesLeft *int `json:"changes_left,omitempty" jsonschema:"changes still allowed; at 0 only reading works"`
}

// PermissionsOutput is the output of get_permissions.
type PermissionsOutput struct {
	Client             string         `json:"client"`
	Enabled            bool           `json:"enabled"`
	DefaultAccess      string         `json:"default_access" jsonschema:"what happens to paths no rule covers: deny, or ask (the user is asked to approve)"`
	BaseDirectory      string         `json:"base_directory,omitempty"`
	Rules              []RuleView     `json:"rules"`
	TemporaryAccess    []GrantView    `json:"temporary_access,omitempty" jsonschema:"access the user approved for a limited time"`
	RulePrecedence     string         `json:"rule_precedence"`
	Symlinks           string         `json:"symlinks"`
	HardLinks          string         `json:"hard_links"`
	SensitivePatterns  []string       `json:"sensitive_patterns"`
	Limits             map[string]any `json:"limits"`
	PermissionRequests bool           `json:"permission_requests_enabled"`
	Notes              []string       `json:"notes"`
}

// GetPermissions describes the calling client's own effective policy. It
// never exposes other clients' configuration or any token material.
func (s *Service) GetPermissions(ctx context.Context, c Caller) (out *PermissionsOutput, err error) {
	o := s.begin(ctx, c, "get_permissions", "get_permissions")
	defer func() { err = o.end(err) }()
	if o.snap.Err != nil && o.snap.Client == nil {
		return nil, o.denied(*o.snap.Err)
	}
	cl := o.snap.Client
	out = &PermissionsOutput{Client: c.ClientID, Enabled: cl.Enabled, DefaultAccess: "deny", Rules: []RuleView{},
		RulePrecedence: "deny rules always win at and below their directory; otherwise the most specific (deepest) matching rule decides; no matching rule means deny",
		Symlinks:       o.cfg.Security.Symlinks, HardLinks: o.cfg.Security.HardLinks,
		PermissionRequests: config.BoolOr(cl.AllowPermissionRequests, true),
		Limits: map[string]any{"max_read_bytes": o.cfg.Limits.MaxReadBytes, "max_write_bytes": o.cfg.Limits.MaxWriteBytes,
			"max_search_results": o.cfg.Limits.MaxSearchResults, "max_multi_read_files": o.cfg.Limits.MaxMultiReadFiles,
			"operation_timeout": o.cfg.Limits.OperationTimeout.String(), "bulk_threshold": o.cfg.Limits.BulkThreshold},
		Notes: []string{
			"Paths matching sensitive patterns are denied unless the governing rule lists the pattern in allow_sensitive.",
			"ai-filesystem-access's own configuration, audit log and approval store are never accessible.",
			"Operations listed in require_approval_for need the user to approve them in a terminal: ai-filesystem-access approvals approve <id>.",
			"Permissions can only be changed by the user with the ai-filesystem-access CLI; use request_permission to ask for more access.",
		}}
	if cl.AskForAccess {
		out.DefaultAccess = "ask"
		out.RulePrecedence = strings.Replace(out.RulePrecedence, "no matching rule means deny", "no matching rule means the user is asked to approve", 1)
	}
	if !cl.Enabled {
		return out, nil
	}
	out.BaseDirectory = o.snap.BaseDirectory()
	out.SensitivePatterns = o.snap.Sensitive.Patterns()
	for _, r := range o.snap.Rules {
		rv := RuleView{Path: r.Path, ResolvedPath: r.Real, Exists: r.Comps[len(r.Comps)-1].Info != nil, Access: string(r.Access), Operations: []string{}}
		for _, op := range r.Ops {
			rv.Operations = append(rv.Operations, string(op))
		}
		if r.Config != nil {
			rv.AllowSensitive = r.Config.AllowSensitive
			if r.Access != config.AccessDeny {
				rv.RequireApprovalFor = o.cfg.EffectiveApprovalTriggers(cl, r.Config)
			}
		}
		rv.Exact = r.Exact
		out.Rules = append(out.Rules, rv)
	}
	for _, r := range o.snap.Grants {
		gv := GrantView{Path: r.Path, Access: string(r.Access), Operations: []string{}, Exact: r.Exact, SingleUse: r.Grant.Once, Expires: r.Grant.Expires.Format(time.RFC3339)}
		if left, limited := r.Grant.Left(); limited {
			gv.MaxChanges, gv.ChangesLeft = r.Grant.MaxChanges, &left
		}
		for _, op := range r.Ops {
			gv.Operations = append(gv.Operations, string(op))
		}
		out.TemporaryAccess = append(out.TemporaryAccess, gv)
	}
	return out, nil
}

// CheckAccessInput is the input of check_access.
type CheckAccessInput struct {
	Path      string `json:"path"`
	Operation string `json:"operation,omitempty" jsonschema:"operation to check (list, read, search, metadata, create_file, create_directory, write, edit, copy, move, rename, delete); omit to list all allowed operations"`
}

// CheckAccessOutput is the output of check_access.
type CheckAccessOutput struct {
	Path              string         `json:"path"`
	ResolvedPath      string         `json:"resolved_path,omitempty" jsonschema:"real path; left out when this client has no access to it"`
	Exists            *bool          `json:"exists,omitempty" jsonschema:"left out when this client has no access to the path"`
	Operation         string         `json:"operation,omitempty"`
	Allowed           bool           `json:"allowed"`
	Code              string         `json:"code"`
	Reason            string         `json:"reason"`
	GoverningRule     map[string]any `json:"governing_rule,omitempty"`
	AllowedOperations []string       `json:"allowed_operations"`
	ApprovalTriggers  []string       `json:"approval_may_be_required_for,omitempty"`
	CanAsk            bool           `json:"can_ask_user,omitempty" jsonschema:"true when attempting the operation asks the user to approve access"`
}

// CheckAccess explains whether an operation would be allowed (dry run).
func (s *Service) CheckAccess(ctx context.Context, c Caller, in CheckAccessInput) (out *CheckAccessOutput, err error) {
	o := s.begin(ctx, c, "check_access", "check_access")
	defer func() { err = o.end(err) }()
	op := policy.Operation(in.Operation)
	if in.Operation != "" && !slices.Contains(policy.AllOperations, op) {
		return nil, newErr(CodeInvalidArgument, "unknown operation %q", in.Operation)
	}
	noFollow := op == policy.OpDelete || op == policy.OpMove || op == policy.OpRename || op == policy.OpMetadata
	res, err := o.resolve(in.Path, noFollow)
	if err != nil {
		return nil, err
	}
	out = &CheckAccessOutput{Path: in.Path, Operation: in.Operation, AllowedOperations: []string{}}
	for _, eo := range o.snap.EffectiveOps(res) {
		out.AllowedOperations = append(out.AllowedOperations, string(eo))
	}
	if o.visible(res) {
		exists := res.Exists()
		out.ResolvedPath, out.Exists = res.Path(), &exists
	}
	if op == "" {
		op = policy.OpRead
		out.Operation = ""
	}
	d := o.snap.Decide(op, res)
	if !d.Allowed {
		var a *policy.Ask
		if a, d = o.snap.AskFor(op, res, d); a != nil {
			out.CanAsk = true
			d.Reason += "; attempting the operation asks the user to approve access"
		}
	}
	out.Allowed, out.Code, out.Reason, out.GoverningRule = d.Allowed, d.Code, d.Reason, d.GoverningRule()
	if in.Operation == "" {
		out.Allowed = len(out.AllowedOperations) > 0
		out.Reason = "see allowed_operations; reason shown is for 'read': " + d.Reason
	}
	out.ApprovalTriggers = d.ApprovalTriggers
	return out, nil
}

// RequestPermissionInput is the input of request_permission.
type RequestPermissionInput struct {
	Path   string `json:"path" jsonschema:"directory or single file the client needs access to"`
	Access string `json:"access" jsonschema:"requested profile: read_only, read_write_no_delete or read_write"`
	Reason string `json:"reason" jsonschema:"short justification shown to the user (max 500 characters)"`
}

// RequestPermissionOutput is the output of request_permission.
type RequestPermissionOutput struct {
	RequestID string `json:"request_id"`
	Status    string `json:"status"`
	Expires   string `json:"expires"`
	Message   string `json:"message"`
}

// RequestPermission files a request for additional access. It never grants
// anything by itself: the user must approve it with the CLI.
func (s *Service) RequestPermission(ctx context.Context, c Caller, in RequestPermissionInput) (out *RequestPermissionOutput, err error) {
	o := s.begin(ctx, c, "request_permission", "request_permission")
	defer func() { err = o.end(err) }()
	if o.snap.Err != nil {
		return nil, o.denied(*o.snap.Err)
	}
	if !config.BoolOr(o.snap.Client.AllowPermissionRequests, true) {
		return nil, newErr(policy.CodeOpNotPermitted, "permission requests are disabled for this client")
	}
	acc := config.Access(in.Access)
	if acc != config.AccessReadOnly && acc != config.AccessReadWriteNoDelete && acc != config.AccessReadWrite {
		return nil, newErr(CodeInvalidArgument, "access must be read_only, read_write_no_delete or read_write (full_access and custom can only be configured by the user directly)")
	}
	res, err := o.resolve(in.Path, false)
	if err != nil {
		return nil, err
	}
	// Requests for protected locations are refused outright.
	if d := o.snap.Decide(policy.OpList, res); d.Code == policy.CodeHardBoundary {
		return nil, o.denied(d)
	}
	// Any existing non-directory is requested as exactly that path.
	exact := res.Exists() && !res.Info().IsDir()
	if !exact && policy.TooBroad(res) {
		return nil, newErr(policy.CodeTooBroad, "this directory is too broad to request (a volume root, the home directory or a parent of it); ask for a more specific directory")
	}
	reason := audit.Sanitize(strings.TrimSpace(in.Reason), 500)
	params := map[string]string{"access": in.Access}
	r, err := s.approvals.Create(approval.Request{Kind: approval.KindPermission, Client: c.ClientID, Paths: []string{res.Path()},
		RequestedAccess: in.Access, Exact: exact, Reason: reason, Params: params,
		Binding: approval.Binding(c.ClientID, "permission", []string{res.Path()}, params)}, o.cfg.Limits.MaxPendingRequests)
	if err != nil {
		return nil, newErr(CodeLimitExceeded, "could not create request: %v", err)
	}
	o.ev.ApprovalID = r.ID
	return &RequestPermissionOutput{RequestID: r.ID, Status: r.Status, Expires: r.Expires.Format(time.RFC3339),
		Message: "Request recorded. Ask the user to review it with `ai-filesystem-access approvals list` and approve it with `ai-filesystem-access approvals approve " + r.ID + "`. Access is unchanged until then."}, nil
}

// AuditSummaryInput is the input of get_audit_summary.
type AuditSummaryInput struct {
	Hours int `json:"hours,omitempty" jsonschema:"look-back window in hours (default 24, max 720)"`
}

// AuditSummaryOutput is the output of get_audit_summary.
type AuditSummaryOutput struct {
	Client        string         `json:"client"`
	Since         string         `json:"since"`
	Total         int            `json:"total"`
	ByOperation   map[string]int `json:"by_operation"`
	ByDecision    map[string]int `json:"by_decision"`
	RecentDenials []DenialView   `json:"recent_denials"`
}

// DenialView is a summarized denial.
type DenialView struct {
	Time string `json:"time"`
	Tool string `json:"tool"`
	Path string `json:"path"`
	Code string `json:"code"`
}

// AuditSummary summarizes the calling client's own audit events.
func (s *Service) AuditSummary(ctx context.Context, c Caller, in AuditSummaryInput) (out *AuditSummaryOutput, err error) {
	o := s.begin(ctx, c, "get_audit_summary", "get_audit_summary")
	defer func() { err = o.end(err) }()
	if o.snap.Err != nil {
		return nil, o.denied(*o.snap.Err)
	}
	if !config.BoolOr(o.snap.Client.ExposeAuditSummary, true) {
		return nil, newErr(policy.CodeOpNotPermitted, "audit summaries are disabled for this client")
	}
	h := in.Hours
	if h <= 0 {
		h = 24
	}
	if h > 720 {
		h = 720
	}
	since := s.now().Add(-time.Duration(h) * time.Hour)
	evs, err := audit.Read(s.auditDir, audit.Filter{Client: c.ClientID, Since: since})
	if err != nil {
		return nil, newErr(CodeIO, "audit log unavailable")
	}
	evs = slices.DeleteFunc(evs, func(e audit.Event) bool { return e.Decision == audit.DecisionStarted })
	out = &AuditSummaryOutput{Client: c.ClientID, Since: since.UTC().Format(time.RFC3339), Total: len(evs),
		ByOperation: map[string]int{}, ByDecision: map[string]int{}, RecentDenials: []DenialView{}}
	for _, e := range evs {
		out.ByOperation[e.Operation]++
		out.ByDecision[e.Decision]++
		if e.Decision == "deny" {
			out.RecentDenials = append(out.RecentDenials, DenialView{Time: e.Time.Format(time.RFC3339), Tool: e.Tool, Path: e.RequestedPath, Code: e.Code})
		}
	}
	sort.SliceStable(out.RecentDenials, func(i, j int) bool { return out.RecentDenials[i].Time > out.RecentDenials[j].Time })
	if len(out.RecentDenials) > 20 {
		out.RecentDenials = out.RecentDenials[:20]
	}
	return out, nil
}
