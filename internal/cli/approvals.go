package cli

import (
	"cmp"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"text/tabwriter"
	"time"
	"unicode"

	"github.com/mborchuk/ai-filesystem-access/internal/approval"
	"github.com/mborchuk/ai-filesystem-access/internal/audit"
	"github.com/mborchuk/ai-filesystem-access/internal/config"
	"github.com/mborchuk/ai-filesystem-access/internal/mcpserver"
	"github.com/mborchuk/ai-filesystem-access/internal/pathsec"
	"github.com/mborchuk/ai-filesystem-access/internal/policy"
)

// scope is how long approved access lasts.
type scope struct {
	once   bool
	always bool
	ttl    time.Duration
}

func (s scope) String() string {
	switch {
	case s.once:
		return "one use"
	case s.always:
		return "permanently (adds a rule to the configuration)"
	}
	return "for " + shortDuration(s.ttl)
}

// approvals bundles what the approval commands work on.
type approvals struct {
	loc    config.Locations
	cfg    *config.Config
	store  *approval.Store
	grants *approval.GrantStore
}

func (a *App) openApprovals(cfgPath string) (*approvals, error) {
	loc, err := a.locations(cfgPath)
	if err != nil {
		return nil, err
	}
	cfg, err := a.load(loc)
	if err != nil {
		return nil, err
	}
	return &approvals{loc: loc, cfg: cfg, store: approval.NewStore(mcpserver.ApprovalsDir(loc), cfg.Approvals.TTL.Duration),
		grants: approval.NewGrantStore(mcpserver.GrantsDir(loc))}, nil
}

// log records a decision made by the user in the audit log.
func (ap *approvals) log(e audit.Event) {
	lg, err := audit.Open(audit.Options{Dir: mcpserver.AuditDir(ap.loc), MaxSizeMB: ap.cfg.Audit.MaxSizeMB, MaxFiles: ap.cfg.Audit.MaxFiles,
		RetentionDays: ap.cfg.Audit.RetentionDays, Disabled: !config.BoolOr(ap.cfg.Audit.Enabled, true)})
	if err != nil {
		return
	}
	defer lg.Close()
	e.Tool, e.Transport, e.Operation, e.Result = "approvals", "cli", "approval", "ok"
	_ = lg.Log(e) // reported on stderr
}

func (a *App) approvalsCmd(args []string) error {
	fs, cfgPath := a.flags("approvals")
	all := fs.Bool("all", false, "list: include decided and expired requests; revoke: every grant")
	client := fs.String("client", "", "only this client")
	once := fs.Bool("once", false, "approve access for a single use")
	always := fs.Bool("always", false, "approve access permanently (adds a rule)")
	dur := fs.Duration("for", 0, "approve access for this long, e.g. 2h (at most 24h)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) == 0 {
		pos = []string{"list"}
	}
	ap, err := a.openApprovals(*cfgPath)
	if err != nil {
		return err
	}
	switch pos[0] {
	case "list":
		return a.listApprovals(ap, *client, *all)
	case "watch":
		return a.watchApprovals(*cfgPath, *client)
	case "grants":
		return a.listGrants(ap, *client)
	case "revoke":
		var ids []string
		switch {
		case *all && len(pos) == 1:
			for _, g := range ap.grants.Active(*client) {
				ids = append(ids, g.ID)
			}
		case !*all && len(pos) == 2:
			ids = pos[1:]
		default:
			return errors.New("usage: ai-filesystem-access approvals revoke <grant-id> | --all [--client <id>]")
		}
		return a.revokeGrants(ap, ids)
	case "show", "approve", "deny":
		if len(pos) < 2 {
			return fmt.Errorf("usage: ai-filesystem-access approvals %s <id>", pos[0])
		}
		r, err := ap.store.Get(pos[1])
		if err != nil {
			return err
		}
		switch pos[0] {
		case "show":
			fmt.Fprintln(a.Out, describe(r))
			return nil
		case "deny":
			return a.denyRequest(ap, r)
		}
		if r.Status != approval.StatusPending {
			return fmt.Errorf("request is %s", r.Status)
		}
		// Automatic access requests default to temporary access; an explicit
		// request_permission defaults to a rule.
		sc := scope{ttl: ap.cfg.Approvals.GrantDuration(), always: r.Kind == approval.KindPermission}
		n := 0
		if *once {
			sc, n = scope{once: true}, n+1
		}
		if *always {
			sc, n = scope{always: true}, n+1
		}
		if *dur != 0 {
			sc, n = scope{ttl: *dur}, n+1
		}
		if n > 1 {
			return errors.New("use only one of --once, --for and --always")
		}
		if r.Kind == approval.KindOperation && n > 0 {
			return errors.New("--once, --for and --always do not apply: approving an operation always allows it exactly once")
		}
		question := "Approve this request?"
		if r.Kind != approval.KindOperation {
			question = fmt.Sprintf("Allow this access %s?", sc)
		}
		if err := a.confirm(describe(r) + "\n" + question); err != nil {
			return err
		}
		return a.approveRequest(ap, r, sc)
	case "purge":
		fmt.Fprintf(a.Out, "Removed %d old request(s) and %d used or expired grant(s)\n", ap.store.Purge(), ap.grants.Purge())
		return nil
	}
	return fmt.Errorf("unknown approvals subcommand %q", pos[0])
}

func (a *App) listApprovals(ap *approvals, client string, all bool) error {
	list, err := ap.store.List()
	if err != nil {
		return err
	}
	tw := tabwriter.NewWriter(a.Out, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tKIND\tCLIENT\tSTATUS\tREQUEST\tEXPIRES")
	n := 0
	for _, r := range list {
		expired := time.Now().After(r.Expires)
		if (client != "" && r.Client != client) || (!all && (r.Status != approval.StatusPending || expired)) {
			continue
		}
		st := r.Status
		if expired && st == approval.StatusPending {
			st = "expired"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", r.ID, r.Kind, r.Client, st, summary(r), r.Expires.Local().Format("15:04:05"))
		n++
	}
	tw.Flush()
	if n == 0 {
		fmt.Fprintln(a.Out, "(no pending requests)")
	}
	return nil
}

func (a *App) listGrants(ap *approvals, client string) error {
	list := ap.grants.Active(client)
	if len(list) == 0 {
		fmt.Fprintln(a.Out, "(no temporary access)")
		return nil
	}
	tw := tabwriter.NewWriter(a.Out, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "GRANT\tCLIENT\tACCESS\tCOVERS\tPATH\tEXPIRES")
	for _, g := range list {
		acc := grantAccess(g)
		if g.Once {
			acc = "one use: " + strings.Join(g.Operations, ",")
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", g.ID, g.Client, acc, covers(g.Exact), safeText(g.Path), g.Expires.Local().Format("2006-01-02 15:04:05"))
	}
	return tw.Flush()
}

func (a *App) revokeGrants(ap *approvals, ids []string) error {
	active := ap.grants.Active("")
	for _, id := range ids {
		if err := ap.grants.Revoke(id); err != nil {
			return fmt.Errorf("%s: %w", safeText(id), err)
		}
		if i := slices.IndexFunc(active, func(g approval.Grant) bool { return g.ID == id }); i >= 0 {
			g := active[i]
			ap.log(audit.Event{Client: g.Client, ResolvedPath: g.Path, Decision: "revoked", ApprovalID: cmp.Or(g.Request, g.ID), Reason: "temporary access revoked by the user"})
		}
	}
	fmt.Fprintf(a.Out, "Revoked %d grant(s); this takes effect on the next request\n", len(ids))
	return nil
}

func (a *App) denyRequest(ap *approvals, r *approval.Request) error {
	if _, err := ap.store.Decide(r.ID, false); err != nil {
		return err
	}
	ap.log(audit.Event{Client: r.Client, ResolvedPath: r.Paths[0], Decision: "denied", ApprovalID: r.ID, Reason: "denied by the user: " + summary(r)})
	fmt.Fprintln(a.Out, "Denied", r.ID)
	return nil
}

// approveRequest applies the user's decision. The caller has already confirmed
// it on an interactive terminal. The request is consumed before access is
// added, so a request that expired meanwhile never grants anything.
func (a *App) approveRequest(ap *approvals, r *approval.Request, sc scope) error {
	what := "one use"
	if r.Kind != approval.KindOperation {
		if err := ap.checkAccess(r, sc); err != nil {
			return err
		}
		what = fmt.Sprintf("%s, %s, %s", r.RequestedAccess, covers(r.Exact), sc)
	}
	if _, err := ap.store.Decide(r.ID, true); err != nil {
		return err
	}
	switch {
	case r.Kind == approval.KindOperation:
		fmt.Fprintf(a.Out, "Approved %s. The AI client can now retry the operation once with approval_id=%s (valid for %s).\n", r.ID, r.ID, ap.cfg.Approvals.TTL.Duration)
	case sc.always:
		if err := a.addRule(ap, r); err != nil {
			return fmt.Errorf("no access was added: %w", err)
		}
		fmt.Fprintf(a.Out, "Approved %s: client %s now has %s on %s (%s).\n", r.ID, r.Client, r.RequestedAccess, safeText(r.Paths[0]), covers(r.Exact))
	default:
		g := approval.Grant{Request: r.ID, Client: r.Client, Path: r.Paths[0], Exact: r.Exact, Access: r.RequestedAccess, Once: sc.once}
		ttl := sc.ttl
		if sc.once {
			g.Operations = policy.OnceOperations(policy.Operation(r.Operation))
			ttl = ap.cfg.Approvals.TTL.Duration
		}
		ng, err := ap.grants.Create(g, ttl)
		if err != nil {
			return fmt.Errorf("no access was added: %w", err)
		}
		fmt.Fprintf(a.Out, "Approved %s until %s (%s). The AI client can now repeat the call.\nTo take it back: ai-filesystem-access approvals revoke %s\n",
			r.ID, ng.Expires.Local().Format("15:04:05"), what, ng.ID)
	}
	ap.log(audit.Event{Client: r.Client, ResolvedPath: r.Paths[0], Decision: "approved", ApprovalID: r.ID, Reason: "approved by the user: " + what})
	return nil
}

// checkAccess verifies that approving r would have the effect shown to the user.
func (ap *approvals) checkAccess(r *approval.Request, sc scope) error {
	if _, ok := ap.cfg.Clients[r.Client]; !ok {
		return fmt.Errorf("client %q no longer exists", r.Client)
	}
	if sc.once && r.Kind != approval.KindAccess {
		return errors.New("a single use applies only to requests made automatically for one operation; use --for or --always")
	}
	if !sc.once && !sc.always && (sc.ttl <= 0 || sc.ttl > config.MaxGrantTTL) {
		return fmt.Errorf("the duration must be positive and at most %s; use --always for a permanent rule", config.MaxGrantTTL)
	}
	p := r.Paths[0]
	res, err := pathsec.Resolve(p, pathsec.Options{NoFollowFinal: r.Exact})
	if err != nil {
		return err
	}
	if len(res.Hops) > 0 || res.Path() != p {
		return errors.New("the path changed since it was requested (it now goes through a symbolic link); deny this request")
	}
	if sc.always {
		c := ap.cfg.Clients[r.Client]
		if i := findRule(c, p); i >= 0 && c.Directories[i].Access == config.AccessDeny {
			return fmt.Errorf("you have a deny rule for this path; if you really want to lift it, run: ai-filesystem-access permissions revoke --client %s --path %q", r.Client, safeText(p))
		}
		return nil
	}
	if !r.Exact && (!res.Exists() || !res.Info().IsDir()) {
		return errors.New("temporary access to a folder needs the folder to exist")
	}
	snap := policy.NewEngine(config.NewStaticLoader(ap.cfg), ap.loc.ConfigDir, ap.loc.StateDir).Snapshot(r.Client)
	if snap.GovernedByConfig(res) {
		return errors.New("a configured rule already covers this path, and temporary access cannot override it; use --always to change the rule")
	}
	return nil
}

func (a *App) addRule(ap *approvals, r *approval.Request) error {
	c := ap.cfg.Clients[r.Client]
	rule := config.DirRule{Path: r.Paths[0], Access: config.Access(r.RequestedAccess), Exact: r.Exact}
	if i := findRule(c, rule.Path); i >= 0 {
		c.Directories[i].Access = rule.Access
	} else {
		c.Directories = append(c.Directories, rule)
	}
	if err := ap.cfg.Validate(policy.OperationNames()); err != nil {
		return err
	}
	return a.save(ap.loc, ap.cfg)
}

// watchApprovals shows requests as they arrive and asks what to do with each.
func (a *App) watchApprovals(cfgPath, client string) error {
	if !a.IsTTY() {
		return errors.New("approvals watch needs an interactive terminal (stdin is not a TTY)")
	}
	pause := a.pause
	if pause == nil {
		pause = func() bool { time.Sleep(time.Second); return true }
	}
	fmt.Fprintln(a.Out, "Waiting for requests from AI clients. Press Ctrl+C to stop.")
	skipped := map[string]bool{}
	for {
		// Reload each time: rules and durations may change while we wait.
		ap, err := a.openApprovals(cfgPath)
		if err != nil {
			return err
		}
		r := nextPending(ap.store, client, skipped)
		if r == nil {
			if !pause() {
				return nil
			}
			continue
		}
		if err := a.answer(ap, r, skipped); err != nil {
			return err
		}
	}
}

// nextPending returns the oldest open request that was not skipped.
func nextPending(st *approval.Store, client string, skipped map[string]bool) *approval.Request {
	list, _ := st.List()
	for _, r := range slices.Backward(list) {
		if r.Status == approval.StatusPending && time.Now().Before(r.Expires) && !skipped[r.ID] && (client == "" || r.Client == client) {
			return r
		}
	}
	return nil
}

// answer asks about one request. Whole words are required, so a stray key
// press never approves anything. It returns an error only when input ends.
func (a *App) answer(ap *approvals, r *approval.Request, skipped map[string]bool) error {
	ttl := ap.cfg.Approvals.GrantDuration()
	type choice struct {
		word, help string
		sc         scope
	}
	var choices []choice
	if r.Kind != approval.KindPermission {
		choices = append(choices, choice{"once", "allow this one time", scope{once: true}})
	}
	if r.Kind != approval.KindOperation {
		choices = append(choices, choice{"temp", "allow for " + shortDuration(ttl), scope{ttl: ttl}},
			choice{"always", "allow permanently (adds a rule)", scope{always: true}})
	}
	fmt.Fprintf(a.Out, "\n%s\n", describe(r))
	for _, c := range choices {
		fmt.Fprintf(a.Out, "  %-7s %s\n", c.word, c.help)
	}
	fmt.Fprintf(a.Out, "  %-7s %s\n  %-7s %s\n", "deny", "refuse", "skip", "decide later")
	for {
		fmt.Fprint(a.Out, "Your answer: ")
		line, err := a.readLine()
		switch line {
		case "deny":
			if derr := a.denyRequest(ap, r); derr != nil {
				fmt.Fprintln(a.Out, "error:", derr)
				skipped[r.ID] = true
			}
			return nil
		case "skip":
			skipped[r.ID] = true
			return nil
		}
		if i := slices.IndexFunc(choices, func(c choice) bool { return c.word == line }); i >= 0 {
			if aerr := a.approveRequest(ap, r, choices[i].sc); aerr != nil {
				fmt.Fprintln(a.Out, "error:", aerr)
				if cur, gerr := ap.store.Get(r.ID); gerr == nil && cur.Status == approval.StatusPending && time.Now().Before(cur.Expires) && err == nil {
					continue // still open: let the user choose something else
				}
				skipped[r.ID] = true
			}
			return nil
		}
		if err != nil {
			return errors.New("input closed; open requests were left undecided")
		}
	}
}

func shortDuration(d time.Duration) string {
	s := d.String()
	if strings.HasSuffix(s, "m0s") {
		s = strings.TrimSuffix(s, "0s")
	}
	if strings.HasSuffix(s, "h0m") {
		s = strings.TrimSuffix(s, "0m")
	}
	return s
}

func covers(exact bool) string {
	if exact {
		return "only this path"
	}
	return "the folder and everything in it"
}

// safeText replaces characters that could disguise text in a terminal, such
// as escape sequences or right-to-left overrides in file names.
func safeText(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return '\uFFFD'
	}, s)
}

func summary(r *approval.Request) string {
	switch r.Kind {
	case approval.KindPermission:
		return fmt.Sprintf("grant %s on %s", r.RequestedAccess, safeText(r.Paths[0]))
	case approval.KindAccess:
		return fmt.Sprintf("%s %s", r.Operation, safeText(r.Paths[0]))
	}
	s := r.Operation + " " + safeText(strings.Join(r.Paths, " -> "))
	if e := r.Params["entries"]; e != "" && e != "1" {
		s += fmt.Sprintf(" (%s entries)", e)
	}
	return s
}

func describe(r *approval.Request) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Request %s\n  kind:     %s\n  client:   %s\n  status:   %s\n  created:  %s\n  expires:  %s\n", r.ID, r.Kind, r.Client, r.Status,
		r.Created.Local().Format(time.RFC1123), r.Expires.Local().Format(time.RFC1123))
	if r.Kind == approval.KindPermission || r.Kind == approval.KindAccess {
		if r.Operation != "" {
			fmt.Fprintf(&b, "  wants to: %s\n", r.Operation)
		}
		fmt.Fprintf(&b, "  access:   %s\n  path:     %s\n  covers:   %s\n", r.RequestedAccess, safeText(r.Paths[0]), covers(r.Exact))
		if r.Kind == approval.KindPermission {
			fmt.Fprintf(&b, "  reason:   %q (written by the AI client)\n", r.Reason)
		}
		return b.String()
	}
	fmt.Fprintf(&b, "  operation: %s\n  triggers:  %v\n", r.Operation, r.Triggers)
	for _, p := range r.Paths {
		fmt.Fprintf(&b, "  path:      %s\n", safeText(p))
	}
	keys := make([]string, 0, len(r.Params))
	for k := range r.Params {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if r.Params[k] != "" {
			fmt.Fprintf(&b, "  %s: %s\n", k, safeText(r.Params[k]))
		}
	}
	return b.String()
}
