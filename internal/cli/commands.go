package cli

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/mborchuk/ai-filesystem-access/internal/approval"
	"github.com/mborchuk/ai-filesystem-access/internal/audit"
	"github.com/mborchuk/ai-filesystem-access/internal/config"
	"github.com/mborchuk/ai-filesystem-access/internal/mcpserver"
	"github.com/mborchuk/ai-filesystem-access/internal/pathsec"
	"github.com/mborchuk/ai-filesystem-access/internal/platform"
	"github.com/mborchuk/ai-filesystem-access/internal/policy"
)

// legacyNote explains the pre-0.2 configuration location.
const legacyNote = "note: using the legacy configuration directory from files-mcp 0.1.x; run `ai-filesystem-access config migrate` to move it to the new location"

// InitialConfig is written by `ai-filesystem-access init`.
const InitialConfig = `# ai-filesystem-access configuration — see CONFIGURATION.md and PERMISSIONS.md.
# Default deny: a client can only touch paths that a rule below grants.
# Change it with the CLI (ai-filesystem-access permissions grant ...) or edit carefully;
# the file is validated on every load and an invalid file denies everything.
version: 1

defaults:
  access: deny

security:
  symlinks: deny        # deny | follow_within_scope
  hard_links: deny      # deny | allow

approvals:
  # Operations that need your approval in a terminal (ai-filesystem-access approvals approve <id>).
  # Triggers: delete, recursive_delete, overwrite, move, bulk
  required_for: [recursive_delete, bulk]
  ttl: 30m
  # How long temporary access lasts once you approve it (at most 24h).
  grant_ttl: 1h

audit:
  enabled: true
  max_size_mb: 10
  max_files: 10
  retention_days: 90
  # required: true     # refuse requests that cannot be recorded

sensitive:
  use_defaults: true    # .ssh, .aws, .env, private keys, browser profiles, ...
  patterns: []
  exceptions: []

clients: {}
# Example (prefer: ai-filesystem-access clients add claude-desktop && ai-filesystem-access permissions grant ...):
#  claude-desktop:
#    enabled: true
#    directories:
#      - path: "~/Work"
#        access: read_write
#      - path: "~/Work/secrets"
#        access: deny
`

func (a *App) initCmd(args []string) error {
	fs, cfgPath := a.flags("init")
	force := fs.Bool("force", false, "overwrite an existing configuration (a backup is kept)")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	loc, err := a.locations(*cfgPath)
	if err != nil {
		return err
	}
	if _, err := os.Stat(loc.ConfigFile); err == nil && !*force {
		return fmt.Errorf("%s already exists (use --force to replace it; a backup is kept)", loc.ConfigFile)
	}
	if _, err := config.Parse([]byte(InitialConfig), policy.OperationNames()); err != nil {
		return err
	}
	if err := os.MkdirAll(loc.ConfigDir, 0o700); err != nil {
		return err
	}
	_ = os.Chmod(loc.ConfigDir, 0o700)
	if *force {
		if _, err := platform.Backup(loc.ConfigFile); err != nil {
			return err
		}
	}
	if err := config.WriteFileAtomic(loc.ConfigFile, []byte(InitialConfig), 0o600); err != nil {
		return err
	}
	if err := os.MkdirAll(loc.StateDir, 0o700); err != nil {
		return err
	}
	fmt.Fprintf(a.Out, "Created %s\nState directory: %s\n\nNext steps:\n  ai-filesystem-access clients add claude-desktop\n  ai-filesystem-access permissions grant --client claude-desktop --path ~/Work --access read_only\n  ai-filesystem-access setup claude-desktop\n\nReady-made rules: ai-filesystem-access permissions presets\n", loc.ConfigFile, loc.StateDir)
	return nil
}

func (a *App) configCmd(args []string) error {
	fs, cfgPath := a.flags("config")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) == 0 {
		return errors.New("usage: ai-filesystem-access config validate|show|path|backups|restore <file>|migrate")
	}
	loc, err := a.locations(*cfgPath)
	if err != nil {
		return err
	}
	switch pos[0] {
	case "path":
		fmt.Fprintf(a.Out, "config: %s\nstate:  %s\naudit:  %s\n", loc.ConfigFile, loc.StateDir, mcpserver.AuditDir(loc))
		if loc.Legacy {
			fmt.Fprintln(a.Out, legacyNote)
		}
	case "migrate":
		from, to, err := config.MigrateLegacyDir()
		if err != nil {
			return err
		}
		fmt.Fprintf(a.Out, "Moved %s to %s.\nRestart your AI clients so running servers pick up the new location.\n", from, to)
	case "validate":
		cfg, err := a.load(loc)
		if err != nil {
			return err
		}
		fmt.Fprintf(a.Out, "OK: %s is valid (%d client(s))\n", loc.ConfigFile, len(cfg.Clients))
		for _, w := range warnings(cfg) {
			fmt.Fprintln(a.Out, "warning:", w)
		}
	case "show":
		cfg, err := a.load(loc)
		if err != nil {
			return err
		}
		for _, cl := range cfg.Clients {
			for i := range cl.HTTPTokens {
				cl.HTTPTokens[i].SHA256 = "<redacted>"
			}
		}
		b, err := cfg.Marshal()
		if err != nil {
			return err
		}
		a.Out.Write(b)
	case "backups":
		bs, err := config.ListBackups(loc.ConfigFile)
		if err != nil {
			return err
		}
		for _, b := range bs {
			fmt.Fprintln(a.Out, b)
		}
	case "restore":
		if len(pos) < 2 {
			return errors.New("usage: ai-filesystem-access config restore <backup-file>")
		}
		data, err := os.ReadFile(pos[1])
		if err != nil {
			return err
		}
		cfg, err := config.Parse(data, policy.OperationNames())
		if err != nil {
			return fmt.Errorf("backup is not a valid configuration: %w", err)
		}
		if err := a.confirm(fmt.Sprintf("Restore %s from %s?", loc.ConfigFile, pos[1])); err != nil {
			return err
		}
		return a.save(loc, cfg)
	default:
		return fmt.Errorf("unknown config subcommand %q", pos[0])
	}
	return nil
}

func warnings(cfg *config.Config) []string {
	var w []string
	if cfg.Security.Symlinks == config.SymlinksFollow {
		w = append(w, "security.symlinks is follow_within_scope: links inside authorized directories are followed (targets are still authorized)")
	}
	if cfg.Security.HardLinks == config.HardLinksAllow {
		w = append(w, "security.hard_links is allow: a hard link inside an authorized directory can expose a file stored elsewhere")
	}
	if !config.BoolOr(cfg.Sensitive.UseDefaults, true) {
		w = append(w, "sensitive.use_defaults is false: built-in protection for keys, credentials and browser data is disabled")
	}
	if !config.BoolOr(cfg.Audit.Enabled, true) {
		w = append(w, "audit logging is disabled")
	}
	ids := make([]string, 0, len(cfg.Clients))
	for id := range cfg.Clients {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		for _, r := range cfg.Clients[id].Directories {
			if r.Access == config.AccessFull {
				w = append(w, fmt.Sprintf("client %s has full_access on %s", id, r.Path))
			}
			if len(r.AllowSensitive) > 0 {
				w = append(w, fmt.Sprintf("client %s is granted sensitive patterns %v under %s", id, r.AllowSensitive, r.Path))
			}
			if exp, err := config.ExpandPath(r.Path); err == nil {
				if _, err := os.Stat(exp); err != nil && r.Access != config.AccessDeny {
					w = append(w, fmt.Sprintf("client %s: path %s is not accessible (%v)", id, r.Path, errors.Unwrap(err)))
				}
			}
		}
	}
	return w
}

func (a *App) clientsCmd(args []string) error {
	fs, cfgPath := a.flags("clients")
	desc := fs.String("description", "", "description for clients add")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) == 0 {
		return errors.New("usage: ai-filesystem-access clients list|add|remove|enable|disable|ask|token-create|token-revoke")
	}
	loc, err := a.locations(*cfgPath)
	if err != nil {
		return err
	}
	cfg, err := a.load(loc)
	if err != nil {
		return err
	}
	need := func(n int) error {
		if len(pos) < n {
			return fmt.Errorf("missing argument for clients %s", pos[0])
		}
		return nil
	}
	switch pos[0] {
	case "list":
		tw := tabwriter.NewWriter(a.Out, 0, 2, 2, ' ', 0)
		fmt.Fprintln(tw, "CLIENT\tENABLED\tRULES\tOTHER PATHS\tHTTP TOKENS\tDESCRIPTION")
		ids := sortedClients(cfg)
		for _, id := range ids {
			c := cfg.Clients[id]
			fmt.Fprintf(tw, "%s\t%v\t%d\t%s\t%d\t%s\n", id, c.Enabled, len(c.Directories), otherPaths(c), len(c.HTTPTokens), c.Description)
		}
		return tw.Flush()
	case "add":
		if err := need(2); err != nil {
			return err
		}
		id := pos[1]
		if !config.ClientIDPattern.MatchString(id) {
			return errors.New("invalid client id (lowercase letters, digits, '-', '_')")
		}
		if _, ok := cfg.Clients[id]; ok {
			return fmt.Errorf("client %q already exists", id)
		}
		cfg.Clients[id] = &config.Client{Enabled: true, Description: *desc, Directories: []config.DirRule{}}
		fmt.Fprintf(a.Out, "Added client %q with no access (default deny). Grant access with:\n  ai-filesystem-access permissions grant --client %s --path <dir> --access read_only\n", id, id)
		return a.save(loc, cfg)
	case "remove", "disable", "enable", "ask", "token-create", "token-revoke":
		if err := need(2); err != nil {
			return err
		}
		id := pos[1]
		c, ok := cfg.Clients[id]
		if !ok {
			return fmt.Errorf("client %q not found", id)
		}
		switch pos[0] {
		case "remove":
			delete(cfg.Clients, id)
		case "disable":
			c.Enabled = false
		case "enable":
			if err := a.confirm(fmt.Sprintf("Enable client %q with %d rule(s)?", id, len(c.Directories))); err != nil {
				return err
			}
			c.Enabled = true
		case "ask":
			if err := need(3); err != nil {
				return err
			}
			switch pos[2] {
			case "on":
				if err := a.confirm(fmt.Sprintf("Let client %q ask for your approval when it uses a path that no rule covers?\nNothing is granted by this alone; you decide each request. Deny rules and sensitive files stay blocked.", id)); err != nil {
					return err
				}
				c.AskForAccess = true
				fmt.Fprintln(a.Out, "Answer requests with: ai-filesystem-access approvals watch")
			case "off":
				c.AskForAccess = false
				fmt.Fprintln(a.Out, "Access that is already approved stays until it expires: ai-filesystem-access approvals grants")
			default:
				return errors.New("usage: ai-filesystem-access clients ask <id> on|off")
			}
		case "token-create":
			if err := a.confirm(fmt.Sprintf("Create an HTTP bearer token for client %q? Anyone with the token gets this client's access over http://127.0.0.1.", id)); err != nil {
				return err
			}
			tok, digest, err := mcpserver.NewToken()
			if err != nil {
				return err
			}
			tid := fmt.Sprintf("t%d", time.Now().Unix())
			c.HTTPTokens = append(c.HTTPTokens, config.HTTPToken{ID: tid, SHA256: digest, Created: time.Now().UTC().Truncate(time.Second)})
			if err := a.save(loc, cfg); err != nil {
				return err
			}
			fmt.Fprintf(a.Out, "Token id %s for client %s (shown once; only its hash is stored):\n%s\n", tid, id, tok)
			return nil
		case "token-revoke":
			if err := need(3); err != nil {
				return err
			}
			n := len(c.HTTPTokens)
			c.HTTPTokens = slices.DeleteFunc(c.HTTPTokens, func(t config.HTTPToken) bool { return t.ID == pos[2] })
			if len(c.HTTPTokens) == n {
				return fmt.Errorf("token %q not found", pos[2])
			}
		}
		return a.save(loc, cfg)
	}
	return fmt.Errorf("unknown clients subcommand %q", pos[0])
}

func sortedClients(cfg *config.Config) []string {
	ids := make([]string, 0, len(cfg.Clients))
	for id := range cfg.Clients {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

func splitList(s string) []string {
	var out []string
	for _, x := range strings.Split(s, ",") {
		if x = strings.TrimSpace(x); x != "" {
			out = append(out, x)
		}
	}
	return out
}

func (a *App) permissionsCmd(args []string) error {
	fs, cfgPath := a.flags("permissions")
	client := fs.String("client", "", "client id")
	path := fs.String("path", "", "directory or file path")
	op := fs.String("operation", "", "operation for check")
	access := fs.String("access", "", "profile for grant")
	ops := fs.String("operations", "", "comma-separated operations for access custom")
	sens := fs.String("allow-sensitive", "", "comma-separated sensitive patterns to grant")
	appr := fs.String("require-approval", "", "comma-separated approval triggers for this rule")
	since := fs.Duration("since", suggestPeriod, "for suggest: look at requests newer than this")
	minCount := fs.Int("min", 3, "for suggest: only folders refused at least this often")
	dur := fs.Duration("for", 0, "for grant: end the access after this long, e.g. 30m (at most 24h)")
	maxChanges := fs.Int("max-changes", 0, "with --for: allow at most this many changed, created, moved or deleted files and folders")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) == 0 {
		return errors.New("usage: ai-filesystem-access permissions list|check|grant|revoke|presets|preset <name>|suggest")
	}
	timed, limited := false, false
	fs.Visit(func(f *flag.Flag) { timed, limited = timed || f.Name == "for", limited || f.Name == "max-changes" })
	if limited && (!timed || *maxChanges < 1) { // never drop a limit silently
		return errors.New("--max-changes needs a number of at least 1 and works only with permissions grant --for")
	}
	if timed && pos[0] != "grant" { // never make something permanent that was meant to end
		return errors.New("--for works only with permissions grant")
	}
	if pos[0] == "presets" {
		return a.listRuleSets()
	}
	loc, err := a.locations(*cfgPath)
	if err != nil {
		return err
	}
	cfg, err := a.load(loc)
	if err != nil {
		return err
	}
	switch pos[0] {
	case "suggest":
		return a.suggest(loc, cfg, *client, *since, *minCount)
	case "preset":
		if len(pos) != 2 || *client == "" || *path == "" {
			return errors.New("usage: ai-filesystem-access permissions preset <name> --client <id> --path <dir> (names: ai-filesystem-access permissions presets)")
		}
		if *access != "" || *ops != "" || *sens != "" || *appr != "" {
			return errors.New("a preset sets the access itself; to choose it yourself use permissions grant")
		}
		set, err := getRuleSet(pos[1])
		if err != nil {
			return err
		}
		exp, err := config.ExpandPath(*path)
		if err != nil {
			return err
		}
		if fi, err := os.Stat(exp); err != nil || !fi.IsDir() {
			return fmt.Errorf("%s is not an existing folder", *path)
		}
		c, ok := cfg.Clients[*client]
		if !ok {
			return fmt.Errorf("client %q not found (ai-filesystem-access clients add %s)", *client, *client)
		}
		fmt.Fprintf(a.Out, "Preset %s: %s\n", set.name, set.about)
		return a.applyGrant(loc, cfg, *client, c, set.rules(*path)...)
	case "list":
		grants := approval.NewGrantStore(mcpserver.GrantsDir(loc))
		for _, id := range sortedClients(cfg) {
			if *client != "" && id != *client {
				continue
			}
			c := cfg.Clients[id]
			state := "enabled"
			if !c.Enabled {
				state = "DISABLED"
			}
			fmt.Fprintf(a.Out, "%s (%s)\n", id, state)
			if c.AskForAccess {
				fmt.Fprintln(a.Out, "  (paths without a rule: asks for your approval)")
			}
			if len(c.Directories) == 0 && !c.AskForAccess {
				fmt.Fprintln(a.Out, "  (no rules: everything denied, except temporary access listed here)")
			}
			for _, r := range c.Directories {
				opsList := policy.ProfileOperations(r.Access, r.Operations)
				names := make([]string, len(opsList))
				for i, o := range opsList {
					names[i] = string(o)
				}
				fmt.Fprintf(a.Out, "  %-40s %-22s %s\n", r.Path, r.Access, strings.Join(names, ","))
				if r.Exact {
					fmt.Fprintf(a.Out, "  %-40s exact: only this path\n", "")
				}
				if len(r.AllowSensitive) > 0 {
					fmt.Fprintf(a.Out, "  %-40s allow_sensitive: %v\n", "", r.AllowSensitive)
				}
				if t := cfg.EffectiveApprovalTriggers(c, &r); len(t) > 0 && r.Access != config.AccessDeny {
					fmt.Fprintf(a.Out, "  %-40s approval required for: %v\n", "", t)
				}
			}
			for _, g := range grants.Active(id) {
				if !g.Once {
					fmt.Fprintf(a.Out, "  %-40s %-22s until %s (%s)\n", safeText(g.Path), grantAccess(g), g.Expires.Local().Format("2006-01-02 15:04:05"), g.ID)
				}
			}
		}
		return nil
	case "check":
		if *client == "" || *path == "" || *op == "" {
			return errors.New("--client, --path and --operation are required")
		}
		if !slices.Contains(policy.OperationNames(), *op) {
			return fmt.Errorf("unknown operation %q", *op)
		}
		eng := policy.NewEngine(config.NewStaticLoader(cfg), loc.ConfigDir, loc.StateDir)
		eng.UseGrants(approval.NewGrantStore(mcpserver.GrantsDir(loc)))
		snap := eng.Snapshot(*client)
		noFollow := *op == "delete" || *op == "move" || *op == "rename" || *op == "metadata"
		res, err := pathsec.Resolve(*path, pathsec.Options{Base: snap.BaseDirectory(), NoFollowFinal: noFollow})
		if err != nil {
			return err
		}
		d := snap.Decide(policy.Operation(*op), res)
		verdict := "DENIED"
		if d.Allowed {
			verdict = "ALLOWED"
		} else {
			var ask *policy.Ask
			if ask, d = snap.AskFor(policy.Operation(*op), res, d); ask != nil {
				verdict = "ASKS FOR APPROVAL"
			}
		}
		fmt.Fprintf(a.Out, "%s: client=%s operation=%s path=%s\n  resolved: %s\n  code:     %s\n  reason:   %s\n", verdict, *client, *op, *path, res.Path(), d.Code, d.Reason)
		if d.Allowed && len(d.ApprovalTriggers) > 0 {
			fmt.Fprintf(a.Out, "  approval triggers configured: %v\n", d.ApprovalTriggers)
		}
		return nil
	case "grant":
		if *client == "" || *path == "" || *access == "" {
			return errors.New("--client, --path and --access are required")
		}
		c, ok := cfg.Clients[*client]
		if !ok {
			return fmt.Errorf("client %q not found (ai-filesystem-access clients add %s)", *client, *client)
		}
		if timed {
			if *ops != "" || *sens != "" || *appr != "" {
				return errors.New("--for cannot be combined with --operations, --allow-sensitive or --require-approval")
			}
			ap, err := a.openApprovals(*cfgPath)
			if err != nil {
				return err
			}
			return a.grantFor(ap, *client, *path, config.Access(*access), *dur, *maxChanges)
		}
		r := config.DirRule{Path: *path, Access: config.Access(*access), Operations: splitList(*ops), AllowSensitive: splitList(*sens), RequireApproval: splitList(*appr)}
		if r.Access == config.AccessFull {
			r.ConfirmFullAccess = true
		}
		return a.applyGrant(loc, cfg, *client, c, r)
	case "revoke":
		if *client == "" || *path == "" {
			return errors.New("--client and --path are required")
		}
		c, ok := cfg.Clients[*client]
		if !ok {
			return fmt.Errorf("client %q not found", *client)
		}
		idx := findRule(c, *path)
		if idx < 0 {
			return fmt.Errorf("client %q has no rule for %s (to block a path inside a granted directory, grant --access deny; to end temporary access, see approvals grants)", *client, *path)
		}
		c.Directories = slices.Delete(c.Directories, idx, idx+1)
		fmt.Fprintf(a.Out, "Removed rule for %s from %s (takes effect on the next request)\n", *path, *client)
		return a.save(loc, cfg)
	}
	return fmt.Errorf("unknown permissions subcommand %q", pos[0])
}

func otherPaths(c *config.Client) string {
	if c.AskForAccess {
		return "ask"
	}
	return "deny"
}

func findRule(c *config.Client, p string) int {
	want, err := config.ExpandPath(p)
	if err != nil {
		return -1
	}
	for i, r := range c.Directories {
		if got, err := config.ExpandPath(r.Path); err == nil && pathsec.NameEqual(got, want, pathsec.DefaultCaseInsensitive()) {
			return i
		}
	}
	return -1
}

// applyGrant adds or replaces rules, after validation and one confirmation.
func (a *App) applyGrant(loc config.Locations, cfg *config.Config, id string, c *config.Client, rules ...config.DirRule) error {
	var prompts []string
	widens := false
	for _, r := range rules {
		exp, err := config.ExpandPath(r.Path)
		if err != nil {
			return err
		}
		for _, p := range []string{loc.ConfigDir, loc.StateDir} {
			if pathsec.NameEqual(exp, p, true) || strings.HasPrefix(pathsec.FoldName(p), pathsec.FoldName(exp+string(os.PathSeparator))) || strings.HasPrefix(pathsec.FoldName(exp), pathsec.FoldName(p+string(os.PathSeparator))) {
				fmt.Fprintf(a.Out, "note: %s contains or is inside ai-filesystem-access's own configuration/state; that location stays inaccessible regardless of this rule\n", r.Path)
			}
		}
		old := ""
		if i := findRule(c, r.Path); i >= 0 {
			o := c.Directories[i]
			old = fmt.Sprintf(" (replacing existing rule: access %s)", o.Access)
			c.Directories[i] = r
		} else {
			c.Directories = append(c.Directories, r)
		}
		if r.Access == config.AccessDeny {
			prompts = append(prompts, fmt.Sprintf("Deny client %q all access to %s%s", id, exp, old))
			continue
		}
		widens = true
		prompt := fmt.Sprintf("Grant client %q access %q to %s%s\n  operations: %v", id, r.Access, exp, old, policy.ProfileOperations(r.Access, r.Operations))
		if len(r.RequireApproval) > 0 {
			prompt += fmt.Sprintf("\n  asks for your approval: %v", r.RequireApproval)
		}
		if len(r.AllowSensitive) > 0 {
			prompt += fmt.Sprintf("\n  SENSITIVE patterns granted: %v", r.AllowSensitive)
		}
		if r.Access == config.AccessFull {
			prompt += "\n  WARNING: full_access grants every operation on this whole tree."
		}
		prompts = append(prompts, prompt)
	}
	if err := cfg.Validate(policy.OperationNames()); err != nil {
		return err
	}
	if widens {
		if err := a.confirm(strings.Join(prompts, "\n")); err != nil {
			return err
		}
	}
	return a.save(loc, cfg)
}

func (a *App) auditCmd(args []string) error {
	fs, cfgPath := a.flags("audit")
	client := fs.String("client", "", "only this client")
	limit := fs.Int("limit", 50, "maximum events")
	since := fs.Duration("since", 0, "only events newer than this (e.g. 24h)")
	asJSON := fs.Bool("json", false, "print JSON lines")
	denied := fs.Bool("denied", false, "only denials and errors")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	summary := len(pos) > 0 && pos[0] == "summary"
	if len(pos) > 0 && pos[0] != "list" && !summary {
		return fmt.Errorf("unknown audit subcommand %q", pos[0])
	}
	loc, err := a.locations(*cfgPath)
	if err != nil {
		return err
	}
	if summary {
		if *denied {
			return errors.New("--denied is only for audit list; the summary has its own list of refused requests")
		}
		if *since <= 0 {
			*since = summaryPeriod
		}
		rows := summaryRows
		fs.Visit(func(f *flag.Flag) {
			if f.Name == "limit" {
				rows = *limit
			}
		})
		return a.auditSummary(mcpserver.AuditDir(loc), *client, *since, rows, *asJSON)
	}
	f := audit.Filter{Client: *client}
	if *since > 0 {
		f.Since = time.Now().Add(-*since)
	}
	evs, err := audit.Read(mcpserver.AuditDir(loc), f)
	if err != nil {
		return err
	}
	if *denied {
		evs = slices.DeleteFunc(evs, func(e audit.Event) bool {
			return slices.Contains([]string{"allow", "approved", "revoked", audit.DecisionStarted}, e.Decision)
		})
	}
	if *limit > 0 && len(evs) > *limit {
		evs = evs[len(evs)-*limit:]
	}
	if *asJSON {
		enc := json.NewEncoder(a.Out)
		for _, e := range evs {
			_ = enc.Encode(e)
		}
		return nil
	}
	tw := tabwriter.NewWriter(a.Out, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "TIME\tCLIENT\tTOOL\tDECISION\tCODE\tPATH")
	for _, e := range evs {
		p := e.ResolvedPath
		if p == "" {
			p = e.RequestedPath
		}
		if e.DestPath != "" {
			p += " -> " + e.DestPath
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", e.Time.Local().Format("2006-01-02 15:04:05"), e.Client, e.Tool, e.Decision, e.Code, p)
	}
	return tw.Flush()
}

// stablePath returns the path of this program to store in a client's
// configuration. If the command on PATH is a link to it, that is the link:
// package managers such as Homebrew keep each version in its own directory,
// remove it on upgrade, and only keep the link in place.
func stablePath(exe string) (string, error) {
	resolved, err := filepath.EvalSymlinks(exe)
	if err != nil {
		return "", err
	}
	if link, err := exec.LookPath(filepath.Base(resolved)); err == nil && filepath.IsAbs(link) {
		if target, err := filepath.EvalSymlinks(link); err == nil && target == resolved {
			return link, nil
		}
	}
	return resolved, nil
}

func (a *App) setupCmd(args []string) error {
	fs, cfgPath := a.flags("setup")
	name := fs.String("name", "", "MCP server name in the client configuration (default: files; ai-filesystem for codex)")
	client := fs.String("client", "", "ai-filesystem-access client id (default: the platform's id)")
	apply := fs.Bool("apply", false, "merge the server into the platform's configuration file (backup + confirmation)")
	replace := fs.Bool("replace", false, "with --apply, replace an existing server of the same name")
	rollback := fs.Bool("rollback", false, "restore the most recent ai-filesystem-access backup of the platform's configuration file")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) == 0 {
		return errors.New("usage: ai-filesystem-access setup <" + strings.Join(platform.IDs(), "|") + ">")
	}
	p, err := platform.Get(pos[0])
	if err != nil {
		return err
	}
	if *name == "" {
		*name = p.DefaultServer()
	}
	cid := *client
	if cid == "" {
		cid = p.ClientID
	}
	bin, err := a.Executable()
	if err != nil {
		return err
	}
	if bin, err = stablePath(bin); err != nil {
		return err
	}
	loc, err := a.locations(*cfgPath)
	if err != nil {
		return err
	}
	if cfg, err := a.load(loc); err == nil {
		if _, ok := cfg.Clients[cid]; !ok {
			fmt.Fprintf(a.Out, "note: ai-filesystem-access client %q is not configured yet; run: ai-filesystem-access clients add %s\n\n", cid, cid)
		}
	}
	if *cfgPath != "" || os.Getenv(config.EnvConfig) != "" {
		fmt.Fprintf(a.Out, "note: a non-default configuration path is in use; add --config %s to the server args or set %s in the server environment.\n\n", loc.ConfigFile, config.EnvConfig)
	}
	fmt.Fprintf(a.Out, "%s — transport: %s, ai-filesystem-access client id: %s\n\n", p.Name, p.Transport, cid)
	if p.Command != nil {
		fmt.Fprintf(a.Out, "Run this command to register the server (it uses the platform's own CLI):\n\n  %s\n\n", shellJoin(p.Command(bin, *name, cid)))
	}
	var file string
	if p.ConfigFile != nil {
		file, err = p.ConfigFile()
		if err != nil {
			return err
		}
		fmt.Fprintf(a.Out, "Configuration file: %s\nAdd this entry under %q (keep your other servers):\n\n%s\n\n", file, p.ServersKey, p.Snippet(bin, *name, cid))
	} else if p.Command != nil && p.ServersKey != "" {
		fmt.Fprintf(a.Out, "Or add this entry under %q in the platform's configuration file:\n\n%s\n\n", p.ServersKey, p.Snippet(bin, *name, cid))
	} else if p.ID == "generic" {
		fmt.Fprintf(a.Out, "Generic stdio configuration:\n\n%s\n\n", p.Snippet(bin, *name, cid))
	}
	for _, n := range p.Notes {
		fmt.Fprintln(a.Out, "•", n)
	}
	if p.DocsURL != "" {
		fmt.Fprintln(a.Out, "• Platform documentation:", p.DocsURL)
	}
	if !*apply && !*rollback {
		return nil
	}
	if file == "" {
		return fmt.Errorf("--apply/--rollback are only available for platforms configured through a JSON file; for %s run the command above", p.Name)
	}
	if *rollback {
		b, err := platform.LatestBackup(file)
		if err != nil {
			return err
		}
		if err := a.confirm(fmt.Sprintf("Restore %s from %s?", file, b)); err != nil {
			return err
		}
		data, err := os.ReadFile(b)
		if err != nil {
			return err
		}
		if err := config.WriteFileAtomic(file, data, 0o600); err != nil {
			return err
		}
		fmt.Fprintln(a.Out, "Restored", file)
		return nil
	}
	existing, err := os.ReadFile(file)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	merged, err := p.Merge(existing, bin, *name, cid, *replace)
	if err != nil {
		return err
	}
	fmt.Fprintf(a.Out, "\nProposed new content of %s:\n%s\n", file, string(merged))
	if err := a.confirm("Write this configuration? A backup of the current file is kept and `ai-filesystem-access setup " + p.ID + " --rollback` restores it."); err != nil {
		return err
	}
	b, err := platform.Backup(file)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		return err
	}
	if err := config.WriteFileAtomic(file, merged, 0o600); err != nil {
		return err
	}
	if b != "" {
		fmt.Fprintln(a.Out, "Backup:", b)
	}
	fmt.Fprintln(a.Out, "Updated", file, "— restart", p.Name, "to load the server.")
	return nil
}

func shellJoin(args []string) string {
	out := make([]string, len(args))
	for i, s := range args {
		if s == "" || strings.ContainsAny(s, " \t'\"\\$`!*?[]{}()<>|&;#~") {
			out[i] = "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
		} else {
			out[i] = s
		}
	}
	return strings.Join(out, " ")
}
