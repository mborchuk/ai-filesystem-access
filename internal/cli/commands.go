package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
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

audit:
  enabled: true
  max_size_mb: 10
  max_files: 10
  retention_days: 90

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
	fmt.Fprintf(a.Out, "Created %s\nState directory: %s\n\nNext steps:\n  ai-filesystem-access clients add claude-desktop\n  ai-filesystem-access permissions grant --client claude-desktop --path ~/Work --access read_only\n  ai-filesystem-access setup claude-desktop\n", loc.ConfigFile, loc.StateDir)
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
		return errors.New("usage: ai-filesystem-access clients list|add|remove|enable|disable|token-create|token-revoke")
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
		fmt.Fprintln(tw, "CLIENT\tENABLED\tRULES\tHTTP TOKENS\tDESCRIPTION")
		ids := sortedClients(cfg)
		for _, id := range ids {
			c := cfg.Clients[id]
			fmt.Fprintf(tw, "%s\t%v\t%d\t%d\t%s\n", id, c.Enabled, len(c.Directories), len(c.HTTPTokens), c.Description)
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
	case "remove", "disable", "enable", "token-create", "token-revoke":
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
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) == 0 {
		return errors.New("usage: ai-filesystem-access permissions list|check|grant|revoke")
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
	case "list":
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
			if len(c.Directories) == 0 {
				fmt.Fprintln(a.Out, "  (no rules: everything denied)")
			}
			for _, r := range c.Directories {
				opsList := policy.ProfileOperations(r.Access, r.Operations)
				names := make([]string, len(opsList))
				for i, o := range opsList {
					names[i] = string(o)
				}
				fmt.Fprintf(a.Out, "  %-40s %-22s %s\n", r.Path, r.Access, strings.Join(names, ","))
				if len(r.AllowSensitive) > 0 {
					fmt.Fprintf(a.Out, "  %-40s allow_sensitive: %v\n", "", r.AllowSensitive)
				}
				if t := cfg.EffectiveApprovalTriggers(c, &r); len(t) > 0 && r.Access != config.AccessDeny {
					fmt.Fprintf(a.Out, "  %-40s approval required for: %v\n", "", t)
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
			return fmt.Errorf("client %q has no rule for %s (to block a path inside a granted directory, grant --access deny)", *client, *path)
		}
		c.Directories = slices.Delete(c.Directories, idx, idx+1)
		fmt.Fprintf(a.Out, "Removed rule for %s from %s (takes effect on the next request)\n", *path, *client)
		return a.save(loc, cfg)
	}
	return fmt.Errorf("unknown permissions subcommand %q", pos[0])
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

// applyGrant adds or replaces a rule after validation and confirmation.
func (a *App) applyGrant(loc config.Locations, cfg *config.Config, id string, c *config.Client, r config.DirRule) error {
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
	if err := cfg.Validate(policy.OperationNames()); err != nil {
		return err
	}
	opsList := policy.ProfileOperations(r.Access, r.Operations)
	prompt := fmt.Sprintf("Grant client %q access %q to %s%s\n  operations: %v", id, r.Access, exp, old, opsList)
	if len(r.AllowSensitive) > 0 {
		prompt += fmt.Sprintf("\n  SENSITIVE patterns granted: %v", r.AllowSensitive)
	}
	if r.Access == config.AccessFull {
		prompt += "\n  WARNING: full_access grants every operation on this whole tree."
	}
	if r.Access != config.AccessDeny {
		if err := a.confirm(prompt); err != nil {
			return err
		}
	}
	return a.save(loc, cfg)
}

func (a *App) approvalsCmd(args []string) error {
	fs, cfgPath := a.flags("approvals")
	all := fs.Bool("all", false, "include decided and expired requests")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) == 0 {
		pos = []string{"list"}
	}
	loc, err := a.locations(*cfgPath)
	if err != nil {
		return err
	}
	cfg, err := a.load(loc)
	if err != nil {
		return err
	}
	store := approval.NewStore(mcpserver.ApprovalsDir(loc), cfg.Approvals.TTL.Duration)
	switch pos[0] {
	case "list":
		list, err := store.List()
		if err != nil {
			return err
		}
		tw := tabwriter.NewWriter(a.Out, 0, 2, 2, ' ', 0)
		fmt.Fprintln(tw, "ID\tKIND\tCLIENT\tSTATUS\tREQUEST\tEXPIRES")
		n := 0
		for _, r := range list {
			expired := time.Now().After(r.Expires)
			if !*all && (r.Status != approval.StatusPending || expired) {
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
	case "show", "approve", "deny":
		if len(pos) < 2 {
			return fmt.Errorf("usage: ai-filesystem-access approvals %s <id>", pos[0])
		}
		r, err := store.Get(pos[1])
		if err != nil {
			return err
		}
		detail := describe(r)
		if pos[0] == "show" {
			fmt.Fprintln(a.Out, detail)
			return nil
		}
		if pos[0] == "deny" {
			if _, err := store.Decide(r.ID, false); err != nil {
				return err
			}
			fmt.Fprintln(a.Out, "Denied", r.ID)
			return nil
		}
		if r.Status != approval.StatusPending {
			return fmt.Errorf("request is %s", r.Status)
		}
		if err := a.confirm(detail + "\nApprove this request?"); err != nil {
			return err
		}
		if r.Kind == approval.KindPermission {
			c, ok := cfg.Clients[r.Client]
			if !ok {
				return fmt.Errorf("client %q no longer exists", r.Client)
			}
			rule := config.DirRule{Path: r.Paths[0], Access: config.Access(r.RequestedAccess)}
			if i := findRule(c, rule.Path); i >= 0 {
				c.Directories[i].Access = rule.Access
			} else {
				c.Directories = append(c.Directories, rule)
			}
			if err := cfg.Validate(policy.OperationNames()); err != nil {
				return err
			}
			if err := a.save(loc, cfg); err != nil {
				return err
			}
		}
		if _, err := store.Decide(r.ID, true); err != nil {
			return err
		}
		if r.Kind == approval.KindOperation {
			fmt.Fprintf(a.Out, "Approved %s. The AI client can now retry the operation once with approval_id=%s (valid for %s).\n", r.ID, r.ID, cfg.Approvals.TTL.Duration)
		} else {
			fmt.Fprintf(a.Out, "Approved %s: client %s now has %s on %s.\n", r.ID, r.Client, r.RequestedAccess, r.Paths[0])
		}
		return nil
	case "purge":
		fmt.Fprintf(a.Out, "Removed %d old request(s)\n", store.Purge())
		return nil
	}
	return fmt.Errorf("unknown approvals subcommand %q", pos[0])
}

func summary(r *approval.Request) string {
	if r.Kind == approval.KindPermission {
		return fmt.Sprintf("grant %s on %s", r.RequestedAccess, r.Paths[0])
	}
	s := r.Operation + " " + strings.Join(r.Paths, " -> ")
	if e := r.Params["entries"]; e != "" && e != "1" {
		s += fmt.Sprintf(" (%s entries)", e)
	}
	return s
}

func describe(r *approval.Request) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Request %s\n  kind:     %s\n  client:   %s\n  status:   %s\n  created:  %s\n  expires:  %s\n", r.ID, r.Kind, r.Client, r.Status,
		r.Created.Local().Format(time.RFC1123), r.Expires.Local().Format(time.RFC1123))
	if r.Kind == approval.KindPermission {
		fmt.Fprintf(&b, "  access:   %s\n  path:     %s\n  reason:   %q (written by the AI client)\n", r.RequestedAccess, r.Paths[0], r.Reason)
	} else {
		fmt.Fprintf(&b, "  operation: %s\n  triggers:  %v\n", r.Operation, r.Triggers)
		for _, p := range r.Paths {
			fmt.Fprintf(&b, "  path:      %s\n", p)
		}
		keys := make([]string, 0, len(r.Params))
		for k := range r.Params {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if r.Params[k] != "" {
				fmt.Fprintf(&b, "  %s: %s\n", k, r.Params[k])
			}
		}
	}
	return b.String()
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
	if len(pos) > 0 && pos[0] != "list" {
		return fmt.Errorf("unknown audit subcommand %q", pos[0])
	}
	loc, err := a.locations(*cfgPath)
	if err != nil {
		return err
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
		evs = slices.DeleteFunc(evs, func(e audit.Event) bool { return e.Decision == "allow" })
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

func (a *App) setupCmd(args []string) error {
	fs, cfgPath := a.flags("setup")
	name := fs.String("name", "files", "MCP server name in the client configuration")
	client := fs.String("client", "", "ai-filesystem-access client id (default: the platform's id)")
	apply := fs.Bool("apply", false, "merge the server into the platform's configuration file (backup + confirmation)")
	replace := fs.Bool("replace", false, "with --apply, replace an existing server of the same name")
	rollback := fs.Bool("rollback", false, "restore the most recent ai-filesystem-access backup of the platform's configuration file")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) == 0 {
		return errors.New("usage: ai-filesystem-access setup <claude-desktop|claude-code|kiro|kiro-cli|codex|generic>")
	}
	p, err := platform.Get(pos[0])
	if err != nil {
		return err
	}
	cid := *client
	if cid == "" {
		cid = p.ClientID
	}
	bin, err := a.Executable()
	if err != nil {
		return err
	}
	if bin, err = filepath.EvalSymlinks(bin); err != nil {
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
