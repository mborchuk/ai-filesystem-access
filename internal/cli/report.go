package cli

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/mborchuk/ai-filesystem-access/internal/audit"
	"github.com/mborchuk/ai-filesystem-access/internal/config"
	"github.com/mborchuk/ai-filesystem-access/internal/mcpserver"
	"github.com/mborchuk/ai-filesystem-access/internal/pathsec"
	"github.com/mborchuk/ai-filesystem-access/internal/policy"
)

const (
	summaryPeriod = 7 * 24 * time.Hour
	summaryRows   = 10
	suggestPeriod = 30 * 24 * time.Hour
)

// clientTotals counts the requests of one client by outcome.
type clientTotals struct {
	Client   string `json:"client"`
	Requests int    `json:"requests"`
	Allowed  int    `json:"allowed"`
	Refused  int    `json:"refused"`
	Asked    int    `json:"asked"`
	Failed   int    `json:"failed"`
	// Unfinished requests were recorded as started and have no result.
	Unfinished int `json:"unfinished"`
}

// pathCount says how often a client did the same thing with a path.
type pathCount struct {
	Client    string `json:"client"`
	Count     int    `json:"count"`
	Operation string `json:"operation"`
	Code      string `json:"code,omitempty"`
	Path      string `json:"path"`
}

type auditSummary struct {
	Since   time.Time      `json:"since"`
	Clients []clientTotals `json:"clients"`
	Used    []pathCount    `json:"used"`
	Refused []pathCount    `json:"refused"`
	Answers map[string]int `json:"answers"`
}

// eventPath is the path an event is about.
func eventPath(e audit.Event) string { return cmp.Or(e.ResolvedPath, e.RequestedPath) }

func summarize(evs []audit.Event, since time.Time) auditSummary {
	totals := map[string]*clientTotals{}
	used, refused := map[pathCount]int{}, map[pathCount]int{}
	started := map[string]string{} // request id -> client
	s := auditSummary{Since: since.UTC(), Clients: []clientTotals{}, Answers: map[string]int{}}
	for _, e := range evs {
		switch e.Decision {
		case "approved", "denied", "revoked": // made by the user in a terminal
			s.Answers[e.Decision]++
			continue
		}
		t := totals[e.Client]
		if t == nil {
			t = &clientTotals{Client: e.Client}
			totals[e.Client] = t
		}
		if e.Decision == audit.DecisionStarted {
			started[e.Request] = e.Client
			continue
		}
		delete(started, e.Request)
		t.Requests++
		k := pathCount{Client: e.Client, Operation: e.Operation, Path: eventPath(e)}
		switch e.Decision {
		case "allow":
			t.Allowed++
			if k.Path != "" {
				used[k]++
			}
		case "deny":
			t.Refused++
			k.Code = e.Code
			refused[k]++
		case "approval_required":
			t.Asked++
		default:
			t.Failed++
		}
	}
	for _, client := range started {
		totals[client].Requests++
		totals[client].Unfinished++
	}
	for _, id := range slices.Sorted(maps.Keys(totals)) {
		s.Clients = append(s.Clients, *totals[id])
	}
	s.Used, s.Refused = ranked(used), ranked(refused)
	return s
}

// ranked returns the counts, most frequent first.
func ranked(m map[pathCount]int) []pathCount {
	out := make([]pathCount, 0, len(m))
	for k, n := range m {
		k.Count = n
		out = append(out, k)
	}
	slices.SortFunc(out, func(a, b pathCount) int {
		return cmp.Or(cmp.Compare(b.Count, a.Count), cmp.Compare(a.Client, b.Client), cmp.Compare(a.Path, b.Path),
			cmp.Compare(a.Operation, b.Operation), cmp.Compare(a.Code, b.Code))
	})
	return out
}

// printSummary writes s; rows limits each list (0: no limit).
func printSummary(w io.Writer, s auditSummary, rows int) error {
	fmt.Fprintf(w, "Requests since %s\n\n", s.Since.Local().Format("2006-01-02 15:04"))
	if len(s.Clients) == 0 {
		fmt.Fprintln(w, "None.")
	} else {
		tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
		fmt.Fprintln(tw, "CLIENT\tREQUESTS\tALLOWED\tREFUSED\tASKED YOU\tFAILED\tNO RESULT")
		for _, t := range s.Clients {
			fmt.Fprintf(tw, "%s\t%d\t%d\t%d\t%d\t%d\t%d\n", t.Client, t.Requests, t.Allowed, t.Refused, t.Asked, t.Failed, t.Unfinished)
		}
		if err := tw.Flush(); err != nil {
			return err
		}
	}
	list := func(title string, l []pathCount, codes bool) error {
		if len(l) == 0 {
			return nil
		}
		fmt.Fprintf(w, "\n%s\n", title)
		more := 0
		if rows > 0 && len(l) > rows {
			more, l = len(l)-rows, l[:rows]
		}
		tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
		for _, c := range l {
			code := ""
			if codes {
				code = c.Code + "\t"
			}
			fmt.Fprintf(tw, "  %d×\t%s\t%s\t%s%s\n", c.Count, c.Client, c.Operation, code, safeText(c.Path))
		}
		if err := tw.Flush(); err != nil {
			return err
		}
		if more > 0 {
			fmt.Fprintf(w, "  … and %d more (--limit 0 shows all)\n", more)
		}
		return nil
	}
	if err := list("Used most", s.Used, false); err != nil {
		return err
	}
	if err := list("Refused", s.Refused, true); err != nil {
		return err
	}
	if len(s.Answers) > 0 {
		fmt.Fprintf(w, "\nYour answers: %d approved, %d denied, %d revoked\n", s.Answers["approved"], s.Answers["denied"], s.Answers["revoked"])
	}
	return nil
}

func (a *App) auditSummary(dir, client string, since time.Duration, rows int, asJSON bool) error {
	from := time.Now().Add(-since)
	evs, err := audit.Read(dir, audit.Filter{Client: client, Since: from})
	if err != nil {
		return err
	}
	s := summarize(evs, from)
	if asJSON {
		enc := json.NewEncoder(a.Out)
		enc.SetIndent("", "  ")
		return enc.Encode(s)
	}
	return printSummary(a.Out, s, rows)
}

// suggestion is a rule the user may want, based on refused requests.
type suggestion struct {
	client string
	dir    string
	access config.Access
	count  int
}

// suggestRules finds folders that no rule covers and that clients asked for at
// least minCount times. It only reads. The counts are controlled by the AI
// client, so it never suggests anything the policy protects, access to delete
// or move, or a path the user has denied.
func suggestRules(cfg *config.Config, loc config.Locations, evs []audit.Event, minCount int) []suggestion {
	type key struct{ client, path string }
	var denied []key
	for _, e := range evs {
		if e.Decision == "denied" && e.ResolvedPath != "" {
			denied = append(denied, key{e.Client, e.ResolvedPath})
		}
	}
	// A folder is out when the user denied it, something in it or a folder around it.
	userDenied := func(k key) bool {
		return slices.ContainsFunc(denied, func(d key) bool {
			return d.client == k.client && (within(d.path, k.path) || within(k.path, d.path))
		})
	}
	// Ask mode's own checks decide what may be offered; turn it on in a copy.
	trial := cfg.Clone()
	for _, c := range trial.Clients {
		c.AskForAccess = true
	}
	eng := policy.NewEngine(config.NewStaticLoader(trial), loc.ConfigDir, loc.StateDir)
	snaps := map[string]*policy.Snapshot{}
	found := map[key]*suggestion{}
	for _, e := range evs {
		noRule := e.Decision == "deny" && e.Code == policy.CodeNoRule
		if !noRule && e.Decision != "approval_required" {
			continue
		}
		op, p := policy.Operation(e.Operation), e.ResolvedPath
		if op == policy.OpCopy {
			if e.DestPath == "" { // the source was refused
				op = policy.OpRead
			} else {
				p = e.DestPath
			}
		}
		access := policy.AccessFor(op)
		if access == "" || p == "" || p != safeText(p) {
			continue
		}
		if access != config.AccessReadOnly {
			access = config.AccessReadWriteNoDelete
		}
		res, err := pathsec.Resolve(p, pathsec.Options{})
		if err != nil {
			continue
		}
		// The rule is for the folder: the path itself, or the one it is in.
		if !res.Exists() || !res.Info().IsDir() {
			if res, err = pathsec.Resolve(filepath.Dir(p), pathsec.Options{}); err != nil || !res.Exists() || !res.Info().IsDir() {
				continue
			}
		}
		k := key{e.Client, res.Path()}
		if userDenied(k) {
			continue
		}
		if s := found[k]; s != nil {
			s.count++
			if access != config.AccessReadOnly {
				s.access = access
			}
			continue
		}
		snap := snaps[e.Client]
		if snap == nil {
			snap = eng.Snapshot(e.Client)
			snaps[e.Client] = snap
		}
		d := snap.Decide(policy.OpList, res)
		if d.Allowed {
			continue // a rule was added since
		}
		if ask, _ := snap.AskFor(policy.OpList, res, d); ask == nil {
			continue
		}
		found[k] = &suggestion{client: e.Client, dir: res.Path(), access: access, count: 1}
	}
	var out []suggestion
	for _, s := range found {
		if s.count >= minCount {
			out = append(out, *s)
		}
	}
	slices.SortFunc(out, func(a, b suggestion) int {
		return cmp.Or(cmp.Compare(b.count, a.count), cmp.Compare(a.client, b.client), cmp.Compare(a.dir, b.dir))
	})
	return out
}

// within reports whether p is dir or below it. Both are resolved paths.
func within(p, dir string) bool {
	rel, err := filepath.Rel(dir, p)
	return err == nil && (rel == "." || filepath.IsLocal(rel))
}

func (a *App) suggest(loc config.Locations, cfg *config.Config, client string, since time.Duration, minCount int) error {
	if since <= 0 || minCount < 1 {
		return errors.New("--since and --min must be positive")
	}
	evs, err := audit.Read(mcpserver.AuditDir(loc), audit.Filter{Client: client, Since: time.Now().Add(-since)})
	if err != nil {
		return err
	}
	l := suggestRules(cfg, loc, evs, minCount)
	if len(l) == 0 {
		fmt.Fprintf(a.Out, "No suggestions: no folder without a rule was refused %d or more times.\n", minCount)
		return nil
	}
	fmt.Fprint(a.Out, "Folders that no rule covers and that an AI client asked for. Nothing has been changed.\nA high count only shows that the client kept asking. Add a rule if you want it to have the folder.\n")
	for _, s := range l {
		fmt.Fprintf(a.Out, "\n%s asked %d times for %s\n  %s\n", s.client, s.count, s.dir,
			shellJoin([]string{"ai-filesystem-access", "permissions", "grant", "--client", s.client, "--path", s.dir, "--access", string(s.access)}))
	}
	return nil
}

// ruleSet is a ready-made group of rules for one folder.
type ruleSet struct {
	name, about string
	rules       func(dir string) []config.DirRule
}

var ruleSets = []ruleSet{
	{"documents", "read and search the folder; change nothing", func(dir string) []config.DirRule {
		return []config.DirRule{{Path: dir, Access: config.AccessReadOnly}}
	}},
	{"coding", "read and change a project; ask you before deleting or moving; no access to its .git", func(dir string) []config.DirRule {
		return []config.DirRule{
			{Path: dir, Access: config.AccessReadWrite, RequireApproval: []string{config.ApproveDelete, config.ApproveMove}},
			{Path: filepath.Join(dir, ".git"), Access: config.AccessDeny},
		}
	}},
	{"add-only", "read the folder and add new files; never change or delete existing ones", func(dir string) []config.DirRule {
		return []config.DirRule{{Path: dir, Access: config.AccessCustom, Operations: []string{string(policy.OpList), string(policy.OpRead),
			string(policy.OpSearch), string(policy.OpMetadata), string(policy.OpCreateFile), string(policy.OpCreateDirectory)}}}
	}},
}

func (a *App) listRuleSets() error {
	tw := tabwriter.NewWriter(a.Out, 0, 2, 2, ' ', 0)
	for _, s := range ruleSets {
		fmt.Fprintf(tw, "%s\t%s\n", s.name, s.about)
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	fmt.Fprintln(a.Out, "\nUse one with: ai-filesystem-access permissions preset <name> --client <id> --path <dir>")
	return nil
}

func getRuleSet(name string) (ruleSet, error) {
	names := make([]string, len(ruleSets))
	for i, s := range ruleSets {
		if s.name == name {
			return s, nil
		}
		names[i] = s.name
	}
	return ruleSet{}, fmt.Errorf("unknown preset %q (known: %s)", name, strings.Join(names, ", "))
}
