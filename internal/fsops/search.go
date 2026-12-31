package fsops

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"io/fs"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/mborchuk/ai-filesystem-access/internal/glob"
	"github.com/mborchuk/ai-filesystem-access/internal/pathsec"
	"github.com/mborchuk/ai-filesystem-access/internal/policy"
)

// walkStats summarizes a tree walk.
type walkStats struct {
	Visited        int    `json:"visited"`
	SkippedDenied  int    `json:"skipped_denied"`
	SkippedSymlink int    `json:"skipped_symlinks"`
	Truncated      bool   `json:"truncated"`
	TruncatedBy    string `json:"truncated_by,omitempty"`
}

// walkFn is called for each entry; returning skipDir prunes a directory.
type walkFn func(rel string, child *pathsec.Resolved) (descend bool, stop bool, err error)

// walk performs a bounded, non-following, identity-checked tree walk below
// res inside sc. Entries the client may not search are skipped (and their
// subtrees pruned), never reported.
func (o *op) walk(sc *scope, res *pathsec.Resolved, maxDepth int, operation policy.Operation, fn walkFn) (*walkStats, error) {
	st := &walkStats{}
	type item struct {
		res   *pathsec.Resolved
		rel   string // relative to the walk root (slash-separated)
		depth int
	}
	stack := []item{{res: res, rel: "", depth: 0}}
	maxEntries := o.cfg.Limits.MaxSearchEntries
	for len(stack) > 0 {
		if err := o.ctxErr(); err != nil {
			st.Truncated, st.TruncatedBy = true, "timeout"
			return st, nil
		}
		it := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		rel, err := sc.rel(it.res.Comps)
		if err != nil {
			return st, err
		}
		f, err := sc.root.Open(rel)
		if err != nil {
			continue // vanished or unreadable: skip
		}
		fi, err := f.Stat()
		if err != nil || verifySame(fi, it.res.Info()) != nil || !fi.IsDir() {
			f.Close()
			continue // replaced concurrently: skip rather than follow
		}
		ents, err := f.ReadDir(-1)
		f.Close()
		if err != nil {
			continue
		}
		slices.SortFunc(ents, func(a, b fs.DirEntry) int { return strings.Compare(b.Name(), a.Name()) })
		var subdirs []item
		for _, e := range ents {
			if o.ctxErr() != nil {
				st.Truncated, st.TruncatedBy = true, "timeout"
				return st, nil
			}
			st.Visited++
			if maxEntries > 0 && st.Visited > maxEntries {
				st.Truncated, st.TruncatedBy = true, "max_search_entries"
				return st, nil
			}
			info, err := e.Info()
			if err != nil {
				continue
			}
			child := it.res.Child(e.Name(), info)
			if d := o.snap.Decide(operation, child); !d.Allowed {
				st.SkippedDenied++
				continue
			}
			crel := e.Name()
			if it.rel != "" {
				crel = it.rel + "/" + e.Name()
			}
			if info.Mode()&fs.ModeSymlink != 0 {
				st.SkippedSymlink++
			}
			descend, stop, err := fn(crel, child)
			if err != nil {
				return st, err
			}
			if stop {
				st.Truncated, st.TruncatedBy = true, "max_results"
				return st, nil
			}
			if descend && info.IsDir() && info.Mode()&fs.ModeSymlink == 0 {
				if it.depth+1 >= maxDepth {
					st.Truncated, st.TruncatedBy = true, "max_search_depth"
					continue
				}
				subdirs = append(subdirs, item{res: child, rel: crel, depth: it.depth + 1})
			}
		}
		for i := len(subdirs) - 1; i >= 0; i-- {
			stack = append(stack, subdirs[i])
		}
	}
	if o.ctxErr() != nil { // the last entry was not finished
		st.Truncated, st.TruncatedBy = true, "timeout"
	}
	return st, nil
}

// SearchFilesInput is the input of search_files.
type SearchFilesInput struct {
	Path            string   `json:"path" jsonschema:"directory to search recursively"`
	Pattern         string   `json:"pattern" jsonschema:"glob matched against the file name, or against the relative path when it contains '/'; supports *, ?, [...] and **"`
	Exclude         []string `json:"exclude,omitempty" jsonschema:"glob patterns to exclude (e.g. node_modules, .git)"`
	IncludeDirs     bool     `json:"include_directories,omitempty" jsonschema:"also return matching directories"`
	MaxResults      int      `json:"max_results,omitempty"`
	MaxDepth        int      `json:"max_depth,omitempty"`
	CaseInsensitive bool     `json:"case_insensitive,omitempty"`
}

// SearchFilesOutput is the output of search_files.
type SearchFilesOutput struct {
	Root    string      `json:"root"`
	Matches []FileEntry `json:"matches"`
	Stats   *walkStats  `json:"stats"`
}

func (o *op) limits(maxResults, maxDepth int) (int, int) {
	r, d := o.cfg.Limits.MaxSearchResults, o.cfg.Limits.MaxSearchDepth
	if maxResults > 0 && maxResults < r {
		r = maxResults
	}
	if maxDepth > 0 && maxDepth < d {
		d = maxDepth
	}
	return r, d
}

// maxGlobs bounds the patterns that every visited entry is compared with.
const maxGlobs = 100

func validGlobs(ps ...string) error {
	if len(ps) > maxGlobs {
		return newErr(CodeInvalidArgument, "at most %d patterns are allowed", maxGlobs)
	}
	for _, p := range ps {
		if len(p) > 512 {
			return newErr(CodeInvalidArgument, "pattern too long")
		}
		if err := glob.Validate(p); err != nil {
			return newErr(CodeInvalidArgument, "invalid glob pattern %q", p)
		}
	}
	return nil
}

func excluded(rel string, excl []string, fold bool) bool {
	for _, x := range excl {
		if glob.Match(x, rel, fold) || glob.Match(x, path.Base(rel), fold) {
			return true
		}
	}
	return false
}

// SearchFiles finds files by name or path glob.
func (s *Service) SearchFiles(ctx context.Context, c Caller, in SearchFilesInput) (out *SearchFilesOutput, err error) {
	o := s.begin(ctx, c, "search_files", string(policy.OpSearch))
	defer func() { err = o.end(err) }()
	if in.Pattern == "" {
		return nil, newErr(CodeInvalidArgument, "pattern is required")
	}
	if err := validGlobs(append([]string{in.Pattern}, in.Exclude...)...); err != nil {
		return nil, err
	}
	res, d, err := o.resolveAuthorize(in.Path, policy.OpSearch, false)
	if err != nil {
		return nil, err
	}
	if !res.Exists() || !res.Info().IsDir() {
		return nil, newErr(CodeNotDirectory, "search root must be an existing directory")
	}
	sc, err := openScope(res.Volume, res.Comps, d.Depth)
	if err != nil {
		return nil, err
	}
	defer sc.Close()
	maxRes, maxDepth := o.limits(in.MaxResults, in.MaxDepth)
	out = &SearchFilesOutput{Root: res.Path(), Matches: []FileEntry{}}
	out.Stats, err = o.walk(sc, res, maxDepth, policy.OpSearch, func(rel string, child *pathsec.Resolved) (bool, bool, error) {
		if excluded(rel, in.Exclude, in.CaseInsensitive) {
			return false, false, nil
		}
		info := child.Info()
		if (info.IsDir() && !in.IncludeDirs) || !glob.Match(in.Pattern, rel, in.CaseInsensitive) {
			return true, false, nil
		}
		if len(out.Matches) >= maxRes {
			return false, true, nil
		}
		fe := FileEntry{Name: child.Name(), Path: child.Path(), Type: entryType(info.Mode())}
		if info.Mode().IsRegular() {
			fe.Size = info.Size()
		}
		out.Matches = append(out.Matches, fe)
		return true, false, nil
	})
	o.ev.Count = len(out.Matches)
	return out, err
}

// SearchContentInput is the input of search_content.
type SearchContentInput struct {
	Path            string   `json:"path" jsonschema:"directory (searched recursively) or single file"`
	Query           string   `json:"query" jsonschema:"literal text, or an RE2 regular expression when regex is true"`
	Regex           bool     `json:"regex,omitempty"`
	CaseInsensitive bool     `json:"case_insensitive,omitempty"`
	Include         []string `json:"include,omitempty" jsonschema:"only search files matching these globs (e.g. *.go)"`
	Exclude         []string `json:"exclude,omitempty" jsonschema:"skip files/directories matching these globs"`
	MaxResults      int      `json:"max_results,omitempty"`
	MaxDepth        int      `json:"max_depth,omitempty"`
}

// ContentMatch is a single matching line.
type ContentMatch struct {
	Path   string `json:"path"`
	Line   int    `json:"line"`
	Column int    `json:"column"`
	Text   string `json:"text" jsonschema:"the matching line, truncated to 300 characters"`
}

// SearchContentOutput is the output of search_content.
type SearchContentOutput struct {
	Root          string         `json:"root"`
	Matches       []ContentMatch `json:"matches"`
	FilesSearched int            `json:"files_searched"`
	FilesSkipped  int            `json:"files_skipped" jsonschema:"binary, oversized, special or concurrently-modified files"`
	Stats         *walkStats     `json:"stats"`
}

// SearchContent searches file contents. A file is searched only if the
// client may both search and read it.
func (s *Service) SearchContent(ctx context.Context, c Caller, in SearchContentInput) (out *SearchContentOutput, err error) {
	o := s.begin(ctx, c, "search_content", string(policy.OpSearch))
	defer func() { err = o.end(err) }()
	if in.Query == "" || len(in.Query) > 1024 {
		return nil, newErr(CodeInvalidArgument, "query must be 1-1024 characters")
	}
	if err := validGlobs(append(append([]string{}, in.Include...), in.Exclude...)...); err != nil {
		return nil, err
	}
	var re *regexp.Regexp
	pat := in.Query
	if !in.Regex {
		pat = regexp.QuoteMeta(pat)
	}
	if in.CaseInsensitive {
		pat = "(?i)" + pat
	}
	re, err = regexp.Compile(pat) // RE2: linear time, no catastrophic backtracking
	if err != nil {
		return nil, newErr(CodeInvalidArgument, "invalid regular expression: %v", err)
	}
	res, d, err := o.resolveAuthorize(in.Path, policy.OpSearch, false)
	if err != nil {
		return nil, err
	}
	if !res.Exists() {
		return nil, newErr(CodeNotFound, "path does not exist")
	}
	maxRes, maxDepth := o.limits(in.MaxResults, in.MaxDepth)
	out = &SearchContentOutput{Root: res.Path(), Matches: []ContentMatch{}}
	sc, err := openScope(res.Volume, res.Comps, d.Depth)
	if err != nil {
		return nil, err
	}
	defer sc.Close()

	searchOne := func(child *pathsec.Resolved) (stop bool) {
		if dd := o.snap.Decide(policy.OpRead, child); !dd.Allowed {
			out.FilesSkipped++
			return false
		}
		info := child.Info()
		if !info.Mode().IsRegular() || info.Size() > o.cfg.Limits.MaxSearchFileBytes ||
			(o.checkRegular(info, true) != nil) {
			out.FilesSkipped++
			return false
		}
		rel, err := sc.rel(child.Comps)
		if err != nil {
			out.FilesSkipped++
			return false
		}
		f, err := sc.root.OpenFile(rel, os.O_RDONLY|openReadFlags, 0)
		if err != nil {
			out.FilesSkipped++
			return false
		}
		defer f.Close()
		fi, err := f.Stat()
		if err != nil || verifySame(fi, info) != nil || o.checkOpened(f, fi) != nil {
			out.FilesSkipped++
			return false
		}
		data, err := io.ReadAll(io.LimitReader(f, o.cfg.Limits.MaxSearchFileBytes))
		if err != nil || bytes.IndexByte(data[:min(len(data), 8192)], 0) >= 0 {
			out.FilesSkipped++
			return false
		}
		out.FilesSearched++
		sc := bufio.NewScanner(bytes.NewReader(data))
		sc.Buffer(make([]byte, 64<<10), len(data)+1)
		line := 0
		for sc.Scan() {
			line++
			if line%256 == 0 && o.ctxErr() != nil {
				return false // the caller reports the timeout
			}
			b := sc.Bytes()
			loc := re.FindIndex(b)
			if loc == nil {
				continue
			}
			if len(out.Matches) >= maxRes {
				return true
			}
			text := string(b)
			if len(text) > 300 {
				text = string(trimPartialRune([]byte(text[:300]))) + "…"
			}
			out.Matches = append(out.Matches, ContentMatch{Path: child.Path(), Line: line, Column: loc[0] + 1, Text: text})
		}
		return false
	}

	if !res.Info().IsDir() {
		if stop := searchOne(res); stop {
			out.Stats = &walkStats{Visited: 1, Truncated: true, TruncatedBy: "max_results"}
		} else {
			out.Stats = &walkStats{Visited: 1}
			if o.ctxErr() != nil {
				out.Stats.Truncated, out.Stats.TruncatedBy = true, "timeout"
			}
		}
		o.ev.Count = len(out.Matches)
		return out, nil
	}
	out.Stats, err = o.walk(sc, res, maxDepth, policy.OpSearch, func(rel string, child *pathsec.Resolved) (bool, bool, error) {
		if excluded(rel, in.Exclude, in.CaseInsensitive) {
			return false, false, nil
		}
		info := child.Info()
		if info.IsDir() {
			return true, false, nil
		}
		if len(in.Include) > 0 {
			ok := false
			for _, p := range in.Include {
				if glob.Match(p, rel, in.CaseInsensitive) {
					ok = true
					break
				}
			}
			if !ok {
				return false, false, nil
			}
		}
		return false, searchOne(child), nil
	})
	o.ev.Count = len(out.Matches)
	return out, err
}
