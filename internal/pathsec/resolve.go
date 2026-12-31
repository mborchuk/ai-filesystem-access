// Package pathsec performs secure, physical path resolution.
//
// Resolution never relies on string prefixes. An input path is validated,
// expanded and then walked component by component with lstat(2), so that
// every ".." is applied to the *physical* parent and every symbolic link is
// detected and recorded. The result is the real path of the target plus the
// file identity (device/inode or volume/file-index) of every component,
// which the policy engine uses to match rules by identity and the
// filesystem layer uses to detect concurrent replacement (TOCTOU).
package pathsec

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Error codes produced by this package.
const (
	CodeInvalidPath   = "INVALID_PATH"
	CodeNotAbsolute   = "PATH_NOT_ABSOLUTE"
	CodeSymlinkLoop   = "SYMLINK_LOOP"
	CodeNotDirectory  = "NOT_A_DIRECTORY"
	CodeReparsePoint  = "REPARSE_POINT_DENIED"
	CodeResolveFailed = "RESOLVE_FAILED"
)

// Error is a structured resolution error.
type Error struct {
	Code string
	Msg  string
	// At is the location that caused the error, or nil when the input itself is
	// malformed. The message describes that location, so it must not reach a
	// client that may not know about it.
	At *Resolved
}

func (e *Error) Error() string { return e.Code + ": " + e.Msg }

func errf(code, f string, a ...any) error { return &Error{Code: code, Msg: fmt.Sprintf(f, a...)} }

// Component is one element of a resolved real path.
type Component struct {
	Name string
	// Info is the lstat result, or nil when the component does not exist.
	Info fs.FileInfo
}

// SymlinkHop records a symbolic link traversed during resolution.
type SymlinkHop struct {
	// Location is the real absolute path of the link itself.
	Location string
	// Parent holds the resolved components of the directory containing the link.
	Parent []Component
	Target string
}

// Resolved is the outcome of resolving a path.
type Resolved struct {
	Input  string
	Volume string // "/" on Unix, `C:\` on Windows
	// Comps are the real path components below Volume. The first element is
	// the volume root itself (Name "") so identity matching covers "/".
	Comps []Component
	Hops  []SymlinkHop
	// FinalIsLink is true when NoFollowFinal was set and the target is a link.
	FinalIsLink bool
}

// Options control resolution.
type Options struct {
	// Base resolves relative inputs. Empty means relative inputs are rejected.
	Base string
	// NoFollowFinal makes a final-component symlink refer to the link itself
	// (used by delete/move/rename/info) instead of its target.
	NoFollowFinal bool
	// MaxPathLength bounds the input length (0 = 4096).
	MaxPathLength int
	// GOOS overrides runtime.GOOS for validation tests.
	GOOS string
}

const maxHops = 40

// Path returns the real absolute path.
func (r *Resolved) Path() string { return JoinComps(r.Volume, r.Comps) }

// Exists reports whether the target exists.
func (r *Resolved) Exists() bool { return r.Comps[len(r.Comps)-1].Info != nil }

// Info returns the target's lstat info (nil if missing).
func (r *Resolved) Info() fs.FileInfo { return r.Comps[len(r.Comps)-1].Info }

// Name returns the final component name.
func (r *Resolved) Name() string { return r.Comps[len(r.Comps)-1].Name }

// ParentExists reports whether the target's parent directory exists.
func (r *Resolved) ParentExists() bool {
	if len(r.Comps) < 2 {
		return true
	}
	return r.Comps[len(r.Comps)-2].Info != nil
}

// Child returns a new Resolved for an entry inside r (used by tree walks,
// where entries are read from an already-verified directory handle).
func (r *Resolved) Child(name string, info fs.FileInfo) *Resolved {
	c := make([]Component, len(r.Comps), len(r.Comps)+1)
	copy(c, r.Comps)
	c = append(c, Component{Name: name, Info: info})
	return &Resolved{Input: r.Input, Volume: r.Volume, Comps: c, Hops: r.Hops}
}

// JoinComps renders a component list as an absolute path.
func JoinComps(vol string, comps []Component) string {
	parts := make([]string, 0, len(comps))
	for i, c := range comps {
		if i == 0 && c.Name == "" {
			continue
		}
		parts = append(parts, c.Name)
	}
	return filepath.Join(append([]string{vol}, parts...)...)
}

// Validate rejects inputs that are malformed or that use syntax known to
// alias other files (Windows device paths, alternate data streams, short
// names, trailing dots/spaces) before any filesystem access.
func Validate(p string, opts Options) error {
	goos := opts.GOOS
	if goos == "" {
		goos = runtime.GOOS
	}
	max := opts.MaxPathLength
	if max == 0 {
		max = 4096
	}
	if p == "" {
		return errf(CodeInvalidPath, "path is empty")
	}
	if len(p) > max {
		return errf(CodeInvalidPath, "path exceeds %d bytes", max)
	}
	if !utf8.ValidString(p) {
		return errf(CodeInvalidPath, "path is not valid UTF-8")
	}
	for _, r := range p {
		if r == 0 {
			return errf(CodeInvalidPath, "path contains NUL")
		}
		if unicode.IsControl(r) {
			return errf(CodeInvalidPath, "path contains control characters")
		}
		if isBidiControl(r) {
			return errf(CodeInvalidPath, "path contains bidirectional control characters")
		}
	}
	if goos == "windows" {
		return validateWindows(p)
	}
	return nil
}

func isBidiControl(r rune) bool {
	switch {
	case r >= 0x202A && r <= 0x202E, r >= 0x2066 && r <= 0x2069, r == 0x200E, r == 0x200F, r == 0x061C:
		return true
	}
	return false
}

var windowsReserved = map[string]bool{
	"CON": true, "PRN": true, "AUX": true, "NUL": true, "CONIN$": true, "CONOUT$": true,
	"COM1": true, "COM2": true, "COM3": true, "COM4": true, "COM5": true, "COM6": true, "COM7": true, "COM8": true, "COM9": true,
	"LPT1": true, "LPT2": true, "LPT3": true, "LPT4": true, "LPT5": true, "LPT6": true, "LPT7": true, "LPT8": true, "LPT9": true,
	"COM¹": true, "COM²": true, "COM³": true, "LPT¹": true, "LPT²": true, "LPT³": true,
}

func validateWindows(p string) error {
	norm := strings.ReplaceAll(p, "/", `\`)
	if strings.HasPrefix(norm, `\\`) {
		return errf(CodeInvalidPath, "UNC and device paths (\\\\server\\share, \\\\?\\, \\\\.\\) are not supported")
	}
	if strings.HasPrefix(norm, `\`) {
		return errf(CodeInvalidPath, "drive-relative paths (\\dir) are ambiguous; include a drive letter")
	}
	rest := norm
	if len(norm) >= 2 && norm[1] == ':' {
		c := norm[0] | 0x20
		if c < 'a' || c > 'z' {
			return errf(CodeInvalidPath, "invalid drive letter")
		}
		if len(norm) == 2 || norm[2] != '\\' {
			return errf(CodeInvalidPath, "drive-relative paths (C:dir) are ambiguous; use C:\\dir")
		}
		rest = norm[2:]
	}
	for _, seg := range strings.Split(rest, `\`) {
		if seg == "" || seg == "." || seg == ".." {
			continue
		}
		if strings.ContainsAny(seg, `:*?"<>|`) {
			return errf(CodeInvalidPath, "component %q contains characters reserved on Windows (alternate data streams are not supported)", seg)
		}
		if strings.HasSuffix(seg, ".") || strings.HasSuffix(seg, " ") {
			return errf(CodeInvalidPath, "component %q ends with a dot or space, which Windows silently strips", seg)
		}
		base := strings.ToUpper(seg)
		if i := strings.IndexByte(base, '.'); i >= 0 {
			base = base[:i]
		}
		if windowsReserved[strings.TrimRight(base, " ")] {
			return errf(CodeInvalidPath, "component %q is a reserved Windows device name", seg)
		}
		if looksLikeShortName(seg) {
			return errf(CodeInvalidPath, "component %q looks like an 8.3 short name alias; use the long name", seg)
		}
	}
	return nil
}

// looksLikeShortName matches 8.3 aliases such as PROGRA~1 or CREDEN~2.JSO.
func looksLikeShortName(seg string) bool {
	i := strings.IndexByte(seg, '~')
	if i <= 0 || i+1 >= len(seg) {
		return false
	}
	j := i + 1
	for j < len(seg) && seg[j] >= '0' && seg[j] <= '9' {
		j++
	}
	return j > i+1 && (j == len(seg) || seg[j] == '.')
}

// ExpandHome expands a leading "~" component.
func ExpandHome(p string) (string, error) {
	if p == "~" || strings.HasPrefix(p, "~/") || (runtime.GOOS == "windows" && strings.HasPrefix(p, `~\`)) {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", errf(CodeResolveFailed, "cannot determine home directory")
		}
		return home + p[1:], nil
	}
	return p, nil
}

func splitPath(p string) []string {
	if runtime.GOOS == "windows" {
		return strings.FieldsFunc(p, func(r rune) bool { return r == '\\' || r == '/' })
	}
	return strings.Split(p, "/")
}

// Resolve validates and physically resolves p.
func Resolve(p string, opts Options) (*Resolved, error) {
	if err := Validate(p, opts); err != nil {
		return nil, err
	}
	input := p
	p, err := ExpandHome(p)
	if err != nil {
		return nil, err
	}
	if !filepath.IsAbs(p) {
		if opts.Base == "" {
			return nil, errf(CodeNotAbsolute, "relative path %q given but no base directory is configured; use an absolute path", input)
		}
		p = opts.Base + string(filepath.Separator) + p
	}
	vol := filepath.VolumeName(p)
	root := vol + string(filepath.Separator)
	rootInfo, err := os.Lstat(root)
	if err != nil {
		return nil, errf(CodeResolveFailed, "cannot access volume root %q", root)
	}
	res := &Resolved{Input: input, Volume: root}
	stack := []Component{{Name: "", Info: rootInfo}}
	failAt := func(extra []Component, code, f string, a ...any) error {
		at := &Resolved{Input: input, Volume: root, Comps: append(slices.Clone(stack), extra...), Hops: res.Hops}
		return &Error{Code: code, Msg: fmt.Sprintf(f, a...), At: at}
	}
	queue := splitPath(p[len(vol):])
	hops := 0

	for len(queue) > 0 {
		name := queue[0]
		queue = queue[1:]
		if name == "" || name == "." {
			continue
		}
		if name == ".." {
			// Physical parent: stack only ever contains real directories.
			if len(stack) > 1 {
				stack = stack[:len(stack)-1]
			}
			continue
		}
		last := len(queue) == 0 || allSkippable(queue)
		parent := stack[len(stack)-1]
		if parent.Info == nil {
			// Below a missing component: the rest is necessarily lexical.
			stack = append(stack, Component{Name: name})
			continue
		}
		if !parent.Info.IsDir() {
			return nil, failAt(nil, CodeNotDirectory, "%q is not a directory", JoinComps(root, stack))
		}
		cur := filepath.Join(JoinComps(root, stack), name)
		fi, err := os.Lstat(cur)
		if errors.Is(err, fs.ErrNotExist) {
			stack = append(stack, Component{Name: name})
			continue
		}
		if err != nil {
			return nil, failAt([]Component{{Name: name}}, CodeResolveFailed, "cannot stat path component %q: %s", cur, describeErr(err))
		}
		mode := fi.Mode()
		if mode&fs.ModeSymlink != 0 {
			if last && opts.NoFollowFinal {
				stack = append(stack, Component{Name: name, Info: fi})
				res.FinalIsLink = true
				continue
			}
			hops++
			if hops > maxHops {
				return nil, failAt([]Component{{Name: name, Info: fi}}, CodeSymlinkLoop, "too many levels of symbolic links")
			}
			target, err := os.Readlink(cur)
			if err != nil {
				return nil, failAt([]Component{{Name: name, Info: fi}}, CodeResolveFailed, "cannot read symbolic link %q", cur)
			}
			parentCopy := append([]Component(nil), stack...)
			res.Hops = append(res.Hops, SymlinkHop{Location: cur, Parent: parentCopy, Target: target})
			if filepath.IsAbs(target) {
				tvol := filepath.VolumeName(target)
				if tvol != vol {
					return nil, failAt([]Component{{Name: name, Info: fi}}, CodeResolveFailed, "symbolic link %q points to another volume", cur)
				}
				stack = stack[:1]
				target = target[len(tvol):]
			}
			queue = append(splitPath(target), queue...)
			continue
		}
		if mode&fs.ModeIrregular != 0 && mode&fs.ModeDir != 0 || (mode&fs.ModeIrregular != 0 && !last) {
			// Windows junctions / mount points and other reparse points are
			// not followed: fail closed.
			return nil, failAt([]Component{{Name: name, Info: fi}}, CodeReparsePoint, "%q is a junction or reparse point; traversal is not supported", cur)
		}
		stack = append(stack, Component{Name: name, Info: fi})
	}
	res.Comps = stack
	return res, nil
}

func allSkippable(q []string) bool {
	for _, s := range q {
		if s != "" && s != "." {
			return false
		}
	}
	return true
}

func describeErr(err error) string {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return pe.Err.Error()
	}
	return err.Error()
}

// Contains reports whether the component chain inner is at or below outer
// (component-wise, never string-prefix based).
func Contains(outer, inner []Component, fold bool) (int, bool) {
	if len(outer) > len(inner) {
		return 0, false
	}
	for i := range outer {
		if !SameComponent(outer[i], inner[i], fold) {
			return 0, false
		}
	}
	return len(outer) - 1, true
}

// SameComponent compares two components by identity when both exist, and by
// (optionally case-folded, NFC-normalized) name otherwise.
func SameComponent(a, b Component, fold bool) bool {
	if a.Info != nil && b.Info != nil {
		return os.SameFile(a.Info, b.Info)
	}
	return NameEqual(a.Name, b.Name, fold)
}
