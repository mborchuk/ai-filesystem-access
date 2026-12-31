package fsops

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"os"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"unicode/utf8"

	"github.com/mborchuk/ai-filesystem-access/internal/config"
	"github.com/mborchuk/ai-filesystem-access/internal/pathsec"
	"github.com/mborchuk/ai-filesystem-access/internal/policy"
)

func decodeContent(content, enc string, max int64) ([]byte, error) {
	var data []byte
	switch enc {
	case "", "text":
		data = []byte(content)
	case "base64":
		var err error
		data, err = base64.StdEncoding.DecodeString(content)
		if err != nil {
			return nil, newErr(CodeInvalidArgument, "content is not valid base64")
		}
	default:
		return nil, newErr(CodeInvalidArgument, "encoding must be 'text' or 'base64'")
	}
	if int64(len(data)) > max {
		return nil, &Error{Code: CodeTooLarge, Message: "content exceeds the write limit", Details: map[string]any{"size": len(data), "max_write_bytes": max}}
	}
	return data, nil
}

func sha(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

// prefix returns a Resolved for the first n components of res.
func prefix(res *pathsec.Resolved, n int) *pathsec.Resolved {
	return &pathsec.Resolved{Input: res.Input, Volume: res.Volume, Comps: append([]pathsec.Component(nil), res.Comps[:n]...), Hops: res.Hops}
}

// firstMissing returns the index of the first non-existent component.
func firstMissing(res *pathsec.Resolved) int {
	for i, c := range res.Comps {
		if c.Info == nil {
			return i
		}
	}
	return len(res.Comps)
}

// ensureParents authorizes and creates missing parent directories of res. It
// also counts the change to res itself, which d allows.
func (o *op) ensureParents(sc *scope, res *pathsec.Resolved, create bool, d policy.Decision) error {
	fm := firstMissing(res)
	last := len(res.Comps) - 1
	changes := []change{{d, 1}}
	if fm >= last {
		return o.spend(false, changes...)
	}
	if !create {
		return newErr(CodeNotFound, "parent directory does not exist (set create_parents to create it)")
	}
	for i := fm; i < last; i++ {
		pd, err := o.authorize(policy.OpCreateDirectory, prefix(res, i+1))
		if err != nil {
			return err
		}
		changes = append(changes, change{pd, 1})
	}
	if err := o.spend(false, changes...); err != nil {
		return err
	}
	for i := fm; i < last; i++ {
		rel, err := sc.rel(res.Comps[:i+1])
		if err != nil {
			return err
		}
		if err := sc.root.Mkdir(rel, 0o755); err != nil && !errors.Is(err, fs.ErrExist) {
			return err
		}
		fi, err := sc.root.Lstat(rel)
		if err != nil {
			return err
		}
		if !fi.IsDir() {
			return newErr(CodeConcurrent, "a parent directory was replaced while the request was processed")
		}
		res.Comps[i].Info = fi
	}
	return nil
}

// parentDir opens the verified parent directory of res as an os.Root.
func parentDir(sc *scope, res *pathsec.Resolved) (*os.Root, string, func(), error) {
	n := len(res.Comps)
	if n < 2 || n-1 < len(sc.comps) {
		return nil, "", nil, newErr(CodePolicyBoundary, "cannot operate on the scope root itself")
	}
	parent := res.Comps[:n-1]
	rel, err := sc.rel(parent)
	if err != nil {
		return nil, "", nil, err
	}
	sub := sc.root
	closeFn := func() {}
	if rel != "." {
		sub, err = sc.root.OpenRoot(rel)
		if err != nil {
			return nil, "", nil, err
		}
		closeFn = func() { sub.Close() }
	}
	fi, err := sub.Stat(".")
	if err != nil || !os.SameFile(fi, parent[len(parent)-1].Info) {
		closeFn()
		return nil, "", nil, newErr(CodeConcurrent, "the parent directory was replaced while the request was processed; retry")
	}
	return sub, res.Name(), closeFn, nil
}

func tempName() string {
	var b [8]byte
	_, _ = randRead(b[:])
	return fmt.Sprintf(".ai-filesystem-access-%x.tmp", b)
}

// createExclusive writes a new file that must not exist (O_EXCL).
func createExclusive(dir *os.Root, leaf string, r io.Reader, perm fs.FileMode) (int64, error) {
	f, err := dir.OpenFile(leaf, os.O_CREATE|os.O_EXCL|os.O_WRONLY, perm)
	if err != nil {
		return 0, err
	}
	n, err := io.Copy(f, r)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = dir.Remove(leaf)
		return 0, err
	}
	return n, nil
}

// atomicReplace writes to a temp file in dir and renames it over leaf. If
// expect is non-nil, leaf must still be that file, unmodified, right before
// the rename (optimistic concurrency).
func atomicReplace(dir *os.Root, leaf string, r io.Reader, perm fs.FileMode, expect fs.FileInfo) (int64, error) {
	tmp := tempName()
	f, err := dir.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return 0, err
	}
	done := false
	defer func() {
		if !done {
			_ = dir.Remove(tmp)
		}
	}()
	n, err := io.Copy(f, r)
	if err == nil {
		err = f.Chmod(perm)
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return 0, err
	}
	if testHookBeforeOpen != nil {
		testHookBeforeOpen(leaf)
	}
	if expect != nil {
		cur, err := dir.Lstat(leaf)
		if err != nil || !os.SameFile(cur, expect) || cur.Size() != expect.Size() || !cur.ModTime().Equal(expect.ModTime()) {
			return 0, newErr(CodeConcurrent, "the file changed while the request was processed; re-read it and retry")
		}
	}
	if err := dir.Rename(tmp, leaf); err != nil {
		return 0, err
	}
	done = true
	syncDir(dir)
	return n, nil
}

func syncDir(dir *os.Root) {
	if d, err := dir.Open("."); err == nil {
		_ = d.Sync()
		d.Close()
	}
}

// WriteResult is returned by mutating operations.
type WriteResult struct {
	Path         string `json:"path"`
	Created      bool   `json:"created"`
	BytesWritten int64  `json:"bytes_written,omitempty"`
	SHA256       string `json:"sha256,omitempty" jsonschema:"hash of the new content"`
}

// CreateFileInput is the input of create_file.
type CreateFileInput struct {
	Path          string `json:"path" jsonschema:"new file path; fails if it already exists"`
	Content       string `json:"content"`
	Encoding      string `json:"encoding,omitempty" jsonschema:"'text' (default) or 'base64'"`
	CreateParents bool   `json:"create_parents,omitempty" jsonschema:"create missing parent directories (requires create_directory permission)"`
}

// CreateFile creates a new file without ever overwriting.
func (s *Service) CreateFile(ctx context.Context, c Caller, in CreateFileInput) (out *WriteResult, err error) {
	o := s.begin(ctx, c, "create_file", string(policy.OpCreateFile))
	defer func() { err = o.end(err) }()
	if o.cfg == nil {
		_, err := o.resolve(in.Path, true)
		return nil, err
	}
	data, err := decodeContent(in.Content, in.Encoding, o.cfg.Limits.MaxWriteBytes)
	if err != nil {
		return nil, err
	}
	res, d, err := o.resolveAuthorize(in.Path, policy.OpCreateFile, true)
	if err != nil {
		return nil, err
	}
	if res.Exists() {
		return nil, newErr(CodeAlreadyExists, "file already exists; use write_file or edit_file to modify it")
	}
	sc, err := openScope(res.Volume, res.Comps, d.Depth)
	if err != nil {
		return nil, err
	}
	defer sc.Close()
	if err := o.ensureParents(sc, res, in.CreateParents, d); err != nil {
		return nil, err
	}
	dir, leaf, closeFn, err := parentDir(sc, res)
	if err != nil {
		return nil, err
	}
	defer closeFn()
	n, err := createExclusive(dir, leaf, bytes.NewReader(data), 0o644)
	if err != nil {
		return nil, err
	}
	o.ev.Bytes = n
	return &WriteResult{Path: res.Path(), Created: true, BytesWritten: n, SHA256: sha(data)}, nil
}

// WriteFileInput is the input of write_file.
type WriteFileInput struct {
	Path           string `json:"path"`
	Content        string `json:"content"`
	Encoding       string `json:"encoding,omitempty" jsonschema:"'text' (default) or 'base64'"`
	ExpectedSHA256 string `json:"expected_sha256,omitempty" jsonschema:"if set, the existing file must have this SHA-256 (from read_file/get_file_hash) or the write is rejected"`
	CreateParents  bool   `json:"create_parents,omitempty"`
	ApprovalID     string `json:"approval_id,omitempty" jsonschema:"id of a request the user approved via 'ai-filesystem-access approvals approve'"`
}

// WriteFile creates or atomically replaces a file.
func (s *Service) WriteFile(ctx context.Context, c Caller, in WriteFileInput) (out *WriteResult, err error) {
	o := s.begin(ctx, c, "write_file", string(policy.OpWrite))
	defer func() { err = o.end(err) }()
	if o.cfg == nil {
		_, err := o.resolve(in.Path, false)
		return nil, err
	}
	data, err := decodeContent(in.Content, in.Encoding, o.cfg.Limits.MaxWriteBytes)
	if err != nil {
		return nil, err
	}
	res, err := o.resolve(in.Path, false)
	if err != nil {
		return nil, err
	}
	if !res.Exists() {
		if in.ExpectedSHA256 != "" && o.mayAttempt(policy.OpCreateFile, res) {
			return nil, newErr(CodeHashMismatch, "expected_sha256 was given but the file does not exist")
		}
		o.ev.Operation = string(policy.OpCreateFile)
		d, err := o.authorize(policy.OpCreateFile, res)
		if err != nil {
			return nil, err
		}
		sc, err := openScope(res.Volume, res.Comps, d.Depth)
		if err != nil {
			return nil, err
		}
		defer sc.Close()
		if err := o.ensureParents(sc, res, in.CreateParents, d); err != nil {
			return nil, err
		}
		dir, leaf, closeFn, err := parentDir(sc, res)
		if err != nil {
			return nil, err
		}
		defer closeFn()
		n, err := createExclusive(dir, leaf, bytes.NewReader(data), 0o644)
		if err != nil {
			return nil, err
		}
		o.ev.Bytes = n
		return &WriteResult{Path: res.Path(), Created: true, BytesWritten: n, SHA256: sha(data)}, nil
	}
	d, err := o.authorize(policy.OpWrite, res)
	if err != nil {
		return nil, err
	}
	if err := o.checkRegular(res.Info(), false); err != nil {
		return nil, err
	}
	sc, err := openScope(res.Volume, res.Comps, d.Depth)
	if err != nil {
		return nil, err
	}
	defer sc.Close()
	dir, leaf, closeFn, err := parentDir(sc, res)
	if err != nil {
		return nil, err
	}
	defer closeFn()
	cur, err := dir.Lstat(leaf)
	if err != nil {
		return nil, err
	}
	if err := verifySame(cur, res.Info()); err != nil {
		return nil, err
	}
	if in.ExpectedSHA256 != "" {
		h, fi, err := hashLeaf(dir, leaf, o.cfg.Limits.MaxHashBytes)
		if err != nil {
			return nil, err
		}
		if err := verifySame(fi, cur); err != nil {
			return nil, err
		}
		if !strings.EqualFold(h, in.ExpectedSHA256) {
			return nil, &Error{Code: CodeHashMismatch, Message: "the file changed since it was read (sha256 differs); re-read it and retry", Details: map[string]any{"current_sha256": h}}
		}
	}
	newHash := sha(data)
	if err := o.requireApproval(approvalNeeded(d, []string{config.ApproveOverwrite}), "write_file", []string{res.Path()},
		map[string]string{"content_sha256": newHash, "expected_sha256": in.ExpectedSHA256}, in.ApprovalID); err != nil {
		return nil, err
	}
	if err := o.spend(false, change{d, 1}); err != nil {
		return nil, err
	}
	n, err := atomicReplace(dir, leaf, bytes.NewReader(data), cur.Mode().Perm(), cur)
	if err != nil {
		return nil, err
	}
	o.ev.Bytes = n
	return &WriteResult{Path: res.Path(), BytesWritten: n, SHA256: newHash}, nil
}

func hashLeaf(dir *os.Root, leaf string, max int64) (string, fs.FileInfo, error) {
	f, err := dir.OpenFile(leaf, os.O_RDONLY|openReadFlags, 0)
	if err != nil {
		return "", nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return "", nil, err
	}
	if !fi.Mode().IsRegular() {
		return "", nil, newErr(CodeSpecialFile, "not a regular file")
	}
	if fi.Size() > max {
		return "", nil, newErr(CodeTooLarge, "file too large to hash")
	}
	h := sha256.New()
	if _, err := io.Copy(h, io.LimitReader(f, max)); err != nil {
		return "", nil, err
	}
	return hex.EncodeToString(h.Sum(nil)), fi, nil
}

// Edit is one exact-text replacement.
type Edit struct {
	OldText    string `json:"old_text" jsonschema:"exact text to find (must occur exactly once unless replace_all)"`
	NewText    string `json:"new_text"`
	ReplaceAll bool   `json:"replace_all,omitempty"`
}

// EditFileInput is the input of edit_file.
type EditFileInput struct {
	Path           string `json:"path"`
	Edits          []Edit `json:"edits" jsonschema:"applied in order"`
	ExpectedSHA256 string `json:"expected_sha256,omitempty" jsonschema:"reject the edit if the file's current SHA-256 differs"`
	DryRun         bool   `json:"dry_run,omitempty" jsonschema:"validate and report without writing"`
}

// EditFileOutput is the output of edit_file.
type EditFileOutput struct {
	Path         string `json:"path"`
	Replacements int    `json:"replacements"`
	OldSHA256    string `json:"old_sha256"`
	NewSHA256    string `json:"new_sha256"`
	DryRun       bool   `json:"dry_run"`
	Diff         string `json:"diff,omitempty" jsonschema:"compact line diff of the change (truncated)"`
}

// EditFile applies exact text replacements atomically.
func (s *Service) EditFile(ctx context.Context, c Caller, in EditFileInput) (out *EditFileOutput, err error) {
	o := s.begin(ctx, c, "edit_file", string(policy.OpEdit))
	defer func() { err = o.end(err) }()
	if len(in.Edits) == 0 || len(in.Edits) > 100 {
		return nil, newErr(CodeInvalidArgument, "between 1 and 100 edits are required")
	}
	res, d, err := o.resolveAuthorize(in.Path, policy.OpEdit, false)
	if err != nil {
		return nil, err
	}
	f, fi, closeFn, err := o.openVerifiedFile(res, d)
	if err != nil {
		return nil, err
	}
	if fi.Size() > o.cfg.Limits.MaxWriteBytes {
		closeFn()
		return nil, newErr(CodeTooLarge, "file exceeds the write limit")
	}
	data, err := io.ReadAll(io.LimitReader(f, o.cfg.Limits.MaxWriteBytes+1))
	closeFn()
	if err != nil {
		return nil, err
	}
	if !utf8.Valid(data) {
		return nil, newErr(CodeBinary, "edit_file only supports UTF-8 text files")
	}
	oldHash := sha(data)
	if in.ExpectedSHA256 != "" && !strings.EqualFold(oldHash, in.ExpectedSHA256) {
		return nil, &Error{Code: CodeHashMismatch, Message: "the file changed since it was read (sha256 differs); re-read it and retry", Details: map[string]any{"current_sha256": oldHash}}
	}
	text := string(data)
	total := 0
	for i, e := range in.Edits {
		if e.OldText == "" {
			return nil, newErr(CodeInvalidArgument, "edit %d: old_text must not be empty", i)
		}
		n := strings.Count(text, e.OldText)
		switch {
		case n == 0:
			return nil, &Error{Code: CodeEditNoMatch, Message: fmt.Sprintf("edit %d: old_text was not found; no changes were made", i)}
		case n > 1 && !e.ReplaceAll:
			return nil, &Error{Code: CodeEditAmbiguous, Message: fmt.Sprintf("edit %d: old_text occurs %d times; add context or set replace_all; no changes were made", i, n)}
		}
		if e.ReplaceAll {
			text = strings.ReplaceAll(text, e.OldText, e.NewText)
			total += n
		} else {
			text = strings.Replace(text, e.OldText, e.NewText, 1)
			total++
		}
	}
	newData := []byte(text)
	if int64(len(newData)) > o.cfg.Limits.MaxWriteBytes {
		return nil, newErr(CodeTooLarge, "edited content exceeds the write limit")
	}
	out = &EditFileOutput{Path: res.Path(), Replacements: total, OldSHA256: oldHash, NewSHA256: sha(newData), DryRun: in.DryRun,
		Diff: lineDiff(string(data), text, 4000)}
	if in.DryRun {
		return out, nil
	}
	sc, err := openScope(res.Volume, res.Comps, d.Depth)
	if err != nil {
		return nil, err
	}
	defer sc.Close()
	dir, leaf, closeDir, err := parentDir(sc, res)
	if err != nil {
		return nil, err
	}
	defer closeDir()
	if err := o.spend(false, change{d, 1}); err != nil {
		return nil, err
	}
	if _, err := atomicReplace(dir, leaf, bytes.NewReader(newData), fi.Mode().Perm(), fi); err != nil {
		return nil, err
	}
	o.ev.Bytes = int64(len(newData))
	o.ev.Count = total
	return out, nil
}

// lineDiff renders a compact diff: common prefix/suffix lines are elided.
func lineDiff(a, b string, max int) string {
	al, bl := strings.Split(a, "\n"), strings.Split(b, "\n")
	p := 0
	for p < len(al) && p < len(bl) && al[p] == bl[p] {
		p++
	}
	s := 0
	for s < len(al)-p && s < len(bl)-p && al[len(al)-1-s] == bl[len(bl)-1-s] {
		s++
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "@@ -%d,%d +%d,%d @@\n", p+1, len(al)-p-s, p+1, len(bl)-p-s)
	for _, l := range al[p : len(al)-s] {
		sb.WriteString("-" + l + "\n")
	}
	for _, l := range bl[p : len(bl)-s] {
		sb.WriteString("+" + l + "\n")
	}
	out := sb.String()
	if len(out) > max {
		out = string(trimPartialRune([]byte(out[:max]))) + "\n… (diff truncated)"
	}
	return out
}

// CreateDirectoryInput is the input of create_directory.
type CreateDirectoryInput struct {
	Path    string `json:"path"`
	Parents bool   `json:"parents,omitempty" jsonschema:"create missing parents and succeed if the directory already exists"`
}

// CreateDirectory creates a directory.
func (s *Service) CreateDirectory(ctx context.Context, c Caller, in CreateDirectoryInput) (out *WriteResult, err error) {
	o := s.begin(ctx, c, "create_directory", string(policy.OpCreateDirectory))
	defer func() { err = o.end(err) }()
	res, d, err := o.resolveAuthorize(in.Path, policy.OpCreateDirectory, false)
	if err != nil {
		return nil, err
	}
	if res.Exists() {
		if res.Info().IsDir() && in.Parents {
			return &WriteResult{Path: res.Path(), Created: false}, nil
		}
		return nil, newErr(CodeAlreadyExists, "path already exists")
	}
	sc, err := openScope(res.Volume, res.Comps, d.Depth)
	if err != nil {
		return nil, err
	}
	defer sc.Close()
	if err := o.ensureParents(sc, res, in.Parents, d); err != nil {
		return nil, err
	}
	dir, leaf, closeFn, err := parentDir(sc, res)
	if err != nil {
		return nil, err
	}
	defer closeFn()
	if err := dir.Mkdir(leaf, 0o755); err != nil {
		return nil, err
	}
	return &WriteResult{Path: res.Path(), Created: true}, nil
}

// CopyFileInput is the input of copy_file.
type CopyFileInput struct {
	Source        string `json:"source"`
	Destination   string `json:"destination"`
	Overwrite     bool   `json:"overwrite,omitempty" jsonschema:"replace an existing destination file (requires write permission on it)"`
	CreateParents bool   `json:"create_parents,omitempty"`
	ApprovalID    string `json:"approval_id,omitempty"`
}

// sensitiveFlowCheck prevents relocating sensitive content to a name or
// place where it would no longer be protected.
func sensitiveFlowCheck(src, dst policy.Decision) error {
	for _, h := range src.SensitiveHits {
		found := false
		for _, x := range dst.SensitiveHits {
			if x == h {
				found = true
			}
		}
		if !found {
			return &Error{Code: policy.CodeSensitive, Message: fmt.Sprintf("source matches sensitive pattern %q; it may only be copied or moved to a destination that is also covered by that pattern and explicitly granted", h)}
		}
	}
	return nil
}

// hashCheckReader fails at the end of the data when its hash is not want, so
// that the caller does not put the data in place.
type hashCheckReader struct {
	r    io.Reader
	h    hash.Hash
	want string
}

func (c *hashCheckReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	if err == io.EOF && hex.EncodeToString(c.h.Sum(nil)) != c.want {
		return n, newErr(CodeConcurrent, "the source changed after the user approved the copy; nothing was changed")
	}
	return n, err
}

// CopyFile copies a regular file. Source requires read; destination requires copy.
func (s *Service) CopyFile(ctx context.Context, c Caller, in CopyFileInput) (out *WriteResult, err error) {
	o := s.begin(ctx, c, "copy_file", string(policy.OpCopy))
	defer func() { err = o.end(err) }()
	src, sd, err := o.resolveAuthorize(in.Source, policy.OpRead, false)
	if err != nil {
		return nil, err
	}
	dst, err := o.resolve(in.Destination, false)
	if err != nil {
		return nil, err
	}
	o.ev.DestPath = dst.Path()
	dd, err := o.authorize(policy.OpCopy, dst)
	if err != nil {
		return nil, err
	}
	if dst.Exists() {
		if !in.Overwrite {
			return nil, newErr(CodeAlreadyExists, "destination exists (set overwrite to replace it)")
		}
		if _, err := o.authorize(policy.OpWrite, dst); err != nil {
			return nil, err
		}
		if err := o.checkRegular(dst.Info(), false); err != nil {
			return nil, err
		}
	}
	if err := sensitiveFlowCheck(sd, dd); err != nil {
		return nil, err
	}
	f, fi, closeSrc, err := o.openVerifiedFile(src, sd)
	if err != nil {
		return nil, err
	}
	defer closeSrc()
	limit := o.cfg.Limits.MaxHashBytes
	if fi.Size() > limit {
		return nil, newErr(CodeTooLarge, "source exceeds the copy limit (%d bytes)", limit)
	}
	approvedHash := ""
	if triggers := approvalNeeded(dd, []string{config.ApproveOverwrite}); dst.Exists() && len(triggers) > 0 {
		// The user approves this content, not whatever the source holds later.
		sum := sha256.New()
		if _, err := io.Copy(sum, &ctxReader{ctx: o.ctx, r: io.LimitReader(f, limit)}); err != nil {
			return nil, err
		}
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			return nil, err
		}
		approvedHash = hex.EncodeToString(sum.Sum(nil))
		if err := o.requireApproval(triggers, "copy_file", []string{src.Path(), dst.Path()},
			map[string]string{"overwrite": "true", "source_size": strconv.FormatInt(fi.Size(), 10), "source_sha256": approvedHash}, in.ApprovalID); err != nil {
			return nil, err
		}
	}
	sc, err := openScope(dst.Volume, dst.Comps, dd.Depth)
	if err != nil {
		return nil, err
	}
	defer sc.Close()
	if err := o.ensureParents(sc, dst, in.CreateParents, dd); err != nil {
		return nil, err
	}
	dir, leaf, closeFn, err := parentDir(sc, dst)
	if err != nil {
		return nil, err
	}
	defer closeFn()
	h := sha256.New()
	var r io.Reader = io.TeeReader(&ctxReader{ctx: o.ctx, r: io.LimitReader(f, limit)}, h)
	if approvedHash != "" {
		r = &hashCheckReader{r: r, h: h, want: approvedHash}
	}
	var n int64
	if dst.Exists() {
		cur, err := dir.Lstat(leaf)
		if err != nil {
			return nil, err
		}
		if err := verifySame(cur, dst.Info()); err != nil {
			return nil, err
		}
		n, err = atomicReplace(dir, leaf, r, fi.Mode().Perm(), cur)
		if err != nil {
			return nil, err
		}
	} else {
		n, err = createExclusive(dir, leaf, r, fi.Mode().Perm()|0o200)
		if err != nil {
			return nil, err
		}
	}
	o.ev.Bytes = n
	return &WriteResult{Path: dst.Path(), Created: !dst.Exists(), BytesWritten: n, SHA256: hex.EncodeToString(h.Sum(nil))}, nil
}

// MoveFileInput is the input of move_file.
type MoveFileInput struct {
	Source      string `json:"source" jsonschema:"file or directory to move; a final symlink is moved itself"`
	Destination string `json:"destination" jsonschema:"new path; must not exist (moves never overwrite)"`
	ApprovalID  string `json:"approval_id,omitempty"`
}

// MoveResult is the output of move_file and rename_file.
type MoveResult struct {
	Source      string `json:"source"`
	Destination string `json:"destination"`
	Entries     int    `json:"entries" jsonschema:"number of entries moved (1 for a file)"`
}

// MoveFile moves a file or directory. It never overwrites.
func (s *Service) MoveFile(ctx context.Context, c Caller, in MoveFileInput) (out *MoveResult, err error) {
	o := s.begin(ctx, c, "move_file", string(policy.OpMove))
	defer func() { err = o.end(err) }()
	return o.move(in.Source, in.Destination, policy.OpMove, in.ApprovalID)
}

// RenameFileInput is the input of rename_file.
type RenameFileInput struct {
	Path       string `json:"path" jsonschema:"file or directory to rename"`
	NewName    string `json:"new_name" jsonschema:"new base name (no path separators); the entry stays in the same directory"`
	ApprovalID string `json:"approval_id,omitempty"`
}

// RenameFile renames an entry within its directory.
func (s *Service) RenameFile(ctx context.Context, c Caller, in RenameFileInput) (out *MoveResult, err error) {
	o := s.begin(ctx, c, "rename_file", string(policy.OpRename))
	defer func() { err = o.end(err) }()
	n := in.NewName
	if n == "" || n == "." || n == ".." || strings.ContainsAny(n, `/\`) {
		return nil, newErr(CodeInvalidArgument, "new_name must be a single path component")
	}
	if err := pathsec.Validate(n, pathsec.Options{}); err != nil {
		return nil, err
	}
	src, err := o.resolve(in.Path, true)
	if err != nil {
		return nil, err
	}
	if len(src.Comps) < 2 {
		return nil, newErr(CodeInvalidArgument, "cannot rename the volume root")
	}
	dest := pathsec.JoinComps(src.Volume, src.Comps[:len(src.Comps)-1]) + string(os.PathSeparator) + n
	return o.move(in.Path, dest, policy.OpRename, in.ApprovalID)
}

// collectTree enumerates all entries below res (pre-order), requiring that
// operation is permitted on every one of them.
func (o *op) collectTree(sc *scope, res *pathsec.Resolved, operation policy.Operation) ([]*pathsec.Resolved, error) {
	if inside := o.snap.RulesInside(res); len(inside) > 0 {
		return nil, &Error{Code: CodePolicyBoundary, Message: fmt.Sprintf("the directory contains %d separately configured rule location(s) or protected locations; it cannot be moved or recursively deleted as a whole", len(inside))}
	}
	var entries []*pathsec.Resolved
	st, err := o.walk(sc, res, o.cfg.Limits.MaxSearchDepth, operation, func(rel string, child *pathsec.Resolved) (bool, bool, error) {
		entries = append(entries, child)
		return true, false, nil
	})
	if err != nil {
		return nil, err
	}
	if st.SkippedDenied > 0 {
		return nil, &Error{Code: CodePolicyBoundary, Message: fmt.Sprintf("operation %q is not permitted on %d entr(ies) inside the directory (denied rules or sensitive files); nothing was changed", operation, st.SkippedDenied)}
	}
	if st.Truncated {
		return nil, &Error{Code: CodeLimitExceeded, Message: fmt.Sprintf("the directory tree exceeds server limits (%s); nothing was changed", st.TruncatedBy)}
	}
	return entries, nil
}

// checkMovedTree refuses to move a directory when an entry inside it would no
// longer be allowed, or no longer be protected as sensitive, at its new path.
func (o *op) checkMovedTree(src, dst *pathsec.Resolved, tree []*pathsec.Resolved, operation policy.Operation) error {
	for _, e := range tree {
		if err := o.ctxErr(); err != nil {
			return err
		}
		at := &pathsec.Resolved{Input: dst.Input, Volume: dst.Volume, Comps: slices.Clone(dst.Comps), Hops: dst.Hops}
		for _, c := range e.Comps[len(src.Comps):] {
			at.Comps = append(at.Comps, pathsec.Component{Name: c.Name})
		}
		to := o.snap.Decide(operation, at)
		if !to.Allowed {
			return newErr(CodePolicyBoundary, "an entry inside the directory is not permitted at its new path (denied rule or sensitive file); nothing was changed")
		}
		if err := sensitiveFlowCheck(o.snap.Decide(operation, e), to); err != nil {
			return err
		}
	}
	return nil
}

func (o *op) move(srcPath, dstPath string, operation policy.Operation, approvalID string) (*MoveResult, error) {
	src, sd, err := o.resolveAuthorize(srcPath, operation, true)
	if err != nil {
		return nil, err
	}
	if !src.Exists() {
		return nil, newErr(CodeNotFound, "source does not exist")
	}
	if sd.Depth >= len(src.Comps)-1 {
		return nil, newErr(CodePolicyBoundary, "cannot move or rename a configured rule directory itself")
	}
	dst, err := o.resolve(dstPath, true)
	if err != nil {
		return nil, err
	}
	o.ev.DestPath = dst.Path()
	if o.mayAttempt(operation, dst) {
		if dst.Exists() {
			return nil, newErr(CodeAlreadyExists, "destination already exists; moves never overwrite")
		}
		if !dst.ParentExists() {
			return nil, newErr(CodeNotFound, "destination parent directory does not exist")
		}
	}
	dd, err := o.authorize(operation, dst)
	if err != nil {
		return nil, err
	}
	create := policy.OpCreateFile
	isDir := src.Info().IsDir()
	if isDir {
		create = policy.OpCreateDirectory
	}
	if operation == policy.OpMove {
		if _, err := o.authorize(create, dst); err != nil {
			return nil, err
		}
	}
	if err := sensitiveFlowCheck(sd, dd); err != nil {
		return nil, err
	}
	if _, ok := pathsec.Contains(src.Comps, dst.Comps, false); ok {
		return nil, newErr(CodeInvalidArgument, "cannot move a directory into itself")
	}
	entries := 1
	var tree []*pathsec.Resolved
	if isDir {
		ssc, err := openScope(src.Volume, src.Comps, sd.Depth)
		if err != nil {
			return nil, err
		}
		tree, err = o.collectTree(ssc, src, operation)
		ssc.Close()
		if err != nil {
			return nil, err
		}
		if err := o.checkMovedTree(src, dst, tree, operation); err != nil {
			return nil, err
		}
		entries += len(tree)
	}
	var triggers []string
	if operation == policy.OpMove {
		triggers = append(triggers, config.ApproveMove)
	}
	if entries > o.cfg.Limits.BulkThreshold {
		triggers = append(triggers, config.ApproveBulk)
	}
	// Source and destination are usually under the same grant, which then counts
	// each moved entry once.
	changes := []change{{sd, entries}}
	if !sameGrant(sd, dd) {
		changes = append(changes, change{dd, entries})
	}
	if err := o.spend(true, changes...); err != nil { // before asking for an approval
		return nil, err
	}
	// Both sides may require an approval: the source loses the entry, the
	// destination receives it.
	needed := approvalNeeded(sd, triggers)
	for _, t := range approvalNeeded(dd, triggers) {
		if !slices.Contains(needed, t) {
			needed = append(needed, t)
		}
	}
	if len(needed) > 0 {
		if err := o.requireApproval(needed, string(operation), []string{src.Path(), dst.Path()},
			map[string]string{"entries": strconv.Itoa(entries), "fingerprint": fingerprint(src, tree)}, approvalID); err != nil {
			return nil, err
		}
	}
	// Operate inside the deepest common verified ancestor of both parents.
	sp, dp := src.Comps[:len(src.Comps)-1], dst.Comps[:len(dst.Comps)-1]
	cd := commonDepth(sp, dp)
	if cd < 0 {
		return nil, newErr(CodeCrossDevice, "source and destination share no common directory")
	}
	sc, err := openScope(src.Volume, src.Comps, cd)
	if err != nil {
		return nil, err
	}
	defer sc.Close()
	srel, err := sc.rel(src.Comps)
	if err != nil {
		return nil, err
	}
	drel, err := sc.rel(dst.Comps)
	if err != nil {
		return nil, err
	}
	dprel, err := sc.rel(dp)
	if err != nil {
		return nil, err
	}
	cur, err := sc.root.Lstat(srel)
	if err != nil {
		return nil, err
	}
	if err := verifySame(cur, src.Info()); err != nil {
		return nil, err
	}
	pfi, err := sc.root.Lstat(dprel)
	if err != nil {
		return nil, err
	}
	if err := verifySame(pfi, dp[len(dp)-1].Info); err != nil {
		return nil, err
	}
	if err := o.spend(false, changes...); err != nil {
		return nil, err
	}
	if cur.Mode().IsRegular() {
		// No-clobber: link(2) fails if the destination exists.
		err = sc.root.Link(srel, drel)
		if err == nil {
			if err := sc.root.Remove(srel); err != nil {
				_ = sc.root.Remove(drel)
				return nil, err
			}
			return &MoveResult{Source: src.Path(), Destination: dst.Path(), Entries: entries}, nil
		}
		if errors.Is(err, fs.ErrExist) {
			return nil, newErr(CodeAlreadyExists, "destination already exists; moves never overwrite")
		}
		if errors.Is(err, syscall.EXDEV) {
			return nil, AsError(err)
		}
		// Filesystem without hard links: fall back below.
	}
	if _, err := sc.root.Lstat(drel); err == nil {
		return nil, newErr(CodeAlreadyExists, "destination already exists; moves never overwrite")
	}
	if err := sc.root.Rename(srel, drel); err != nil {
		return nil, err
	}
	o.ev.Count = entries
	return &MoveResult{Source: src.Path(), Destination: dst.Path(), Entries: entries}, nil
}

func sameGrant(a, b policy.Decision) bool {
	return a.Rule != nil && b.Rule != nil && a.Rule.Grant != nil && b.Rule.Grant != nil && a.Rule.Grant.ID == b.Rule.Grant.ID
}

// DeleteInput is the input of delete_file.
type DeleteInput struct {
	Path       string `json:"path" jsonschema:"file, symlink or directory to delete; a final symlink is removed itself, never its target"`
	Recursive  bool   `json:"recursive,omitempty" jsonschema:"delete a non-empty directory and everything in it"`
	ApprovalID string `json:"approval_id,omitempty"`
}

// DeleteResult is the output of delete_file.
type DeleteResult struct {
	Path    string `json:"path"`
	Deleted int    `json:"deleted" jsonschema:"number of entries removed"`
}

// Delete removes a file, symlink or directory.
func (s *Service) Delete(ctx context.Context, c Caller, in DeleteInput) (out *DeleteResult, err error) {
	o := s.begin(ctx, c, "delete_file", string(policy.OpDelete))
	defer func() { err = o.end(err) }()
	res, d, err := o.resolveAuthorize(in.Path, policy.OpDelete, true)
	if err != nil {
		return nil, err
	}
	if !res.Exists() {
		return nil, newErr(CodeNotFound, "path does not exist")
	}
	if d.Depth >= len(res.Comps)-1 {
		return nil, newErr(CodePolicyBoundary, "cannot delete a configured rule directory itself")
	}
	sc, err := openScope(res.Volume, res.Comps, d.Depth)
	if err != nil {
		return nil, err
	}
	defer sc.Close()
	isDir := res.Info().IsDir()
	var tree []*pathsec.Resolved
	triggers := []string{config.ApproveDelete}
	if isDir && in.Recursive {
		tree, err = o.collectTree(sc, res, policy.OpDelete)
		if err != nil {
			return nil, err
		}
		triggers = append(triggers, config.ApproveRecursiveDelete)
	}
	if len(tree)+1 > o.cfg.Limits.BulkThreshold {
		triggers = append(triggers, config.ApproveBulk)
	}
	if err := o.spend(true, change{d, len(tree) + 1}); err != nil { // before asking for an approval
		return nil, err
	}
	if needed := approvalNeeded(d, triggers); len(needed) > 0 {
		if err := o.requireApproval(needed, "delete", []string{res.Path()},
			map[string]string{"recursive": strconv.FormatBool(in.Recursive), "entries": strconv.Itoa(len(tree) + 1), "fingerprint": fingerprint(res, tree)}, in.ApprovalID); err != nil {
			return nil, err
		}
	}
	if err := o.spend(false, change{d, len(tree) + 1}); err != nil {
		return nil, err
	}
	deleted := 0
	remove := func(r *pathsec.Resolved) error {
		rel, err := sc.rel(r.Comps)
		if err != nil {
			return err
		}
		if testHookBeforeOpen != nil {
			testHookBeforeOpen(r.Path())
		}
		cur, err := sc.root.Lstat(rel)
		if err != nil {
			return err
		}
		if err := verifySame(cur, r.Info()); err != nil {
			return err
		}
		if err := sc.root.Remove(rel); err != nil {
			return err
		}
		deleted++
		return nil
	}
	for i := len(tree) - 1; i >= 0; i-- {
		if err := o.ctxErr(); err != nil {
			return nil, &Error{Code: CodeTimeout, Message: fmt.Sprintf("timed out after deleting %d entries", deleted)}
		}
		if err := remove(tree[i]); err != nil {
			e := AsError(err)
			e.Message = fmt.Sprintf("%s (after deleting %d entries)", e.Message, deleted)
			return nil, e
		}
	}
	if err := remove(res); err != nil {
		e := AsError(err)
		if e.Code == CodeNotEmpty && !in.Recursive {
			e.Message = "directory is not empty (set recursive to delete its contents)"
		}
		if deleted > 0 {
			e.Message = fmt.Sprintf("%s (after deleting %d entries)", e.Message, deleted)
		}
		return nil, e
	}
	o.ev.Count = deleted
	return &DeleteResult{Path: res.Path(), Deleted: deleted}, nil
}
