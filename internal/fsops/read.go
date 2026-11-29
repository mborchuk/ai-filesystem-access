package fsops

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"os"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/mborchuk/ai-filesystem-access/internal/pathsec"
	"github.com/mborchuk/ai-filesystem-access/internal/policy"
)

// FileEntry describes one directory entry.
type FileEntry struct {
	Name       string `json:"name"`
	Path       string `json:"path"`
	Type       string `json:"type" jsonschema:"file, directory, symlink or other"`
	Size       int64  `json:"size,omitempty"`
	Modified   string `json:"modified,omitempty"`
	Restricted bool   `json:"restricted,omitempty" jsonschema:"true when this client may not access the entry (denied rule, sensitive file or hard boundary); details are withheld"`
}

// ListDirectoryInput is the input of list_directory.
type ListDirectoryInput struct {
	Path       string `json:"path" jsonschema:"absolute directory path (or ~/..., or relative to the client's base directory)"`
	MaxEntries int    `json:"max_entries,omitempty" jsonschema:"maximum entries to return (capped by server limits)"`
}

// ListDirectoryOutput is the output of list_directory.
type ListDirectoryOutput struct {
	Path      string      `json:"path"`
	Entries   []FileEntry `json:"entries"`
	Total     int         `json:"total"`
	Truncated bool        `json:"truncated"`
}

func entryType(m fs.FileMode) string {
	switch {
	case m.IsDir():
		return "directory"
	case m&fs.ModeSymlink != 0:
		return "symlink"
	case m.IsRegular():
		return "file"
	}
	return "other"
}

// ListDirectory lists a directory.
func (s *Service) ListDirectory(ctx context.Context, c Caller, in ListDirectoryInput) (out *ListDirectoryOutput, err error) {
	o := s.begin(ctx, c, "list_directory", string(policy.OpList))
	defer func() { err = o.end(err) }()
	res, d, err := o.resolveAuthorize(in.Path, policy.OpList, false)
	if err != nil {
		return nil, err
	}
	if !res.Exists() {
		return nil, newErr(CodeNotFound, "directory does not exist")
	}
	if !res.Info().IsDir() {
		return nil, newErr(CodeNotDirectory, "path is not a directory")
	}
	sc, err := openScope(res.Volume, res.Comps, d.Depth)
	if err != nil {
		return nil, err
	}
	defer sc.Close()
	rel, err := sc.rel(res.Comps)
	if err != nil {
		return nil, err
	}
	f, err := sc.root.Open(rel)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if err := verifySame(fi, res.Info()); err != nil {
		return nil, err
	}
	max := o.cfg.Limits.MaxListEntries
	if in.MaxEntries > 0 && in.MaxEntries < max {
		max = in.MaxEntries
	}
	ents, err := f.ReadDir(-1)
	if err != nil {
		return nil, err
	}
	slices.SortFunc(ents, func(a, b fs.DirEntry) int { return strings.Compare(a.Name(), b.Name()) })
	out = &ListDirectoryOutput{Path: res.Path(), Entries: []FileEntry{}, Total: len(ents)}
	for _, e := range ents {
		if len(out.Entries) >= max {
			out.Truncated = true
			break
		}
		info, err := e.Info()
		if err != nil {
			continue // vanished
		}
		child := res.Child(e.Name(), info)
		fe := FileEntry{Name: e.Name(), Path: child.Path(), Type: entryType(info.Mode())}
		if dd := o.snap.Decide(policy.OpMetadata, child); !dd.Allowed {
			fe.Restricted = true
		} else {
			if info.Mode().IsRegular() {
				fe.Size = info.Size()
			}
			fe.Modified = info.ModTime().UTC().Format(time.RFC3339)
		}
		out.Entries = append(out.Entries, fe)
	}
	o.ev.Count = len(out.Entries)
	return out, nil
}

// ReadFileInput is the input of read_file.
type ReadFileInput struct {
	Path      string `json:"path" jsonschema:"file to read"`
	Encoding  string `json:"encoding,omitempty" jsonschema:"'text' (default, UTF-8 required) or 'base64' for binary files"`
	Offset    int64  `json:"offset,omitempty" jsonschema:"byte offset to start reading (byte-range mode)"`
	Length    int64  `json:"length,omitempty" jsonschema:"maximum bytes to read (byte-range mode)"`
	StartLine int    `json:"start_line,omitempty" jsonschema:"1-based first line to return (line mode, text only)"`
	LineCount int    `json:"line_count,omitempty" jsonschema:"number of lines to return (line mode)"`
}

// ReadFileOutput is the output of read_file.
type ReadFileOutput struct {
	Path       string `json:"path"`
	Content    string `json:"content"`
	Encoding   string `json:"encoding"`
	Size       int64  `json:"size"`
	SHA256     string `json:"sha256,omitempty" jsonschema:"hash of the whole file (present when the whole file was read); pass it as expected_sha256 to write_file/edit_file"`
	Offset     int64  `json:"offset"`
	BytesRead  int    `json:"bytes_read"`
	Truncated  bool   `json:"truncated"`
	StartLine  int    `json:"start_line,omitempty"`
	TotalLines int    `json:"total_lines,omitempty"`
	Modified   string `json:"modified"`
}

// openVerifiedFile opens res for reading inside its scope and verifies identity.
func (o *op) openVerifiedFile(res *pathsec.Resolved, d policy.Decision) (*os.File, fs.FileInfo, func(), error) {
	if !res.Exists() {
		return nil, nil, nil, newErr(CodeNotFound, "file does not exist")
	}
	if err := o.checkRegular(res.Info(), true); err != nil {
		return nil, nil, nil, err
	}
	sc, err := openScope(res.Volume, res.Comps, d.Depth)
	if err != nil {
		return nil, nil, nil, err
	}
	rel, err := sc.rel(res.Comps)
	if err != nil {
		sc.Close()
		return nil, nil, nil, err
	}
	if testHookBeforeOpen != nil {
		testHookBeforeOpen(res.Path())
	}
	f, err := sc.root.OpenFile(rel, os.O_RDONLY|openReadFlags, 0)
	if err != nil {
		sc.Close()
		return nil, nil, nil, err
	}
	fi, err := f.Stat()
	if err == nil {
		err = verifySame(fi, res.Info())
	}
	if err == nil {
		err = o.checkOpened(f, fi)
	}
	if err != nil {
		f.Close()
		sc.Close()
		return nil, nil, nil, err
	}
	return f, fi, func() { f.Close(); sc.Close() }, nil
}

// ReadFile reads a file (whole, byte range or line range).
func (s *Service) ReadFile(ctx context.Context, c Caller, in ReadFileInput) (out *ReadFileOutput, err error) {
	o := s.begin(ctx, c, "read_file", string(policy.OpRead))
	defer func() { err = o.end(err) }()
	return o.readFile(in)
}

func (o *op) readFile(in ReadFileInput) (*ReadFileOutput, error) {
	enc := in.Encoding
	if enc == "" {
		enc = "text"
	}
	if enc != "text" && enc != "base64" {
		return nil, newErr(CodeInvalidArgument, "encoding must be 'text' or 'base64'")
	}
	if in.Offset < 0 || in.Length < 0 || in.StartLine < 0 || in.LineCount < 0 {
		return nil, newErr(CodeInvalidArgument, "offset, length, start_line and line_count must not be negative")
	}
	lineMode := in.StartLine > 0 || in.LineCount > 0
	if lineMode && (in.Offset > 0 || in.Length > 0) {
		return nil, newErr(CodeInvalidArgument, "use either byte range (offset/length) or line range (start_line/line_count), not both")
	}
	if lineMode && enc != "text" {
		return nil, newErr(CodeInvalidArgument, "line mode requires encoding 'text'")
	}
	res, d, err := o.resolveAuthorize(in.Path, policy.OpRead, false)
	if err != nil {
		return nil, err
	}
	f, fi, closeFn, err := o.openVerifiedFile(res, d)
	if err != nil {
		return nil, err
	}
	defer closeFn()
	max := o.cfg.Limits.MaxReadBytes
	size := fi.Size()
	out := &ReadFileOutput{Path: res.Path(), Encoding: enc, Size: size, Modified: fi.ModTime().UTC().Format(time.RFC3339Nano)}

	var data []byte
	whole := false
	switch {
	case lineMode || (in.Offset == 0 && in.Length == 0):
		if size > max {
			return nil, &Error{Code: CodeTooLarge, Message: "file exceeds the read limit; use offset/length to read a byte range",
				Details: map[string]any{"size": size, "max_read_bytes": max}}
		}
		data, err = io.ReadAll(io.LimitReader(f, max+1))
		if err != nil {
			return nil, err
		}
		if int64(len(data)) > max {
			return nil, newErr(CodeTooLarge, "file grew beyond the read limit while reading")
		}
		whole = true
	default:
		n := in.Length
		if n == 0 || n > max {
			n = max
		}
		data = make([]byte, n)
		k, err := f.ReadAt(data, in.Offset)
		if err != nil && !errors.Is(err, io.EOF) {
			return nil, err
		}
		data = data[:k]
		out.Offset = in.Offset
		out.Truncated = in.Offset+int64(k) < size
		whole = in.Offset == 0 && int64(k) == size
	}
	if whole {
		sum := sha256.Sum256(data)
		out.SHA256 = hex.EncodeToString(sum[:])
	}
	if lineMode {
		lines := bytes.SplitAfter(data, []byte("\n"))
		if len(lines) > 0 && len(lines[len(lines)-1]) == 0 {
			lines = lines[:len(lines)-1]
		}
		out.TotalLines = len(lines)
		start := in.StartLine
		if start == 0 {
			start = 1
		}
		end := len(lines)
		if in.LineCount > 0 && start-1+in.LineCount < end {
			end = start - 1 + in.LineCount
		}
		if start-1 > len(lines) {
			start = len(lines) + 1
		}
		data = bytes.Join(lines[start-1:end], nil)
		out.StartLine = start
		out.Truncated = end < len(lines) || start > 1
	}
	if enc == "text" {
		if !utf8.Valid(data) && !(out.Truncated && utf8.Valid(trimPartialRune(data))) {
			return nil, newErr(CodeBinary, "file is not valid UTF-8 text; use encoding 'base64'")
		}
		out.Content = string(data)
	} else {
		out.Content = base64.StdEncoding.EncodeToString(data)
	}
	out.BytesRead = len(data)
	o.ev.Bytes = int64(len(data))
	return out, nil
}

func trimPartialRune(b []byte) []byte {
	for i := 0; i < utf8.UTFMax && len(b) > 0; i++ {
		if utf8.Valid(b) {
			return b
		}
		b = b[:len(b)-1]
	}
	return b
}

// ReadMultipleFilesInput is the input of read_multiple_files.
type ReadMultipleFilesInput struct {
	Paths    []string `json:"paths" jsonschema:"files to read (each is authorized independently)"`
	Encoding string   `json:"encoding,omitempty" jsonschema:"'text' (default) or 'base64'"`
}

// MultiReadResult is one file's result.
type MultiReadResult struct {
	Path  string          `json:"path"`
	File  *ReadFileOutput `json:"file,omitempty"`
	Error *Error          `json:"error,omitempty"`
}

// ReadMultipleFilesOutput is the output of read_multiple_files.
type ReadMultipleFilesOutput struct {
	Results []MultiReadResult `json:"results"`
}

// ReadMultipleFiles reads several files; failures are reported per file.
func (s *Service) ReadMultipleFiles(ctx context.Context, c Caller, in ReadMultipleFilesInput) (*ReadMultipleFilesOutput, error) {
	snap := s.engine.Snapshot(c.ClientID)
	max := 50
	if snap.Config != nil {
		max = snap.Config.Limits.MaxMultiReadFiles
	}
	if len(in.Paths) == 0 || len(in.Paths) > max {
		return nil, newErr(CodeLimitExceeded, "between 1 and %d paths are allowed", max)
	}
	out := &ReadMultipleFilesOutput{Results: []MultiReadResult{}}
	var total int64
	for _, p := range in.Paths {
		r, err := s.ReadFile(ctx, c, ReadFileInput{Path: p, Encoding: in.Encoding})
		mr := MultiReadResult{Path: p}
		if err != nil {
			mr.Error = AsError(err)
		} else {
			total += int64(r.BytesRead)
			if snap.Config != nil && total > snap.Config.Limits.MaxReadBytes {
				mr.Error = newErr(CodeLimitExceeded, "combined size exceeds the read limit; read the remaining files separately")
			} else {
				mr.File = r
			}
		}
		out.Results = append(out.Results, mr)
	}
	return out, nil
}

// GetFileInfoInput is the input of get_file_info.
type GetFileInfoInput struct {
	Path string `json:"path" jsonschema:"file or directory; a final symbolic link is described itself, not followed"`
}

// FileInfoOutput is the output of get_file_info.
type FileInfoOutput struct {
	Path              string   `json:"path"`
	Type              string   `json:"type"`
	Size              int64    `json:"size"`
	Mode              string   `json:"mode"`
	Modified          string   `json:"modified"`
	HardLinks         uint64   `json:"hard_links,omitempty"`
	SymlinkTarget     string   `json:"symlink_target,omitempty"`
	Sensitive         []string `json:"sensitive_matches,omitempty"`
	AllowedOperations []string `json:"allowed_operations"`
}

// GetFileInfo returns metadata.
func (s *Service) GetFileInfo(ctx context.Context, c Caller, in GetFileInfoInput) (out *FileInfoOutput, err error) {
	o := s.begin(ctx, c, "get_file_info", string(policy.OpMetadata))
	defer func() { err = o.end(err) }()
	res, d, err := o.resolveAuthorize(in.Path, policy.OpMetadata, true)
	if err != nil {
		return nil, err
	}
	if !res.Exists() {
		return nil, newErr(CodeNotFound, "path does not exist")
	}
	sc, err := openScope(res.Volume, res.Comps, d.Depth)
	if err != nil {
		return nil, err
	}
	defer sc.Close()
	rel, err := sc.rel(res.Comps)
	if err != nil {
		return nil, err
	}
	fi, err := sc.root.Lstat(rel)
	if err != nil {
		return nil, err
	}
	if err := verifySame(fi, res.Info()); err != nil {
		return nil, err
	}
	out = &FileInfoOutput{Path: res.Path(), Type: entryType(fi.Mode()), Size: fi.Size(), Mode: fi.Mode().String(),
		Modified: fi.ModTime().UTC().Format(time.RFC3339Nano), HardLinks: linkCount(fi), Sensitive: d.SensitiveHits,
		AllowedOperations: []string{}}
	if res.FinalIsLink {
		if t, err := sc.root.Readlink(rel); err == nil {
			out.SymlinkTarget = t
		}
	}
	for _, op := range o.snap.EffectiveOps(res) {
		out.AllowedOperations = append(out.AllowedOperations, string(op))
	}
	return out, nil
}

// GetFileHashInput is the input of get_file_hash.
type GetFileHashInput struct {
	Path string `json:"path" jsonschema:"file to hash"`
}

// FileHashOutput is the output of get_file_hash.
type FileHashOutput struct {
	Path      string `json:"path"`
	Algorithm string `json:"algorithm"`
	Hash      string `json:"hash"`
	Size      int64  `json:"size"`
	Modified  string `json:"modified"`
}

// GetFileHash computes the SHA-256 of a file.
func (s *Service) GetFileHash(ctx context.Context, c Caller, in GetFileHashInput) (out *FileHashOutput, err error) {
	o := s.begin(ctx, c, "get_file_hash", string(policy.OpRead))
	defer func() { err = o.end(err) }()
	res, d, err := o.resolveAuthorize(in.Path, policy.OpRead, false)
	if err != nil {
		return nil, err
	}
	f, fi, closeFn, err := o.openVerifiedFile(res, d)
	if err != nil {
		return nil, err
	}
	defer closeFn()
	if fi.Size() > o.cfg.Limits.MaxHashBytes {
		return nil, newErr(CodeTooLarge, "file exceeds the hashing limit (%d bytes)", o.cfg.Limits.MaxHashBytes)
	}
	h := sha256.New()
	if _, err := io.Copy(h, &ctxReader{ctx: o.ctx, r: io.LimitReader(f, o.cfg.Limits.MaxHashBytes)}); err != nil {
		return nil, err
	}
	return &FileHashOutput{Path: res.Path(), Algorithm: "sha256", Hash: hex.EncodeToString(h.Sum(nil)), Size: fi.Size(),
		Modified: fi.ModTime().UTC().Format(time.RFC3339Nano)}, nil
}

type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (c *ctxReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.r.Read(p)
}
