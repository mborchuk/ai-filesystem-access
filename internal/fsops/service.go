// Package fsops is the filesystem engine. It is vendor- and
// transport-independent: MCP tools, the CLI and tests all call the same
// Service methods, and every method authorizes through the policy engine
// before touching the filesystem.
//
// Safety model for each operation:
//  1. Resolve the requested path physically (pathsec.Resolve).
//  2. Authorize the operation on the *real* path (policy.Snapshot.Decide).
//  3. Open an os.Root at the governing rule's directory and verify its
//     identity, so later steps cannot escape that directory even if the
//     tree is modified concurrently.
//  4. Operate on the real relative path, then verify (fstat) that the object
//     actually opened is the object that was authorized; fail closed if not.
package fsops

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/mborchuk/ai-filesystem-access/internal/approval"
	"github.com/mborchuk/ai-filesystem-access/internal/audit"
	"github.com/mborchuk/ai-filesystem-access/internal/config"
	"github.com/mborchuk/ai-filesystem-access/internal/pathsec"
	"github.com/mborchuk/ai-filesystem-access/internal/policy"
)

// Error codes (in addition to policy and pathsec codes).
const (
	CodeNotFound         = "NOT_FOUND"
	CodeAlreadyExists    = "ALREADY_EXISTS"
	CodeNotFile          = "NOT_A_FILE"
	CodeIsDirectory      = "IS_A_DIRECTORY"
	CodeNotDirectory     = "NOT_A_DIRECTORY"
	CodeNotEmpty         = "DIRECTORY_NOT_EMPTY"
	CodeSpecialFile      = "SPECIAL_FILE"
	CodeHardLink         = "HARDLINK_DENIED"
	CodeTooLarge         = "FILE_TOO_LARGE"
	CodeConcurrent       = "CONCURRENT_MODIFICATION"
	CodeHashMismatch     = "HASH_MISMATCH"
	CodeBinary           = "BINARY_CONTENT"
	CodeInvalidArgument  = "INVALID_ARGUMENT"
	CodeLimitExceeded    = "LIMIT_EXCEEDED"
	CodeTimeout          = "TIMEOUT"
	CodeCrossDevice      = "CROSS_DEVICE"
	CodeIO               = "IO_ERROR"
	CodeApprovalRequired = "APPROVAL_REQUIRED"
	CodeApprovalInvalid  = "APPROVAL_INVALID"
	CodePolicyBoundary   = "POLICY_BOUNDARY"
	CodeEditNoMatch      = "EDIT_NO_MATCH"
	CodeEditAmbiguous    = "EDIT_AMBIGUOUS"
	CodeNotSupported     = "NOT_SUPPORTED"
	CodeAuditUnavailable = "AUDIT_UNAVAILABLE"
	CodePermissionOS     = "OS_PERMISSION_DENIED"
)

// Error is a structured, client-safe error. It never contains file contents.
type Error struct {
	Code    string         `json:"code"`
	Message string         `json:"message"`
	Details map[string]any `json:"details,omitempty"`
}

// Error renders the error as JSON so MCP clients receive structured data.
func (e *Error) Error() string {
	b, _ := json.Marshal(map[string]any{"error": e})
	return string(b)
}

func newErr(code, f string, a ...any) *Error {
	return &Error{Code: code, Message: fmt.Sprintf(f, a...)}
}

// AsError converts any error into *Error.
func AsError(err error) *Error {
	if err == nil {
		return nil
	}
	var e *Error
	if errors.As(err, &e) {
		return e
	}
	var pe *pathsec.Error
	if errors.As(err, &pe) {
		return &Error{Code: pe.Code, Message: pe.Msg}
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return newErr(CodeTimeout, "operation timed out")
	}
	if errors.Is(err, context.Canceled) {
		return newErr(CodeTimeout, "operation was cancelled")
	}
	if strings.Contains(err.Error(), "path escapes from parent") {
		// os.Root refused to leave the verified scope directory: the tree was
		// modified concurrently (e.g. a component swapped for a symlink).
		return newErr(CodeConcurrent, "the path changed during the request and now leads outside the authorized directory; refused")
	}
	switch {
	case errors.Is(err, syscall.ENOTEMPTY), errors.Is(err, errDirNotEmpty): // must precede fs.ErrExist, which also matches these
		return newErr(CodeNotEmpty, "directory is not empty")
	case errors.Is(err, fs.ErrNotExist):
		return newErr(CodeNotFound, "path does not exist")
	case errors.Is(err, fs.ErrExist):
		return newErr(CodeAlreadyExists, "path already exists")
	case errors.Is(err, fs.ErrPermission):
		return newErr(CodePermissionOS, "the operating system denied access")
	case errors.Is(err, syscall.EXDEV):
		return newErr(CodeCrossDevice, "source and destination are on different filesystems; use copy_file then delete_file")
	case errors.Is(err, syscall.ENOTDIR):
		return newErr(CodeNotDirectory, "a path component is not a directory")
	case errors.Is(err, syscall.EISDIR):
		return newErr(CodeIsDirectory, "path is a directory")
	}
	var pathErr *fs.PathError
	if errors.As(err, &pathErr) {
		// Includes only the syscall error text, not the (possibly sensitive) path.
		return newErr(CodeIO, "filesystem error: %s", pathErr.Err.Error())
	}
	var linkErr *os.LinkError
	if errors.As(err, &linkErr) {
		return newErr(CodeIO, "filesystem error: %s", linkErr.Err.Error())
	}
	return newErr(CodeIO, "filesystem error")
}

// testHookBeforeOpen is called (in tests only) right before a verified
// object is opened or replaced, to simulate concurrent modification.
var testHookBeforeOpen func(path string)

// Caller identifies the authenticated client making a request. ClientID is
// fixed by the transport (launch flag or bearer token) and is never taken
// from tool arguments.
type Caller struct {
	ClientID   string
	Session    string
	Transport  string
	ClientInfo string // self-reported MCP clientInfo, informational only
}

// Service is the filesystem engine.
type Service struct {
	engine    *policy.Engine
	audit     *audit.Logger
	approvals *approval.Store
	grants    *approval.GrantStore
	auditDir  string
	now       func() time.Time
}

// New creates a Service.
func New(engine *policy.Engine, logger *audit.Logger, approvals *approval.Store, auditDir string) *Service {
	return &Service{engine: engine, audit: logger, approvals: approvals, auditDir: auditDir, now: time.Now}
}

// op is the per-request context: one policy snapshot, one audit event.
type op struct {
	s      *Service
	ctx    context.Context
	cancel context.CancelFunc
	c      Caller
	snap   *policy.Snapshot
	cfg    *config.Config
	start  time.Time
	ev     audit.Event
	// started is set once the request is recorded as started (audit.required).
	started bool
	// claimed lists single-use grants consumed by this request.
	claimed []string
}

func (s *Service) begin(ctx context.Context, c Caller, tool, operation string) *op {
	snap := s.engine.Snapshot(c.ClientID)
	o := &op{s: s, c: c, snap: snap, cfg: snap.Config, start: s.now()}
	timeout := 30 * time.Second
	if o.cfg != nil {
		timeout = o.cfg.Limits.OperationTimeout.Duration
	}
	o.ctx, o.cancel = context.WithTimeout(ctx, timeout)
	o.ev = audit.Event{Client: c.ClientID, Session: c.Session, Request: requestID(), Transport: c.Transport,
		Tool: tool, Operation: operation, ClientInfo: c.ClientInfo}
	return o
}

// end finalizes and logs the request, returning err as *Error (or nil).
func (o *op) end(err error) error {
	o.cancel()
	o.ev.DurationMS = time.Since(o.start).Milliseconds()
	if err == nil {
		if o.ev.Decision == "" {
			o.ev.Decision = "allow"
		}
		o.ev.Result = "ok"
		if o.s.audit.Log(o.ev) != nil && o.auditRequired() {
			return newErr(CodeAuditUnavailable, "the request finished but its result could not be written to the audit log, so it is withheld (audit.required). A change may already have been made: check before repeating it. Tell the user to check the free disk space and the permissions of the audit folder shown by: ai-filesystem-access config path")
		}
		return nil
	}
	e := AsError(err)
	if o.ev.Decision == "" {
		o.ev.Decision = "error"
	}
	if e.Code == CodeApprovalRequired {
		o.releaseGrants()
		o.ev.Decision = "approval_required"
	}
	o.ev.Result = "failed"
	o.ev.Code = e.Code
	if o.ev.Reason == "" {
		o.ev.Reason = e.Message
	}
	o.ev.ErrorCategory = category(e.Code)
	_ = o.s.audit.Log(o.ev) // the request already failed
	return e
}

func (o *op) auditRequired() bool { return o.cfg != nil && o.cfg.Audit.Required }

// recordStart writes the request to the audit log before it touches a file,
// and refuses it when that fails. It does nothing unless audit.required is set.
func (o *op) recordStart() error {
	if o.started || !o.auditRequired() {
		return nil
	}
	ev := o.ev
	ev.Decision = audit.DecisionStarted
	if o.s.audit.Log(ev) != nil {
		o.ev.Decision = "deny"
		return newErr(CodeAuditUnavailable, "the audit log cannot be written, and audit.required refuses requests that are not recorded; nothing was read or changed. Tell the user to check the free disk space and the permissions of the audit folder shown by: ai-filesystem-access config path")
	}
	o.started = true
	return nil
}

func category(code string) string {
	switch code {
	case policy.CodeDenyRule, policy.CodeNoRule, policy.CodeOpNotPermitted, policy.CodeSensitive, policy.CodeHardBoundary,
		policy.CodeSymlinkDenied, policy.CodeClientDisabled, policy.CodeClientUnknown, policy.CodeConfigInvalid, policy.CodeTooBroad, policy.CodeChangeLimit, CodeDeniedByUser, CodeHardLink, CodePolicyBoundary, CodeAuditUnavailable:
		return "authorization"
	case pathsec.CodeInvalidPath, pathsec.CodeNotAbsolute, CodeInvalidArgument, CodeLimitExceeded, CodeTooLarge:
		return "validation"
	case CodeApprovalRequired, CodeApprovalInvalid:
		return "approval"
	case CodeConcurrent, CodeHashMismatch:
		return "concurrency"
	case CodeTimeout:
		return "timeout"
	}
	return "filesystem"
}

func requestID() string {
	var b [8]byte
	_, _ = randRead(b[:])
	return fmt.Sprintf("req_%x", b)
}

// resolve resolves input for this client.
func (o *op) resolve(input string, noFollowFinal bool) (*pathsec.Resolved, error) {
	if o.snap.Err != nil {
		return nil, o.denied(*o.snap.Err)
	}
	if o.ev.RequestedPath == "" {
		o.ev.RequestedPath = input
	}
	res, err := pathsec.Resolve(input, pathsec.Options{Base: o.snap.BaseDirectory(), NoFollowFinal: noFollowFinal, MaxPathLength: o.cfg.Limits.MaxPathLength})
	if err != nil {
		var pe *pathsec.Error
		if errors.As(err, &pe) && pe.At != nil && !o.visible(pe.At) {
			// The error would reveal that something exists there. Answer as for
			// a path that does not exist.
			return nil, o.denied(o.snap.Decide(policy.OpMetadata, pe.At))
		}
		return nil, err
	}
	if o.ev.ResolvedPath == "" {
		o.ev.ResolvedPath = res.Path()
	}
	return res, nil
}

// visible reports whether the client may know that res exists.
func (o *op) visible(res *pathsec.Resolved) bool {
	return len(o.snap.EffectiveOps(res)) > 0 || o.mayAttempt(policy.OpMetadata, res)
}

// mayAttempt reports whether operation on res is allowed or the user could be
// asked to allow it. Unlike authorize, it uses up nothing and asks nobody.
// Callers check it before an error that reveals whether res exists.
func (o *op) mayAttempt(operation policy.Operation, res *pathsec.Resolved) bool {
	d := o.snap.Decide(operation, res)
	if d.Allowed {
		return true
	}
	a, _ := o.snap.AskFor(operation, res, d)
	return a != nil
}

// authorize checks op on res; on denial returns a structured error.
func (o *op) authorize(operation policy.Operation, res *pathsec.Resolved) (policy.Decision, error) {
	d := o.snap.Decide(operation, res)
	if !d.Allowed {
		return d, o.ask(operation, res, d)
	}
	if err := o.recordStart(); err != nil {
		return d, err
	}
	return d, o.useGrant(d)
}

func (o *op) denied(d policy.Decision) error {
	o.ev.Decision = "deny"
	o.ev.Code = d.Code
	o.ev.Reason = d.Reason
	e := &Error{Code: d.Code, Message: d.Reason}
	if gr := d.GoverningRule(); gr != nil {
		e.Details = map[string]any{"governing_rule": gr}
	}
	return e
}

// resolveAuthorize is the common prologue.
func (o *op) resolveAuthorize(input string, operation policy.Operation, noFollowFinal bool) (*pathsec.Resolved, policy.Decision, error) {
	res, err := o.resolve(input, noFollowFinal)
	if err != nil {
		return nil, policy.Decision{}, err
	}
	d, err := o.authorize(operation, res)
	return res, d, err
}

// scope is an os.Root opened at a verified directory.
type scope struct {
	root  *os.Root
	comps []pathsec.Component // components of the root directory
}

func (sc *scope) Close() { sc.root.Close() }

// rel returns the path of comps relative to the scope root.
func (sc *scope) rel(comps []pathsec.Component) (string, error) {
	if len(comps) < len(sc.comps) {
		return "", newErr(CodeInvalidArgument, "path is outside the scope root")
	}
	names := make([]string, 0, len(comps)-len(sc.comps))
	for _, c := range comps[len(sc.comps):] {
		names = append(names, c.Name)
	}
	if len(names) == 0 {
		return ".", nil
	}
	return filepath.Join(names...), nil
}

// openScope opens an os.Root at comps[:depth+1] (or its nearest existing
// ancestor) and verifies it is the same directory that was authorized.
func openScope(vol string, comps []pathsec.Component, depth int) (*scope, error) {
	k := depth
	for k > 0 && comps[k].Info == nil {
		k--
	}
	dir := pathsec.JoinComps(vol, comps[:k+1])
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	fi, err := root.Stat(".")
	if err != nil || !os.SameFile(fi, comps[k].Info) {
		root.Close()
		return nil, newErr(CodeConcurrent, "the authorized directory changed while the request was processed; retry")
	}
	return &scope{root: root, comps: append([]pathsec.Component(nil), comps[:k+1]...)}, nil
}

// commonDepth returns the deepest index shared by two resolved paths.
func commonDepth(a, b []pathsec.Component) int {
	n := 0
	for n < len(a) && n < len(b) && pathsec.SameComponent(a[n], b[n], false) && a[n].Info != nil && b[n].Info != nil {
		n++
	}
	return n - 1
}

// verifySame fails closed when the opened object differs from the authorized one.
//
// File identity alone is not enough: filesystems such as ext4 reuse the
// inode number of a just-deleted file, so a file replaced by a new symlink
// can carry the same identity. The file type must match too.
func verifySame(opened, authorized fs.FileInfo) error {
	if authorized == nil || opened == nil || !os.SameFile(opened, authorized) ||
		opened.Mode().Type() != authorized.Mode().Type() {
		return newErr(CodeConcurrent, "the file was replaced while the request was processed; retry")
	}
	return nil
}

// checkOpened is checkRegular for a file that is already open. It reads the
// hard-link count from the open handle, which is the only way to get it on
// Windows (os.FileInfo does not carry it there).
func (o *op) checkOpened(f *os.File, fi fs.FileInfo) error {
	if err := o.checkRegular(fi, true); err != nil {
		return err
	}
	if o.cfg.Security.HardLinks == config.HardLinksDeny {
		if n := openLinkCount(f, fi); n > 1 {
			return newErr(CodeHardLink, "file has %d hard links; reading or editing multiply-linked files is denied by policy (security.hard_links: deny) because another link may live outside the authorized directories", n)
		}
	}
	return nil
}

// checkRegular rejects special files and (by policy) multiply-linked files.
func (o *op) checkRegular(fi fs.FileInfo, forRead bool) error {
	m := fi.Mode()
	if m.IsDir() {
		return newErr(CodeIsDirectory, "path is a directory")
	}
	if !m.IsRegular() {
		return newErr(CodeSpecialFile, "path is not a regular file (device, socket, pipe or link); refusing to operate on it")
	}
	if forRead && o.cfg.Security.HardLinks == config.HardLinksDeny && linkCount(fi) > 1 {
		return newErr(CodeHardLink, "file has %d hard links; reading or editing multiply-linked files is denied by policy (security.hard_links: deny) because another link may live outside the authorized directories", linkCount(fi))
	}
	return nil
}

// approvalNeeded returns configured triggers that apply to this request.
func approvalNeeded(d policy.Decision, active []string) []string {
	var out []string
	for _, a := range active {
		if slices.Contains(d.ApprovalTriggers, a) {
			out = append(out, a)
		}
	}
	return out
}

// requireApproval enforces the local approval workflow for triggers.
func (o *op) requireApproval(triggers []string, operation string, paths []string, params map[string]string, approvalID string) error {
	if len(triggers) == 0 {
		return nil
	}
	if o.s.approvals == nil {
		return newErr(CodeApprovalRequired, "operation requires approval (%v) but no approval store is configured", triggers)
	}
	binding := approval.Binding(o.c.ClientID, operation, paths, params)
	if approvalID == "" {
		r, err := o.s.approvals.Create(approval.Request{Kind: approval.KindOperation, Client: o.c.ClientID, Operation: operation,
			Paths: paths, Params: params, Triggers: triggers, Binding: binding}, o.cfg.Limits.MaxPendingRequests)
		if err != nil {
			return newErr(CodeApprovalInvalid, "could not create approval request: %v", err)
		}
		o.ev.ApprovalID = r.ID
		return &Error{Code: CodeApprovalRequired,
			Message: fmt.Sprintf("this operation requires approval by the user (%v). Ask the user to review and approve it in a terminal with: ai-filesystem-access approvals approve %s — then retry the same call with approval_id=%q. Approval cannot be granted through MCP.", triggers, r.ID, r.ID),
			Details: map[string]any{"approval_id": r.ID, "triggers": triggers, "expires": r.Expires.Format(time.RFC3339), "command": "ai-filesystem-access approvals approve " + r.ID}}
	}
	o.ev.ApprovalID = approvalID
	if err := o.s.approvals.Consume(approvalID, o.c.ClientID, binding); err != nil {
		return newErr(CodeApprovalInvalid, "approval %q cannot be used: %v", approvalID, err)
	}
	return nil
}

// fingerprint identifies the entries that an approval is about: their paths
// below root, types, sizes and modification times. Without it, a client could
// put other files in place of the ones the user approved.
func fingerprint(root *pathsec.Resolved, tree []*pathsec.Resolved) string {
	h := sha256.New()
	for _, r := range append([]*pathsec.Resolved{root}, tree...) {
		fi := r.Info()
		fmt.Fprintf(h, "%q %v", r.Path(), fi.Mode().Type())
		if !fi.IsDir() { // creating a file elsewhere in it changes a directory's own time
			fmt.Fprintf(h, " %d %d", fi.Size(), fi.ModTime().UnixNano())
		}
		h.Write([]byte{'\n'})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// ctxErr returns a timeout error if the request context is done.
func (o *op) ctxErr() error {
	if err := o.ctx.Err(); err != nil {
		return err
	}
	return nil
}
