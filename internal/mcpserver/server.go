// Package mcpserver exposes the filesystem engine as MCP tools over stdio
// and (loopback-only, token-authenticated) Streamable HTTP.
//
// This layer contains no authorization logic: it only binds an
// authenticated client identity to each request and forwards to fsops,
// which authorizes every operation.
package mcpserver

import (
	"context"
	"fmt"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/mborchuk/ai-filesystem-access/internal/fsops"
)

// Version is the server version reported to MCP clients.
var Version = "0.2.2"

// Instructions are sent to clients during initialization.
const Instructions = `ai-filesystem-access provides policy-controlled access to the user's local filesystem.
- Access is default-deny. Call get_permissions first to see which directories and operations this client may use, and check_access to test a specific path/operation.
- Paths may be absolute, start with ~/, or be relative to this client's base directory.
- Before modifying a file you have read, pass the sha256 from read_file as expected_sha256 so concurrent changes are detected.
- Prefer edit_file for targeted changes; write_file replaces the whole file atomically.
- Some operations require the user's approval. Such calls fail with APPROVAL_REQUIRED and an approval_id; tell the user to run the shown command in their terminal, then retry the identical call with that approval_id. You cannot approve requests yourself.
- When get_permissions reports default_access "ask", using a path that no rule covers asks the user the same way: request only the paths you need, tell the user why, and after approval repeat the identical call without an approval_id. If the user denied it (DENIED_BY_USER), do not try again.
- Sensitive files (keys, credentials, .env, browser data) are denied unless the user explicitly granted them.
- This server never executes programs or shell commands.`

// New builds an MCP server bound to clientID. transport is "stdio" or "http".
func New(svc *fsops.Service, clientID, transport string) *mcp.Server {
	s := mcp.NewServer(&mcp.Implementation{Name: "ai-filesystem-access", Title: "ai-filesystem-access (policy-controlled filesystem)", Version: Version},
		&mcp.ServerOptions{Instructions: Instructions})
	b := &binder{clientID: clientID, transport: transport}
	registerTools(s, svc, b)
	return s
}

type binder struct {
	clientID  string
	transport string
}

// caller derives the request identity. The client ID comes only from the
// server binding (launch flag or bearer token), never from the request.
func (b *binder) caller(req *mcp.CallToolRequest) fsops.Caller {
	c := fsops.Caller{ClientID: b.clientID, Transport: b.transport}
	if req != nil && req.Session != nil {
		c.Session = req.Session.ID()
		if ip := req.Session.InitializeParams(); ip != nil && ip.ClientInfo != nil {
			c.ClientInfo = fmt.Sprintf("%s/%s", ip.ClientInfo.Name, ip.ClientInfo.Version)
		}
	}
	return c
}

func add[In, Out any](s *mcp.Server, b *binder, t *mcp.Tool, fn func(context.Context, fsops.Caller, In) (Out, error)) {
	mcp.AddTool(s, t, func(ctx context.Context, req *mcp.CallToolRequest, in In) (*mcp.CallToolResult, Out, error) {
		out, err := fn(ctx, b.caller(req), in)
		if err != nil {
			var zero Out
			return nil, zero, fsops.AsError(err)
		}
		return nil, out, nil
	})
}

func boolp(b bool) *bool { return &b }

// hints returns tool annotations with all four MCP behaviour hints set
// explicitly, so every host (and directory scanners that reject missing or
// non-boolean hints) sees the same values: whether the tool only reads,
// whether it can destroy or overwrite data, whether repeating it has no
// further effect, and whether it reaches outside the local filesystem
// (never: this server has no network access).
func hints(title string, readOnly, destructive, idempotent, openWorld bool) *mcp.ToolAnnotations {
	return &mcp.ToolAnnotations{
		Title:           title,
		ReadOnlyHint:    readOnly,
		DestructiveHint: boolp(destructive),
		IdempotentHint:  idempotent,
		OpenWorldHint:   boolp(openWorld),
	}
}

type empty struct{}

func registerTools(s *mcp.Server, svc *fsops.Service, b *binder) {
	// ---- read operations ----
	add(s, b, &mcp.Tool{Name: "list_directory", Annotations: hints("List directory", true, false, true, false),
		Description: "List the entries of a directory (requires 'list'). Entries the client may not access are shown with restricted=true and no details. Symbolic links are reported, not followed."},
		svc.ListDirectory)
	add(s, b, &mcp.Tool{Name: "read_file", Annotations: hints("Read file", true, false, true, false),
		Description: "Read a regular file (requires 'read'). Returns UTF-8 text, or base64 with encoding='base64'. Supports byte ranges (offset/length) and line ranges (start_line/line_count). Returns the file's sha256 when the whole file is read; pass it as expected_sha256 when writing."},
		svc.ReadFile)
	add(s, b, &mcp.Tool{Name: "read_multiple_files", Annotations: hints("Read multiple files", true, false, true, false),
		Description: "Read several files in one call; each path is authorized independently and failures are reported per file."},
		svc.ReadMultipleFiles)
	add(s, b, &mcp.Tool{Name: "search_files", Annotations: hints("Search files by name", true, false, true, false),
		Description: "Recursively find files whose name (or relative path, if the pattern contains '/') matches a glob (requires 'search'). Does not follow symlinks; skips entries the client may not access; bounded by result, depth, entry and time limits."},
		svc.SearchFiles)
	add(s, b, &mcp.Tool{Name: "search_content", Annotations: hints("Search file contents", true, false, true, false),
		Description: "Search text file contents for a literal string or RE2 regular expression (requires 'search' and 'read' on each file). Skips binary, oversized and sensitive files. Returns matching lines with line/column numbers."},
		svc.SearchContent)
	add(s, b, &mcp.Tool{Name: "get_file_info", Annotations: hints("Get file info", true, false, true, false),
		Description: "Return metadata for a file or directory (requires 'metadata'): type, size, mode, modification time, hard-link count, symlink target, and the operations this client may perform on it."},
		svc.GetFileInfo)
	add(s, b, &mcp.Tool{Name: "get_file_hash", Annotations: hints("Get file hash", true, false, true, false),
		Description: "Compute the SHA-256 of a file (requires 'read'). Use it with expected_sha256 to detect concurrent modifications."},
		svc.GetFileHash)
	add(s, b, &mcp.Tool{Name: "get_permissions", Annotations: hints("Get my permissions", true, false, true, false),
		Description: "Describe this client's own effective permissions: configured directories, profiles, allowed operations, approval requirements, symlink/hard-link policy, sensitive patterns and limits. Other clients' settings are never shown."},
		func(ctx context.Context, c fsops.Caller, _ empty) (*fsops.PermissionsOutput, error) {
			return svc.GetPermissions(ctx, c)
		})
	add(s, b, &mcp.Tool{Name: "check_access", Annotations: hints("Check access", true, false, true, false),
		Description: "Dry-run authorization: report whether an operation on a path would be allowed, which rule governs it, and why it would be denied. Makes no changes."},
		svc.CheckAccess)

	// ---- write operations ----
	add(s, b, &mcp.Tool{Name: "create_file", Annotations: hints("Create file", false, false, false, false),
		Description: "Create a new file with the given content (requires 'create_file'; 'create_directory' for create_parents). Fails with ALREADY_EXISTS rather than overwrite."},
		svc.CreateFile)
	add(s, b, &mcp.Tool{Name: "write_file", Annotations: hints("Write file", false, true, true, false),
		Description: "Create a file or atomically replace an existing file's entire content (requires 'write' for existing files, 'create_file' for new ones). Provide expected_sha256 to reject the write if the file changed. Overwrites may require user approval."},
		svc.WriteFile)
	add(s, b, &mcp.Tool{Name: "edit_file", Annotations: hints("Edit file", false, true, false, false),
		Description: "Apply exact text replacements to a UTF-8 file atomically (requires 'edit'). Each old_text must match exactly once unless replace_all is set; otherwise nothing is changed. Supports dry_run and expected_sha256. Returns a compact diff."},
		svc.EditFile)
	add(s, b, &mcp.Tool{Name: "create_directory", Annotations: hints("Create directory", false, false, true, false),
		Description: "Create a directory (requires 'create_directory'). With parents=true, creates missing parents and succeeds if it already exists."},
		svc.CreateDirectory)
	add(s, b, &mcp.Tool{Name: "copy_file", Annotations: hints("Copy file", false, true, false, false),
		Description: "Copy a regular file (requires 'read' on the source and 'copy' on the destination; 'write' too when overwrite=true). Never copies from locations the client cannot read; sensitive files can only be copied to equally protected names."},
		svc.CopyFile)
	add(s, b, &mcp.Tool{Name: "move_file", Annotations: hints("Move file or directory", false, true, false, false),
		Description: "Move a file or directory to a new path (requires 'move' on source and destination, plus create permission at the destination). Never overwrites. Directories containing separately-governed or non-movable entries are refused. May require user approval."},
		svc.MoveFile)
	add(s, b, &mcp.Tool{Name: "rename_file", Annotations: hints("Rename", false, true, false, false),
		Description: "Rename a file or directory within its current directory (requires 'rename'). Never overwrites."},
		svc.RenameFile)
	add(s, b, &mcp.Tool{Name: "delete_file", Annotations: hints("Delete", false, true, false, false),
		Description: "Delete a file, symlink (the link itself) or empty directory; with recursive=true, a directory tree (requires 'delete' on every entry). Configured rule directories cannot be deleted. Recursive and bulk deletes normally require user approval."},
		svc.Delete)

	// ---- administrative (self-service, non-privileged) ----
	add(s, b, &mcp.Tool{Name: "request_permission", Annotations: hints("Request more access", false, false, false, false),
		Description: "Ask the user for additional access to a directory or a single file. This only records a request; nothing changes until the user approves it in a terminal with `ai-filesystem-access approvals approve <id>`."},
		svc.RequestPermission)
	add(s, b, &mcp.Tool{Name: "get_audit_summary", Annotations: hints("My audit summary", true, false, true, false),
		Description: "Summarize this client's own recent audit events (counts by operation and decision, recent denials)."},
		svc.AuditSummary)
}
