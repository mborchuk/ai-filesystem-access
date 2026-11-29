// Package policy is the central authorization engine. Every filesystem
// operation, regardless of transport or platform, is decided here.
package policy

import (
	"slices"

	"github.com/mborchuk/ai-filesystem-access/internal/config"
)

// Operation is a single authorizable filesystem capability.
type Operation string

// Operations. "execute" deliberately does not exist: the service never runs code.
const (
	OpList            Operation = "list"
	OpRead            Operation = "read"
	OpSearch          Operation = "search"
	OpMetadata        Operation = "metadata"
	OpCreateFile      Operation = "create_file"
	OpCreateDirectory Operation = "create_directory"
	OpWrite           Operation = "write"
	OpEdit            Operation = "edit"
	OpCopy            Operation = "copy"
	OpMove            Operation = "move"
	OpRename          Operation = "rename"
	OpDelete          Operation = "delete"
	// OpChmod is reserved; no tool implements it and no built-in profile grants it.
	OpChmod Operation = "chmod"
)

// AllOperations lists every operation name.
var AllOperations = []Operation{OpList, OpRead, OpSearch, OpMetadata, OpCreateFile, OpCreateDirectory, OpWrite, OpEdit, OpCopy, OpMove, OpRename, OpDelete, OpChmod}

// OperationNames returns operation names as strings (for config validation).
func OperationNames() []string {
	out := make([]string, len(AllOperations))
	for i, o := range AllOperations {
		out[i] = string(o)
	}
	return out
}

var readOps = []Operation{OpList, OpRead, OpSearch, OpMetadata}

// ProfileOperations returns the operations granted by a built-in profile.
func ProfileOperations(a config.Access, custom []string) []Operation {
	switch a {
	case config.AccessReadOnly:
		return slices.Clone(readOps)
	case config.AccessReadWriteNoDelete:
		return append(slices.Clone(readOps), OpCreateFile, OpCreateDirectory, OpWrite, OpEdit, OpCopy, OpRename)
	case config.AccessReadWrite, config.AccessFull:
		return append(slices.Clone(readOps), OpCreateFile, OpCreateDirectory, OpWrite, OpEdit, OpCopy, OpRename, OpMove, OpDelete)
	case config.AccessCustom:
		out := make([]Operation, 0, len(custom))
		for _, c := range custom {
			out = append(out, Operation(c))
		}
		return out
	}
	return nil
}

// IsMutating reports whether op changes filesystem state.
func IsMutating(op Operation) bool { return !slices.Contains(readOps, op) }
