package cli

import (
	"fmt"
	"strings"
)

// Folder options of `serve`. Each takes every argument up to the next one or
// the end of the line, because MCP bundle hosts expand a list of chosen
// folders into separate arguments. They must come last.
const (
	readFolders  = "--read-folders"
	writeFolders = "--write-folders"
)

type folderArgs struct{ read, write []string }

// splitFolders separates the folder options from the other arguments. The
// result is nil when neither option is present.
func splitFolders(args []string) ([]string, *folderArgs, error) {
	var rest []string
	var f *folderArgs
	var list *[]string
	for _, arg := range args {
		switch {
		case arg == readFolders || arg == writeFolders:
			if f == nil {
				f = &folderArgs{}
			}
			list = &f.read
			if arg == writeFolders {
				list = &f.write
			}
		case list == nil:
			rest = append(rest, arg)
		case arg == "" || strings.HasPrefix(arg, "${user_config."):
			// A host may leave an option the user did not fill in empty or
			// unexpanded: no folder was chosen.
		case strings.HasPrefix(arg, "-"):
			return nil, nil, fmt.Errorf("%s: put %s and %s after all other options", arg, readFolders, writeFolders)
		default:
			*list = append(*list, arg)
		}
	}
	return rest, f, nil
}
