// Command ai-filesystem-access is a policy-controlled filesystem MCP server and its
// administration CLI.
package main

import (
	"os"

	"github.com/mborchuk/ai-filesystem-access/internal/cli"
)

func main() {
	os.Exit(cli.NewApp().Run(os.Args[1:]))
}
