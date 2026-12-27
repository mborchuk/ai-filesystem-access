// Package platform knows how each supported AI client is configured to
// launch an MCP server. It only produces configuration; applying it to a
// client's file always goes through a backup + diff + confirmation flow.
package platform

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// DefaultServerName is the name a client shows for this server.
const DefaultServerName = "files"

// Platform describes one AI client integration.
type Platform struct {
	ID         string
	Name       string
	ClientID   string // default ai-filesystem-access client identity
	ServerName string // default server name in the client, if not DefaultServerName
	Transport  string
	ConfigFile func() (string, error) // JSON file we can merge into ("" if managed by vendor CLI)
	ServersKey string                 // JSON key holding servers
	TypeField  bool                   // the entry needs "type": "stdio"
	Command    func(bin, server, client string) []string
	Notes      []string
	DocsURL    string
}

func home() string { h, _ := os.UserHomeDir(); return h }

// All returns the supported platforms.
func All() []*Platform {
	return []*Platform{
		{ID: "claude-desktop", Name: "Claude Desktop", ClientID: "claude-desktop", Transport: "stdio", ServersKey: "mcpServers",
			ConfigFile: func() (string, error) {
				switch runtime.GOOS {
				case "darwin":
					return filepath.Join(home(), "Library", "Application Support", "Claude", "claude_desktop_config.json"), nil
				case "windows":
					return filepath.Join(os.Getenv("APPDATA"), "Claude", "claude_desktop_config.json"), nil
				case "linux":
					return claudeDesktopLinuxConfig()
				}
				return "", errors.New("Claude Desktop is available for macOS, Windows and Linux (Debian/Ubuntu) only")
			},
			Notes: []string{"Fully quit and restart Claude Desktop after changing its configuration.",
				"Server stderr (including ai-filesystem-access errors) appears in Claude Desktop's MCP logs, as mcp-server-<name>.log: macOS ~/Library/Logs/Claude, Windows %APPDATA%\\Claude\\logs, Linux ~/.config/Claude/logs.",
				"Linux: Claude Desktop is a beta for Debian-based distributions (Ubuntu 22.04+, Debian 12+), installed from Anthropic's apt repository."},
			DocsURL: "https://modelcontextprotocol.io/docs/develop/connect-local-servers"},
		{ID: "claude-code", Name: "Claude Code CLI", ClientID: "claude-code", Transport: "stdio",
			Command: func(bin, server, client string) []string {
				return []string{"claude", "mcp", "add", "--scope", "user", server, "--", bin, "serve", "--client", client}
			},
			Notes:   []string{"Use --scope project to write a shareable .mcp.json instead (other users then need their own ai-filesystem-access policy).", "Claude Code has its own Bash and file tools; ai-filesystem-access policy does not restrict those. See SECURITY.md (agents with shell access)."},
			DocsURL: "https://code.claude.com/docs/en/mcp"},
		{ID: "kiro", Name: "Kiro IDE", ClientID: "kiro", Transport: "stdio", ServersKey: "mcpServers",
			ConfigFile: func() (string, error) { return filepath.Join(home(), ".kiro", "settings", "mcp.json"), nil },
			Notes:      []string{"User-level file shown; a workspace-level file is <workspace>/.kiro/settings/mcp.json.", "Kiro CLI reads the same user-level mcp.json, so both share this server entry and client identity unless the CLI is configured per agent."},
			DocsURL:    "https://kiro.dev/docs/mcp/configuration/"},
		{ID: "kiro-cli", Name: "Kiro CLI", ClientID: "kiro-cli", Transport: "stdio",
			Command: func(bin, server, client string) []string {
				return []string{"kiro-cli", "mcp", "add", "--name", server, "--scope", "global", "--command", bin,
					"--args", "serve", "--args", "--client", "--args", client}
			},
			Notes:   []string{"--scope global writes ~/.kiro/settings/mcp.json, which Kiro IDE also reads. Use --agent <name> to scope the server to one Kiro CLI agent instead.", "Do not start kiro-cli with --trust-all-tools for this server unless every allowed operation is acceptable without prompts."},
			DocsURL: "https://kiro.dev/docs/cli/mcp/"},
		{ID: "codex", Name: "OpenAI Codex (ChatGPT desktop app, CLI, IDE extension)", ClientID: "codex", Transport: "stdio",
			ServerName: "ai-filesystem", // ChatGPT has a built-in tool named "files"
			Command: func(bin, server, client string) []string {
				return []string{"codex", "mcp", "add", server, "--", bin, "serve", "--client", client}
			},
			Notes: []string{"Writes [mcp_servers.<name>] to ~/.codex/config.toml, shared by Codex in the ChatGPT desktop app, the Codex CLI and the IDE extension. Quit and reopen the ChatGPT app afterwards.",
				"In the ChatGPT app, use it in a Codex chat; ordinary ChatGPT chats did not offer local servers when tested. Avoid the name \"files\": ChatGPT has its own tool with that name."},
			DocsURL: "https://developers.openai.com/codex/mcp"},
		{ID: "cursor", Name: "Cursor", ClientID: "cursor", Transport: "stdio", ServersKey: "mcpServers", TypeField: true,
			ConfigFile: func() (string, error) { return filepath.Join(home(), ".cursor", "mcp.json"), nil },
			Notes: []string{"User-level file shown; a project-level file is <project>/.cursor/mcp.json.",
				"Cursor has its own terminal and file tools; ai-filesystem-access policy does not restrict those."},
			DocsURL: "https://cursor.com/docs/mcp"},
		{ID: "vscode", Name: "VS Code (GitHub Copilot)", ClientID: "vscode", Transport: "stdio", ServersKey: "servers", TypeField: true,
			Command: func(bin, server, client string) []string {
				e := entry(bin, client, true)
				e["name"] = server
				b, _ := json.Marshal(e)
				return []string{"code", "--add-mcp", string(b)}
			},
			Notes: []string{"Without the `code` command, or on Windows, run \"MCP: Open User Configuration\" from the Command Palette and add the entry there.",
				"Agent mode has its own terminal and file tools; ai-filesystem-access policy does not restrict those."},
			DocsURL: "https://code.visualstudio.com/docs/agents/reference/mcp-configuration"},
		{ID: "windsurf", Name: "Windsurf (Devin Desktop)", ClientID: "windsurf", Transport: "stdio", ServersKey: "mcpServers",
			ConfigFile: windsurfConfig,
			Notes: []string{"Cascade's MCP menu has \"Open MCP config file\": check that it opens the file named above.",
				"Cascade has its own terminal and file tools; ai-filesystem-access policy does not restrict those."},
			DocsURL: "https://docs.devin.ai/windsurf/plugins/cascade/mcp"},
		{ID: "gemini-cli", Name: "Gemini CLI", ClientID: "gemini-cli", Transport: "stdio", ServersKey: "mcpServers",
			ConfigFile: func() (string, error) { return filepath.Join(home(), ".gemini", "settings.json"), nil },
			Notes: []string{"User-level file shown; a project-level file is <project>/.gemini/settings.json. Do not use '_' in --name.",
				"Gemini CLI has its own shell and file tools; ai-filesystem-access policy does not restrict those."},
			DocsURL: "https://geminicli.com/docs/tools/mcp-server"},
		{ID: "generic", Name: "Other MCP clients (stdio)", ClientID: "generic", Transport: "stdio", ServersKey: "mcpServers",
			Notes: []string{"Most MCP clients accept the common {\"mcpServers\": {name: {command, args}}} JSON shape.", "Loopback HTTP is available with `ai-filesystem-access serve --transport http` and a bearer token (see INSTALLATION.md)."}},
	}
}

// DefaultServer is the server name used when the user does not choose one.
func (p *Platform) DefaultServer() string {
	if p.ServerName != "" {
		return p.ServerName
	}
	return DefaultServerName
}

// Get returns a platform by id.
func Get(id string) (*Platform, error) {
	for _, p := range All() {
		if p.ID == id {
			return p, nil
		}
	}
	return nil, fmt.Errorf("unknown platform %q (known: %s; for the ChatGPT desktop app use codex, see PLATFORMS.md)", id, strings.Join(IDs(), ", "))
}

// IDs lists the platform ids.
func IDs() []string {
	var ids []string
	for _, p := range All() {
		ids = append(ids, p.ID)
	}
	return ids
}

// entry is the JSON server definition.
func entry(bin, client string, typeField bool) map[string]any {
	e := map[string]any{"command": bin, "args": []string{"serve", "--client", client}}
	if typeField {
		e["type"] = "stdio"
	}
	return e
}

// Snippet renders a JSON snippet for file-based platforms.
func (p *Platform) Snippet(bin, server, client string) string {
	key := p.ServersKey
	if key == "" {
		key = "mcpServers"
	}
	b, _ := json.MarshalIndent(map[string]any{key: map[string]any{server: entry(bin, client, p.TypeField)}}, "", "  ")
	return string(b)
}

// Merge computes the merged JSON for a client config file without writing.
// Existing servers and unrelated settings are preserved; an existing server
// with the same name is an error unless replace is set.
func (p *Platform) Merge(existing []byte, bin, server, client string, replace bool) ([]byte, error) {
	doc := map[string]any{}
	if len(bytes.TrimSpace(existing)) > 0 {
		if err := json.Unmarshal(existing, &doc); err != nil {
			return nil, fmt.Errorf("existing file is not valid JSON (fix it manually; nothing was changed): %w", err)
		}
	}
	servers, _ := doc[p.ServersKey].(map[string]any)
	if servers == nil {
		if _, present := doc[p.ServersKey]; present {
			return nil, fmt.Errorf("%q in the existing file is not an object; nothing was changed", p.ServersKey)
		}
		servers = map[string]any{}
	}
	if _, exists := servers[server]; exists && !replace {
		return nil, fmt.Errorf("an MCP server named %q already exists; choose another --name or pass --replace", server)
	}
	servers[server] = entry(bin, client, p.TypeField)
	doc[p.ServersKey] = servers
	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(out, '\n'), nil
}

// Backup copies path to path.ai-filesystem-access-backup-<ts> and returns the backup path.
func Backup(path string) (string, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	b := path + ".ai-filesystem-access-backup-" + time.Now().UTC().Format("20060102T150405Z")
	return b, os.WriteFile(b, data, 0o600)
}

// LatestBackup returns the newest backup of path.
func LatestBackup(path string) (string, error) {
	m, err := filepath.Glob(path + ".ai-filesystem-access-backup-*")
	// Backups written by files-mcp 0.1.x.
	if old, _ := filepath.Glob(path + ".files-mcp-backup-*"); len(old) > 0 {
		m = append(m, old...)
	}
	if err != nil || len(m) == 0 {
		return "", errors.New("no ai-filesystem-access backup found for " + path)
	}
	// Compare by timestamp: the two prefixes would otherwise sort by name.
	stamp := func(p string) string { return p[strings.LastIndex(p, "-backup-")+len("-backup-"):] }
	latest := m[0]
	for _, x := range m {
		if stamp(x) > stamp(latest) {
			latest = x
		}
	}
	return latest, nil
}

// claudeDesktopLinuxConfig returns the Claude Desktop config path on Linux:
// $XDG_CONFIG_HOME/Claude, or ~/.config/Claude when it is unset.
func claudeDesktopLinuxConfig() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "Claude", "claude_desktop_config.json"), nil
}

// windsurfConfig returns the file Cascade reads. Windsurf became Devin Desktop,
// which moved it to the Devin configuration directory; an installation that
// only has the older directory still uses the older file.
func windsurfConfig() (string, error) {
	dir := os.Getenv("XDG_CONFIG_HOME")
	if runtime.GOOS == "windows" {
		dir = os.Getenv("APPDATA")
	} else if !filepath.IsAbs(dir) {
		dir = filepath.Join(home(), ".config")
	}
	dir = filepath.Join(dir, "devin")
	old := filepath.Join(home(), ".codeium", "windsurf")
	if !isDir(dir) && isDir(old) {
		return filepath.Join(old, "mcp_config.json"), nil
	}
	return filepath.Join(dir, "mcp_config.json"), nil
}

func isDir(p string) bool { fi, err := os.Stat(p); return err == nil && fi.IsDir() }
