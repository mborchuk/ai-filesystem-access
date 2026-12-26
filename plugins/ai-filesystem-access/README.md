# AI Filesystem Access plugin

Gives Claude a set of file tools that reach only the folders you choose.

- **Nothing is allowed until you allow it.** You choose the folders, and whether
  Claude may read, change or delete files in each.
- **Secret files stay blocked**, even in those folders: `.env` files, private keys,
  cloud credentials and browser data.
- **"Just this once."** With ask mode on, Claude can request another file, and you
  answer in a terminal.
- **Every request is logged** on your computer, including the refused ones.

## Set up

The plugin starts the `ai-filesystem-access` program, which you install first
(version 0.4.1 or newer). On macOS and Linux with [Homebrew](https://brew.sh):

```bash
brew install mborchuk/tap/ai-filesystem-access
```

For Windows and other ways, see the
[installation guide](https://github.com/mborchuk/ai-filesystem-access/blob/main/INSTALLATION.md).

Then allow a folder for the plugin:

```bash
ai-filesystem-access init     # only if you have not used it before
ai-filesystem-access clients add claude-plugin
ai-filesystem-access permissions grant --client claude-plugin --path ~/Work --access read_only
```

Install the plugin in Claude Code:

```text
/plugin marketplace add mborchuk/ai-filesystem-access
/plugin install ai-filesystem-access@mborchuk
```

Restart Claude and ask it to "call get_permissions".

To be asked about files outside your folders, turn on ask mode, and keep the second
command open to answer:

```bash
ai-filesystem-access clients ask claude-plugin on
ai-filesystem-access approvals watch
```

## Try it

With `~/Work` allowed as above, and ask mode on for the third one:

| Ask Claude | What happens |
|---|---|
| "Read `~/Work/notes.md` and summarize it." | Claude reads the file, because its folder is allowed. |
| "Read `~/Work/.env`." | Refused, even in an allowed folder. Claude says so and does not try another way. |
| "Read `~/Documents/plan.md`." | Claude shows you a command. You approve or deny this file in your terminal, then Claude continues. |

Use files that you have in those places.

## What it runs

- One local program, `ai-filesystem-access serve --client claude-plugin`. It makes no
  network connections and has no tool that runs commands. It reads its rules from
  its own configuration file and writes a log, both on your computer.
- One skill, which tells Claude how to use the tools, what to do when a request is
  refused, and how to help you set it up.

The plugin downloads nothing. File content that Claude reads becomes part of your
conversation with Claude, like anything else you share with it.

## Limits

**It does not restrict Claude Code's own tools.** Claude Code can also read files
with its built-in tools and shell. To limit those, use Claude Code's
[permissions and sandbox](https://code.claude.com/docs/en/permissions).

The plugin works in Claude Code, and in Cowork when it runs on your computer. Chat on
claude.ai cannot start local programs.

If you added the server to Claude Code yourself before, remove that entry
(`claude mcp remove files --scope user`), or Claude sees the tools twice.

More: [threat model and known limitations](https://github.com/mborchuk/ai-filesystem-access/blob/main/SECURITY.md) ·
[permissions](https://github.com/mborchuk/ai-filesystem-access/blob/main/PERMISSIONS.md) ·
[privacy](https://github.com/mborchuk/ai-filesystem-access/blob/main/PRIVACY.md) ·
[report a problem](https://github.com/mborchuk/ai-filesystem-access/issues)
