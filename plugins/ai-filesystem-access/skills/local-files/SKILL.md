---
name: local-files
description: Work with the user's local files through ai-filesystem-access, which allows only the folders the user chose. Use when the user asks to read, search or change files through it, when one of its tools refuses a request or asks for approval, or when its tools are missing and need setting up.
---

# Local files with ai-filesystem-access

The `files` server of this plugin decides which files you may use. The user sets
the rules; you cannot change them.

## Working with files

1. Call `get_permissions` first. It lists the folders you may use and what you may
   do in each.
2. Use `check_access` when you are not sure about one path.
3. Prefer `edit_file` for small changes. Pass the `sha256` you got from `read_file`
   as `expected_sha256`, so a change made in the meantime is noticed.

## When a request is refused

Tell the user which path was refused and why. Do not read the file another way,
such as with a shell command or a built-in file tool: the refusal is the user's
choice.

| Code | Meaning | What to do |
|---|---|---|
| `APPROVAL_REQUIRED` | The user has to decide | Say which file you need and why, and show the command from the message. After they approve, follow the message on how to repeat the call. |
| `DENIED_BY_USER` | The user said no | Do not ask again. Continue without the file. |
| `NO_MATCHING_RULE` | No rule covers the path | Ask whether they want to allow it, and show the `permissions grant` command below. |
| `SENSITIVE_PATH` | A secret file, such as `.env` or a private key | Continue without it. Ask only for what you need from it, never for the secret. |
| `OPERATION_NOT_PERMITTED` | The folder allows less than you tried, for example reading only | Say so and suggest another way. |
| `CLIENT_UNKNOWN` | Setup is not finished | See the next section. |

## Setting it up

If the `files` tools are missing or answer `CLIENT_UNKNOWN`, give the user these
steps to run in their own terminal. Do not run them yourself: they decide what you
may access.

1. Install the program, version 0.4.1 or newer. On macOS and Linux with Homebrew:
   `brew install mborchuk/tap/ai-filesystem-access`. For Windows and other ways, see
   https://github.com/mborchuk/ai-filesystem-access/blob/main/INSTALLATION.md
2. Create the configuration, if there is none yet: `ai-filesystem-access init`
3. Add this plugin: `ai-filesystem-access clients add claude-plugin`
4. Allow a folder:
   `ai-filesystem-access permissions grant --client claude-plugin --path <folder> --access read_only`

Other access levels are `read_write_no_delete` and `read_write`. To be asked about
files outside these folders, they can run
`ai-filesystem-access clients ask claude-plugin on`, and keep
`ai-filesystem-access approvals watch` open to answer.

If the tools were missing, they restart Claude after step 4.
