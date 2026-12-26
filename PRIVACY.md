# Privacy

Last changed: 2026-12-26

ai-filesystem-access runs on your computer. **The project collects nothing about you:**
there is no telemetry, no account and no server that your data goes to. This page
covers the program, the Claude plugin and the one-click extension.

## What it reads

Files and folders you have allowed, when your AI client asks for them. Rules are per
client, and secret files such as `.env` are refused unless you allow them explicitly.

## Where file contents go

To the AI client that asked, such as Claude or Codex, and nowhere else. What the client
does with them, including sending them to its provider, is covered by that provider's
privacy policy.

The program makes no outgoing network connections. It normally talks to the client
through standard input and output. The optional HTTP mode, off by default, listens for
clients that connect to it.

## What it stores on your computer

| What | Contains | Kept |
|---|---|---|
| Settings and their backups | Client names, allowed folders, rules | Until you delete them |
| Request log | Time, client, session, tool, file paths, decision, result, sizes | See below |
| Approval requests | Client, file paths, operation, the reason the AI gave, and for some writes a checksum of the content | Until you run `ai-filesystem-access approvals purge`, which removes requests that expired more than 7 days ago |
| Temporary approvals | Client, file path, access, times | They stop working when used or expired; `approvals purge` removes them |
| Backups of a client's own settings file | A copy of that file, made next to it when `setup --apply` changes it | Until you delete them |

None of these contain the contents of files your AI client reads through the program. File paths can reveal personal details, such as
your user name.

**Request log.** The current log file is closed when it reaches 10 MB. Closed files are
deleted after 90 days, or sooner when there are too many (10 by default). The current
file is not deleted by age, so it can hold entries older than 90 days. You can change
the limits or turn the log off: see `audit` in [CONFIGURATION.md](CONFIGURATION.md).

## Deleting your data

Run `ai-filesystem-access config path` to find the configuration folder. The log and
approvals are in its `state` folder, unless you moved it with
`AI_FILESYSTEM_ACCESS_STATE_DIR`. Deleting the configuration folder removes everything
in the table except backups of a client's settings file; clients that relied on those rules are then refused. The one-click
extension keeps its folder choice in Claude Desktop, so remove the extension there.

## Downloads and reports

GitHub and Homebrew handle downloads under their own privacy policies. If you open an
issue, what you write is public: remove private paths from logs first.

## Questions

[Open an issue](https://github.com/mborchuk/ai-filesystem-access/issues). For a security
problem, [report it privately](https://github.com/mborchuk/ai-filesystem-access/security/advisories/new).
