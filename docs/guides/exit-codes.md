# Errors and exit codes

A failing command prints one `Error: ...` message to stderr. A usage error also prints the command's usage after the
message.

| Code | Meaning |
|------|---------|
| `0` | Success, including a list with no results |
| `1` | The command failed: an API or network error, an unreadable config file, a write command refused by [read-only mode](write-commands.md#read-only-mode), or a usage error such as an unknown flag or command, a missing or invalid argument, an invalid `--filter`, or a flag value out of range |
| `2` | Cancelled: Ctrl-C, or no at a confirmation prompt |
| `4` | Authentication failed: no credentials are configured, the OS keychain has no secret for a section with `credential_store: keychain`, or the API refused the client ID and secret |

## Partial results

When a command prints some of what you asked for but not all of it, it exits with `1` after printing what it has, and
the error says what is missing:

- A `kubernetes` list command, `container-vulnerabilities list` or `iac list` got to the API's 10,000-result limit
  after the first page: for `kubernetes detections list` because its API reports no total, and for the others
  because more matched during the walk. It prints the first 10,000, then fails.
- `alerts list --query` was asked for more than 10,000 results while more match. It fails before it prints anything.
- A `get` command was given IDs that match nothing (`hosts get`, `alerts get`, `rtr scripts get`,
  `rtr put-files get`).
- `alerts update` was given IDs that match no alert. It updates the alerts it found and reports the rest as
  `not found`.
- `rtr run` did not complete on every host, or `hosts contain` / `uncontain` did not change every host.

A list with no results is not an error and exits `0`.

## Missing scopes

An HTTP 403 means the API client lacks a scope the command needs. `falcon <command> --help` lists the scopes under
**Required API scopes**; add them to the API client in the Falcon console and run the command again.

## Interrupts

Ctrl-C exits with `2` on Linux, macOS and Windows. It stops the request in progress; if the command has not stopped
two seconds later, or you press Ctrl-C again, the CLI exits anyway. A Go panic also exits with `2`, after a stack
trace.
