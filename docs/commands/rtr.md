<!-- BEGIN GENERATED: edit the command help in pkg/cmd, then run `make docs` -->
# falcon rtr

Run Real Time Response (RTR) commands on hosts, view RTR sessions and the RTR audit log, and view the scripts and put-files in the RTR library.

RTR access is powerful: even read-only RTR can read any file or registry key on a host. Grant the API client only the RTR scope it needs.

**Required API scopes**

- Hosts: Read (with --filter)
- Real time response: Read
- Real time response: Write (with --level active-responder)
- Real time response (admin): Write
- Real time response audit: Read

**Examples**

```bash
# Run a read-only command on one host
falcon rtr run --host <device-id> --command "ps"

# List your RTR sessions
falcon rtr sessions list

# List every user's RTR sessions from the last day
falcon rtr audit list --filter "created_at:>'now-1d'"
```

## Commands

| Command | Description |
|---------|-------------|
| [`falcon rtr audit`](#falcon-rtr-audit) | View the Real Time Response audit log |
| [`falcon rtr audit list`](#falcon-rtr-audit-list) | List RTR sessions from the audit log |
| [`falcon rtr put-files`](#falcon-rtr-put-files) | View Real Time Response put-files |
| [`falcon rtr put-files get`](#falcon-rtr-put-files-get) | Get RTR put-files by ID |
| [`falcon rtr put-files list`](#falcon-rtr-put-files-list) | List RTR put-files |
| [`falcon rtr run`](#falcon-rtr-run) | Run a Real Time Response command on one or more hosts |
| [`falcon rtr scripts`](#falcon-rtr-scripts) | View custom Real Time Response scripts |
| [`falcon rtr scripts get`](#falcon-rtr-scripts-get) | Get RTR scripts by ID |
| [`falcon rtr scripts list`](#falcon-rtr-scripts-list) | List RTR scripts |
| [`falcon rtr sessions`](#falcon-rtr-sessions) | View Real Time Response sessions |
| [`falcon rtr sessions list`](#falcon-rtr-sessions-list) | List Real Time Response sessions |

All commands also take the [global flags](README.md#global-flags).

## falcon rtr audit

View the RTR sessions of every user and API client in the CID, from the RTR audit log. Unlike rtr sessions list, this includes sessions started in the Falcon console, by workflows and by other API clients.

**Required API scopes**

- Real time response audit: Read

## falcon rtr audit list

List RTR sessions from the audit log, oldest first unless --sort is given. The log keeps about 90 days.

--limit is the number of sessions to return (30 by default; set page_size in the config to change it), and --all returns every match. The CLI fetches the pages itself and stops as soon as it has enough, so there is no page token to pass between calls. When more sessions match and stdout is a terminal or AI_AGENT is set, a note on stderr says how many. A walk of more than 10,000 sessions prints a warning on stderr and goes on; press Ctrl-C to stop it.

--with-commands adds each session's command log (base command, full command line and working directory) to json, jsonl and toon output, and a COMMANDS count to the table. Command lines can hold sensitive arguments.

Filterable fields include created_at, updated_at, deleted_at, user_id, origin, hostname (case-sensitive), aid, offline_queued and commands_queued. Sort by created_at, updated_at or deleted_at.

```
falcon rtr audit list [flags]
```

**Required API scopes**

- Real time response audit: Read

**Examples**

```bash
# Sessions started in the last day, newest first
falcon rtr audit list --filter "created_at:>'now-1d'" --sort "created_at|desc"

# Every session on one host, with the commands that were run
falcon rtr audit list --filter "hostname:'web-01'" --all --with-commands --output json

# The first 500 sessions started by API clients
falcon rtr audit list --filter "user_id:'api-client-*'" --limit 500
```

**Flags**

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--all` | bool |  | Return every result (narrow with a filter first: this can be many pages) |
| `--columns` | string |  | Columns to show, comma separated: hostname, user, origin, created, deleted, commands, id |
| `--filter` | string |  | FQL filter expression (e.g. "severity:'HIGH'") |
| `--grep` | string |  | Case-insensitive substring match across all columns |
| `--limit` | int64 |  | Number of results to return (default: page_size in the config, FALCON_PAGE_SIZE, or 30) |
| `--max-col-width` | int | `50` | Maximum column width before truncation (0 = unlimited; ignored for csv) |
| `--no-headers` | bool |  | Suppress header row (table and csv) |
| `--no-truncate` | bool |  | Disable column value truncation (csv never truncates) |
| `-o, --output` | string | `table` | Output format: table, json, jsonl, toon or csv |
| `--sort` | string |  | Sort expression (e.g. "created_at\|desc") |
| `--sort-by` | string |  | Sort by column name (prefix with - for descending, e.g. -hostname) |
| `--with-commands` | bool |  | Include each session's command log |

## falcon rtr put-files

View the files in the RTR library that the put command copies to hosts. Only metadata is shown; file contents are never downloaded.

Even reading the library needs the Real time response (admin): Write API scope, because the API has no read-only scope for it.

**Required API scopes**

- Real time response (admin): Write

## falcon rtr put-files get

Get RTR put-files by ID. Give the IDs as arguments, or give "-" to read them from stdin, one per line. The command prints the put-files it found. If any ID matched nothing, it then fails and names those IDs.

```
falcon rtr put-files get <put-file-id>... | - [flags]
```

**Required API scopes**

- Real time response (admin): Write

**Examples**

```bash
# Describe a put-file
falcon rtr put-files get <put-file-id>
```

**Flags**

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--columns` | string |  | Columns to show, comma separated: name, platform, permission, size, created_by, modified, id |
| `--max-col-width` | int | `50` | Maximum column width before truncation (0 = unlimited; ignored for csv) |
| `--no-headers` | bool |  | Suppress header row (table and csv) |
| `--no-truncate` | bool |  | Disable column value truncation (csv never truncates) |
| `-o, --output` | string | `table` | Output format: table, json, jsonl, toon or csv |

## falcon rtr put-files list

List every RTR put-files that matches --filter. Names can repeat, so use the ID to refer to one. The list is sorted oldest first unless --sort is given. The API can list only 10,000; when more match, the command fails and prints nothing, so narrow --filter.

```
falcon rtr put-files list [flags]
```

**Required API scopes**

- Real time response (admin): Write

**Examples**

```bash
# List put-files
falcon rtr put-files list

# Find a put-file by SHA-256
falcon rtr put-files list --filter "sha256:'<sha256>'"
```

**Flags**

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--columns` | string |  | Columns to show, comma separated: name, platform, permission, size, created_by, modified, id |
| `--filter` | string |  | FQL filter expression (e.g. "severity:'HIGH'") |
| `--grep` | string |  | Case-insensitive substring match across all columns |
| `--max-col-width` | int | `50` | Maximum column width before truncation (0 = unlimited; ignored for csv) |
| `--no-headers` | bool |  | Suppress header row (table and csv) |
| `--no-truncate` | bool |  | Disable column value truncation (csv never truncates) |
| `-o, --output` | string | `table` | Output format: table, json, jsonl, toon or csv |
| `--sort` | string |  | Sort expression (e.g. "name\|asc" or "created_timestamp\|desc") |
| `--sort-by` | string |  | Sort by column name (prefix with - for descending, e.g. -name) |

## falcon rtr run

Run a Real Time Response (RTR) command on one or more hosts through a batch session, then print the result for each host.

Select hosts by device ID, given as arguments or as "-" to read them from stdin one per line, or with an FQL host filter with --filter. The first word of --command is the RTR base command. --level selects the RTR permission level and its batch endpoint; the command must be allowed at that level.

RTR commands run on real endpoints, so every run prints the command and the number of matched hosts and asks for confirmation. Pass --yes to skip the prompt; it is required when the terminal cannot prompt. --dry-run looks the hosts up, prints them, and runs nothing.

Read-only mode (--read-only or FALCON_READ_ONLY) allows only --level read-only, or --dry-run. A read-only run still opens RTR sessions on the hosts, and with --queue-offline it queues the command to run on offline hosts when they come online.

--timeout sets how long the RTR cloud waits for hosts to answer each request (session start, then command). Hosts that do not answer in time are reported as incomplete.

STATUS is complete, failed (the command ran but wrote to stderr), incomplete, queued (offline host, with --queue-offline), or error (the command could not be run on the host). The command exits 0 only when every host is complete or queued. Otherwise it prints every result, then fails with a count of the hosts that did not complete.

Supported commands by lowest --level:

```text
read-only:        cat, cd, clear, csrutil, env, eventlog, filehash, getsid, help, history, ifconfig, ipconfig, ls, mount, netstat, ps, pwd, reg query, users
active-responder: cp, encrypt, kill, map, memdump, mkdir, mv, reg, restart, rm, rmdir, runscript -CloudFile, shutdown, tar, umount, unmap, update, xmemdump, zip
admin:            cswindiag, falconscript, put, put-and-run, run, runscript
```

```
falcon rtr run [<device-id>... | -] [flags]
```

> [!IMPORTANT]
> This command changes tenant state. It asks for confirmation first; `--yes` skips the prompt and `--dry-run` shows the change without making it. See [Write commands](../guides/write-commands.md).

**Required API scopes**

- Real time response: Read
- Real time response: Write (with --level active-responder)
- Real time response (admin): Write (with --level admin)
- Hosts: Read (with --filter)

**Examples**

````bash
# List a directory on one host, with a confirmation prompt
falcon rtr run <device-id> --command "ls C:\Windows\Temp"

# See which hosts a filter selects, and run nothing
falcon rtr run --filter "platform_name:'Windows'+hostname:'web*'" --command "netstat" --dry-run

# Run a read-only command on every Windows host that matches a filter
falcon rtr run --filter "platform_name:'Windows'+hostname:'web*'" --command "netstat" --yes

# Kill a process as an Active Responder
falcon rtr run <device-id> <device-id> --level active-responder --command "kill 1234"

# Run an inline PowerShell script as an RTR Administrator, full JSON output
falcon rtr run <device-id> --level admin --command 'runscript -Raw=```Get-Process```' --output json

# Queue the command for hosts that are offline
falcon rtr run <device-id> --command "ps" --queue-offline
````

**Flags**

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--columns` | string |  | Columns to show, comma separated: hostname, status, stdout, stderr, device_id |
| `--command` | string |  | RTR command line to run, e.g. "ls C:\Windows" (required) |
| `--dry-run` | bool |  | Print what would change and change nothing |
| `--filter` | string |  | FQL host filter that selects the hosts (e.g. "platform_name:'Windows'") |
| `--grep` | string |  | Case-insensitive substring match across all columns |
| `--level` | string | `read-only` | RTR permission level: read-only, active-responder or admin |
| `--max-col-width` | int | `50` | Maximum column width before truncation (0 = unlimited; ignored for csv) |
| `--no-headers` | bool |  | Suppress header row (table and csv) |
| `--no-truncate` | bool |  | Disable column value truncation (csv never truncates) |
| `-o, --output` | string | `table` | Output format: table, json, jsonl, toon or csv |
| `--queue-offline` | bool |  | Queue the session and command for hosts that are offline |
| `--sort-by` | string |  | Sort by column name (prefix with - for descending, e.g. -hostname) |
| `--timeout` | duration | `30s` | How long to wait for hosts to answer each RTR request (1s to 5m) |
| `-y, --yes` | bool |  | Skip the confirmation prompt |

## falcon rtr scripts

View the custom scripts in the RTR library, which runscript -CloudFile runs.

Even reading the library needs the Real time response (admin): Write API scope, because the API has no read-only scope for it.

**Required API scopes**

- Real time response (admin): Write

## falcon rtr scripts get

Get RTR scripts by ID. Give the IDs as arguments, or give "-" to read them from stdin, one per line. The command prints the scripts it found. If any ID matched nothing, it then fails and names those IDs.

Script content is left out unless you pass --show-content, because scripts can hold credentials. Content appears only in json, jsonl and toon output.

```
falcon rtr scripts get <script-id>... | - [flags]
```

**Required API scopes**

- Real time response (admin): Write

**Examples**

```bash
# Describe a script
falcon rtr scripts get <script-id>

# Print a script's content
falcon rtr scripts get <script-id> --show-content --output json
```

**Flags**

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--columns` | string |  | Columns to show, comma separated: name, platform, permission, size, created_by, modified, id |
| `--max-col-width` | int | `50` | Maximum column width before truncation (0 = unlimited; ignored for csv) |
| `--no-headers` | bool |  | Suppress header row (table and csv) |
| `--no-truncate` | bool |  | Disable column value truncation (csv never truncates) |
| `-o, --output` | string | `table` | Output format: table, json, jsonl, toon or csv |
| `--show-content` | bool |  | Include the script content (json, jsonl and toon output) |

## falcon rtr scripts list

List every RTR scripts that matches --filter. Names can repeat, so use the ID to refer to one. The list is sorted oldest first unless --sort is given. The API can list only 10,000; when more match, the command fails and prints nothing, so narrow --filter.

Private scripts are left out unless you pass --include-private. They include the private scripts of other users, so share the output with care. A --filter that names permission_type selects scripts by it instead.

```
falcon rtr scripts list [flags]
```

**Required API scopes**

- Real time response (admin): Write

**Examples**

```bash
# List public and group scripts
falcon rtr scripts list

# Include private scripts, which may belong to other users
falcon rtr scripts list --include-private

# List Windows scripts as JSON
falcon rtr scripts list --filter "platform:'windows'" --output json
```

**Flags**

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--columns` | string |  | Columns to show, comma separated: name, platform, permission, size, created_by, modified, id |
| `--filter` | string |  | FQL filter expression (e.g. "severity:'HIGH'") |
| `--grep` | string |  | Case-insensitive substring match across all columns |
| `--include-private` | bool |  | Also list private scripts, including other users' |
| `--max-col-width` | int | `50` | Maximum column width before truncation (0 = unlimited; ignored for csv) |
| `--no-headers` | bool |  | Suppress header row (table and csv) |
| `--no-truncate` | bool |  | Disable column value truncation (csv never truncates) |
| `-o, --output` | string | `table` | Output format: table, json, jsonl, toon or csv |
| `--sort` | string |  | Sort expression (e.g. "name\|asc" or "created_timestamp\|desc") |
| `--sort-by` | string |  | Sort by column name (prefix with - for descending, e.g. -name) |

## falcon rtr sessions

View the Real Time Response sessions created by this API client.

**Required API scopes**

- Real time response: Read

## falcon rtr sessions list

List Real Time Response sessions. The RTR API returns only the sessions created by the calling API client.

--limit is the number of sessions to return (30 by default; set page_size in the config to change it), and --all returns every match. The CLI fetches the pages itself and stops as soon as it has enough, so there is no offset to pass between calls. When more sessions match and stdout is a terminal or AI_AGENT is set, a note on stderr says how many.

The API can't page past 10,000 sessions. When more match than that, --all or a --limit above 10,000 fails after the first page and prints nothing; narrow --filter to see the rest.

```
falcon rtr sessions list [flags]
```

**Required API scopes**

- Real time response: Read

**Examples**

```bash
# List open sessions
falcon rtr sessions list --filter "deleted_at:null"

# List sessions queued for offline hosts
falcon rtr sessions list --filter "offline_queued:true+deleted_at:null"

# Every open session, as JSON lines
falcon rtr sessions list --filter "deleted_at:null" --all --output jsonl
```

**Flags**

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--all` | bool |  | Return every result (narrow with a filter first: this can be many pages) |
| `--columns` | string |  | Columns to show, comma separated: device_id, hostname, platform, offline_queued, created, deleted, id |
| `--filter` | string |  | FQL filter expression (e.g. "severity:'HIGH'") |
| `--grep` | string |  | Case-insensitive substring match across all columns |
| `--limit` | int64 |  | Number of results to return (default: page_size in the config, FALCON_PAGE_SIZE, or 30) |
| `--max-col-width` | int | `50` | Maximum column width before truncation (0 = unlimited; ignored for csv) |
| `--no-headers` | bool |  | Suppress header row (table and csv) |
| `--no-truncate` | bool |  | Disable column value truncation (csv never truncates) |
| `-o, --output` | string | `table` | Output format: table, json, jsonl, toon or csv |
| `--sort` | string |  | Sort expression (e.g. "severity\|desc") |
| `--sort-by` | string |  | Sort by column name (prefix with - for descending, e.g. -hostname) |

<!-- END GENERATED -->

## Notes

### Permission levels

`rtr run --level` selects the RTR permission level and the batch endpoint that is called. The command must be allowed
at that level, and the API client needs that level's scope:

| `--level` | Endpoint | Required API scope | Example commands |
|-----------|----------|--------------------|------------------|
| `read-only` (default) | `batch-command` | Real time response: Read | `ls`, `ps`, `netstat`, `reg query`, `cat` |
| `active-responder` | `batch-active-responder-command` | Real time response: Write | `kill`, `rm`, `cp`, `reg set`, `runscript -CloudFile` |
| `admin` | `batch-admin-command` | Real time response (admin): Write | `put`, `run`, `runscript -Raw` |

`rtr run` selects hosts with `--host <device-id>` (repeat the flag or separate IDs with commas) or with an FQL host
filter, `--filter`. `get` (file retrieval) is not supported yet.

In [read-only mode](../guides/write-commands.md#read-only-mode), `rtr run` runs only at `--level read-only`, the
default. `active-responder` and `admin` are refused unless you pass `--dry-run`. A read-only run still acts on real
hosts: it opens an RTR session on each one, it can read any file or registry key there, and with `--queue-offline` it
queues the command to run on offline hosts when they come online.

### Run results

Table output shows one row per host (`DEVICE_ID`, `HOSTNAME`, `STATUS`, `STDOUT`, `STDERR`), with output collapsed onto
one line and truncated. Use `--no-truncate`, or `--output json` or `jsonl`, for the full stdout and stderr.

| Status | Meaning |
|--------|---------|
| `complete` | The command finished and wrote nothing to stderr |
| `failed` | The command finished but wrote to stderr |
| `incomplete` | The host did not finish within `--timeout` |
| `queued` | The host is offline and the command was queued (`--queue-offline`) |
| `error` | The command could not be run on the host, for example no session started |

The command exits `0` only when every host is `complete` or `queued`.

### Sessions and the audit log

`rtr sessions list` shows only the sessions this API client started. `rtr audit list` reads the RTR audit log
instead, which holds the sessions of every user and API client in the CID for about 90 days. When the API reports that it
could not list sessions, which happens intermittently, the CLI requests the page again, up to three tries in all.

`rtr audit list --limit N` returns N sessions (30 by default, the `page_size` setting), and `--all` returns every
match. The CLI follows the API's page token itself, so `--limit` is no longer the page size. When more sessions match
and stdout is a terminal or `AI_AGENT` is set, a note on stderr says how many. See [Pagination](../guides/pagination.md).

### Scripts and put-files

`rtr scripts list` and `rtr put-files list` accept `--filter` on fields such as `platform`, `name`, `created_by`,
`sha256`, `size` and `created_timestamp`, and `--sort` such as `name|asc`.
