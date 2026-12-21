# Command Reference

## Synopsis

```
falcon <command> <subcommand> [flags]
```

## Commands

Commands are named after the resource they manage, not the product that sells it,
so they sit directly under `falcon`. A resource whose name is also used by another
Falcon product, or means little on its own, carries a qualifier such as `cloud-`.

| Command | Description |
|---------|-------------|
| `falcon auth` | Authenticate with the CrowdStrike Falcon API |
| `falcon auth config` | Configure API credentials |
| `falcon version` | Display the CLI version |

### Cloud Security commands

| Command | Description |
|---------|-------------|
| `cloud-assets list` | List cloud assets |
| `cloud-compliance frameworks\|rules` | List compliance frameworks and rules |
| `cloud-compliance controls list\|get\|create\|delete` | Manage compliance controls |
| `cloud-groups list\|get\|create\|update\|delete\|values` | Manage cloud groups |
| `cloud-policies rules list\|get\|create\|update\|delete` | Manage cloud security policy rules |
| `cloud-policies overrides get\|create\|delete` | Manage policy rule overrides |
| `cloud-registration aws\|azure\|gcp\|oci` | Manage cloud account registrations |
| `container-vulnerabilities list` | List container image vulnerabilities |
| `iac list` | List IaC scan results |
| `image-assessment list\|create\|update\|delete` | Manage image assessment policies |
| `iom list` | List Indicators of Misconfiguration |
| `kubernetes clusters\|containers\|images\|detections` | View Kubernetes resources |
| `risks list` | List cloud security risks |
| `suppression list\|get\|create\|update\|delete` | Manage suppression rules |

These commands were under `falcon fcs` before; that group has been removed. Drop
`fcs` from the path, and rename the six qualified groups:

| Old | New |
|-----|-----|
| `fcs assets` | `cloud-assets` |
| `fcs compliance` | `cloud-compliance` |
| `fcs groups` | `cloud-groups` |
| `fcs policies` | `cloud-policies` |
| `fcs registration` | `cloud-registration` |
| `fcs vulnerabilities` | `container-vulnerabilities` |

### Platform commands

| Command | Description |
|---------|-------------|
| `falcon hosts` | Query and contain Falcon sensor hosts |
| `falcon maintenance-token get` | Reveal sensor maintenance (uninstall) tokens |
| `falcon rtr` | Run Real Time Response commands on hosts |
| `falcon users` | Manage Falcon users and their roles |

## Hosts (`hosts`) subcommands

`list` and `get` require the **Hosts: Read** API scope; `contain` and
`uncontain` also require **Hosts: Write**.

| Subcommand | Description |
|------------|-------------|
| `hosts list` | List hosts matching an FQL filter |
| `hosts get <device-id>...` | Describe one or more hosts by device ID |
| `hosts contain <device-id>... \| --filter <fql>` | Network contain hosts |
| `hosts uncontain <device-id>... \| --filter <fql>` | Lift network containment from hosts |

`hosts list` flags:

```
      --filter string   FQL filter (e.g. "platform_name:'Windows'+status:'normal'")
      --sort string     Server-side sort (e.g. "hostname.asc", "last_seen.desc")
      --limit int       Number of hosts to return (default: page_size, or 30)
      --all             Return every host
```

Both subcommands also accept `--output table|json|jsonl|toon|csv`, the table
flags (`--columns`, `--no-headers`, `--no-truncate`, `--max-col-width`), and
`hosts list` accepts the client-side `--grep` and `--sort-by` flags. Table
columns are `device_id`, `hostname`, `platform`, `os_version`, `status`,
`last_seen`, `agent_version`, `local_ip`, `tags` (count) and `groups` (count).
JSON output contains the full device records.

**Paging.** `hosts list` and `alerts list` page for you. `--limit N` returns
`N` results and `--all` returns every result; the CLI fetches as many API
pages as that takes and asks each page for no more than it still needs, so
`--limit 5` is one small request. There is no page token to pass between
calls. When more results match than were returned and stdout is a terminal,
a note on stderr says so; a pipe or a file gets none.

`--all` needs no confirmation: a list only reads. When a walk will fetch more
than 10,000 results, the CLI prints a warning on stderr after the first page
and goes on, for example `warning: fetching about 1624640 alerts; press Ctrl-C
to stop, or narrow the filter`. Narrow the filter first when you can.

```bash
falcon hosts list --filter "platform_name:'Linux'" --limit 500
# stderr: Showing 500 of about 1342 hosts. Use --limit for more, or --all for every one.
falcon hosts list --filter "platform_name:'Linux'" --all --output jsonl > linux-hosts.jsonl
```

`hosts get` prints the hosts it found. If any device ID matched no host, it then
fails (exit status `1`) with an error that names those IDs.

### Network containment

`hosts contain` cuts hosts off the network except for the CrowdStrike cloud
and the IPs allowed by their containment policy. `hosts uncontain` lifts it.
Select hosts with device IDs **or** `--filter`, not both. A filter is resolved
with the same query as `hosts list`, paging through every match.

```
  -y, --yes             Skip the confirmation prompt
      --dry-run         List the hosts that would be affected without changing them
      --filter string   FQL filter selecting the hosts (instead of device IDs)
```

Both subcommands also accept `--output` and the table flags.

**Confirmation.** Before changing anything, the command prints the number of
matched hosts and the first five hostnames to stderr, then asks
`Contain N hosts? [y/N]`. With `--yes` it skips the prompt. When it cannot
prompt (stdin or stdout is not a terminal, or `FALCON_DISABLE_PROMPT=true`) it
refuses to run unless you pass `--yes`. `--dry-run` never calls the action
API.

**Results.** Requests go to the API in batches of 100 hosts. The output has
one row per host with `device_id`, `hostname`, `status` (before the action),
`result` (`accepted`, `failed`, `skipped`, or `dry run`) and `error`. Device
IDs with no host record are `skipped`. If any host is not accepted, the command
exits non-zero with a summary such as `contain: 3 of 4 hosts accepted, 1 not
changed`. An accepted request takes effect when the sensor next checks in; the
host status moves to `containment_pending` and then `contained`.

```bash
# Preview, then contain, every host with a tag
falcon hosts contain --filter "tags:'FalconGroupingTags/compromised'" --dry-run
falcon hosts contain --filter "tags:'FalconGroupingTags/compromised'" --yes

# Lift containment from one host, with a prompt
falcon hosts uncontain <device-id>
```

## User management (`users`) subcommands

| Subcommand | Description |
|------------|-------------|
| `users list` | List users (`--filter`, `--sort`, `--limit`, `--offset`, standard output flags) |
| `users get <uuid\|email>...` | Get users by UUID or email |
| `users create --email --first-name --last-name [--role ...]` | Create a user and optionally grant roles |
| `users delete <uuid\|email>... [--yes]` | Permanently delete users |
| `users roles list` | List roles available in the customer account |
| `users roles grant <uuid\|email> <role-id>...` | Grant roles to a user |
| `users roles revoke <uuid\|email> <role-id>...` | Revoke roles from a user |

Wherever a user is expected you can pass the user's UUID or login email; emails are
resolved to UUIDs. Every user must exist before anything is changed.

`users create`, `users delete` and `users roles grant|revoke` follow the
[write command rules](#write-commands): they ask for confirmation, `--yes` (`-y`)
skips the prompt, and `--dry-run` shows the change without making it.

Role grants apply to the CID from `--cid` / `FALCON_CID` when set, otherwise to the
user's home CID.

Required API scopes: **User Management: Read** for `list`, `get`, and `roles list`;
**User Management: Write** for `create`, `delete`, `roles grant`, and `roles revoke`.

## Maintenance tokens (`maintenance-token`)

`falcon maintenance-token get` reveals the token you need to uninstall, upgrade,
or downgrade a sensor that has uninstall and maintenance protection on.

Pick exactly one target:

| Flag | Reveals |
|------|---------|
| `--device-id <aid>[,<aid>...]` | The token for each host. Repeat the flag or separate IDs with commas. |
| `--bulk` | The CID-wide bulk maintenance token, which works on every host in the CID. |
| `--filter <fql>` | The token for each host that a Hosts FQL filter matches. The command stops with an error if more than `--max-devices` hosts match (default 100, maximum 5000). |

Other flags:

| Flag | Description |
|------|-------------|
| `--audit-message <text>` | Required. Falcon records it in the audit log with each reveal, so give a reason such as a ticket number. |
| `--max-devices <n>` | With `--filter`, the most hosts to reveal tokens for. |
| `--output table\|json\|jsonl\|toon\|csv` | Output format (default `table`). |
| `--no-truncate`, `--max-col-width`, `--columns`, `--no-headers` | Table formatting. |

Output:

- With table output and one target (one `--device-id`, or `--bulk`), the
  command prints only the token, so `TOKEN=$(falcon maintenance-token get ...)`
  works in scripts.
- With more than one host, or with `--filter`, table output is a `DEVICE_ID` /
  `TOKEN` table. `csv` always prints those two columns.
- `json`, `jsonl`, and `toon` always print the full records (`device_id`,
  `seed_id`, `uninstall_token`).
- If any reveal fails, the command prints no tokens and exits with an error
  that names the host.

Required API scopes: **Sensor Update Policies: Write**, plus **Hosts: Read** for
`--filter`.

> [!WARNING]
> Tokens are secrets. The CLI never logs them, but `--verbose` prints raw HTTP
> traffic, and that includes the token in the response body. Do not use
> `--verbose` when you share or keep the output.

```bash
# Reveal one host's token and capture it
TOKEN=$(falcon maintenance-token get --device-id <aid> --audit-message "INC-1234 reinstall")

# Reveal tokens for several hosts
falcon maintenance-token get --device-id <aid1>,<aid2> --audit-message "CHG-42 upgrade"

# Reveal the bulk maintenance token
falcon maintenance-token get --bulk --audit-message "CHG-42 fleet upgrade"

# Reveal tokens for hosts that match a filter, as JSON
falcon maintenance-token get --filter "platform_name:'Windows'" --audit-message "CHG-42" --output json
```

## Real Time Response (`rtr`) subcommands

| Subcommand | Description |
|------------|-------------|
| `rtr run` | Run an RTR command on one or more hosts through a batch session |
| `rtr sessions list` | List the RTR sessions created by this API client |
| `rtr audit list` | List the RTR sessions of every user and API client, from the audit log |
| `rtr scripts list` / `get <id>...` | View custom RTR scripts |
| `rtr put-files list` / `get <id>...` | View RTR put-files (metadata only) |

`rtr run` selects hosts with `--host <device-id>` (repeat or comma-separate) or
with an FQL host filter, `--filter`. The first word of `--command` is the RTR base
command. `--level` selects the RTR permission level and the batch endpoint that
is called. The command must be allowed at that level:

| `--level` | Endpoint | Required API scope | Example commands |
|-----------|----------|--------------------|------------------|
| `read-only` (default) | `batch-command` | Real Time Response: Read | `ls`, `ps`, `netstat`, `reg query`, `cat` |
| `active-responder` | `batch-active-responder-command` | Real Time Response: Write | `kill`, `rm`, `cp`, `reg set`, `runscript -CloudFile` |
| `admin` | `batch-admin-command` | Real Time Response (Admin): Write | `put`, `run`, `runscript -Raw` |

`--filter` also needs the **Hosts: Read** scope. Run `falcon rtr run --help` for the
full list of commands at each level. `get` (file retrieval) is not supported yet.

RTR commands run on real endpoints, so `rtr run` follows the
[write command rules](#write-commands): every run prints the number of matched
hosts to stderr and asks for confirmation, even for one host. Pass `--yes` (`-y`)
to skip the prompt. `--dry-run` looks the hosts up, prints them with the command,
and runs nothing.

Other `rtr run` flags:

```
      --timeout duration   How long the RTR cloud waits for hosts to answer each request, 1s to 5m (default 30s)
      --queue-offline      Queue the session and command for hosts that are offline
  -o, --output string      table (default), json, jsonl, toon or csv
```

Table output shows one row per host (`DEVICE_ID`, `HOSTNAME`, `STATUS`, `STDOUT`,
`STDERR`), with output collapsed onto one line and truncated. Use `--no-truncate`,
or `--output json`/`jsonl`, for the full stdout and stderr. `STATUS` is one of:

| Status | Meaning |
|--------|---------|
| `complete` | The command finished and wrote nothing to stderr |
| `failed` | The command finished but wrote to stderr |
| `incomplete` | The host did not finish within `--timeout` |
| `queued` | The host is offline and the command was queued (`--queue-offline`) |
| `error` | The command could not be run on the host, for example no session started |

The command exits `0` only when every host is `complete` or `queued`. Otherwise it
prints every host's result, then fails (exit status `1`) with a count of the hosts
that did not complete.

### RTR audit log

`rtr sessions list` shows only the sessions this API client started. `rtr audit
list` reads the RTR audit log instead. That log holds the sessions of every user and
API client in the CID, including those started in the console and by workflows, for
about 90 days. It requires the **Real Time Response Audit: Read** scope.

```
      --filter string   FQL filter, e.g. "created_at:>'now-1d'" or "hostname:'web-01'"
      --sort string     created_at, updated_at or deleted_at, with |asc or |desc
      --limit int       Sessions per page, 1-1000 (default 100)
      --all             Fetch every page
      --with-commands   Include each session's command log
```

Without `--all`, only the first page is printed, and a note on stderr says how many
sessions match. `--with-commands` adds each session's `logs` (base command, full
command line and working directory) to JSON output and a `COMMANDS` count to the
table. Command lines can hold sensitive arguments. Filterable fields include
`created_at`, `updated_at`, `deleted_at`, `user_id`, `origin`, `hostname`
(case-sensitive), `aid`, `offline_queued` and `commands_queued`. The CLI retries a
page up to three times when the API reports that it could not list sessions, which
happens intermittently.

### RTR scripts and put-files

`rtr scripts` shows the custom scripts that `runscript -CloudFile` runs, and `rtr
put-files` shows the files that `put` copies to hosts. Both require the **Real Time
Response (Admin): Write** scope, even to read, because the API has no read-only
scope for them.

- Names can repeat, so `get` takes IDs. It prints what it found, then fails with
  an error that names any IDs that matched nothing.
- `list` returns every match, oldest first unless `--sort` is given (for example
  `name|asc`). It accepts `--filter` on fields such as `platform`, `name`,
  `created_by`, `sha256`, `size` and `created_timestamp`.
- `rtr scripts list` leaves out private scripts unless you pass `--include-private`.
  Private scripts include those of other users. A `--filter` that names
  `permission_type` selects scripts by that field instead.
- Script content is shown only with `rtr scripts get --show-content`, and only in
  json, jsonl and toon output, because scripts can hold credentials.
- Put-file contents are never downloaded.

## Global Flags

```
      --config string          Path to config file (default "~/.falcon/config.yaml")
      --profile string         Named credential profile to use
      --cloud string           Falcon cloud region (auto-discovered by default)
      --cid string             CrowdStrike Customer ID
      --client-id string       OAuth2 Client ID (overrides config)
      --client-secret string   OAuth2 Client Secret (overrides config)
      --member-cid string      Member CID for MSSP/flight-control
      --base-url string        Override the API base URL
      --verbose                Enable verbose output
```

The cloud vault flags (`--aws-secret-name`, `--azure-vault-name`, `--gcp-project-id`, `--oci-vault-name` and their companions) are also global; see [Settings from a cloud vault](#settings-from-a-cloud-vault).

## Pagination

List commands return one page by default. Use `--limit` for the page size and `--offset` for where it starts, or pass `--all` to fetch every page:

```bash
# First 100 assets
falcon cloud-assets list

# Assets 100-199
falcon cloud-assets list --offset 100

# Every asset, then grep and sort across all of them
falcon cloud-assets list --all --grep kubernetes --sort-by region
```

With `--all`:

- `--limit` sets the page size of each request. If you leave it out, the CLI uses the largest page the API accepts. A `--limit` above that maximum is lowered to it.
- `--offset` is not allowed.
- The CLI fetches the full details for the matching IDs in batches of 100, with up to 4 requests at a time.
- Client-side `--grep` and `--sort-by` apply to the combined results of every page.
- The container security endpoints (`kubernetes clusters`, `kubernetes containers`, `kubernetes images`, `kubernetes detections`, `container-vulnerabilities list`) cannot page past 10,000 results. If more results match, the CLI prints the first 10,000, then fails (exit status `1`) with an error that says the results are incomplete. Narrow `--filter` to see the rest.
- `--max-results N` stops after `N` results and exits `0`, even when more match. Use it when you want only the first results, for example `--all --max-results 10000` for the first 10,000. It needs `--all`. It is available on the commands that stop at 10,000.

`alerts list` and `hosts list` page differently: `--limit N` is the number of results to return, not the page size, and `--all` returns every result. They have no `--offset`, `--after` or `--max-results`. A walk of more than 10,000 results prints a warning on stderr and goes on (see the hosts paging section). They print "Showing N of about M" to stderr only when stdout is a terminal, so a pipe such as `falcon alerts list --columns id --no-headers | falcon alerts get -` stays quiet. `alerts list --query` can't page past 10,000 results either. When more match than that and `--all` or a `--limit` above 10,000 asks for them, it fails (exit status `1`) after the first page, before it fetches any alert, and the error says how many match. `--limit 10000` or less returns the first results and exits `0`.

`alerts list --query` is free-text search. It finds the words in any field of the alert, in any case, including the triage explanation, parent and grandparent command lines, comments and IOC descriptions. `--filter` matches only the fields you name, and its `*` wildcards are case-sensitive (`name:*'*mimikatz*'` does not match `Mimikatz`), so use `--query` for a tool name, hash or user when you don't know the field. Use `--filter` and the shortcut flags for exact field matches and for result sets larger than 10,000. To narrow a broad search, add `--since`, `--product` or `--filter`:

```bash
falcon alerts list --query mimikatz --since 7d
falcon alerts list --query powershell --product epp --since 24h --all
```

`--all` is available on these commands:

| Command | Paging | Max page size |
|---------|--------|---------------|
| `cloud-assets list` | `after` token | 1000 |
| `iom list` | `after` token | 1000 |
| `risks list` | offset | 1000 |
| `cloud-policies rules list` | offset | 500 |
| `cloud-compliance controls list` | offset | 500 |
| `cloud-registration aws list` | offset | 500 |
| `suppression list` | offset | 50 |
| `cloud-groups list` | offset | 100 |
| `iac list` | offset | 100 |
| `kubernetes clusters` | offset | 200 |
| `kubernetes containers` | offset | 200 |
| `kubernetes images` | offset | 100 |
| `kubernetes detections` | offset | 100 |
| `container-vulnerabilities list` | offset | 100 |

### Retries

The CLI retries a request that gets HTTP 429 (rate limited), a 5xx error, or a network error, up to 3 attempts in total. It waits about 1 second before the first retry and longer before each later one, up to 10 seconds. On a 429 it waits for the time the API gives in `X-RateLimit-RetryAfter`, also up to 10 seconds. Each request, with its retries, times out after 30 seconds. If the last attempt still fails, the command reports the error.

## Output Formats

Most list and get commands accept `-o` / `--output` (default `table`). An unknown
value is an error, before the command calls the API:

| Format | Description |
|--------|-------------|
| `table` | Aligned columns for terminals; long values are truncated (see `--max-col-width`, `--no-truncate`) |
| `json` | Full API objects as an indented JSON array |
| `jsonl` | One JSON object per line, for piping to `jq` |
| `toon` | Token-Oriented Object Notation, a compact encoding of the JSON output |
| `csv` | CSV with RFC 4180-style quoting and the same columns as `table` |

The `csv` format writes a header row followed by one row per item, with LF
line endings. Values that contain commas, double quotes, or line breaks are
quoted. Values are never truncated, so `--max-col-width` and `--no-truncate`
have no effect. `--columns` and `--no-headers` apply to CSV as they do to the
table; with `--output csv`, a `--columns` list that matches no column is an
error that lists the valid names. An empty result prints only the header row.

```bash
falcon iom list --output csv > iom.csv
falcon cloud-assets list --output csv --columns id,name,provider --no-headers
```

> **Caution:** CSV values are written exactly as returned by the API. A cell
> that begins with `=`, `+`, `-`, or `@` may be treated as a formula when the
> file is opened in a spreadsheet application. Treat CSV exported from tenant
> data as untrusted input, and import it as text when you open it in a
> spreadsheet.

> **Note:** CSV output is UTF-8 without a byte order mark. Excel on Windows
> may show non-ASCII characters incorrectly when the file is opened by
> double-click. Use **Data > From Text/CSV** and choose UTF-8 (65001) as the
> file origin instead.

## Write commands

Every command that changes tenant state follows the same rules: `create`,
`update` and `delete` in every command group, `cloud-groups`, `cloud-policies rules`
and `overrides`, `cloud-registration`, `cloud-compliance controls`, `image-assessment`,
`suppression`, `users` (including `roles grant|revoke`), `hosts contain|uncontain`,
`rtr run` and `alerts update`.

- **It asks for confirmation.** On a terminal the command shows what will change
  and asks `... [y/N]`. Anything but `y` or `yes` changes nothing and exits `2`.
- **`-y` / `--yes` skips the prompt.** Without it, the command refuses to run when
  it can't prompt: stdin or stdout is not a terminal, IDs come from stdin, or
  `FALCON_DISABLE_PROMPT=true`. It refuses before any request and exits `1`, so a
  script that forgot `--yes` changes nothing.
- **`--dry-run` shows the change and makes none.** It prints the values the
  request would send to stdout. Commands that look things up first (`hosts
  contain`, `users delete`, `users roles`, `rtr run`, `alerts update`) still do the
  lookups, so the dry run shows what the real run would act on. The API never sees
  the change, so a dry run can't catch a value the API would reject.

```bash
# See what a delete would do, then do it without a prompt
falcon cloud-groups delete --ids <id> --dry-run
falcon cloud-groups delete --ids <id> --yes
```

## Authentication

The CLI uses CrowdStrike API credentials (OAuth2 client ID and secret). Configure them interactively:

```bash
falcon auth config
```

Or pass them directly:

```bash
falcon auth config --client-id <YOUR_CLIENT_ID> --client-secret <YOUR_CLIENT_SECRET>
```

Credentials are stored in `~/.falcon/config.yaml`. The client secret can be kept in the OS keychain instead (see [Client secret in the OS keychain](#client-secret-in-the-os-keychain)), and every setting can come from a cloud vault (see [Settings from a cloud vault](#settings-from-a-cloud-vault)). You can also use environment variables:

```bash
export FALCON_CLIENT_ID=<YOUR_CLIENT_ID>
export FALCON_CLIENT_SECRET=<YOUR_CLIENT_SECRET>
```

### Config file

The `falcon` section holds the global settings. Profiles are optional, and each one holds only the settings that differ from the global ones:

```yaml
falcon:
  client_id: <CLIENT_ID>
  client_secret: <CLIENT_SECRET>
  cloud: autodiscover
  default_profile: prod-eu   # optional
prod-eu:                     # optional
  cloud: eu-1
```

The settings are `client_id`, `client_secret`, `credential_store`, `cid`, `member_cid`, `cloud`, `base_url` and `page_size`, plus the vault settings in [Settings from a cloud vault](#settings-from-a-cloud-vault).

The file can also be JSON, TOML or INI, chosen by its extension. Without `--config`, the CLI uses the first of `config.yaml`, `config.yml`, `config.json`, `config.toml`, `config.ini` and `config` (read as YAML) in `~/.falcon`. The same settings in INI:

```ini
[falcon]
client_id = <CLIENT_ID>
client_secret = <CLIENT_SECRET>
default_profile = prod-eu

[prod-eu]
cloud = eu-1
```

The profile comes from `--profile`, then `FALCON_PROFILE`, then `default_profile`. With none of them set, or with `--profile ""` or `--profile falcon`, only the global settings are used. A profile that isn't in the file is an error.

Each setting comes from the first of these that sets it: the flag (`--cloud`), the environment variable (`FALCON_CLOUD`), the selected profile, then the global settings.

> **Note:** a profile inherits every setting it doesn't set, including the credentials and `member_cid`. If the global settings set `member_cid`, every profile acts on that child tenant unless it sets its own, or `member_cid: ""` to use the parent.

`falcon auth config` saves the global settings. `falcon auth config <profile>` saves to that profile, where a setting left blank is removed so that the profile inherits it. Other sections and keys in the file are kept, and the file is written with mode 0600. An existing file keeps its format. With no config file yet, `auth config` creates `~/.falcon/config.yaml`, or another format with `--config-format json`, `toml` or `ini`. YAML files keep their comments; JSON, TOML and INI files are rewritten, so their comments are lost and their keys are sorted. Flags such as `--client-id` answer their prompt; environment variables are never saved.

### Client secret in the OS keychain

By default the client secret is saved in the config file. To keep it in the OS keychain instead (the macOS Keychain, the Windows Credential Manager, or the Linux Secret Service, such as GNOME Keyring or KWallet), choose `keychain` when `auth config` asks where to store the client secret, or pass `--credential-store keychain`:

```bash
falcon auth config --client-id <YOUR_CLIENT_ID> --client-secret <YOUR_CLIENT_SECRET> --credential-store keychain
```

The config file then no longer holds the secret. Instead, `credential_store: keychain` tells the CLI to read it from the keychain:

```yaml
falcon:
  client_id: <CLIENT_ID>
  credential_store: keychain
```

The secret is stored under the service `falcon-cli`, with the section name as the account: `falcon` for the global settings, or the profile name in lower case. When a command needs the secret and no `--client-secret`, `FALCON_CLIENT_SECRET` or `client_secret` sets one, it reads the keychain. If the entry is missing, the command fails with exit code `4`. A call to the keychain that hasn't answered within 60 seconds fails, so a keychain that waits for an unlock prompt can't hang the CLI. Commands that don't need credentials, such as `version` and `auth config`, never read it.

A profile inherits `client_secret` and `credential_store` from the global settings together: a profile that sets either one inherits neither. So a profile can keep its secret in the keychain while the global one is in the file, or the other way around. To make a profile use the global secret again, run `falcon auth config <profile>` and leave the secret blank; that also deletes the profile's keychain entry.

Without a terminal and without `--credential-store`, `auth config` keeps the store a section already uses. To move an existing secret, change the store without giving a secret: `falcon auth config --credential-store keychain` moves the global secret from the file to the keychain, and `--credential-store file` moves it back. If the keychain can't be used (for example, on a Linux host without a Secret Service), `auth config` fails and the file is not changed.

> **Note:** on macOS the CLI reaches the Keychain through `/usr/bin/security`, so the Keychain item trusts that tool, not `falcon`. Any program that runs as your user can read the secret without a prompt. The keychain keeps the secret out of the config file, its backups and screen shares, but it does not hide it from other programs you run.

### Settings from a cloud vault

The CLI can read its settings from AWS Secrets Manager, Azure Key Vault, GCP Secret Manager or OCI Vault, so that a CI job or cloud host keeps no Falcon credentials on disk. The vault can hold any of `client_id`, `client_secret`, `cid`, `member_cid`, `cloud`, `base_url` and `page_size`. The config file names the vault and sets `credential_store: vault`:

```yaml
falcon:
  credential_store: vault
  aws_secret_name: falcon-cli
  aws_secret_region: us-east-1
```

`falcon auth config --credential-store vault --aws-secret-name falcon-cli --aws-secret-region us-east-1` writes that section. At the prompt, `vault` asks for the provider and its settings. A vault flag needs `--credential-store vault`, unless the section already uses the vault store. `auth config` saves only the vault's name: it never writes to the vault, and it removes `client_secret` from the section (and deletes its keychain entry, if any). Switching to another provider removes the old provider's settings, and switching to `file` or `keychain` removes them all.

Each provider has its own settings, and exactly one provider's may be set:

| Provider | Settings | Credentials | How to name the settings |
|----------|----------|-------------|--------------------------|
| AWS Secrets Manager | `aws_secret_name` (name or ARN), `aws_secret_region` (optional; else `AWS_REGION` or the AWS profile's region) | The AWS SDK default chain: env vars, `~/.aws` profiles and SSO, or an instance or task role | One secret whose value is a JSON object, such as `{"client_id": "...", "client_secret": "..."}` |
| Azure Key Vault | `azure_vault_name` (name or `https://` URL), `azure_managed_identity_client_id` (optional) | `DefaultAzureCredential`: env vars, workload or managed identity, or the Azure CLI. With `azure_managed_identity_client_id`, that user-assigned managed identity | One secret per setting: `falcon-client-id`, `falcon-client-secret`, ... |
| GCP Secret Manager | `gcp_project_id` | Application Default Credentials: `GOOGLE_APPLICATION_CREDENTIALS`, `gcloud auth application-default login`, or the metadata server | One secret per setting: `falcon-client-id` or `falcon_client_id`, ... (the latest version is read) |
| OCI Vault | `oci_vault_name` (display name), `oci_compartment_id` | The `DEFAULT` profile of the OCI config file when it has a usable key, else the instance principal. The SDK reads `~/.oci/config`, or `OCI_CONFIG_FILE` only when `~/.oci/config` doesn't exist (`OCI_CLI_CONFIG_FILE` is the `oci` CLI's and is ignored) | One secret per setting: `falcon-client-id` or `falcon_client_id`, ... |

Names match in any case, with `-` or `_`, and with or without the `falcon` prefix in a JSON key, so `FALCON_CLIENT_ID`, `falcon-client-id` and (in AWS JSON) `client_id` are the same setting. Azure, GCP and OCI read only the secrets whose names start with `falcon-` or `falcon_` and name a setting, so other secrets in the same vault or project are neither read nor need access. Two names for the same setting are an error, as is a secret (or AWS JSON value) that is empty or only whitespace, so a blank secret can't override a good value in the config file. A JSON `null` leaves the setting unset. The identity needs, for example, `secretsmanager:GetSecretValue` (and `kms:Decrypt` for a customer-managed key) on AWS, the Key Vault Secrets User role on Azure, `secretmanager.secrets.list` and `secretmanager.versions.access` on GCP, and `read secret-family` and `inspect vaults` in the compartment on OCI.

The vault settings are also flags on every command (`--aws-secret-name`, `--aws-secret-region`, `--azure-vault-name`, `--azure-managed-identity-client-id`, `--gcp-project-id`, `--oci-vault-name`, `--oci-compartment-id`) and environment variables (`FALCON_AWS_SECRET_NAME`, ...). The vault is read only when `credential_store` is `vault`, which `FALCON_CREDENTIAL_STORE` can also set, so a CI job needs no config file:

```bash
export FALCON_CREDENTIAL_STORE=vault
export FALCON_GCP_PROJECT_ID=my-project
falcon hosts list
```

A vault setting without `credential_store: vault` is an error rather than ignored.

The vault is read once per command, before it runs, and only by commands that need credentials: `version`, `help` and `auth config` never read it. Each setting comes from the first of these that sets it: the flag, the environment variable, the vault, then the config file (the profile, then the global settings). So `FALCON_CLOUD=eu-1` overrides a `cloud` in the vault, and a vault that holds only `client_secret` uses the `client_id` in the file. A vault that holds none of the settings is an error, as is a vault that hasn't answered within 60 seconds, including the OCI instance principal lookup outside OCI. With `--verbose`, the CLI logs which settings it read from the vault (never their values). A failure to read the vault exits with code `1`; a vault that lacks `client_id` or `client_secret`, with nothing else to set them, exits with `4`.

A profile inherits the vault settings, `credential_store` and `client_secret` from the global settings together: a profile that sets any of them inherits none. So a profile can read a different vault, or keep its secret in the file, while the global settings use a vault.

## Errors and Exit Codes

A failing command prints one `Error: ...` message to stderr. A usage error also prints the command's usage after the message. The exit codes are:

| Code | Meaning |
|------|---------|
| `0` | Success, including a list with no results |
| `1` | The command failed: an API or network error, an unreadable config file, or a usage error such as an unknown flag or command, a missing or invalid argument, an invalid `--filter`, or a flag value out of range |
| `2` | Cancelled: Ctrl-C, or no at a confirmation prompt |
| `4` | Authentication failed: no credentials are configured, the OS keychain has no secret for a section with `credential_store: keychain`, or the API refused the client ID and secret |

When a command prints some of what you asked for but not all of it, it exits with `1` after printing what it has, and the error says what is missing:

- `--all` stopped at an API's 10,000-result limit. `--max-results` stops early on purpose and exits `0`.
- `alerts list --query` was asked for more than 10,000 results while more match. It fails before it prints anything.
- A `get` command was given IDs that match nothing (`hosts get`, `alerts get`, `rtr scripts get`, `rtr put-files get`).
- `alerts update` was given IDs that match no alert. It updates the alerts it found and reports the rest as `not found`.
- `rtr run` did not complete on every host, or `hosts contain` / `uncontain` did not change every host.

A list with no results is not an error and exits `0`.

Ctrl-C exits with `2` on Linux, macOS and Windows. It stops the request in progress; if the command has not stopped two seconds later, or you press Ctrl-C again, the CLI exits anyway. A Go panic also exits with `2`, after a stack trace.

## Examples

```bash
# Configure credentials interactively
falcon auth config

# Configure credentials directly
falcon auth config --client-id <ID> --client-secret <SECRET>

# List cloud assets
falcon cloud-assets list

# View cloud security risks
falcon risks list

# List Kubernetes clusters
falcon kubernetes clusters

# Check compliance frameworks
falcon cloud-compliance frameworks

# List online Windows hosts
falcon hosts list --filter "platform_name:'Windows'+status:'normal'"

# Describe a host as JSON
falcon hosts get <device-id> --output json

# Network contain a host (asks for confirmation)
falcon hosts contain <device-id>

# Create a user with a role, then look them up by email
falcon users create --email jdoe@example.com --first-name Jane --last-name Doe --role falcon_console_guest
falcon users get jdoe@example.com

# Delete a user from a script
falcon users delete jdoe@example.com --yes

# Run a read-only RTR command on one host
falcon rtr run --host <device-id> --command "ls C:\Windows\Temp"

# Run an RTR command on every host that matches a filter, without a prompt
falcon rtr run --filter "platform_name:'Windows'" --command "netstat" --yes --output json

# See every RTR session from the last day, with the commands that were run
falcon rtr audit list --filter "created_at:>'now-1d'" --all --with-commands --output json
```
