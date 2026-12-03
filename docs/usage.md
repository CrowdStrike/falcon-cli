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
| `doctor` | Check API client permissions for these commands |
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
      --limit int       Hosts per page, 1-10000 (default 100)
      --offset string   Page token from a previous call
```

Both subcommands also accept `--output table|json|jsonl|toon|csv`, the table
flags (`--columns`, `--no-headers`, `--no-truncate`, `--max-col-width`), and
`hosts list` accepts the client-side `--grep` and `--sort-by` flags. Table
columns are `device_id`, `hostname`, `platform`, `os_version`, `status`,
`last_seen`, `agent_version`, `local_ip`, `tags` (count) and `groups` (count).
JSON output contains the full device records.

**Paging.** `hosts list` pages with an opaque token, not a numeric offset. When
more results exist, the token for the next page is printed to **stderr**, so
stdout stays valid JSON. Pass it back with `--offset` and keep `--filter` and
`--sort` unchanged. Tokens expire after about two minutes.

```bash
falcon hosts list --filter "platform_name:'Linux'" --limit 500
# stderr: Fetched 500 of 1342 matching hosts. Next page token (expires after 2 minutes):
#           --offset <token>
falcon hosts list --filter "platform_name:'Linux'" --limit 500 --offset <token>
```

`hosts get` reports device IDs that were not found on stderr.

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

`users delete` asks for confirmation in an interactive terminal. In scripts, or when
`FALCON_DISABLE_PROMPT=true`, it refuses to run unless `--yes` (`-y`) is given.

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
- The container security endpoints (`kubernetes clusters`, `kubernetes containers`, `kubernetes images`, `kubernetes detections`, `container-vulnerabilities list`) cannot page past 10,000 results. If more results match, the CLI prints the first 10,000 and a warning on stderr. Narrow `--filter` to see the rest.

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

Most list and get commands accept `--output` (default `table`):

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
The `doctor` command does not support `csv`.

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

## Authentication

The CLI uses CrowdStrike API credentials (OAuth2 client ID and secret). Configure them interactively:

```bash
falcon auth config
```

Or pass them directly:

```bash
falcon auth config --client-id <YOUR_CLIENT_ID> --client-secret <YOUR_CLIENT_SECRET>
```

Credentials are stored in `~/.falcon/config.yaml`. You can also use environment variables:

```bash
export FALCON_CLIENT_ID=<YOUR_CLIENT_ID>
export FALCON_CLIENT_SECRET=<YOUR_CLIENT_SECRET>
```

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

# Check API client permissions
falcon doctor

# Create a user with a role, then look them up by email
falcon users create --email jdoe@example.com --first-name Jane --last-name Doe --role falcon_console_guest
falcon users get jdoe@example.com

# Delete a user from a script
falcon users delete jdoe@example.com --yes
```
