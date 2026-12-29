<!-- BEGIN GENERATED: edit the command help in pkg/cmd, then run `make docs` -->
# falcon hosts

Query, describe and network contain hosts (devices) running the Falcon sensor.

**Required API scopes**

- Hosts: Read
- Hosts: Write

**Examples**

```bash
# List hosts
falcon hosts list

# List Windows hosts that are online
falcon hosts list --filter "platform_name:'Windows'+status:'normal'"

# Describe specific hosts
falcon hosts get <device-id> <device-id>

# Network contain a host, then lift containment
falcon hosts contain <device-id>
falcon hosts uncontain <device-id>
```

## Commands

| Command | Description |
|---------|-------------|
| [`falcon hosts contain`](#falcon-hosts-contain) | Network contain hosts |
| [`falcon hosts get`](#falcon-hosts-get) | Get hosts by device ID |
| [`falcon hosts list`](#falcon-hosts-list) | List hosts |
| [`falcon hosts uncontain`](#falcon-hosts-uncontain) | Lift network containment from hosts |

All commands also take the [global flags](README.md#global-flags).

## falcon hosts contain

Network contain one or more hosts, selected by device ID or by an FQL filter. Give the device IDs as arguments, or give "-" to read them from stdin, one per line; IDs from stdin need --yes.

A contained host can only talk to the CrowdStrike cloud and the IPs allowed by its containment policy. Because this cuts hosts off the network, the command shows how many hosts match and asks for confirmation. Pass --yes to skip the prompt; without it the command refuses to run when it cannot prompt (no terminal, or FALCON_DISABLE_PROMPT=true). Use --dry-run to list the hosts without changing anything.

Requests are sent in batches of 100 hosts. The API accepts the request and the sensor applies it when it next checks in; the host status moves to "containment_pending" and then "contained". If any host is not accepted, the command exits non-zero and reports how many succeeded.

```
falcon hosts contain [<device-id>... | -] [flags]
```

> [!IMPORTANT]
> This command changes tenant state. It asks for confirmation first; `--yes` skips the prompt and `--dry-run` shows the change without making it. See [Write commands](../guides/write-commands.md).

**Required API scopes**

- Hosts: Read
- Hosts: Write

**Examples**

```bash
# Contain a host, with a confirmation prompt
falcon hosts contain 4f1a7c2e9b3d4e5f8a6b0c1d2e3f4a5b

# Preview which hosts a filter would contain
falcon hosts contain --filter "platform_name:'Windows'+tags:'FalconGroupingTags/finance'" --dry-run

# Contain every matching host without prompting (for scripts)
falcon hosts contain --filter "tags:'FalconGroupingTags/compromised'" --yes

# Contain the hosts in a file of device IDs, one per line
falcon hosts contain - --yes < device-ids.txt
```

**Flags**

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--columns` | string |  | Columns to show, comma separated: hostname, status, result, error, device_id |
| `--dry-run` | bool |  | Print what would change and change nothing |
| `--filter` | string |  | FQL filter expression (e.g. "severity:'HIGH'") |
| `--max-col-width` | int | `50` | Maximum column width before truncation (0 = unlimited; ignored for csv) |
| `--no-headers` | bool |  | Suppress header row (table and csv) |
| `--no-truncate` | bool |  | Disable column value truncation (csv never truncates) |
| `-o, --output` | string | `table` | Output format: table, json, jsonl, toon or csv |
| `-y, --yes` | bool |  | Skip the confirmation prompt |

## falcon hosts get

Get details for one or more hosts by device ID. Give the IDs as arguments, or give "-" to read them from stdin, one per line.

The command prints the hosts it found. If any device ID matched no host, it then fails and names those IDs.

```
falcon hosts get <device-id>... | - [flags]
```

**Required API scopes**

- Hosts: Read

**Examples**

```bash
# Get a host
falcon hosts get 4f1a7c2e9b3d4e5f8a6b0c1d2e3f4a5b

# Get several hosts, as full records in JSON
falcon hosts get <device-id> <device-id> --output json

# Get every Linux host from a list
falcon hosts list --filter "platform_name:'Linux'" --columns device_id --no-headers |
falcon hosts get - --output json
```

**Flags**

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--columns` | string |  | Columns to show, comma separated: hostname, platform, os_version, status, last_seen, agent_version, local_ip, tags, groups, device_id |
| `--max-col-width` | int | `50` | Maximum column width before truncation (0 = unlimited; ignored for csv) |
| `--no-headers` | bool |  | Suppress header row (table and csv) |
| `--no-truncate` | bool |  | Disable column value truncation (csv never truncates) |
| `-o, --output` | string | `table` | Output format: table, json, jsonl, toon or csv |

## falcon hosts list

List hosts (devices) running the Falcon sensor.

--limit is the number of hosts to return (30 by default; set page_size in the config to change it), and --all returns every match. The CLI fetches the pages itself and stops as soon as it has enough, so there is no page token to pass between calls. When more hosts match and stdout is a terminal or AI_AGENT is set, a note on stderr says how many.

A walk of more than 10,000 hosts prints a warning on stderr and goes on; press Ctrl-C to stop it.

```
falcon hosts list [flags]
```

**Required API scopes**

- Hosts: Read

**Examples**

```bash
# List hosts
falcon hosts list

# The 10 Linux hosts seen most recently
falcon hosts list --filter "platform_name:'Linux'" --sort "last_seen.desc" --limit 10

# Every host, as full device records in JSON lines
falcon hosts list --all --output jsonl
```

**Flags**

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--all` | bool |  | Return every result (narrow with a filter first: this can be many pages) |
| `--columns` | string |  | Columns to show, comma separated: hostname, platform, os_version, status, last_seen, agent_version, local_ip, tags, groups, device_id |
| `--filter` | string |  | FQL filter expression (e.g. "severity:'HIGH'") |
| `--grep` | string |  | Case-insensitive substring match across all columns |
| `--limit` | int64 |  | Number of results to return (default: page_size in the config, FALCON_PAGE_SIZE, or 30) |
| `--max-col-width` | int | `50` | Maximum column width before truncation (0 = unlimited; ignored for csv) |
| `--no-headers` | bool |  | Suppress header row (table and csv) |
| `--no-truncate` | bool |  | Disable column value truncation (csv never truncates) |
| `-o, --output` | string | `table` | Output format: table, json, jsonl, toon or csv |
| `--sort` | string |  | Sort expression (e.g. "hostname.asc" or "last_seen.desc") |
| `--sort-by` | string |  | Sort by column name (prefix with - for descending, e.g. -hostname) |

## falcon hosts uncontain

Lift network containment from one or more hosts, selected by device ID or by an FQL filter. Give the device IDs as arguments, or give "-" to read them from stdin, one per line; IDs from stdin need --yes.

The command shows how many hosts match and asks for confirmation. Pass --yes to skip the prompt; without it the command refuses to run when it cannot prompt. Use --dry-run to list the hosts without changing anything.

Requests are sent in batches of 100 hosts. If any host is not accepted, the command exits non-zero and reports how many succeeded.

```
falcon hosts uncontain [<device-id>... | -] [flags]
```

> [!IMPORTANT]
> This command changes tenant state. It asks for confirmation first; `--yes` skips the prompt and `--dry-run` shows the change without making it. See [Write commands](../guides/write-commands.md).

**Required API scopes**

- Hosts: Read
- Hosts: Write

**Examples**

```bash
# Lift containment from a host
falcon hosts uncontain 4f1a7c2e9b3d4e5f8a6b0c1d2e3f4a5b

# Lift containment from every contained host with a tag
falcon hosts uncontain --filter "status:'contained'+tags:'FalconGroupingTags/incident-42'" --yes
```

**Flags**

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--columns` | string |  | Columns to show, comma separated: hostname, status, result, error, device_id |
| `--dry-run` | bool |  | Print what would change and change nothing |
| `--filter` | string |  | FQL filter expression (e.g. "severity:'HIGH'") |
| `--max-col-width` | int | `50` | Maximum column width before truncation (0 = unlimited; ignored for csv) |
| `--no-headers` | bool |  | Suppress header row (table and csv) |
| `--no-truncate` | bool |  | Disable column value truncation (csv never truncates) |
| `-o, --output` | string | `table` | Output format: table, json, jsonl, toon or csv |
| `-y, --yes` | bool |  | Skip the confirmation prompt |

<!-- END GENERATED -->

## Notes

### Paging

`hosts list` pages for you: `--limit` is the number of hosts to return and `--all` returns every one. See
[Commands that page for you](../guides/pagination.md#commands-that-page-for-you).

### Table columns

`hosts list` and `hosts get` show `device_id`, `hostname`, `platform`, `os_version`, `status`, `last_seen`,
`agent_version`, `local_ip`, `tags` (count) and `groups` (count). JSON output contains the full device records.

### Containment results

`hosts contain` and `hosts uncontain` select hosts with device IDs **or** `--filter`, not both. A filter is resolved
with the same query as `hosts list`, paging through every match. Before changing anything, the command prints the
number of matched hosts and the first five hostnames to stderr, then asks `Contain N hosts? [y/N]`.

The output has one row per host:

| Column | Meaning |
|--------|---------|
| `device_id`, `hostname` | The host |
| `status` | The host's containment status before the action |
| `result` | `accepted`, `failed`, `skipped` (no host record for the device ID), or `dry run` |
| `error` | Why the host was not accepted |

If any host is not accepted, the command exits non-zero with a summary such as
`contain: 3 of 4 hosts accepted, 1 not changed`. An accepted request takes effect when the sensor next checks in; the
host status moves to `containment_pending` and then `contained`.
