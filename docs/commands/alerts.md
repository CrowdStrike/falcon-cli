<!-- BEGIN GENERATED: edit the command help in pkg/cmd, then run `make docs` -->
# falcon alerts

Work with alerts from the unified Alerts API.

One API holds the alerts of every Falcon product. Use --product to select them. Cloud misconfigurations (CSPM IOMs) are not alerts; see 'falcon iom list'.

Products (--product accepts other values too):

```text
epp                      Endpoint detections (Falcon Prevent and Insight)
ngsiem                   Next-Gen SIEM correlation rule detections
cwpp                     Cloud workload: image scans, Kubernetes IOMs, drift
idp                      Identity Protection
fcs                      Falcon Cloud Security cloud IOAs
mobile                   Falcon for Mobile
data-protection          Falcon Data Protection
recon-typosquatting      Counter Adversary recon: typosquatting domains
recon-general-mentions   Counter Adversary recon: mentions on monitored sources
recon-exposed-data       Counter Adversary recon: exposed data and credentials
aidr                     Falcon AIDR (AI detection and response)
thirdparty               Third-party detections ingested into Falcon
automated-lead           Automated leads from Charlotte AI
automated-lead-context   Context alerts that support automated leads
quickscanpro             QuickScan Pro file scans
xdr                      Insight XDR detections
overwatch                Falcon OverWatch threat hunting
cdp                      Cloud data protection
saas-security            Falcon Shield SaaS security
```

To see which products have alerts in your tenant:

```text
falcon alerts aggregate --group-by product
```

Aliases: `detections`

**Required API scopes**

- Alerts: Read
- Alerts: Write

## Commands

| Command | Description |
|---------|-------------|
| [`falcon alerts aggregate`](#falcon-alerts-aggregate) | Count alerts, grouped by a field |
| [`falcon alerts get`](#falcon-alerts-get) | Get alerts by composite ID |
| [`falcon alerts list`](#falcon-alerts-list) | List alerts |
| [`falcon alerts update`](#falcon-alerts-update) | Change the status, assignee, tags or comments of alerts |

All commands also take the [global flags](README.md#global-flags).

## falcon alerts aggregate

Count the alerts that match a filter, grouped by the values of one field. The API does the counting, so this is fast on any number of alerts, unlike 'list --all'.

With --interval, the field must be a timestamp and the counts are grouped by time period.

```
falcon alerts aggregate [flags]
```

**Required API scopes**

- Alerts: Read

**Examples**

```bash
# How many alerts each product has
falcon alerts aggregate --group-by product

# The products alone, with no header
falcon alerts aggregate --group-by product --columns value --no-headers

# New endpoint detections by severity
falcon alerts aggregate --group-by severity_name --product epp --status new

# Identity alerts per day for the last two weeks
falcon alerts aggregate --group-by created_timestamp --interval day --product idp --since 2w
```

**Flags**

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--columns` | string |  | Columns to show, comma separated: value, count |
| `--filter` | string |  | FQL filter expression (e.g. "severity:'HIGH'") |
| `--group-by` | string |  | Alert field to group by, e.g. product, status, severity_name, platform, tactic (required) |
| `--include-hidden` | bool |  | Include alerts hidden from the Falcon console |
| `--interval` | string |  | Group a timestamp field by period: hour, day, week or month |
| `--max-col-width` | int | `50` | Maximum column width before truncation (0 = unlimited; ignored for csv) |
| `--no-headers` | bool |  | Suppress header row (table and csv) |
| `--no-truncate` | bool |  | Disable column value truncation (csv never truncates) |
| `-o, --output` | string | `table` | Output format: table, json, jsonl, toon or csv |
| `--product` | stringSlice |  | Only alerts from these products (repeat or comma-separate); see 'falcon alerts --help' for the values |
| `--severity` | stringSlice |  | Only alerts with these severities: critical, high, medium, low, informational |
| `--since` | string |  | Only alerts created in this past period, e.g. 30m, 24h, 7d, 2w |
| `--size` | int32 | `20` | Maximum number of groups (ignored with --interval) |
| `--status` | stringSlice |  | Only alerts with these statuses: new, in_progress, reopened, closed |

## falcon alerts get

Get one or more alerts by composite ID. Give the IDs as arguments, or give "-" to read them from stdin, one per line.

```
falcon alerts get <composite-id>... | - [flags]
```

**Required API scopes**

- Alerts: Read

**Examples**

```bash
# One alert, with every field
falcon alerts get <composite-id> --output json
```

**Flags**

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--columns` | string |  | Columns to show, comma separated: created, product, severity, status, name, assigned, composite_id |
| `--include-hidden` | bool | `true` | Include alerts hidden from the Falcon console |
| `--max-col-width` | int | `50` | Maximum column width before truncation (0 = unlimited; ignored for csv) |
| `--no-headers` | bool |  | Suppress header row (table and csv) |
| `--no-truncate` | bool |  | Disable column value truncation (csv never truncates) |
| `-o, --output` | string | `table` | Output format: table, json, jsonl, toon or csv |

## falcon alerts list

List alerts that match a filter, newest first.

The shortcut flags (--product, --status, --severity, --since) build FQL and are joined to --filter with AND. Alerts hidden from the Falcon console are left out unless you set --include-hidden.

--limit is the number of alerts to return (30 by default; set page_size in the config to change it), and --all returns every match. The CLI fetches the pages itself and stops as soon as it has enough, so there is no page token to pass between calls. When more alerts match and stdout is a terminal or AI_AGENT is set, a note on stderr says how many.

A walk of more than 10,000 alerts prints a warning on stderr and goes on; press Ctrl-C to stop it.

--query is free-text search: it finds the words in any field of the alert, such as the triage explanation, parent and grandparent command lines, comments and IOC descriptions, in any case. --filter matches only the fields you name, and its * wildcards are case-sensitive, so --query finds more for a tool name, hash or user you don't know the field of. Free-text search can read only the first 10,000 matches: when more match than that, --all and a --limit above 10,000 fail before they fetch anything. Add --since, --product or --filter to narrow the search.

Columns (for --columns and --sort-by):

```text
Always: created, severity, status, name, assigned, composite_id
Without one --product: product
--product epp: host, user, file, tactic
--product ngsiem: tactic, technique
--product cwpp: cluster, namespace, resource, detection_type
--product idp: source_account, users, tactic
--product fcs: cloud, cloud_account, region, event
--product mobile: hosts, users, model, os_version
--product data-protection: users, rule
--product recon-typosquatting: domain, registrar, rule
--product recon-general-mentions: rule, source
--product recon-exposed-data: rule, source
--product aidr: hosts, app, users
--product automated-lead-context: hosts, users
--product quickscanpro: hosts, verdict
--product xdr: tactic, technique
--product overwatch: hosts
--product saas-security: users
```

```
falcon alerts list [flags]
```

**Required API scopes**

- Alerts: Read

**Examples**

```bash
# The newest alerts (30 by default; set page_size in the config to change it)
falcon alerts list

# New critical and high endpoint detections from the last day
falcon alerts list --product epp --status new --severity critical,high --since 24h

# Any FQL, joined with the shortcut flags
falcon alerts list --product idp --filter "assigned_to_name:!*"

# Free-text search in every field of the alert, any case
falcon alerts list --query mimikatz --since 7d

# Every endpoint alert from the last day that mentions powershell
falcon alerts list --query powershell --product epp --since 24h --all

# The newest 500 alerts, as JSON lines
falcon alerts list --product ngsiem --since 24h --limit 500 --output jsonl

# Every matching alert
falcon alerts list --status new --since 24h --all --output jsonl
```

**Flags**

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--all` | bool |  | Return every result (narrow with a filter first: this can be many pages) |
| `--columns` | string |  | Columns to show, comma separated; see Columns in the command help |
| `--filter` | string |  | FQL filter expression (e.g. "severity:'HIGH'") |
| `--grep` | string |  | Case-insensitive substring match across all columns |
| `--include-hidden` | bool |  | Include alerts hidden from the Falcon console |
| `--limit` | int64 |  | Number of results to return (default: page_size in the config, FALCON_PAGE_SIZE, or 30) |
| `--max-col-width` | int | `50` | Maximum column width before truncation (0 = unlimited; ignored for csv) |
| `--no-headers` | bool |  | Suppress header row (table and csv) |
| `--no-truncate` | bool |  | Disable column value truncation (csv never truncates) |
| `-o, --output` | string | `table` | Output format: table, json, jsonl, toon or csv |
| `--product` | stringSlice |  | Only alerts from these products (repeat or comma-separate); see 'falcon alerts --help' for the values |
| `--query` | string |  | Free-text search in every field of the alert, any case (reads at most the first 10,000 matches) |
| `--severity` | stringSlice |  | Only alerts with these severities: critical, high, medium, low, informational |
| `--since` | string |  | Only alerts created in this past period, e.g. 30m, 24h, 7d, 2w |
| `--sort` | string |  | Sort expression (e.g. "severity\|desc") |
| `--sort-by` | string |  | Sort by column name (prefix with - for descending, e.g. -created) |
| `--status` | stringSlice |  | Only alerts with these statuses: new, in_progress, reopened, closed |

## falcon alerts update

Change one or more alerts. Give the IDs as arguments, or give "-" to read them from stdin, one per line.

The command looks every alert up first and leaves out IDs that match no alert. It then shows the change and asks for confirmation. Pass --yes to skip the prompt; without it the command refuses to run when it cannot prompt (no terminal, IDs on stdin, or FALCON_DISABLE_PROMPT=true).

--dry-run looks the alerts up and prints them, with the changes on stderr, and changes nothing. The API does not see the changes, so a dry run cannot catch a value the API would reject, such as an unknown user for --assign.

All the changes are sent together in one request for each 1,000 alerts. The table shows the result for each alert. If any alert is not updated, the command exits non-zero.

```
falcon alerts update <composite-id>... | - [flags]
```

> [!IMPORTANT]
> This command changes tenant state. It asks for confirmation first; `--yes` skips the prompt and `--dry-run` shows the change without making it. See [Write commands](../guides/write-commands.md).

**Required API scopes**

- Alerts: Read
- Alerts: Write

**Examples**

```bash
# Close an alert with a comment
falcon alerts update <composite-id> --status closed --comment "False positive: lab host"

# Check a change before you make it
falcon alerts update <composite-id> --add-tag triage --dry-run
```

**Flags**

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--add-tag` | stringSlice |  | Add tags (repeat or comma-separate) |
| `--assign` | string |  | Assign to this user ID (email address) |
| `--columns` | string |  | Columns to show, comma separated: name, status, result, error, composite_id |
| `--comment` | string |  | Add a comment (at most 1024 characters) |
| `--dry-run` | bool |  | Print what would change and change nothing |
| `--max-col-width` | int | `50` | Maximum column width before truncation (0 = unlimited; ignored for csv) |
| `--no-headers` | bool |  | Suppress header row (table and csv) |
| `--no-truncate` | bool |  | Disable column value truncation (csv never truncates) |
| `-o, --output` | string | `table` | Output format: table, json, jsonl, toon or csv |
| `--remove-tag` | stringSlice |  | Remove tags (repeat or comma-separate) |
| `--remove-tag-prefix` | string |  | Remove every tag that starts with this prefix |
| `--show-in-ui` | bool | `true` | Show (true) or hide (false) the alerts in the Falcon console |
| `--status` | string |  | New status: new, in_progress, reopened or closed |
| `--unassign` | bool |  | Remove the assignee |
| `-y, --yes` | bool |  | Skip the confirmation prompt |

<!-- END GENERATED -->

## Notes

### Free-text search

`alerts list --query` is free-text search. It finds the words in any field of the alert, in any case, including the
triage explanation, parent and grandparent command lines, comments and IOC descriptions. `--filter` matches only the
fields you name, and its `*` wildcards are case-sensitive (`name:*'*mimikatz*'` does not match `Mimikatz`), so use
`--query` for a tool name, hash or user when you don't know the field. Use `--filter` and the shortcut flags for exact
field matches and for result sets larger than 10,000. To narrow a broad search, add `--since`, `--product` or
`--filter`:

```bash
falcon alerts list --query mimikatz --since 7d
falcon alerts list --query powershell --product epp --since 24h --all
```

`--query` can't page past 10,000 results; see [Commands that page for you](../guides/pagination.md#commands-that-page-for-you).
