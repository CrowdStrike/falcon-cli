<!-- BEGIN GENERATED: edit the command help in pkg/cmd, then run `make docs` -->
# falcon suppression

List, create, and delete Falcon Cloud Security suppression rules.

**Required API scopes**

- Cloud Security Policies: Read
- Cloud Security Policies: Write

**Examples**

```bash
# List suppression rules
falcon suppression list

# Create a suppression rule
falcon suppression create --name "Ignore dev buckets" --reason accepted_risk

# Delete suppression rules
falcon suppression delete --ids 1a2b3c4d
```

## Commands

| Command | Description |
|---------|-------------|
| [`falcon suppression create`](#falcon-suppression-create) | Create a suppression rule |
| [`falcon suppression delete`](#falcon-suppression-delete) | Delete suppression rules |
| [`falcon suppression get`](#falcon-suppression-get) | Get suppression rules by ID |
| [`falcon suppression list`](#falcon-suppression-list) | List cloud security suppression rules |
| [`falcon suppression update`](#falcon-suppression-update) | Update a suppression rule |

All commands also take the [global flags](README.md#global-flags).

## falcon suppression create

Create a new CSPM suppression rule.

```
falcon suppression create [flags]
```

> [!IMPORTANT]
> This command changes tenant state. It asks for confirmation first; `--yes` skips the prompt and `--dry-run` shows the change without making it. See [Write commands](../guides/write-commands.md).

**Required API scopes**

- Cloud Security Policies: Write

**Examples**

```bash
# Create a suppression rule
falcon suppression create --name "My Rule" --description "Suppress false positives"
```

**Flags**

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--description` | string |  | Description of the suppression rule |
| `--domain` | string | `cspm` | Domain (default: cspm) |
| `--dry-run` | bool |  | Print what would change and change nothing |
| `--name` | string |  | Name of the suppression rule |
| `--reason` | string | `false_positive` | Suppression reason: false_positive, accepted_risk |
| `--rule-selection-type` | string | `rule_selection_filter` | Rule selection type |
| `--scope-type` | string | `all_assets` | Scope type (default: all_assets) |
| `--subdomain` | string | `IOM` | Subdomain (default: IOM) |
| `-y, --yes` | bool |  | Skip the confirmation prompt |

## falcon suppression delete

Delete one or more CSPM suppression rules by ID.

```
falcon suppression delete [flags]
```

> [!IMPORTANT]
> This command changes tenant state. It asks for confirmation first; `--yes` skips the prompt and `--dry-run` shows the change without making it. See [Write commands](../guides/write-commands.md).

**Required API scopes**

- Cloud Security Policies: Write

**Examples**

```bash
# Delete a suppression rule
falcon suppression delete --ids <id>
```

**Flags**

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--dry-run` | bool |  | Print what would change and change nothing |
| `--ids` | stringSlice |  | One or more resource IDs (repeat flag or comma-separated) |
| `-y, --yes` | bool |  | Skip the confirmation prompt |

## falcon suppression get

Get one or more suppression rules by their IDs.

```
falcon suppression get [flags]
```

**Required API scopes**

- Cloud Security Policies: Read

**Examples**

```bash
# Get a specific suppression rule
falcon suppression get --ids <id>
```

**Flags**

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--ids` | stringSlice |  | One or more resource IDs (repeat flag or comma-separated) |
| `-o, --output` | string | `table` | Output format: table, json, jsonl, toon or csv |

## falcon suppression list

List Falcon Cloud Security suppression rules.

```text
      Rule IDs are queried first, then resolved to full rule details.
```

--limit is the number of rules to return (30 by default; set page_size in the config to change it), and --all returns every match. The CLI fetches the pages itself. When more rules match and stdout is a terminal or AI_AGENT is set, a note on stderr says how many.

```
falcon suppression list [flags]
```

**Required API scopes**

- Cloud Security Policies: Read

**Examples**

```bash
# The first suppression rules (30 by default; set page_size in the config to change it)
falcon suppression list

# The 10 most recently created suppression rules
falcon suppression list --limit 10 --sort created_at.desc

# Filter suppression rules with FQL
falcon suppression list --filter "name:*'*dev*'"

# Every suppression rule
falcon suppression list --all
```

**Flags**

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--all` | bool |  | Return every result (narrow with a filter first: this can be many pages) |
| `--columns` | string |  | Columns to show, comma separated: id, name, description, status, created |
| `--filter` | string |  | FQL filter expression (e.g. "severity:'HIGH'") |
| `--grep` | string |  | Case-insensitive substring match across all columns |
| `--limit` | int64 |  | Number of results to return (default: page_size in the config, FALCON_PAGE_SIZE, or 30) |
| `--max-col-width` | int | `50` | Maximum column width before truncation (0 = unlimited; ignored for csv) |
| `--no-headers` | bool |  | Suppress header row (table and csv) |
| `--no-truncate` | bool |  | Disable column value truncation (csv never truncates) |
| `-o, --output` | string | `table` | Output format: table, json, jsonl, toon or csv |
| `--sort` | string |  | Sort expression (e.g. "severity\|desc") |
| `--sort-by` | string |  | Sort by column name (prefix with - for descending, e.g. -name) |

## falcon suppression update

Update an existing suppression rule.

```
falcon suppression update [flags]
```

> [!IMPORTANT]
> This command changes tenant state. It asks for confirmation first; `--yes` skips the prompt and `--dry-run` shows the change without making it. See [Write commands](../guides/write-commands.md).

**Required API scopes**

- Cloud Security Policies: Write

**Examples**

```bash
# Update a suppression rule's description
falcon suppression update --id <id> --description "Updated reason"

# Set an expiration date
falcon suppression update --id <id> --expiration-date 2025-12-31
```

**Flags**

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--description` | string |  | New description |
| `--dry-run` | bool |  | Print what would change and change nothing |
| `--expiration-date` | string |  | Expiration date (YYYY-MM-DD) |
| `--id` | string |  | Suppression rule ID (required) |
| `--name` | string |  | New name |
| `--reason` | string |  | Suppression reason |
| `-y, --yes` | bool |  | Skip the confirmation prompt |

<!-- END GENERATED -->
