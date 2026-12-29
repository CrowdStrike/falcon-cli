<!-- BEGIN GENERATED: edit the command help in pkg/cmd, then run `make docs` -->
# falcon cloud-groups

List, create, update, and delete Falcon Cloud Security asset groups.

**Required API scopes**

- Cloud Groups V2: Read
- Cloud Groups V2: Write

**Examples**

```bash
# List all cloud groups
falcon cloud-groups list

# Create a cloud group
falcon cloud-groups create --name "Production" --description "Prod assets"

# Delete a cloud group
falcon cloud-groups delete --ids <id>
```

## Commands

| Command | Description |
|---------|-------------|
| [`falcon cloud-groups create`](#falcon-cloud-groups-create) | Create a cloud group |
| [`falcon cloud-groups delete`](#falcon-cloud-groups-delete) | Delete cloud groups |
| [`falcon cloud-groups get`](#falcon-cloud-groups-get) | Get cloud groups by ID |
| [`falcon cloud-groups list`](#falcon-cloud-groups-list) | List cloud groups |
| [`falcon cloud-groups update`](#falcon-cloud-groups-update) | Update a cloud group |
| [`falcon cloud-groups values`](#falcon-cloud-groups-values) | List valid values for a filterable field |

All commands also take the [global flags](README.md#global-flags).

## falcon cloud-groups create

Create a new Falcon Cloud Security asset group.

```
falcon cloud-groups create [flags]
```

> [!IMPORTANT]
> This command changes tenant state. It asks for confirmation first; `--yes` skips the prompt and `--dry-run` shows the change without making it. See [Write commands](../guides/write-commands.md).

**Required API scopes**

- Cloud Groups V2: Write

**Examples**

```bash
# Create a cloud group
falcon cloud-groups create --name "Production" --description "Production assets"
```

**Flags**

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--business-unit` | string |  | Business unit label |
| `--description` | string |  | Group description |
| `--dry-run` | bool |  | Print what would change and change nothing |
| `--environment` | string |  | Environment: dev, test, stage or prod |
| `--name` | string |  | Group name (required) |
| `-y, --yes` | bool |  | Skip the confirmation prompt |

## falcon cloud-groups delete

Delete one or more Falcon Cloud Security asset groups by ID.

Give the IDs as arguments, or give "-" to read them from stdin, one per line; IDs from stdin need --yes.

```
falcon cloud-groups delete <id>... | - [flags]
```

> [!IMPORTANT]
> This command changes tenant state. It asks for confirmation first; `--yes` skips the prompt and `--dry-run` shows the change without making it. See [Write commands](../guides/write-commands.md).

**Required API scopes**

- Cloud Groups V2: Write

**Examples**

```bash
# Delete a cloud group
falcon cloud-groups delete <id>

# See what a delete would do, then do it without a prompt
falcon cloud-groups delete <id> <id> --dry-run
falcon cloud-groups delete <id> <id> --yes
```

**Flags**

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--dry-run` | bool |  | Print what would change and change nothing |
| `-y, --yes` | bool |  | Skip the confirmation prompt |

## falcon cloud-groups get

Get one or more Falcon Cloud Security asset groups by ID.

Give the IDs as arguments, or give "-" to read them from stdin, one per line. When some IDs match no cloud group, the command prints the cloud groups it found and exits 1.

```
falcon cloud-groups get <id>... | - [flags]
```

**Required API scopes**

- Cloud Groups V2: Read

**Examples**

```bash
# Get a cloud group
falcon cloud-groups get <id>

# Get every production group, as JSON
falcon cloud-groups list --filter "environment:'production'" --columns id --no-headers |
falcon cloud-groups get - --output json
```

**Flags**

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--columns` | string |  | Columns to show, comma separated: name, description, environment, business_unit, id |
| `--max-col-width` | int | `50` | Maximum column width before truncation (0 = unlimited; ignored for csv) |
| `--no-headers` | bool |  | Suppress header row (table and csv) |
| `--no-truncate` | bool |  | Disable column value truncation (csv never truncates) |
| `-o, --output` | string | `table` | Output format: table, json, jsonl, toon or csv |

## falcon cloud-groups list

List Falcon Cloud Security asset groups.

--limit is the number of groups to return (30 by default; set page_size in the config to change it), and --all returns every match. The CLI fetches the pages itself. When more groups match and stdout is a terminal or AI_AGENT is set, a note on stderr says how many.

```
falcon cloud-groups list [flags]
```

**Required API scopes**

- Cloud Groups V2: Read

**Examples**

```bash
# The first cloud groups (30 by default; set page_size in the config to change it)
falcon cloud-groups list

# Filter by environment (use 'falcon cloud-groups values --field environment' to discover values)
falcon cloud-groups list --filter "environment:'production'"

# Combine filters
falcon cloud-groups list --filter "environment:'production'+business_unit:'payments'"

# Output as JSON
falcon cloud-groups list --output json

# Every group
falcon cloud-groups list --all
```

**Flags**

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--all` | bool |  | Return every result (narrow with a filter first: this can be many pages) |
| `--columns` | string |  | Columns to show, comma separated: name, description, environment, business_unit, id |
| `--filter` | string |  | FQL filter expression (e.g. "severity:'HIGH'") |
| `--grep` | string |  | Case-insensitive substring match across all columns |
| `--limit` | int64 |  | Number of results to return (default: page_size in the config, FALCON_PAGE_SIZE, or 30) |
| `--max-col-width` | int | `50` | Maximum column width before truncation (0 = unlimited; ignored for csv) |
| `--no-headers` | bool |  | Suppress header row (table and csv) |
| `--no-truncate` | bool |  | Disable column value truncation (csv never truncates) |
| `-o, --output` | string | `table` | Output format: table, json, jsonl, toon or csv |
| `--sort-by` | string |  | Sort by column name (prefix with - for descending, e.g. -name) |

## falcon cloud-groups update

Update an existing Falcon Cloud Security asset group. Only the flags you set are changed. Give a flag an empty value, such as --description "", to clear the field.

```
falcon cloud-groups update <id> [flags]
```

> [!IMPORTANT]
> This command changes tenant state. It asks for confirmation first; `--yes` skips the prompt and `--dry-run` shows the change without making it. See [Write commands](../guides/write-commands.md).

**Required API scopes**

- Cloud Groups V2: Write

**Examples**

```bash
# Update a cloud group name
falcon cloud-groups update <id> --name "New Name"
```

**Flags**

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--business-unit` | string |  | New business unit |
| `--description` | string |  | New description |
| `--dry-run` | bool |  | Print what would change and change nothing |
| `--environment` | string |  | New environment: "", dev, test, stage or prod |
| `--name` | string |  | New name |
| `-y, --yes` | bool |  | Skip the confirmation prompt |

## falcon cloud-groups values

Fetch all cloud groups and return the distinct non-empty values for a field. Use this to discover valid FQL filter values — the CLI equivalent of a UI dropdown.

Supported fields: environment, business_unit, business_impact, owner

```
falcon cloud-groups values [flags]
```

**Required API scopes**

- Cloud Groups V2: Read

**Examples**

```bash
# See what environments exist (use in --filter)
falcon cloud-groups values --field environment

# See what business units exist
falcon cloud-groups values --field business_unit

# Then filter by one of those values
falcon cloud-groups list --filter "environment:'production'"
```

**Flags**

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--field` | string |  | Field to list values for (environment, business_unit, business_impact, owner) (required) |

<!-- END GENERATED -->
