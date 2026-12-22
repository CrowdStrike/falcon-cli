<!-- BEGIN GENERATED: edit the command help in pkg/cmd, then run `make docs` -->
# falcon cloud-compliance

Inspect cloud compliance posture across frameworks and individual rules.

**Required API scopes**

- Cloud Security API Assets: Read
- Cloud Security Policies: Read
- Cloud Security Policies: Write

**Examples**

```bash
# Show posture summaries for all compliance frameworks
falcon cloud-compliance frameworks

# Show posture summaries for individual compliance rules
falcon cloud-compliance rules
```

## Commands

| Command | Description |
|---------|-------------|
| [`falcon cloud-compliance controls`](#falcon-cloud-compliance-controls) | Manage compliance controls |
| [`falcon cloud-compliance controls create`](#falcon-cloud-compliance-controls-create) | Create a compliance control |
| [`falcon cloud-compliance controls delete`](#falcon-cloud-compliance-controls-delete) | Delete compliance controls |
| [`falcon cloud-compliance controls get`](#falcon-cloud-compliance-controls-get) | Get compliance controls by ID |
| [`falcon cloud-compliance controls list`](#falcon-cloud-compliance-controls-list) | List compliance controls |
| [`falcon cloud-compliance frameworks`](#falcon-cloud-compliance-frameworks) | Show compliance posture summaries by framework |
| [`falcon cloud-compliance rules`](#falcon-cloud-compliance-rules) | Show compliance posture summaries by rule |

All commands also take the [global flags](README.md#global-flags).

## falcon cloud-compliance controls

List, get, create, update, and delete compliance controls within frameworks.

**Required API scopes**

- Cloud Security Policies: Read
- Cloud Security Policies: Write

## falcon cloud-compliance controls create

Create a compliance control

```
falcon cloud-compliance controls create [flags]
```

> [!IMPORTANT]
> This command changes tenant state. It asks for confirmation first; `--yes` skips the prompt and `--dry-run` shows the change without making it. See [Write commands](../guides/write-commands.md).

**Required API scopes**

- Cloud Security Policies: Write

**Examples**

```bash
# Create a control in a framework
falcon cloud-compliance controls create --name "Encryption at rest" --framework-id <uuid> --section-name "Data Protection"
```

**Flags**

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--description` | string |  | Control description |
| `--dry-run` | bool |  | Print what would change and change nothing |
| `--framework-id` | string |  | Framework UUID (required) |
| `--name` | string |  | Control name (required) |
| `--section-name` | string |  | Section name (required) |
| `-y, --yes` | bool |  | Skip the confirmation prompt |

## falcon cloud-compliance controls delete

Delete compliance controls

```
falcon cloud-compliance controls delete [flags]
```

> [!IMPORTANT]
> This command changes tenant state. It asks for confirmation first; `--yes` skips the prompt and `--dry-run` shows the change without making it. See [Write commands](../guides/write-commands.md).

**Required API scopes**

- Cloud Security Policies: Write

**Flags**

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--dry-run` | bool |  | Print what would change and change nothing |
| `--ids` | stringSlice |  | One or more resource IDs (repeat flag or comma-separated) |
| `-y, --yes` | bool |  | Skip the confirmation prompt |

## falcon cloud-compliance controls get

Get compliance controls by ID

```
falcon cloud-compliance controls get [flags]
```

**Required API scopes**

- Cloud Security Policies: Read

**Flags**

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--ids` | stringSlice |  | One or more resource IDs (repeat flag or comma-separated) |
| `-o, --output` | string | `table` | Output format: table, json, jsonl, toon or csv |

## falcon cloud-compliance controls list

List compliance controls with optional FQL filtering.

--limit is the number of controls to return (30 by default; set page_size in the config to change it), and --all returns every match. The CLI fetches the pages itself. When more controls match and stdout is a terminal or AI_AGENT is set, a note on stderr says how many.

```
falcon cloud-compliance controls list [flags]
```

**Required API scopes**

- Cloud Security Policies: Read

**Examples**

```bash
# The first controls (30 by default; set page_size in the config to change it)
falcon cloud-compliance controls list

# Filter by authority
falcon cloud-compliance controls list --filter "compliance_control_authority:'CIS'"

# Every CIS control
falcon cloud-compliance controls list --all --filter "compliance_control_authority:'CIS'"
```

**Flags**

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--all` | bool |  | Return every result (narrow with a filter first: this can be many pages) |
| `--columns` | string |  | Comma-separated list of columns to display (e.g. id,name,provider) |
| `--filter` | string |  | FQL filter expression (e.g. "severity:'HIGH'") |
| `--limit` | int64 |  | Number of results to return (default: page_size in the config, FALCON_PAGE_SIZE, or 30) |
| `--max-col-width` | int | `50` | Maximum column width before truncation (0 = unlimited; ignored for csv) |
| `--no-headers` | bool |  | Suppress header row (table and csv) |
| `--no-truncate` | bool |  | Disable column value truncation (csv never truncates) |
| `-o, --output` | string | `table` | Output format: table, json, jsonl, toon or csv |
| `--sort` | string |  | Sort expression (e.g. "severity\|desc") |

## falcon cloud-compliance frameworks

Show compliance posture summaries grouped by compliance framework.

When --ids is omitted, available framework IDs are discovered automatically.

```
falcon cloud-compliance frameworks [flags]
```

**Required API scopes**

- Cloud Security API Assets: Read
- Cloud Security Policies: Read (without --ids)

**Examples**

```bash
# Show posture for all available frameworks
falcon cloud-compliance frameworks

# Show posture for specific frameworks
falcon cloud-compliance frameworks --ids cis-aws --ids nist-800-53

# Filter by cloud provider
falcon cloud-compliance frameworks --filter "cloud_provider:'aws'"
```

**Flags**

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--columns` | string |  | Comma-separated list of columns to display (e.g. id,name,provider) |
| `--filter` | string |  | FQL filter expression (e.g. "severity:'HIGH'") |
| `--grep` | string |  | Case-insensitive substring match across all columns |
| `--ids` | stringSlice |  | One or more resource IDs (repeat flag or comma-separated) |
| `--max-col-width` | int | `50` | Maximum column width before truncation (0 = unlimited; ignored for csv) |
| `--no-headers` | bool |  | Suppress header row (table and csv) |
| `--no-truncate` | bool |  | Disable column value truncation (csv never truncates) |
| `-o, --output` | string | `table` | Output format: table, json, jsonl, toon or csv |
| `--sort-by` | string |  | Sort by column name (prefix with - for descending, e.g. -region) |

## falcon cloud-compliance rules

Show compliance posture summaries for individual compliance rules.

When --ids is omitted, available rule IDs are discovered automatically.

```
falcon cloud-compliance rules [flags]
```

**Required API scopes**

- Cloud Security API Assets: Read
- Cloud Security Policies: Read (without --ids)

**Examples**

```bash
# Show posture for all available rules
falcon cloud-compliance rules

# Show posture for specific rules
falcon cloud-compliance rules --ids 1a2b3c4d --ids 5e6f7g8h

# Filter rule summaries with FQL
falcon cloud-compliance rules --filter "cloud_provider:'azure'"
```

**Flags**

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--columns` | string |  | Comma-separated list of columns to display (e.g. id,name,provider) |
| `--filter` | string |  | FQL filter expression (e.g. "severity:'HIGH'") |
| `--grep` | string |  | Case-insensitive substring match across all columns |
| `--ids` | stringSlice |  | One or more resource IDs (repeat flag or comma-separated) |
| `--limit` | int64 | `100` | Maximum rule IDs to discover when --ids is omitted |
| `--max-col-width` | int | `50` | Maximum column width before truncation (0 = unlimited; ignored for csv) |
| `--no-headers` | bool |  | Suppress header row (table and csv) |
| `--no-truncate` | bool |  | Disable column value truncation (csv never truncates) |
| `-o, --output` | string | `table` | Output format: table, json, jsonl, toon or csv |
| `--sort-by` | string |  | Sort by column name (prefix with - for descending, e.g. -region) |

<!-- END GENERATED -->
