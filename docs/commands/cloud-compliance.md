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
falcon cloud-compliance frameworks list

# Show posture summaries for individual compliance rules
falcon cloud-compliance rules list
```

## Commands

| Command | Description |
|---------|-------------|
| [`falcon cloud-compliance controls`](#falcon-cloud-compliance-controls) | Manage compliance controls |
| [`falcon cloud-compliance controls create`](#falcon-cloud-compliance-controls-create) | Create a compliance control |
| [`falcon cloud-compliance controls delete`](#falcon-cloud-compliance-controls-delete) | Delete compliance controls |
| [`falcon cloud-compliance controls get`](#falcon-cloud-compliance-controls-get) | Get compliance controls by ID |
| [`falcon cloud-compliance controls list`](#falcon-cloud-compliance-controls-list) | List compliance controls |
| [`falcon cloud-compliance frameworks`](#falcon-cloud-compliance-frameworks) | Query compliance posture by framework |
| [`falcon cloud-compliance frameworks get`](#falcon-cloud-compliance-frameworks-get) | Get compliance posture summaries by framework ID |
| [`falcon cloud-compliance frameworks list`](#falcon-cloud-compliance-frameworks-list) | List compliance posture summaries by framework |
| [`falcon cloud-compliance rules`](#falcon-cloud-compliance-rules) | Query compliance posture by rule |
| [`falcon cloud-compliance rules get`](#falcon-cloud-compliance-rules-get) | Get compliance posture summaries by rule ID |
| [`falcon cloud-compliance rules list`](#falcon-cloud-compliance-rules-list) | List compliance posture summaries by rule |

All commands also take the [global flags](README.md#global-flags).

## falcon cloud-compliance controls

List, get, create, update, and delete compliance controls within frameworks.

**Required API scopes**

- Cloud Security Policies: Read
- Cloud Security Policies: Write

## falcon cloud-compliance controls create

Create a compliance control in a section of a framework. The name, the framework ID and the section name are required.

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
falcon cloud-compliance controls create --name "Encryption at rest" --framework-id <framework-id> --section-name "Data Protection"
```

**Flags**

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--description` | string |  | Control description |
| `--dry-run` | bool |  | Print what would change and change nothing |
| `--framework-id` | string |  | Framework UUID (required) |
| `--name` | string |  | Control name (required) |
| `-o, --output` | string | `table` | Output format: table, json, jsonl, toon or csv |
| `--section-name` | string |  | Section name (required) |
| `-y, --yes` | bool |  | Skip the confirmation prompt |

## falcon cloud-compliance controls delete

Delete one or more compliance controls by ID.

Give the IDs as arguments, or give "-" to read them from stdin, one per line; IDs from stdin need --yes. The CLI deletes them in batches of 100 and prints a row for each ID: deleted, or failed with the error. When any failed, it exits 1.

```
falcon cloud-compliance controls delete <id>... | - [flags]
```

> [!IMPORTANT]
> This command changes tenant state. It asks for confirmation first; `--yes` skips the prompt and `--dry-run` shows the change without making it. See [Write commands](../guides/write-commands.md).

**Required API scopes**

- Cloud Security Policies: Write

**Examples**

```bash
# Delete a compliance control
falcon cloud-compliance controls delete <id>

# See what a delete would do, then do it without a prompt
falcon cloud-compliance controls delete <id> <id> --dry-run
falcon cloud-compliance controls delete <id> <id> --yes
```

**Flags**

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--columns` | string |  | Columns to show, comma separated: result, error, id |
| `--dry-run` | bool |  | Print what would change and change nothing |
| `--max-col-width` | int | `50` | Maximum column width before truncation (0 = unlimited; ignored for csv) |
| `--no-headers` | bool |  | Suppress header row (table and csv) |
| `--no-truncate` | bool |  | Disable column value truncation (csv never truncates) |
| `-o, --output` | string | `table` | Output format: table, json, jsonl, toon or csv |
| `-y, --yes` | bool |  | Skip the confirmation prompt |

## falcon cloud-compliance controls get

Get one or more compliance controls by ID.

Give the IDs as arguments, or give "-" to read them from stdin, one per line. When some IDs match no compliance control, the command prints the compliance controls it found and exits 1.

```
falcon cloud-compliance controls get <id>... | - [flags]
```

**Required API scopes**

- Cloud Security Policies: Read

**Examples**

```bash
# Get a compliance control
falcon cloud-compliance controls get <id>

# Get the controls that match a filter, as JSON
falcon cloud-compliance controls list --filter "compliance_control_authority:'CIS'" --columns uuid --no-headers |
falcon cloud-compliance controls get - --output json
```

**Flags**

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--columns` | string |  | Columns to show, comma separated: code, name, authority, section, requirement, origin, uuid |
| `--max-col-width` | int | `50` | Maximum column width before truncation (0 = unlimited; ignored for csv) |
| `--no-headers` | bool |  | Suppress header row (table and csv) |
| `--no-truncate` | bool |  | Disable column value truncation (csv never truncates) |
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
| `--columns` | string |  | Columns to show, comma separated: code, name, authority, section, requirement, origin, uuid |
| `--filter` | string |  | FQL filter expression (e.g. "severity:'HIGH'") |
| `--grep` | string |  | Case-insensitive substring match across all columns |
| `--limit` | int64 |  | Number of results to return (default: page_size in the config, FALCON_PAGE_SIZE, or 30) |
| `--max-col-width` | int | `50` | Maximum column width before truncation (0 = unlimited; ignored for csv) |
| `--no-headers` | bool |  | Suppress header row (table and csv) |
| `--no-truncate` | bool |  | Disable column value truncation (csv never truncates) |
| `-o, --output` | string | `table` | Output format: table, json, jsonl, toon or csv |
| `--sort` | string |  | Sort expression (e.g. "severity\|desc") |
| `--sort-by` | string |  | Sort by column name (prefix with - for descending, e.g. -code) |

## falcon cloud-compliance frameworks

Query compliance posture by framework

**Required API scopes**

- Cloud Security API Assets: Read
- Cloud Security Policies: Read

## falcon cloud-compliance frameworks get

Get the compliance posture summaries of one or more frameworks, by framework ID. An ID that matches nothing is reported after the records found, and the exit status is 1. When no ID matches, the error says to check the IDs and the tenant's compliance posture feature.

Give the IDs as arguments, or give "-" to read them from stdin, one per line. When some IDs match no framework, the command prints the frameworks it found and exits 1.

```
falcon cloud-compliance frameworks get <id>... | - [flags]
```

**Required API scopes**

- Cloud Security API Assets: Read

**Examples**

```bash
# Two frameworks
falcon cloud-compliance frameworks get <id> <id>

# The CIS frameworks
falcon cloud-compliance frameworks list --all --filter "compliance_framework_authority:'CIS'" --columns id --no-headers | falcon cloud-compliance frameworks get -
```

**Flags**

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--columns` | string |  | Columns to show, comma separated: framework, score, pass, fail, total, id |
| `--max-col-width` | int | `50` | Maximum column width before truncation (0 = unlimited; ignored for csv) |
| `--no-headers` | bool |  | Suppress header row (table and csv) |
| `--no-truncate` | bool |  | Disable column value truncation (csv never truncates) |
| `-o, --output` | string | `table` | Output format: table, json, jsonl, toon or csv |

## falcon cloud-compliance frameworks list

List compliance posture summaries by compliance framework.

--limit is the number of frameworks to return (30 by default; set page_size in the config to change it), and --all returns every match. The CLI fetches the pages itself. When more frameworks match and stdout is a terminal or AI_AGENT is set, a note on stderr says how many.

--filter selects the frameworks. It accepts the framework fields compliance_framework_name, compliance_framework_version and compliance_framework_authority. It does not accept posture fields such as cloud_provider.

```
falcon cloud-compliance frameworks list [flags]
```

**Required API scopes**

- Cloud Security API Assets: Read
- Cloud Security Policies: Read

**Examples**

```bash
# The first frameworks (30 by default; set page_size in the config to change it)
falcon cloud-compliance frameworks list

# Every CIS framework
falcon cloud-compliance frameworks list --all --filter "compliance_framework_authority:'CIS'"
```

**Flags**

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--all` | bool |  | Return every result (narrow with a filter first: this can be many pages) |
| `--columns` | string |  | Columns to show, comma separated: framework, score, pass, fail, total, id |
| `--filter` | string |  | FQL filter expression (e.g. "severity:'HIGH'") |
| `--grep` | string |  | Case-insensitive substring match across all columns |
| `--limit` | int64 |  | Number of results to return (default: page_size in the config, FALCON_PAGE_SIZE, or 30) |
| `--max-col-width` | int | `50` | Maximum column width before truncation (0 = unlimited; ignored for csv) |
| `--no-headers` | bool |  | Suppress header row (table and csv) |
| `--no-truncate` | bool |  | Disable column value truncation (csv never truncates) |
| `-o, --output` | string | `table` | Output format: table, json, jsonl, toon or csv |
| `--sort-by` | string |  | Sort by column name (prefix with - for descending, e.g. -framework) |

## falcon cloud-compliance rules

Query compliance posture by rule

**Required API scopes**

- Cloud Security API Assets: Read
- Cloud Security Policies: Read

## falcon cloud-compliance rules get

Get the compliance posture summaries of one or more policy rules, by rule ID. An ID that matches nothing is reported after the records found, and the exit status is 1. When no ID matches, the error says to check the IDs and the tenant's compliance posture feature.

Give the IDs as arguments, or give "-" to read them from stdin, one per line. When some IDs match no rule, the command prints the rules it found and exits 1.

```
falcon cloud-compliance rules get <id>... | - [flags]
```

**Required API scopes**

- Cloud Security API Assets: Read

**Examples**

```bash
# Two rules
falcon cloud-compliance rules get <id> <id>

# Every Azure rule
falcon cloud-compliance rules list --all --filter "rule_provider:'Azure'" --columns id --no-headers | falcon cloud-compliance rules get -
```

**Flags**

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--columns` | string |  | Columns to show, comma separated: title, provider, pass, fail, score, id |
| `--max-col-width` | int | `50` | Maximum column width before truncation (0 = unlimited; ignored for csv) |
| `--no-headers` | bool |  | Suppress header row (table and csv) |
| `--no-truncate` | bool |  | Disable column value truncation (csv never truncates) |
| `-o, --output` | string | `table` | Output format: table, json, jsonl, toon or csv |

## falcon cloud-compliance rules list

List compliance posture summaries for individual policy rules.

--limit is the number of rules to return (30 by default; set page_size in the config to change it), and --all returns every match. The CLI fetches the pages itself. When more rules match and stdout is a terminal or AI_AGENT is set, a note on stderr says how many.

--filter selects the rules. It accepts the policy rule fields (rule_*), such as rule_provider, rule_severity and rule_compliance_framework. It does not accept posture fields such as cloud_provider.

```
falcon cloud-compliance rules list [flags]
```

**Required API scopes**

- Cloud Security API Assets: Read
- Cloud Security Policies: Read

**Examples**

```bash
# The first rules (30 by default; set page_size in the config to change it)
falcon cloud-compliance rules list

# Every Azure rule
falcon cloud-compliance rules list --all --filter "rule_provider:'Azure'"
```

**Flags**

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--all` | bool |  | Return every result (narrow with a filter first: this can be many pages) |
| `--columns` | string |  | Columns to show, comma separated: title, provider, pass, fail, score, id |
| `--filter` | string |  | FQL filter expression (e.g. "severity:'HIGH'") |
| `--grep` | string |  | Case-insensitive substring match across all columns |
| `--limit` | int64 |  | Number of results to return (default: page_size in the config, FALCON_PAGE_SIZE, or 30) |
| `--max-col-width` | int | `50` | Maximum column width before truncation (0 = unlimited; ignored for csv) |
| `--no-headers` | bool |  | Suppress header row (table and csv) |
| `--no-truncate` | bool |  | Disable column value truncation (csv never truncates) |
| `-o, --output` | string | `table` | Output format: table, json, jsonl, toon or csv |
| `--sort-by` | string |  | Sort by column name (prefix with - for descending, e.g. -title) |

<!-- END GENERATED -->
