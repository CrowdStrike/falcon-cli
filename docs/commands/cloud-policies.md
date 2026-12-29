<!-- BEGIN GENERATED: edit the command help in pkg/cmd, then run `make docs` -->
# falcon cloud-policies

Manage Falcon Cloud Security policies, rules, and related resources. Provides full lifecycle management for custom and default policy rules.

**Required API scopes**

- Cloud Security Policies: Read
- Cloud Security Policies: Write

**Examples**

```bash
# List all policy rules
falcon cloud-policies rules list

# Get a specific rule by ID
falcon cloud-policies rules get <uuid>

# Create a custom rule
falcon cloud-policies rules create --name "My Rule" --description "Checks for X" --provider AWS --logic "resource.public == true"

# Delete a rule
falcon cloud-policies rules delete <uuid>
```

## Commands

| Command | Description |
|---------|-------------|
| [`falcon cloud-policies overrides`](#falcon-cloud-policies-overrides) | Manage rule overrides |
| [`falcon cloud-policies overrides create`](#falcon-cloud-policies-overrides-create) | Create a rule override |
| [`falcon cloud-policies overrides delete`](#falcon-cloud-policies-overrides-delete) | Delete rule overrides |
| [`falcon cloud-policies overrides get`](#falcon-cloud-policies-overrides-get) | Get rule overrides by ID |
| [`falcon cloud-policies rules`](#falcon-cloud-policies-rules) | Manage policy rules |
| [`falcon cloud-policies rules create`](#falcon-cloud-policies-rules-create) | Create a policy rule |
| [`falcon cloud-policies rules delete`](#falcon-cloud-policies-rules-delete) | Delete policy rules |
| [`falcon cloud-policies rules get`](#falcon-cloud-policies-rules-get) | Get policy rules by ID |
| [`falcon cloud-policies rules list`](#falcon-cloud-policies-rules-list) | List policy rules |
| [`falcon cloud-policies rules update`](#falcon-cloud-policies-rules-update) | Update a policy rule |

All commands also take the [global flags](README.md#global-flags).

## falcon cloud-policies overrides

Create, get, and delete rule overrides. Overrides allow you to change rule behavior for specific accounts or regions.

**Required API scopes**

- Cloud Security Policies: Read
- Cloud Security Policies: Write

## falcon cloud-policies overrides create

Create an override that changes how a policy rule applies to one cloud resource or account (--crn) in a region. It prints the ID of the new override.

```
falcon cloud-policies overrides create [flags]
```

> [!IMPORTANT]
> This command changes tenant state. It asks for confirmation first; `--yes` skips the prompt and `--dry-run` shows the change without making it. See [Write commands](../guides/write-commands.md).

**Required API scopes**

- Cloud Security Policies: Write

**Examples**

```bash
# Disable a rule for a specific account/region
falcon cloud-policies overrides create --rule-id <uuid> --type disable --crn <crn> --target-region us-east-1 --reason "Not applicable" --comment "Dev account" --details "{}"
```

**Flags**

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--comment` | string |  | Comment (required) |
| `--crn` | string |  | Cloud resource name / account scope (required) |
| `--details` | string | `{}` | Override details JSON |
| `--dry-run` | bool |  | Print what would change and change nothing |
| `-o, --output` | string | `table` | Output format: table, json, jsonl, toon or csv |
| `--reason` | string |  | Reason for override (required) |
| `--rule-id` | string |  | Rule UUID to override (required) |
| `--target-region` | string | `*` | Target region ('*' for all) |
| `--type` | string |  | Override type (disable, severity_change) (required) |
| `-y, --yes` | bool |  | Skip the confirmation prompt |

## falcon cloud-policies overrides delete

Delete one or more rule overrides by UUID.

Give the IDs as arguments, or give "-" to read them from stdin, one per line; IDs from stdin need --yes. The CLI deletes them in batches of 100 and prints a row for each ID: deleted, or failed with the error. When any failed, it exits 1.

```
falcon cloud-policies overrides delete <uuid>... | - [flags]
```

> [!IMPORTANT]
> This command changes tenant state. It asks for confirmation first; `--yes` skips the prompt and `--dry-run` shows the change without making it. See [Write commands](../guides/write-commands.md).

**Required API scopes**

- Cloud Security Policies: Write

**Examples**

```bash
# Delete a rule override
falcon cloud-policies overrides delete <uuid>

# See what a delete would do, then do it without a prompt
falcon cloud-policies overrides delete <uuid> <uuid> --dry-run
falcon cloud-policies overrides delete <uuid> <uuid> --yes
```

**Flags**

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--columns` | string |  | Columns to show, comma separated: result, error, uuid |
| `--dry-run` | bool |  | Print what would change and change nothing |
| `--max-col-width` | int | `50` | Maximum column width before truncation (0 = unlimited; ignored for csv) |
| `--no-headers` | bool |  | Suppress header row (table and csv) |
| `--no-truncate` | bool |  | Disable column value truncation (csv never truncates) |
| `-o, --output` | string | `table` | Output format: table, json, jsonl, toon or csv |
| `-y, --yes` | bool |  | Skip the confirmation prompt |

## falcon cloud-policies overrides get

Get one or more rule overrides by their UUIDs.

Give the IDs as arguments, or give "-" to read them from stdin, one per line. When some IDs match no rule override, the command prints the rule overrides it found and exits 1.

```
falcon cloud-policies overrides get <uuid>... | - [flags]
```

**Required API scopes**

- Cloud Security Policies: Read

**Examples**

```bash
# Get a rule override
falcon cloud-policies overrides get <uuid>

# Get several rule overrides, as JSON
falcon cloud-policies overrides get <uuid> <uuid> --output json
```

**Flags**

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--columns` | string |  | Columns to show, comma separated: rule_id, type, crn, region, reason, uuid |
| `--max-col-width` | int | `50` | Maximum column width before truncation (0 = unlimited; ignored for csv) |
| `--no-headers` | bool |  | Suppress header row (table and csv) |
| `--no-truncate` | bool |  | Disable column value truncation (csv never truncates) |
| `-o, --output` | string | `table` | Output format: table, json, jsonl, toon or csv |

## falcon cloud-policies rules

List, get, create, update, and delete Falcon Cloud Security policy rules. Rules define the logic used to evaluate cloud resources for misconfigurations.

**Required API scopes**

- Cloud Security Policies: Read
- Cloud Security Policies: Write

**Examples**

```bash
# List rules filtered by provider
falcon cloud-policies rules list --filter "rule_provider:'AWS'"

# List rules by severity
falcon cloud-policies rules list --filter "rule_severity:'Critical'"
```

## falcon cloud-policies rules create

Create a new Falcon Cloud Security policy rule.

```
falcon cloud-policies rules create [flags]
```

> [!IMPORTANT]
> This command changes tenant state. It asks for confirmation first; `--yes` skips the prompt and `--dry-run` shows the change without making it. See [Write commands](../guides/write-commands.md).

**Required API scopes**

- Cloud Security Policies: Write

**Examples**

```bash
# Create a custom rule
falcon cloud-policies rules create --name "My Custom Rule" --description "Checks for X" --provider AWS --domain CSPM --logic "resource.public == true"
```

**Flags**

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--description` | string |  | Rule description (required) |
| `--domain` | string | `CSPM` | Rule domain: cspm or runtime |
| `--dry-run` | bool |  | Print what would change and change nothing |
| `--logic` | string |  | Rule logic expression |
| `--name` | string |  | Rule name (required) |
| `-o, --output` | string | `table` | Output format: table, json, jsonl, toon or csv |
| `--provider` | string |  | Cloud provider: aws, azure, gcp, oci, aspm, kubernetes or general (required) |
| `-y, --yes` | bool |  | Skip the confirmation prompt |

## falcon cloud-policies rules delete

Delete one or more Falcon Cloud Security policy rules by UUID.

Give the IDs as arguments, or give "-" to read them from stdin, one per line; IDs from stdin need --yes. The CLI deletes them in batches of 100 and prints a row for each ID: deleted, or failed with the error. When any failed, it exits 1.

```
falcon cloud-policies rules delete <uuid>... | - [flags]
```

> [!IMPORTANT]
> This command changes tenant state. It asks for confirmation first; `--yes` skips the prompt and `--dry-run` shows the change without making it. See [Write commands](../guides/write-commands.md).

**Required API scopes**

- Cloud Security Policies: Write

**Examples**

```bash
# Delete a rule
falcon cloud-policies rules delete <uuid>

# See what a delete would do, then do it without a prompt
falcon cloud-policies rules delete <uuid> <uuid> --dry-run
falcon cloud-policies rules delete <uuid> <uuid> --yes
```

**Flags**

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--columns` | string |  | Columns to show, comma separated: result, error, uuid |
| `--dry-run` | bool |  | Print what would change and change nothing |
| `--max-col-width` | int | `50` | Maximum column width before truncation (0 = unlimited; ignored for csv) |
| `--no-headers` | bool |  | Suppress header row (table and csv) |
| `--no-truncate` | bool |  | Disable column value truncation (csv never truncates) |
| `-o, --output` | string | `table` | Output format: table, json, jsonl, toon or csv |
| `-y, --yes` | bool |  | Skip the confirmation prompt |

## falcon cloud-policies rules get

Get one or more Falcon Cloud Security policy rules by their UUIDs.

Give the IDs as arguments, or give "-" to read them from stdin, one per line. When some IDs match no policy rule, the command prints the policy rules it found and exits 1.

```
falcon cloud-policies rules get <uuid>... | - [flags]
```

**Required API scopes**

- Cloud Security Policies: Read

**Examples**

```bash
# Get a rule
falcon cloud-policies rules get <uuid>

# Get several rules
falcon cloud-policies rules get <uuid> <uuid>

# Get every critical AWS rule, as JSON
falcon cloud-policies rules list --all --filter "rule_provider:'AWS'+rule_severity:'Critical'" --columns uuid --no-headers |
falcon cloud-policies rules get - --output json
```

**Flags**

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--columns` | string |  | Columns to show, comma separated: name, severity, provider, domain, updated_at, uuid |
| `--max-col-width` | int | `50` | Maximum column width before truncation (0 = unlimited; ignored for csv) |
| `--no-headers` | bool |  | Suppress header row (table and csv) |
| `--no-truncate` | bool |  | Disable column value truncation (csv never truncates) |
| `-o, --output` | string | `table` | Output format: table, json, jsonl, toon or csv |

## falcon cloud-policies rules list

List Falcon Cloud Security policy rules with optional FQL filtering.

--limit is the number of rules to return (30 by default; set page_size in the config to change it), and --all returns every match. The CLI fetches the pages itself. When more rules match and stdout is a terminal or AI_AGENT is set, a note on stderr says how many.

```
falcon cloud-policies rules list [flags]
```

**Required API scopes**

- Cloud Security Policies: Read

**Examples**

```bash
# The first rules (30 by default; set page_size in the config to change it)
falcon cloud-policies rules list

# Filter by provider
falcon cloud-policies rules list --filter "rule_provider:'AWS'"

# Filter by severity and origin
falcon cloud-policies rules list --filter "rule_severity:'Critical'+rule_origin:'Custom'"

# The first 50 by name
falcon cloud-policies rules list --sort "rule_name|asc" --limit 50

# Every AWS rule
falcon cloud-policies rules list --all --filter "rule_provider:'AWS'"
```

**Flags**

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--all` | bool |  | Return every result (narrow with a filter first: this can be many pages) |
| `--columns` | string |  | Columns to show, comma separated: name, severity, provider, domain, updated_at, uuid |
| `--filter` | string |  | FQL filter expression (e.g. "severity:'HIGH'") |
| `--grep` | string |  | Case-insensitive substring match across all columns |
| `--limit` | int64 |  | Number of results to return (default: page_size in the config, FALCON_PAGE_SIZE, or 30) |
| `--max-col-width` | int | `50` | Maximum column width before truncation (0 = unlimited; ignored for csv) |
| `--no-headers` | bool |  | Suppress header row (table and csv) |
| `--no-truncate` | bool |  | Disable column value truncation (csv never truncates) |
| `-o, --output` | string | `table` | Output format: table, json, jsonl, toon or csv |
| `--sort` | string |  | Sort expression (e.g. "severity\|desc") |
| `--sort-by` | string |  | Sort by column name (prefix with - for descending, e.g. -name) |

## falcon cloud-policies rules update

Update an existing Falcon Cloud Security policy rule. Only the flags you set are changed.

--severity takes the API's number: 0 is critical, 1 high, 2 medium and 3 informational.

```
falcon cloud-policies rules update <uuid> [flags]
```

> [!IMPORTANT]
> This command changes tenant state. It asks for confirmation first; `--yes` skips the prompt and `--dry-run` shows the change without making it. See [Write commands](../guides/write-commands.md).

**Required API scopes**

- Cloud Security Policies: Write

**Examples**

```bash
# Make a rule high severity
falcon cloud-policies rules update <uuid> --severity 1

# Update a rule's name and description
falcon cloud-policies rules update <uuid> --name "Updated Name" --description "New desc"
```

**Flags**

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--description` | string |  | New rule description |
| `--dry-run` | bool |  | Print what would change and change nothing |
| `--name` | string |  | New rule name |
| `-o, --output` | string | `table` | Output format: table, json, jsonl, toon or csv |
| `--severity` | int64 |  | New severity: 0 (critical), 1 (high), 2 (medium) or 3 (informational) |
| `-y, --yes` | bool |  | Skip the confirmation prompt |

<!-- END GENERATED -->
