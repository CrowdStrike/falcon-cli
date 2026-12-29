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
falcon suppression delete 1a2b3c4d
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

Create a CSPM suppression rule, which hides the findings of the rules it selects on the assets it selects. It prints the ID of the new rule.

The --rule-* flags select the rules, and the scope flags (--account-id, --cloud-provider, --region, --resource-type, --resource-id, --resource-name, --service-category, --tag, --cloud-group-id) select the assets. Each flag is repeatable and takes a comma list. A value matches when it is one of the values of its flag, and the flags all apply. With no --rule-* flag, the rule applies to all rules; with no scope flag, to all assets. It needs at least one of the two.

```
falcon suppression create [flags]
```

> [!IMPORTANT]
> This command changes tenant state. It asks for confirmation first; `--yes` skips the prompt and `--dry-run` shows the change without making it. See [Write commands](../guides/write-commands.md).

**Required API scopes**

- Cloud Security Policies: Write

**Examples**

```bash
# Suppress the findings of one policy rule in one AWS account
falcon suppression create --name "<name>" --rule-name "<policy rule name>" --cloud-provider aws --account-id <account-id>

# Accept the risk of every medium finding in a region, until a date
falcon suppression create --name "<name>" --reason accept-risk --rule-severity medium --region us-west-2 --expiration-date 2027-06-30
```

**Flags**

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--account-id` | stringSlice |  | Cloud account IDs to suppress findings on |
| `--cloud-group-id` | stringSlice |  | Cloud group IDs to suppress findings on |
| `--cloud-provider` | stringSlice |  | Cloud providers to suppress findings on: aws, azure, gcp or oci |
| `--comment` | string |  | Suppression comment |
| `--description` | string |  | Description of the suppression rule |
| `--domain` | string | `CSPM` | Rule domain |
| `--dry-run` | bool |  | Print what would change and change nothing |
| `--expiration-date` | string |  | Date the suppression ends, YYYY-MM-DD (the end of the day, UTC) or RFC 3339 |
| `--name` | string |  | Name of the suppression rule (required) |
| `-o, --output` | string | `table` | Output format: table, json, jsonl, toon or csv |
| `--reason` | string | `false-positive` | Suppression reason: false-positive, accept-risk or compensating-control |
| `--region` | stringSlice |  | Regions to suppress findings in, such as us-east-1 |
| `--resource-id` | stringSlice |  | Resource IDs to suppress findings on |
| `--resource-name` | stringSlice |  | Resource names to suppress findings on |
| `--resource-type` | stringSlice |  | Resource types to suppress findings on, such as AWS::EC2::Instance |
| `--rule-id` | stringSlice |  | Policy rule UUIDs to suppress |
| `--rule-name` | stringSlice |  | Policy rule names to suppress |
| `--rule-origin` | stringSlice |  | Policy rule origins to suppress: default or custom |
| `--rule-provider` | stringSlice |  | Policy rule providers to suppress: aws, azure, gcp, oci, aspm, kubernetes or general |
| `--rule-resource-type` | stringSlice |  | Policy rule resource type names to suppress |
| `--rule-risk-factor` | stringSlice |  | Policy rule risk factors to suppress |
| `--rule-service` | stringSlice |  | Policy rule services to suppress, such as EC2 |
| `--rule-severity` | stringSlice |  | Policy rule severities to suppress: critical, high, medium or informational |
| `--service-category` | stringSlice |  | Service categories to suppress findings on |
| `--subdomain` | string | `IOM` | Rule subdomain |
| `--tag` | stringSlice |  | Resource tags to suppress findings on, as key=value |
| `-y, --yes` | bool |  | Skip the confirmation prompt |

## falcon suppression delete

Delete one or more CSPM suppression rules by ID.

Give the IDs as arguments, or give "-" to read them from stdin, one per line; IDs from stdin need --yes. The CLI deletes them in batches of 100 and prints a row for each ID: deleted, or failed with the error. When any failed, it exits 1.

```
falcon suppression delete <id>... | - [flags]
```

> [!IMPORTANT]
> This command changes tenant state. It asks for confirmation first; `--yes` skips the prompt and `--dry-run` shows the change without making it. See [Write commands](../guides/write-commands.md).

**Required API scopes**

- Cloud Security Policies: Write

**Examples**

```bash
# Delete a suppression rule
falcon suppression delete <id>

# See what a delete would do, then do it without a prompt
falcon suppression delete <id> <id> --dry-run
falcon suppression delete <id> <id> --yes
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

## falcon suppression get

Get one or more suppression rules by their IDs.

Give the IDs as arguments, or give "-" to read them from stdin, one per line. When some IDs match no suppression rule, the command prints the suppression rules it found and exits 1.

```
falcon suppression get <id>... | - [flags]
```

**Required API scopes**

- Cloud Security Policies: Read

**Examples**

```bash
# Get a suppression rule
falcon suppression get <id>

# Get every suppression rule that matches a filter, as JSON
falcon suppression list --filter "suppression_reason:'accepted_risk'" --columns id --no-headers |
falcon suppression get - --output json
```

**Flags**

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--columns` | string |  | Columns to show, comma separated: name, description, status, created, id |
| `--max-col-width` | int | `50` | Maximum column width before truncation (0 = unlimited; ignored for csv) |
| `--no-headers` | bool |  | Suppress header row (table and csv) |
| `--no-truncate` | bool |  | Disable column value truncation (csv never truncates) |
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
| `--columns` | string |  | Columns to show, comma separated: name, description, status, created, id |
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
falcon suppression update <id> [flags]
```

> [!IMPORTANT]
> This command changes tenant state. It asks for confirmation first; `--yes` skips the prompt and `--dry-run` shows the change without making it. See [Write commands](../guides/write-commands.md).

**Required API scopes**

- Cloud Security Policies: Write

**Examples**

```bash
# Update a suppression rule's description
falcon suppression update <id> --description "Updated reason"

# Set an expiration date
falcon suppression update <id> --expiration-date 2025-12-31
```

**Flags**

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--description` | string |  | New description |
| `--dry-run` | bool |  | Print what would change and change nothing |
| `--expiration-date` | string |  | Expiration date (YYYY-MM-DD) |
| `--name` | string |  | New name |
| `-o, --output` | string | `table` | Output format: table, json, jsonl, toon or csv |
| `--reason` | string |  | New suppression reason: false-positive, accept-risk or compensating-control |
| `-y, --yes` | bool |  | Skip the confirmation prompt |

<!-- END GENERATED -->
