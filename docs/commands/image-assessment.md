<!-- BEGIN GENERATED: edit the command help in pkg/cmd, then run `make docs` -->
# falcon image-assessment

Manage container image assessment policies. Policies define how container images are scanned and evaluated for security issues.

**Required API scopes**

- Falcon Container Image: Read
- Falcon Container Image: Write

## Commands

| Command | Description |
|---------|-------------|
| [`falcon image-assessment create`](#falcon-image-assessment-create) | Create an image assessment policy |
| [`falcon image-assessment delete`](#falcon-image-assessment-delete) | Delete an image assessment policy |
| [`falcon image-assessment list`](#falcon-image-assessment-list) | List image assessment policies |
| [`falcon image-assessment update`](#falcon-image-assessment-update) | Update an image assessment policy |

All commands also take the [global flags](README.md#global-flags).

## falcon image-assessment create

Create a container image assessment policy. The name is required.

```
falcon image-assessment create [flags]
```

> [!IMPORTANT]
> This command changes tenant state. It asks for confirmation first; `--yes` skips the prompt and `--dry-run` shows the change without making it. See [Write commands](../guides/write-commands.md).

**Required API scopes**

- Falcon Container Image: Write

**Examples**

```bash
# Create a new policy
falcon image-assessment create --name "Production Images" --description "Policy for prod"
```

**Flags**

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--description` | string |  | Policy description |
| `--dry-run` | bool |  | Print what would change and change nothing |
| `--name` | string |  | Policy name (required) |
| `-o, --output` | string | `table` | Output format: table, json, jsonl, toon or csv |
| `-y, --yes` | bool |  | Skip the confirmation prompt |

## falcon image-assessment delete

Delete a container image assessment policy by ID. The API deletes one policy per call, so the command takes exactly one ID. It prints a row with the result, as every delete does.

```
falcon image-assessment delete <id> [flags]
```

> [!IMPORTANT]
> This command changes tenant state. It asks for confirmation first; `--yes` skips the prompt and `--dry-run` shows the change without making it. See [Write commands](../guides/write-commands.md).

**Required API scopes**

- Falcon Container Image: Write

**Examples**

```bash
# Delete a policy
falcon image-assessment delete <id>

# See what a delete would do, then do it without a prompt
falcon image-assessment delete <id> --dry-run
falcon image-assessment delete <id> --yes
```

**Flags**

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--columns` | string |  | Columns to show, comma separated: result, error, policy_id |
| `--dry-run` | bool |  | Print what would change and change nothing |
| `--max-col-width` | int | `50` | Maximum column width before truncation (0 = unlimited; ignored for csv) |
| `--no-headers` | bool |  | Suppress header row (table and csv) |
| `--no-truncate` | bool |  | Disable column value truncation (csv never truncates) |
| `-o, --output` | string | `table` | Output format: table, json, jsonl, toon or csv |
| `-y, --yes` | bool |  | Skip the confirmation prompt |

## falcon image-assessment list

List all container image assessment policies.

```
falcon image-assessment list [flags]
```

**Required API scopes**

- Falcon Container Image: Read

**Examples**

```bash
# List all image assessment policies
falcon image-assessment list

# Output as JSON
falcon image-assessment list --output json
```

**Flags**

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--columns` | string |  | Columns to show, comma separated: name, description, enabled, precedence, updated, policy_id |
| `--grep` | string |  | Case-insensitive substring match across all columns |
| `--max-col-width` | int | `50` | Maximum column width before truncation (0 = unlimited; ignored for csv) |
| `--no-headers` | bool |  | Suppress header row (table and csv) |
| `--no-truncate` | bool |  | Disable column value truncation (csv never truncates) |
| `-o, --output` | string | `table` | Output format: table, json, jsonl, toon or csv |
| `--sort-by` | string |  | Sort by column name (prefix with - for descending, e.g. -name) |

## falcon image-assessment update

Update a container image assessment policy by ID. The command sends every field, set or not: --enabled is true unless you give --enabled=false, and --name and --description are empty unless you set them.

```
falcon image-assessment update <id> [flags]
```

> [!IMPORTANT]
> This command changes tenant state. It asks for confirmation first; `--yes` skips the prompt and `--dry-run` shows the change without making it. See [Write commands](../guides/write-commands.md).

**Required API scopes**

- Falcon Container Image: Write

**Examples**

```bash
# Enable a policy
falcon image-assessment update <id> --enabled

# Rename a policy
falcon image-assessment update <id> --name "New Name"

# See what an update would do
falcon image-assessment update <id> --enabled=false --dry-run
```

**Flags**

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--description` | string |  | Policy description |
| `--dry-run` | bool |  | Print what would change and change nothing |
| `--enabled` | bool | `true` | Whether the policy is enabled |
| `--name` | string |  | Policy name |
| `-y, --yes` | bool |  | Skip the confirmation prompt |

<!-- END GENERATED -->
