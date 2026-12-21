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

Create an image assessment policy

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
| `-y, --yes` | bool |  | Skip the confirmation prompt |

## falcon image-assessment delete

Delete an image assessment policy

```
falcon image-assessment delete [flags]
```

> [!IMPORTANT]
> This command changes tenant state. It asks for confirmation first; `--yes` skips the prompt and `--dry-run` shows the change without making it. See [Write commands](../guides/write-commands.md).

**Required API scopes**

- Falcon Container Image: Write

**Flags**

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--dry-run` | bool |  | Print what would change and change nothing |
| `--id` | string |  | Policy UUID to delete (required) |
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
| `-o, --output` | string | `table` | Output format: table, json, jsonl, toon or csv |

## falcon image-assessment update

Update an image assessment policy

```
falcon image-assessment update [flags]
```

> [!IMPORTANT]
> This command changes tenant state. It asks for confirmation first; `--yes` skips the prompt and `--dry-run` shows the change without making it. See [Write commands](../guides/write-commands.md).

**Required API scopes**

- Falcon Container Image: Write

**Examples**

```bash
# Enable a policy
falcon image-assessment update --id <uuid> --enabled true

# Rename a policy
falcon image-assessment update --id <uuid> --name "New Name"
```

**Flags**

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--description` | string |  | Policy description |
| `--dry-run` | bool |  | Print what would change and change nothing |
| `--enabled` | bool | `true` | Whether the policy is enabled |
| `--id` | string |  | Policy UUID (required) |
| `--name` | string |  | Policy name |
| `-y, --yes` | bool |  | Skip the confirmation prompt |

<!-- END GENERATED -->
