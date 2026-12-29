<!-- BEGIN GENERATED: edit the command help in pkg/cmd, then run `make docs` -->
# falcon users

List, create, and delete Falcon console users, and grant or revoke their roles.

Wherever a user is expected you can pass either the user's UUID or the user's email address (their Falcon login); emails are resolved to UUIDs.

**Required API scopes**

- User Management: Read
- User Management: Write

**Examples**

```bash
# List users
falcon users list

# Create a user and grant a role
falcon users create --email jdoe@example.com --first-name Jane --last-name Doe --role falcon_console_guest

# Grant roles to a user by email
falcon users roles grant jdoe@example.com detections_analyst

# Delete a user without prompting
falcon users delete jdoe@example.com --yes
```

## Commands

| Command | Description |
|---------|-------------|
| [`falcon users create`](#falcon-users-create) | Create a user |
| [`falcon users delete`](#falcon-users-delete) | Permanently delete users |
| [`falcon users get`](#falcon-users-get) | Get users by UUID or email |
| [`falcon users list`](#falcon-users-list) | List users |
| [`falcon users roles`](#falcon-users-roles) | List roles and grant or revoke them |
| [`falcon users roles grant`](#falcon-users-roles-grant) | Grant roles to a user |
| [`falcon users roles list`](#falcon-users-roles-list) | List available roles |
| [`falcon users roles revoke`](#falcon-users-roles-revoke) | Revoke roles from a user |

All commands also take the [global flags](README.md#global-flags).

## falcon users create

Create a Falcon console user and optionally grant roles.

The email address becomes the user's Falcon login. If single sign-on is not enabled, Falcon emails the user an activation link to set their own password.

```
falcon users create [flags]
```

> [!IMPORTANT]
> This command changes tenant state. It asks for confirmation first; `--yes` skips the prompt and `--dry-run` shows the change without making it. See [Write commands](../guides/write-commands.md).

**Required API scopes**

- User Management: Write

**Examples**

```bash
# Create a user
falcon users create --email jdoe@example.com --first-name Jane --last-name Doe

# Create a user and grant roles
falcon users create --email jdoe@example.com --first-name Jane --last-name Doe \
--role detections_analyst --role falcon_console_guest
```

**Flags**

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--dry-run` | bool |  | Print what would change and change nothing |
| `--email` | string |  | Email address, used as the user's Falcon login (required) |
| `--first-name` | string |  | First name (required) |
| `--last-name` | string |  | Last name (required) |
| `-o, --output` | string | `table` | Output format: table, json, jsonl, toon or csv |
| `--role` | stringSlice |  | Role ID to grant (repeat flag or comma-separated) |
| `-y, --yes` | bool |  | Skip the confirmation prompt |

## falcon users delete

Permanently delete one or more users by UUID or login email address. Give them as arguments, or give "-" to read them from stdin, one per line; users from stdin need --yes.

Every user is looked up first; nothing is deleted if any of them does not exist. The command prints a row for each user: deleted, or failed with the error. When any failed, it exits 1. The command asks for confirmation in an interactive terminal. In scripts, or when FALCON_DISABLE_PROMPT=true, pass --yes to confirm. --dry-run looks the users up, prints them, and deletes nothing.

```
falcon users delete <uuid|email>... | - [flags]
```

> [!IMPORTANT]
> This command changes tenant state. It asks for confirmation first; `--yes` skips the prompt and `--dry-run` shows the change without making it. See [Write commands](../guides/write-commands.md).

**Required API scopes**

- User Management: Read
- User Management: Write

**Examples**

```bash
# Delete a user, confirming at the prompt
falcon users delete jdoe@example.com

# See which users would be deleted
falcon users delete jdoe@example.com --dry-run

# Delete several users non-interactively
falcon users delete jdoe@example.com 0d3e5f3a-1b2c-4d5e-8f90-a1b2c3d4e5f6 --yes
```

**Flags**

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--columns` | string |  | Columns to show, comma separated: email, result, error, uuid |
| `--dry-run` | bool |  | Print what would change and change nothing |
| `--max-col-width` | int | `50` | Maximum column width before truncation (0 = unlimited; ignored for csv) |
| `--no-headers` | bool |  | Suppress header row (table and csv) |
| `--no-truncate` | bool |  | Disable column value truncation (csv never truncates) |
| `-o, --output` | string | `table` | Output format: table, json, jsonl, toon or csv |
| `-y, --yes` | bool |  | Skip the confirmation prompt |

## falcon users get

Get one or more users by UUID or login email address. Give them as arguments, or give "-" to read them from stdin, one per line. If any of them matches no user, the command prints nothing and fails.

```
falcon users get <uuid|email>... | - [flags]
```

**Required API scopes**

- User Management: Read

**Examples**

```bash
# Get a user by email
falcon users get jdoe@example.com

# Get several users as JSON
falcon users get jdoe@example.com 0d3e5f3a-1b2c-4d5e-8f90-a1b2c3d4e5f6 --output json
```

**Flags**

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--columns` | string |  | Columns to show, comma separated: email, first_name, last_name, status, created, last_login, uuid |
| `--max-col-width` | int | `50` | Maximum column width before truncation (0 = unlimited; ignored for csv) |
| `--no-headers` | bool |  | Suppress header row (table and csv) |
| `--no-truncate` | bool |  | Disable column value truncation (csv never truncates) |
| `-o, --output` | string | `table` | Output format: table, json, jsonl, toon or csv |

## falcon users list

List users in the Falcon customer account.

Supported --filter fields: first_name, last_name, name, uid (login email), uuid, status, cid, factors, has_temporary_roles.

--limit is the number of users to return (30 by default; set page_size in the config to change it), and --all returns every match. The CLI fetches the pages itself and stops as soon as it has enough, so there is no offset to pass between calls. When more users match and stdout is a terminal or AI_AGENT is set, a note on stderr says how many. A walk of more than 10,000 users prints a warning on stderr and goes on; press Ctrl-C to stop it.

```
falcon users list [flags]
```

**Required API scopes**

- User Management: Read

**Examples**

```bash
# List users
falcon users list

# Find users by last name
falcon users list --filter "last_name:'Doe'"

# Sort by login email, descending
falcon users list --sort "uid|desc"

# Every active user, as JSON lines
falcon users list --filter "status:'active'" --all --output jsonl
```

**Flags**

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--all` | bool |  | Return every result (narrow with a filter first: this can be many pages) |
| `--columns` | string |  | Columns to show, comma separated: email, first_name, last_name, status, created, last_login, uuid |
| `--filter` | string |  | FQL filter expression (e.g. "severity:'HIGH'") |
| `--grep` | string |  | Case-insensitive substring match across all columns |
| `--limit` | int64 |  | Number of results to return (default: page_size in the config, FALCON_PAGE_SIZE, or 30) |
| `--max-col-width` | int | `50` | Maximum column width before truncation (0 = unlimited; ignored for csv) |
| `--no-headers` | bool |  | Suppress header row (table and csv) |
| `--no-truncate` | bool |  | Disable column value truncation (csv never truncates) |
| `-o, --output` | string | `table` | Output format: table, json, jsonl, toon or csv |
| `--sort` | string |  | Sort expression (e.g. "uid\|asc") |
| `--sort-by` | string |  | Sort by column name (prefix with - for descending, e.g. -email) |

## falcon users roles

List the roles available in the customer account, and grant or revoke roles for a user.

**Required API scopes**

- User Management: Read
- User Management: Write

**Examples**

```bash
# List available roles
falcon users roles list

# Grant two roles to a user
falcon users roles grant jdoe@example.com detections_analyst falcon_console_guest

# Revoke a role
falcon users roles revoke jdoe@example.com detections_analyst
```

## falcon users roles grant

Grant one or more roles to a user. The user may be given by UUID or login email. Role IDs are listed by 'falcon users roles list'.

```
falcon users roles grant <uuid|email> <role-id>... [flags]
```

> [!IMPORTANT]
> This command changes tenant state. It asks for confirmation first; `--yes` skips the prompt and `--dry-run` shows the change without making it. See [Write commands](../guides/write-commands.md).

**Required API scopes**

- User Management: Read
- User Management: Write

**Examples**

```bash
# Grant a role to a user
falcon users roles grant jdoe@example.com detections_analyst
```

**Flags**

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--dry-run` | bool |  | Print what would change and change nothing |
| `-y, --yes` | bool |  | Skip the confirmation prompt |

## falcon users roles list

List the roles that can be granted to users in the customer account.

```
falcon users roles list [flags]
```

**Required API scopes**

- User Management: Read

**Examples**

```bash
# List available roles
falcon users roles list

# Find roles whose name or description mentions "detection"
falcon users roles list --grep detection
```

**Flags**

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--columns` | string |  | Columns to show, comma separated: name, description, id |
| `--grep` | string |  | Case-insensitive substring match across all columns |
| `--max-col-width` | int | `50` | Maximum column width before truncation (0 = unlimited; ignored for csv) |
| `--no-headers` | bool |  | Suppress header row (table and csv) |
| `--no-truncate` | bool |  | Disable column value truncation (csv never truncates) |
| `-o, --output` | string | `table` | Output format: table, json, jsonl, toon or csv |
| `--sort-by` | string |  | Sort by column name (prefix with - for descending, e.g. -name) |

## falcon users roles revoke

Revoke one or more roles from a user. The user may be given by UUID or login email. Role IDs are listed by 'falcon users roles list'.

```
falcon users roles revoke <uuid|email> <role-id>... [flags]
```

> [!IMPORTANT]
> This command changes tenant state. It asks for confirmation first; `--yes` skips the prompt and `--dry-run` shows the change without making it. See [Write commands](../guides/write-commands.md).

**Required API scopes**

- User Management: Read
- User Management: Write

**Examples**

```bash
# Revoke a role from a user
falcon users roles revoke jdoe@example.com detections_analyst
```

**Flags**

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--dry-run` | bool |  | Print what would change and change nothing |
| `-y, --yes` | bool |  | Skip the confirmation prompt |

<!-- END GENERATED -->

## Notes

Wherever a user is expected you can pass the user's UUID or login email; emails are resolved to UUIDs. Every user must
exist before anything is changed.

Role grants apply to the CID from `--cid` / `FALCON_CID` when set, otherwise to the user's home CID.
