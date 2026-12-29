<!-- BEGIN GENERATED: edit the command help in pkg/cmd, then run `make docs` -->
# falcon cloud-registration

Manage Falcon Cloud Security cloud account registrations. Register, update, and remove AWS, Azure, GCP, and OCI accounts.

**Required API scopes**

- Cloud Security AWS Registration: Read
- Cloud Security AWS Registration: Write
- Cloud Security Azure Registration: Write
- Cloud Security Google Cloud Registration: Write
- Cloud Security OCI Registration: Read
- Cloud Security OCI Registration: Write
- CSPM registration: Read

**Examples**

```bash
# List AWS accounts
falcon cloud-registration aws list

# Register a new AWS account
falcon cloud-registration aws create --account-id 123456789012

# Delete an AWS account registration
falcon cloud-registration aws delete <account-id>
```

## Commands

| Command | Description |
|---------|-------------|
| [`falcon cloud-registration aws`](#falcon-cloud-registration-aws) | Manage AWS account registrations |
| [`falcon cloud-registration aws create`](#falcon-cloud-registration-aws-create) | Register an AWS account |
| [`falcon cloud-registration aws delete`](#falcon-cloud-registration-aws-delete) | Delete AWS account registrations |
| [`falcon cloud-registration aws get`](#falcon-cloud-registration-aws-get) | Get AWS accounts by ID |
| [`falcon cloud-registration aws list`](#falcon-cloud-registration-aws-list) | List registered AWS accounts |
| [`falcon cloud-registration azure`](#falcon-cloud-registration-azure) | Manage Azure account registrations |
| [`falcon cloud-registration azure create`](#falcon-cloud-registration-azure-create) | Register an Azure tenant |
| [`falcon cloud-registration azure delete`](#falcon-cloud-registration-azure-delete) | Delete Azure tenant registrations |
| [`falcon cloud-registration azure list`](#falcon-cloud-registration-azure-list) | List registered Azure tenants |
| [`falcon cloud-registration gcp`](#falcon-cloud-registration-gcp) | Manage GCP account registrations |
| [`falcon cloud-registration gcp create`](#falcon-cloud-registration-gcp-create) | Register a GCP project |
| [`falcon cloud-registration gcp delete`](#falcon-cloud-registration-gcp-delete) | Delete GCP registrations |
| [`falcon cloud-registration gcp list`](#falcon-cloud-registration-gcp-list) | List registered GCP accounts |
| [`falcon cloud-registration oci`](#falcon-cloud-registration-oci) | Manage OCI account registrations |
| [`falcon cloud-registration oci create`](#falcon-cloud-registration-oci-create) | Register an OCI tenancy |
| [`falcon cloud-registration oci delete`](#falcon-cloud-registration-oci-delete) | Delete OCI registrations |
| [`falcon cloud-registration oci list`](#falcon-cloud-registration-oci-list) | List registered OCI tenancies |

All commands also take the [global flags](README.md#global-flags).

## falcon cloud-registration aws

List, register, and delete AWS cloud account registrations.

**Required API scopes**

- Cloud Security AWS Registration: Read
- Cloud Security AWS Registration: Write

**Examples**

```bash
# List all registered AWS accounts
falcon cloud-registration aws list

# Get a specific AWS account
falcon cloud-registration aws get <account-id>
```

## falcon cloud-registration aws create

Register a new AWS account with Falcon Cloud Security.

```
falcon cloud-registration aws create [flags]
```

> [!IMPORTANT]
> This command changes tenant state. It asks for confirmation first; `--yes` skips the prompt and `--dry-run` shows the change without making it. See [Write commands](../guides/write-commands.md).

**Required API scopes**

- Cloud Security AWS Registration: Write

**Examples**

```bash
# Register an AWS account
falcon cloud-registration aws create --account-id 123456789012

# Register an organization management account
falcon cloud-registration aws create --account-id 123456789012 --account-type organization
```

**Flags**

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--account-id` | string |  | AWS account ID (required) |
| `--account-type` | string | `commercial` | Account type: commercial or gov |
| `--dry-run` | bool |  | Print what would change and change nothing |
| `-o, --output` | string | `table` | Output format: table, json, jsonl, toon or csv |
| `-y, --yes` | bool |  | Skip the confirmation prompt |

## falcon cloud-registration aws delete

Delete one or more AWS account registrations from Falcon Cloud Security, by account ID.

Give the IDs as arguments, or give "-" to read them from stdin, one per line; IDs from stdin need --yes. The CLI deletes them in batches of 100 and prints a row for each ID: deleted, or failed with the error. When any failed, it exits 1.

```
falcon cloud-registration aws delete <account-id>... | - [flags]
```

> [!IMPORTANT]
> This command changes tenant state. It asks for confirmation first; `--yes` skips the prompt and `--dry-run` shows the change without making it. See [Write commands](../guides/write-commands.md).

**Required API scopes**

- Cloud Security AWS Registration: Write

**Examples**

```bash
# Delete an AWS account registration
falcon cloud-registration aws delete 123456789012

# See what a delete would do, then do it without a prompt
falcon cloud-registration aws delete 123456789012 210987654321 --dry-run
falcon cloud-registration aws delete 123456789012 210987654321 --yes
```

**Flags**

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--columns` | string |  | Columns to show, comma separated: result, error, account_id |
| `--dry-run` | bool |  | Print what would change and change nothing |
| `--max-col-width` | int | `50` | Maximum column width before truncation (0 = unlimited; ignored for csv) |
| `--no-headers` | bool |  | Suppress header row (table and csv) |
| `--no-truncate` | bool |  | Disable column value truncation (csv never truncates) |
| `-o, --output` | string | `table` | Output format: table, json, jsonl, toon or csv |
| `-y, --yes` | bool |  | Skip the confirmation prompt |

## falcon cloud-registration aws get

Get one or more registered AWS accounts by their account IDs.

Give the IDs as arguments, or give "-" to read them from stdin, one per line. When some IDs match no AWS account, the command prints the AWS accounts it found and exits 1.

```
falcon cloud-registration aws get <account-id>... | - [flags]
```

**Required API scopes**

- Cloud Security AWS Registration: Read

**Examples**

```bash
# Get an AWS account
falcon cloud-registration aws get 123456789012

# Get every registered AWS account, as JSON
falcon cloud-registration aws list --all --columns account_id --no-headers |
falcon cloud-registration aws get - --output json
```

**Flags**

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--columns` | string |  | Columns to show, comma separated: account_name, type, environment, status, cspm, account_id |
| `--max-col-width` | int | `50` | Maximum column width before truncation (0 = unlimited; ignored for csv) |
| `--no-headers` | bool |  | Suppress header row (table and csv) |
| `--no-truncate` | bool |  | Disable column value truncation (csv never truncates) |
| `-o, --output` | string | `table` | Output format: table, json, jsonl, toon or csv |

## falcon cloud-registration aws list

List the AWS accounts registered with Falcon Cloud Security.

--limit is the number of accounts to return (30 by default; set page_size in the config to change it), and --all returns every account. The CLI fetches the pages itself. When more accounts are registered and stdout is a terminal or AI_AGENT is set, a note on stderr says how many.

```
falcon cloud-registration aws list [flags]
```

**Required API scopes**

- Cloud Security AWS Registration: Read

**Examples**

```bash
# The first accounts (30 by default; set page_size in the config to change it)
falcon cloud-registration aws list

# Output as JSON
falcon cloud-registration aws list --output json

# Every registered account
falcon cloud-registration aws list --all
```

**Flags**

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--all` | bool |  | Return every result (narrow with a filter first: this can be many pages) |
| `--columns` | string |  | Columns to show, comma separated: account_name, type, environment, status, cspm, account_id |
| `--grep` | string |  | Case-insensitive substring match across all columns |
| `--limit` | int64 |  | Number of results to return (default: page_size in the config, FALCON_PAGE_SIZE, or 30) |
| `--max-col-width` | int | `50` | Maximum column width before truncation (0 = unlimited; ignored for csv) |
| `--no-headers` | bool |  | Suppress header row (table and csv) |
| `--no-truncate` | bool |  | Disable column value truncation (csv never truncates) |
| `-o, --output` | string | `table` | Output format: table, json, jsonl, toon or csv |
| `--sort-by` | string |  | Sort by column name (prefix with - for descending, e.g. -account_name) |

## falcon cloud-registration azure

List, register, update, and delete Azure cloud account registrations.

**Required API scopes**

- Cloud Security Azure Registration: Write
- CSPM registration: Read

## falcon cloud-registration azure create

Register a new Azure tenant with Falcon Cloud Security.

```
falcon cloud-registration azure create [flags]
```

> [!IMPORTANT]
> This command changes tenant state. It asks for confirmation first; `--yes` skips the prompt and `--dry-run` shows the change without making it. See [Write commands](../guides/write-commands.md).

**Required API scopes**

- Cloud Security Azure Registration: Write

**Examples**

```bash
# Register an Azure tenant
falcon cloud-registration azure create --tenant-id <uuid>
```

**Flags**

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--dry-run` | bool |  | Print what would change and change nothing |
| `-o, --output` | string | `table` | Output format: table, json, jsonl, toon or csv |
| `--tenant-id` | string |  | Azure tenant ID (required) |
| `-y, --yes` | bool |  | Skip the confirmation prompt |

## falcon cloud-registration azure delete

Delete one or more Azure tenant registrations from Falcon Cloud Security, by tenant ID.

Give the IDs as arguments, or give "-" to read them from stdin, one per line; IDs from stdin need --yes. The CLI deletes them in batches of 100 and prints a row for each ID: deleted, or failed with the error. When any failed, it exits 1.

```
falcon cloud-registration azure delete <tenant-id>... | - [flags]
```

> [!IMPORTANT]
> This command changes tenant state. It asks for confirmation first; `--yes` skips the prompt and `--dry-run` shows the change without making it. See [Write commands](../guides/write-commands.md).

**Required API scopes**

- Cloud Security Azure Registration: Write

**Examples**

```bash
# Delete an Azure tenant registration
falcon cloud-registration azure delete <tenant-id>

# See what a delete would do, then do it without a prompt
falcon cloud-registration azure delete <tenant-id> <tenant-id> --dry-run
falcon cloud-registration azure delete <tenant-id> <tenant-id> --yes
```

**Flags**

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--columns` | string |  | Columns to show, comma separated: result, error, tenant_id |
| `--dry-run` | bool |  | Print what would change and change nothing |
| `--max-col-width` | int | `50` | Maximum column width before truncation (0 = unlimited; ignored for csv) |
| `--no-headers` | bool |  | Suppress header row (table and csv) |
| `--no-truncate` | bool |  | Disable column value truncation (csv never truncates) |
| `-o, --output` | string | `table` | Output format: table, json, jsonl, toon or csv |
| `-y, --yes` | bool |  | Skip the confirmation prompt |

## falcon cloud-registration azure list

List the Azure tenants registered with Falcon Cloud Security.

--limit is the number of tenants to return (30 by default; set page_size in the config to change it), and --all returns every one. The CLI fetches the pages itself. When more tenants are registered and stdout is a terminal or AI_AGENT is set, a note on stderr says how many.

```
falcon cloud-registration azure list [flags]
```

**Required API scopes**

- CSPM registration: Read

**Examples**

```bash
# The first tenants (30 by default; set page_size in the config to change it)
falcon cloud-registration azure list

# Every registered tenant, as JSON
falcon cloud-registration azure list --all --output json
```

**Flags**

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--all` | bool |  | Return every result (narrow with a filter first: this can be many pages) |
| `--columns` | string |  | Columns to show, comma separated: account_type, client_id, status, tenant_id |
| `--grep` | string |  | Case-insensitive substring match across all columns |
| `--limit` | int64 |  | Number of results to return (default: page_size in the config, FALCON_PAGE_SIZE, or 30) |
| `--max-col-width` | int | `50` | Maximum column width before truncation (0 = unlimited; ignored for csv) |
| `--no-headers` | bool |  | Suppress header row (table and csv) |
| `--no-truncate` | bool |  | Disable column value truncation (csv never truncates) |
| `-o, --output` | string | `table` | Output format: table, json, jsonl, toon or csv |
| `--sort-by` | string |  | Sort by column name (prefix with - for descending, e.g. -account_type) |

## falcon cloud-registration gcp

List, register, and delete GCP cloud account registrations.

**Required API scopes**

- Cloud Security Google Cloud Registration: Write
- CSPM registration: Read

## falcon cloud-registration gcp create

Register a new GCP project/organization with Falcon Cloud Security.

```
falcon cloud-registration gcp create [flags]
```

> [!IMPORTANT]
> This command changes tenant state. It asks for confirmation first; `--yes` skips the prompt and `--dry-run` shows the change without making it. See [Write commands](../guides/write-commands.md).

**Required API scopes**

- Cloud Security Google Cloud Registration: Write

**Examples**

```bash
# Register a GCP project
falcon cloud-registration gcp create --entity-id <project-number> --infra-project-id <project-id> --deployment-method terraform-native
```

**Flags**

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--deployment-method` | string | `terraform-native` | Deployment method: terraform-native, infrastructure-manager or cspm-legacy |
| `--dry-run` | bool |  | Print what would change and change nothing |
| `--entity-id` | string |  | GCP project number or organization ID (required) |
| `--infra-project-id` | string |  | Infrastructure project ID (required) |
| `-o, --output` | string | `table` | Output format: table, json, jsonl, toon or csv |
| `-y, --yes` | bool |  | Skip the confirmation prompt |

## falcon cloud-registration gcp delete

Delete one or more GCP registrations from Falcon Cloud Security, by registration ID. The registration ID comes from the newer GCP registration API (cloud-security-registration-google-cloud), not from gcp list, which reads the legacy accounts and has no registration ID. See https://github.com/CrowdStrike/falcon-cli/issues/94.

Give the IDs as arguments, or give "-" to read them from stdin, one per line; IDs from stdin need --yes. The CLI deletes them in batches of 100 and prints a row for each ID: deleted, or failed with the error. When any failed, it exits 1.

```
falcon cloud-registration gcp delete <registration-id>... | - [flags]
```

> [!IMPORTANT]
> This command changes tenant state. It asks for confirmation first; `--yes` skips the prompt and `--dry-run` shows the change without making it. See [Write commands](../guides/write-commands.md).

**Required API scopes**

- Cloud Security Google Cloud Registration: Write

**Examples**

```bash
# Delete a GCP registration
falcon cloud-registration gcp delete <registration-id>

# See what a delete would do, then do it without a prompt
falcon cloud-registration gcp delete <registration-id> <registration-id> --dry-run
falcon cloud-registration gcp delete <registration-id> <registration-id> --yes
```

**Flags**

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--columns` | string |  | Columns to show, comma separated: result, error, registration_id |
| `--dry-run` | bool |  | Print what would change and change nothing |
| `--max-col-width` | int | `50` | Maximum column width before truncation (0 = unlimited; ignored for csv) |
| `--no-headers` | bool |  | Suppress header row (table and csv) |
| `--no-truncate` | bool |  | Disable column value truncation (csv never truncates) |
| `-o, --output` | string | `table` | Output format: table, json, jsonl, toon or csv |
| `-y, --yes` | bool |  | Skip the confirmation prompt |

## falcon cloud-registration gcp list

List the GCP accounts (projects and organizations) registered with Falcon Cloud Security.

--limit is the number of accounts to return (30 by default; set page_size in the config to change it), and --all returns every one. The CLI fetches the pages itself. When more accounts are registered and stdout is a terminal or AI_AGENT is set, a note on stderr says how many.

```
falcon cloud-registration gcp list [flags]
```

**Required API scopes**

- CSPM registration: Read

**Examples**

```bash
# The first accounts (30 by default; set page_size in the config to change it)
falcon cloud-registration gcp list

# Every registered account, as JSON
falcon cloud-registration gcp list --all --output json
```

**Flags**

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--all` | bool |  | Return every result (narrow with a filter first: this can be many pages) |
| `--columns` | string |  | Columns to show, comma separated: display_name, parent_type, cspm, status, parent_id |
| `--grep` | string |  | Case-insensitive substring match across all columns |
| `--limit` | int64 |  | Number of results to return (default: page_size in the config, FALCON_PAGE_SIZE, or 30) |
| `--max-col-width` | int | `50` | Maximum column width before truncation (0 = unlimited; ignored for csv) |
| `--no-headers` | bool |  | Suppress header row (table and csv) |
| `--no-truncate` | bool |  | Disable column value truncation (csv never truncates) |
| `-o, --output` | string | `table` | Output format: table, json, jsonl, toon or csv |
| `--sort-by` | string |  | Sort by column name (prefix with - for descending, e.g. -display_name) |

## falcon cloud-registration oci

List, register, and delete OCI (Oracle Cloud) account registrations.

**Required API scopes**

- Cloud Security OCI Registration: Read
- Cloud Security OCI Registration: Write

## falcon cloud-registration oci create

Register a new OCI tenancy with Falcon Cloud Security.

```
falcon cloud-registration oci create [flags]
```

> [!IMPORTANT]
> This command changes tenant state. It asks for confirmation first; `--yes` skips the prompt and `--dry-run` shows the change without making it. See [Write commands](../guides/write-commands.md).

**Required API scopes**

- Cloud Security OCI Registration: Write

**Examples**

```bash
# Register an OCI tenancy
falcon cloud-registration oci create --tenancy-ocid <ocid> --home-region us-ashburn-1 --user-email admin@example.com
```

**Flags**

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--dry-run` | bool |  | Print what would change and change nothing |
| `--home-region` | string |  | OCI home region (required) |
| `-o, --output` | string | `table` | Output format: table, json, jsonl, toon or csv |
| `--tenancy-ocid` | string |  | OCI tenancy OCID (required) |
| `--user-email` | string |  | User email for notifications (required) |
| `-y, --yes` | bool |  | Skip the confirmation prompt |

## falcon cloud-registration oci delete

Delete one or more OCI tenancy registrations from Falcon Cloud Security, by registration ID, as oci list shows it.

Give the IDs as arguments, or give "-" to read them from stdin, one per line; IDs from stdin need --yes. The CLI deletes them in batches of 100 and prints a row for each ID: deleted, or failed with the error. When any failed, it exits 1.

```
falcon cloud-registration oci delete <registration-id>... | - [flags]
```

> [!IMPORTANT]
> This command changes tenant state. It asks for confirmation first; `--yes` skips the prompt and `--dry-run` shows the change without making it. See [Write commands](../guides/write-commands.md).

**Required API scopes**

- Cloud Security OCI Registration: Write

**Examples**

```bash
# Delete an OCI tenancy registration
falcon cloud-registration oci delete <registration-id>

# See what a delete would do, then do it without a prompt
falcon cloud-registration oci delete <registration-id> <registration-id> --dry-run
falcon cloud-registration oci delete <registration-id> <registration-id> --yes
```

**Flags**

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--columns` | string |  | Columns to show, comma separated: result, error, registration_id |
| `--dry-run` | bool |  | Print what would change and change nothing |
| `--max-col-width` | int | `50` | Maximum column width before truncation (0 = unlimited; ignored for csv) |
| `--no-headers` | bool |  | Suppress header row (table and csv) |
| `--no-truncate` | bool |  | Disable column value truncation (csv never truncates) |
| `-o, --output` | string | `table` | Output format: table, json, jsonl, toon or csv |
| `-y, --yes` | bool |  | Skip the confirmation prompt |

## falcon cloud-registration oci list

List the OCI tenancies registered with Falcon Cloud Security.

--limit is the number of tenancies to return (30 by default; set page_size in the config to change it), and --all returns every one. The CLI fetches the pages itself. When more tenancies are registered and stdout is a terminal or AI_AGENT is set, a note on stderr says how many.

```
falcon cloud-registration oci list [flags]
```

**Required API scopes**

- Cloud Security OCI Registration: Read

**Examples**

```bash
# The first tenancies (30 by default; set page_size in the config to change it)
falcon cloud-registration oci list

# Every registered tenancy, as JSON
falcon cloud-registration oci list --all --output json
```

**Flags**

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--all` | bool |  | Return every result (narrow with a filter first: this can be many pages) |
| `--columns` | string |  | Columns to show, comma separated: home_region, status, registration_id |
| `--grep` | string |  | Case-insensitive substring match across all columns |
| `--limit` | int64 |  | Number of results to return (default: page_size in the config, FALCON_PAGE_SIZE, or 30) |
| `--max-col-width` | int | `50` | Maximum column width before truncation (0 = unlimited; ignored for csv) |
| `--no-headers` | bool |  | Suppress header row (table and csv) |
| `--no-truncate` | bool |  | Disable column value truncation (csv never truncates) |
| `-o, --output` | string | `table` | Output format: table, json, jsonl, toon or csv |
| `--sort-by` | string |  | Sort by column name (prefix with - for descending, e.g. -home_region) |

<!-- END GENERATED -->
