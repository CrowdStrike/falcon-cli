<!-- BEGIN GENERATED: edit the command help in pkg/cmd, then run `make docs` -->
# falcon risks

Search and analyze cloud security risks.

**Required API scopes**

- Cloud Security API Risks: Read

**Examples**

```bash
# List cloud risks with high severity
falcon risks list --filter "severity:'High'"

# Output as JSON
falcon risks list --output json
```

## Commands

| Command | Description |
|---------|-------------|
| [`falcon risks list`](#falcon-risks-list) | List cloud risks |

All commands also take the [global flags](README.md#global-flags).

## falcon risks list

List cloud security risks across your cloud accounts.

```
falcon risks list [flags]
```

**Required API scopes**

- Cloud Security API Risks: Read

**Examples**

```bash
# List cloud risks
falcon risks list

# Filter by severity (values: Low, Medium, High, Critical — title case)
falcon risks list --filter "severity:'High'"
falcon risks list --filter "severity:'Critical'"

# Filter by cloud provider — use --grep (the cloud_provider filter field is not reliable)
falcon risks list --grep aws
falcon risks list --output json | jq '[.[] | select(.provider == "aws")]'

# Sort descending (note: pipe separator, not dot)
falcon risks list --sort "severity|desc" --limit 50

# Fetch every critical risk
falcon risks list --all --filter "severity:'Critical'"
```

**Flags**

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--all` | bool |  | Fetch every page of results; --limit then sets the page size (default: the API maximum) |
| `--columns` | string |  | Comma-separated list of columns to display (e.g. id,name,provider) |
| `--filter` | string |  | FQL filter expression (e.g. "severity:'HIGH'") |
| `--grep` | string |  | Case-insensitive substring match across all columns |
| `--limit` | int64 | `100` | Maximum number of results to return |
| `--max-col-width` | int | `50` | Maximum column width before truncation (0 = unlimited; ignored for csv) |
| `--no-headers` | bool |  | Suppress header row (table and csv) |
| `--no-truncate` | bool |  | Disable column value truncation (csv never truncates) |
| `--offset` | int64 |  | Starting offset for results |
| `-o, --output` | string | `table` | Output format: table, json, jsonl, toon or csv |
| `--sort` | string |  | Sort expression (e.g. "severity\|desc") |
| `--sort-by` | string |  | Sort by column name (prefix with - for descending, e.g. -region) |

<!-- END GENERATED -->
