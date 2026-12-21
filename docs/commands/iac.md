<!-- BEGIN GENERATED: edit the command help in pkg/cmd, then run `make docs` -->
# falcon iac

Query IaC (Infrastructure-as-Code) security detections from Falcon.

**Required API scopes**

- Infrastructure as Code (IaC): Read

**Examples**

```bash
# List IaC detections
falcon iac list

# Filter by severity
falcon iac list --filter "severity:'high'"
```

## Commands

| Command | Description |
|---------|-------------|
| [`falcon iac list`](#falcon-iac-list) | List IaC detections |

All commands also take the [global flags](README.md#global-flags).

## falcon iac list

List Infrastructure-as-Code security detections.

```
falcon iac list [flags]
```

**Required API scopes**

- Infrastructure as Code (IaC): Read

**Examples**

```bash
# List IaC detections
falcon iac list

# Output as JSON
falcon iac list --output json

# Grep for terraform findings
falcon iac list --grep terraform

# Fetch every detection, then grep across all of them
falcon iac list --all --grep terraform
```

**Flags**

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--all` | bool |  | Fetch every page of results; --limit then sets the page size (default: the API maximum) |
| `--columns` | string |  | Comma-separated list of columns to display (e.g. id,name,provider) |
| `--filter` | string |  | FQL filter expression (e.g. "severity:'HIGH'") |
| `--grep` | string |  | Case-insensitive substring match across all columns |
| `--limit` | int64 | `25` | Maximum number of results to return |
| `--max-col-width` | int | `50` | Maximum column width before truncation (0 = unlimited; ignored for csv) |
| `--no-headers` | bool |  | Suppress header row (table and csv) |
| `--no-truncate` | bool |  | Disable column value truncation (csv never truncates) |
| `--offset` | int64 |  | Starting offset for results |
| `-o, --output` | string | `table` | Output format: table, json, jsonl, toon or csv |
| `--sort-by` | string |  | Sort by column name (prefix with - for descending, e.g. -region) |

<!-- END GENERATED -->
