<!-- BEGIN GENERATED: edit the command help in pkg/cmd, then run `make docs` -->
# falcon container-vulnerabilities

Query container image vulnerabilities detected by Falcon.

**Required API scopes**

- Falcon Container Image: Read

**Examples**

```bash
# List container vulnerabilities
falcon container-vulnerabilities list

# Filter by severity
falcon container-vulnerabilities list --filter "severity:'CRITICAL'"
```

## Commands

| Command | Description |
|---------|-------------|
| [`falcon container-vulnerabilities list`](#falcon-container-vulnerabilities-list) | List container vulnerabilities |

All commands also take the [global flags](README.md#global-flags).

## falcon container-vulnerabilities list

List container image vulnerabilities detected by Falcon.

```
falcon container-vulnerabilities list [flags]
```

**Required API scopes**

- Falcon Container Image: Read

**Examples**

```bash
# List all container vulnerabilities
falcon container-vulnerabilities list

# Filter by severity
falcon container-vulnerabilities list --filter "severity:'CRITICAL'"

# Output as JSON
falcon container-vulnerabilities list --output json

# Fetch every critical vulnerability
falcon container-vulnerabilities list --all --filter "severity:'CRITICAL'"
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
| `--max-results` | int64 |  | With --all, stop after this many results (0 = no limit) |
| `--no-headers` | bool |  | Suppress header row (table and csv) |
| `--no-truncate` | bool |  | Disable column value truncation (csv never truncates) |
| `--offset` | int64 |  | Starting offset for results |
| `-o, --output` | string | `table` | Output format: table, json, jsonl, toon or csv |
| `--sort-by` | string |  | Sort by column name (prefix with - for descending, e.g. -region) |

<!-- END GENERATED -->
