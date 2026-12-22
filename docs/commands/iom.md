<!-- BEGIN GENERATED: edit the command help in pkg/cmd, then run `make docs` -->
# falcon iom

Query and retrieve IOM (Indicators of Misconfiguration) findings.

**Required API scopes**

- Cloud Security API Detections: Read

**Examples**

```bash
# List IOM findings
falcon iom list

# Filter by severity
falcon iom list --filter "severity:'high'"
```

## Commands

| Command | Description |
|---------|-------------|
| [`falcon iom list`](#falcon-iom-list) | List IOM findings |

All commands also take the [global flags](README.md#global-flags).

## falcon iom list

List IOM (Indicators of Misconfiguration) findings.

```
falcon iom list [flags]
```

**Required API scopes**

- Cloud Security API Detections: Read

**Examples**

```bash
# List IOM findings
falcon iom list

# Filter by severity
falcon iom list --filter "severity:'high'"

# Fetch every matching finding
falcon iom list --all --filter "severity:'high'"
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
