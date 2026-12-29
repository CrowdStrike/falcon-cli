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

--limit is the number of findings to return (30 by default; set page_size in the config to change it), and --all returns every match. The CLI fetches the pages itself and stops as soon as it has enough, so there is no page token to pass between calls. When more findings match and stdout is a terminal or AI_AGENT is set, a note on stderr says how many.

A walk of more than 10,000 findings prints a warning on stderr and goes on; press Ctrl-C to stop it.

```
falcon iom list [flags]
```

**Required API scopes**

- Cloud Security API Detections: Read

**Examples**

```bash
# The first IOM findings (30 by default; set page_size in the config to change it)
falcon iom list

# The first 500 high-severity findings
falcon iom list --filter "severity:'high'" --limit 500

# Every high-severity finding, as JSON lines
falcon iom list --all --filter "severity:'high'" --output jsonl
```

**Flags**

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--all` | bool |  | Return every result (narrow with a filter first: this can be many pages) |
| `--columns` | string |  | Columns to show, comma separated: id, rule_id, severity, resource_id, status, created |
| `--filter` | string |  | FQL filter expression (e.g. "severity:'HIGH'") |
| `--grep` | string |  | Case-insensitive substring match across all columns |
| `--limit` | int64 |  | Number of results to return (default: page_size in the config, FALCON_PAGE_SIZE, or 30) |
| `--max-col-width` | int | `50` | Maximum column width before truncation (0 = unlimited; ignored for csv) |
| `--no-headers` | bool |  | Suppress header row (table and csv) |
| `--no-truncate` | bool |  | Disable column value truncation (csv never truncates) |
| `-o, --output` | string | `table` | Output format: table, json, jsonl, toon or csv |
| `--sort` | string |  | Sort expression (e.g. "severity\|desc") |
| `--sort-by` | string |  | Sort by column name (prefix with - for descending, e.g. -severity) |

<!-- END GENERATED -->
