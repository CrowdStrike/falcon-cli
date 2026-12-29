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

--limit is the number of vulnerabilities to return (30 by default; set page_size in the config to change it), and --all returns every match. The CLI fetches the pages itself. When more vulnerabilities match and stdout is a terminal or AI_AGENT is set, a note on stderr says how many.

The API can read only the first 10,000 matches: when more match, --all and a --limit above 10,000 fail before they print anything. Narrow --filter to see the rest.

```
falcon container-vulnerabilities list [flags]
```

**Required API scopes**

- Falcon Container Image: Read

**Examples**

```bash
# The first vulnerabilities (30 by default; set page_size in the config to change it)
falcon container-vulnerabilities list

# Filter by severity
falcon container-vulnerabilities list --filter "severity:'CRITICAL'"

# The first 500, as JSON lines
falcon container-vulnerabilities list --limit 500 --output jsonl

# Every critical vulnerability
falcon container-vulnerabilities list --all --filter "severity:'CRITICAL'"
```

**Flags**

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--all` | bool |  | Return every result (narrow with a filter first: this can be many pages) |
| `--columns` | string |  | Columns to show, comma separated: cve_id, severity, cvss, images_impacted, containers_impacted, remediation |
| `--filter` | string |  | FQL filter expression (e.g. "severity:'HIGH'") |
| `--grep` | string |  | Case-insensitive substring match across all columns |
| `--limit` | int64 |  | Number of results to return (default: page_size in the config, FALCON_PAGE_SIZE, or 30) |
| `--max-col-width` | int | `50` | Maximum column width before truncation (0 = unlimited; ignored for csv) |
| `--no-headers` | bool |  | Suppress header row (table and csv) |
| `--no-truncate` | bool |  | Disable column value truncation (csv never truncates) |
| `-o, --output` | string | `table` | Output format: table, json, jsonl, toon or csv |
| `--sort-by` | string |  | Sort by column name (prefix with - for descending, e.g. -severity) |

<!-- END GENERATED -->
