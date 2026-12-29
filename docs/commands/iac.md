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
falcon iac list --filter "severity:'High'"
```

## Commands

| Command | Description |
|---------|-------------|
| [`falcon iac list`](#falcon-iac-list) | List IaC detections |

All commands also take the [global flags](README.md#global-flags).

## falcon iac list

List Infrastructure-as-Code security detections.

--limit is the number of detections to return (30 by default; set page_size in the config to change it), and --all returns every match. The CLI fetches the pages itself. When more detections match and stdout is a terminal or AI_AGENT is set, a note on stderr says how many.

The API can read only the first 10,000 matches: when more match, --all and a --limit above 10,000 fail before they print anything. Narrow --filter to see the rest.

```
falcon iac list [flags]
```

**Required API scopes**

- Infrastructure as Code (IaC): Read

**Examples**

```bash
# The first detections (30 by default; set page_size in the config to change it)
falcon iac list

# Output as JSON
falcon iac list --output json

# Grep for terraform findings
falcon iac list --grep terraform

# Every high severity detection, then grep across all of them
falcon iac list --all --filter "severity:'High'" --grep terraform
```

**Flags**

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--all` | bool |  | Return every result (narrow with a filter first: this can be many pages) |
| `--columns` | string |  | Columns to show, comma separated: resource_type, file, line, rule_id, last_detected, detection_uuid |
| `--filter` | string |  | FQL filter expression (e.g. "severity:'HIGH'") |
| `--grep` | string |  | Case-insensitive substring match across all columns |
| `--limit` | int64 |  | Number of results to return (default: page_size in the config, FALCON_PAGE_SIZE, or 30) |
| `--max-col-width` | int | `50` | Maximum column width before truncation (0 = unlimited; ignored for csv) |
| `--no-headers` | bool |  | Suppress header row (table and csv) |
| `--no-truncate` | bool |  | Disable column value truncation (csv never truncates) |
| `-o, --output` | string | `table` | Output format: table, json, jsonl, toon or csv |
| `--sort-by` | string |  | Sort by column name (prefix with - for descending, e.g. -resource_type) |

<!-- END GENERATED -->
