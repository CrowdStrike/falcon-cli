<!-- BEGIN GENERATED: edit the command help in pkg/cmd, then run `make docs` -->
# falcon cloud-assets

Query and retrieve CSPM cloud assets.

**Required API scopes**

- Cloud Security API Assets: Read

**Examples**

```bash
# List cloud assets
falcon cloud-assets list

# Filter by cloud provider
falcon cloud-assets list --filter "cloud_provider:'aws'"
```

## Commands

| Command | Description |
|---------|-------------|
| [`falcon cloud-assets list`](#falcon-cloud-assets-list) | List cloud assets |

All commands also take the [global flags](README.md#global-flags).

## falcon cloud-assets list

List CSPM cloud assets across your cloud accounts.

```
falcon cloud-assets list [flags]
```

**Required API scopes**

- Cloud Security API Assets: Read

**Examples**

```bash
# List cloud assets
falcon cloud-assets list

# Filter by cloud provider
falcon cloud-assets list --filter "cloud_provider:'aws'"

# Show only specific columns
falcon cloud-assets list --columns name,type,provider,region

# Client-side grep and sort
falcon cloud-assets list --grep kubernetes --sort-by region

# JSON output for jq
falcon cloud-assets list --output jsonl | jq '.resource_type'

# Fetch every AWS asset, not just the first page
falcon cloud-assets list --all --filter "cloud_provider:'aws'"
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
