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

--limit is the number of assets to return (30 by default; set page_size in the config to change it), and --all returns every match. The CLI fetches the pages itself and stops as soon as it has enough, so there is no page token to pass between calls. When more assets match and stdout is a terminal or AI_AGENT is set, a note on stderr says how many.

A walk of more than 10,000 assets prints a warning on stderr and goes on; press Ctrl-C to stop it.

```
falcon cloud-assets list [flags]
```

**Required API scopes**

- Cloud Security API Assets: Read

**Examples**

```bash
# The first cloud assets (30 by default; set page_size in the config to change it)
falcon cloud-assets list

# The first 500 AWS assets
falcon cloud-assets list --filter "cloud_provider:'aws'" --limit 500

# Show only specific columns
falcon cloud-assets list --columns name,type,provider,region

# Client-side grep and sort
falcon cloud-assets list --grep kubernetes --sort-by region

# JSON output for jq
falcon cloud-assets list --output jsonl | jq '.resource_type'

# Every AWS asset, then grep and sort across all of them
falcon cloud-assets list --all --filter "cloud_provider:'aws'" --grep kubernetes --sort-by region
```

**Flags**

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--all` | bool |  | Return every result (narrow with a filter first: this can be many pages) |
| `--columns` | string |  | Columns to show, comma separated: id, name, type, provider, region, account |
| `--filter` | string |  | FQL filter expression (e.g. "severity:'HIGH'") |
| `--grep` | string |  | Case-insensitive substring match across all columns |
| `--limit` | int64 |  | Number of results to return (default: page_size in the config, FALCON_PAGE_SIZE, or 30) |
| `--max-col-width` | int | `50` | Maximum column width before truncation (0 = unlimited; ignored for csv) |
| `--no-headers` | bool |  | Suppress header row (table and csv) |
| `--no-truncate` | bool |  | Disable column value truncation (csv never truncates) |
| `-o, --output` | string | `table` | Output format: table, json, jsonl, toon or csv |
| `--sort` | string |  | Sort expression (e.g. "severity\|desc") |
| `--sort-by` | string |  | Sort by column name (prefix with - for descending, e.g. -name) |

<!-- END GENERATED -->
