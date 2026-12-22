<!-- BEGIN GENERATED: edit the command help in pkg/cmd, then run `make docs` -->
# falcon kubernetes

Query Kubernetes containers, clusters, and images protected by Falcon.

**Required API scopes**

- Falcon Container Image: Read

**Examples**

```bash
# List running containers
falcon kubernetes containers

# List clusters
falcon kubernetes clusters
```

## Commands

| Command | Description |
|---------|-------------|
| [`falcon kubernetes clusters`](#falcon-kubernetes-clusters) | List Kubernetes clusters |
| [`falcon kubernetes containers`](#falcon-kubernetes-containers) | List Kubernetes containers |
| [`falcon kubernetes detections`](#falcon-kubernetes-detections) | List container detections |
| [`falcon kubernetes images`](#falcon-kubernetes-images) | List container images |

All commands also take the [global flags](README.md#global-flags).

## falcon kubernetes clusters

List Kubernetes clusters monitored by Falcon.

```
falcon kubernetes clusters [flags]
```

**Required API scopes**

- Falcon Container Image: Read

**Examples**

```bash
# List clusters
falcon kubernetes clusters

# Fetch every cluster
falcon kubernetes clusters --all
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

## falcon kubernetes containers

List Kubernetes containers monitored by Falcon.

```
falcon kubernetes containers [flags]
```

**Required API scopes**

- Falcon Container Image: Read

**Examples**

```bash
# List containers
falcon kubernetes containers

# Filter by cluster
falcon kubernetes containers --filter "cluster_name:'my-cluster'"

# Fetch every container in a cluster
falcon kubernetes containers --all --filter "cluster_name:'my-cluster'"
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

## falcon kubernetes detections

List container security detections with optional FQL filtering.

```
falcon kubernetes detections [flags]
```

**Required API scopes**

- Falcon Container Image: Read

**Examples**

```bash
# List all container detections
falcon kubernetes detections

# Filter by severity
falcon kubernetes detections --filter "severity:'critical'"

# Filter by detection type
falcon kubernetes detections --filter "detection_type:'malware'"

# Fetch every critical detection
falcon kubernetes detections --all --filter "severity:'critical'"
```

**Flags**

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--all` | bool |  | Fetch every page of results; --limit then sets the page size (default: the API maximum) |
| `--columns` | string |  | Comma-separated list of columns to display (e.g. id,name,provider) |
| `--filter` | string |  | FQL filter expression (e.g. "severity:'HIGH'") |
| `--limit` | int64 | `100` | Maximum number of results to return |
| `--max-col-width` | int | `50` | Maximum column width before truncation (0 = unlimited; ignored for csv) |
| `--max-results` | int64 |  | With --all, stop after this many results (0 = no limit) |
| `--no-headers` | bool |  | Suppress header row (table and csv) |
| `--no-truncate` | bool |  | Disable column value truncation (csv never truncates) |
| `--offset` | int64 |  | Starting offset for results |
| `-o, --output` | string | `table` | Output format: table, json, jsonl, toon or csv |
| `--sort` | string |  | Sort expression (e.g. "severity\|desc") |

## falcon kubernetes images

List container images assessed by Falcon.

```
falcon kubernetes images [flags]
```

**Required API scopes**

- Falcon Container Image: Read

**Examples**

```bash
# List container images
falcon kubernetes images

# Filter by registry
falcon kubernetes images --filter "registry:'my-registry'"

# Fetch every image in a registry
falcon kubernetes images --all --filter "registry:'my-registry'"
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
