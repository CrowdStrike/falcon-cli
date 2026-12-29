<!-- BEGIN GENERATED: edit the command help in pkg/cmd, then run `make docs` -->
# falcon kubernetes

Query Kubernetes containers, clusters, and images protected by Falcon.

**Required API scopes**

- Falcon Container Image: Read

**Examples**

```bash
# List running containers
falcon kubernetes containers list

# List clusters
falcon kubernetes clusters list
```

## Commands

| Command | Description |
|---------|-------------|
| [`falcon kubernetes clusters`](#falcon-kubernetes-clusters) | Query Kubernetes clusters |
| [`falcon kubernetes clusters list`](#falcon-kubernetes-clusters-list) | List Kubernetes clusters |
| [`falcon kubernetes containers`](#falcon-kubernetes-containers) | Query Kubernetes containers |
| [`falcon kubernetes containers list`](#falcon-kubernetes-containers-list) | List Kubernetes containers |
| [`falcon kubernetes detections`](#falcon-kubernetes-detections) | Query container detections |
| [`falcon kubernetes detections list`](#falcon-kubernetes-detections-list) | List container detections |
| [`falcon kubernetes images`](#falcon-kubernetes-images) | Query container images |
| [`falcon kubernetes images list`](#falcon-kubernetes-images-list) | List container images |

All commands also take the [global flags](README.md#global-flags).

## falcon kubernetes clusters

Query Kubernetes clusters

**Required API scopes**

- Falcon Container Image: Read

## falcon kubernetes clusters list

List Kubernetes clusters monitored by Falcon.

--limit is the number of clusters to return (30 by default; set page_size in the config to change it), and --all returns every match. The CLI fetches the pages itself. When more clusters match and stdout is a terminal or AI_AGENT is set, a note on stderr says how many.

The API can read only the first 10,000 matches: when more match, --all and a --limit above 10,000 fail before they print anything. Narrow --filter to see the rest.

```
falcon kubernetes clusters list [flags]
```

**Required API scopes**

- Falcon Container Image: Read

**Examples**

```bash
# The first clusters (30 by default; set page_size in the config to change it)
falcon kubernetes clusters list

# The first 500 clusters, as JSON lines
falcon kubernetes clusters list --limit 500 --output jsonl

# Every cluster
falcon kubernetes clusters list --all
```

**Flags**

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--all` | bool |  | Return every result (narrow with a filter first: this can be many pages) |
| `--columns` | string |  | Columns to show, comma separated: name, status, k8s_version, cloud, region, cluster_id |
| `--filter` | string |  | FQL filter expression (e.g. "severity:'HIGH'") |
| `--grep` | string |  | Case-insensitive substring match across all columns |
| `--limit` | int64 |  | Number of results to return (default: page_size in the config, FALCON_PAGE_SIZE, or 30) |
| `--max-col-width` | int | `50` | Maximum column width before truncation (0 = unlimited; ignored for csv) |
| `--no-headers` | bool |  | Suppress header row (table and csv) |
| `--no-truncate` | bool |  | Disable column value truncation (csv never truncates) |
| `-o, --output` | string | `table` | Output format: table, json, jsonl, toon or csv |
| `--sort-by` | string |  | Sort by column name (prefix with - for descending, e.g. -name) |

## falcon kubernetes containers

Query Kubernetes containers

**Required API scopes**

- Falcon Container Image: Read

## falcon kubernetes containers list

List Kubernetes containers monitored by Falcon.

--limit is the number of containers to return (30 by default; set page_size in the config to change it), and --all returns every match. The CLI fetches the pages itself. When more containers match and stdout is a terminal or AI_AGENT is set, a note on stderr says how many.

The API can read only the first 10,000 matches: when more match, --all and a --limit above 10,000 fail before they print anything. Narrow --filter to see the rest.

```
falcon kubernetes containers list [flags]
```

**Required API scopes**

- Falcon Container Image: Read

**Examples**

```bash
# The first containers (30 by default; set page_size in the config to change it)
falcon kubernetes containers list

# The first 1000 containers in a cluster
falcon kubernetes containers list --filter "cluster_name:'my-cluster'" --limit 1000

# Every container in a cluster
falcon kubernetes containers list --all --filter "cluster_name:'my-cluster'"
```

**Flags**

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--all` | bool |  | Return every result (narrow with a filter first: this can be many pages) |
| `--columns` | string |  | Columns to show, comma separated: cluster, namespace, image_id, cloud, first_seen, container_id |
| `--filter` | string |  | FQL filter expression (e.g. "severity:'HIGH'") |
| `--grep` | string |  | Case-insensitive substring match across all columns |
| `--limit` | int64 |  | Number of results to return (default: page_size in the config, FALCON_PAGE_SIZE, or 30) |
| `--max-col-width` | int | `50` | Maximum column width before truncation (0 = unlimited; ignored for csv) |
| `--no-headers` | bool |  | Suppress header row (table and csv) |
| `--no-truncate` | bool |  | Disable column value truncation (csv never truncates) |
| `-o, --output` | string | `table` | Output format: table, json, jsonl, toon or csv |
| `--sort-by` | string |  | Sort by column name (prefix with - for descending, e.g. -cluster) |

## falcon kubernetes detections

Query container detections

**Required API scopes**

- Falcon Container Image: Read

## falcon kubernetes detections list

List container security detections with optional FQL filtering.

--limit is the number of detections to return (30 by default; set page_size in the config to change it), and --all returns every match. The CLI fetches the pages itself. This API does not report how many detections match, so there is no note on how many more there are.

The API can read only the first 10,000 matches. When --all or a --limit above 10,000 gets there, the command prints the first 10,000 and then fails, because more may match. Narrow --filter to see the rest.

```
falcon kubernetes detections list [flags]
```

**Required API scopes**

- Falcon Container Image: Read

**Examples**

```bash
# The newest detections (30 by default; set page_size in the config to change it)
falcon kubernetes detections list --sort last_detected.desc

# Filter by severity
falcon kubernetes detections list --filter "severity:'critical'"

# Filter by detection type
falcon kubernetes detections list --filter "detection_type:'malware'"

# Every critical detection
falcon kubernetes detections list --all --filter "severity:'critical'"
```

**Flags**

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--all` | bool |  | Return every result (narrow with a filter first: this can be many pages) |
| `--columns` | string |  | Columns to show, comma separated: name, severity, type, images, containers, last_detected, detection_id |
| `--filter` | string |  | FQL filter expression (e.g. "severity:'HIGH'") |
| `--grep` | string |  | Case-insensitive substring match across all columns |
| `--limit` | int64 |  | Number of results to return (default: page_size in the config, FALCON_PAGE_SIZE, or 30) |
| `--max-col-width` | int | `50` | Maximum column width before truncation (0 = unlimited; ignored for csv) |
| `--no-headers` | bool |  | Suppress header row (table and csv) |
| `--no-truncate` | bool |  | Disable column value truncation (csv never truncates) |
| `-o, --output` | string | `table` | Output format: table, json, jsonl, toon or csv |
| `--sort` | string |  | Sort expression (e.g. "severity\|desc") |
| `--sort-by` | string |  | Sort by column name (prefix with - for descending, e.g. -name) |

## falcon kubernetes images

Query container images

**Required API scopes**

- Falcon Container Image: Read

## falcon kubernetes images list

List container images assessed by Falcon.

--limit is the number of images to return (30 by default; set page_size in the config to change it), and --all returns every match. The CLI fetches the pages itself. When more images match and stdout is a terminal or AI_AGENT is set, a note on stderr says how many.

The API can read only the first 10,000 matches: when more match, --all and a --limit above 10,000 fail before they print anything. Narrow --filter to see the rest.

```
falcon kubernetes images list [flags]
```

**Required API scopes**

- Falcon Container Image: Read

**Examples**

```bash
# The first images (30 by default; set page_size in the config to change it)
falcon kubernetes images list

# Filter by registry
falcon kubernetes images list --filter "registry:'my-registry'"

# Every image in a registry
falcon kubernetes images list --all --filter "registry:'my-registry'"
```

**Flags**

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--all` | bool |  | Return every result (narrow with a filter first: this can be many pages) |
| `--columns` | string |  | Columns to show, comma separated: registry, repository, tag, created, digest |
| `--filter` | string |  | FQL filter expression (e.g. "severity:'HIGH'") |
| `--grep` | string |  | Case-insensitive substring match across all columns |
| `--limit` | int64 |  | Number of results to return (default: page_size in the config, FALCON_PAGE_SIZE, or 30) |
| `--max-col-width` | int | `50` | Maximum column width before truncation (0 = unlimited; ignored for csv) |
| `--no-headers` | bool |  | Suppress header row (table and csv) |
| `--no-truncate` | bool |  | Disable column value truncation (csv never truncates) |
| `-o, --output` | string | `table` | Output format: table, json, jsonl, toon or csv |
| `--sort-by` | string |  | Sort by column name (prefix with - for descending, e.g. -registry) |

<!-- END GENERATED -->
