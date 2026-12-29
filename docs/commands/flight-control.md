<!-- BEGIN GENERATED: edit the command help in pkg/cmd, then run `make docs` -->
# falcon flight-control

List and describe the Falcon Flight Control (MSSP) child CIDs that the parent-CID API client can access.

To run any other command against a child CID, pass its CID with --member-cid or FALCON_MEMBER_CID. These commands always authenticate as the parent CID and ignore the member CID, so they work even when it is wrong.

**Required API scopes**

- Flight Control: Read

**Examples**

```bash
# List the child CIDs this API client can access
falcon flight-control list

# Describe one child CID
falcon flight-control get 0123456789abcdef0123456789abcdef

# Run a command against that child CID
falcon hosts list --member-cid 0123456789abcdef0123456789abcdef
```

## Commands

| Command | Description |
|---------|-------------|
| [`falcon flight-control get`](#falcon-flight-control-get) | Describe child CIDs |
| [`falcon flight-control list`](#falcon-flight-control-list) | List the child CIDs visible to this API client |

All commands also take the [global flags](README.md#global-flags).

## falcon flight-control get

Describe one or more Flight Control child CIDs. Give the CIDs as arguments, or give "-" to read them from stdin, one per line. A CID may be pasted as the Falcon console shows it, in any case and with its checksum suffix.

The command prints the child CIDs it found. If any CID is not a child this API client can access, it then fails and names those CIDs.

```
falcon flight-control get <cid>... | - [flags]
```

**Required API scopes**

- Flight Control: Read

**Examples**

```bash
# Describe a child CID
falcon flight-control get 0123456789abcdef0123456789abcdef

# Describe several, as JSON
falcon flight-control get <cid> <cid> --output json
```

**Flags**

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--columns` | string |  | Columns to show, comma separated: name, status, checksum, parent_cid, domains, child_cid |
| `--max-col-width` | int | `50` | Maximum column width before truncation (0 = unlimited; ignored for csv) |
| `--no-headers` | bool |  | Suppress header row (table and csv) |
| `--no-truncate` | bool |  | Disable column value truncation (csv never truncates) |
| `-o, --output` | string | `table` | Output format: table, json, jsonl, toon or csv |

## falcon flight-control list

List the Flight Control child CIDs that the parent-CID API client can access, in the order the API returns them. Use a CID from this list with --member-cid (or FALCON_MEMBER_CID) to run other commands against that child.

--limit is the number of child CIDs to return (30 by default; set page_size in the config to change it), and --all returns every one. The CLI fetches the pages itself and stops as soon as it has enough, so there is no offset to pass between calls. When more child CIDs exist and stdout is a terminal or AI_AGENT is set, a note on stderr says how many. A walk of more than 10,000 child CIDs prints a warning on stderr and goes on; press Ctrl-C to stop it.

Use --sort-by to order the results by a column, such as name or status. It sorts only the results returned, so use it with --all to sort every child CID.

```
falcon flight-control list [flags]
```

**Required API scopes**

- Flight Control: Read

**Examples**

```bash
# List child CIDs
falcon flight-control list

# Find a child by name among all of them
falcon flight-control list --all --grep acme

# Every child CID, sorted by name
falcon flight-control list --all --sort-by name

# Only the CIDs, for scripts
falcon flight-control list --all --columns child_cid --no-headers
```

**Flags**

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--all` | bool |  | Return every result (narrow with a filter first: this can be many pages) |
| `--columns` | string |  | Columns to show, comma separated: name, status, checksum, parent_cid, domains, child_cid |
| `--grep` | string |  | Case-insensitive substring match across all columns |
| `--limit` | int64 |  | Number of results to return (default: page_size in the config, FALCON_PAGE_SIZE, or 30) |
| `--max-col-width` | int | `50` | Maximum column width before truncation (0 = unlimited; ignored for csv) |
| `--no-headers` | bool |  | Suppress header row (table and csv) |
| `--no-truncate` | bool |  | Disable column value truncation (csv never truncates) |
| `-o, --output` | string | `table` | Output format: table, json, jsonl, toon or csv |
| `--sort-by` | string |  | Sort by column name (prefix with - for descending, e.g. -name) |

<!-- END GENERATED -->

## Using a child CID

With an API client created in a Flight Control parent CID, you can run any command against a child CID by passing its
CID as the member CID:

```bash
# List the child CIDs this API client can access
falcon flight-control list

# Run a command against one child CID
falcon hosts list --member-cid <CHILD_CID>

# Or set it once for the shell session
export FALCON_MEMBER_CID=<CHILD_CID>
```

`falcon flight-control list` and `get` always authenticate as the parent CID, so they still work when the configured
member CID is wrong.

The member CID, and each CID given to `get`, is normalized before use: it is lowercased and the two-character checksum
suffix the Falcon console shows (for example `...cdef-1a`) is removed, so you can paste a CID exactly as copied. A member
CID the API client can't access fails at the token request; run `falcon flight-control list --all` to list the ones it can.
