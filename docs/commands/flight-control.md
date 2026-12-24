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
| `--columns` | string |  | Comma-separated list of columns to display (e.g. id,name,provider) |
| `--max-col-width` | int | `50` | Maximum column width before truncation (0 = unlimited; ignored for csv) |
| `--no-headers` | bool |  | Suppress header row (table and csv) |
| `--no-truncate` | bool |  | Disable column value truncation (csv never truncates) |
| `-o, --output` | string | `table` | Output format: table, json, jsonl, toon or csv |

## falcon flight-control list

List every Flight Control child CID that the parent-CID API client can access, in the order the API returns them. Use a CID from this list with --member-cid (or FALCON_MEMBER_CID) to run other commands against that child.

Use --sort-by to order by a column, such as name or status.

```
falcon flight-control list [flags]
```

**Required API scopes**

- Flight Control: Read

**Examples**

```bash
# List all child CIDs
falcon flight-control list

# Find a child by name
falcon flight-control list --grep acme

# Sort by name
falcon flight-control list --sort-by name

# Only the CIDs, for scripts
falcon flight-control list --columns cid --no-headers
```

**Flags**

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--columns` | string |  | Comma-separated list of columns to display (e.g. id,name,provider) |
| `--grep` | string |  | Case-insensitive substring match across all columns |
| `--max-col-width` | int | `50` | Maximum column width before truncation (0 = unlimited; ignored for csv) |
| `--no-headers` | bool |  | Suppress header row (table and csv) |
| `--no-truncate` | bool |  | Disable column value truncation (csv never truncates) |
| `-o, --output` | string | `table` | Output format: table, json, jsonl, toon or csv |
| `--sort-by` | string |  | Sort by column name (prefix with - for descending, e.g. -region) |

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
CID the API client can't access fails at the token request; run `falcon flight-control list` to list the ones it can.
