<!-- BEGIN GENERATED: edit the command help in pkg/cmd, then run `make docs` -->
# falcon maintenance-token

Reveal Falcon sensor maintenance tokens. A maintenance token is needed to uninstall, upgrade, or downgrade a sensor that has uninstall and maintenance protection enabled.

Every reveal is recorded in the Falcon audit log with the message passed in --audit-message.

**Required API scopes**

- Hosts: Read (with --filter)
- Sensor update policies: Write

**Examples**

```bash
# Reveal the maintenance token for one host
falcon maintenance-token get --device-id <aid> --audit-message "INC-1234 sensor reinstall"

# Reveal the bulk maintenance token
falcon maintenance-token get --bulk --audit-message "CHG-42 fleet upgrade"
```

## Commands

| Command | Description |
|---------|-------------|
| [`falcon maintenance-token get`](#falcon-maintenance-token-get) | Reveal maintenance tokens for hosts or the bulk token |

All commands also take the [global flags](README.md#global-flags).

## falcon maintenance-token get

Reveal sensor maintenance (uninstall) tokens.

Choose exactly one target:

- --device-id reveals the token for one or more hosts (AIDs).
- --bulk reveals the CID-wide bulk maintenance token, which works on every host in the CID. Store it with care.
- --filter resolves hosts with a Hosts FQL filter, then reveals a token for each. The command refuses to run if the filter matches more than --max-devices hosts.

--audit-message is required. Falcon records it in the audit log with each reveal, so say why you need the token (for example a ticket number).

With table output and a single target (one --device-id, or --bulk), the command prints only the token so you can capture it in a script. Otherwise it prints a DEVICE_ID / TOKEN table (or CSV with --output csv), or the full records with --output json, jsonl, or toon.

The token itself is never logged, but --verbose prints raw HTTP traffic, which includes the token.

```
falcon maintenance-token get [flags]
```

**Required API scopes**

- Sensor update policies: Write
- Hosts: Read (with --filter)

**Examples**

```bash
# Reveal one host's token and capture it in a variable
TOKEN=$(falcon maintenance-token get --device-id <aid> --audit-message "INC-1234 reinstall")

# Reveal tokens for several hosts
falcon maintenance-token get --device-id <aid1>,<aid2> --audit-message "CHG-42 upgrade"

# Reveal the bulk maintenance token
falcon maintenance-token get --bulk --audit-message "CHG-42 fleet upgrade"

# Reveal tokens for every Windows host in a host group, as JSON
falcon maintenance-token get --filter "platform_name:'Windows'+groups:'<group-id>'" \
--audit-message "CHG-42 upgrade" --output json
```

**Flags**

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--audit-message` | string |  | Reason for the reveal, recorded in the Falcon audit log (required) |
| `--bulk` | bool |  | Reveal the CID-wide bulk maintenance token |
| `--columns` | string |  | Comma-separated list of columns to display (e.g. id,name,provider) |
| `--device-id` | stringSlice |  | One or more host IDs (AIDs) (repeat flag or comma-separated) |
| `--filter` | string |  | Hosts FQL filter that selects the hosts (e.g. "hostname:'web-01'") |
| `--max-col-width` | int | `50` | Maximum column width before truncation (0 = unlimited; ignored for csv) |
| `--max-devices` | int64 | `100` | With --filter, the most hosts to reveal tokens for (1-5000) |
| `--no-headers` | bool |  | Suppress header row (table and csv) |
| `--no-truncate` | bool |  | Disable column value truncation (csv never truncates) |
| `-o, --output` | string | `table` | Output format: table, json, jsonl, toon or csv |

<!-- END GENERATED -->

## Notes

### Output

- With table output and one target (one `--device-id`, or `--bulk`), the command prints only the token, so
  `TOKEN=$(falcon maintenance-token get ...)` works in scripts.
- With more than one host, or with `--filter`, table output is a `DEVICE_ID` / `TOKEN` table. `csv` always prints
  those two columns.
- `json`, `jsonl` and `toon` always print the full records (`device_id`, `seed_id`, `uninstall_token`).
- If any reveal fails, the command prints no tokens and exits with an error that names the host.

`--filter` stops with an error if more than `--max-devices` hosts match (default 100, maximum 5000).

> [!WARNING]
> Tokens are secrets. The CLI never logs them, but `--verbose` prints raw HTTP traffic, and that includes the token in
> the response body. Do not use `--verbose` when you share or keep the output.
