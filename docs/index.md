# Falcon CLI documentation

## Using the CLI

- [Installation](install.md)
- [Getting started](getting-started.md)
- [Command reference](commands/README.md): every command, its flags, examples and required API scopes

## Guides

- [Configuration](guides/configuration.md): credentials, the config file, profiles, the OS keychain, cloud vaults, read-only mode, retries
- [Output formats](guides/output.md): table, JSON, JSONL, TOON and CSV; table flags; `--grep` and `--sort-by`
- [Pagination](guides/pagination.md): `--limit` and `--all`, the 10,000-result limit, and the commands that page for you
- [Write commands](guides/write-commands.md): confirmation, `--yes`, `--dry-run` and read-only mode
- [Errors and exit codes](guides/exit-codes.md)
- [Agents and scripts](guides/agents.md): rules for AI agents and scripts; `falcon help agents` prints it

## Contributing

- [Building and testing](development/building.md)
- [Command standard](development/command-standard.md): the rules every command follows
- [Writing docs](development/docs.md): which pages are generated and how to update them
