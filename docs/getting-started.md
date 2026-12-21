# Getting started

## 1. Install the CLI

See [Installation](install.md), then check that it runs:

```bash
falcon version
```

## 2. Create an API client

In the Falcon console, open **Support and resources** > **Resources and tools** > **Client Management** and create an
API client. Give it the scopes of the commands you plan to run: each command lists them under **Required API
scopes** in `falcon <command> --help` and in the [command reference](commands/README.md). For example, `hosts list`
needs **Hosts: Read**.

## 3. Save the credentials

```bash
falcon auth config
```

Leave the profile blank to save the global settings. Then choose where to keep the client secret (the config file or
the OS keychain), and enter the client ID and secret. The CID and member CID are optional, and the cloud defaults to
`autodiscover`. The settings are saved to `~/.falcon/config.yaml`. See [Configuration](guides/configuration.md) for
profiles, environment variables and the other settings.

## 4. Run a command

```bash
# List Linux hosts
falcon hosts list --filter "platform_name:'Linux'"

# The same, as JSON for scripts
falcon hosts list --filter "platform_name:'Linux'" --output json

# Fetch every page of cloud assets
falcon cloud-assets list --all
```

Commands that change tenant state ask for confirmation first; see [Write commands](guides/write-commands.md).

## Next steps

- [Command reference](commands/README.md)
- [Output formats](guides/output.md) and [pagination](guides/pagination.md)
- [Errors and exit codes](guides/exit-codes.md)
