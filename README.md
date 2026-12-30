# CrowdStrike Falcon CLI

A command-line interface for working with the CrowdStrike Falcon platform.

## Description

The CrowdStrike Falcon CLI gives you terminal access to the Falcon platform APIs. Use it to work with Falcon Cloud
Security and the core platform, such as hosts, alerts, Real Time Response and users, from a shell, a script or a CI
pipeline, across multiple Falcon clouds and tenants.

- [Command reference](docs/commands/README.md): every command, its flags, examples and required API scopes.
- [Documentation](docs/index.md): getting started and guides to configuration, output, paging and write commands.
- [Issues](https://github.com/CrowdStrike/falcon-cli/issues): report a bug or request a command.

## Falcon API Permissions

The CLI uses a Falcon API client ID and client secret. API clients are granted one or more API scopes, and each
command needs the scopes of the APIs it calls.

> [!NOTE]
> Each command lists the scopes it needs under **Required API scopes** in `falcon <command> --help` and in the
> [command reference](docs/commands/README.md).

## Installation

### Packages

Install the package for your platform from the [Releases](https://github.com/CrowdStrike/falcon-cli/releases) page.
Installing a newer package replaces the old one, and your system's package tools can list and remove the CLI like any
other software.

| Platform | Package | Install |
|----------|---------|---------|
| Debian, Ubuntu | `.deb` | `sudo apt install ./falcon-cli_<version>-1_<arch>.deb` |
| RHEL, Fedora | `.rpm` | `sudo dnf install ./falcon-cli-<version>-1.<arch>.rpm` |
| macOS | `.pkg` (Intel and Apple silicon) | Open the pkg, or `sudo installer -pkg falcon-cli-<version>-macos-universal.pkg -target /` |
| Windows | `.msi` (x86_64 and arm64) | Open the MSI; it adds `falcon` to the system `PATH` |

The macOS and Windows installers aren't signed yet. [Installation](docs/install.md) shows how to open them past the
warning, and how to remove each package.

### Install script

Use the install script when a package doesn't fit, such as without administrator rights, in a container or CI job, or
to install into a directory you choose. It downloads the archive for your platform from the latest release, checks it
against the release's checksums, and installs the `falcon` binary.

On Linux and macOS, to `/usr/local/bin`:

```bash
curl -fsSL https://raw.githubusercontent.com/CrowdStrike/falcon-cli/main/scripts/install.sh | sh
```

On Windows, to `%LOCALAPPDATA%\Programs\falcon`, for the current user:

```powershell
irm https://raw.githubusercontent.com/CrowdStrike/falcon-cli/main/scripts/install.ps1 | iex
```

See [Installation](docs/install.md) for the script's options, archives and plain binaries, and
[building from source](docs/development/building.md).

## Quick Start

### Configure

Save the credentials to `~/.falcon/config.yaml`:

```bash
falcon auth config
```

Or set them in the environment:

```bash
export FALCON_CLIENT_ID="your-client-id"
export FALCON_CLIENT_SECRET="your-client-secret"
```

The cloud is detected for you. See [Configuration](docs/guides/configuration.md) for profiles, the OS keychain, cloud
vaults and read-only mode.

### Run

```bash
# List Linux hosts
falcon hosts list --filter "platform_name:'Linux'"

# New critical and high alerts from the last day
falcon alerts list --status new --severity critical,high --since 24h

# Every cloud asset, as JSON lines for jq
falcon cloud-assets list --all --output jsonl
```

See [Getting started](docs/getting-started.md) for a longer walk-through, and [Agents and scripts](docs/guides/agents.md)
(`falcon help agents`) for running the CLI from an AI agent or a script.

## Contributing

We welcome contributions that improve the CLI. Please ensure that your contributions pass all CI checks (`make test && make lint`).

See [CONTRIBUTING.md](CONTRIBUTING.md) for details.

## Support

CrowdStrike Falcon CLI is a community-driven, open source project designed to streamline interactions with the CrowdStrike Falcon platform. While not a formal CrowdStrike product, CrowdStrike Falcon CLI is maintained by CrowdStrike and supported in partnership with the open source developer community.

For additional information, please refer to the [SUPPORT.md](SUPPORT.md) file.

## License

See [LICENSE](LICENSE)
