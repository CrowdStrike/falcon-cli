# CrowdStrike Falcon CLI

A command-line interface for working with the CrowdStrike Falcon platform.

## Description

The CrowdStrike Falcon CLI provides terminal access to Falcon platform APIs. It supports querying and managing cloud security posture (assets, risks, misconfigurations, compliance, Kubernetes resources, IaC scanning, vulnerabilities, and suppression rules), querying Falcon sensor hosts, managing Falcon users and their roles, and authenticating across multiple Falcon clouds and tenants.

Credentials are stored in `~/.falcon/config.yaml` with named profile support, and the client secret can be kept in the OS keychain instead. Environment variables prefixed with `FALCON_` are also supported.

## Falcon API Permissions

The CLI requires a CrowdStrike API client with appropriate scopes for the commands you intend to use. Each command lists the scopes it needs under **Required API scopes** in `falcon <command> --help` and in the [command reference](docs/commands/README.md).

## Usage

See the [documentation](docs/index.md) for [getting started](docs/getting-started.md), the [command reference](docs/commands/README.md), and guides to [configuration](docs/guides/configuration.md), [output formats](docs/guides/output.md) and [pagination](docs/guides/pagination.md).

```bash
# Configure credentials interactively
falcon auth config

# List cloud assets
falcon cloud-assets list

# Fetch every page of results, not just the first
falcon cloud-assets list --all

# View cloud security risks
falcon risks list

# List Kubernetes clusters
falcon kubernetes clusters

# List hosts (requires the Hosts: Read scope)
falcon hosts list --filter "platform_name:'Linux'"

# List Falcon users
falcon users list

# Reveal a sensor maintenance token (the audit message is required)
falcon maintenance-token get --device-id <aid> --audit-message "INC-1234 reinstall"
```

## Installation

On Linux and macOS:

```bash
curl -fsSL https://raw.githubusercontent.com/CrowdStrike/falcon-cli/main/scripts/install.sh | sh
```

On Windows:

```powershell
irm https://raw.githubusercontent.com/CrowdStrike/falcon-cli/main/scripts/install.ps1 | iex
```

The [Releases](https://github.com/CrowdStrike/falcon-cli/releases) page also has `.deb`, `.rpm`, macOS `.pkg` and Windows `.msi` packages. See [Installation](docs/install.md) for each platform, install options, uninstalling, and [building from source](docs/development/building.md).

## Contributing

We welcome contributions that improve the CLI. Please ensure that your contributions pass all CI checks (`make test && make lint`).

See [CONTRIBUTING.md](CONTRIBUTING.md) for details.

## Support

CrowdStrike Falcon CLI is a community-driven, open source project designed to streamline interactions with the CrowdStrike Falcon platform. While not a formal CrowdStrike product, CrowdStrike Falcon CLI is maintained by CrowdStrike and supported in partnership with the open source developer community.

For additional information, please refer to the [SUPPORT.md](SUPPORT.md) file.

## License

See [LICENSE](LICENSE)
