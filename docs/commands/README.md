<!-- BEGIN GENERATED: edit the command help in pkg/cmd, then run `make docs` -->
# Command reference

```
falcon <command> <subcommand> [flags]
```

Each page below is also in the terminal: `falcon <command> --help`.

## Cloud Security Commands

| Command | Description |
|---------|-------------|
| [`falcon cloud-assets`](cloud-assets.md) | Manage cloud assets |
| [`falcon cloud-compliance`](cloud-compliance.md) | Inspect cloud compliance posture |
| [`falcon cloud-groups`](cloud-groups.md) | Manage cloud groups |
| [`falcon cloud-policies`](cloud-policies.md) | Manage cloud security policies and rules |
| [`falcon cloud-registration`](cloud-registration.md) | Manage cloud account registrations |
| [`falcon container-vulnerabilities`](container-vulnerabilities.md) | Manage container vulnerabilities |
| [`falcon iac`](iac.md) | Manage Infrastructure-as-Code detections |
| [`falcon image-assessment`](image-assessment.md) | Manage image assessment policies |
| [`falcon iom`](iom.md) | Manage Indicators of Misconfiguration |
| [`falcon kubernetes`](kubernetes.md) | Manage Kubernetes security resources |
| [`falcon risks`](risks.md) | Manage cloud risks |
| [`falcon suppression`](suppression.md) | Manage cloud security suppression rules |

## Platform Commands

| Command | Description |
|---------|-------------|
| [`falcon alerts`](alerts.md) | Work with alerts from every Falcon product |
| [`falcon flight-control`](flight-control.md) | List and describe Flight Control (MSSP) child CIDs |
| [`falcon hosts`](hosts.md) | Query and contain Falcon sensor hosts |
| [`falcon maintenance-token`](maintenance-token.md) | Reveal sensor maintenance (uninstall) tokens |
| [`falcon rtr`](rtr.md) | Run Real Time Response commands on hosts |
| [`falcon users`](users.md) | Manage Falcon users and their roles |

## Additional Commands

| Command | Description |
|---------|-------------|
| [`falcon auth`](auth.md) | Authenticate falcon CLI with CrowdStrike Falcon API |
| [`falcon version`](version.md) | Print the falcon version |

## Global flags

Every command takes these flags.

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--aws-secret-name` | string |  | AWS Secrets Manager secret that holds the settings |
| `--aws-secret-region` | string |  | AWS region of --aws-secret-name |
| `--azure-managed-identity-client-id` | string |  | Client ID of the Azure user-assigned managed identity for --azure-vault-name |
| `--azure-vault-name` | string |  | Azure Key Vault that holds the settings |
| `--base-url` | string |  | Override the Falcon API base URL (e.g. https://api.crowdstrike.com) |
| `-f, --cid` | string |  | The Falcon Customer ID (CID) |
| `-u, --client-id` | string |  | The Falcon API Oauth client ID |
| `-s, --client-secret` | string |  | The Falcon API Oauth client secret |
| `-r, --cloud` | string | `autodiscover` | The Falcon API Cloud Region |
| `--config` | string |  | config file (default is $HOME/.falcon/config.yaml) |
| `--gcp-project-id` | string |  | GCP project whose Secret Manager holds the settings |
| `-m, --member-cid` | string |  | Flight Control (MSSP) child CID to act on |
| `--oci-compartment-id` | string |  | OCID of the compartment of --oci-vault-name |
| `--oci-vault-name` | string |  | OCI Vault that holds the settings |
| `-p, --profile` | string |  | Use a specific profile from your config file |
| `--read-only` | bool |  | Refuse commands that change tenant state (create, update, delete, contain, ...); --dry-run still works |
| `--verbose` | bool |  | Enable verbose logging |
| `--version` | bool |  | Show version |
<!-- END GENERATED -->

## Command names

Commands are named after the resource they manage, not the product that sells it, so they sit directly under
`falcon`. A resource whose name is also used by another Falcon product, or means little on its own, carries a qualifier
such as `cloud-`. The [command map](../development/command-map.md) lists the name of each command, including the
commands that are planned but not built yet.
