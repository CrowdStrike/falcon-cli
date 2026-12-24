# Configuration

The CLI needs a CrowdStrike API client: an OAuth2 client ID and secret. Create one in the Falcon console under
**Support and resources** > **Resources and tools** > **Client Management**, and give it the scopes of the commands you
plan to run.
Each command lists its scopes in `falcon <command> --help` and in the [command reference](../commands/README.md).

## Credentials

Save them in the config file with `falcon auth config`, which prompts for each setting:

```bash
falcon auth config
```

Or pass them as flags, which answer the prompts:

```bash
falcon auth config --client-id <YOUR_CLIENT_ID> --client-secret <YOUR_CLIENT_SECRET>
```

Or set environment variables, which are never saved:

```bash
export FALCON_CLIENT_ID=<YOUR_CLIENT_ID>
export FALCON_CLIENT_SECRET=<YOUR_CLIENT_SECRET>
```

The client secret can also be kept in the OS keychain (see [Client secret in the OS keychain](#client-secret-in-the-os-keychain)),
and every setting can come from a cloud vault (see [Settings from a cloud vault](#settings-from-a-cloud-vault)).

## Config file

The `falcon` section holds the global settings. Profiles are optional, and each one holds only the settings that
differ from the global ones:

```yaml
falcon:
  client_id: <CLIENT_ID>
  client_secret: <CLIENT_SECRET>
  cloud: autodiscover
  default_profile: prod-eu   # optional
prod-eu:                     # optional
  cloud: eu-1
```

The settings are `client_id`, `client_secret`, `credential_store`, `cid`, `member_cid`, `cloud`, `base_url`,
`page_size` and `read_only`, plus the vault settings in [Settings from a cloud vault](#settings-from-a-cloud-vault).

The file can also be JSON, TOML or INI, chosen by its extension. Without `--config`, the CLI uses the first of
`config.yaml`, `config.yml`, `config.json`, `config.toml`, `config.ini` and `config` (read as YAML) in `~/.falcon`.
The same settings in INI:

```ini
[falcon]
client_id = <CLIENT_ID>
client_secret = <CLIENT_SECRET>
default_profile = prod-eu

[prod-eu]
cloud = eu-1
```

## Profiles and precedence

The profile comes from `--profile`, then `FALCON_PROFILE`, then `default_profile`. With none of them set, or with
`--profile ""` or `--profile falcon`, only the global settings are used. A profile that isn't in the file is an error.

Each setting comes from the first of these that sets it: the flag (`--cloud`), the environment variable
(`FALCON_CLOUD`), the cloud vault when `credential_store` is `vault`, the selected profile, then the global settings.

> [!NOTE]
> A profile inherits every setting it doesn't set, including the credentials and `member_cid`. If the global settings
> set `member_cid`, every profile acts on that child tenant unless it sets its own, or `member_cid: ""` to use the
> parent.

## Saving with `auth config`

`falcon auth config` saves the global settings. `falcon auth config <profile>` saves to that profile, where a setting
left blank is removed so that the profile inherits it. Other sections and keys in the file are kept, and the file is
written with mode 0600.

An existing file keeps its format. With no config file yet, `auth config` creates `~/.falcon/config.yaml`, or another
format with `--config-format json`, `toml` or `ini`. YAML files keep their comments; JSON, TOML and INI files are
rewritten, so their comments are lost and their keys are sorted. Flags such as `--client-id` answer their prompt;
environment variables are never saved.

## Client secret in the OS keychain

By default the client secret is saved in the config file. To keep it in the OS keychain instead (the macOS Keychain,
the Windows Credential Manager, or the Linux Secret Service, such as GNOME Keyring or KWallet), choose `keychain` when
`auth config` asks where to store the client secret, or pass `--credential-store keychain`:

```bash
falcon auth config --client-id <YOUR_CLIENT_ID> --client-secret <YOUR_CLIENT_SECRET> --credential-store keychain
```

The config file then no longer holds the secret. Instead, `credential_store: keychain` tells the CLI to read it from
the keychain:

```yaml
falcon:
  client_id: <CLIENT_ID>
  credential_store: keychain
```

The secret is stored under the service `falcon-cli`, with the section name as the account: `falcon` for the global
settings, or the profile name in lower case. When a command needs the secret and no `--client-secret`,
`FALCON_CLIENT_SECRET` or `client_secret` sets one, it reads the keychain. If the entry is missing, the command fails
with exit code `4`. A call to the keychain that hasn't answered within 60 seconds fails, so a keychain that waits for an
unlock prompt can't hang the CLI. Commands that don't need credentials, such as `version` and `auth config`, never read
it.

A profile inherits `client_secret` and `credential_store` from the global settings together: a profile that sets
either one inherits neither. So a profile can keep its secret in the keychain while the global one is in the file, or
the other way around. To make a profile use the global secret again, run `falcon auth config <profile>` and leave the
secret blank; that also deletes the profile's keychain entry.

Without a terminal and without `--credential-store`, `auth config` keeps the store a section already uses. To move an
existing secret, change the store without giving a secret: `falcon auth config --credential-store keychain` moves the
global secret from the file to the keychain, and `--credential-store file` moves it back. If the keychain can't be used
(for example, on a Linux host without a Secret Service), `auth config` fails and the file is not changed.

> [!NOTE]
> On macOS the CLI reaches the Keychain through `/usr/bin/security`, so the Keychain item trusts that tool, not
> `falcon`. Any program that runs as your user can read the secret without a prompt. The keychain keeps the secret out
> of the config file, its backups and screen shares, but it does not hide it from other programs you run.

## Settings from a cloud vault

The CLI can read its settings from AWS Secrets Manager, Azure Key Vault, GCP Secret Manager or OCI Vault, so that a CI job or cloud host keeps no Falcon credentials on disk. The vault can hold any of `client_id`, `client_secret`, `cid`, `member_cid`, `cloud`, `base_url` and `page_size`. The config file names the vault and sets `credential_store: vault`:

```yaml
falcon:
  credential_store: vault
  aws_secret_name: falcon-cli
  aws_secret_region: us-east-1
```

`falcon auth config --credential-store vault --aws-secret-name falcon-cli --aws-secret-region us-east-1` writes that section. At the prompt, `vault` asks for the provider and its settings. A vault flag needs `--credential-store vault`, unless the section already uses the vault store. `auth config` saves only the vault's name: it never writes to the vault, and it removes `client_secret` from the section (and deletes its keychain entry, if any). Switching to another provider removes the old provider's settings, and switching to `file` or `keychain` removes them all.

Each provider has its own settings, and exactly one provider's may be set:

| Provider | Settings | Credentials | How to name the settings |
|----------|----------|-------------|--------------------------|
| AWS Secrets Manager | `aws_secret_name` (name or ARN), `aws_secret_region` (optional; else `AWS_REGION` or the AWS profile's region) | The AWS SDK default chain: env vars, `~/.aws` profiles and SSO, or an instance or task role | One secret whose value is a JSON object, such as `{"client_id": "...", "client_secret": "..."}` |
| Azure Key Vault | `azure_vault_name` (name or `https://` URL), `azure_managed_identity_client_id` (optional) | `DefaultAzureCredential`: env vars, workload or managed identity, or the Azure CLI. With `azure_managed_identity_client_id`, that user-assigned managed identity | One secret per setting: `falcon-client-id`, `falcon-client-secret`, ... |
| GCP Secret Manager | `gcp_project_id` | Application Default Credentials: `GOOGLE_APPLICATION_CREDENTIALS`, `gcloud auth application-default login`, or the metadata server | One secret per setting: `falcon-client-id` or `falcon_client_id`, ... (the latest version is read) |
| OCI Vault | `oci_vault_name` (display name), `oci_compartment_id` | The `DEFAULT` profile of the OCI config file when it has a usable key, else the instance principal. The SDK reads `~/.oci/config`, or `OCI_CONFIG_FILE` only when `~/.oci/config` doesn't exist (`OCI_CLI_CONFIG_FILE` is the `oci` CLI's and is ignored) | One secret per setting: `falcon-client-id` or `falcon_client_id`, ... |

Names match in any case, with `-` or `_`, and with or without the `falcon` prefix in a JSON key, so `FALCON_CLIENT_ID`, `falcon-client-id` and (in AWS JSON) `client_id` are the same setting. Azure, GCP and OCI read only the secrets whose names start with `falcon-` or `falcon_` and name a setting, so other secrets in the same vault or project are neither read nor need access. Two names for the same setting are an error, as is a secret (or AWS JSON value) that is empty or only whitespace, so a blank secret can't override a good value in the config file. A JSON `null` leaves the setting unset. The identity needs, for example, `secretsmanager:GetSecretValue` (and `kms:Decrypt` for a customer-managed key) on AWS, the Key Vault Secrets User role on Azure, `secretmanager.secrets.list` and `secretmanager.versions.access` on GCP, and `read secret-family` and `inspect vaults` in the compartment on OCI.

The vault settings are also flags on every command (`--aws-secret-name`, `--aws-secret-region`, `--azure-vault-name`, `--azure-managed-identity-client-id`, `--gcp-project-id`, `--oci-vault-name`, `--oci-compartment-id`) and environment variables (`FALCON_AWS_SECRET_NAME`, ...). The vault is read only when `credential_store` is `vault`, which `FALCON_CREDENTIAL_STORE` can also set, so a CI job needs no config file:

```bash
export FALCON_CREDENTIAL_STORE=vault
export FALCON_GCP_PROJECT_ID=my-project
falcon hosts list
```

A vault setting without `credential_store: vault` is an error rather than ignored.

The vault is read once per command, before it runs, and only by commands that need credentials: `version`, `help` and `auth config` never read it. Each setting comes from the first of these that sets it: the flag, the environment variable, the vault, then the config file (the profile, then the global settings). So `FALCON_CLOUD=eu-1` overrides a `cloud` in the vault, and a vault that holds only `client_secret` uses the `client_id` in the file. A vault that holds none of the settings is an error, as is a vault that hasn't answered within 60 seconds, including the OCI instance principal lookup outside OCI. With `--verbose`, the CLI logs which settings it read from the vault (never their values). A failure to read the vault exits with code `1`; a vault that lacks `client_id` or `client_secret`, with nothing else to set them, exits with `4`.

A profile inherits the vault settings, `credential_store` and `client_secret` from the global settings together: a profile that sets any of them inherits none. So a profile can read a different vault, or keep its secret in the file, while the global settings use a vault.

## Read-only mode

`read_only: true` refuses every command that changes tenant state, except with `--dry-run` and `rtr run` at
`--level read-only`. Set it in a profile, or in the `falcon` section so that every profile inherits it; a profile can
turn it off again with `read_only: false`. It is also the `--read-only` flag and the `FALCON_READ_ONLY` environment
variable, with the usual precedence, so `--read-only=false` overrides the file for one command:

```yaml
falcon:
  read_only: true
prod-eu:
  cloud: eu-1               # inherits read_only: true
lab:
  read_only: false
```

The value must be `true` or `false` (or `1`, `0`, `t`, `f`, in any case). Any other value, such as `yes` or `on`,
makes every command that calls the API fail with exit code `1`, so a typo can't turn the mode off. An empty value is
the same as no value.

Read-only mode is a guardrail, not a security boundary; see [Read-only mode](write-commands.md#read-only-mode) for
what it allows. Only an API client with Read scopes alone guarantees that nothing changes.

## Retries

The CLI retries a request that gets HTTP 429 (rate limited), a 5xx error, or a network error, up to 3 attempts in
total. It waits about 1 second before the first retry and longer before each later one, up to 10 seconds. On a 429 it
waits for the time the API gives in `X-RateLimit-RetryAfter`, also up to 10 seconds. Each request, with its retries,
times out after 30 seconds. If the last attempt still fails, the command reports the error.

## Verbose output

`--verbose` (or `FALCON_VERBOSE=true`) logs each API request and response in full, including the bearer token and the
records in each response. Don't use it when you share or keep the output.
