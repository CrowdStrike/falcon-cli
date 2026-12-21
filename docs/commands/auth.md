<!-- BEGIN GENERATED: edit the command help in pkg/cmd, then run `make docs` -->
# falcon auth

Manage authentication with the CrowdStrike Falcon API.

**Examples**

```bash
# Configure the global API credentials interactively
falcon auth config

# Configure the global API credentials without prompting
falcon auth config --client-id <client_id> --client-secret <client_secret>

# Configure a named profile
falcon auth config <profile>
```

## Commands

| Command | Description |
|---------|-------------|
| [`falcon auth config`](#falcon-auth-config) | Configures a profile to use with CrowdStrike Falcon API |

All commands also take the [global flags](README.md#global-flags).

## falcon auth config

Configure falcon CLI with CrowdStrike Falcon API.

Without a profile, the settings are saved as the global settings (the falcon section of the config file). A profile uses the global value of every setting it doesn't set, so in a profile, leave a setting blank to inherit it. Flags such as --client-id answer their prompt, so with flags the command also runs without a terminal.

A new config file is YAML unless --config-format names another format. An existing file keeps its format: YAML keeps its comments, while JSON, TOML and INI files are rewritten without comments.

The client secret is saved in the config file unless you choose the OS keychain (macOS Keychain, Windows Credential Manager or the Linux Secret Service), at the prompt or with --credential-store keychain. The config file then no longer holds the secret. Instead, credential_store: keychain tells the CLI to read it from the keychain. Without a terminal and without --credential-store, a section keeps the store it already uses. Changing the store of a section without a new secret moves its secret to the new store.

With --credential-store vault and a vault flag such as --aws-secret-name, the settings are read from a cloud vault (AWS Secrets Manager, Azure Key Vault, GCP Secret Manager or OCI Vault) each time a command runs. auth config saves only the vault's name, and never writes to the vault.

```
falcon auth config [profile] [flags]
```

Aliases: `init`

**Examples**

```bash
# Save the global credentials, with the secret in the OS keychain
falcon auth config --client-id <id> --client-secret <secret> --credential-store keychain

# Move the global secret from the config file to the OS keychain
falcon auth config --credential-store keychain

# Read the settings of profile prod from an AWS Secrets Manager secret
falcon auth config prod --credential-store vault --aws-secret-name falcon-cli --aws-secret-region us-east-1
```

**Flags**

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--config-format` | string | `yaml` | Format of a new config file: yaml, json, toml, ini |
| `--credential-store` | string | `file` | Client secret storage: file, keychain or vault |

<!-- END GENERATED -->
