# Building and Testing

## Prerequisites

- Go 1.26+
- Make

## Build Targets

```bash
make build       # Build the falcon binary
make test        # Run unit tests with race detector and coverage
make test-e2e    # Run end-to-end tests against a live Falcon tenant
make lint        # Run golangci-lint
make fmt         # Format code
make vet         # Run go vet
make snapshot    # Build cross-platform binaries via goreleaser
make clean       # Remove build artifacts
make help        # Show all available targets
```

## Testing

[![CI](https://github.com/CrowdStrike/falcon-cli/actions/workflows/ci.yml/badge.svg)](https://github.com/CrowdStrike/falcon-cli/actions/workflows/ci.yml)

Unit tests run without external dependencies. Command tests in `pkg/cmd/<name>`
run each command in-process against a fake API (see `internal/cmdtest`):

```bash
make test
```

### End-to-end tests

`test/e2e` calls the `pkg/falcon` API packages directly against a live Falcon
tenant, the way kubebuilder's controller suites call reconcilers against a real
API server. The suite builds one gofalcon client from your environment with the
same config the CLI uses (retries, user agent, `FALCON_CLOUD` / `FALCON_BASE_URL`),
and each spec asserts on typed results. Command output, flags and config loading
are covered by the unit tests in `pkg/cmd` and `pkg/cli`.

```bash
export FALCON_CLIENT_ID=<id>
export FALCON_CLIENT_SECRET=<secret>
make test-e2e

# Include the specs that change the tenant (test tenants only)
FALCON_E2E_WRITE=1 make test-e2e

# Filter by label
GINKGO_LABEL_FILTER="alerts" make test-e2e
GINKGO_LABEL_FILTER="hosts || rtr" make test-e2e
```

- Without credentials every spec is skipped, so `make test-e2e` passes anywhere.
- Specs only read, except those labelled `write`. Those need `FALCON_E2E_WRITE=1`:
  they create, read and delete a `falcon-cli-e2e-*` suppression rule, and change
  one new alert's status, tag and visibility and then restore it. The alert keeps
  a `falcon-cli e2e` comment, because the API can't delete comments.
- A spec is skipped, not failed, when the API client lacks its scope (HTTP 403) or
  the tenant lacks the feature (HTTP 404).
- `rtr run` opens sessions on hosts, so it has no live spec.

CI does not run `test/e2e`. If an interrupted `write` run leaves objects behind,
delete suppression rules whose name starts with `falcon-cli-e2e-`, and remove the
`falcon-cli-e2e-*` tag from any alert
(`falcon alerts list --filter "tags:'falcon-cli-e2e-*'" --include-hidden -q`).

## Project Structure

```
cmd/falcon/          Entry point (main.go)
pkg/
  cli/               CLI bootstrap, config init, auth check
  cmd/               Command implementations (cobra), one package per top-level command
    auth/            Authentication commands
    cloudassets/     cloud-assets (and cloudcompliance/, cloudgroups/, ... for the other Cloud Security groups)
    doctor/          API permission check
    hosts/           Host commands
    root/            Root command registration and help groups
    users/           User management commands
    version/         Version command
  cmdutil/           Shared command utilities
  config/            Configuration management (viper)
  factory/           Dependency injection
  iostreams/         IO streams abstraction
  output/            Output formatting
  utils/             Shared helpers
  version/           Version metadata
test/e2e/            Live tests of pkg/falcon against a tenant (Ginkgo)
```
