# Building and Testing

## Prerequisites

- Go, at the version in `go.mod`
- Make

## Build Targets

```bash
make build       # Build the falcon binary
make test        # Run unit tests with race detector and coverage
make test-e2e    # Run end-to-end tests against a live Falcon tenant
make e2e-sweep   # Delete objects that an interrupted write run left
make lint        # Run golangci-lint
make docs        # Regenerate the command reference in docs/commands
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

`test/e2e` runs `falcon` command lines against a live Falcon tenant. Each one
runs in its own process: the test binary re-runs itself as `falcon`, calling the
same `cli.Run` that `main` calls, so no binary is built and specs get the real
flags, config loading, auth check, API client and exit status. Each command runs
with an empty `HOME` and only the `FALCON_*` connection variables, so your own
`~/.falcon/config.yaml` and shell settings can't change the result. Specs check
that the command succeeds or fails, that the output parses, and that the results
agree with the flags. They don't check data values, because tenant data changes.
The unit tests in `pkg/cmd` and `pkg/cli` cover the request details.

Credentials come from the environment only. A `.env` file works well:

```bash
set -a; source .env; set +a
make test-e2e

# Only some areas
GINKGO_LABEL_FILTER="alerts" make test-e2e
GINKGO_LABEL_FILTER="hosts || auth" make test-e2e
```

| Variable | Effect |
|----------|--------|
| `FALCON_CLIENT_ID`, `FALCON_CLIENT_SECRET` | Required. Without them the suite fails, so a run that tested nothing can't pass. |
| `FALCON_CLOUD` or `FALCON_BASE_URL` | Optional. Autodiscover by default. |
| `FALCON_MEMBER_CID` | Optional, for a Flight Control child CID. |
| `FALCON_E2E_STRICT=1` | A missing scope (HTTP 403), a missing feature (HTTP 404), or too little tenant data fails the spec. Without it, the spec is skipped. Use it on the team test tenant, where every feature is expected to work: otherwise a command that calls the wrong endpoint also gets a 404 and is skipped. |
| `FALCON_E2E_WRITE=<CID>` | Runs the specs labelled `write`, but only if the API client belongs to this CID. If it doesn't, the suite stops before any spec runs. The check needs the Sensor download: Read scope. |

`make test-e2e` runs 4 specs at a time (`E2E_PROCS=1` runs them one by one) and
writes a JUnit report to `e2e-report.xml`. It uses the `ginkgo` CLI through
`go run`, at the version in `go.mod`, so there is nothing to install.

#### Rules for write specs

A write spec only creates, changes and deletes objects that it owns. It never
changes an existing object, and it never does something that can't be undone.

| Command | Live spec |
|---------|-----------|
| `cloud-groups create`, `update`, `delete` | Full lifecycle on a `falcon-cli-e2e-*` group. The CLI creates groups with no selectors, so the group matches no assets. |
| `hosts contain`, `uncontain` | `--dry-run` only. The dry run still looks the hosts up on the live API. |
| `alerts update` | None. It changes existing alerts, and comments can't be removed. Its `--dry-run` makes no API call. |
| `suppression create` | None. The CLI creates a rule for all assets without a `rule_selection_filter`, and what such a rule suppresses is not documented. |
| `rtr run`, `maintenance-token get`, `users create`, `users roles grant` | None. These act on real hosts or users, or write audit records. |

The unit tests in `pkg/cmd` check what each of these commands sends.

Every object a write spec creates is deleted at the end of the spec, also when
the spec fails. If a run is interrupted (Ctrl-C twice, a crash), delete what it
left with:

```bash
FALCON_E2E_WRITE=<CID> make e2e-sweep
```

The sweep only deletes objects whose name starts with `falcon-cli-e2e-`.

#### CI

CI does not run `test/e2e`, because GitHub secrets are not allowed in this
organization. Run the suite locally before you open a pull request that changes
a command, and say in the pull request which labels you ran.

## Project Structure

```
cmd/falcon/          Entry point (main.go)
internal/
  cmdtest/           Command test harness (fake API, captured stdout/stderr)
  docgen/            Command reference generator (docs/commands)
  version/           Version metadata, set at release build time
pkg/
  cli/               CLI bootstrap, config init, auth check
  cmd/               Command implementations (cobra), one package per top-level command
    auth/            Authentication commands
    cloudassets/     cloud-assets (and cloudcompliance/, cloudgroups/, ... for the other Cloud Security groups)
    hosts/           Host commands
    root/            Root command registration, help groups and help template
    users/           User management commands
    version/         Version command
  cmdutil/           Shared command utilities (flags, write rules, API scopes)
  config/            Configuration management (viper)
  factory/           Dependency injection
  falcon/            API calls, one package per area, the shared pager, and falcontest fakes
  iostreams/         IO streams abstraction
  keychain/          OS keychain access for the client secret
  output/            Output formatting
  utils/             Auth check and small shared helpers
test/e2e/            Live e2e tests against a tenant (Ginkgo)
```

## Paging in list commands

A list command pages for the user: `--limit` is the number of results and
`--all` returns every result. The user never passes an offset or a page token.
`cmdutil.AddListPagingFlags` adds the two flags.

The API function writes only a function that fetches one page. The walk is
`falcon.WalkOffset` or `falcon.WalkToken` in `pkg/falcon/pager.go`, and it
owns the rules: each request asks only for the results it still needs, and the
walk stops at `--limit`, on the last page or on an empty page. Set
`WalkRequest.Want` to the limit (0 with `--all`) and `MaxPage` to the largest
page the endpoint accepts. Call `falcon.HandleAPIError` inside the fetch
function, so that the walk returns the error for the user unchanged.
`alerts.List` and `hosts.List` are the examples.

In the command, pass `cmdutil.NewWalk(...).Page` as `WalkRequest.OnPage`. It
warns on stderr before a walk of more than 10,000 results and draws the
progress line. After the walk, call `err = walk.Done(err)`: it ends the
progress line and turns a depth-window stop into the error for the user.

When the endpoint has a depth window (an offset plus limit that it can't go
past), set it once, as `WalkRequest.MaxDepth` in the API code. The command
does not repeat it. A walk that needs more than the window, by the total on
the first page, then fails after that one request with a `*falcon.DepthError`,
and `walk.Done` makes it `cmdutil.ErrPastMaxResults` (exit status 1, nothing
on stdout). A walk that gets to the window only later, because the API
reports no total or the total grew, stops there with `falcon.ErrMaxOffset`;
`walk.Done` makes it `cmdutil.ErrIncomplete`, so print the results, then
return the error. Set `Walk.MaxSource` and `Walk.MaxFix` to change the words
of that error. Export the window from the API package and pass it to
`cmdutil.PrintMoreHint`, so the hint does not offer `--all` when more match
than the window. `kubernetes` and `container-vulnerabilities list` are the
examples.

Check each endpoint live before you trust the spec: the largest page, the
depth window, and where the next token and the total come back. Some differ
from the spec. For example, the container detections endpoint reports the
size of the page as its total, so its fetch function returns 0 (no total).

No list command takes `--offset` now. `falcon.PageOffset` and
`falcon.PageToken` have no callers left in the list commands; don't use them
for a new command.

## Documentation

See [Writing docs](docs.md). A change to a command's help text, flags or scopes also changes the command reference:
run `make docs` and commit the result. CI fails if `go generate ./...` changes a file.
