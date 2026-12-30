# Contributing

We welcome contributions that improve the CLI. Please ensure that your contributions align with our coding standards and pass all CI checks.

## How to contribute

1. Fork the repository on GitHub
2. Clone your fork and create a feature branch (`git checkout -b feat/my-feature`)
3. Make your changes and ensure tests pass (`make test && make lint`)
4. Commit with a descriptive message
5. Push to your fork and open a Pull Request

## Development workflow

See [Building and testing](docs/development/building.md) for build targets, testing, and project structure.

Every command follows the [command standard](docs/development/command-standard.md): verbs, arguments, IDs, flags,
tables, write commands, help text and errors. Read it before you add or change a command; `make test` checks most of
it.

A new command takes its name from the [command map](docs/development/command-map.md), which names every area of the
API, including the ones that have no command yet. A pull request that adds, renames or removes a command updates the
map.

When you change a command's help text, flags or API scopes, run `make docs` and commit the pages it changes in
`docs/commands`. See [Writing docs](docs/development/docs.md).

## Code style

- Run `make fmt` before committing
- Run `make lint` to catch issues early
- Follow the [command standard](docs/development/command-standard.md) and the existing patterns in the codebase
  (cobra commands, factory injection, IO streams)
