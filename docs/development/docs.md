# Writing docs

The docs are markdown files in this repository, read on GitHub.

| Path | What it holds | How to change it |
|------|---------------|------------------|
| `README.md` | What the CLI is, a short install, links | Edit it |
| `docs/install.md`, `docs/getting-started.md` | Installing and first steps | Edit them |
| `docs/guides/` | Behavior that many commands share: configuration, output, paging, write rules, exit codes | Edit them |
| `docs/guides/agents.md` | Rules for AI agents and scripts | Edit it; the binary embeds it (see below) |
| `docs/commands/` | One page per top-level command, and an index | Partly generated, see below |
| `docs/development/` | Building, testing, the command standard, the command map and these notes | Edit them |

## The command reference

Each page in `docs/commands/` has a generated block between these markers:

```markdown
<!-- BEGIN GENERATED: edit the command help in pkg/cmd, then run `make docs` -->
...
<!-- END GENERATED -->
```

`make docs` (or `go generate ./...`) rewrites that block from the command tree. It holds, for each command:

- the description, from the command's `Long` (or `Short`);
- the usage line and aliases;
- a note on write commands, from `cmdutil.AddWriteFlags`;
- the required API scopes, from the command's `cmdutil.AnnotationScopes` annotation;
- the examples, from `Example`;
- a table of the command's own flags.

The index, `docs/commands/README.md`, lists every top-level command in its help group, and the global flags.

Text after the end marker is hand-written and kept. Use it for what doesn't fit in `--help`: tables, longer
explanations, and caveats. Don't edit inside the block; CI runs `go generate ./...` and fails if the result differs
from the committed files.

### When you change a command

1. Change its help text in `pkg/cmd/<name>`: `Short`, `Long` (with `templates.LongDesc`), `Example` (with
   `templates.Examples`) and the flag descriptions. `--help` and the docs both show them.
2. Run `make docs`, and commit the pages it changed.
3. If the command calls a new API operation, update its scopes (see below).

A new top-level command gets a new page on the next `make docs`. When a top-level command is removed, `make docs`
deletes its page, or fails if the page has hand-written text, so that you can move the text first.

### Writing `Long` text

`templates.LongDesc` reflows paragraphs for the terminal, so write plain prose:

- Separate paragraphs with a blank line.
- Write lists as `* item` lines; they become markdown lists.
- Lines indented by two spaces after the `LongDesc` text, such as a table of values, become a code block.
- Markdown tables, backticks and `**bold**` don't survive `LongDesc`; put them in the hand-written part of the page.
- Avoid `<placeholder>` inside `LongDesc` prose: its renderer reads it as HTML and moves the following space. It is
  fine in `Use` and `Example`.

## The agents guide

`docs/guides/agents.md` is both a page on GitHub and the text of `falcon help agents`: `docs/embed.go` embeds it in
the binary, which prints it as it is, without the `LongDesc` reflow. Keep it short, since agents read all of it, and
keep it markdown. Tests in `pkg/cmd/root/agents_test.go` check that the command prints the file, and that every
`--flag` the page names exists on some command, so rename a flag there when you rename it in a command.

## API scopes

Every command that calls the API declares the scopes it needs in the `Annotations` of its own `cobra.Command`, with
`cmdutil.Annotations` and the scope constants in `pkg/falcon/scopes.go`:

```go
cmd := &cobra.Command{
    Use:         "list",
    Short:       "List hosts",
    Annotations: cmdutil.Annotations(falcon.ScopeHostsRead),
    ...
}
```

Give several scopes in the order help should list them. `With` and `Without` mark a scope that only some flags need:

```go
Annotations: cmdutil.Annotations(
    falcon.ScopeSensorUpdatePoliciesWrite,
    falcon.ScopeHostsRead.With("--filter"),
),
```

A write command can set both: `cmdutil.AddWriteFlags` adds its own annotation without replacing the scopes.

A command group, such as `falcon rtr`, declares every scope its commands need, so that its help shows what the whole
group needs. List each scope once, and leave out a `(with --flag)` scope when a command in the group needs the same
scope outright. A command doesn't inherit its group's scopes.

`--help` prints them under **Required API scopes**, and the command reference lists them. Tests in
`pkg/cmd/root/root_test.go` check them: `TestConventions` fails if a command that needs credentials declares no scopes,
or if a scope isn't written as `<console name>: Read` or `: Write`, with an optional `(with --flag)` or
`(without --flag)`. `TestGroupScopes` fails if a group leaves out a scope one of its commands needs, or declares one
none of them needs. The order in a group doesn't matter.

A scope that no command uses yet needs a new constant in `pkg/falcon/scopes.go`. The same constants name the scope a
403 asks for: `scopeRequirements` in `pkg/falcon/errors.go` maps each gofalcon operation name passed to
`HandleAPIError` to one of them.

To find a command's scopes:

1. Find the gofalcon operations the command calls, under `pkg/falcon/<name>`.
2. Look up each operation's `security` block in the gofalcon swagger (`specs/swagger.json` in the gofalcon
   repository), such as `devices:read`.
3. Use the console name of that scope, from the API scopes table on the Falcon docs page "CrowdStrike OAuth2-Based
   APIs": `devices:read` is **Hosts: Read**.
