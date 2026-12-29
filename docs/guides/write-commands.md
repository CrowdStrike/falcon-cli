# Write commands

Every command that changes tenant state follows the same rules. The [command reference](../commands/README.md) marks
each one, and they include `create`, `update` and `delete` in every command group, `hosts contain` and `uncontain`,
`users roles grant` and `revoke`, `rtr run` and `alerts update`.

- **It asks for confirmation.** On a terminal the command shows what will change and asks `... [y/N]`. Anything but
  `y` or `yes` changes nothing and exits `2`.
- **`-y` / `--yes` skips the prompt.** Without it, the command refuses to run when it can't prompt: stdin or stdout is
  not a terminal, IDs come from stdin, or `FALCON_DISABLE_PROMPT=true`. It refuses before any request and exits `1`,
  so a script that forgot `--yes` changes nothing. `hosts contain` and `uncontain` are the exception: they look the
  hosts up first, so that the refusal can say how many hosts would change. They send no change before the refusal.
- **`--dry-run` shows the change and makes none.** It prints the values the request would send to stdout. Commands
  that look things up first (`hosts contain`, `users delete`, `users roles`, `rtr run`, `alerts update`) still do the
  lookups, so the dry run shows what the real run would act on. The API never sees the change, so a dry run can't
  catch a value the API would reject.

```bash
# See what a delete would do, then do it without a prompt
falcon cloud-groups delete <id> --dry-run
falcon cloud-groups delete <id> --yes
```

## Read-only mode

Read-only mode refuses every write command before it reads credentials or sends a request, and exits `1`. Turn it on
with any of:

- `--read-only` on the command line
- `FALCON_READ_ONLY=true` in the environment
- `read_only: true` in a profile, or in the `falcon` section so that every profile inherits it

The usual precedence applies, so `--read-only=false` or `FALCON_READ_ONLY=false` turns it off for one command. Read
commands (`list`, `get`, ...) run as usual. Two kinds of write command still run:

- **`--dry-run`**, which sends no change.
- **`rtr run --level read-only`**, the default level. `active-responder` and `admin` are refused. A read-only run
  still opens an RTR session on each host, and with `--queue-offline` it queues the command to run on offline hosts
  when they come online.

```bash
export FALCON_READ_ONLY=true
falcon hosts contain <device-id> --dry-run   # prints the plan
falcon hosts contain <device-id> --yes       # Error: falcon hosts contain changes tenant state, and read-only mode is on ...
```

> [!NOTE]
> Read-only mode is a guardrail against mistakes, not a security boundary: anyone who runs the CLI can turn it off. To
> make sure a client can't change anything, give its API client only Read scopes.
