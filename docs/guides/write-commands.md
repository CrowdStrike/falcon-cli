# Write commands

Every command that changes tenant state follows the same rules. The [command reference](../commands/README.md) marks
each one, and they include `create`, `update` and `delete` in every command group, `hosts contain` and `uncontain`,
`users roles grant` and `revoke`, `rtr run` and `alerts update`.

- **It asks for confirmation.** On a terminal the command shows what will change and asks `... [y/N]`. Anything but
  `y` or `yes` changes nothing and exits `2`.
- **`-y` / `--yes` skips the prompt.** Without it, the command refuses to run when it can't prompt: stdin or stdout is
  not a terminal, IDs come from stdin, or `FALCON_DISABLE_PROMPT=true`. It refuses before any request and exits `1`,
  so a script that forgot `--yes` changes nothing.
- **`--dry-run` shows the change and makes none.** It prints the values the request would send to stdout. Commands
  that look things up first (`hosts contain`, `users delete`, `users roles`, `rtr run`, `alerts update`) still do the
  lookups, so the dry run shows what the real run would act on. The API never sees the change, so a dry run can't
  catch a value the API would reject.

```bash
# See what a delete would do, then do it without a prompt
falcon cloud-groups delete --ids <id> --dry-run
falcon cloud-groups delete --ids <id> --yes
```
