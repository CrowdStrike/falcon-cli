# Command standard

Every `falcon` command follows the rules on this page. They make the CLI work the same way in each command group, so
a person who knows one group can use the next, and a script or an agent can rely on the same flags and exit codes
everywhere. A rule here applies to a new command and to a change to a command. When the code and this page disagree,
fix the code or change this page in the same pull request.

`make test` checks the rules marked **(tested)**. The tests walk the whole command tree in
`pkg/cmd/root/root_test.go` and `pkg/cmd/root/standard_test.go`, so a new command that breaks one of these rules
fails the build. `standardExceptions` in `standard_test.go` lists the older commands that don't follow a rule yet.
It only gets shorter: don't add a command to it.

The reference code is `alerts` for reads and `hosts contain` for writes.

## Command layout

- The command is `falcon <resource> <verb>`, or `falcon <resource> <sub-resource> <verb>` for a resource that
  belongs to another one, such as `falcon users roles list`.
- The resource takes its name from the [command map](command-map.md): `hosts`, `cloud-groups`, `rtr scripts`. A name
  that isn't in the map, or that differs from it, follows the map's naming rules and needs a maintainer's approval in
  the pull request, which also updates the map.
- The leaf command is a verb. **(tested)** Use only these verbs:

  | Verb | Use it to |
  |------|-----------|
  | `list` | Return the records that match a filter. Pages for you. |
  | `get` | Return records by ID. |
  | `create` | Make one new record. |
  | `update` | Change one or more records by ID. |
  | `delete` | Delete one or more records by ID. |
  | `aggregate` | Count records, grouped by a field. |
  | `search` | Run a query language over events, such as Next-Gen SIEM. Not for FQL over records: that is `list --filter`. |

  An action that the API names, and that the verbs above can't say, takes the API's verb: `hosts contain` and
  `uncontain`, `users roles grant` and `revoke`, `rtr run`. Add it to `actionVerbs` in the test with the reason.
- A noun is never a leaf command. **(tested)** A resource with sub-resources is a group, and each sub-resource has
  its own verbs: `kubernetes clusters list`, `cloud-compliance frameworks list`.
- A command that lists the values of a field, with the count of each, is `aggregate --group-by <field>`, as in
  `alerts aggregate`. Its table is `VALUE` and `COUNT`, and it has `-o` and the table formatting flags. **(tested)**
- A group only holds commands. `falcon <group>` alone prints its help and exits `0`. A word that is not one of its
  commands is a usage error that suggests the nearest names, and exits `1`, so a script that calls a removed or
  misspelled command fails. **(tested)** `cmdutil.MakeGroupsStrict` sets this up for every group under the root;
  don't give a group its own `RunE` or `Args`.
- No aliases for commands, so that each command has one name in scripts and docs. `auth config` keeps `init`.

## Usage line

- `Use` is the verb, then the positional arguments, and nothing else. Cobra adds `[flags]`.
- Write a required argument as `<name>`, an optional one as `[<name>]`, and a repeated one as `<name>...`.
- Name the argument for what it is: `<device-id>`, `<cid>`, `<composite-id>`, `<uuid|email>`. Use `<id>` when the
  API calls it just "ID".
- A command that reads IDs from stdin ends its usage with `| -`: `get <device-id>... | -`.
- Don't list flags in `Use`, also not required flags. Help prints them under **Flags**. **(tested)**

## Arguments

- Every runnable command sets `Args`. **(tested)** Use `cobra.NoArgs` for a command that takes none, so that a stray
  word is a usage error and not a silent extra.
- Use `cobra.ExactArgs`, `cobra.MinimumNArgs` or `cobra.RangeArgs` for the others. Check a value that Cobra can't check
  in `RunE` and return `cmdutil.FlagErrorf`, so the CLI prints the usage after the error.

## IDs

The ID of the record that a command acts on is a positional argument. Any other ID is a named flag. There is no
`--id` or `--ids` flag. **(tested)** This is the `gh` model (`gh issue view 123`).

```bash
falcon cloud-groups get <id> <id>
falcon cloud-groups delete <id> --yes
falcon cloud-groups update <id> --name new-name
falcon cloud-policies overrides create --rule-id <rule-id> ...   # the rule is not the record it creates
```

The API decides how many IDs the command takes, not how the user gives them:

- When the API takes a list of IDs, the command takes one or more: `cobra.MinimumNArgs(1)`. The CLI sends them in
  batches.
- When the API takes one ID (`image-assessment update`, the cloud-groups and policy-rule `update`), the command takes
  exactly one: `cobra.ExactArgs(1)`.
- When the API takes a second kind of ID in the same call, a flag says which kind, such as
  `cloud-registration aws delete --organization-id <id>`.
- A command that selects records by ID or by filter, such as `hosts contain`, takes IDs as arguments or `--filter`,
  not both.

Every command that takes IDs as arguments also reads them from stdin when the only argument is `-`. A flag never
reads stdin. Use `cmdutil.ReadIDs`:

- one ID per line, with white space trimmed;
- blank lines and duplicates are dropped, and the order is kept;
- `-` with other arguments is a usage error;
- no IDs on stdin is a usage error.

IDs on stdin mean the terminal can't answer a prompt, so a write command needs `--yes` (see below).

Build a plain `get` or `delete` with `cmdutil.NewGetCmd` or `cmdutil.NewDeleteCmd`. They follow every rule on this
page: the usage line, `Args`, stdin, the table flags, `NotFound`, the prompt and `--dry-run`. Write the command by hand
only when it needs more, such as `hosts contain`, which also takes `--filter`.

A command that can select records by ID or by `--filter` writes its usage as `[<device-id>... | -]`, takes
`cobra.ArbitraryArgs`, and checks in `RunE` that it got IDs or `--filter`, not both.

To print only IDs, name the ID column with `--columns` and add `--no-headers`. There is no `-q`, `--quiet` or other
IDs-only flag.

```bash
falcon alerts list --filter "status:'new'" --columns composite_id --no-headers | falcon alerts get -
falcon hosts list --filter "platform_name:'Linux'" --columns device_id --no-headers | falcon hosts contain - --yes
```

The CLI sends IDs in batches of the API's documented limit, or `falcon.MaxIDsPerRequest` (100) when
the API documents none, with `falcon.FetchBatched`. It puts no limit on the number of IDs a user gives. A write
command says the count in its prompt, so a large change is clear before it starts.

A `get` that finds fewer records than it was given prints what it found, then returns `cmdutil.NotFound` with the
missing IDs, so the exit status is `1`.

## List commands

Every `list` command has the same flags. **(tested)** Add them with the shared helpers, in this order:

| Flags | Helper | Rule |
|-------|--------|------|
| `--filter` | `cmdutil.AddFilterFlag` | When the API takes FQL. |
| `--limit`, `--all` | `cmdutil.AddListPagingFlags` | When the API pages. See [Pagination](../guides/pagination.md). |
| `--sort` | `cmdutil.AddSortFlag` | When the API sorts. |
| `-o`, `--output` | `cmdutil.AddOutputFlag` | Always. |
| `--columns`, `--no-headers`, `--no-truncate`, `--max-col-width` | `cmdutil.AddTableFormattingFlags` | Always. |
| `--grep`, `--sort-by` | `cmdutil.AddClientFilterFlags` | Always. |

A `get` command that prints records has `-o` and the table formatting flags. **(tested)** A write command that
prints a result table has them too.

Don't change the paging model. `pkg/falcon/pager.go` and `cmdutil.NewWalk` do the walk for every list.

## Fixed-value flags

A flag that takes one of a fixed set of values:

- accepts any case and sends the case the API expects. It is checked before the first request, and a value the API
  doesn't take is a usage error;
- lists the values at the end of its help, in lower case: `"Account type: commercial or gov"`;
- completes the values in the shell. **(tested)**
- has a default that the API takes, or no default.

`cmdutil.StringChoiceVar` does all of this for a string flag. For a list flag, use `cmdutil.Choices` and
`cmd.RegisterFlagCompletionFunc`, as `alerts list --status` does.

Keep the values in one exported slice next to the API code, such as `alerts.Statuses` or `suppression.Reasons`, so the
check, the help and the completion use the same list. Take the values from the API docs or spec, and check them
against the values on live records with a read call. Help, completion and checks never call the API.

## Table output

- Show the few columns that a person needs to pick a record, normally 4 to 6. JSON, JSONL and TOON always give the
  full API record, also for a command whose table leaves fields out.
- An ID header is the API field name in upper case: `DEVICE_ID`, `COMPOSITE_ID`, `CHILD_CID`, `UUID`. So the name
  in `--columns`, in `-o json` and in `--filter` is the same. Use `ID` only when the field is `id`. Many records
  have more than one ID (an alert has `id`, `composite_id` and `aggregate_id`), and the header must say which one
  it is. A column that the CLI computes, such as `COUNT`, has a plain name.
- The ID of the record is the last column. Set `TableDefinition.ID` to its header, so the table never truncates it.
  **(tested)** The test knows an ID column by its name: `ID`, `UUID`, `CID`, `DIGEST`, or one of them after other
  words, such as `DEVICE_ID`. A table whose rows are not records, such as the counts of `aggregate`, has no ID.
- `--columns` and `--sort-by` take headers in any case. A name that matches no column is an error that lists the
  valid names, in every format: `--columns hostnme: unknown column hostnme (valid columns: ...)`. The shell
  completes the names, and the `--columns` help lists them. **(tested)** A command with more than 12 columns
  lists them in its `Long` text with `cmdutil.ColumnsHelp` instead, and the `--columns` help points there.
  **(tested)**
  Pass every column the command can print to `cmdutil.AddTableFormattingFlags` and `cmdutil.AddClientFilterFlags`,
  normally `<table>.Headers`; they do the rest. A command whose table depends on a flag, such as `alerts list
  --product`, passes the columns of every variant.
- A date is `YYYY-MM-DD` in the table, in UTC, and the API value in JSON. Use `cmdutil.FormatDate` for a
  `strfmt.DateTime` and `cmdutil.FormatDateString` for a time the API model carries as a string. Don't slice or print
  the API's time string.
- A table that has no records prints only the header row and exits `0`.

## Write commands

A command that changes tenant state follows [Write commands](../guides/write-commands.md):

- It calls `cmdutil.AddWriteFlags`, which adds `-y`/`--yes` and `--dry-run` and marks the command as a write command.
  **(tested)** A command named `create`, `update`, `delete` or an action verb must be a write command. **(tested)**
  A command that needs a Write scope must be a write command, or be listed in `readOnlyWithWriteScope` with the
  reason. **(tested)**
- It calls `WriteOptions.Begin` with a `cmdutil.Plan` before the first request that changes state. `Begin` handles
  the dry run, the prompt and the refusal when it can't prompt.
- An `update` sends only the flags the user set, so that an unset flag never clears or changes a field. When the
  gofalcon request model has no `omitempty` on a field, send a body of your own with a `ClientOption` that sets
  `op.Params`, as `policies.UpdateRule` does. Test that an unset flag is not in the request body.
- A command that looks things up before the change calls `WriteOptions.CheckCanConfirm` first, so a script without
  `--yes` fails before any request. A command may instead do its read lookups before the refusal, so that the refusal
  can name the count, as `hosts contain` does: "refusing to contain 3 hosts without confirmation". It must send no
  change before the refusal.
- Read-only mode refuses it unless `--dry-run` is set, or a `cmdutil.ReadOnlyIf` flag value says it only reads.
  **(tested)**
- A write command that acts on records by ID prints one row per record: the result (`deleted`, `contained`,
  `failed`, `not found`), the error, and the ID last. When some records fail, it prints the table and then returns an
  error, so the exit status is `1`. It takes `-o`, so a script can read the result as JSON. A dry run prints the plan,
  not the table. `cmdutil.NewDeleteCmd` does this for a delete, with `cmdutil.ItemResult`; `hosts contain` and
  `alerts update` have their own tables, with more columns.
- A delete sends the IDs in batches of the API's limit (`DeleteCmd.BatchSize`, 100 by default) and goes on after a
  batch fails, so one bad batch doesn't stop the rest. Many delete APIs report the IDs that failed in the `errors` of
  the body, with the ID, and give 200, 207 or 404 for the whole batch. Return `falcon.ItemsResult` from the API
  function, so only those IDs fail, each with its own error. When the API names no ID, every ID in the batch shows
  the batch's error.
- `create` prints the new record's ID on stdout, alone on one line, so `id=$(falcon cloud-groups create ...)` works.
  With `-o json` it prints the record. An `update` of one record does the same. Use `cmdutil.PrintRecord`. A note, such as the roles that `users create`
  granted, goes to stderr. A `create` and a `delete` take `-o`. **(tested)**

## Help text

- `Short` is a phrase in sentence case with no full stop. **(tested)** Start it with the verb in the imperative:
  `List hosts`, `Get hosts by device ID`. Use "Get", not "Describe", "Show" or "Reveal", for a `get`. **(tested)**
- `Long` uses `templates.LongDesc`. Every runnable command has one. **(tested)** Say what the command returns, the
  limits that a user can hit (10,000 results, batch sizes), and what the exit status means when it isn't simple.
- `Example` uses `templates.Examples`. Every runnable command has at least one. **(tested)** Each example has a
  `# comment` line that says what it does, and uses `<placeholders>` for values the reader must change.
- A flag's help is a phrase in sentence case, with no full stop. Don't write "(required)": mark the flag with
  `cmd.MarkFlagRequired`, and help and the command reference add "(required)" for you. **(tested)**
- Each command declares its API scopes with `cmdutil.Annotations`. **(tested)**

## Short flags

Only `-o` (`--output`), `-y` (`--yes`) and `-h` (`--help`). **(tested)**

## Errors

- Return errors from `RunE`. Don't print them. The CLI prints `Error: <message>` once and sets the
  [exit code](../guides/exit-codes.md).
- Messages start with a lower-case letter, have no full stop, and say what to do when that is not clear: `invalid
  --status "done": use one of new, in_progress, reopened, closed (any case)`.
- Name the flag or argument that is wrong. Use `cmdutil.FlagErrorf` for a bad flag or argument value, so the usage
  follows the message.
- An API error names the gofalcon operation: `ListCloudGroupsExternal: ...`. A 403 names the missing scope; the shared
  error code in `pkg/falcon/errors.go` does this for each operation in `scopeRequirements`.
- A partial result wraps `cmdutil.ErrIncomplete`. A declined prompt returns `cmdutil.ErrAborted`.

## Checklist for a new command

1. The name comes from the [command map](command-map.md), and the pull request marks its row as shipped.
2. The API calls are in `pkg/falcon/<resource>`, with tests against `falcontest`. IDs go in batches.
3. The command is in `pkg/cmd/<resource>`, with tests against `internal/cmdtest`, and is registered in
   `pkg/cmd/root/root.go`.
4. The verb, usage line, `Args`, IDs, flags, table, help and errors follow this page.
5. The scopes are in `cmdutil.Annotations` and in `scopeRequirements`.
6. `make test`, `make lint` and `make docs` pass, and the pages that `make docs` changes in `docs/commands` are in the
   pull request.
7. The e2e spec in `test/e2e` follows the write-spec rules in [Building and testing](building.md).
