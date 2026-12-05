# Proposal: `falcon alerts`, and the conventions it sets

This proposal comes with a working prototype in the same branch. Every
command, flag and behavior below exists in the code and was run against two
live tenants. Where a rule comes from a measurement, the measurement is given.

The proposal does two things:

1. It adds `falcon alerts` (alias `falcon detections`), the first command
   group built domain-first.
2. It proposes conventions for every command group after it: five rules for
   humans and agents, the verbs, pagination, shortcut filter flags, IDs from
   stdin, and table output.

The CLI takes `gh` as its model for defaults and output where the two have
the same problem.

## Rules for humans and agents

People and agents use the same commands. These five rules let both of them
get the right output without special modes:

1. **stdout is data, and stderr is for people.** Hints, warnings and progress
   go to stderr. An agent can parse stdout without filtering it.
2. **Tables are for humans, and JSON is for machines.** The column choices in
   convention 6 change only the table. `--output json` and `jsonl` always
   return the full record.
3. **Help, completion and input checks never call the API.** They are fast,
   they work without credentials, and they are the same on every tenant. The
   help text lists the valid values, because agents read help and do not press
   Tab.
4. **Every hint and error says what to do next**, as a flag or command that
   can be run: `Next page: --after <token>`, the missing scope, or the valid
   values.
5. **Exit codes mean something.** This rule is not finished; see the open
   questions.

## Why alerts first

The unified Alerts API (`/alerts/*`) serves the alerts of every Falcon
product through one set of endpoints. The product is a field, not a path.
That is the domain-first model: one resource, and the product is a filter.

On the larger test tenant (about 1.56 million alerts) the API returned 19
`product` values: `epp`, `ngsiem`, `cwpp`, `recon-general-mentions`,
`recon-typosquatting`, `data-protection`, `mobile`, `recon-exposed-data`,
`idp`, `aidr`, `thirdparty`, `automated-lead-context`, `quickscanpro`,
`automated-lead`, `fcs`, `xdr`, `cdp`, `overwatch` and `saas-security`. The
docs list 10.

### What is and is not an alert

| Finding | In unified alerts? | Command |
|---|---|---|
| Endpoint detections | Yes, `product:'epp'` (type `ldt`) | `falcon alerts` |
| Cloud IOAs | Yes, `product:'fcs'` (type `cloud-ioa`) | `falcon alerts` |
| Container image scans, Kubernetes IOMs, drift | Yes, `product:'cwpp'` | `falcon alerts` |
| CSPM misconfigurations (IOMs) | No | `falcon fcs iom` |

### The old detections API is gone

The design page maps the `detects` package to `falcon endpoint-detections`.
In the current spec, every endpoint-detection operation under `/detects/*`
(`QueryDetects`, `UpdateDetectsByIdsV2`, `GetDetectSummaries`,
`GetAggregateDetects`) is deprecated with "will be decommissioned on
September 30, 2025". The operations still under `/detects/` are cloud IOM and
IOA calls that `fcs iom` already uses.

So there is no `endpoint-detections` command. Endpoint detections are
`falcon alerts list --product epp`, and `detections` is an alias of `alerts`
because that is the name most users know.

## The commands

```text
falcon alerts list       [filter flags] [--query TEXT] [--sort S] [paging flags] [output flags]
falcon alerts get        <composite-id>... | -
falcon alerts update     <composite-id>... | -  [change flags] [--dry-run]
falcon alerts aggregate  --group-by FIELD [--interval hour|day|week|month] [filter flags]

alias: falcon detections = falcon alerts
```

Filter flags, on `list` and `aggregate`:

| Flag | Builds |
|---|---|
| `--product epp,idp` | `product:['epp','idp']` |
| `--status NEW` | `status:'new'` (checked against `new`, `in_progress`, `reopened`, `closed`) |
| `--severity high` | `severity_name:'High'` (`HIGH`, `High` and `high` are the same) |
| `--since 24h` | `created_timestamp:>'now-24h'` (units `s m h d w M y`) |
| `--include-hidden` | Removes the default `show_in_ui:true` |
| `--filter FQL` | Any FQL; joined to the terms above with AND |

Change flags, on `update`: `--status`, `--assign <email>`, `--unassign`,
`--add-tag`, `--remove-tag`, `--remove-tag-prefix`, `--comment`,
`--show-in-ui`. All of them go in one request per 1,000 alerts.

### Examples

```bash
# New critical and high endpoint detections from the last day
falcon alerts list --product epp --status new --severity critical,high --since 24h

# How the alerts split by product, counted by the API
falcon alerts aggregate --group-by product

# Identity alerts per day for two weeks
falcon alerts aggregate --group-by created_timestamp --interval day --product idp --since 2w

# Free-text search
falcon alerts list --query mimikatz --since 7d

# Take ownership of today's new critical identity alerts
falcon alerts list --product idp --status new --severity critical --since 24h --all -q \
  | falcon alerts update - --status in_progress --assign analyst@example.com
```

## Convention 1: verbs

| Verb | Means | Alerts operation |
|---|---|---|
| `list` | Return the records that match a filter | `PostCombinedAlertsV1` |
| `get` | Return records by ID | `GetV2` |
| `update` | Change records by ID | `UpdateV3` |
| `aggregate` | Return counts grouped by a field | `GetAggregateV2` |
| `create`, `delete` | As named | (none for alerts) |
| `search` | Reserved for a query language over events, such as Next-Gen SIEM | (none for alerts) |

`list` and not `search`, because:

- The CLI already has 14 `list` commands with `--filter`. A user who knows
  `falcon fcs iom list --filter` knows `falcon alerts list`.
- An FQL filter selects records. It does not rank them. `gh`, `az` and
  `kubectl` use `list` for this.
- If `alerts search` only meant "list with a filter", `search` would mean two
  things once `falcon siem search` exists.
- Free-text search is one parameter (`q`), so it is a flag: `list --query`.

`update` is one verb and not `close`, `assign` and `tag`, because the API
applies several changes in one call, and one call is atomic. Shortcut verbs
can come later if users ask for them.

## Convention 2: pagination

**Rule: when an API has a cursor (`after`) endpoint, the command uses it, and
the command has no `--offset`. Use offset only when the API has nothing else,
and give its limit in the help text.**

Measured on the large tenant:

| | Cursor (`PostCombinedAlertsV1`) | Offset (`QueryV2`) |
|---|---|---|
| Page size | up to 1,000 records | up to 10,000 IDs |
| Depth | no limit | `offset + limit` at most 10,000; beyond that, HTTP 400 |
| Records per call | full records | IDs only; a second call gets the records |

The alerts commands use the cursor endpoint for everything except
`--query`. Only the offset endpoint accepts free-text search, so
`list --query` uses it and warns at 10,000 results.

The hidden-alerts default works on both endpoints. The cursor endpoint has no
`include_hidden` parameter and returns hidden alerts. The filter term
`show_in_ui:true` removes them. On the large tenant it gave the same count as
`include_hidden=false` on the offset endpoint.

### Paging flags for cursor commands

These are in `cmdutil.AddCursorPagingFlags`, so that every cursor-paged
command gets the same flags:

| Flag | Behavior |
|---|---|
| `--limit N` | Page size. The default is 30, as in `gh`. Users change it with `page_size` in their config profile or with `FALCON_PAGE_SIZE`. With `--all`, the default is the API maximum. |
| `--all` | Follow the cursor to the end |
| `--max-results N` | With `--all`, stop after N results and print the `--after` token to continue |
| `--after TOKEN` | Continue from a token that a previous call printed |

### Guard for large walks

One page of 1,000 alerts took about 2.7 seconds. An unfiltered `--all` on the
large tenant would be about 1,560 pages, or more than an hour. The first page
returns the total, so the command can act before it continues:

- When the total is more than 10,000 and there is no `--max-results`, it
  prints one warning to stderr with the count, and continues.
- When stderr is a terminal, it shows `Fetched N of about M` and updates it in
  place.
- A single page (no `--all`) that has more pages prints one line to stderr
  **after** the results: `Showing 30 of about 844142 alerts. Next page:
  --after <token> (or --all for every page)`. It prints every time, not only
  on a terminal, so agents see it too. Before the results, a line like this
  scrolls off the screen.

The total is "about" because it changes during a walk: it went from
1,560,075 to 1,560,076 between two pages. The cursor kept the pages
consistent. A resumed walk (`--max-results 2500`, then `--after`) had no
overlap with the first 2,500 results.

## Convention 3: shortcut filter flags

FQL stays available through `--filter`. The most used fields also get a flag,
which builds FQL and joins it with AND:

- **Flags with a fixed set of values accept any case** and send the case the
  API expects (`cmdutil.Choice`). This matters: `severity_name:'High'`
  matched 420,222 alerts and `severity_name:'high'` matched 0, with no error.
  `--severity`, `--status` and `--interval` follow this rule.
- **Fixed sets are checked before any call.**
- **Open sets are not checked.** `--product` accepts any value, so that a new
  product works before the CLI knows it. A value in the catalog is sent in
  its catalog case; any other value is sent as given.
- **A `--filter` that contains an OR (a top-level comma) is put in
  parentheses** before the join, so that the join cannot change its meaning.

How `--filter` and the shortcut flags should interact, and how to help agents
write correct FQL, is an open question; see below.

## Convention 4: a static catalog, generated in CI

Completion and help do not call the API (rule 3). The values come from a
static catalog in the code. For alerts, `pkg/cmd/alerts/catalog.go` lists
each product with a description and its table columns. Completion shows the
descriptions, and `falcon alerts --help` lists the products.

The first version calls the aggregate API from completion. It was replaced
because:

- it took about 1.2 seconds on each Tab;
- it showed nothing when the user was not signed in, because the zsh
  completion script sends stderr to `/dev/null`, so a completion function
  cannot report an error;
- agents never use completion, so it did not help them.

To see the products that have alerts in a tenant, run
`falcon alerts aggregate --group-by product`. It is an explicit command with
real error messages.

**Keeping the catalog current.** The prototype catalog is written by hand
from the product values and the fields that each product fills on the large
test tenant. The plan:

- A generator reads the product values and their filled fields from one or
  more tenants, with an aggregate call and a sample of alerts.
- A scheduled CI job with tenant credentials runs it and opens a PR when the
  data changes, in the same way as a dependency update.
- It runs on its own Make target, not in `go generate ./...`. The CI gate
  runs `go generate` on every PR and fails on changes, and PRs from forks have
  no secrets. The committed file is what a normal build uses.
- The generated data (values, fields) and the hand-written data
  (descriptions, column choices) are in separate files. A value is removed
  only when it is gone from every source tenant, so that one small tenant
  cannot remove products.

The same catalog can later give agents the fields that each product has,
which is what they lack when they write FQL.

## Convention 5: IDs as arguments or from stdin

Commands that take IDs take them as arguments. `-` reads them from stdin, one
per line. This is how `list` connects to `get` and `update`.

The entities endpoints accept at most 1,000 IDs per request (1,001 returns
HTTP 413). `get` and `update` split larger sets into batches of 1,000.
`update` sends the batches one at a time and reports how many alerts changed
before an error.

`update --dry-run` prints the changes and the number of alerts and sends
nothing.

`list -q` (`--quiet`) prints only the composite IDs, one per line, as
`docker ps -q` does. It is the input for `get -` and `update -`.

## Convention 6: table output

The API returns 70 to 100 fields for each alert, and gives no display schema.
Which fields are filled depends on the product. For 50 alerts of each product
on the large tenant, the percent with a host name was 100 for `epp` and 0 for
`idp`, `ngsiem`, `cwpp`, `fcs`, `mobile` and the recon products. So the
columns come from the catalog:

- **With no `--product`, or more than one,** the table shows the columns that
  every product fills: `CREATED PRODUCT SEVERITY STATUS NAME ASSIGNED ID`.
- **With exactly one catalog `--product`,** it drops `PRODUCT` (the same on
  every row) and adds the columns of that product. For example:

  | Product | Added columns |
  |---|---|
  | `epp` | `HOST USER FILE TACTIC` |
  | `idp` | `SOURCE_ACCOUNT USERS TACTIC` |
  | `cwpp` | `CLUSTER NAMESPACE RESOURCE DETECTION_TYPE` |
  | `fcs` | `CLOUD CLOUD_ACCOUNT REGION EVENT` |
  | `recon-typosquatting` | `DOMAIN REGISTRAR RULE` |

  On 30 alerts of each product, the added columns were filled in 28 to 30
  rows, except `ngsiem` tactic (20) and technique (17), and `data-protection`
  users (15).
- **The ID is the last column and is never truncated.** Composite IDs are 100
  to 135 characters. In the last column, a full ID does not push the other
  columns off the screen, and it can be copied whole. `TableDefinition`
  has a `NoTruncate` list for this.

## What the prototype does not do

- **`update` was not run against a tenant.** It has unit tests against a mock
  server, and `--dry-run` was checked. Before merge, it needs a run against a
  test tenant, on alerts that someone selects for it.
- **There is no `-o` shorthand for `--output`.** The existing commands do not
  have one either. This should be one change for the whole CLI.
- **The `fcs` commands do not follow conventions 2 to 6 yet.** If the team
  accepts them, the `fcs` commands move over as they move to their
  domain-first names.
- **The catalog generator does not exist yet.** The catalog is hand-written
  for the prototype.
- **`aggregate` supports one terms or date-histogram aggregation.** The API
  can nest up to three levels and supports more types, such as ranges and
  cardinality. A `--body` option for a raw request is a possible next step.

## Decisions for the team

1. The verb set, and `search` kept for query languages over events.
2. The pagination rule: cursor first, no `--offset` on cursor commands,
   `--max-results` and `--after`, and the warning at 10,000.
3. `detections` as an alias of `alerts`, and no `endpoint-detections`.
4. Other alert APIs stay with their domain: container alerts
   (`/container-security/.../container-alerts`), SaaS alerts
   (`/saas-security/entities/alerts/v3`) and Falcon Complete alerts
   (`/falcon-complete-dashboards/.../alerts`) have their own filters and are
   not part of `falcon alerts`.
5. Hidden alerts are left out by default, as the console does.
6. The five rules for humans and agents.
7. A static catalog for completion, help and columns, kept current by a
   scheduled CI generator.
8. The default page size of 30, configurable with `page_size`.

## Open questions

- **`--filter` and the shortcut flags.** Today they are always joined with
  AND, and nothing stops a field from being in both, for example
  `--product epp --filter "product:'idp'"`, which returns 0 alerts and no
  error. Agents often get FQL wrong when they do not know which fields and
  syntax exist. This needs more design, with what was learned about FQL
  errors in the Falcon MCP server. Ideas so far: reject a field that is in
  both places, a `--dry-run` that prints the final FQL, fields from the
  catalog in `--help`, and a hint when a query returns 0 results and its
  filter has a field that the API matches case-sensitively.
- **Pagination in JSON.** JSON output is a plain array, and the next-page
  token is only on stderr. An option such as `--output json-meta` could
  return `{"resources": [...], "next": "...", "total": N}`, as `aws` does.
- **The exit code for partial results.** `--max-results`, and `--query` at
  10,000, exit with 0 and a message on stderr. An agent that reads only the
  exit code cannot tell this from a complete result. A separate exit code
  would affect every command.
