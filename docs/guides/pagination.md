# Pagination

List commands return one page by default. Use `--limit` for the page size and `--offset` for where it starts, or pass
`--all` to fetch every page:

```bash
# First 100 assets
falcon cloud-assets list

# Assets 100-199
falcon cloud-assets list --offset 100

# Every asset, then grep and sort across all of them
falcon cloud-assets list --all --grep kubernetes --sort-by region
```

`alerts list`, `hosts list`, the `kubernetes` list commands, `container-vulnerabilities list` and the cloud list
commands in [Commands that page for you](#commands-that-page-for-you) work differently.

## `--all`

- `--limit` sets the page size of each request. If you leave it out, the CLI uses the largest page the API accepts. A
  `--limit` above that maximum is lowered to it.
- `--offset` is not allowed.
- The CLI fetches the full details for the matching IDs in batches of 100, with up to 4 requests at a time.
- Client-side `--grep` and `--sort-by` apply to the combined results of every page.

The [command reference](../commands/README.md) shows which commands take `--all`.

## Commands that page for you

`alerts list`, `hosts list`, the `kubernetes` list commands (`clusters`, `containers`, `images` and `detections`),
`container-vulnerabilities list`, `risks list`, `iac list`, `suppression list`, `cloud-policies rules list`,
`cloud-compliance controls list`, `cloud-registration aws list` and `cloud-groups list` page for you. `--limit N` is
the number of results to return, not the page size, and `--all` returns every result. The CLI fetches as many API
pages as that takes and asks each page for no more than it still needs, so `--limit 5` is one small request. There is
no page token to pass between calls, and no `--offset`, `--after` or `--max-results`.

```bash
falcon hosts list --filter "platform_name:'Linux'" --limit 500
# stderr: Showing 500 of about 1342 hosts. Use --limit for more, or --all for every one.
falcon hosts list --filter "platform_name:'Linux'" --all --output jsonl > linux-hosts.jsonl
```

- When more results match than were returned, a note on stderr says "Showing N of about M", but only when stdout is a
  terminal or the `AI_AGENT` environment variable is set, as agent tools such as Claude Code do. A pipe or a file gets
  none, so `falcon alerts list --columns id --no-headers | falcon alerts get -` stays quiet.
- `--all` needs no confirmation: a list only reads. When a walk will fetch more than 10,000 results, the CLI prints a
  warning on stderr after the first page and goes on, for example `warning: fetching about 1624640 alerts; press
  Ctrl-C to stop, or narrow the filter`. Narrow the filter first when you can.
- `alerts list --query` can't page past 10,000 results. When more match than that and `--all` or a `--limit` above
  10,000 asks for them, it fails (exit status `1`) after the first page, before it fetches any alert, and the error
  says how many match. `--limit 10000` or less returns the first results and exits `0`. See
  [`alerts list`](../commands/alerts.md#notes) for `--query`.

### The 10,000-result limit

The `kubernetes` list commands, `container-vulnerabilities list` and `iac list` can't page past 10,000 results either,
for any filter. When more than 10,000 match, `--all` or a `--limit` above 10,000 fails (exit status `1`) after the first
page and prints nothing on stdout; narrow `--filter` to see the rest. `--limit 10000` or less returns the first results
and exits `0`. When more than 10,000 match, the "Showing N of about M" note says `Use --limit (up to 10000) for more, or
narrow the filter` instead of offering `--all`. The default `--limit` is the `page_size` setting (30).

`kubernetes detections` is different: its API does not report how many detections match, so it prints no "Showing N of
about M" note and can't tell in advance that more than 10,000 match. When `--all` or a `--limit` above 10,000 gets to
10,000, it prints them and fails (exit status `1`) with an error that says more may match.

```bash
# The first 500 containers in a cluster
falcon kubernetes containers --filter "cluster_name:'my-cluster'" --limit 500

# Every critical vulnerability
falcon container-vulnerabilities list --all --filter "severity:'CRITICAL'"
```
