# Pagination

A list command pages for you. `--limit N` is the number of results to return, not the page size, and `--all` returns
every result. The CLI fetches as many API pages as that takes and asks each page for no more than it still needs, so
`--limit 5` is one small request. There is no page token to pass between calls, and no `--offset`, `--after` or
`--max-results`. The default `--limit` is the `page_size` setting (30), and `--all` with `--limit` is an error.

## Commands that page for you

Every list command pages for you.

```bash
falcon hosts list --filter "platform_name:'Linux'" --limit 500
# stderr: Showing 500 of about 1342 hosts. Use --limit for more, or --all for every one.
falcon hosts list --filter "platform_name:'Linux'" --all --output jsonl > linux-hosts.jsonl
```

- When more results match than were returned, a note on stderr says "Showing N of about M", but only when stdout is a
  terminal or the `AI_AGENT` environment variable is set, as agent tools such as Claude Code do. A pipe or a file gets
  none, so `falcon alerts list --columns composite_id --no-headers | falcon alerts get -` stays quiet.
- Client-side `--grep` and `--sort-by` apply to every result the command fetched, so with `--all` they apply to every
  match.
- Commands that fetch IDs first get the full records in batches of 100 IDs, with up to 4 requests at a time.
- `--all` needs no confirmation: a list only reads. When a walk will fetch more than 10,000 results, the CLI prints a
  warning on stderr after the first page and goes on, for example `warning: fetching about 1624640 alerts; press
  Ctrl-C to stop, or narrow the filter`. Narrow the filter first when you can.
- `alerts list --query` can't page past 10,000 results. When more match than that and `--all` or a `--limit` above
  10,000 asks for them, it fails (exit status `1`) after the first page, before it fetches any alert, and the error
  says how many match. `--limit 10000` or less returns the first results and exits `0`. See
  [`alerts list`](../commands/alerts.md#notes) for `--query`.

### The 10,000-result limit

The `kubernetes` list commands, `container-vulnerabilities list`, `iac list` and `rtr sessions list` can't page past
10,000 results either, for any filter. When more than 10,000 match, `--all` or a `--limit` above 10,000 fails (exit
status `1`) after the first page and prints nothing on stdout; narrow `--filter` to see the rest. `--limit 10000` or
less returns the first results and exits `0`. When more than 10,000 match, the "Showing N of about M" note says `Use
--limit (up to 10000) for more, or narrow the filter` instead of offering `--all`. The default `--limit` is the
`page_size` setting (30).

`kubernetes detections list` is different: its API does not report how many detections match, so it prints no
"Showing N of about M" note and can't tell in advance that more than 10,000 match. When `--all` or a `--limit` above
10,000 gets to 10,000, it prints them and fails (exit status `1`) with an error that says more may match.

```bash
# The first 500 containers in a cluster
falcon kubernetes containers list --filter "cluster_name:'my-cluster'" --limit 500

# Every critical vulnerability
falcon container-vulnerabilities list --all --filter "severity:'CRITICAL'"
```

`rtr scripts list` and `rtr put-files list` have no `--limit` or `--all`: they always return every match. Their API
can list only 10,000, so when more match, they fail (exit status `1`) after the first page and print nothing; narrow
`--filter`.
