# Output formats

Most list and get commands accept `-o` / `--output` (default `table`). An unknown value is an error, before the
command calls the API.

| Format | Description |
|--------|-------------|
| `table` | Aligned columns for terminals; long values are truncated (see `--max-col-width`, `--no-truncate`) |
| `json` | Full API objects as an indented JSON array |
| `jsonl` | One JSON object per line, for piping to `jq` |
| `toon` | Token-Oriented Object Notation, a compact encoding of the JSON output |
| `csv` | CSV with RFC 4180-style quoting and the same columns as `table` |

## Table flags

| Flag | Effect |
|------|--------|
| `--columns id,name` | Show only these columns, in this order. The names are the table headers, in any case; the `--columns` help of each command lists them, and the shell completes them. A name the table doesn't have is an error that lists the valid names. |
| `--no-headers` | Leave out the header row (table and CSV) |
| `--no-truncate` | Show long values in full |
| `--max-col-width N` | Truncate values longer than `N` characters (default 50, `0` for no limit) |

## Client-side filtering and sorting

List commands also take `--grep` and `--sort-by`. They work on the results the CLI has fetched, after the API has
applied `--filter` and `--sort`:

- `--grep <text>` keeps the rows where any column contains the text, ignoring case.
- `--sort-by <column>` sorts by a table column; prefix it with `-` for descending order, such as `--sort-by -region`.
  A name the table doesn't have is an error that lists the valid names.
  Columns with only numbers and blanks sort numerically. Columns with text sort as strings.

With `--all`, they apply to the combined results of every page. See [Pagination](pagination.md).

## CSV

The `csv` format writes a header row followed by one row per item, with LF line endings. Values that contain commas,
double quotes, or line breaks are quoted. Values are never truncated, so `--max-col-width` and `--no-truncate` have no
effect. `--columns` and `--no-headers` apply to CSV as they do to the table. An empty result prints only the header
row.

```bash
falcon iom list --output csv > iom.csv
falcon cloud-assets list --output csv --columns id,name,provider --no-headers
```

> [!CAUTION]
> CSV values are written exactly as returned by the API. A cell that begins with `=`, `+`, `-`, or `@` may be treated
> as a formula when the file is opened in a spreadsheet application. Treat CSV exported from tenant data as untrusted
> input, and import it as text when you open it in a spreadsheet.

> [!NOTE]
> CSV output is UTF-8 without a byte order mark. Excel on Windows may show non-ASCII characters incorrectly when the
> file is opened by double-click. Use **Data** > **From Text/CSV** and choose UTF-8 (65001) as the file origin instead.

## Messages on stderr

Results go to stdout. Prompts, warnings and paging notes, such as the "Showing N of about M" note of `hosts list`, go to stderr,
so `--output json` stays valid JSON when you pipe it.
