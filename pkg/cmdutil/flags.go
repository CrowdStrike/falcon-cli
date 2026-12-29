// Copyright (c) 2026 CrowdStrike, Inc.
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.

package cmdutil

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/crowdstrike/falcon-cli/pkg/output"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// AddFilterFlag adds a --filter flag for FQL expressions and registers a
// PreRunE that validates the filter syntax before the command runs.
func AddFilterFlag(cmd *cobra.Command, p *string) {
	cmd.Flags().StringVar(p, "filter", "", "FQL filter expression (e.g. \"severity:'HIGH'\")")
	prev := cmd.PreRunE
	cmd.PreRunE = func(cmd *cobra.Command, args []string) error {
		if err := ValidateFQLFilter(*p); err != nil {
			return err
		}
		if prev != nil {
			return prev(cmd, args)
		}
		return nil
	}
}

// AddSortFlag adds a --sort flag.
func AddSortFlag(cmd *cobra.Command, p *string) {
	cmd.Flags().StringVar(p, "sort", "", "Sort expression (e.g. \"severity|desc\")")
}

// AddOutputFlag adds -o/--output with the formats every command supports:
// table, json, jsonl, toon and csv. Any other value is rejected when the
// flag is parsed, before the command calls the API.
func AddOutputFlag(cmd *cobra.Command, p *string) {
	AddOutputFlagFor(cmd, p, output.Formats...)
}

// AddOutputFlagFor adds -o/--output that accepts only formats, for a command
// that prints fewer formats than the rest. The first format is the default.
func AddOutputFlagFor(cmd *cobra.Command, p *string, formats ...output.Format) {
	names := make([]string, len(formats))
	for i, f := range formats {
		names[i] = string(f)
	}
	*p = names[0]
	cmd.Flags().VarP(&formatValue{p: p, allowed: names}, "output", "o",
		"Output format: "+strings.Join(names[:len(names)-1], ", ")+" or "+names[len(names)-1])
	_ = cmd.RegisterFlagCompletionFunc("output", cobra.FixedCompletions(names, cobra.ShellCompDirectiveNoFileComp))
}

// formatValue is a pflag.Value that accepts only the given formats, in any
// case, and stores the lowercase name.
type formatValue struct {
	p       *string
	allowed []string
}

func (v *formatValue) String() string { return *v.p }

func (v *formatValue) Type() string { return "string" }

func (v *formatValue) Set(s string) error {
	for _, a := range v.allowed {
		if strings.EqualFold(a, s) {
			*v.p = a
			return nil
		}
	}
	return fmt.Errorf("use one of %s", strings.Join(v.allowed, ", "))
}

// AddIDsFlag adds an --ids flag for multi-ID commands. Only
// cloud-compliance frameworks and rules use it; the command standard takes
// IDs as arguments, so remove it when those become list and get.
func AddIDsFlag(cmd *cobra.Command, p *[]string, required bool) {
	cmd.Flags().StringSliceVar(p, "ids", nil, "One or more resource IDs (repeat flag or comma-separated)")
	if required {
		_ = cmd.MarkFlagRequired("ids")
	}
}

// TableFormattingOptions holds table rendering options populated by AddTableFormattingFlags.
type TableFormattingOptions struct {
	NoTruncate  bool
	Columns     string
	NoHeaders   bool
	MaxColWidth int
}

// MaxColumnsInHelp is the most column names the --columns help lists. A
// command with more columns says which in its Long text, and the help
// points there; the shell still completes every name.
const MaxColumnsInHelp = 12

// AddTableFormattingFlags adds --columns, --no-headers, --no-truncate and
// --max-col-width for table, the table the command prints; a command whose
// table depends on its flags passes a table with the columns of every
// variant. The --columns help lists the columns (up to MaxColumnsInHelp),
// the shell completes them, and a name that is not one of them fails before
// the command runs. See AnnotationColumns.
func AddTableFormattingFlags(cmd *cobra.Command, opts *TableFormattingOptions, table *output.TableDefinition) {
	columns := setColumns(cmd, table)
	names := lowerAll(columns)
	help := "Columns to show, comma separated: " + strings.Join(names, ", ")
	if len(names) > MaxColumnsInHelp {
		help = "Columns to show, comma separated; see Columns in the command help"
	}
	cmd.Flags().StringVar(&opts.Columns, "columns", "", help)
	cmd.Flags().BoolVar(&opts.NoHeaders, "no-headers", false, "Suppress header row (table and csv)")
	cmd.Flags().BoolVar(&opts.NoTruncate, "no-truncate", false, "Disable column value truncation (csv never truncates)")
	cmd.Flags().IntVar(&opts.MaxColWidth, "max-col-width", 50, "Maximum column width before truncation (0 = unlimited; ignored for csv)")
	_ = cmd.RegisterFlagCompletionFunc("columns", completeColumnList(names))
	chainPreRunE(cmd, func() error {
		if opts.Columns == "" {
			return nil
		}
		if err := output.CheckColumns(columns, splitColumns(opts.Columns)); err != nil {
			return &FlagError{err: err}
		}
		return nil
	})
}

// setColumns records the columns and the ID column of table in cmd's
// annotations, and returns the columns. Both column flag helpers call it;
// they must get the same table.
func setColumns(cmd *cobra.Command, table *output.TableDefinition) []string {
	if cmd.Annotations == nil {
		cmd.Annotations = map[string]string{}
	}
	cmd.Annotations[AnnotationColumns] = strings.Join(table.Headers, ",")
	cmd.Annotations[AnnotationIDColumn] = table.ID
	return table.Headers
}

// chainPreRunE makes check run before cmd's current PreRunE.
func chainPreRunE(cmd *cobra.Command, check func() error) {
	prev := cmd.PreRunE
	cmd.PreRunE = func(cmd *cobra.Command, args []string) error {
		if err := check(); err != nil {
			return err
		}
		if prev != nil {
			return prev(cmd, args)
		}
		return nil
	}
}

// completeColumnList completes the last name of a comma-separated --columns
// value, leaving out the names already given.
func completeColumnList(names []string) cobra.CompletionFunc {
	return func(_ *cobra.Command, _ []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		prefix, last := "", toComplete
		if i := strings.LastIndex(toComplete, ","); i >= 0 {
			prefix, last = toComplete[:i+1], toComplete[i+1:]
		}
		given := lowerAll(splitColumns(prefix))
		var out []string
		for _, n := range names {
			if strings.HasPrefix(n, strings.ToLower(last)) && !slices.Contains(given, n) {
				out = append(out, prefix+n)
			}
		}
		return out, cobra.ShellCompDirectiveNoFileComp | cobra.ShellCompDirectiveNoSpace
	}
}

// splitColumns splits a comma-separated --columns value and drops blanks.
func splitColumns(s string) []string {
	var cols []string
	for _, c := range strings.Split(s, ",") {
		if c = strings.TrimSpace(c); c != "" {
			cols = append(cols, c)
		}
	}
	return cols
}

// ColumnsHelp returns a "Columns" section for the Long text of a command
// with more than MaxColumnsInHelp columns, whose --columns help points to
// it. Each group is one line: a label, then its columns, such as
// "Always: created, severity" or "--product epp: host, user".
func ColumnsHelp(groups ...ColumnGroup) string {
	var b strings.Builder
	b.WriteString("\n\nColumns (for --columns and --sort-by):\n")
	for _, g := range groups {
		fmt.Fprintf(&b, "  %s: %s\n", g.Label, strings.Join(lowerAll(g.Columns), ", "))
	}
	return strings.TrimSuffix(b.String(), "\n")
}

// ColumnGroup is one line of ColumnsHelp.
type ColumnGroup struct {
	Label   string
	Columns []string
}

// sortExample returns the column to show in the --sort-by help: the first
// one that is not an ID, as sorting by an ID is rarely useful.
func sortExample(columns []string) string {
	for _, c := range columns {
		if !idColumn.MatchString(c) {
			return strings.ToLower(c)
		}
	}
	return strings.ToLower(columns[0])
}

// idColumn matches the header of an ID column, such as ID, DEVICE_ID, UUID
// or CHILD_CID.
var idColumn = regexp.MustCompile(`^([A-Z0-9]+_)*(ID|UUID|CID|DIGEST)$`)

// IsIDColumn reports whether header names an ID column. The command tree
// test uses it to check that the record's ID is the last column.
func IsIDColumn(header string) bool { return idColumn.MatchString(header) }

func lowerAll(ss []string) []string {
	out := make([]string, len(ss))
	for i, s := range ss {
		out[i] = strings.ToLower(s)
	}
	return out
}

// ToOutputTableOptions converts TableFormattingOptions to output.TableOptions.
func (o *TableFormattingOptions) ToOutputTableOptions() *output.TableOptions {
	cols := splitColumns(o.Columns)
	// The flag defaults to 50; an explicit 0 means unlimited.
	maxColWidth := o.MaxColWidth
	if o.NoTruncate {
		maxColWidth = 0
	}
	return &output.TableOptions{
		NoTruncate:  o.NoTruncate,
		Columns:     cols,
		NoHeaders:   o.NoHeaders,
		MaxColWidth: maxColWidth,
	}
}

// ClientFilterOptions holds client-side filter/sort options populated by AddClientFilterFlags.
type ClientFilterOptions struct {
	Grep   string
	SortBy string
}

// AddClientFilterFlags adds --grep and --sort-by for table, the same table
// AddTableFormattingFlags gets: --sort-by accepts only its column names, in
// any case and with an optional leading "-", and the shell completes them.
func AddClientFilterFlags(cmd *cobra.Command, opts *ClientFilterOptions, table *output.TableDefinition) {
	columns := setColumns(cmd, table)
	names := lowerAll(columns)
	cmd.Flags().StringVar(&opts.Grep, "grep", "", "Case-insensitive substring match across all columns")
	cmd.Flags().StringVar(&opts.SortBy, "sort-by", "", "Sort by column name (prefix with - for descending, e.g. -"+sortExample(columns)+")")
	_ = cmd.RegisterFlagCompletionFunc("sort-by", func(_ *cobra.Command, _ []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		dash := ""
		if strings.HasPrefix(toComplete, "-") {
			dash = "-"
		}
		var out []string
		for _, n := range names {
			if strings.HasPrefix(dash+n, strings.ToLower(toComplete)) {
				out = append(out, dash+n)
			}
		}
		return out, cobra.ShellCompDirectiveNoFileComp
	})
	chainPreRunE(cmd, func() error {
		name := strings.TrimSpace(strings.TrimPrefix(opts.SortBy, "-"))
		if name == "" || slices.Contains(names, strings.ToLower(name)) {
			return nil
		}
		return &FlagError{err: output.UnknownColumnsError("sort-by", opts.SortBy, []string{name}, columns)}
	})
}

// ToFilterOptions converts ClientFilterOptions to output.FilterOptions.
func (o *ClientFilterOptions) ToFilterOptions() *output.FilterOptions {
	return &output.FilterOptions{
		Grep:   o.Grep,
		SortBy: o.SortBy,
	}
}

// IsRequiredFlag reports whether cmd.MarkFlagRequired marked f.
func IsRequiredFlag(f *pflag.Flag) bool {
	v, ok := f.Annotations[cobra.BashCompOneRequiredFlag]
	return ok && len(v) > 0 && v[0] == "true"
}

// FlagUsages returns fs.FlagUsages(), with " (required)" after the help of
// each flag that cmd.MarkFlagRequired marked. Help prints it, so a flag's own
// help never says "(required)".
func FlagUsages(fs *pflag.FlagSet) string {
	out := pflag.NewFlagSet("", pflag.ContinueOnError)
	out.SortFlags = fs.SortFlags
	fs.VisitAll(func(f *pflag.Flag) {
		c := *f
		if IsRequiredFlag(f) {
			c.Usage += " (required)"
		}
		out.AddFlag(&c)
	})
	return out.FlagUsages()
}
