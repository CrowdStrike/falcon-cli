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

// Package alerts implements the falcon alerts command group, also available
// as falcon detections, for the unified Alerts API.
package alerts

import (
	"bufio"
	"fmt"
	"io"
	"regexp"
	"strings"

	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
	"github.com/crowdstrike/falcon-cli/pkg/factory"
	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/alerts"
	"github.com/spf13/cobra"
	"k8s.io/kubectl/pkg/util/templates"
)

// NewAlertsCmd represents the alerts command group.
func NewAlertsCmd(f *factory.Factory) *cobra.Command {
	cmd := &cobra.Command{
		Use:     "alerts",
		Aliases: []string{"detections"},
		Short:   "Work with alerts from every Falcon product",
		Annotations: cmdutil.Annotations(
			falcon.ScopeAlertsRead,
			falcon.ScopeAlertsWrite,
		),
		Long: templates.LongDesc(`
			Work with alerts from the unified Alerts API.

			One API holds the alerts of every Falcon product. Use --product to
			select them. Cloud misconfigurations (CSPM IOMs) are not alerts;
			see 'falcon iom list'.`) + "\n\nProducts (--product accepts other values too):\n" + productHelp() +
			"\nTo see which products have alerts in your tenant:\n  falcon alerts aggregate --group-by product",
	}

	cmd.AddCommand(
		NewCmdList(f),
		NewCmdGet(f),
		NewCmdUpdate(f),
		NewCmdAggregate(f),
	)
	return cmd
}

// severities are the values of severity_name, in the case the API stores
// them. The API matches them case-sensitively; --severity does not.
var severities = []string{"Critical", "High", "Medium", "Low", "Informational"}

// sinceRe matches a relative time the API accepts, such as 30m, 24h or 7d.
var sinceRe = regexp.MustCompile(`^[1-9][0-9]*[smhdwMy]$`)

// filterFlags are the shortcut flags that build FQL for list and aggregate.
type filterFlags struct {
	Filter   string
	Products []string
	Statuses []string
	Severity []string
	Since    string
	Hidden   bool
}

func addFilterFlags(cmd *cobra.Command, ff *filterFlags) {
	cmdutil.AddFilterFlag(cmd, &ff.Filter)
	cmd.Flags().StringSliceVar(&ff.Products, "product", nil, "Only alerts from these products (repeat or comma-separate); see 'falcon alerts --help' for the values")
	cmd.Flags().StringSliceVar(&ff.Statuses, "status", nil, "Only alerts with these statuses: "+strings.Join(alerts.Statuses, ", "))
	cmd.Flags().StringSliceVar(&ff.Severity, "severity", nil, "Only alerts with these severities: critical, high, medium, low, informational")
	cmd.Flags().StringVar(&ff.Since, "since", "", "Only alerts created in this past period, e.g. 30m, 24h, 7d, 2w")
	cmd.Flags().BoolVar(&ff.Hidden, "include-hidden", false, "Include alerts hidden from the Falcon console")

	_ = cmd.RegisterFlagCompletionFunc("product", productCompletion)
	_ = cmd.RegisterFlagCompletionFunc("status", cobra.FixedCompletions(alerts.Statuses, cobra.ShellCompDirectiveNoFileComp))
	_ = cmd.RegisterFlagCompletionFunc("severity", cobra.FixedCompletions(lower(severities), cobra.ShellCompDirectiveNoFileComp))
}

// productCompletion completes --product from the static catalog, with no
// API call, so that it is instant and works without credentials.
func productCompletion(*cobra.Command, []string, string) ([]cobra.Completion, cobra.ShellCompDirective) {
	out := make([]cobra.Completion, 0, len(Products))
	for _, p := range Products {
		out = append(out, cobra.CompletionWithDesc(p.Name, p.Description))
	}
	return out, cobra.ShellCompDirectiveNoFileComp
}

// productHelp lists the catalog products for --help.
func productHelp() string {
	var b strings.Builder
	for _, p := range Products {
		fmt.Fprintf(&b, "  %-24s %s\n", p.Name, p.Description)
	}
	return b.String()
}

func lower(values []string) []string {
	out := make([]string, len(values))
	for i, v := range values {
		out[i] = strings.ToLower(v)
	}
	return out
}

// products returns --product with catalog values in their catalog case.
// Values that are not in the catalog are sent as given.
func (ff *filterFlags) products() []string {
	out := make([]string, len(ff.Products))
	for i, v := range ff.Products {
		if p, ok := LookupProduct(v); ok {
			v = p.Name
		}
		out[i] = v
	}
	return out
}

// build returns the FQL for the flags: the --filter expression joined with
// AND to one term per shortcut flag.
func (ff *filterFlags) build() (string, error) {
	terms := []string{ff.Filter}
	if len(ff.Products) > 0 {
		terms = append(terms, fqlIn("product", ff.products()))
	}
	if len(ff.Statuses) > 0 {
		statuses, err := cmdutil.Choices("status", ff.Statuses, alerts.Statuses)
		if err != nil {
			return "", err
		}
		terms = append(terms, fqlIn("status", statuses))
	}
	if len(ff.Severity) > 0 {
		names, err := cmdutil.Choices("severity", ff.Severity, severities)
		if err != nil {
			return "", err
		}
		terms = append(terms, fqlIn("severity_name", names))
	}
	if ff.Since != "" {
		if !sinceRe.MatchString(ff.Since) {
			return "", fmt.Errorf("invalid --since %q: use a number and a unit (s, m, h, d, w, M or y), e.g. 24h or 7d", ff.Since)
		}
		terms = append(terms, fmt.Sprintf("created_timestamp:>'now-%s'", ff.Since))
	}
	return alerts.JoinFilters(terms...), nil
}

// fqlIn returns an FQL term that matches field against any of values.
func fqlIn(field string, values []string) string {
	quoted := make([]string, len(values))
	for i, v := range values {
		quoted[i] = "'" + strings.ReplaceAll(v, "'", `\'`) + "'"
	}
	if len(quoted) == 1 {
		return field + ":" + quoted[0]
	}
	return field + ":[" + strings.Join(quoted, ",") + "]"
}

// readIDs returns the IDs given as arguments, or read from in, one per line,
// when the only argument is "-".
func readIDs(args []string, in io.Reader) ([]string, error) {
	if len(args) != 1 || args[0] != "-" {
		return args, nil
	}
	var ids []string
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		if id := strings.TrimSpace(sc.Text()); id != "" {
			ids = append(ids, id)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("read IDs from stdin: %w", err)
	}
	if len(ids) == 0 {
		return nil, fmt.Errorf("no alert IDs on stdin")
	}
	return ids, nil
}
