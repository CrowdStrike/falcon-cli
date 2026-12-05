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
	"slices"
	"strings"

	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
	"github.com/crowdstrike/falcon-cli/pkg/factory"
	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/alerts"
	"github.com/crowdstrike/falcon-cli/pkg/output"
	"github.com/crowdstrike/gofalcon/falcon/models"
	"github.com/spf13/cobra"
	"k8s.io/kubectl/pkg/util/templates"
)

// NewAlertsCmd represents the alerts command group.
func NewAlertsCmd(f *factory.Factory) *cobra.Command {
	cmd := &cobra.Command{
		Use:     "alerts",
		Aliases: []string{"detections"},
		Short:   "Work with alerts from every Falcon product",
		Long: templates.LongDesc(`
			Work with alerts from the unified Alerts API.

			One API holds the alerts of every Falcon product: endpoint
			detections (epp), identity (idp), Next-Gen SIEM (ngsiem), cloud
			workload and container (cwpp), cloud IOAs (fcs), mobile, data
			protection and others. Use --product to select them.

			Cloud misconfigurations (CSPM IOMs) are not alerts; see
			'falcon fcs iom list'.`),
	}

	cmd.AddCommand(
		NewCmdList(f),
		NewCmdGet(f),
		NewCmdUpdate(f),
		NewCmdAggregate(f),
	)
	return cmd
}

// severityNames maps lowercase severity input to the case the API stores in
// severity_name, which it matches case-sensitively.
var severityNames = map[string]string{
	"critical":      "Critical",
	"high":          "High",
	"medium":        "Medium",
	"low":           "Low",
	"informational": "Informational",
}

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

func addFilterFlags(cmd *cobra.Command, f *factory.Factory, ff *filterFlags) {
	cmdutil.AddFilterFlag(cmd, &ff.Filter)
	cmd.Flags().StringSliceVar(&ff.Products, "product", nil, "Only alerts from these products, e.g. epp,idp,ngsiem (repeat or comma-separate)")
	cmd.Flags().StringSliceVar(&ff.Statuses, "status", nil, "Only alerts with these statuses: "+strings.Join(alerts.Statuses, ", "))
	cmd.Flags().StringSliceVar(&ff.Severity, "severity", nil, "Only alerts with these severities: critical, high, medium, low, informational")
	cmd.Flags().StringVar(&ff.Since, "since", "", "Only alerts created in this past period, e.g. 30m, 24h, 7d, 2w")
	cmd.Flags().BoolVar(&ff.Hidden, "include-hidden", false, "Include alerts hidden from the Falcon console")

	_ = cmd.RegisterFlagCompletionFunc("status", cobra.FixedCompletions(alerts.Statuses, cobra.ShellCompDirectiveNoFileComp))
	_ = cmd.RegisterFlagCompletionFunc("severity", cobra.FixedCompletions([]string{"critical", "high", "medium", "low", "informational"}, cobra.ShellCompDirectiveNoFileComp))
	_ = cmd.RegisterFlagCompletionFunc("product", fieldValueCompletion(f, "product"))
}

// fieldValueCompletion completes a flag with the values of field that exist
// in the tenant, from one aggregation call.
func fieldValueCompletion(f *factory.Factory, field string) cobra.CompletionFunc {
	return func(cmd *cobra.Command, _ []string, _ string) ([]cobra.Completion, cobra.ShellCompDirective) {
		client, err := f.FalconClient()
		if err != nil {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
		buckets, err := alerts.Aggregate(cmd.Context(), client, alerts.AggregateParams{Field: field, Size: 100})
		if err != nil {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
		out := make([]cobra.Completion, 0, len(buckets))
		for _, b := range buckets {
			out = append(out, cobra.CompletionWithDesc(b.Value, fmt.Sprintf("%d alerts", b.Count)))
		}
		return out, cobra.ShellCompDirectiveNoFileComp
	}
}

// build returns the FQL for the flags: the --filter expression joined with
// AND to one term per shortcut flag.
func (ff *filterFlags) build() (string, error) {
	terms := []string{ff.Filter}
	if len(ff.Products) > 0 {
		terms = append(terms, fqlIn("product", ff.Products))
	}
	if len(ff.Statuses) > 0 {
		for _, s := range ff.Statuses {
			if !slices.Contains(alerts.Statuses, s) {
				return "", fmt.Errorf("invalid --status %q: use one of %s", s, strings.Join(alerts.Statuses, ", "))
			}
		}
		terms = append(terms, fqlIn("status", ff.Statuses))
	}
	if len(ff.Severity) > 0 {
		names := make([]string, 0, len(ff.Severity))
		for _, s := range ff.Severity {
			name, ok := severityNames[strings.ToLower(s)]
			if !ok {
				return "", fmt.Errorf("invalid --severity %q: use critical, high, medium, low or informational", s)
			}
			names = append(names, name)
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

// alertTable renders alerts with the columns that apply to every product.
var alertTable = &output.TableDefinition{
	Headers: []string{"ID", "CREATED", "PRODUCT", "SEVERITY", "STATUS", "NAME", "HOST", "ASSIGNED"},
	RowFunc: func(item any) []string {
		a, ok := item.(*models.DetectsAlert)
		if !ok || a == nil {
			return make([]string, 8)
		}
		name := falcon.Deref(a.DisplayName)
		if name == "" {
			name = falcon.Deref(a.Name)
		}
		var host string
		if a.Device != nil {
			host = a.Device.Hostname
		}
		return []string{
			falcon.Deref(a.CompositeID),
			cmdutil.FormatDate(a.CreatedTimestamp),
			falcon.Deref(a.Product),
			falcon.Deref(a.SeverityName),
			falcon.Deref(a.Status),
			name,
			host,
			falcon.Deref(a.AssignedToName),
		}
	},
}
