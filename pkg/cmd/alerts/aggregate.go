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

package alerts

import (
	"fmt"

	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
	"github.com/crowdstrike/falcon-cli/pkg/factory"
	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/alerts"
	"github.com/crowdstrike/falcon-cli/pkg/output"
	"github.com/spf13/cobra"
	"k8s.io/kubectl/pkg/util/templates"
)

// intervals are the date histogram intervals --interval accepts.
var intervals = []string{"hour", "day", "week", "month"}

// NewCmdAggregate represents the alerts aggregate command.
func NewCmdAggregate(f *factory.Factory) *cobra.Command {
	var (
		filters  filterFlags
		groupBy  string
		interval string
		size     int32
		out      string
		table    cmdutil.TableFormattingOptions
	)

	cmd := &cobra.Command{
		Use:         "aggregate",
		Short:       "Count alerts, grouped by a field",
		Annotations: cmdutil.Annotations(falcon.ScopeAlertsRead),
		Long: templates.LongDesc(`
			Count the alerts that match a filter, grouped by the values of one
			field. The API does the counting, so this is fast on any number of
			alerts, unlike 'list --all'.

			With --interval, the field must be a timestamp and the counts are
			grouped by time period.`),
		Example: templates.Examples(`
			# How many alerts each product has
			falcon alerts aggregate --group-by product

			# The products alone, with no header
			falcon alerts aggregate --group-by product --columns value --no-headers

			# New endpoint detections by severity
			falcon alerts aggregate --group-by severity_name --product epp --status new

			# Identity alerts per day for the last two weeks
			falcon alerts aggregate --group-by created_timestamp --interval day --product idp --since 2w
		`),
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if interval != "" {
				var err error
				if interval, err = cmdutil.Choice("interval", interval, intervals); err != nil {
					return err
				}
			}
			filter, err := filters.build()
			if err != nil {
				return err
			}
			client, err := f.FalconClient()
			if err != nil {
				return err
			}
			buckets, err := alerts.Aggregate(cmd.Context(), client, alerts.AggregateParams{
				Field:         groupBy,
				Filter:        filter,
				Interval:      interval,
				Size:          size,
				IncludeHidden: filters.Hidden,
			})
			if err != nil {
				return err
			}
			return output.NewPrinter(output.Format(out), bucketTable, table.ToOutputTableOptions()).Print(f.IOStreams.Out, buckets)
		},
	}

	cmd.Flags().StringVar(&groupBy, "group-by", "", "Alert field to group by, e.g. product, status, severity_name, platform, tactic")
	cmd.Flags().StringVar(&interval, "interval", "", "Group a timestamp field by period: hour, day, week or month")
	cmd.Flags().Int32Var(&size, "size", 20, "Maximum number of groups (ignored with --interval)")
	addFilterFlags(cmd, &filters)
	cmdutil.AddOutputFlag(cmd, &out)
	cmdutil.AddTableFormattingFlags(cmd, &table, bucketTable)
	_ = cmd.MarkFlagRequired("group-by")
	_ = cmd.RegisterFlagCompletionFunc("interval", cobra.FixedCompletions(intervals, cobra.ShellCompDirectiveNoFileComp))
	_ = cmd.RegisterFlagCompletionFunc("group-by", cobra.FixedCompletions([]string{
		"product", "type", "status", "severity_name", "platform", "tactic", "technique",
		"assigned_to_name", "tags", "source_products", "source_vendors", "created_timestamp",
	}, cobra.ShellCompDirectiveNoFileComp))

	return cmd
}

// bucketTable is the table of the buckets: the value of the --group-by
// field, then the count. A bucket is not a record, so the table has no ID.
var bucketTable = &output.TableDefinition{
	Headers: []string{"VALUE", "COUNT"},
	RowFunc: func(item any) []string {
		b, ok := item.(alerts.Bucket)
		if !ok {
			return []string{"", ""}
		}
		return []string{b.Value, fmt.Sprint(b.Count)}
	},
}
